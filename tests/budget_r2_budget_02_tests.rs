//! R2-BUDGET-02 regression tests: the egress charge must still see the
//! grant when a provider drops the last handle mid-invoke.
//!
//! A provider that holds the last handle to the capability it serves can
//! drop it during its own `invoke` — between dispatch phase 1 (which
//! admits the call) and the egress charge. The record and its meter used
//! to vanish right there, so `charge_egress_for` found nothing to charge
//! and the response was delivered against the lane alone, however large
//! it was. The fix defers the record+meter removal to the batch tail, so
//! the in-flight response is still charged against the grant it was
//! admitted under: an over-budget answer is refused, an in-budget answer
//! is delivered, and the provider's `on_drop` still fires once. A second
//! job on the same cap in the same batch is refused — a record whose last
//! handle died is a zombie, and no new job may be admitted on it.
//! (`charge_egress_for` additionally fails closed with
//! `rpc/unknown-capability` when the record is gone, as the backstop for
//! the non-dispatch egress paths.)
use std::cell::RefCell;
use std::rc::Rc;

use active_rpc::cap::CapAttrs;
use active_rpc::value::{Call, Response, Value};
use active_rpc::{Agent, Budget, Provider};

/// A provider that keeps a handle to the capability it serves and, when
/// told to, drops that handle during `invoke` — the last handle, once the
/// caller has dropped its own after queueing the call.
struct DropMidInvoke {
    handle: Rc<RefCell<Option<active_rpc::CapHandle>>>,
    answer_len: usize,
    drop_during_invoke: bool,
}

impl Provider for DropMidInvoke {
    fn name(&self) -> &'static str {
        "dropper"
    }
    fn methods(&self) -> Vec<String> {
        vec!["big".to_string()]
    }
    fn mutating(&self, _method: &str) -> bool {
        false
    }
    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        if self.drop_during_invoke {
            // The last handle goes: the removal is deferred to the batch
            // tail, so the egress charge that follows still sees the meter.
            self.handle.borrow_mut().take();
        }
        Ok(Response::Value(Value::text("x".repeat(self.answer_len))))
    }
}

fn setup(
    answer_len: usize,
    drop_during_invoke: bool,
    calls: usize,
) -> (Agent, Vec<active_rpc::PromiseHandle>) {
    let agent = Agent::with_secret([0x77; 32]);
    let slot: Rc<RefCell<Option<active_rpc::CapHandle>>> = Rc::new(RefCell::new(None));
    let provider = agent
        .register(Box::new(DropMidInvoke {
            handle: slot.clone(),
            answer_len,
            drop_during_invoke,
        }))
        .expect("register provider");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["big"]).with_budget(Budget {
                max_bytes: 1000,
                ..Budget::default()
            }),
        )
        .expect("cap");
    // The provider keeps the second (and, after the caller drops its own,
    // the last) handle to its own capability.
    *slot.borrow_mut() = Some(cap.clone());
    let lane = agent
        .create_lane("egress", Budget::default())
        .expect("lane");
    let mut promises = Vec::new();
    for _ in 0..calls {
        promises.push(agent.call(lane, &cap, "big", Vec::new()).expect("queued"));
    }
    // The caller's handle goes after queueing: the provider now holds the
    // last handle, so its drop inside invoke removes the record — deferred
    // to the batch tail by the fix.
    drop(cap);
    agent.run();
    (agent, promises)
}

/// The finding: a 1 MiB answer against a 1,000-byte grant must be refused
/// once the cap is dropped mid-invoke, not delivered against the lane
/// alone. The refusal comes from the meter, which now survives until the
/// batch tail.
#[test]
fn r2_budget_02_response_escapes_the_cap_meter_when_the_cap_is_dropped_mid_invoke() {
    let (_agent, promises) = setup(1_000_000, true, 1);
    let error = promises[0].value().expect_err(
        "the 1 MiB response was delivered after the cap was dropped mid-invoke; the egress charge found no meter",
    );
    println!(
        "R2-BUDGET-02: 1MiB response refused after mid-invoke drop: {} ({})",
        error.code(),
        error
    );
    assert_eq!(error.code(), "rpc/budget-exceeded", "{error}");
}

/// Control: the same over-budget answer is refused when the cap survives
/// invoke — the budget refusal itself still works (mirrors
/// `tests/payload_budget.rs::a_response_larger_than_the_remaining_grant_is_refused`).
#[test]
fn r2_budget_02_control_response_refused_when_the_cap_survives_invoke() {
    let (_agent, promises) = setup(1_000_000, false, 1);
    let error = promises[0]
        .value()
        .expect_err("the 1 MiB response must be refused against a 1,000-byte grant");
    println!(
        "R2-BUDGET-02 control (cap survives): outcome=Err({})",
        error.code()
    );
    assert_eq!(error.code(), "rpc/budget-exceeded", "{error}");
}

/// Control: a 100-byte answer — far inside the 1,000-byte grant — is
/// still delivered after the mid-invoke drop: only the over-budget
/// refusal needed the meter, and the meter survives until the batch tail.
#[test]
fn r2_budget_02_control_small_response_delivered_after_mid_invoke_drop() {
    let (_agent, promises) = setup(100, true, 1);
    match promises[0].value() {
        Ok(Value::Text(text)) => {
            println!(
                "R2-BUDGET-02 control (small answer after drop): delivered Text({} bytes)",
                text.len()
            );
            assert_eq!(text.len(), 100);
        }
        Ok(other) => panic!("unexpected delivered value: {other:?}"),
        Err(error) => panic!(
            "small answer refused after the drop: {} ({error})",
            error.code()
        ),
    }
}

/// Control: a second call on the same cap in the same batch is refused
/// once the cap's last handle died mid-invoke — the deferred record is a
/// zombie, and no new job may be admitted on it.
#[test]
fn r2_budget_02_control_second_call_in_the_batch_is_refused_after_mid_invoke_drop() {
    let (_agent, promises) = setup(100, true, 2);
    match promises[0].value() {
        Ok(Value::Text(text)) => assert_eq!(text.len(), 100),
        other => panic!("first call must be delivered: {other:?}"),
    }
    let error = promises[1]
        .value()
        .expect_err("the second call on a dropped cap must be refused");
    println!(
        "R2-BUDGET-02 control (second call after drop): outcome=Err({})",
        error.code()
    );
    assert_eq!(error.code(), "rpc/unknown-capability", "{error}");
}
