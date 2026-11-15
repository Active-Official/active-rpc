//! R2-BUDGET-01 regression tests: the wall ceiling is enforced in dispatch
//! as a wall-clock-gated backstop.
//!
//! A plain provider that sleeps past its wall grant used to have its result
//! delivered anyway: dispatch never judged `max_wall_ms` after `invoke`
//! returned, and the kernel core holds no clock at all in the default
//! deterministic config. The fix refuses the late result with
//! `Error::BudgetExceeded("wall")` — but ONLY when the agent opted into the
//! wall clock (`Agent::use_wall_clock`, ADR-0022). The backstop reads the
//! same gated path the batch-start advance uses (`wall_now_ms()` under the
//! opt-in); in the default config there is no clock read and no backstop, so
//! behaviour there is exactly as before. The kernel still cannot preempt a
//! running provider: a slow provider stalls dispatch for the full duration,
//! and the refusal lands when it returns (see the `Provider::invoke` docs).
//!
//! A mutating provider that ran keeps the round-31 treatment: the effect
//! already landed, so the refusal is reported as `provider/reply-withheld`
//! rather than as a call that did not happen.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use active_rpc::cap::CapAttrs;
use active_rpc::kernel::{Event, Provider};
use active_rpc::value::{Call, Response, Value};
use active_rpc::{Agent, Budget, Error};

/// A provider that sleeps 500 ms and then answers `Int(1)`.
struct Slow {
    mutating: bool,
    calls: Arc<AtomicUsize>,
}

impl Slow {
    fn new(mutating: bool) -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                mutating,
                calls: Arc::clone(&calls),
            },
            calls,
        )
    }
}

impl Provider for Slow {
    fn name(&self) -> &'static str {
        "slow"
    }
    fn methods(&self) -> Vec<String> {
        vec!["slow".into()]
    }
    fn mutating(&self, _m: &str) -> bool {
        self.mutating
    }
    fn invoke(&mut self, _o: u64, _call: &Call) -> active_rpc::Result<Response> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(500));
        Ok(Response::Value(Value::Int(1)))
    }
}

fn agent_with_slow(
    budget: Budget,
    wall_clock: bool,
    mutating: bool,
) -> (
    Agent,
    active_rpc::CapHandle,
    active_rpc::LaneId,
    Arc<AtomicUsize>,
) {
    let agent = Agent::with_secret([0x77; 32]);
    // ADR-0022: mint after enabling the mode.
    if wall_clock {
        agent.use_wall_clock(true);
    }
    let (provider, calls) = Slow::new(mutating);
    let provider = agent.register(Box::new(provider)).unwrap();
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["slow"]).with_budget(budget))
        .unwrap();
    let lane = agent.create_lane("b", Budget::default()).unwrap();
    (agent, cap, lane, calls)
}

fn do_call(
    agent: &Agent,
    lane: active_rpc::LaneId,
    cap: &active_rpc::CapHandle,
) -> (Result<Value, Error>, std::time::Duration) {
    let started = std::time::Instant::now();
    let promise = agent.call(lane, cap, "slow", vec![]).unwrap();
    agent.run();
    (promise.value(), started.elapsed())
}

fn wall_dimensions(agent: &Agent) -> Vec<String> {
    agent
        .events()
        .iter()
        .filter_map(|event| match event {
            Event::BudgetExhausted { dimension, .. } => Some(dimension.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn wall_clock_optin_refuses_a_provider_that_sleeps_past_its_wall_grant() {
    let budget = Budget {
        max_wall_ms: 50,
        ..Budget::default()
    };
    let (agent, cap, lane, calls) = agent_with_slow(budget, true, false);
    let (outcome, elapsed) = do_call(&agent, lane, &cap);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the provider must have run"
    );
    let error = outcome.expect_err("the 500ms call ran under a 50ms wall grant");
    assert_eq!(error.code(), "rpc/budget-exceeded");
    assert!(
        matches!(error, Error::BudgetExceeded("wall")),
        "the refusal names the wall dimension: {error}"
    );
    assert_eq!(
        wall_dimensions(&agent),
        vec!["wall".to_string()],
        "the dimension survives to the event tape"
    );
    assert_eq!(agent.metrics().budget_exhaustions, 1);
    assert_eq!(agent.metrics().calls_refused, 1);
    assert_eq!(agent.metrics().promises_rejected, 1);
    assert!(
        elapsed >= std::time::Duration::from_millis(500),
        "the kernel cannot preempt the provider: the call still took {elapsed:?}"
    );
}

#[test]
fn wall_clock_optin_control_a_provider_inside_its_wall_grant_returns_ok() {
    let budget = Budget {
        max_wall_ms: 5_000,
        ..Budget::default()
    };
    let (agent, cap, lane, calls) = agent_with_slow(budget, true, false);
    let (outcome, _) = do_call(&agent, lane, &cap);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the provider must have run"
    );
    assert_eq!(outcome, Ok(Value::Int(1)));
    assert_eq!(agent.metrics().budget_exhaustions, 0);
}

#[test]
fn default_config_leaves_the_wall_ceiling_unenforced_in_dispatch() {
    // The decision boundary: in the DEFAULT deterministic config the wall
    // ceiling is still not enforced in dispatch — zero new ungated clock
    // reads in the kernel core. A provider that sleeps past its grant has
    // its result delivered exactly as before the fix.
    let budget = Budget {
        max_wall_ms: 50,
        ..Budget::default()
    };
    let (agent, cap, lane, calls) = agent_with_slow(budget, false, false);
    let (outcome, _) = do_call(&agent, lane, &cap);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the provider must have run"
    );
    assert_eq!(outcome, Ok(Value::Int(1)));
    assert_eq!(agent.metrics().budget_exhaustions, 0);
}

#[test]
fn default_config_control_a_provider_inside_its_wall_grant_returns_ok() {
    let budget = Budget {
        max_wall_ms: 5_000,
        ..Budget::default()
    };
    let (agent, cap, lane, calls) = agent_with_slow(budget, false, false);
    let (outcome, _) = do_call(&agent, lane, &cap);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the provider must have run"
    );
    assert_eq!(outcome, Ok(Value::Int(1)));
    assert_eq!(agent.metrics().budget_exhaustions, 0);
}

#[test]
fn wall_clock_optin_mutating_provider_that_overruns_reports_a_withheld_reply() {
    // Round 31: a mutating provider that ran already applied its effect, so
    // a post-provider refusal is a withheld reply, not a call that did not
    // happen. The wall backstop is a post-provider refusal, so it follows
    // the same rule.
    let budget = Budget {
        max_wall_ms: 50,
        ..Budget::default()
    };
    let (agent, cap, lane, calls) = agent_with_slow(budget, true, true);
    let (outcome, _) = do_call(&agent, lane, &cap);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the provider must have run"
    );
    let error = outcome.expect_err("the 500ms mutating call ran under a 50ms wall grant");
    assert_eq!(
        error.provider_code(),
        Some("provider/reply-withheld"),
        "the effect landed, so the refusal is a withheld reply: {error}"
    );
}
