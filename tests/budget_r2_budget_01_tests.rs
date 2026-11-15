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
//! rather than as a call that did not happen. That conversion happens
//! before phase 3, so there is no `CallRefused` receipt -- but the wall
//! grant WAS exhausted, and the conversion emits one `BudgetExhausted`
//! event (dimension `wall`) and increments `budget_exhaustions` once, so
//! a mutating overrun is counted exactly once and never invisible
//! (re-review finding 4, pinned by the mutating tests).
//!
//! The wall grant is judged by the pure helper `wall_grant_exceeded`, which
//! fails closed on a backwards clock step: `end < start` is expired, not
//! zero elapsed (review finding 3; unit tests in `src/kernel.rs`). A zero
//! grant expires on any positive elapsed time; there is no silent 1 ms
//! floor (re-review finding 6). The backstop judges BOTH arms: a provider
//! that overruns and then returns an error is refused the same way, and a
//! mutating one is withheld (re-review finding 3). Wall is judged before
//! depth, so an overrun returning a too-deep value names `wall`
//! (re-review finding 5). The `Provider::invoke` docs advise
//! self-enforcement only as a PRE-effect check: a mutating method that may
//! already have applied its effect must answer `provider/reply-withheld`,
//! not `BudgetExceeded("wall")`, or an idempotent retry runs the mutation
//! twice (review finding 1, pinned by the pre-effect retry test).
//!
//! The backstop judges all three arms: a provider that returns a value,
//! one that returns an error, and one that panics (re-review #3, finding
//! 5 for the panic arm). A provider-authored `BudgetExceeded` is preserved
//! as-is in the error arm, so a pre-effect wall refusal seals `Refused`
//! and the retry is a fresh call (re-review #3, finding 4). And the
//! budget signal is not wall-only: any `BudgetExceeded` that reaches the
//! withheld conversion -- byte, depth, shape, value_size -- is counted
//! once with its own dimension (re-review #3, finding 3).
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use active_rpc::cap::CapAttrs;
use active_rpc::kernel::{Event, Provider};
use active_rpc::receipts::Decision;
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
    agent.enable_receipts(true);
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
    // Round 31 converts the refusal before phase 3, so there is no
    // `CallRefused` receipt -- but the wall grant WAS exhausted, and the
    // operator must still see it: the conversion emits one
    // `BudgetExhausted` event (dimension `wall`) and increments
    // `budget_exhaustions` once (R2-BUDGET-01 re-review finding 4). The
    // receipt still says the write was admitted.
    assert_eq!(
        wall_dimensions(&agent),
        vec!["wall".to_string()],
        "a mutating overrun is still a wall budget exhaustion"
    );
    assert_eq!(agent.metrics().budget_exhaustions, 1);
    let receipts = agent.receipts();
    assert_eq!(receipts.len(), 1, "one decision, one receipt");
    match &receipts[0].decision {
        Decision::Admitted => {}
        other => panic!("a mutating wall overrun was receipted as {other:?}"),
    }
}

/// A mutating provider that refuses pre-effect with
/// `BudgetExceeded("wall")` on its first invocation, then applies its
/// effect and succeeds. This is the shape the `Provider::invoke` docs
/// advise: the wall check runs before any effect lands.
struct RefuseOnceThenWrite {
    invocations: Arc<AtomicUsize>,
    effects: Arc<AtomicUsize>,
}

impl Provider for RefuseOnceThenWrite {
    fn name(&self) -> &'static str {
        "refuse-once-then-write"
    }
    fn methods(&self) -> Vec<String> {
        vec!["write".into()]
    }
    fn mutating(&self, _m: &str) -> bool {
        true
    }
    fn invoke(&mut self, _o: u64, _call: &Call) -> active_rpc::Result<Response> {
        let n = self.invocations.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            // Pre-effect: no state has changed, so the refusal is safe.
            return Err(Error::BudgetExceeded("wall"));
        }
        self.effects.fetch_add(1, Ordering::SeqCst);
        Ok(Response::Value(Value::Int(1)))
    }
}

#[test]
fn mutating_provider_that_refuses_pre_effect_with_budget_exceeded_can_retry_safely() {
    // R2-BUDGET-01 review finding 1: answering `BudgetExceeded("wall")`
    // is only safe BEFORE the effect lands. A pre-effect refusal seals a
    // `Refused` receipt and applies no effect, so the idempotent retry is
    // a fresh call and the effect applies exactly once -- unlike the
    // post-effect answer, which would seal `Refused` on a write that
    // already happened and run it twice on retry. "No effect" is not
    // "no cost": the refused call is still charged its call and argument
    // bytes at queue time and never refunded (re-review finding 7), so
    // the retry costs a second call.
    let budget = Budget {
        max_wall_ms: 50,
        ..Budget::default()
    };
    let agent = Agent::with_secret([0x77; 32]);
    // ADR-0022: mint after enabling the mode.
    agent.use_wall_clock(true);
    let invocations = Arc::new(AtomicUsize::new(0));
    let effects = Arc::new(AtomicUsize::new(0));
    let provider = agent
        .register(Box::new(RefuseOnceThenWrite {
            invocations: Arc::clone(&invocations),
            effects: Arc::clone(&effects),
        }))
        .unwrap();
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["write"]).with_budget(budget))
        .unwrap();
    let lane = agent.create_lane("b", Budget::default()).unwrap();
    let key = "one-write";
    let first = agent
        .call_idempotent(lane, &cap, "write", vec![], key)
        .unwrap();
    agent.run();
    let error = first.value().expect_err("the pre-effect wall refusal");
    assert!(
        matches!(error, Error::BudgetExceeded("wall")),
        "the refusal names the wall dimension: {error}"
    );
    assert_eq!(
        effects.load(Ordering::SeqCst),
        0,
        "no effect landed on the refused call"
    );
    assert_eq!(
        agent.remaining_calls(&cap).unwrap(),
        9_999,
        "the refused call still spent its queue-time call charge"
    );
    let second = agent
        .call_idempotent(lane, &cap, "write", vec![], key)
        .unwrap();
    agent.run();
    assert_eq!(second.value(), Ok(Value::Int(1)));
    assert_eq!(
        effects.load(Ordering::SeqCst),
        1,
        "the retry applied the effect exactly once"
    );
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        2,
        "the retry was a fresh call"
    );
    assert_eq!(
        agent.remaining_calls(&cap).unwrap(),
        9_998,
        "the retry spent a second queue-time call charge"
    );
}

/// A provider that sleeps 500 ms and then returns a plain provider error.
struct SlowErr {
    mutating: bool,
    calls: Arc<AtomicUsize>,
}

impl SlowErr {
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

impl Provider for SlowErr {
    fn name(&self) -> &'static str {
        "slow-err"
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
        Err(Error::Provider {
            code: "rpc/provider".to_string(),
        })
    }
}

/// A provider that sleeps 500 ms and then returns a value nested 65 deep
/// (past `MAX_VALUE_DEPTH` = 64).
struct SlowDeep;

impl Provider for SlowDeep {
    fn name(&self) -> &'static str {
        "slow-deep"
    }
    fn methods(&self) -> Vec<String> {
        vec!["slow".into()]
    }
    fn mutating(&self, _m: &str) -> bool {
        false
    }
    fn invoke(&mut self, _o: u64, _call: &Call) -> active_rpc::Result<Response> {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut value = Value::Int(1);
        for _ in 0..65 {
            value = Value::List(vec![value]);
        }
        Ok(Response::Value(value))
    }
}

fn agent_with_slow_err(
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
    let (provider, calls) = SlowErr::new(mutating);
    let provider = agent.register(Box::new(provider)).unwrap();
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["slow"]).with_budget(budget))
        .unwrap();
    let lane = agent.create_lane("b", Budget::default()).unwrap();
    (agent, cap, lane, calls)
}

#[test]
fn wall_clock_optin_overrun_returning_an_error_is_refused_as_a_wall_budget_exhaustion() {
    // Re-review finding 3: the backstop judges the error arm too. A
    // provider that overruns and then returns a plain error has its
    // result refused with the wall dimension, not delivered unchanged.
    let budget = Budget {
        max_wall_ms: 50,
        ..Budget::default()
    };
    let (agent, cap, lane, calls) = agent_with_slow_err(budget, true, false);
    let (outcome, elapsed) = do_call(&agent, lane, &cap);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the provider must have run"
    );
    let error = outcome.expect_err("the 500ms call ran under a 50ms wall grant");
    assert!(
        matches!(error, Error::BudgetExceeded("wall")),
        "the refusal names the wall dimension: {error}"
    );
    assert_eq!(error.code(), "rpc/budget-exceeded");
    assert_eq!(
        wall_dimensions(&agent),
        vec!["wall".to_string()],
        "the dimension survives to the event tape"
    );
    assert_eq!(agent.metrics().budget_exhaustions, 1);
    assert_eq!(agent.metrics().calls_refused, 1);
    assert!(
        elapsed >= std::time::Duration::from_millis(500),
        "the kernel cannot preempt the provider: the call still took {elapsed:?}"
    );
}

#[test]
fn wall_clock_optin_mutating_overrun_returning_an_error_is_withheld_and_counted() {
    // Re-review findings 3+4: a mutating provider that overruns and then
    // returns a plain error may already have applied its effect, so the
    // refusal is a withheld reply (round 31) -- but the wall exhaustion
    // is still counted exactly once.
    let budget = Budget {
        max_wall_ms: 50,
        ..Budget::default()
    };
    let (agent, cap, lane, calls) = agent_with_slow_err(budget, true, true);
    agent.enable_receipts(true);
    let (outcome, _) = do_call(&agent, lane, &cap);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the provider must have run"
    );
    let error = outcome.expect_err("the 500ms call ran under a 50ms wall grant");
    assert_eq!(
        error.provider_code(),
        Some("provider/reply-withheld"),
        "the effect may have landed, so the refusal is a withheld reply: {error}"
    );
    assert_eq!(
        wall_dimensions(&agent),
        vec!["wall".to_string()],
        "the wall exhaustion is counted even though the reply is withheld"
    );
    assert_eq!(agent.metrics().budget_exhaustions, 1);
    let receipts = agent.receipts();
    assert_eq!(receipts.len(), 1, "one decision, one receipt");
    match &receipts[0].decision {
        Decision::Admitted => {}
        other => panic!("a mutating wall overrun was receipted as {other:?}"),
    }
}

#[test]
fn wall_clock_optin_overrun_returning_a_too_deep_value_names_wall() {
    // Re-review finding 5: wall is judged before depth, so an overrun
    // that also returns a too-deep value names `wall`, not `depth`.
    let budget = Budget {
        max_wall_ms: 50,
        ..Budget::default()
    };
    let agent = Agent::with_secret([0x77; 32]);
    // ADR-0022: mint after enabling the mode.
    agent.use_wall_clock(true);
    let provider = agent.register(Box::new(SlowDeep)).unwrap();
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["slow"]).with_budget(budget))
        .unwrap();
    let lane = agent.create_lane("b", Budget::default()).unwrap();
    let (outcome, _) = do_call(&agent, lane, &cap);
    let error = outcome.expect_err("the 500ms call ran under a 50ms wall grant");
    assert!(
        matches!(error, Error::BudgetExceeded("wall")),
        "the overrun names the wall dimension, not depth: {error}"
    );
    assert_eq!(
        wall_dimensions(&agent),
        vec!["wall".to_string()],
        "the dimension survives to the event tape"
    );
    assert_eq!(agent.metrics().budget_exhaustions, 1);
}

#[test]
fn wall_clock_optin_control_a_too_deep_value_inside_its_grant_names_depth() {
    // The other side of the reorder (finding 5): a too-deep value that
    // arrived inside its grant is still refused by the depth ceiling.
    let budget = Budget {
        max_wall_ms: 5_000,
        ..Budget::default()
    };
    let agent = Agent::with_secret([0x77; 32]);
    // ADR-0022: mint after enabling the mode.
    agent.use_wall_clock(true);
    let provider = agent.register(Box::new(SlowDeep)).unwrap();
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["slow"]).with_budget(budget))
        .unwrap();
    let lane = agent.create_lane("b", Budget::default()).unwrap();
    let (outcome, _) = do_call(&agent, lane, &cap);
    let error = outcome.expect_err("the too-deep value must be refused");
    assert!(
        matches!(error, Error::BudgetExceeded("depth")),
        "the refusal names the depth dimension: {error}"
    );
    assert_eq!(agent.metrics().budget_exhaustions, 1);
}

/// A mutating provider that sleeps 500 ms on its FIRST invocation only,
/// then returns `BudgetExceeded("wall")` before applying any effect, and
/// applies its effect and succeeds on the retry. This is the exact shape
/// the `Provider::invoke` docs recommend: the wall check runs pre-effect.
struct SlowRefuseOnceThenWrite {
    invocations: Arc<AtomicUsize>,
    effects: Arc<AtomicUsize>,
}

impl Provider for SlowRefuseOnceThenWrite {
    fn name(&self) -> &'static str {
        "slow-refuse-once-then-write"
    }
    fn methods(&self) -> Vec<String> {
        vec!["write".into()]
    }
    fn mutating(&self, _m: &str) -> bool {
        true
    }
    fn invoke(&mut self, _o: u64, _call: &Call) -> active_rpc::Result<Response> {
        let n = self.invocations.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            // Pre-effect work that already spent the grant, then the
            // ceiling check fires before any effect lands.
            std::thread::sleep(std::time::Duration::from_millis(500));
            return Err(Error::BudgetExceeded("wall"));
        }
        self.effects.fetch_add(1, Ordering::SeqCst);
        Ok(Response::Value(Value::Int(1)))
    }
}

/// A mutating provider that returns a 1 MiB text value under a 1,000-byte
/// grant: the egress charge refuses it with `BudgetExceeded("byte")`.
struct BigText;

impl Provider for BigText {
    fn name(&self) -> &'static str {
        "big-text"
    }
    fn methods(&self) -> Vec<String> {
        vec!["slow".into()]
    }
    fn mutating(&self, _m: &str) -> bool {
        true
    }
    fn invoke(&mut self, _o: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::text("x".repeat(1 << 20))))
    }
}

/// A mutating provider that applies its effect, sleeps 500 ms, then
/// panics -- the effect landed, the grant expired, and the provider
/// never returned at all.
struct SlowPanic {
    invocations: Arc<AtomicUsize>,
    effects: Arc<AtomicUsize>,
}

impl Provider for SlowPanic {
    fn name(&self) -> &'static str {
        "slow-panic"
    }
    fn methods(&self) -> Vec<String> {
        vec!["write".into()]
    }
    fn mutating(&self, _m: &str) -> bool {
        true
    }
    fn invoke(&mut self, _o: u64, _call: &Call) -> active_rpc::Result<Response> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        self.effects.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(500));
        panic!("the provider applied its effect, overran, and panicked");
    }
}

#[test]
fn mutating_provider_that_returns_budget_exceeded_pre_effect_after_overrunning_is_refused_not_withheld(
) {
    // Re-review #3, finding 4: the `Err` arm must preserve a
    // provider-authored `BudgetExceeded("wall")`. The provider spent its
    // grant on pre-effect work and then checked the ceiling -- the exact
    // shape the docs recommend -- so the refusal seals `Refused` and the
    // idempotent retry is a fresh call, not a replayed withheld answer.
    let budget = Budget {
        max_wall_ms: 50,
        ..Budget::default()
    };
    let agent = Agent::with_secret([0x77; 32]);
    // ADR-0022: mint after enabling the mode.
    agent.use_wall_clock(true);
    agent.enable_receipts(true);
    let invocations = Arc::new(AtomicUsize::new(0));
    let effects = Arc::new(AtomicUsize::new(0));
    let provider = agent
        .register(Box::new(SlowRefuseOnceThenWrite {
            invocations: Arc::clone(&invocations),
            effects: Arc::clone(&effects),
        }))
        .unwrap();
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["write"]).with_budget(budget))
        .unwrap();
    let lane = agent.create_lane("b", Budget::default()).unwrap();
    let key = "one-slow-write";
    let first = agent
        .call_idempotent(lane, &cap, "write", vec![], key)
        .unwrap();
    agent.run();
    let error = first.value().expect_err("the pre-effect wall refusal");
    assert!(
        matches!(error, Error::BudgetExceeded("wall")),
        "the provider-authored wall refusal is preserved, not rewritten to withheld: {error}"
    );
    assert_eq!(
        effects.load(Ordering::SeqCst),
        0,
        "no effect landed on the refused call"
    );
    assert_eq!(
        wall_dimensions(&agent),
        vec!["wall".to_string()],
        "the dimension survives to the event tape"
    );
    assert_eq!(agent.metrics().budget_exhaustions, 1);
    let receipts = agent.receipts();
    assert_eq!(receipts.len(), 1, "one decision, one receipt");
    match &receipts[0].decision {
        Decision::Refused(_) => {}
        other => panic!("a pre-effect wall refusal was receipted as {other:?}"),
    }
    assert_eq!(
        agent.remaining_calls(&cap).unwrap(),
        9_999,
        "the refused call still spent its queue-time call charge"
    );
    let second = agent
        .call_idempotent(lane, &cap, "write", vec![], key)
        .unwrap();
    agent.run();
    assert_eq!(second.value(), Ok(Value::Int(1)));
    assert_eq!(
        effects.load(Ordering::SeqCst),
        1,
        "the retry applied the effect exactly once"
    );
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        2,
        "the retry was a fresh call, not a replayed withheld answer"
    );
    assert_eq!(
        agent.remaining_calls(&cap).unwrap(),
        9_998,
        "the retry spent a second queue-time call charge"
    );
}

#[test]
fn mutating_provider_that_blows_its_byte_grant_is_withheld_and_counted() {
    // Re-review #3, finding 3: the budget signal is not wall-only. A
    // mutating provider whose answer blows the byte ceiling is withheld
    // (round 31), but the exhaustion is still counted once, with the
    // `byte` dimension -- or the operator's budget dashboard reads zero
    // while calls are refused for a budget.
    let budget = Budget {
        max_bytes: 1_000,
        ..Budget::default()
    };
    let agent = Agent::with_secret([0x77; 32]);
    let provider = agent.register(Box::new(BigText)).unwrap();
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["slow"]).with_budget(budget))
        .unwrap();
    let lane = agent.create_lane("b", Budget::default()).unwrap();
    let (outcome, _) = do_call(&agent, lane, &cap);
    let error = outcome.expect_err("the 1 MiB answer ran under a 1,000-byte grant");
    assert_eq!(
        error.provider_code(),
        Some("provider/reply-withheld"),
        "the refusal is a withheld reply: {error}"
    );
    assert_eq!(
        wall_dimensions(&agent),
        vec!["byte".to_string()],
        "the byte exhaustion reaches the event tape"
    );
    assert_eq!(agent.metrics().budget_exhaustions, 1);
}

#[test]
fn wall_clock_optin_mutating_provider_that_panics_after_overrunning_is_withheld_and_counted() {
    // Re-review #3, finding 5: the panic arm is a third arm of the
    // backstop. A mutating provider that applied its effect, overran its
    // grant, and then panicked is withheld (the effect may have landed),
    // the wall exhaustion is counted once, and the idempotent retry
    // reuses the withheld outcome instead of running the write again.
    // The panic itself is still resumed after the batch, as before.
    let budget = Budget {
        max_wall_ms: 50,
        ..Budget::default()
    };
    let agent = Agent::with_secret([0x77; 32]);
    // ADR-0022: mint after enabling the mode.
    agent.use_wall_clock(true);
    agent.enable_receipts(true);
    let invocations = Arc::new(AtomicUsize::new(0));
    let effects = Arc::new(AtomicUsize::new(0));
    let provider = agent
        .register(Box::new(SlowPanic {
            invocations: Arc::clone(&invocations),
            effects: Arc::clone(&effects),
        }))
        .unwrap();
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["write"]).with_budget(budget))
        .unwrap();
    let lane = agent.create_lane("b", Budget::default()).unwrap();
    let key = "one-panicking-write";
    let first = agent
        .call_idempotent(lane, &cap, "write", vec![], key)
        .unwrap();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| agent.run()));
    assert!(unwound.is_err(), "the panic must reach the caller");
    let error = first.value().expect_err("the panicking call settles");
    assert_eq!(
        error.provider_code(),
        Some("provider/reply-withheld"),
        "the effect may have landed, so the refusal is a withheld reply: {error}"
    );
    assert_eq!(
        effects.load(Ordering::SeqCst),
        1,
        "the effect landed once before the panic"
    );
    assert_eq!(
        wall_dimensions(&agent),
        vec!["wall".to_string()],
        "the wall exhaustion is counted even though the provider panicked"
    );
    assert_eq!(agent.metrics().budget_exhaustions, 1);
    let receipts = agent.receipts();
    assert_eq!(receipts.len(), 1, "one decision, one receipt");
    match &receipts[0].decision {
        Decision::Admitted => {}
        other => panic!("a mutating wall overrun was receipted as {other:?}"),
    }
    // The idempotent retry reuses the withheld outcome: the write must
    // not run a second time.
    let second = agent
        .call_idempotent(lane, &cap, "write", vec![], key)
        .unwrap();
    agent.run();
    let replay_error = second.value().expect_err("the same withheld reply");
    assert_eq!(
        replay_error.provider_code(),
        Some("provider/reply-withheld"),
        "{replay_error}"
    );
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        1,
        "the idempotent retry re-executed the panicking provider"
    );
    assert_eq!(
        effects.load(Ordering::SeqCst),
        1,
        "the retry applied the effect a second time"
    );
}
