//! The observability schema: stable names, correlation ids, no authority.

use active_rpc::cap::CapAttrs;
use active_rpc::observability::{
    label, project, EVENT_NAMES, MAX_LABEL_BYTES, METRICS_SCHEMA, SCHEMA,
};
use active_rpc::value::{Arg, Call, Response, Value};
#[cfg(feature = "test-utils")]
use active_rpc::PeerIdentity;
use active_rpc::{Agent, Budget, CapId, ChannelId, Event, IdentityPolicy, LaneId, Provider};

struct Echo;

impl Provider for Echo {
    fn name(&self) -> &'static str {
        "echo"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, call: &Call) -> active_rpc::Result<Response> {
        let value = call
            .args
            .iter()
            .find_map(|arg| match arg {
                Arg::Value(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap_or(Value::Null);
        Ok(Response::Value(value))
    }
}

fn every_event(cap: CapId) -> Vec<Event> {
    // The enumerator lives beside the enum (`Event::all_variants` in
    // kernel.rs): the test projects every variant it lists, so a variant
    // missing from the list is a variant the guard cannot see. The old
    // hand-maintained fixture missed three (`CapRestoredUnderPreviousSealKey`,
    // `ReceiptsDisabled`, `ReceiptsEnabled`) while the size-equality guard
    // passed anyway (R2-PERSIST-05 rework).
    Event::all_variants(cap)
}

/// `project` in the library is the compile-time guard: it matches every
/// `Event` variant with no wildcard, so a new variant does not build until it
/// has a name and a projection. This test is the runtime half: it projects
/// every variant the enum lists — `event_enum_and_enumerator_agree` below
/// proves `Event::all_variants` lists exactly the enum's variants, so the
/// enumerator can no longer hide one — and asserts the projected names are
/// exactly the closed set, as SETS. The length comparison is a fast
/// pre-check only, never the guard: size equality passed vacuously twice,
/// at 33/33 (three variants projected but unlisted) and at 38/38 (a variant
/// added to the enum and to `project` alone), because the enumerator and
/// the closed set drifted together (R2-PERSIST-05 rework, rework 2 F2).
#[test]
fn every_event_name_is_documented_and_projected() {
    let cap = CapId([0xab; 16]);
    let events = every_event(cap);
    assert_eq!(
        events.len(),
        EVENT_NAMES.len(),
        "add the new variant to Event::all_variants and to EVENT_NAMES"
    );

    let mut seen = Vec::new();
    for (index, event) in events.iter().enumerate() {
        let trace = project(event, index as u64);
        assert_eq!(trace.sequence(), index as u64);
        // A variant with no arm falls through to "unknown": the exhaustive
        // match makes that unreachable today, but the tripwire costs
        // nothing and names the failure if it ever happens.
        assert_ne!(
            trace.event(),
            "unknown",
            "every variant must project to a schema name: {event:?}"
        );
        seen.push(trace.event());
        let json: serde_json::Value = serde_json::from_str(&trace.to_json()).expect("valid json");
        assert_eq!(json["schema"], SCHEMA);
        assert_eq!(json["event"], trace.event());
    }
    // The guard is the set comparison, not the length above: a duplicate
    // in EVENT_NAMES could otherwise mask a missing name at equal size.
    let mut sorted_names = EVENT_NAMES.to_vec();
    sorted_names.sort_unstable();
    sorted_names.dedup();
    assert_eq!(
        sorted_names.len(),
        EVENT_NAMES.len(),
        "EVENT_NAMES must not list a name twice"
    );
    let mut sorted_seen = seen.clone();
    sorted_seen.sort_unstable();
    let mut expected = EVENT_NAMES.to_vec();
    expected.sort_unstable();
    assert_eq!(sorted_seen, expected, "the projection covers the schema");

    let doc = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/spec/observability.md"),
    )
    .expect("observability doc")
    .replace("\r\n", "\n");
    assert!(doc.contains(SCHEMA));
    assert!(doc.contains(METRICS_SCHEMA));
    // The doc check parses the spec table into whole names (rework 2, F2):
    // `doc.contains` would match `cap.restored` inside
    // `cap.restored-under-previous-seal-key`, so a missing row could pass.
    let table_start = doc.find("## Event names").expect("the event table");
    let table = &doc[table_start..];
    let table_end = table[1..]
        .find("\n## ")
        .map(|i| i + 1)
        .unwrap_or(table.len());
    let mut table_names: Vec<&str> = Vec::new();
    for line in table[..table_end].lines() {
        let Some(row) = line.strip_prefix("| `") else {
            continue;
        };
        let Some(name) = row.split('`').next() else {
            continue;
        };
        table_names.push(name);
    }
    table_names.sort_unstable();
    let mut projected = seen.clone();
    projected.sort_unstable();
    assert_eq!(
        table_names, projected,
        "the spec table names exactly the projected events"
    );
}

/// The enum is the source of truth, not the enumerator: a variant added
/// to the enum and to `project` alone left the old guard passing (38==38,
/// sets equal) while the projection emitted an undocumented name — the same
/// 33/33 failure in a new shape (R2-PERSIST-05 rework 2, F2). This test
/// scans the enum itself and asserts the variant identifiers are exactly
/// the `Event::<Variant>` constructors `all_variants` lists.
#[test]
fn event_enum_and_enumerator_agree() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let kernel = std::fs::read_to_string(root.join("src/kernel.rs"))
        .expect("kernel.rs")
        .replace("\r\n", "\n");
    // Variant identifiers: lines with exactly four spaces of indent inside
    // `pub enum Event`, an uppercase identifier, then `{`, `(` or `,`.
    // Doc comments start with `/` and field lines are indented eight
    // spaces, so neither matches.
    let start = kernel.find("pub enum Event {").expect("the Event enum");
    let after = &kernel[start..];
    let end = after.find("\n}\n").expect("the enum close");
    let mut variants: Vec<&str> = Vec::new();
    for line in after[..end].lines() {
        let Some(rest) = line.strip_prefix("    ") else {
            continue;
        };
        let name = rest
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        if name.is_empty() || !name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
            continue;
        }
        let next = rest[name.len()..].trim_start().chars().next();
        if matches!(next, Some('{') | Some('(') | Some(',')) {
            variants.push(name);
        }
    }
    // Constructors in `all_variants`, bounded by the function and the
    // closing bracket: the body is only the `vec![...]` literal.
    let av = kernel.find("pub fn all_variants").expect("the enumerator");
    let av_after = &kernel[av..];
    let av_end = av_after
        .find("\n        ]\n")
        .expect("the enumerator close");
    let mut listed: Vec<&str> = Vec::new();
    let mut rest = &av_after[..av_end];
    while let Some(pos) = rest.find("Event::") {
        let after_ev = &rest[pos + "Event::".len()..];
        let name = after_ev
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        if !name.is_empty() {
            listed.push(name);
        }
        rest = after_ev;
    }
    variants.sort_unstable();
    listed.sort_unstable();
    assert_eq!(
        variants, listed,
        "the enum and its enumerator must list the same variants"
    );
}

#[test]
fn the_projection_carries_correlation_ids_and_never_raw_authority() {
    let cap = CapId([0xcd; 16]);
    let raw = cap.hex();
    for event in every_event(cap) {
        let trace = project(&event, 1);
        let json = trace.to_json();
        assert!(!json.contains(&raw), "raw capability id leaked: {json}");
        if let Some(correlation) = trace.cap_correlation() {
            assert_eq!(correlation.len(), 16);
            assert!(json.contains(correlation));
        }
    }
}

#[cfg(feature = "test-utils")]
#[test]
fn a_kernel_trace_has_monotonic_sequences_and_no_raw_ids() {
    let agent = Agent::with_secret([0x61; 32]);
    let provider = agent.register(Box::new(Echo)).expect("register provider");
    let alice = IdentityPolicy::default()
        .admit(
            Some(&PeerIdentity::from_certificate_for_test(
                b"observability-peer",
            )),
            true,
        )
        .expect("admitted");
    let first = agent
        .mint(provider, 0, CapAttrs::new(&["echo"]))
        .expect("cap one");
    let second = agent
        .mint(provider, 0, CapAttrs::new(&["echo"]))
        .expect("cap two");
    agent.introduce_to(&first, &alice).expect("introduce");
    let lane = agent.create_lane("main", Budget::default()).expect("lane");

    let promise = agent
        .call_as(
            Some(alice.identity()),
            lane,
            &first,
            "echo",
            vec![Arg::value(Value::text("not-in-telemetry"))],
        )
        .expect("call");
    agent.run();
    assert_eq!(
        promise.value().expect("value"),
        Value::text("not-in-telemetry")
    );

    // A refusal is an event too.
    let _ = agent.call(lane, &second, "missing-method", Vec::new());
    agent.revoke(&second).expect("revoke");

    let trace = agent.trace();
    assert!(!trace.is_empty());
    for pair in trace.windows(2) {
        assert_eq!(pair[1].sequence(), pair[0].sequence() + 1, "contiguous");
    }
    let total = agent.total_events();
    let last = trace.last().expect("events").sequence();
    assert_eq!(last + 1, total);

    let json = agent.trace_json();
    for cap in [first.id(), second.id()] {
        assert!(!json.contains(&cap.hex()), "raw capability id in trace");
    }
    assert!(!json.contains("not-in-telemetry"), "arguments stay out");
    assert!(json.contains("\"event\":\"call.refused\""));
    assert!(json.contains("\"event\":\"cap.introduced\""));
    assert!(json.contains(&first.id().correlation_id()));

    let parsed: serde_json::Value = serde_json::from_str(&json).expect("json array");
    assert!(parsed.as_array().expect("array").len() == trace.len());
}

#[test]
fn metrics_json_matches_the_kernel_counters() {
    let agent = Agent::with_secret([0x62; 32]);
    let provider = agent.register(Box::new(Echo)).expect("register provider");
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["echo"]))
        .expect("cap");
    let lane = agent.create_lane("main", Budget::default()).expect("lane");
    agent
        .call(lane, &cap, "echo", vec![Arg::value(Value::Int(1))])
        .expect("call");
    agent.run();
    let _ = agent.call(lane, &cap, "not-granted", Vec::new());

    let json: serde_json::Value =
        serde_json::from_str(&agent.metrics_json()).expect("metrics json");
    assert_eq!(json["schema"], METRICS_SCHEMA);
    let metrics = agent.metrics();
    let counters = &json["counters"];
    assert_eq!(counters["calls_queued"], metrics.calls_queued);
    assert_eq!(counters["calls_refused"], metrics.calls_refused);
    assert_eq!(counters["round_trips"], metrics.round_trips);
    assert_eq!(json["gauges"]["lanes"], agent.lane_count());
    assert_eq!(json["gauges"]["promises"], agent.promise_count());
    assert_eq!(json["gauges"]["jobs"], agent.job_count());
}

#[cfg(feature = "test-utils")]
#[test]
fn identity_refusals_are_counted_and_visible() {
    let agent = Agent::with_secret([0x63; 32]);
    let provider = agent.register(Box::new(Echo)).expect("register provider");
    let alice = IdentityPolicy::default()
        .admit(
            Some(&PeerIdentity::from_certificate_for_test(
                b"alice-observability",
            )),
            true,
        )
        .expect("admitted");
    let cap = agent
        .mint_bound(&alice, provider, 0, CapAttrs::new(&["echo"]))
        .expect("cap");
    let lane = agent.create_lane("main", Budget::default()).expect("lane");
    let _ = agent.call(lane, &cap, "echo", Vec::new());

    let json: serde_json::Value =
        serde_json::from_str(&agent.metrics_json()).expect("metrics json");
    assert_eq!(json["counters"]["identity_refusals"], 1);
    assert!(agent
        .trace()
        .iter()
        .any(|event| { event.event() == "call.refused" && event.code() == Some("rpc/identity") }));
}

#[test]
fn sequences_stay_monotonic_across_a_tape_wrap() {
    let agent = Agent::with_secret([0x64; 32]);
    let provider = agent.register(Box::new(Echo)).expect("register provider");
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["echo"]))
        .expect("cap");
    let cap_id = cap.id();

    // Retain/release pairs are cheap, deterministic events.
    for _ in 0..(active_rpc::kernel::MAX_EVENTS / 2 + 32) {
        let clone = cap.clone();
        drop(clone);
    }
    let total = agent.total_events();
    assert!(total > active_rpc::kernel::MAX_EVENTS as u64);
    let trace = agent.trace();
    assert_eq!(trace.len(), active_rpc::kernel::MAX_EVENTS);
    assert_eq!(trace[0].sequence(), total - trace.len() as u64);
    assert_eq!(
        trace.last().expect("last").sequence() + 1,
        total,
        "paging continues where the tape begins"
    );
    assert_eq!(
        trace[0].cap_correlation(),
        Some(cap_id.correlation_id().as_str())
    );
}

#[test]
fn loopback_policy_and_identity_kind_stay_out_of_trace_records() {
    // Identity admission is a transport decision; it does not manufacture kernel
    // events on its own. The kernel records only the binding (`cap.introduced`).
    let admitted = IdentityPolicy::default()
        .admit(None, true)
        .expect("loopback admitted");
    assert_eq!(
        admitted.identity().kind(),
        active_rpc::IdentityKind::Loopback
    );
    let agent = Agent::with_secret([0x65; 32]);
    assert!(agent.trace().is_empty());
}

/// Counters must agree with the tape they summarize.
///
/// The old test compared `metrics_json` with `agent.metrics()` — the same source
/// twice — so a counter that was never exported, or an event that was never
/// counted, passed. This one reconstructs each counter from the events.
#[test]
fn counters_agree_with_the_tape() {
    let agent = Agent::with_secret([0x5c; 32]);
    let provider = agent.register(Box::new(Echo)).expect("register provider");
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["echo"]))
        .expect("mint");
    let lane = agent
        .create_lane("counters", Budget::default())
        .expect("lane");
    for _ in 0..3 {
        let promise = agent.call(lane, &cap, "echo", Vec::new()).expect("call");
        agent.run();
        promise.value().expect("value");
    }
    // A refusal the kernel records: a method the capability never granted.
    let _ = agent.call(lane, &cap, "mutate", Vec::new());
    agent.revoke(&cap).expect("revoke");

    let metrics = agent.metrics();
    let events: Vec<String> = agent
        .events()
        .iter()
        .map(|event| project(event, 0).event().to_string())
        .collect();
    let count = |name: &str| events.iter().filter(|seen| *seen == name).count() as u64;

    assert_eq!(metrics.calls_queued, count("call.queued"), "queued");
    assert_eq!(metrics.calls_refused, count("call.refused"), "refused");
    assert_eq!(metrics.revocations, count("cap.revoked"), "revoked");
    assert_eq!(
        metrics.promises_resolved,
        count("promise.resolved"),
        "resolved"
    );
    assert_eq!(metrics.round_trips, count("batch.dispatched"), "batches");
    assert_eq!(
        metrics.events_total,
        events.len() as u64 + metrics.events_evicted,
        "every event is either retained or evicted"
    );
    assert_eq!(
        metrics.events_retained,
        events.len() as u64,
        "the gauge is the tape length"
    );
}

/// `MAX_LABEL_BYTES` is the bound a collector sizes its buffer against, so the
/// ellipsis has to fit inside it: a 200-character label used to escape with 128
/// bytes of text plus a three-byte ellipsis.
#[test]
fn a_label_never_exceeds_its_declared_ceiling() {
    for text in [
        "a".repeat(200),
        "b".repeat(MAX_LABEL_BYTES - 1),
        "c".repeat(MAX_LABEL_BYTES),
        "d".repeat(MAX_LABEL_BYTES + 1),
        "e\n".repeat(200),
        format!("{}\u{0}", "f".repeat(200)),
        "é".repeat(200),
        "🎉".repeat(100),
    ] {
        let label = label(&text);
        assert!(
            label.len() <= MAX_LABEL_BYTES,
            "label of {} bytes produced {} bytes: {label:?}",
            text.len(),
            label.len()
        );
        assert!(
            !label.chars().any(char::is_control),
            "a label carries a control character: {label:?}"
        );
    }
    // A short label is unchanged, and a truncated one says so.
    assert_eq!(label("rpc/budget-exceeded"), "rpc/budget-exceeded");
    assert!(label(&"x".repeat(1_000)).ends_with('…'));
}

/// The label rule covers invisible and reordering characters, not only
/// control characters (round 38, F8).
#[test]
fn a_label_escapes_invisible_and_reordering_characters() {
    let label = active_rpc::observability::label("a\u{2028}b\u{202e}c");
    for hostile in ['\u{2028}', '\u{202e}'] {
        assert!(!label.contains(hostile), "raw {hostile:?} in {label:?}");
    }
}

/// `label` escapes every character the crate's invisibility rule flags, not only
/// the ones `escape_debug` happens to handle: a braille blank or a Hangul filler
/// is invisible in a terminal too (R-15 round 3, #2).
#[test]
fn a_label_escapes_every_invisible_character() {
    for raw in ["\u{2800}", "\u{115f}", "\u{ffa0}", "\u{202e}"] {
        let text = format!("a{raw}b");
        let escaped = active_rpc::observability::label(&text);
        assert!(!escaped.contains(raw), "{raw:?} survived as {escaped:?}");
        assert!(
            escaped.contains("\\u{"),
            "the escape is explicit: {escaped:?}"
        );
        assert!(
            escaped.starts_with('a'),
            "the visible text stays: {escaped:?}"
        );
    }
    // A plain ASCII label is unchanged, which is the fast path.
    assert_eq!(
        active_rpc::observability::label("rpc/revoked"),
        "rpc/revoked"
    );
}

/// RPC-46 (W2 probe shape): one successful call and one refused call through
/// the kernel. The trace must name the method on every call-lifecycle event —
/// `call.queued`, `call.refused` and `job.completed` — and the charged
/// argument bytes on the queued one, so incident response can tell from
/// telemetry *which* tool was called or refused. The queued and completed
/// labels must agree byte-for-byte, or a collector cannot join them.
#[test]
fn a_trace_names_the_method_on_queued_refused_and_completed() {
    let agent = Agent::with_secret([0x70; 32]);
    let provider = agent.register(Box::new(Echo)).expect("register provider");
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["echo"]))
        .expect("cap");
    let lane = agent.create_lane("rpc46", Budget::default()).expect("lane");
    let promise = agent
        .call(lane, &cap, "echo", vec![Arg::value(Value::text("hi"))])
        .expect("call");
    agent.run();
    assert_eq!(promise.value().expect("value"), Value::text("hi"));
    let error = agent
        .call(lane, &cap, "nope", Vec::new())
        .expect_err("an ungranted method is refused");
    assert_eq!(error.code(), "rpc/method-not-granted");

    let json: serde_json::Value = serde_json::from_str(&agent.trace_json()).expect("json array");
    let events = json.as_array().expect("array");
    // Schema v2 is the fix: a v2 field under a v1 declaration would leave
    // consumers reading the old table.
    assert!(
        events.iter().all(|event| event["schema"] == SCHEMA),
        "every record declares the schema it carries: {}",
        agent.trace_json()
    );
    let queued = events
        .iter()
        .find(|event| event["event"] == "call.queued")
        .expect("a queued event");
    assert_eq!(queued["method"], "echo", "the queued call names its method");
    assert!(
        queued["args_bytes"].as_u64().unwrap_or(0) > 0,
        "the queued call names the bytes it was charged for: {queued}"
    );
    let refused = events
        .iter()
        .find(|event| event["event"] == "call.refused")
        .expect("a refused event");
    assert_eq!(
        refused["method"], "nope",
        "the refused call names the method that was refused: {refused}"
    );
    let completed = events
        .iter()
        .find(|event| event["event"] == "job.completed")
        .expect("a completed event");
    assert_eq!(
        completed["method"], "echo",
        "the completed job names the method that ran: {completed}"
    );
    assert_eq!(
        queued["method"], completed["method"],
        "queued and completed agree byte-for-byte so a collector can join them"
    );
}

/// RPC-46, decision 3: an over-long refused method is labelled, not omitted
/// and not refused — the same escaped-prefix-plus-digest rule the queued
/// event already uses, so two long names that share a prefix stay distinct
/// on the refused side too, and the raw name never reaches the trace.
#[test]
fn an_over_long_refused_method_is_labelled_not_omitted() {
    let agent = Agent::with_secret([0x71; 32]);
    let provider = agent.register(Box::new(Echo)).expect("register provider");
    let cap = agent
        .mint(provider, 0, CapAttrs::new(&["echo"]))
        .expect("cap");
    let lane = agent
        .create_lane("rpc46-long", Budget::default())
        .expect("lane");
    let long = "m".repeat(200);
    let error = agent
        .call(lane, &cap, &long, Vec::new())
        .expect_err("an over-long ungranted method is refused");
    assert_eq!(error.code(), "rpc/method-not-granted");
    let other = format!("{long}-other");
    let _ = agent.call(lane, &cap, &other, Vec::new());

    let trace = agent.trace_json();
    assert!(
        !trace.contains(&long),
        "the raw over-long name never reaches the trace"
    );
    let json: serde_json::Value = serde_json::from_str(&trace).expect("json array");
    let methods: Vec<&str> = json
        .as_array()
        .expect("array")
        .iter()
        .filter(|event| event["event"] == "call.refused")
        .filter_map(|event| event["method"].as_str())
        .collect();
    assert_eq!(
        methods.len(),
        2,
        "both refusals name their method: {methods:?}"
    );
    for method in &methods {
        assert!(
            method.contains('#'),
            "an over-long name carries the digest tail: {method}"
        );
        assert!(method.len() < long.len(), "the label is bounded: {method}");
    }
    assert_ne!(
        methods[0], methods[1],
        "two long names that share a prefix must not share a label: {methods:?}"
    );
}

/// RPC-46: the projection carries the method label verbatim and the charged
/// bytes, and omits the method exactly when the event has none.
#[test]
fn the_projection_carries_method_and_args_bytes() {
    let cap = CapId([0xab; 16]);
    let lane = LaneId(3);
    let queued = project(
        &Event::CallQueued {
            job: 9,
            lane,
            cap,
            method: "echo".to_string(),
            args_bytes: 4,
            caller: None,
        },
        0,
    );
    let json: serde_json::Value = serde_json::from_str(&queued.to_json()).expect("json");
    assert_eq!(json["method"], "echo");
    assert_eq!(json["args_bytes"], 4);
    assert_eq!(queued.method(), Some("echo"));
    assert_eq!(queued.args_bytes(), Some(4));

    let refused = project(
        &Event::CallRefused {
            lane,
            cap: Some(cap),
            code: "rpc/method-not-granted".to_string(),
            method: Some("nope".to_string()),
        },
        1,
    );
    let json: serde_json::Value = serde_json::from_str(&refused.to_json()).expect("json");
    assert_eq!(json["method"], "nope");
    assert!(
        json.get("args_bytes").is_none(),
        "a refused call was never charged"
    );

    let refused_without_call = project(
        &Event::CallRefused {
            lane,
            cap: None,
            code: "rpc/unknown-lane".to_string(),
            method: None,
        },
        2,
    );
    let json: serde_json::Value =
        serde_json::from_str(&refused_without_call.to_json()).expect("json");
    assert!(json.get("method").is_none(), "no call, no method: {json}");

    let completed = project(
        &Event::JobCompleted {
            job: 9,
            lane,
            method: "echo".to_string(),
        },
        3,
    );
    let json: serde_json::Value = serde_json::from_str(&completed.to_json()).expect("json");
    assert_eq!(json["method"], "echo");
    assert!(
        json.get("args_bytes").is_none(),
        "the bytes live on the queued record"
    );
}

/// RPC-46, decision 2: a refusal that names no call names no method. The
/// field is optional precisely so a send/recv refusal does not invent one.
#[test]
fn a_refusal_with_no_call_carries_no_method() {
    let agent = Agent::with_secret([0x72; 32]);
    let provider = agent.register(Box::new(Echo)).expect("register provider");
    let _cap = agent
        .mint(provider, 0, CapAttrs::new(&["echo"]))
        .expect("cap");
    let lane = agent
        .create_lane("rpc46-nomethod", Budget::default())
        .expect("lane");
    let _ = agent
        .recv(lane, ChannelId(999))
        .expect_err("no such subscription");

    let json: serde_json::Value = serde_json::from_str(&agent.trace_json()).expect("json array");
    let refused = json
        .as_array()
        .expect("array")
        .iter()
        .find(|event| event["event"] == "call.refused")
        .expect("a refused event");
    assert!(
        refused.get("method").is_none(),
        "a refusal that names no call names no method: {refused}"
    );
}

/// A credential-shaped fixture built from parts (RPC-48): literal
/// credential-shaped strings are redacted in transit by the harness, so a
/// test fixture that must reach the machine intact is assembled here from a
/// short prefix and a repeated character — the shape is what the scrubber
/// matches, not any particular value.
fn fixture_token(prefix: &str, ch: char, len: usize) -> String {
    format!("{prefix}{}", ch.to_string().repeat(len))
}

/// RPC-48(b): `tool.refused`'s detail used to carry the refusal reason
/// verbatim, so the first future producer that embeds a value turns
/// telemetry into a credential leak. `label()` scrubs secret-looking
/// shapes, so a `ToolRefused` reason carrying one never reaches the trace:
/// the secret value appears nowhere in the projected JSON, and the marker
/// `[redacted]` stands where it was.
#[test]
fn a_tool_refused_reason_never_carries_a_secret_into_the_trace() {
    let cap = CapId([0xcd; 16]);
    // (reason, the secret value that must not survive the projection)
    let cases: Vec<(String, String)> = vec![
        (
            format!(
                "tool not allowed: api_key={}",
                fixture_token("sk-", 'a', 20)
            ),
            fixture_token("sk-", 'a', 20),
        ),
        (
            format!("refused: Bearer {}", "e".repeat(24)),
            "e".repeat(24),
        ),
        (
            format!("refused: {}", fixture_token("ghp_", 'b', 36)),
            fixture_token("ghp_", 'b', 36),
        ),
        (
            format!("refused: {}", fixture_token("AKIA", 'C', 16)),
            fixture_token("AKIA", 'C', 16),
        ),
        (
            "refused: password=hunter2-secret-value".to_string(),
            "hunter2-secret-value".to_string(),
        ),
        (
            "refused: -----BEGIN RSA PRIVATE KEY----- MIIEowIBAAKCAQEA".to_string(),
            "MIIEowIBAAKCAQEA".to_string(),
        ),
        (
            "refused: https://deploy:s3cret-value@example.invalid/hook".to_string(),
            "s3cret-value".to_string(),
        ),
    ];
    for (reason, secret) in &cases {
        let trace = project(
            &Event::ToolRefused {
                cap,
                reason: reason.to_string(),
            },
            1,
        );
        let json = trace.to_json();
        assert_eq!(trace.event(), "tool.refused");
        assert!(
            !json.contains(secret.as_str()),
            "a secret value reached the trace from {reason:?}: {json}"
        );
        assert!(
            json.contains("[redacted]"),
            "the secret was dropped, not marked, from {reason:?}: {json}"
        );
    }
}

/// RPC-48(b) false-positive check: the scrubber must redact secret-looking
/// shapes, not ordinary trace text. Method names, provider codes, budget
/// dimensions and plain prose — including the words `secret`, `token` and
/// `Bearer` on their own — pass through byte-identical. A possessive
/// (`secret's`) is prose, not a key, and a key that merely ends in a
/// credential word without a separator (`xpassword`) is not one either.
#[test]
fn label_keeps_legitimate_text_and_redacts_only_secret_shapes() {
    let legitimate: Vec<String> = vec![
        "tool not allowed".to_string(),
        "rpc/method-not-granted".to_string(),
        "rpc/budget-exceeded".to_string(),
        "wasm/limits".to_string(),
        "call".to_string(),
        "byte".to_string(),
        "echo".to_string(),
        "the secret was not the caller's to share".to_string(),
        "a token expired before the call ran".to_string(),
        format!("{} {} required", "Bearer", "token"),
        "invoke".to_string(),
        "secret's: abc".to_string(),
        "xpassword: \"hunter2\"".to_string(),
        "monkey=banana".to_string(),
    ];
    for text in legitimate {
        assert_eq!(
            label(&text),
            text,
            "legitimate text was rewritten: {text:?}"
        );
    }
    for (text, redacted) in [
        (
            format!("api_key={}", fixture_token("sk-", 'a', 20)),
            "api_key=[redacted]".to_string(),
        ),
        (
            format!("Bearer {}", "e".repeat(24)),
            "Bearer [redacted]".to_string(),
        ),
        (
            "token: abcdefghijklmnop".to_string(),
            "token: [redacted]".to_string(),
        ),
        (
            "\"password\": \"hunter2\"".to_string(),
            "\"password\": \"[redacted]\"".to_string(),
        ),
        (
            "password = \"hunter2\"".to_string(),
            "password = \"[redacted]\"".to_string(),
        ),
    ] {
        assert_eq!(label(&text), redacted, "secret shape survived: {text:?}");
    }
}
