//! R2-R06-01: `evaluate` reports public `""` / `"***SECRET***"` text as
//! `Value::Secret` on secret-free modules.
//!
//! Reproduction probes, written fresh against HEAD d4b868d. The audit's
//! part (a) (pass the module hash in `extra` only when the slot holds
//! secrets) is already in place at this HEAD (R-16 round 17, F13), so a
//! freshly installed secret-free module already takes the fast path; the
//! live remainder is part (b): when the redacting path runs on a module
//! whose source names no secret node, `evaluate_for_caller` falls back to
//! placeholders `{"***SECRET***", ""}` and `mark_secret_texts` maps any
//! public empty string, marker literal, or marker-named table to Secret.
//! Two shapes still take the redacting path with no secret nodes in the
//! source: a slot whose secret was patched away (sticky install-time
//! redactor + sticky addresses), and a module whose only secret material
//! is a tainted blob (non-empty `extra`, empty redactor).

use active_infinity::interop::SECRET_MARKER;
use active_infinity::{InfinityModule, Inode};
use active_rpc::cap::CapAttrs;
use active_rpc::domain::ModuleProvider;
use active_rpc::value::{Arg, Call, Response, Value};
use active_rpc::{Agent, Budget, CapHandle, LaneId};

fn install(module: InfinityModule, methods: &[&str], redact: bool) -> (Agent, CapHandle, LaneId) {
    let mut provider = ModuleProvider::new();
    let object = provider.install(module).expect("install");
    let agent = Agent::with_secret([0x71; 32]);
    let id = agent
        .register(Box::new(provider))
        .expect("register provider");
    let mut attrs = CapAttrs::new(methods);
    attrs.redact = redact;
    let cap = agent.mint(id, object, attrs).expect("cap");
    let lane = agent
        .create_lane("r2r0601", Budget::default())
        .expect("lane");
    (agent, cap, lane)
}

fn path(value: &str) -> Arg {
    Arg::Value(Value::path(value))
}

fn evaluate(agent: &Agent, cap: &CapHandle, lane: LaneId, path: &str) -> Value {
    let promise = agent
        .call(lane, cap, "evaluate", vec![self::path(path)])
        .expect("queued");
    agent.run();
    promise.value().expect("evaluate")
}

fn evaluate_root(agent: &Agent, cap: &CapHandle, lane: LaneId) -> Value {
    let promise = agent
        .call(lane, cap, "evaluate", Vec::new())
        .expect("queued");
    agent.run();
    promise.value().expect("evaluate")
}

/// Guard (R-16 round 17, F13): a freshly installed secret-free module
/// already takes the fast path, so public empty text stays text.
#[test]
fn fresh_secret_free_empty_string_is_text() {
    let mut module = InfinityModule::new();
    let empty = module.push(Inode::Str(String::new()));
    let name = module.push(Inode::Str("plain".to_string()));
    let app = module.push(Inode::Table {
        fields: vec![("empty".to_string(), empty), ("name".to_string(), name)],
    });
    let root = module.push(Inode::Table {
        fields: vec![("app".to_string(), app)],
    });
    module.set_root(Some(root));

    let (agent, cap, lane) = install(module, &["evaluate"], false);
    assert_eq!(
        evaluate(&agent, &cap, lane, "app.empty"),
        Value::Text(String::new()),
        "a public empty string on a secret-free module"
    );
    let Value::Map(fields) = evaluate_root(&agent, &cap, lane) else {
        panic!("a table at the root");
    };
    let Value::Map(app) = fields.get("app").expect("app") else {
        panic!("a table at app");
    };
    assert_eq!(
        app.get("empty"),
        Some(&Value::Text(String::new())),
        "{app:?}"
    );
    assert_eq!(
        app.get("name"),
        Some(&Value::Text("plain".to_string())),
        "{app:?}"
    );
}

/// Guard: a public literal spelling the marker stays data on a
/// secret-free module. (A table with a field literally named after the
/// marker is covered at provider level below: the kernel egress gate
/// refuses any map key containing the marker by design (round 22, #5),
/// so that shape cannot be observed through the agent path at all.)
#[test]
fn fresh_secret_free_marker_literal_is_text() {
    let mut module = InfinityModule::new();
    let marker = module.push(Inode::Str(SECRET_MARKER.to_string()));
    let app = module.push(Inode::Table {
        fields: vec![("marker".to_string(), marker)],
    });
    let root = module.push(Inode::Table {
        fields: vec![("app".to_string(), app)],
    });
    module.set_root(Some(root));

    let (agent, cap, lane) = install(module, &["evaluate"], false);
    assert_eq!(
        evaluate(&agent, &cap, lane, "app.marker"),
        Value::Text(SECRET_MARKER.to_string()),
        "a public literal spelling the marker"
    );
}

/// REPRO (sticky slot): patching away the only secret node leaves a
/// secret-free module, but the sticky install-time redactor and sticky
/// addresses force the redacting path, whose empty-placeholder fallback
/// then reports the public empty string as `Secret`.
#[test]
fn patched_away_secret_empty_string_is_text() {
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret("*".into()));
    let public = module.push(Inode::Str(String::new()));
    let app = module.push(Inode::Table {
        fields: vec![("s".to_string(), secret), ("public".to_string(), public)],
    });
    let root = module.push(Inode::Table {
        fields: vec![("app".to_string(), app)],
    });
    module.set_root(Some(root));

    let (agent, cap, lane) = install(module, &["patch", "evaluate"], true);
    let promise = agent
        .call(
            lane,
            &cap,
            "patch",
            vec![path("app.s"), Arg::Value(Value::Int(0))],
        )
        .expect("queued");
    agent.run();
    promise.value().expect("patch");

    assert_eq!(
        evaluate(&agent, &cap, lane, "app.public"),
        Value::Text(String::new()),
        "the module holds no secret after the patch"
    );
}

/// REPRO (sticky slot): same shape, but the public text spells the marker.
#[test]
fn patched_away_secret_marker_literal_is_text() {
    const SECRET: &str = "r06-01-canary-9c2e";
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SECRET.into()));
    let marker = module.push(Inode::Str(SECRET_MARKER.to_string()));
    let app = module.push(Inode::Table {
        fields: vec![("s".to_string(), secret), ("marker".to_string(), marker)],
    });
    let root = module.push(Inode::Table {
        fields: vec![("app".to_string(), app)],
    });
    module.set_root(Some(root));

    let (agent, cap, lane) = install(module, &["patch", "evaluate"], true);
    let promise = agent
        .call(
            lane,
            &cap,
            "patch",
            vec![path("app.s"), Arg::Value(Value::Int(0))],
        )
        .expect("queued");
    agent.run();
    promise.value().expect("patch");

    assert_eq!(
        evaluate(&agent, &cap, lane, "app.marker"),
        Value::Text(SECRET_MARKER.to_string()),
        "the module holds no secret after the patch"
    );
}

/// REPRO (tainted blob only): no secret node exists, so the redactor is
/// empty, but the blob hash in `extra` forces the redacting path and the
/// empty-placeholder fallback reports public text as `Secret`.
#[test]
fn blob_only_module_public_text_is_text() {
    let mut module = InfinityModule::new();
    let blob = module.push(Inode::Blob {
        hash: [0x5a; 32],
        size: 32,
        tainted: true,
        media_type: "application/octet-stream".to_string(),
        payload: None,
    });
    let empty = module.push(Inode::Str(String::new()));
    let marker = module.push(Inode::Str(SECRET_MARKER.to_string()));
    let app = module.push(Inode::Table {
        fields: vec![
            ("blob".to_string(), blob),
            ("empty".to_string(), empty),
            ("marker".to_string(), marker),
        ],
    });
    let root = module.push(Inode::Table {
        fields: vec![("app".to_string(), app)],
    });
    module.set_root(Some(root));

    let (agent, cap, lane) = install(module, &["evaluate"], false);
    assert_eq!(
        evaluate(&agent, &cap, lane, "app.empty"),
        Value::Text(String::new()),
        "a tainted blob is not a secret string node"
    );
    assert_eq!(
        evaluate(&agent, &cap, lane, "app.marker"),
        Value::Text(SECRET_MARKER.to_string()),
        "a tainted blob is not a secret string node"
    );
}

/// M2-pinned guard (round 10, #5; round 15, #6): when a REAL secret node
/// redacts to `""` (secret `"*"`), `""` is a genuine placeholder and the
/// public empty string still collapses to `Secret`. The fix must not
/// change this: the ambiguity is inherent while the secret node exists.
#[test]
fn real_secret_redacting_to_empty_still_secret() {
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret("*".into()));
    let public = module.push(Inode::Str(String::new()));
    let root = module.push(Inode::Table {
        fields: vec![
            ("secret".to_string(), secret),
            ("public".to_string(), public),
        ],
    });
    module.set_root(Some(root));

    let (agent, cap, lane) = install(module, &["evaluate"], true);
    for name in ["secret", "public"] {
        assert!(
            matches!(evaluate(&agent, &cap, lane, name), Value::Secret),
            "{name} must collapse while the secret node exists"
        );
    }
}

/// Round-27 guard: after the patch, a plaintext copy of the removed
/// install-time secret must still never be served (the redactor itself
/// rewrites it to the marker), while the public empty string is text.
#[test]
fn patched_away_secret_copy_stays_hidden_but_empty_is_text() {
    const SECRET: &str = "r06-01-copy-canary-41bd";
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SECRET.into()));
    let copy = module.push(Inode::Str(format!("copy-{SECRET}")));
    let public = module.push(Inode::Str(String::new()));
    let app = module.push(Inode::Table {
        fields: vec![
            ("s".to_string(), secret),
            ("c".to_string(), copy),
            ("public".to_string(), public),
        ],
    });
    let root = module.push(Inode::Table {
        fields: vec![("app".to_string(), app)],
    });
    module.set_root(Some(root));

    let (agent, cap, lane) = install(module, &["patch", "evaluate"], true);
    let promise = agent
        .call(
            lane,
            &cap,
            "patch",
            vec![path("app.s"), Arg::Value(Value::Int(0))],
        )
        .expect("queued");
    agent.run();
    promise.value().expect("patch");

    match evaluate(&agent, &cap, lane, "app.c") {
        Value::Text(text) => assert!(!text.contains(SECRET), "a plaintext copy leaked: {text:?}"),
        Value::Secret => {}
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(
        evaluate(&agent, &cap, lane, "app.public"),
        Value::Text(String::new()),
        "the module holds no secret after the patch"
    );
}

/// REPRO (provider level, tainted blob only): a table with a field
/// literally named after the marker must not collapse to `Secret` when
/// the module holds no secret node. This runs against the provider
/// directly, bypassing the kernel egress gate, which refuses marker keys
/// by design (round 22, #5) and would otherwise hide the provider's
/// answer, and evaluates the marker-named table as a path cone, so the
/// tainted blob itself (which the evaluator cannot evaluate) stays out
/// of the evaluated value. Pre-fix the fallback placeholders collapsed
/// the whole table.
#[test]
fn blob_only_module_marker_named_field_is_not_secret_at_provider_level() {
    let mut module = InfinityModule::new();
    let blob = module.push(Inode::Blob {
        hash: [0x5a; 32],
        size: 32,
        tainted: true,
        media_type: "application/octet-stream".to_string(),
        payload: None,
    });
    let value = module.push(Inode::Str("v".to_string()));
    let app = module.push(Inode::Table {
        fields: vec![("blob".to_string(), blob)],
    });
    let public = module.push(Inode::Table {
        fields: vec![(SECRET_MARKER.to_string(), value)],
    });
    let root = module.push(Inode::Table {
        fields: vec![("app".to_string(), app), ("public".to_string(), public)],
    });
    module.set_root(Some(root));

    let mut provider = ModuleProvider::new();
    let object = provider.install(module).expect("install");
    let mut call = Call::new("evaluate", vec![Arg::Value(Value::path("public"))]);
    call.budget = Budget::default();
    let response =
        active_rpc::kernel::Provider::invoke(&mut provider, object, &call).expect("evaluate");
    let Response::Value(Value::Map(fields)) = response else {
        panic!("a table at public: {response:?}");
    };
    assert_eq!(
        fields.get(SECRET_MARKER),
        Some(&Value::Text("v".to_string())),
        "a marker-named field must not collapse the table: {fields:?}"
    );
}
