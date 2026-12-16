//! Frozen Item 7 Gate 0 view corpus and P1-P4 round-trip properties.

use std::path::PathBuf;

const FROZEN_ELIGIBLE: &[(&str, Option<&str>, &str, bool)] = &[
    (
        "0013-profile-inline",
        None,
        "9e84e57e0d8be4863d92f8623dc7f0b627c59406a6a364ee7122417c107fda0b",
        true,
    ),
    (
        "0016-enum-descriptions",
        None,
        "2481dfed0cdc655834607ee1590a1e3ecec72b18c7dca8326b035eb66f7c3b8f",
        true,
    ),
    (
        "0017-blob-identity",
        None,
        "cf1d3c307a521d49bfe24c978f283ec3bc90f68d278fb42fa72d4a2a26a8763c",
        false,
    ),
    (
        "0019-mode-data",
        None,
        "efef461effa39aa572f6baaf146bba792b325a8b817f71a8e267dd04b49ca7cd",
        false,
    ),
    (
        "0029-dotted-cross-table",
        None,
        "83789842d97dc3bb1cbe8a5ef94ca3d30808522828868f954b86ee71cd648ef0",
        true,
    ),
    (
        "0039-envelope-v2",
        None,
        "f2af9a65b2dec39157fb88c32e62ea8b0e49e84b0d7254aca1144836e1256a66",
        true,
    ),
    (
        "0041-schema-check-pass",
        None,
        "5b474975e2be3bf2fffe51ec495aab8fe2eca1905d5bb7e7c2a81e8d1b4cf9c7",
        true,
    ),
    (
        "0043-duplicate-header-merge",
        None,
        "2abd55808c153fc0ea6994cd05486eb49ce7f17043d4ade5e1ed8fcf900362b5",
        true,
    ),
    (
        "0045-profile-override-local",
        None,
        "5bb9bec16e78de845bf44e7e59e83a2f1e69915851553ba297cbe8d6992ba6ef",
        true,
    ),
    (
        "0046-profile-table-union",
        None,
        "78bb2179fc46b2dbcee54626bb800ddb33a23e869745f9c7ea4c07c6d307e127",
        true,
    ),
    (
        "0050-oneof-string-branch",
        None,
        "42ec45ca5b4020aac4c60386431f838e19467565167cabe059bbdaf4f8d1d17b",
        true,
    ),
    (
        "0058-closed-table-evaluates",
        None,
        "38f0a1a8ee15a10fc18a9ab0b3d5140ebfa20c2184230869c95d75f92deea8b3",
        true,
    ),
    (
        "0065-bytes-per-second-rate",
        None,
        "231e6e75028f061608139707a91709d67e8fdd7e7b7aa589ce371b1cdeeb3bdd",
        true,
    ),
    (
        "0068-zero-duration-scaled-by-negative",
        None,
        "41a73581274561ff2555d2d7080912d27d479d8284d921f30da3a4719d59c718",
        true,
    ),
    (
        "0078-comprehension-expand",
        None,
        "618880ab87eaa8dc6d23faa81967cb8940ac631421d06b41543b9e6d73441a18",
        true,
    ),
    (
        "0079-table-add-merge",
        None,
        "23cdd5ee3d5b5a09ded75a1a562bb8878831314e5ee554d433e3ee64c3f46d30",
        true,
    ),
    (
        "0083-comprehension-inline-source",
        None,
        "45d3f361eb3eb678fe2a260581d8a11011f257b17b07afe0c3c0f04556c5b307",
        true,
    ),
    (
        "0084-comprehension-nested-expand",
        None,
        "6d3c23433f534dcc8835353fa3015edb657756d319ff0d005cd7333e93eafc21",
        true,
    ),
    (
        "0085-comprehension-binder-shadows-let",
        None,
        "2fa2ed5175df351232f0e6ca88bb4eaf4ba4d83bc9db176cb14b764e57170602",
        true,
    ),
    (
        "0087-table-add-overlap-agrees",
        None,
        "96f14f104731564b9794c6760d8177f7457405f8fdbf7caf1930a5fb77a449fe",
        true,
    ),
    (
        "0089-table-add-overlap-reversed",
        None,
        "17f959cd8fa3edafaa6ea51ce7038d40b295b6e4733e5ab430d86ab29ea04d36",
        true,
    ),
    (
        "0094-patch-set-valid",
        None,
        "532a7ecd01af824d39c772bddb04fd605c1a594e0aa8dc0a050cc4c1b8e9dcce",
        true,
    ),
    (
        "0095-envelope-patch-valid",
        None,
        "67bebc2d180d3b31bc471a4eab86a2f1feb9f6d87b366e70e74f6661323cd3b3",
        true,
    ),
    (
        "0096-composite-equality",
        None,
        "ab545cf9988321fdcc524bc06eb3d43a646213e75fd620335f32c369673caafb",
        true,
    ),
    (
        "0098-schema-arg-root-scope",
        None,
        "28bab47c1c168e0ce79b70e854618f2ca9a9612b3df47883c44bb5d5c5cdddfa",
        true,
    ),
    (
        "0139-row-value-unchanged",
        None,
        "daa2fb40db5ac6f7e0f2ee4314adcbb4d0944f237a53f5cb808014da79b6155b",
        true,
    ),
];

const FROZEN_EXCLUDED: &[(&str, &str)] = &[
    ("0001-service-happy", "scan:env+secret"),
    ("0002-norway", "kind:diagnosed"),
    ("0003-units-mismatch", "kind:refused"),
    ("0004-secret-redaction", "scan:secret"),
    ("0005-cycle", "kind:refused"),
    ("0006-budget-depth", "kind:refused"),
    ("0007-schema-failure", "kind:refused"),
    ("0008-include", "pins"),
    ("0009-env-fallback", "scan:env"),
    ("0010-closed-table", "kind:refused"),
    ("0011-profile", "pins"),
    ("0012-integer-min", "kind:refused"),
    ("0014-requires-triggered", "kind:refused"),
    ("0015-unknown-format", "kind:refused"),
    ("0018-blob-tainted", "scan:secret"),
    ("0020-mode-invalid", "kind:refused"),
    ("0021-capability-shape", "kind:refused"),
    ("0022-envelope-major", "kind:refused"),
    ("0023-capability-refused", "kind:refused"),
    ("0024-taint-mismatch", "kind:refused"),
    ("0025-min-reader-floor", "kind:refused"),
    ("0026-removed-in", "kind:refused"),
    ("0027-interchange-env-rebind", "kind:refused"),
    ("0028-include-portability", "kind:refused"),
    ("0030-same-line-statement", "kind:diagnosed"),
    ("0031-profile-metadata-rewrite", "kind:refused"),
    ("0032-diagnostic-truncation", "kind:diagnosed"),
    ("0033-lexer-error-truncation", "kind:refused"),
    ("0034-envelope-unrelated-secret", "scan:secret"),
    ("0035-envelope-missing-taint", "kind:refused"),
    ("0036-envelope-malformed-taint", "kind:refused"),
    ("0037-include-inline-pin", "pins"),
    ("0038-include-inline-pin-mismatch", "kind:refused"),
    ("0040-envelope-v2-no-receipt", "kind:refused"),
    ("0042-schema-check-fail", "kind:refused"),
    ("0047-include-merge-conflict", "kind:refused"),
    ("0048-include-merge-equal", "pins"),
    ("0044-duplicate-header-conflict", "kind:refused"),
    ("0049-requires-disabled-present", "kind:refused"),
    ("0051-oneof-reject-all", "kind:refused"),
    ("0052-oneof-default-fill", "kind:diagnosed"),
    ("0053-oneof-bad-default", "kind:refused"),
    ("0054-pure-env-refused", "kind:refused"),
    ("0055-pure-unpinned-include", "kind:refused"),
    ("0056-pure-profile-override", "kind:refused"),
    ("0057-pure-identity", "pure"),
    ("0059-bytes-bound", "kind:refused"),
    ("0060-duration-bound", "kind:refused"),
    ("0061-nested-requires-disabled", "kind:refused"),
    ("0062-negative-duration-subtraction", "kind:refused"),
    ("0063-cross-dimension-addition", "kind:refused"),
    ("0064-non-arithmetic-temperature", "kind:refused"),
    ("0066-scalar-over-zero-duration", "kind:refused"),
    ("0067-negation-below-absolute-zero", "kind:refused"),
    ("0069-below-absolute-zero-celsius", "kind:refused"),
    ("0070-envelope-attenuation-widening", "kind:refused"),
    (
        "0071-envelope-capabilities-missing-attenuation",
        "kind:refused",
    ),
    ("0072-envelope-profile-alias-disagrees", "kind:refused"),
    ("0073-envelope-authority-not-granted", "kind:refused"),
    ("0074-envelope-attenuation-material-by", "kind:refused"),
    ("0075-cone-static-array-trip", "kind:refused"),
    ("0076-cone-spares-secret-amplifier", "pins"),
    ("0077-cone-suppresses-undemanded-schema-trip", "pins"),
    ("0080-comprehension-non-static-source", "kind:refused"),
    ("0081-table-add-conflict", "kind:refused"),
    ("0082-comprehension-cyclic-source", "kind:refused"),
    ("0086-comprehension-two-link-cycle", "kind:refused"),
    ("0088-comprehension-secret-material", "scan:secret"),
    ("0090-comprehension-element-type-error", "kind:refused"),
    ("0091-profile-contract-blame", "kind:refused"),
    ("0092-envelope-v1-grant-downgrade", "kind:refused"),
    ("0093-patch-set-blocked", "kind:diagnosed"),
    ("0097-removed-in-present", "kind:refused"),
    ("0099-include-alias", "pins"),
    ("0100-include-equal-arrays", "pins"),
    ("0101-material-profile-selector", "kind:refused"),
    ("0102-v1-envelope-capabilities", "kind:refused"),
    ("0133-row-merge-two-open", "pins"),
    ("0134-row-close-forbids-extension", "kind:refused"),
    ("0135-row-open-include-closed-local", "kind:refused"),
    ("0136-row-closed-include-open-local", "pins"),
    ("0137-row-key-collision-equal-priority", "kind:refused"),
    ("0138-row-check-disagreement-anchor", "kind:refused"),
    ("0140-row-close-idempotent", "pins"),
    ("0175-comprehension-output-capped", "kind:refused"),
    ("0176-comprehension-recursion", "kind:refused"),
];

use active_core::secret::SecretProfile;
use active_core::{parse, Budget, BudgetProfileName, Engine, Module, Style, Value};
use active_view::{render_view, View, ViewMetadata, ViewOptions};

fn cases_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../SOLID/conformance/cases")
}

fn eval(source: &str, name: &str) -> (Module, Value, SecretProfile) {
    let module = parse(source, name).expect("parse");
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.budget = Budget::strict();
    let (value, diagnostics, seeds) = engine.evaluate_with_seeds(&module).expect("evaluate");
    assert!(diagnostics.is_empty(), "{name}: {diagnostics:?}");
    let profile = SecretProfile::for_engine(&module, &engine, &seeds);
    (module, value, profile)
}

fn metadata<'a>(module: &Module, profile: &'a SecretProfile) -> ViewMetadata<'a> {
    ViewMetadata {
        budget: Budget::strict(),
        capability: Some(BudgetProfileName::Strict),
        mode: module.mode,
        profile: active_core::secret::active_profile_name(module),
        schema_version: active_core::envelope::document_schema_version(module),
        tainted: false,
        secret_profile: profile,
    }
}

fn options() -> ViewOptions {
    ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    }
}

fn strip_payloads(value: &Value) -> Value {
    match value {
        Value::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload: _,
        } => Value::Blob {
            hash: *hash,
            size: *size,
            tainted: *tainted,
            media_type: media_type.clone(),
            payload: None,
        },
        Value::Array(items) => Value::Array(items.iter().map(strip_payloads).collect()),
        Value::Table(fields) => Value::Table(
            fields
                .iter()
                .map(|(key, value)| (key.clone(), strip_payloads(value)))
                .collect(),
        ),
        other => other.clone(),
    }
}

// The corpus excludes secret-bearing cases, so P3 needs only the payload
// strip (tainted-blob normalization belongs to the secret exceptions).

#[test]
fn view_property_corpus_eligibility_exclusions() {
    assert_eq!(FROZEN_ELIGIBLE.len(), 26);
    assert_eq!(FROZEN_EXCLUDED.len(), 86);
    let p2 = FROZEN_ELIGIBLE.iter().filter(|entry| entry.3).count();
    assert_eq!(p2, 24);
    let mut ids = std::collections::HashSet::new();
    for (id, _profile, hash, _p2) in FROZEN_ELIGIBLE {
        assert!(ids.insert(*id), "duplicate eligible id {id}");
        let path = cases_dir().join(format!("{id}.active"));
        let bytes = std::fs::read(&path).unwrap_or_else(|error| panic!("{id}: {error}"));
        let canonical = String::from_utf8_lossy(&bytes).replace("\r\n", "\n");
        let actual = active_core::provenance::sha256_hex(canonical.as_bytes());
        assert_eq!(&actual, hash, "source hash drift for {id}");
    }
    for (id, _reason) in FROZEN_EXCLUDED {
        assert!(!ids.contains(id), "excluded id also eligible: {id}");
    }
    assert!(FROZEN_ELIGIBLE
        .iter()
        .any(|entry| entry.0 == "0017-blob-identity" && !entry.3));
    assert!(FROZEN_ELIGIBLE
        .iter()
        .any(|entry| entry.0 == "0019-mode-data" && !entry.3));
}

#[test]
fn view_property_p1_roundtrip() {
    for (id, _profile, _hash, _p2) in FROZEN_ELIGIBLE {
        let path = cases_dir().join(format!("{id}.active"));
        let source = std::fs::read_to_string(&path).expect("case");
        let (module, value, profile) = eval(&source, id);
        let meta = metadata(&module, &profile);
        let human = render_view(&module, None, &meta, View::Human, &options()).expect("human");
        let reparsed = parse(
            std::str::from_utf8(&human.bytes).expect("utf8"),
            &format!("{id}-human"),
        )
        .expect("reparse human");
        let (_, round_tripped, _) = eval(
            std::str::from_utf8(&human.bytes).expect("utf8"),
            &format!("{id}-human-eval"),
        );
        assert_eq!(
            active_core::convert::value_to_json(&round_tripped),
            active_core::convert::value_to_json(&value),
            "P1 {id}"
        );
        assert!(reparsed.root.is_some() || value_kind_is_null(&value));
    }
    for (index, source) in generated_sources().into_iter().enumerate() {
        p1_assert(&format!("gen-p1-{index}"), &source);
    }
}

fn generated_sources() -> Vec<String> {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, RngSeed, TestRunner};
    let mut runner = TestRunner::new(Config {
        cases: 256,
        rng_seed: RngSeed::Fixed(0x5eed_5eed),
        ..Config::default()
    });
    let text = proptest::string::string_regex("[a-z]{1,8}").expect("regex");
    let value = prop_oneof![
        (0i64..1000).prop_map(|number| number.to_string()),
        text.prop_map(|text| format!("\"{text}\"")),
        any::<bool>().prop_map(|flag| flag.to_string()),
    ];
    let strategy = prop::collection::vec(value, 1..6);
    let sources = std::cell::RefCell::new(Vec::new());
    runner
        .run(&strategy, |values| {
            let mut source = String::new();
            for (index, value) in values.iter().enumerate() {
                source.push_str(&format!("k{index} = {value}\n"));
            }
            sources.borrow_mut().push(source);
            Ok(())
        })
        .expect("generated source");
    sources.into_inner()
}

fn p1_assert(id: &str, source: &str) {
    let (module, value, profile) = eval(source, id);
    let meta = metadata(&module, &profile);
    let human = render_view(&module, None, &meta, View::Human, &options()).expect("human");
    let (_, round_tripped, _) = eval(
        std::str::from_utf8(&human.bytes).expect("utf8"),
        &format!("{id}-human"),
    );
    assert_eq!(
        active_core::convert::value_to_json(&round_tripped),
        active_core::convert::value_to_json(&value),
        "P1 {id}"
    );
}

fn p2_assert(id: &str, source: &str) {
    let (module, value, profile) = eval(source, id);
    let meta = metadata(&module, &profile);
    let agent = render_view(&module, Some(&value), &meta, View::Agent, &options()).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("agent json");
    let (imported, diagnostics) = active_core::convert::json_value_to_active(&json["value"]);
    assert!(diagnostics.is_empty(), "P2 import {id}: {diagnostics:?}");
    let imported_module = parse(&imported, &format!("{id}-import")).expect("import parses");
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.budget = Budget::strict();
    let (round_tripped, diagnostics, _) = engine
        .evaluate_with_seeds(&imported_module)
        .expect("import evaluates");
    assert!(
        !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == active_core::Severity::Error),
        "P2 {id}: {diagnostics:?}"
    );
    assert_eq!(
        active_core::convert::value_to_json(&round_tripped),
        active_core::convert::value_to_json(&value),
        "P2 {id}"
    );
}

fn p3_assert(id: &str, source: &str) {
    let (module, value, profile) = eval(source, id);
    let meta = metadata(&module, &profile);
    let machine =
        render_view(&module, Some(&value), &meta, View::Machine, &options()).expect("machine");
    let decoded = active_rpc::document::value_from_canonical_bytes(&machine.bytes).expect("decode");
    let Value::Table(root) = decoded else {
        panic!("machine root");
    };
    let Some(image_value) = root.get("value") else {
        panic!("machine value");
    };
    let expected = strip_payloads(&value);
    assert_eq!(
        active_core::convert::value_to_json(image_value),
        active_core::convert::value_to_json(&expected),
        "P3 {id}"
    );
}

fn p4_assert(id: &str, source: &str) {
    let (module, value, profile) = eval(source, id);
    let meta = metadata(&module, &profile);
    let human = render_view(&module, None, &meta, View::Human, &options()).expect("human");
    let (reparsed, revalue, reprofile) = eval(
        std::str::from_utf8(&human.bytes).expect("utf8"),
        &format!("{id}-p4"),
    );
    let remeta = metadata(&reparsed, &reprofile);
    let direct_agent =
        render_view(&module, Some(&value), &meta, View::Agent, &options()).expect("agent");
    let round_agent =
        render_view(&reparsed, Some(&revalue), &remeta, View::Agent, &options()).expect("agent");
    assert_eq!(direct_agent.bytes, round_agent.bytes, "P4 agent {id}");
    let direct_machine =
        render_view(&module, Some(&value), &meta, View::Machine, &options()).expect("machine");
    let round_machine = render_view(
        &reparsed,
        Some(&revalue),
        &remeta,
        View::Machine,
        &options(),
    )
    .expect("machine");
    assert_eq!(direct_machine.bytes, round_machine.bytes, "P4 machine {id}");
}
fn value_kind_is_null(value: &Value) -> bool {
    matches!(value, Value::Null)
}

#[test]
fn view_property_p2_roundtrip() {
    for (id, _profile, _hash, p2) in FROZEN_ELIGIBLE {
        if !p2 {
            continue;
        }
        let path = cases_dir().join(format!("{id}.active"));
        let source = std::fs::read_to_string(&path).expect("case");
        let (module, value, profile) = eval(&source, id);
        let meta = metadata(&module, &profile);
        let agent =
            render_view(&module, Some(&value), &meta, View::Agent, &options()).expect("agent");
        let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("agent json");
        let (imported, diagnostics) = active_core::convert::json_value_to_active(&json["value"]);
        assert!(diagnostics.is_empty(), "P2 import {id}: {diagnostics:?}");
        let imported_module =
            parse(&imported, &format!("{id}-agent-import")).expect("imported source parses");
        let mut engine = Engine::hermetic();
        engine.resilient = false;
        engine.budget = Budget::strict();
        let (round_tripped, diagnostics, _) = engine
            .evaluate_with_seeds(&imported_module)
            .expect("imported source evaluates");
        assert!(
            !diagnostics
                .iter()
                .any(|diagnostic| diagnostic.severity == active_core::Severity::Error),
            "P2 re-evaluation {id}: {diagnostics:?}"
        );
        assert_eq!(
            active_core::convert::value_to_json(&round_tripped),
            active_core::convert::value_to_json(&value),
            "P2 {id}"
        );
    }
    for (index, source) in generated_sources().into_iter().enumerate() {
        p2_assert(&format!("gen-p2-{index}"), &source);
    }
}

#[test]
fn view_property_p3_roundtrip() {
    for (id, _profile, _hash, _p2) in FROZEN_ELIGIBLE {
        let path = cases_dir().join(format!("{id}.active"));
        let source = std::fs::read_to_string(&path).expect("case");
        let (module, value, profile) = eval(&source, id);
        let meta = metadata(&module, &profile);
        let machine =
            render_view(&module, Some(&value), &meta, View::Machine, &options()).expect("machine");
        let decoded = active_rpc::document::value_from_canonical_bytes(&machine.bytes)
            .expect("decode machine");
        let Value::Table(root) = decoded else {
            panic!("machine root");
        };
        let Some(image_value) = root.get("value") else {
            panic!("machine value");
        };
        let expected = strip_payloads(&value);
        let actual = image_value.clone();
        assert_eq!(
            active_core::convert::value_to_json(&actual),
            active_core::convert::value_to_json(&expected),
            "P3 {id}"
        );
    }
    for (index, source) in generated_sources().into_iter().enumerate() {
        p3_assert(&format!("gen-p3-{index}"), &source);
    }
}

#[test]
fn view_property_p4_roundtrip() {
    for (id, _profile, _hash, _p2) in FROZEN_ELIGIBLE {
        let path = cases_dir().join(format!("{id}.active"));
        let source = std::fs::read_to_string(&path).expect("case");
        let (module, value, profile) = eval(&source, id);
        let meta = metadata(&module, &profile);
        let human = render_view(&module, None, &meta, View::Human, &options()).expect("human");
        let reparsed_source = std::str::from_utf8(&human.bytes).expect("utf8");
        let (reparsed, revalue, reprofile) = eval(reparsed_source, &format!("{id}-p4"));
        let remeta = metadata(&reparsed, &reprofile);
        let direct_agent =
            render_view(&module, Some(&value), &meta, View::Agent, &options()).expect("agent");
        let round_agent = render_view(&reparsed, Some(&revalue), &remeta, View::Agent, &options())
            .expect("agent");
        assert_eq!(direct_agent.bytes, round_agent.bytes, "P4 agent {id}");
        let direct_machine =
            render_view(&module, Some(&value), &meta, View::Machine, &options()).expect("machine");
        let round_machine = render_view(
            &reparsed,
            Some(&revalue),
            &remeta,
            View::Machine,
            &options(),
        )
        .expect("machine");
        assert_eq!(direct_machine.bytes, round_machine.bytes, "P4 machine {id}");
    }
    for (index, source) in generated_sources().into_iter().enumerate() {
        p4_assert(&format!("gen-p4-{index}"), &source);
    }
}
