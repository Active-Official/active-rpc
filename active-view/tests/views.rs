//! L-P56 view tests: byte-exact projections and the frozen corpus.

use std::path::PathBuf;

use active_core::secret::SecretProfile;
use active_core::{parse, Budget, BudgetProfileName, Engine, Mode, Module, Style, Value};
use active_view::{render_view, View, ViewBytes, ViewError, ViewMetadata, ViewOptions};

fn cases_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../SOLID/conformance/cases")
}

fn strict_metadata(profile: &SecretProfile) -> ViewMetadata<'_> {
    ViewMetadata {
        budget: Budget::strict(),
        capability: Some(BudgetProfileName::Strict),
        mode: Mode::Config,
        profile: None,
        schema_version: None,
        tainted: false,
        secret_profile: profile,
    }
}

fn eval(source: &str, name: &str) -> (Module, Value, SecretProfile, Budget) {
    let module = parse(source, name).expect("parse");
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.budget = Budget::strict();
    let (value, diagnostics, seeds) = engine.evaluate_with_seeds(&module).expect("evaluate");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    let profile = SecretProfile::for_engine(&module, &engine, &seeds);
    (module, value, profile, Budget::strict())
}

fn render_case(id: &str, view: View, max: u64) -> (ViewBytes, Module) {
    let path = cases_dir().join(format!("{id}.active"));
    let source = std::fs::read_to_string(&path).expect("read case");
    let (module, value, profile, budget) = eval(&source, id);
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: max,
    };
    let bytes = render_view(&module, Some(&value), &metadata, view, &options).expect("render");
    (bytes, module)
}

#[test]
fn view_0128_human_roundtrip_bytes() {
    let path = cases_dir().join("0128-view-human-roundtrip.active");
    let source = std::fs::read(&path).expect("read case");
    let text = std::str::from_utf8(&source).expect("utf8");
    let module = parse(text, "0128").expect("parse");
    let metadata = ViewMetadata {
        budget: Budget::strict(),
        capability: Some(BudgetProfileName::Strict),
        mode: module.mode,
        profile: None,
        schema_version: None,
        tainted: false,
        secret_profile: &SecretProfile::default(),
    };
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let bytes = render_view(&module, None, &metadata, View::Human, &options).expect("human render");
    assert_eq!(bytes.bytes, source, "the fixture is a Preserve fixed point");
    assert_eq!(bytes.content_hash, None);
}

#[test]
fn view_0129_agent_wrapper_bytes_hash() {
    let (bytes, _module) = render_case("0129-view-agent-canonical", View::Agent, 16 * 1024 * 1024);
    let expected = concat!(
        r#"{"content_hash":"sha256:73e364fc64bb70d1371cf3ac771066820621cdc0602929fc9ff16a8ef7851276","metadata":{"budget":{"array_len":100000,"depth":256,"keys":100000,"nodes":100000,"total_size":100000000,"value_size":10000000,"wall_ms":100},"capability":"strict","mode":"config","tainted":false},"value":{"port":5432},"view":"agent"}"#,
        "\n"
    );
    assert_eq!(std::str::from_utf8(&bytes.bytes).expect("utf8"), expected);
    assert_eq!(
        bytes.content_hash.as_deref(),
        Some("sha256:73e364fc64bb70d1371cf3ac771066820621cdc0602929fc9ff16a8ef7851276")
    );
}

#[test]
fn view_0130_machine_decode_reencode() {
    let (bytes, _module) = render_case(
        "0130-view-machine-canonical",
        View::Machine,
        16 * 1024 * 1024,
    );
    let decoded = active_rpc::document::value_from_canonical_bytes(&bytes.bytes)
        .expect("decode machine image");
    let reencoded =
        active_rpc::document::value_to_canonical_bytes(&decoded).expect("re-encode machine image");
    assert_eq!(reencoded, bytes.bytes, "decode/re-encode is byte-identical");
    let Value::Table(table) = decoded else {
        panic!("machine image root is a table");
    };
    assert!(matches!(
        table.get("view"),
        Some(Value::String(view)) if view == "machine"
    ));
    assert!(table.contains_key("content_hash"));
    assert!(table.contains_key("metadata"));
}

#[test]
fn view_0131_secret_marker_only() {
    let path = cases_dir().join("0131-view-secret-redaction.active");
    let source = std::fs::read_to_string(&path).expect("read case");
    let (module, value, profile, _budget) = eval(&source, "0131");
    let metadata = strict_metadata(&profile);
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let machine =
        render_view(&module, Some(&value), &metadata, View::Machine, &options).expect("machine");
    assert!(!agent.bytes.windows(9).any(|window| window == b"API_TOKEN"));
    assert!(!machine
        .bytes
        .windows(9)
        .any(|window| window == b"API_TOKEN"));
    assert!(agent
        .bytes
        .windows(12)
        .any(|window| window == b"***SECRET***"));
    let human = render_view(&module, None, &metadata, View::Human, &options).expect("human");
    assert!(std::str::from_utf8(&human.bytes)
        .expect("utf8")
        .contains("secret(\"API_TOKEN\")"));
}

#[test]
fn view_0132_agent_budget_refusal_x008() {
    // Host-built: the 16,777,217-byte value is deliberately above the
    // parser/evaluator budgets, so the render is exercised without parsing
    // or evaluating it (the item rules this a render_view unit test).
    let mut module = Module::new("0132");
    let _ = module.add_node(active_core::Node::Literal(active_core::Value::String(
        "a".repeat(16_777_217),
    )));
    let mut value = Value::Table(Default::default());
    if let Value::Table(fields) = &mut value {
        fields.insert("k".to_string(), Value::String("a".repeat(16_777_217)));
    }
    let profile = SecretProfile::default();
    let mut metadata = strict_metadata(&profile);
    metadata.budget = Budget::strict();
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16_777_216,
    };
    let error = render_view(&module, Some(&value), &metadata, View::Agent, &options)
        .expect_err("strict ceiling refuses");
    assert_eq!(error.code(), Some("X008"));
    assert_eq!(error.exit_code(), 1);
    match error {
        ViewError::X008 {
            surface,
            len,
            ceiling,
        } => {
            assert_eq!(surface, "agent");
            assert_eq!(len, 16_777_537);
            assert_eq!(ceiling, 16_777_216);
        }
        other => panic!("expected X008, got {other}"),
    }
    let sidecar = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../SOLID/conformance/errors/0132-view-budget-refusal.json"),
    )
    .expect("0132 sidecar");
    let codes: serde_json::Value = serde_json::from_str(&sidecar).expect("sidecar json");
    assert_eq!(codes, serde_json::json!({"codes": ["X008"]}));

    // The same render succeeds under the interactive and trusted ceilings.
    for max in [64 * 1024 * 1024, 256 * 1024 * 1024] {
        let options = ViewOptions {
            style: Style::Preserve,
            max_view_bytes: max,
        };
        render_view(&module, Some(&value), &metadata, View::Agent, &options)
            .expect("profile ceiling admits");
    }
}

#[test]
fn view_human_value_none_no_redaction() {
    let source = "token = secret(\"abc\")\n";
    let (module, value, profile, budget) = eval(source, "human-no-value");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let error = render_view(&module, Some(&value), &metadata, View::Human, &options)
        .expect_err("human rejects a value");
    assert!(matches!(error, ViewError::Usage(_)));
    let human = render_view(&module, None, &metadata, View::Human, &options).expect("human render");
    assert!(std::str::from_utf8(&human.bytes)
        .expect("utf8")
        .contains("secret(\"abc\")"));
    assert!(!std::str::from_utf8(&human.bytes)
        .expect("utf8")
        .contains("***SECRET***"));
}

#[test]
fn view_schema_version_declared_or_absent() {
    let declared = "schema { version = \"1.2.0\", x = Int }\nx = 1\nport = 1\n";
    let (module, value, profile, budget) = eval(declared, "schema-version");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    metadata.schema_version = active_core::envelope::document_schema_version(&module);
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    assert_eq!(json["metadata"]["schema_version"], "1.2.0");

    let absent = "port = 1\n";
    let (module, value, profile, budget) = eval(absent, "schema-absent");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    metadata.schema_version = active_core::envelope::document_schema_version(&module);
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    assert!(json["metadata"].get("schema_version").is_none());
}

#[test]
fn view_agent_machine_unredacted_redacted_once() {
    let source = "s = secret(\"abc\")\ncopy = s\n";
    let (module, value, profile, budget) = eval(source, "redact-once");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let machine =
        render_view(&module, Some(&value), &metadata, View::Machine, &options).expect("machine");
    assert_eq!(agent.content_hash, machine.content_hash);
    assert!(!agent.bytes.windows(3).any(|window| window == b"abc"));
    assert!(!machine.bytes.windows(3).any(|window| window == b"abc"));
    assert!(agent
        .bytes
        .windows(12)
        .any(|window| window == b"***SECRET***"));
}

#[test]
fn view_budget_profile_metadata_never_agent() {
    let (module, value, profile, _budget) = eval("port = 5432\n", "interactive");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = Budget::interactive();
    metadata.capability = Some(BudgetProfileName::Interactive);
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 64 * 1024 * 1024,
    };
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    assert_eq!(json["metadata"]["capability"], "interactive");
    assert_ne!(json["metadata"]["capability"], "agent");
    let machine =
        render_view(&module, Some(&value), &metadata, View::Machine, &options).expect("machine");
    let decoded = active_rpc::document::value_from_canonical_bytes(&machine.bytes).expect("decode");
    let Value::Table(root) = decoded else {
        panic!("machine root table");
    };
    let Some(Value::Table(meta)) = root.get("metadata") else {
        panic!("machine metadata table");
    };
    assert!(matches!(
        meta.get("capability"),
        Some(Value::String(value)) if value == "interactive"
    ));
}

#[test]
fn view_machine_x008_ceiling_min_max_view_32mib() {
    let mut module = Module::new("machine-ceiling");
    let _ = module.add_node(active_core::Node::Literal(active_core::Value::String(
        "a".repeat(33 * 1024 * 1024),
    )));
    let mut value = Value::Table(Default::default());
    if let Value::Table(fields) = &mut value {
        fields.insert("k".to_string(), Value::String("a".repeat(33 * 1024 * 1024)));
    }
    let profile = SecretProfile::default();
    let mut metadata = strict_metadata(&profile);
    metadata.budget = Budget::strict();
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 256 * 1024 * 1024,
    };
    let error = render_view(&module, Some(&value), &metadata, View::Machine, &options)
        .expect_err("the machine adapter backstop refuses");
    match error {
        ViewError::X008 {
            surface,
            len,
            ceiling,
        } => {
            assert_eq!(surface, "machine");
            assert_eq!(ceiling, 32 * 1024 * 1024);
            assert_eq!(len, 32 * 1024 * 1024 + 1);
        }
        other => panic!("expected X008, got {other}"),
    }
}

#[test]
fn view_drift_one_byte_change_fails_compare() {
    let (bytes, _module) = render_case("0129-view-agent-canonical", View::Agent, 16 * 1024 * 1024);
    let mut changed = bytes.bytes.clone();
    let index = changed.len() / 2;
    changed[index] ^= 1;
    assert_ne!(changed, bytes.bytes);
}

#[test]
fn view_drift_extra_key_fails_agent_equality() {
    let (bytes, _module) = render_case("0129-view-agent-canonical", View::Agent, 16 * 1024 * 1024);
    let mut json: serde_json::Value = serde_json::from_slice(&bytes.bytes).expect("json");
    json.as_object_mut()
        .expect("object")
        .insert("extra".to_string(), serde_json::json!(1));
    let changed = active_core::envelope::canonical_json(&json).into_bytes();
    assert_ne!(changed, bytes.bytes);
}

#[test]
fn view_design_exception_5() {
    let source = "s = secret(\"abc\")\n";
    let (module, value, profile, budget) = eval(source, "exception-5");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let machine =
        render_view(&module, Some(&value), &metadata, View::Machine, &options).expect("machine");
    assert!(!agent.bytes.windows(3).any(|window| window == b"abc"));
    assert!(!machine.bytes.windows(3).any(|window| window == b"abc"));
    assert!(agent
        .bytes
        .windows(12)
        .any(|window| window == b"***SECRET***"));

    // A hand-built tainted blob is marker-only: no payload bytes reach the
    // agent or machine image, and metadata.tainted is set.
    let module = Module::new("tainted-blob");
    let mut value = Value::Table(Default::default());
    if let Value::Table(fields) = &mut value {
        fields.insert(
            "b".to_string(),
            Value::Blob {
                hash: [7u8; 32],
                size: 3,
                tainted: true,
                media_type: "text/plain".to_string(),
                payload: Some(b"abc".to_vec()),
            },
        );
    }
    let mut metadata = strict_metadata(&profile);
    metadata.tainted = true;
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let machine =
        render_view(&module, Some(&value), &metadata, View::Machine, &options).expect("machine");
    assert!(!agent.bytes.windows(3).any(|window| window == b"abc"));
    assert!(!machine.bytes.windows(3).any(|window| window == b"abc"));
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    assert_eq!(json["metadata"]["tainted"], true);
    assert_eq!(json["value"]["b"], "***SECRET***");
    assert!(json["value"]["b"].get("hash").is_none());
    let decoded =
        active_rpc::document::value_from_canonical_bytes(&machine.bytes).expect("machine decode");
    let Value::Table(root) = decoded else {
        panic!("machine root");
    };
    let Some(Value::Table(value_table)) = root.get("value") else {
        panic!("machine value");
    };
    assert!(matches!(value_table.get("b"), Some(Value::Secret(_))));
}

#[test]
fn view_design_exception_6() {
    let source = "b = blob(\"text/plain\", \"abc\")\n";
    let (module, value, profile, budget) = eval(source, "exception-6");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    let (imported, diagnostics) = active_core::convert::json_value_to_active(&json["value"]);
    assert!(diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == "W007"));
    assert!(!imported.contains("blob("));

    // A hand-built untainted blob with a forged identity is verified before
    // the machine image publishes it; the image carries the verified hash.
    let module = Module::new("forged-blob");
    let mut value = Value::Table(Default::default());
    if let Value::Table(fields) = &mut value {
        fields.insert(
            "b".to_string(),
            Value::Blob {
                hash: [0u8; 32],
                size: 3,
                tainted: false,
                media_type: "text/plain".to_string(),
                payload: Some(b"abc".to_vec()),
            },
        );
    }
    let mut metadata = strict_metadata(&profile);
    metadata.tainted = false;
    let machine =
        render_view(&module, Some(&value), &metadata, View::Machine, &options).expect("machine");
    let decoded =
        active_rpc::document::value_from_canonical_bytes(&machine.bytes).expect("machine decode");
    let Value::Table(root) = decoded else {
        panic!("machine root");
    };
    let Some(Value::Table(value_table)) = root.get("value") else {
        panic!("machine value");
    };
    let Some(Value::Blob { hash, .. }) = value_table.get("b") else {
        panic!("machine blob");
    };
    assert_eq!(*hash, active_core::blob::hash("text/plain", b"abc"));
}

#[test]
fn view_design_exception_8() {
    let source = "s = secret(\"abc\")\n";
    let (module, value, profile, budget) = eval(source, "exception-8");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    let (imported, _) = active_core::convert::json_value_to_active(&json["value"]);
    assert!(imported.contains("\"***SECRET***\""));
    assert!(!imported.contains("secret("));
}

#[test]
fn view_design_exception_9() {
    // Active source has no non-finite literal; the exception is about the
    // export/import mapping, so the value is host-built.
    let module = Module::new("exception-9");
    let mut value = Value::Table(Default::default());
    if let Value::Table(fields) = &mut value {
        fields.insert("x".to_string(), Value::Float(f64::INFINITY));
    }
    let profile = SecretProfile::default();
    let mut metadata = strict_metadata(&profile);
    metadata.budget = Budget::strict();
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    let (_, diagnostics) = active_core::convert::json_value_to_active(&json["value"]);
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "W010"),
        "{diagnostics:?}"
    );
}

#[test]
fn view_design_exception_1() {
    let module = active_core::parse_with(
        "x = \"abc\n",
        "healed",
        active_core::ParseOptions::default(),
    )
    .expect("safe healing parses");
    let metadata = ViewMetadata {
        budget: Budget::strict(),
        capability: Some(BudgetProfileName::Strict),
        mode: module.mode,
        profile: None,
        schema_version: None,
        tainted: false,
        secret_profile: &SecretProfile::default(),
    };
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let error = render_view(&module, None, &metadata, View::Human, &options)
        .expect_err("healed source is refused");
    assert!(matches!(error, ViewError::Format(_)), "{error}");
}

#[test]
fn view_design_exception_2() {
    let dir = std::env::temp_dir().join(format!("active-view-includes-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(dir.join("child.active"), "x = 1\n").expect("child");
    let parent = dir.join("parent.active");
    std::fs::write(&parent, "include \"child.active\"\nlocal = 2\n").expect("parent");
    let options = active_core::ParseOptions {
        resilient: false,
        resolve_includes: false,
        ..active_core::ParseOptions::default()
    };
    let (module, _) = active_core::parse_file_recovering(&parent, options).expect("parent");
    let metadata = ViewMetadata {
        budget: Budget::strict(),
        capability: Some(BudgetProfileName::Strict),
        mode: module.mode,
        profile: None,
        schema_version: None,
        tainted: false,
        secret_profile: &SecretProfile::default(),
    };
    let view_options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let human = render_view(&module, None, &metadata, View::Human, &view_options).expect("human");
    let text = std::str::from_utf8(&human.bytes).expect("utf8");
    assert!(text.contains("include \"child.active\""));
    let (resolved, _) =
        active_core::parse_file_recovering(&parent, active_core::ParseOptions::default())
            .expect("resolved");
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.budget = Budget::strict();
    engine
        .evaluate(&resolved)
        .expect("include fixture evaluates");
}

#[test]
fn view_design_exception_3() {
    let source = "schema { x = Int }\nx = 1\n";
    let (module, value, profile, budget) = eval(source, "exception-3");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    metadata.schema_version = active_core::envelope::document_schema_version(&module);
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    assert_eq!(base64_encode_test(&[0xfb, 0xff]), "+/8=");
    let encoded = json["metadata"]["schema"]["bytes_b64"]
        .as_str()
        .expect("schema bytes");
    let form = base64_decode_test(encoded);
    active_core::convert::schema_extract::module_from_schema_form(&form)
        .expect("schema block decodes");
    let (imported, diagnostics) = active_core::convert::json_value_to_active(&json["value"]);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    let imported_module = parse(&imported, "exception-3-import").expect("import parses");
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.budget = Budget::strict();
    let (imported_value, _) = engine.evaluate(&imported_module).expect("import evaluates");
    assert_eq!(
        active_core::convert::value_to_json(&imported_value),
        active_core::convert::value_to_json(&value)
    );
}

#[test]
fn schema_block_version_tracks_the_contract_feature() {
    // A feature-free schema emits the v2 form; the view must report the
    // emitted version, never a hardcoded one.
    let plain = "schema { x = Int }\nx = 1\n";
    let (module, value, profile, budget) = eval(plain, "schema-v2");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    metadata.schema_version = active_core::envelope::document_schema_version(&module);
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    assert_eq!(json["metadata"]["schema"]["version"], 2, "{json}");
    let form = base64_decode_test(
        json["metadata"]["schema"]["bytes_b64"]
            .as_str()
            .expect("schema bytes"),
    );
    assert_eq!(
        u32::from_le_bytes([form[19], form[20], form[21], form[22]]),
        2,
        "the v2 form version"
    );

    // A per-table contract raises the form to v3. The reported version is
    // read from the bytes, and the block still decodes with the contract.
    let contracted = "schema = { contract = Table { tls = Bool } }\ntls = true\n";
    let (module, value, profile, budget) = eval(contracted, "schema-v3");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    metadata.schema_version = active_core::envelope::document_schema_version(&module);
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    assert_eq!(json["metadata"]["schema"]["version"], 3, "{json}");
    let form = base64_decode_test(
        json["metadata"]["schema"]["bytes_b64"]
            .as_str()
            .expect("schema bytes"),
    );
    assert_eq!(
        u32::from_le_bytes([form[19], form[20], form[21], form[22]]),
        3,
        "the v3 form version"
    );
    let decoded = active_core::convert::schema_extract::module_from_schema_form(&form)
        .expect("the v3 block decodes");
    let root = decoded.schema.expect("root");
    let contracts = match decoded.get(root) {
        Some(active_core::Node::SchemaTable { contracts, .. }) => contracts.len(),
        _ => panic!("root table"),
    };
    assert_eq!(contracts, 1, "the contract survives the RPC block");

    // A Match in a schema slot raises the form to v4. The RPC view reads
    // the emitted version, and the block still decodes with the Match in
    // exactly the `code.default` slot (not merely somewhere in the arena).
    let matched = "schema = { state = Enum(\"idle\", \"running\"), code = Int(default = match state { \"idle\" => 0, _ => 1 }) }\nstate = \"idle\"\ncode = 0\n";
    let (module, value, profile, budget) = eval(matched, "schema-v4");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    metadata.schema_version = active_core::envelope::document_schema_version(&module);
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    assert_eq!(json["metadata"]["schema"]["version"], 4, "{json}");
    assert_eq!(
        json["metadata"]["schema"]["format"], "active-live-schema",
        "{json}"
    );
    let form = base64_decode_test(
        json["metadata"]["schema"]["bytes_b64"]
            .as_str()
            .expect("schema bytes"),
    );
    assert_eq!(&form[..19], b"active-live-schema\0", "schema magic");
    assert_eq!(
        u32::from_le_bytes([form[19], form[20], form[21], form[22]]),
        4,
        "the v4 form version"
    );
    let decoded = active_core::convert::schema_extract::module_from_schema_form(&form)
        .expect("the v4 block decodes");
    let root = decoded.schema.expect("root");
    let fields = match decoded.get(root) {
        Some(active_core::Node::SchemaTable { fields, .. }) => fields,
        _ => panic!("root table"),
    };
    assert_eq!(fields.len(), 2, "the root keeps both slots");
    assert!(fields.contains_key("state") && fields.contains_key("code"));
    let code = *fields.get("code").expect("code slot");
    let default = match decoded.get(code) {
        Some(active_core::Node::SchemaField { field }) => field.default,
        _ => panic!("code schema field"),
    }
    .expect("code default");
    let matched = match decoded.get(default) {
        Some(active_core::Node::Match { path, arms, .. }) => {
            assert_eq!(path, &vec!["state".to_string()]);
            assert_eq!(arms.len(), 2);
            arms
        }
        _ => panic!("the Match belongs to code.default"),
    };
    assert_eq!(matched[0].member.as_deref(), Some("idle"));
    assert_eq!(matched[1].member, None);

    // The machine projection carries the same schema version and format.
    let machine =
        render_view(&module, Some(&value), &metadata, View::Machine, &options).expect("machine");
    let machine =
        active_rpc::document::value_from_canonical_bytes(&machine.bytes).expect("machine decode");
    let Value::Table(machine_root) = machine else {
        panic!("machine root table");
    };
    let Some(Value::Table(machine_meta)) = machine_root.get("metadata") else {
        panic!("machine metadata");
    };
    let Some(Value::Table(machine_schema)) = machine_meta.get("schema") else {
        panic!("machine schema");
    };
    assert!(matches!(machine_schema.get("version"), Some(Value::Int(4))));
    assert!(matches!(
        machine_schema.get("format"),
        Some(Value::String(format)) if format == "active-live-schema"
    ));

    // Causality control: the same slot shape without a Match stays v2.
    let plain_slot = "schema = { state = Enum(\"idle\", \"running\"), code = Int(default = 0) }\nstate = \"idle\"\ncode = 0\n";
    let (module, value, profile, budget) = eval(plain_slot, "schema-v2-slot");
    let mut metadata = strict_metadata(&profile);
    metadata.budget = budget;
    metadata.schema_version = active_core::envelope::document_schema_version(&module);
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    assert_eq!(json["metadata"]["schema"]["version"], 2, "{json}");
    let form = base64_decode_test(
        json["metadata"]["schema"]["bytes_b64"]
            .as_str()
            .expect("schema bytes"),
    );
    let decoded = active_core::convert::schema_extract::module_from_schema_form(&form)
        .expect("the v2 block decodes");
    assert!(
        !decoded
            .arena
            .iter()
            .any(|node| matches!(node, active_core::Node::Match { .. })),
        "the v2 control carries no Match"
    );

    // An Instant in the schema closure (L-P63) raises the form to v5. The
    // RPC view reads the emitted version, the agent view carries the
    // $active.instant wrapper, and the block still decodes with Instant
    // and Array<Instant> in their slots.
    let clocked = "schema = { t = Instant, u = Array<Instant> }\nt = clock.now\nu = [clock.now]\n";
    let module = parse(clocked, "schema-v5").expect("parse");
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.budget = Budget::strict();
    engine.clock = Some(1_796_688_000);
    let (value, diagnostics, seeds) = engine.evaluate_with_seeds(&module).expect("evaluate");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    let profile = SecretProfile::for_engine(&module, &engine, &seeds);
    let mut metadata = strict_metadata(&profile);
    metadata.budget = Budget::strict();
    metadata.schema_version = active_core::envelope::document_schema_version(&module);
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    assert_eq!(json["metadata"]["schema"]["version"], 5, "{json}");
    assert_eq!(
        json["value"]["t"]["$active.instant"]["epoch_s"], 1_796_688_000,
        "{json}"
    );
    assert_eq!(
        json["value"]["u"][0]["$active.instant"]["epoch_s"], 1_796_688_000,
        "{json}"
    );
    let form = base64_decode_test(
        json["metadata"]["schema"]["bytes_b64"]
            .as_str()
            .expect("schema bytes"),
    );
    assert_eq!(
        u32::from_le_bytes([form[19], form[20], form[21], form[22]]),
        5,
        "the v5 form version"
    );
    let decoded = active_core::convert::schema_extract::module_from_schema_form(&form)
        .expect("the v5 block decodes");
    let root = decoded.schema.expect("root");
    let fields = match decoded.get(root) {
        Some(active_core::Node::SchemaTable { fields, .. }) => fields,
        _ => panic!("root table"),
    };
    let t = fields.get("t").expect("t field");
    assert!(
        matches!(
            decoded.get(*t),
            Some(active_core::Node::SchemaField { field })
                if matches!(field.typ, active_core::types::ActiveType::Instant)
        ),
        "t decodes as an Instant schema field"
    );
    let u = fields.get("u").expect("u field");
    let element = match decoded.get(*u) {
        Some(active_core::Node::SchemaArray { element }) => *element,
        other => panic!("u must decode as a schema array: {other:?}"),
    };
    assert!(
        matches!(
            decoded.get(element),
            Some(active_core::Node::SchemaField { field })
                if matches!(field.typ, active_core::types::ActiveType::Instant)
        ),
        "u decodes as Array<Instant>"
    );

    // The machine view of the v5 schema (no Instant value) renders and its
    // metadata carries schema.version 5.
    let plain_value = Value::Table(Default::default());
    let machine = render_view(
        &module,
        Some(&plain_value),
        &metadata,
        View::Machine,
        &options,
    )
    .expect("machine v5 schema");
    let decoded_machine =
        active_rpc::document::value_from_canonical_bytes(&machine.bytes).expect("machine decode");
    let Value::Table(root) = decoded_machine else {
        panic!("machine root");
    };
    let Some(Value::Table(meta)) = root.get("metadata") else {
        panic!("machine metadata");
    };
    let Some(Value::Table(schema)) = meta.get("schema") else {
        panic!("machine schema");
    };
    assert!(
        matches!(schema.get("version"), Some(Value::Int(5))),
        "{schema:?}"
    );
}

#[test]
fn view_x009_material_path_redaction() {
    // L-P63: a material path holding an Instant redacts to the marker in
    // every view; a benign path keeps the wrapper in the agent view and is
    // refused X009 in the machine view. The machine refusal runs after
    // redaction, so a material-only Instant is marker-only, not X009.
    let module = parse("port = 8080\n", "x009-material").expect("parse");
    let mut profile = SecretProfile::default();
    profile.absorb_material_paths(["mat".to_string()]);
    let metadata = strict_metadata(&profile);
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let mixed = Value::Table(
        [
            ("mat".to_string(), Value::Instant(1)),
            ("benign".to_string(), Value::Instant(2)),
        ]
        .into_iter()
        .collect(),
    );
    let agent = render_view(&module, Some(&mixed), &metadata, View::Agent, &options)
        .expect("agent renders");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("agent json");
    assert_eq!(json["value"]["mat"], "***SECRET***", "{json}");
    assert_eq!(
        json["value"]["benign"]["$active.instant"]["epoch_s"], 2,
        "{json}"
    );
    let err = render_view(&module, Some(&mixed), &metadata, View::Machine, &options)
        .expect_err("the benign Instant refuses X009");
    assert_eq!(err.code(), Some("X009"));

    let material_only = Value::Table(
        [("mat".to_string(), Value::Instant(1))]
            .into_iter()
            .collect(),
    );
    let machine = render_view(
        &module,
        Some(&material_only),
        &metadata,
        View::Machine,
        &options,
    )
    .expect("a material-only Instant redacts before the machine check");
    assert!(machine.content_hash.is_some());
    // The machine image carries the marker, never the Instant or its epoch.
    let decoded_machine =
        active_rpc::document::value_from_canonical_bytes(&machine.bytes).expect("machine decode");
    let Value::Table(root) = decoded_machine else {
        panic!("machine root");
    };
    let Some(Value::Table(value_table)) = root.get("value") else {
        panic!("machine value");
    };
    assert_eq!(value_table.len(), 1);
    assert!(
        matches!(value_table.get("mat"), Some(Value::Secret(_))),
        "the material Instant is the secret marker: {value_table:?}"
    );
    assert!(!format!("{value_table:?}").contains("$active.instant"));
    eprintln!("clock_gate_precedence_matrix#active-view-x009-material-redaction ok");
}

#[test]
fn view_design_exception_4() {
    let source = "x = env.FOO\n";
    let module = parse(source, "exception-4").expect("parse");
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.budget = Budget::strict();
    let mut env = std::collections::HashMap::new();
    env.insert("FOO".to_string(), "bar".to_string());
    engine = engine.with_env(env);
    let (value, diagnostics, seeds) = engine.evaluate_with_seeds(&module).expect("evaluate");
    assert!(diagnostics.is_empty());
    let profile = SecretProfile::for_engine(&module, &engine, &seeds);
    let mut metadata = strict_metadata(&profile);
    metadata.budget = Budget::strict();
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let agent =
        render_view(&module, Some(&value), &metadata, View::Agent, &options).expect("agent");
    let json: serde_json::Value = serde_json::from_slice(&agent.bytes).expect("json");
    assert_eq!(json["value"]["x"], "bar");
    let text = std::str::from_utf8(&agent.bytes).expect("utf8");
    assert!(!text.contains("FOO"));
}

#[test]
fn view_design_exception_7() {
    let dir = std::env::temp_dir().join(format!("active-view-stability-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(dir.join("child.active"), "x = 1\n").expect("child");
    let parent = dir.join("parent.active");
    std::fs::write(&parent, "include \"child.active\"\nlocal = 2\n").expect("parent");
    let options = active_core::ParseOptions {
        resilient: false,
        resolve_includes: false,
        ..active_core::ParseOptions::default()
    };
    let (unresolved, _) =
        active_core::parse_file_recovering(&parent, options.clone()).expect("parent");
    let human = render_view(
        &unresolved,
        None,
        &ViewMetadata {
            budget: Budget::strict(),
            capability: Some(BudgetProfileName::Strict),
            mode: unresolved.mode,
            profile: None,
            schema_version: None,
            tainted: false,
            secret_profile: &SecretProfile::default(),
        },
        View::Human,
        &ViewOptions {
            style: Style::Preserve,
            max_view_bytes: 16 * 1024 * 1024,
        },
    )
    .expect("human");
    let human_path = dir.join("parent.human.active");
    std::fs::write(&human_path, &human.bytes).expect("write human view");
    let (reparsed, _) =
        active_core::parse_file_recovering(&human_path, active_core::ParseOptions::default())
            .expect("reparsed at the fixed base");
    let mut engine = Engine::hermetic();
    engine.resilient = false;
    engine.budget = Budget::strict();
    let (value, diagnostics, seeds) = engine.evaluate_with_seeds(&reparsed).expect("evaluate");
    assert!(diagnostics.is_empty());
    let profile = SecretProfile::for_engine(&reparsed, &engine, &seeds);
    let mut metadata = strict_metadata(&profile);
    metadata.budget = Budget::strict();
    let machine = render_view(
        &reparsed,
        Some(&value),
        &metadata,
        View::Machine,
        &ViewOptions {
            style: Style::Preserve,
            max_view_bytes: 16 * 1024 * 1024,
        },
    )
    .expect("machine");
    assert!(!machine.bytes.is_empty());
}

fn base64_encode_test(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(a >> 2) as usize] as char);
        out.push(ALPHABET[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(((b & 15) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode_test(text: &str) -> Vec<u8> {
    fn value(byte: u8) -> u8 {
        match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64"),
        }
    }
    let mut out = Vec::new();
    for chunk in text.as_bytes().chunks(4) {
        let pad = chunk.iter().rev().take_while(|byte| **byte == b'=').count();
        let mut values = [0u8; 4];
        for (index, byte) in chunk.iter().enumerate() {
            if *byte != b'=' {
                values[index] = value(*byte);
            }
        }
        out.push((values[0] << 2) | (values[1] >> 4));
        if pad < 2 {
            out.push((values[1] << 4) | (values[2] >> 2));
        }
        if pad < 1 {
            out.push((values[2] << 6) | values[3]);
        }
    }
    out
}

#[test]
fn view_error_code_exit_table() {
    assert_eq!(
        ViewError::X008 {
            surface: "agent",
            len: 1,
            ceiling: 0
        }
        .code(),
        Some("X008")
    );
    assert_eq!(
        ViewError::X008 {
            surface: "agent",
            len: 1,
            ceiling: 0
        }
        .exit_code(),
        1
    );
    assert_eq!(ViewError::Usage("x".into()).code(), None);
    assert_eq!(ViewError::Usage("x".into()).exit_code(), 2);
}

#[test]
fn view_x009_machine_instant_refusal_and_agent_wrapper() {
    // L-P63 (CN-6): the machine view refuses X009 when the value contains
    // Instant at any depth, before any byte is emitted; the agent view
    // renders the $active.instant wrapper; X009 is judged before the
    // ceiling measure (over-ceiling + Instant is X009, over-ceiling with
    // no Instant stays X008).
    let module = parse("port = 8080\n", "x009").expect("parse");
    let profile = SecretProfile::default();
    let metadata = strict_metadata(&profile);
    let options = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 16 * 1024 * 1024,
    };
    let root_instant = Value::Table(
        [("t".to_string(), Value::Instant(1796688000))]
            .into_iter()
            .collect(),
    );
    let err = render_view(
        &module,
        Some(&root_instant),
        &metadata,
        View::Machine,
        &options,
    )
    .expect_err("machine must refuse X009");
    assert_eq!(err.code(), Some("X009"));
    assert_eq!(err.exit_code(), 1);
    assert_eq!(
        err.to_string(),
        "X009: machine view cannot represent Instant (Active Infinity has no Instant value)"
    );
    assert!(matches!(err, ViewError::X009));
    eprintln!("clock_gate_precedence_matrix#active-view-x009-root ok");
    let nested = Value::Table(
        [(
            "arr".to_string(),
            Value::Array(vec![Value::Table(
                [("t".to_string(), Value::Instant(0))].into_iter().collect(),
            )]),
        )]
        .into_iter()
        .collect(),
    );
    let err = render_view(&module, Some(&nested), &metadata, View::Machine, &options)
        .expect_err("machine must refuse nested X009");
    assert_eq!(err.code(), Some("X009"));
    assert_eq!(err.exit_code(), 1);
    assert_eq!(
        err.to_string(),
        "X009: machine view cannot represent Instant (Active Infinity has no Instant value)"
    );
    eprintln!("clock_gate_precedence_matrix#active-view-x009-nested ok");
    // A value whose root is the Instant itself (not a table holding one)
    // refuses the same way and renders the wrapper at the agent root.
    let root_value = Value::Instant(1796688000);
    let err = render_view(
        &module,
        Some(&root_value),
        &metadata,
        View::Machine,
        &options,
    )
    .expect_err("machine must refuse a root Instant");
    assert_eq!(err.code(), Some("X009"));
    assert_eq!(err.exit_code(), 1);
    assert!(matches!(err, ViewError::X009));
    assert_eq!(
        err.to_string(),
        "X009: machine view cannot represent Instant (Active Infinity has no Instant value)"
    );
    let agent_root = render_view(&module, Some(&root_value), &metadata, View::Agent, &options)
        .expect("agent root wrapper");
    let json: serde_json::Value = serde_json::from_slice(&agent_root.bytes).expect("agent json");
    assert_eq!(
        json["value"]["$active.instant"]["epoch_s"], 1796688000,
        "{json}"
    );
    eprintln!("clock_gate_precedence_matrix#active-view-x009-root-direct ok");
    // The agent view carries the wrapper for the same value.
    let bytes = render_view(
        &module,
        Some(&root_instant),
        &metadata,
        View::Agent,
        &options,
    )
    .expect("agent view renders");
    let json: serde_json::Value = serde_json::from_slice(&bytes.bytes).expect("agent JSON");
    assert_eq!(json["value"]["t"]["$active.instant"]["epoch_s"], 1796688000);
    eprintln!("clock_gate_precedence_matrix#active-view-agent-wrapper ok");
    // Over-ceiling machine value with no Instant refuses X008; the same
    // over-ceiling value with Instant refuses X009.
    let tiny = ViewOptions {
        style: Style::Preserve,
        max_view_bytes: 1,
    };
    let plain = Value::Table(
        [("port".to_string(), Value::Int(8080))]
            .into_iter()
            .collect(),
    );
    let err = render_view(&module, Some(&plain), &metadata, View::Machine, &tiny)
        .expect_err("over-ceiling no-Instant is X008");
    assert_eq!(err.code(), Some("X008"));
    match &err {
        ViewError::X008 {
            surface, ceiling, ..
        } => {
            assert_eq!(*surface, "machine");
            assert_eq!(*ceiling, 1);
        }
        other => panic!("expected X008, got {other}"),
    }
    assert_eq!(
        err.to_string(),
        "X008: marshalled machine output exceeds the machine byte ceiling (limit 1 bytes)"
    );
    eprintln!("clock_gate_precedence_matrix#active-view-x008-ceiling ok");
    let err = render_view(
        &module,
        Some(&root_instant),
        &metadata,
        View::Machine,
        &tiny,
    )
    .expect_err("over-ceiling with Instant is X009");
    assert_eq!(err.code(), Some("X009"));
    eprintln!("clock_gate_precedence_matrix#active-view-x009-over-ceiling ok");
}
