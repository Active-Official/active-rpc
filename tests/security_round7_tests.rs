//! R-16 round 7: the generic redaction helper drops the provenance of a
//! secret-bearing image, a secret-free image keeps its bytes, the egress proves
//! canonical form, and the depth walk agrees with the conversion.

use active_core::Value as ActiveValue;
use active_infinity::layout::EncodeOpts;
use active_infinity::{
    encode, encode_with, InfinityModule, Inode, ProvEntry, ProvValue, Provenance,
};
use active_rpc::security::{
    active_value_too_deep, assert_no_structural_secrets, check_module_payload, from_active_value,
    redact_value,
};
use active_rpc::value::Value;

const PARENT: [u8; 32] = [0x11; 32];
const HASH_ENTRY: [u8; 32] = [0x22; 32];

fn provenance() -> Provenance {
    Provenance {
        producer: Some("test".to_string()),
        parent: Some(PARENT),
        entries: vec![ProvEntry {
            key: "h".to_string(),
            value: ProvValue::Hash(HASH_ENTRY),
        }],
        ..Provenance::default()
    }
}

fn contains(bytes: &[u8], needle: &[u8; 32]) -> bool {
    bytes.windows(32).any(|window| window == needle)
}

/// The library drops a provenance entry that *is* a secret literal, not the
/// content address of a secret-bearing image. A redacting caller used to
/// receive that address, an offline equality oracle over the secret heap.
#[test]
fn redaction_drops_the_provenance_of_a_secret_bearing_image() {
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(active_infinity::SecretBytes::new(b"canary")));
    module.set_root(Some(secret));
    module.set_provenance(Some(provenance()));
    let image = encode(&module).expect("encode");
    assert!(contains(&image, &PARENT), "the fixture carries the oracle");

    let redacted = redact_value(Value::Module(image));
    let Value::Module(bytes) = redacted else {
        panic!("an intact image is redacted, not collapsed");
    };
    assert!(
        !contains(&bytes, &PARENT),
        "the parent content address survived redaction"
    );
    assert!(
        !contains(&bytes, &HASH_ENTRY),
        "a hash provenance entry survived redaction"
    );
    assert!(
        !String::from_utf8_lossy(&bytes).contains("canary"),
        "the secret survived"
    );
    let decoded = active_infinity::decode(&bytes).expect("the redacted image decodes");
    assert!(
        decoded.provenance().is_none(),
        "a redacted secret-bearing image carries no provenance"
    );
}

/// A secret-free image is returned untouched: rewriting it dropped
/// `FLAG_STREAMED` and changed an identity nothing had to change.
#[test]
fn a_secret_free_image_keeps_its_bytes_under_redaction() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str("plain".to_string()));
    module.set_root(Some(root));
    module.set_provenance(Some(provenance()));
    let streamed = encode_with(&module, EncodeOpts::default()).expect("encode");
    check_module_payload(&streamed).expect("a streamed canonical image is accepted");
    assert_eq!(
        redact_value(Value::Module(streamed.clone())),
        Value::Module(streamed),
        "nothing needed redaction, so the bytes and the flag stay"
    );
}

/// A decodable but non-canonical image is refused by the egress, because the
/// receiver's install gate refuses it: two byte strings must not name one
/// module.
#[test]
fn a_non_canonical_image_is_refused_by_the_egress() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str("plain".to_string()));
    module.set_root(Some(root));
    let non_canonical = encode_with(
        &module,
        EncodeOpts {
            mark_canonical: false,
            drop_unreachable: false,
        },
    )
    .expect("encode");
    // The fixture is structurally valid but not canonical: since Infinity
    // 1.1 (INF-02) the plain `validate`/`decode` prove canonical form and
    // refuse it, so structural validity is asserted with the explicit
    // lenient opt-out — the same forms the egress probe uses (BND-F1).
    let lenient = active_infinity::DecodeOpts {
        verify_canonical: false,
        ..active_infinity::DecodeOpts::default()
    };
    let meta = active_infinity::validate_with(&non_canonical, lenient)
        .expect("the fixture is structurally valid");
    assert_eq!(meta.nodes, 1);
    assert_eq!(meta.secrets, 0);
    let decoded =
        active_infinity::decode_with(&non_canonical, lenient).expect("the fixture decodes");
    let root = decoded.root().expect("the decoded module has a root");
    assert!(
        matches!(&decoded.nodes()[root.index()], Inode::Str(text) if text.as_str() == "plain"),
        "the lenient decode recovers the fixture module"
    );
    let error = check_module_payload(&non_canonical).expect_err("canonicity is not proven");
    assert_eq!(error.code(), "rpc/payload");
    assert_eq!(
        assert_no_structural_secrets(&Value::Module(non_canonical.clone()))
            .expect_err("the egress applies the receiver's proof")
            .code(),
        "rpc/payload"
    );
    assert_eq!(
        redact_value(Value::Module(non_canonical)),
        Value::Secret,
        "a redacting caller does not receive an image no receiver would install"
    );
}

/// The depth walk roots at 0 and applies the conversion's rule, so a value it
/// accepts converts and encodes; one it refuses would have been truncated.
#[test]
fn the_depth_walk_agrees_with_the_conversion() {
    let limit = active_rpc::wire::MAX_VALUE_DEPTH;
    let mut value = ActiveValue::Null;
    for _ in 0..limit {
        value = ActiveValue::Array(vec![value]);
    }
    assert!(
        !active_value_too_deep(&value, limit),
        "a wire-legal 64-container value must not be refused"
    );
    let converted = from_active_value(&value);
    let envelope = active_rpc::wire::Envelope::request(
        1,
        "value",
        vec![active_rpc::value::Arg::Value(converted.clone())],
    );
    let bytes = envelope.encode().expect("the accepted value encodes");
    let back = active_rpc::wire::Envelope::decode(&bytes).expect("the encoded envelope decodes");
    assert_eq!(back.method, "value");
    assert_eq!(back.first_value(), Some(&converted));

    // One more container is past the conversion's cap.
    let mut deeper = ActiveValue::Null;
    for _ in 0..=limit {
        deeper = ActiveValue::Array(vec![deeper]);
    }
    assert!(
        active_value_too_deep(&deeper, limit),
        "a container at the cap would be truncated"
    );

    // A duration at the cap becomes a map whose entries would sit past it.
    let mut duration = ActiveValue::DurationMs(5);
    for _ in 0..limit {
        duration = ActiveValue::Array(vec![duration]);
    }
    assert!(
        active_value_too_deep(&duration, limit),
        "a synthetic map at the cap cannot encode its entries"
    );
}

/// L-P63: an Instant crosses the RPC value layer as the agent wire wrapper
/// (`{"$active.instant": {"epoch_s": <epoch>}}`); Active Infinity has no
/// Instant value, so the wrapper is the only representation a caller sees.
#[test]
fn an_instant_crosses_as_the_agent_wire_wrapper() {
    let converted = from_active_value(&ActiveValue::Instant(1_796_688_000));
    let Value::Map(map) = converted else {
        panic!("instant converts to a map");
    };
    assert_eq!(map.len(), 1);
    let Value::Map(inner) = map.get("$active.instant").expect("wrapper key") else {
        panic!("inner wrapper is a map");
    };
    assert_eq!(inner.get("epoch_s"), Some(&Value::Int(1_796_688_000)));

    // Nested inside arrays and tables keeps the same wrapper.
    let nested = from_active_value(&ActiveValue::Array(vec![ActiveValue::Table(
        indexmap::IndexMap::from([("t".to_string(), ActiveValue::Instant(0))]),
    )]));
    let Value::List(items) = nested else {
        panic!("array converts to a list");
    };
    let Value::Map(row) = &items[0] else {
        panic!("table converts to a map");
    };
    let Value::Map(wrapper) = row.get("t").expect("t") else {
        panic!("nested wrapper is a map");
    };
    let Value::Map(inner) = wrapper.get("$active.instant").expect("wrapper key") else {
        panic!("nested inner wrapper is a map");
    };
    assert_eq!(inner.get("epoch_s"), Some(&Value::Int(0)));

    // The depth walk accounts for the wrapper's two levels: at `limit - 1`
    // arrays the inner map's child would sit one past the wire ceiling, while
    // `limit - 2` arrays still convert and encode.
    let limit = active_rpc::wire::MAX_VALUE_DEPTH;
    let mut deep = ActiveValue::Instant(0);
    for _ in 0..limit {
        deep = ActiveValue::Array(vec![deep]);
    }
    assert!(active_value_too_deep(&deep, limit));
    let mut edge = ActiveValue::Instant(0);
    for _ in 0..limit - 1 {
        edge = ActiveValue::Array(vec![edge]);
    }
    assert!(
        active_value_too_deep(&edge, limit),
        "a two-level wrapper at limit - 1 cannot encode its inner map"
    );
    fn leaf_of(mut value: &Value) -> &Value {
        while let Value::List(items) = value {
            value = items.first().expect("list non-empty");
        }
        value
    }
    // Direct conversion truncates the synthetic wrapper past the ceiling
    // instead of emitting frames the wire reader rejects.
    let truncated = from_active_value(&edge);
    assert!(
        matches!(leaf_of(&truncated), Value::Null),
        "the limit - 1 Instant leaf is truncated to Null, got {:?}",
        leaf_of(&truncated)
    );
    let envelope = active_rpc::wire::Envelope::request(
        1,
        "value",
        vec![active_rpc::value::Arg::Value(truncated)],
    );
    envelope
        .encode()
        .expect("a truncated synthetic wrapper encodes");
    let mut legal = ActiveValue::Instant(0);
    for _ in 0..limit - 2 {
        legal = ActiveValue::Array(vec![legal]);
    }
    assert!(
        !active_value_too_deep(&legal, limit),
        "a two-level wrapper at limit - 2 is wire-legal"
    );
    let converted = from_active_value(&legal);
    match leaf_of(&converted) {
        Value::Map(outer) => {
            assert_eq!(outer.len(), 1);
            let Some(Value::Map(inner)) = outer.get("$active.instant") else {
                panic!("the limit - 2 leaf keeps the wrapper map: {outer:?}");
            };
            assert_eq!(inner.get("epoch_s"), Some(&Value::Int(0)));
        }
        other => panic!("the limit - 2 leaf must stay the wrapper, got {other:?}"),
    }
    let envelope = active_rpc::wire::Envelope::request(
        1,
        "value",
        vec![active_rpc::value::Arg::Value(converted)],
    );
    envelope
        .encode()
        .expect("a limit - 2 instant wrapper encodes");

    // The untainted Blob wrapper is two levels too: same boundary.
    let blob = ActiveValue::Blob {
        hash: [1u8; 32],
        size: 3,
        tainted: false,
        media_type: "text/plain".to_string(),
        payload: None,
    };
    let mut blob_edge = blob.clone();
    for _ in 0..limit - 1 {
        blob_edge = ActiveValue::Array(vec![blob_edge]);
    }
    assert!(
        active_value_too_deep(&blob_edge, limit),
        "a two-level blob wrapper at limit - 1 is refused"
    );
    assert!(
        matches!(leaf_of(&from_active_value(&blob_edge)), Value::Null),
        "the limit - 1 blob leaf is truncated to Null"
    );
    let mut blob_legal = blob;
    for _ in 0..limit - 2 {
        blob_legal = ActiveValue::Array(vec![blob_legal]);
    }
    assert!(
        !active_value_too_deep(&blob_legal, limit),
        "a two-level blob wrapper at limit - 2 is wire-legal"
    );
    let blob_converted = from_active_value(&blob_legal);
    match leaf_of(&blob_converted) {
        Value::Map(outer) => {
            assert!(outer.contains_key("$active.blob"), "{outer:?}");
        }
        other => panic!("the limit - 2 blob leaf keeps its wrapper, got {other:?}"),
    }
    let envelope = active_rpc::wire::Envelope::request(
        1,
        "value",
        vec![active_rpc::value::Arg::Value(blob_converted)],
    );
    envelope.encode().expect("a limit - 2 blob wrapper encodes");
}
