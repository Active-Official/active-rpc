//! RELAY-7: the document-transport adapter.
//!
//! Sends and receives an `active_core::envelope::DocumentEnvelope` over
//! Active RPC. The request carries the envelope as canonical Infinity bytes
//! in `wire::Envelope.payload`; the result travels back as exactly one RPC
//! `Value` in the response's `args` (spec/rpc-interop.md §2).
//!
//! The type lives in `active-core`; this module owns the wire conversions
//! because the canonical encoder lives in `active-infinity`, which
//! `active-core` must not depend on.

use active_core::envelope::{
    DocumentEnvelope, DocumentGas, DocumentGasBill, DocumentReceipt, FailureClass, ReceiptOutcome,
};
use active_core::ir::Value as CoreValue;
use active_core::types::Unit;
use active_infinity::{InfinityModule, Inode, SecretBytes};

use crate::error::Error;
use crate::value::{Arg, Value};
use crate::wire;

/// The sentinel first argument marking a document call.
///
/// Stable. Do not change it. A wire envelope whose single `Arg::Value` text is
/// not this string is not a document call.
pub const DOCUMENT_ENVELOPE_ARG: &str = "document-envelope";

/// The `wire::WireLimits::default().max_payload` ceiling the adapter checks
/// before constructing the request envelope.
pub const MAX_DOCUMENT_BYTES: usize = 32 * 1024 * 1024;

/// The deepest value the bridge carries; the same ceiling the wire applies.
const MAX_BRIDGE_DEPTH: usize = wire::MAX_VALUE_DEPTH;

/// Serialize a `DocumentEnvelope` to the canonical bytes carried in
/// `wire::Envelope.payload` on a request.
///
/// The envelope becomes an Active value table (the same shape `to_value`
/// produces), that value becomes an Infinity module, and the module is
/// encoded canonically. The bytes are checked against the 32 MiB payload
/// ceiling before they are returned.
pub fn to_canonical_bytes(envelope: &DocumentEnvelope) -> Result<Vec<u8>, Error> {
    let value = envelope.to_value();
    let mut module = InfinityModule::new();
    let root = push_value(&value, &mut module, 0)?;
    module.set_root(Some(root));
    let bytes = active_infinity::encode(&module)
        .map_err(|_| Error::Payload("invalid document envelope".into()))?;
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::BudgetExceeded("payload"));
    }
    Ok(bytes)
}

/// Decode the canonical bytes from `wire::Envelope.payload` back into a
/// `DocumentEnvelope`.
///
/// The bytes must be a canonical Infinity image; a non-canonical, truncated,
/// oversized, or non-envelope image is `Error::Payload("invalid document envelope".into())`.
pub fn from_canonical_bytes(bytes: &[u8]) -> Result<DocumentEnvelope, Error> {
    if bytes.is_empty() {
        return Err(Error::Payload("invalid document envelope".into()));
    }
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::BudgetExceeded("payload"));
    }
    active_infinity::validate_canonical(bytes, active_infinity::Limits::default())
        .map_err(|_| Error::Payload("invalid document envelope".into()))?;
    let module = active_infinity::decode(bytes)
        .map_err(|_| Error::Payload("invalid document envelope".into()))?;
    let root = module
        .root()
        .ok_or(Error::Payload("invalid document envelope".into()))?;
    let value = pull_value(&module, root, 0)?;
    DocumentEnvelope::from_value(&value)
        .map_err(|_| Error::Payload("invalid document envelope".into()))
}

/// Convert a result envelope to the one RPC `Value` a response carries.
///
/// Uses the existing Active→RPC conversion: secrets collapse to the marker,
/// blobs keep their identity, durations and quantities keep their map shape,
/// and Instants cross as the `$active.instant` wrapper map.
pub fn to_response_value(envelope: &DocumentEnvelope) -> Result<Value, Error> {
    Ok(crate::security::from_active_value(&envelope.to_value()))
}

/// Decode the single RPC `Value` a response carries back into a
/// `DocumentEnvelope`.
pub fn from_response_value(value: &Value) -> Result<DocumentEnvelope, Error> {
    let core = to_core_value(value, 0)?;
    DocumentEnvelope::from_value(&core)
        .map_err(|_| Error::Payload("invalid document envelope".into()))
}

/// Canonical Infinity bytes for a bare Active value (live-config snapshot
/// payloads need the same canonical form for their hash).
pub fn value_to_canonical_bytes(value: &CoreValue) -> Result<Vec<u8>, Error> {
    let mut module = InfinityModule::new();
    let root = push_value(value, &mut module, 0)?;
    module.set_root(Some(root));
    let bytes = active_infinity::encode(&module)
        .map_err(|_| Error::Payload("invalid document envelope".into()))?;
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::BudgetExceeded("payload"));
    }
    Ok(bytes)
}

/// Decode canonical Infinity bytes back into a bare Active value. Used by
/// the live-config journal, whose snapshot payloads reuse this encoding.
pub fn value_from_canonical_bytes(bytes: &[u8]) -> Result<CoreValue, Error> {
    if bytes.is_empty() || bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::Payload("invalid document envelope".into()));
    }
    active_infinity::validate_canonical(bytes, active_infinity::Limits::default())
        .map_err(|_| Error::Payload("invalid document envelope".into()))?;
    let module = active_infinity::decode(bytes)
        .map_err(|_| Error::Payload("invalid document envelope".into()))?;
    let root = module
        .root()
        .ok_or(Error::Payload("invalid document envelope".into()))?;
    pull_value(&module, root, 0)
}

/// Push one Active value as an Infinity node tree.
fn push_value(
    value: &CoreValue,
    module: &mut InfinityModule,
    depth: usize,
) -> Result<active_infinity::NodeId, Error> {
    if depth > MAX_BRIDGE_DEPTH {
        return Err(Error::Payload("invalid document envelope".into()));
    }
    let inode = match value {
        CoreValue::Null => Inode::Null,
        CoreValue::Bool(flag) => Inode::Bool(*flag),
        CoreValue::Int(number) => Inode::Int(*number),
        CoreValue::Float(number) => Inode::Float(*number),
        CoreValue::String(text) => Inode::Str(text.clone()),
        CoreValue::DurationMs(ms) => Inode::DurationMs(*ms),
        // L-P63: Active Infinity has no Instant value; the canonical
        // machine image refuses rather than lossy-encoding the epoch.
        CoreValue::Instant(_) => {
            return Err(Error::Payload(
                "Active Infinity has no Instant value".into(),
            ));
        }
        CoreValue::Quantity(amount, unit) => {
            let number = module
                .try_push(Inode::Float(*amount))
                .map_err(|_| Error::Payload("invalid document envelope".into()))?;
            Inode::Quantity {
                value: number,
                unit: active_infinity::UnitTag::from(unit),
            }
        }
        CoreValue::Array(items) => {
            let mut elements = Vec::with_capacity(items.len());
            for item in items {
                elements.push(push_value(item, module, depth + 1)?);
            }
            Inode::Array { elements }
        }
        CoreValue::Table(entries) => {
            let mut fields = Vec::with_capacity(entries.len());
            for (name, item) in entries {
                fields.push((name.clone(), push_value(item, module, depth + 1)?));
            }
            Inode::Table { fields }
        }
        // A secret never enters the canonical image as its plaintext; the
        // envelope's payload carries the marker (spec §3).
        CoreValue::Secret(_) => Inode::Secret(SecretBytes::from(active_core::secret::MARKER)),
        // A tainted blob's bytes, hash, size, and media type are all secret
        // material (the hash is a low-entropy oracle). Only presence may
        // cross, exactly like a secret.
        CoreValue::Blob { tainted: true, .. } => {
            Inode::Secret(SecretBytes::from(active_core::secret::MARKER))
        }
        CoreValue::Blob {
            hash,
            size,
            media_type,
            payload,
            ..
        } => Inode::Blob {
            hash: *hash,
            size: *size,
            tainted: false,
            media_type: media_type.clone(),
            payload: payload.clone(),
        },
    };
    module
        .try_push(inode)
        .map_err(|_| Error::Payload("invalid document envelope".into()))
}

/// Pull one Infinity value node into an Active value.
fn pull_value(
    module: &InfinityModule,
    id: active_infinity::NodeId,
    depth: usize,
) -> Result<CoreValue, Error> {
    if depth > MAX_BRIDGE_DEPTH {
        return Err(Error::Payload("invalid document envelope".into()));
    }
    let inode = module
        .get(id)
        .ok_or(Error::Payload("invalid document envelope".into()))?;
    Ok(match inode {
        Inode::Null => CoreValue::Null,
        Inode::Bool(flag) => CoreValue::Bool(*flag),
        Inode::Int(number) => CoreValue::Int(*number),
        Inode::Float(number) => CoreValue::Float(*number),
        Inode::Str(text) => CoreValue::String(text.clone()),
        Inode::DurationMs(ms) => CoreValue::DurationMs(*ms),
        Inode::Quantity { value, unit } => {
            let Inode::Float(amount) = module
                .get(*value)
                .ok_or(Error::Payload("invalid document envelope".into()))?
            else {
                return Err(Error::Payload("invalid document envelope".into()));
            };
            CoreValue::Quantity(*amount, Unit::from(unit))
        }
        Inode::Array { elements } => {
            let mut items = Vec::with_capacity(elements.len());
            for element in elements {
                items.push(pull_value(module, *element, depth + 1)?);
            }
            CoreValue::Array(items)
        }
        Inode::Table { fields } => {
            let mut entries = indexmap::IndexMap::with_capacity(fields.len());
            for (name, field) in fields {
                entries.insert(name.clone(), pull_value(module, *field, depth + 1)?);
            }
            CoreValue::Table(entries)
        }
        // Never resurrect secret bytes: a decoded secret is the marker.
        Inode::Secret(_) | Inode::SecretRef { .. } => CoreValue::Secret(zeroize::Zeroizing::new(
            active_core::secret::MARKER.to_string(),
        )),
        Inode::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload,
        } => CoreValue::Blob {
            hash: *hash,
            size: *size,
            tainted: *tainted,
            media_type: media_type.clone(),
            payload: payload.clone(),
        },
        // Authorization and schema nodes are not envelope values.
        _ => return Err(Error::Payload("invalid document envelope".into())),
    })
}

/// Convert an RPC value back into an Active value (the response decode side).
fn to_core_value(value: &Value, depth: usize) -> Result<CoreValue, Error> {
    if depth > MAX_BRIDGE_DEPTH {
        return Err(Error::Payload("invalid document envelope".into()));
    }
    Ok(match value {
        Value::Null => CoreValue::Null,
        Value::Bool(flag) => CoreValue::Bool(*flag),
        Value::Int(number) => CoreValue::Int(*number),
        Value::Float(number) => CoreValue::Float(*number),
        Value::Text(text) => CoreValue::String(text.clone()),
        Value::List(items) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(to_core_value(item, depth + 1)?);
            }
            CoreValue::Array(values)
        }
        Value::Map(entries) => {
            if let Some(blob) = blob_from_map(entries)? {
                return Ok(blob);
            }
            let mut table = indexmap::IndexMap::with_capacity(entries.len());
            for (key, item) in entries {
                table.insert(key.clone(), to_core_value(item, depth + 1)?);
            }
            CoreValue::Table(table)
        }
        Value::Secret => CoreValue::Secret(zeroize::Zeroizing::new(
            active_core::secret::MARKER.to_string(),
        )),
        // Neither a module nor a path is an envelope shape.
        Value::Module(_) | Value::Path(_) => {
            return Err(Error::Payload("invalid document envelope".into()))
        }
    })
}

/// Receive one decoded document call and produce the result envelope.
///
/// The request's payload member carries the document source. The receiver
/// parses and evaluates its own copy (never the sender's bytes), under its
/// own budget and gate; the answer is always a v2 envelope, clean or failed.
///
/// `provider` is reserved for include loaders; v1 evaluates only the
/// receiver's own parse of the payload member.
pub fn receive_document(
    envelope: &wire::Envelope,
    provider: &mut crate::domain::ModuleProvider,
    budget: &crate::budget::Budget,
) -> Result<DocumentEnvelope, Error> {
    let _ = provider;
    if envelope.kind != wire::Kind::Request {
        return Err(Error::Payload(
            "a document call must be a request envelope".into(),
        ));
    }
    if envelope.method != "evaluate" {
        return Err(Error::Payload(
            "a document call must use the evaluate method".into(),
        ));
    }
    let sentinel = matches!(
        envelope.args.as_slice(),
        [Arg::Value(Value::Text(text))] if text == DOCUMENT_ENVELOPE_ARG
    );
    if !sentinel {
        return Err(Error::Payload(
            "the envelope is not a document call (sentinel missing)".into(),
        ));
    }
    let request = from_canonical_bytes(&envelope.payload)?;
    if let Err(error) = request.validate() {
        return Ok(failed_envelope(
            FailureClass::Validation,
            codes_of(&error),
            budget,
            None,
            None,
        ));
    }
    let source = match &request.payload {
        CoreValue::String(source) => source.clone(),
        _ => {
            return Ok(failed_envelope(
                FailureClass::Validation,
                vec!["E042".to_string()],
                budget,
                None,
                None,
            ))
        }
    };
    let module = match active_core::parse(&source, "document") {
        Ok(module) => module,
        Err(diagnostics) => {
            let codes = diagnostics.iter().map(|d| d.code.clone()).collect();
            return Ok(failed_envelope(
                FailureClass::Parse,
                codes,
                budget,
                None,
                None,
            ));
        }
    };
    let active_budget = budget.to_active_budget();
    let mut engine = active_core::Engine::hermetic();
    engine.budget = active_budget;
    engine.envelope_gate =
        Some(active_core::envelope::EnvelopeGate::shipped().with_required_capabilities());
    let profile = active_core::secret::SecretProfile::analyze_with_profile(&module, None);
    match engine.evaluate(&module) {
        Ok((value, diagnostics)) => {
            let payload = active_core::convert::redact_value(&profile, &value).into_value();
            let tainted = active_core::envelope::payload_tainted(&payload);
            let schema_version = active_core::envelope::document_schema_version(&module);
            let result = active_core::envelope::bound_content_hash(
                &payload,
                schema_version.as_deref(),
                None,
                &active_budget,
                module.mode,
                Some("strict"),
                tainted,
            );
            let gas = gas_reading(&module, &active_budget, &profile, false, None);
            let closed = closed_tables_value(&module, &payload);
            let receipt = DocumentReceipt {
                outcome: ReceiptOutcome::Clean,
                failure_class: None,
                diagnostics: diagnostics.clone(),
                result: Some(result.clone()),
                schema_version,
                profile: None,
                mode: Some(module.mode),
                budget: Some(active_budget),
                gas: Some(gas),
                effects: Some(CoreValue::String("unknown".into())),
                include_resolutions: None,
                applied: None,
                document_clean: None,
                attenuation: None,
                closed_tables: closed,
            };
            Ok(DocumentEnvelope {
                version: "2.0.0".into(),
                profile: "strict".into(),
                capabilities: Some(vec!["evaluate".into()]),
                tainted,
                payload,
                budget: None,
                diagnostics,
                repair: None,
                receipt: Some(receipt),
                sender: None,
                result: Some(result),
            })
        }
        Err(error) => {
            let codes = codes_of(&error);
            let class = failure_class(&error);
            let gas = match &error {
                active_core::EvalError::BudgetExceeded { kind, .. } => Some(gas_reading(
                    &module,
                    &active_budget,
                    &profile,
                    true,
                    Some(limit_field(*kind)),
                )),
                _ => None,
            };
            Ok(failed_envelope(
                class,
                codes,
                budget,
                gas,
                Some(module.mode),
            ))
        }
    }
}

/// Send a document envelope for evaluation and return the result envelope.
///
/// The request carries the canonical bytes in its payload, the sentinel as
/// its only argument, and a fresh descriptor for `cap`. The caller drives
/// the transport; the response must be a `Kind::Response` carrying exactly
/// one value.
pub fn send_document(
    agent: &crate::kernel::Agent,
    _lane: crate::lane::LaneId,
    cap: &crate::cap::CapHandle,
    envelope: &DocumentEnvelope,
    transport: &mut dyn crate::transport::Transport,
) -> Result<DocumentEnvelope, Error> {
    envelope
        .validate()
        .map_err(|_| Error::InvalidArgument("the document envelope is malformed"))?;
    let bytes = to_canonical_bytes(envelope)?;
    static NEXT_REQUEST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let request_id = NEXT_REQUEST.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut request = wire::Envelope::request(
        request_id,
        "evaluate",
        vec![Arg::text(DOCUMENT_ENVELOPE_ARG)],
    );
    request.payload = bytes;
    request.caps = vec![agent.descriptor_for(cap, "evaluate")?];
    request.read_only = true;
    request.redact = envelope.tainted;
    transport.send(&request)?;
    let response = loop {
        match transport.recv()? {
            Some(response) if response.answers(request_id) => break response,
            Some(_) => continue,
            None => return Err(Error::Timeout),
        }
    };
    if response.kind == wire::Kind::Error {
        return Err(Error::Provider {
            code: response.method,
        });
    }
    let value = result_value(&response)?;
    from_response_value(value)
}

fn codes_of(error: &active_core::EvalError) -> Vec<String> {
    match error {
        active_core::EvalError::ValidationFailed { diagnostics } => {
            diagnostics.iter().map(|d| d.code.clone()).collect()
        }
        other => vec![other.code().to_string()],
    }
}

fn failure_class(error: &active_core::EvalError) -> FailureClass {
    match error {
        active_core::EvalError::BudgetExceeded { .. } => FailureClass::Budget,
        active_core::EvalError::ValidationFailed { diagnostics } => {
            if diagnostics.iter().any(|d| {
                matches!(
                    d.code.as_str(),
                    "E033" | "E034" | "E035" | "E036" | "E042" | "E043" | "E044"
                )
            }) {
                FailureClass::Validation
            } else {
                FailureClass::Other
            }
        }
        other => {
            let code = other.code();
            if code.starts_with('X') {
                FailureClass::Budget
            } else if code.starts_with('E') {
                FailureClass::Validation
            } else {
                FailureClass::Other
            }
        }
    }
}

fn limit_field(kind: active_core::eval::BudgetKind) -> String {
    use active_core::eval::BudgetKind;
    match kind {
        BudgetKind::Nodes => "nodes",
        BudgetKind::WallClock => "wall_ms",
        BudgetKind::Depth => "depth",
        BudgetKind::ArrayLength => "array_len",
        BudgetKind::Keys => "keys",
        BudgetKind::ValueSize | BudgetKind::TotalSize => "value_size",
    }
    .to_string()
}

/// A failed result envelope. `gas` is present only for a post-evaluation
/// budget failure (gate and parse refusals omit it, per budgets.md §2d).
fn failed_envelope(
    class: FailureClass,
    codes: Vec<String>,
    budget: &crate::budget::Budget,
    gas: Option<DocumentGas>,
    mode: Option<active_core::ir::Mode>,
) -> DocumentEnvelope {
    let diagnostics: Vec<active_core::Diagnostic> = codes
        .iter()
        .map(|code| active_core::Diagnostic {
            severity: active_core::diag::Severity::Error,
            code: code.clone(),
            message: String::new(),
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        })
        .collect();
    let receipt = DocumentReceipt {
        outcome: ReceiptOutcome::Failed,
        failure_class: Some(class),
        diagnostics: diagnostics.clone(),
        result: None,
        schema_version: None,
        profile: None,
        mode,
        budget: Some(budget.to_active_budget()),
        gas,
        effects: None,
        include_resolutions: None,
        applied: None,
        document_clean: None,
        attenuation: None,
        closed_tables: None,
    };
    DocumentEnvelope {
        version: "2.0.0".into(),
        profile: "strict".into(),
        capabilities: Some(vec!["evaluate".into()]),
        tainted: false,
        payload: CoreValue::Null,
        budget: None,
        diagnostics,
        repair: None,
        receipt: Some(receipt),
        sender: None,
        result: None,
    }
}

fn gas_reading(
    module: &active_core::Module,
    budget: &active_core::eval::Budget,
    profile: &active_core::secret::SecretProfile,
    overrun: bool,
    limit_field: Option<String>,
) -> DocumentGas {
    let gas = active_core::eval::cost::gas_model(
        module,
        budget,
        &active_core::eval::Demand::All,
        profile,
        None,
    );
    let nodes = CoreValue::Array(
        gas.nodes
            .iter()
            .map(|node| {
                let mut row = indexmap::IndexMap::new();
                row.insert(
                    "path".to_string(),
                    node.path
                        .as_deref()
                        .map(|path| CoreValue::String(profile.redact_path(path)))
                        .unwrap_or(CoreValue::Null),
                );
                row.insert("node".to_string(), CoreValue::Int(i64::from(node.node)));
                row.insert(
                    "class".to_string(),
                    CoreValue::String(node.class.name().to_string()),
                );
                row.insert(
                    "depth".to_string(),
                    CoreValue::Int(node.depth.min(i64::MAX as u64) as i64),
                );
                row.insert(
                    "charged_units".to_string(),
                    CoreValue::Int(node.charged_units.min(i64::MAX as u64) as i64),
                );
                row.insert("reason".to_string(), CoreValue::String(node.reason.clone()));
                CoreValue::Table(row)
            })
            .collect(),
    );
    let limit = if active_core::eval::Budget::is_unlimited(gas.limit) {
        None
    } else {
        Some(gas.limit)
    };
    let bill = if overrun {
        DocumentGasBill::Unknown
    } else {
        DocumentGasBill::Known {
            nodes,
            parse: gas.parse_units,
            resolve: gas.resolve_units,
            dynamic: gas.dynamic_units,
            other: gas.other_units,
            total: gas.total,
            truncated: gas.truncated,
        }
    };
    DocumentGas {
        parse: gas.parse_units,
        resolve: gas.resolve_units,
        materialise: gas.materialise_units,
        total: gas.total,
        limit,
        bill,
        overrun,
        limit_field,
        materialise_static: true,
    }
}

fn closed_tables_value(module: &active_core::Module, payload: &CoreValue) -> Option<CoreValue> {
    let closed = active_core::envelope::closed_tables(module, payload);
    if closed.is_empty() {
        return None;
    }
    Some(CoreValue::Array(
        closed
            .into_iter()
            .map(|fact| {
                let mut table = indexmap::IndexMap::new();
                table.insert("path".to_string(), CoreValue::String(fact.path));
                table.insert(
                    "keys".to_string(),
                    CoreValue::Array(fact.keys.into_iter().map(CoreValue::String).collect()),
                );
                CoreValue::Table(table)
            })
            .collect(),
    ))
}

/// Reconstruct a blob identity from the `$active.blob` response map, or
/// `None` when the map is not that shape. A tainted marker is a
/// `Value::Secret`, so a `$active.blob` claiming `tainted: true` is refused.
fn blob_from_map(
    entries: &std::collections::BTreeMap<String, Value>,
) -> Result<Option<CoreValue>, Error> {
    let Some(Value::Map(fields)) = entries.get("$active.blob") else {
        return Ok(None);
    };
    if entries.len() != 1 {
        return Ok(None);
    }
    let (Some(Value::Text(hash)), Some(Value::Int(size)), Some(Value::Text(media_type))) = (
        fields.get("hash"),
        fields.get("size"),
        fields.get("media_type"),
    ) else {
        return Err(Error::Payload("invalid document envelope".into()));
    };
    if matches!(fields.get("tainted"), Some(Value::Bool(true))) {
        return Err(Error::Payload("invalid document envelope".into()));
    }
    let hex = hash
        .strip_prefix("blake3:")
        .ok_or_else(|| Error::Payload("invalid document envelope".into()))?;
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::Payload("invalid document envelope".into()));
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let pair = &hex[index * 2..index * 2 + 2];
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| Error::Payload("invalid document envelope".into()))?;
    }
    if *size < 0 {
        return Err(Error::Payload("invalid document envelope".into()));
    }
    Ok(Some(CoreValue::Blob {
        hash: bytes,
        size: *size as u64,
        tainted: false,
        media_type: media_type.clone(),
        payload: None,
    }))
}

/// The single result value of a document response. A non-response frame is
/// a wire error, never a document envelope.
fn result_value(response: &wire::Envelope) -> Result<&Value, Error> {
    if response.kind != wire::Kind::Response {
        return Err(Error::Wire("expected a document response envelope"));
    }
    match response.args.as_slice() {
        [Arg::Value(value)] => Ok(value),
        _ => Err(Error::Wire(
            "a document response must carry exactly one value",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use active_core::envelope::{DocumentReceipt, ReceiptOutcome};
    use active_core::ir::Mode;

    fn envelope() -> DocumentEnvelope {
        DocumentEnvelope {
            version: "2.0.0".into(),
            profile: "strict".into(),
            capabilities: Some(vec!["evaluate".into()]),
            tainted: false,
            payload: CoreValue::Table(indexmap::IndexMap::from([
                ("ok".to_string(), CoreValue::Bool(true)),
                ("port".to_string(), CoreValue::Int(8080)),
                (
                    "timeout".to_string(),
                    CoreValue::Table(indexmap::IndexMap::from([(
                        "ms".to_string(),
                        CoreValue::Int(30_000),
                    )])),
                ),
            ])),
            budget: None,
            diagnostics: Vec::new(),
            repair: None,
            receipt: Some(DocumentReceipt {
                outcome: ReceiptOutcome::Clean,
                failure_class: None,
                diagnostics: Vec::new(),
                result: Some(format!("sha256:{}", "a".repeat(64))),
                schema_version: Some("1.0.0".into()),
                profile: None,
                mode: Some(Mode::Data),
                budget: None,
                gas: None,
                effects: None,
                include_resolutions: None,
                applied: None,
                document_clean: None,
                attenuation: None,
                closed_tables: None,
            }),
            sender: None,
            result: Some(format!("sha256:{}", "a".repeat(64))),
        }
    }

    #[test]
    fn canonical_bytes_round_trip_the_envelope() {
        let original = envelope();
        let bytes = to_canonical_bytes(&original).expect("encode");
        assert!(!bytes.is_empty());
        let decoded = from_canonical_bytes(&bytes).expect("decode");
        assert_eq!(decoded, original);
        decoded.validate().expect("valid");
    }

    #[test]
    fn non_canonical_and_oversized_bytes_are_refused() {
        let mut bytes = to_canonical_bytes(&envelope()).expect("encode");
        bytes.push(0);
        assert_eq!(
            from_canonical_bytes(&bytes),
            Err(Error::Payload("invalid document envelope".into()))
        );

        let oversized = vec![0u8; MAX_DOCUMENT_BYTES + 1];
        assert_eq!(
            from_canonical_bytes(&oversized),
            Err(Error::BudgetExceeded("payload"))
        );
    }

    #[test]
    fn response_value_round_trips_and_redacts_secrets() {
        let mut original = envelope();
        original.payload = CoreValue::Table(indexmap::IndexMap::from([
            (
                "token".to_string(),
                CoreValue::Secret(zeroize::Zeroizing::new("hunter2".into())),
            ),
            (
                "duration".to_string(),
                CoreValue::Table(indexmap::IndexMap::from([(
                    "ms".to_string(),
                    CoreValue::Int(5),
                )])),
            ),
        ]));
        let rpc = to_response_value(&original).expect("to rpc");
        let debug = format!("{rpc:?}");
        assert!(!debug.contains("hunter2"), "{debug}");
        let decoded = from_response_value(&rpc).expect("from rpc");
        assert_eq!(decoded, original);
        assert!(!decoded.tainted);
    }

    /// L-P63: Active Infinity has no Instant value; the canonical image
    /// refuses rather than lossy-encoding the epoch, at any depth.
    #[test]
    fn instant_values_are_refused_by_the_infinity_image() {
        let refused = Err(Error::Payload(
            "Active Infinity has no Instant value".into(),
        ));
        assert_eq!(
            value_to_canonical_bytes(&CoreValue::Instant(1_796_688_000)),
            refused
        );
        let nested = CoreValue::Table(indexmap::IndexMap::from([(
            "arr".to_string(),
            CoreValue::Array(vec![CoreValue::Instant(0)]),
        )]));
        assert_eq!(value_to_canonical_bytes(&nested), refused);
    }

    /// L-P63: the RPC document adapter has no clock member; a clock.now read
    /// is E056-requires, carried as a failed envelope (never a clock supplied
    /// through the envelope, budget, capability or effect).
    #[test]
    fn clock_now_over_the_document_adapter_is_e056() {
        let request = request_envelope("a = clock.now\n");
        let mut provider = crate::domain::ModuleProvider::new();
        let result = receive_document(&request, &mut provider, &crate::budget::Budget::default())
            .expect("receive");
        let receipt = result.receipt.as_ref().expect("receipt");
        assert_eq!(receipt.outcome, ReceiptOutcome::Failed);
        assert_eq!(receipt.failure_class, Some(FailureClass::Validation));
        assert!(
            result.diagnostics.iter().any(|d| d.code == "E056"),
            "{:?}",
            result.diagnostics
        );
        assert!(matches!(result.payload, CoreValue::Null));
        assert!(result.result.is_none());
        assert!(receipt.gas.is_none());
    }

    #[test]
    fn garbage_bytes_are_refused() {
        let bytes = b"not an infinity image";
        assert_eq!(
            from_canonical_bytes(bytes),
            Err(Error::Payload("invalid document envelope".into()))
        );
    }

    fn request_envelope(source: &str) -> wire::Envelope {
        let envelope = DocumentEnvelope {
            version: "2.0.0".into(),
            profile: "strict".into(),
            capabilities: Some(vec!["evaluate".into()]),
            tainted: false,
            payload: CoreValue::String(source.to_string()),
            budget: None,
            diagnostics: Vec::new(),
            repair: None,
            receipt: None,
            sender: None,
            result: None,
        };
        let bytes = to_canonical_bytes(&envelope).expect("encode request");
        let mut request =
            wire::Envelope::request(7, "evaluate", vec![Arg::text(DOCUMENT_ENVELOPE_ARG)]);
        request.payload = bytes;
        request
    }

    #[test]
    fn receive_evaluates_and_builds_a_clean_receipt() {
        let request = request_envelope("port = 8080\n");
        let mut provider = crate::domain::ModuleProvider::new();
        let result = receive_document(&request, &mut provider, &crate::budget::Budget::default())
            .expect("receive");
        let CoreValue::Table(payload) = &result.payload else {
            panic!("payload is not a table: {:?}", result.payload);
        };
        assert!(matches!(payload.get("port"), Some(CoreValue::Int(8080))));
        let receipt = result.receipt.as_ref().expect("receipt");
        assert_eq!(receipt.outcome, ReceiptOutcome::Clean);
        assert!(receipt
            .result
            .as_deref()
            .unwrap_or("")
            .starts_with("sha256:"));
        assert_eq!(result.result, receipt.result);
        let gas = receipt.gas.as_ref().expect("gas");
        assert!(!gas.overrun);
        assert_eq!(
            gas.total,
            gas.parse + gas.resolve + gas.materialise,
            "gas total reconciles"
        );
        let DocumentGasBill::Known {
            nodes,
            parse,
            resolve,
            dynamic,
            other,
            total,
            ..
        } = &gas.bill
        else {
            panic!("a clean run has a known bill");
        };
        let CoreValue::Array(rows) = nodes else {
            panic!("bill nodes is a ranking")
        };
        let ranked: u64 = rows
            .iter()
            .map(|row| {
                let CoreValue::Table(fields) = row else {
                    panic!("row")
                };
                match fields.get("charged_units") {
                    Some(CoreValue::Int(units)) if *units >= 0 => *units as u64,
                    other => panic!("charged units: {other:?}"),
                }
            })
            .sum();
        assert_eq!(
            parse + resolve + dynamic + other + ranked,
            *total,
            "the bill reconciles"
        );
        assert_eq!(*total, gas.total);

        let rpc = to_response_value(&result).expect("to rpc");
        let decoded = from_response_value(&rpc).expect("from rpc");
        assert_eq!(decoded, result);
    }

    #[test]
    fn receive_turns_a_budget_refusal_into_a_failed_envelope() {
        let request = request_envelope("a = [1, 2, 3]\nb = [4, 5, 6]\n");
        let mut provider = crate::domain::ModuleProvider::new();
        let budget = crate::budget::Budget {
            max_nodes: 1,
            ..crate::budget::Budget::default()
        };
        let result = receive_document(&request, &mut provider, &budget).expect("receive");
        let receipt = result.receipt.as_ref().expect("receipt");
        assert_eq!(receipt.outcome, ReceiptOutcome::Failed);
        assert_eq!(receipt.failure_class, Some(FailureClass::Budget));
        let gas = receipt.gas.as_ref().expect("a budget refusal carries gas");
        assert!(gas.overrun);
        assert_eq!(gas.limit_field.as_deref(), Some("nodes"));
        assert_eq!(gas.bill, DocumentGasBill::Unknown);
        assert!(matches!(result.payload, CoreValue::Null));
        assert!(result.result.is_none());
    }

    #[test]
    fn a_tainted_blob_never_enters_the_canonical_image() {
        let mut envelope = envelope();
        envelope.payload = CoreValue::Blob {
            hash: [0xAA; 32],
            size: 7,
            tainted: true,
            media_type: "text/plain".into(),
            payload: Some(b"secret!".to_vec()),
        };
        let bytes = to_canonical_bytes(&envelope).expect("encode");
        assert!(
            !bytes.windows(7).any(|window| window == b"secret!"),
            "the tainted payload crossed"
        );
        let decoded = from_canonical_bytes(&bytes).expect("decode");
        assert!(
            matches!(decoded.payload, CoreValue::Secret(_)),
            "a tainted blob decodes as presence only: {:?}",
            decoded.payload
        );
    }

    #[test]
    fn an_untainted_blob_round_trips_through_the_response_value() {
        let mut envelope = envelope();
        envelope.payload = CoreValue::Blob {
            hash: [0x11; 32],
            size: 5,
            tainted: false,
            media_type: "application/octet-stream".into(),
            payload: None,
        };
        let rpc = to_response_value(&envelope).expect("to rpc");
        let decoded = from_response_value(&rpc).expect("from rpc");
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn a_non_response_frame_is_a_wire_error() {
        let request =
            wire::Envelope::request(1, "evaluate", vec![Arg::text(DOCUMENT_ENVELOPE_ARG)]);
        assert!(matches!(result_value(&request), Err(Error::Wire(_))));
        let hello = wire::Envelope {
            kind: wire::Kind::Hello,
            ..wire::Envelope::response(1, Value::Null)
        };
        assert!(matches!(result_value(&hello), Err(Error::Wire(_))));
    }

    #[test]
    fn a_descriptor_for_evaluate_requires_the_method_grant() {
        let agent = crate::kernel::Agent::with_secret([0x45; 32]);
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Str("evaluate-target".to_string()));
        module.set_root(Some(root));
        let mut provider = crate::domain::ModuleProvider::new();
        let object = provider.install(module).expect("install");
        let provider_id = agent.register(Box::new(provider)).expect("register");
        let cap = agent
            .mint(provider_id, object, crate::cap::CapAttrs::new(&["why"]))
            .expect("cap");
        assert!(agent.descriptor(&cap).is_ok());
        assert!(matches!(
            agent.descriptor_for(&cap, "evaluate"),
            Err(Error::MethodNotGranted { .. })
        ));
    }

    #[test]
    fn send_document_round_trips_over_a_loopback_transport() {
        use std::collections::VecDeque;

        struct Loopback {
            provider: crate::domain::ModuleProvider,
            queued: VecDeque<wire::Envelope>,
        }
        impl crate::transport::Transport for Loopback {
            fn name(&self) -> &'static str {
                "loopback-document"
            }
            fn send(&mut self, envelope: &wire::Envelope) -> Result<(), crate::error::Error> {
                let budget = crate::budget::Budget::default();
                let result = receive_document(envelope, &mut self.provider, &budget)?;
                let value = to_response_value(&result)?;
                self.queued
                    .push_back(wire::Envelope::response(envelope.request_id, value));
                Ok(())
            }
            fn recv(&mut self) -> Result<Option<wire::Envelope>, crate::error::Error> {
                Ok(self.queued.pop_front())
            }
        }

        let agent = crate::kernel::Agent::with_secret([0x46; 32]);
        let mut provider = crate::domain::ModuleProvider::new();
        let mut target = InfinityModule::new();
        let root = target.push(Inode::Str("evaluate-target".to_string()));
        target.set_root(Some(root));
        let object = provider.install(target).expect("install");
        let provider_id = agent.register(Box::new(provider)).expect("register");
        let cap = agent
            .mint(
                provider_id,
                object,
                crate::cap::CapAttrs::new(&["evaluate"]),
            )
            .expect("cap");
        let lane = agent
            .create_lane("document", crate::budget::Budget::default())
            .expect("lane");
        let request = DocumentEnvelope {
            version: "2.0.0".into(),
            profile: "strict".into(),
            capabilities: Some(vec!["evaluate".into()]),
            tainted: false,
            payload: CoreValue::String("port = 8080\n".into()),
            budget: None,
            diagnostics: Vec::new(),
            repair: None,
            receipt: None,
            sender: None,
            result: None,
        };
        let mut transport = Loopback {
            provider: crate::domain::ModuleProvider::new(),
            queued: VecDeque::new(),
        };
        let result = send_document(&agent, lane, &cap, &request, &mut transport).expect("send");
        let receipt = result.receipt.as_ref().expect("receipt");
        assert_eq!(receipt.outcome, ReceiptOutcome::Clean);
        assert!(matches!(result.payload, CoreValue::Table(_)));
    }

    #[test]
    fn a_revoked_capability_gets_no_descriptor() {
        let agent = crate::kernel::Agent::with_secret([0x44; 32]);
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Str("evaluate-target".to_string()));
        module.set_root(Some(root));
        let mut provider = crate::domain::ModuleProvider::new();
        let object = provider.install(module).expect("install");
        let provider_id = agent.register(Box::new(provider)).expect("register");
        let cap = agent
            .mint(
                provider_id,
                object,
                crate::cap::CapAttrs::new(&["evaluate"]),
            )
            .expect("cap");
        assert!(agent.descriptor(&cap).is_ok());
        agent.revoke(&cap).expect("revoke");
        assert!(matches!(agent.descriptor(&cap), Err(Error::Revoked(_))));
    }
}
