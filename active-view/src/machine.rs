//! The machine view: one canonical Active Infinity image.

use active_core::convert::redact_value;
use active_core::{Budget, Module, Value};

use crate::{
    budget_i64, collapse_tainted, content_hash, mode_str, schema_value, table, ViewBytes,
    ViewError, ViewMetadata, ViewOptions,
};

/// Active-RPC's canonical document image ceiling.
const MACHINE_IMAGE_CEILING: u64 = 32 * 1024 * 1024;

fn budget_table(budget: &Budget) -> Value {
    table(vec![
        (
            "array_len".to_string(),
            Value::Int(budget_i64(budget.max_array_len)),
        ),
        (
            "depth".to_string(),
            Value::Int(budget_i64(budget.max_depth)),
        ),
        ("keys".to_string(), Value::Int(budget_i64(budget.max_keys))),
        (
            "nodes".to_string(),
            Value::Int(budget_i64(budget.max_nodes)),
        ),
        (
            "total_size".to_string(),
            Value::Int(budget_i64(budget.max_total_value_size)),
        ),
        (
            "value_size".to_string(),
            Value::Int(budget_i64(budget.max_value_size)),
        ),
        (
            "wall_ms".to_string(),
            Value::Int(budget_i64(budget.max_wall_ms)),
        ),
    ])
}

fn contains_instant(value: &Value) -> bool {
    // Exhaustive on purpose: a new container variant must be a compile
    // error here, never a silent bypass of the X009 refusal.
    match value {
        Value::Instant(_) => true,
        Value::Array(items) => items.iter().any(contains_instant),
        Value::Table(fields) => fields.values().any(contains_instant),
        Value::Null
        | Value::Bool(_)
        | Value::Int(_)
        | Value::Float(_)
        | Value::String(_)
        | Value::DurationMs(_)
        | Value::Quantity(..)
        | Value::Secret(_)
        | Value::Blob { .. } => false,
    }
}

pub(crate) fn render(
    module: &Module,
    value: &Value,
    metadata: &ViewMetadata<'_>,
    options: &ViewOptions,
) -> Result<ViewBytes, ViewError> {
    let redacted = redact_value(metadata.secret_profile, value);
    let collapsed = collapse_tainted(redacted.as_value());
    let stripped = active_core::convert::strip_blob_payloads(&collapsed);
    // L-P63 (CN-6): machine view refuses X009 if the value contains
    // Instant at any depth, BEFORE marshalling/ceiling measure (so an
    // over-ceiling machine value with Instant refuses X009, never X008;
    // an over-ceiling value with no Instant still refuses X008).
    if contains_instant(&stripped) {
        return Err(ViewError::X009);
    }

    let mut meta_entries = vec![("budget".to_string(), budget_table(&metadata.budget))];
    if let Some(capability) = metadata.capability {
        meta_entries.push((
            "capability".to_string(),
            Value::String(capability.as_str().to_string()),
        ));
    }
    meta_entries.push((
        "mode".to_string(),
        Value::String(mode_str(metadata.mode).to_string()),
    ));
    if let Some(profile) = &metadata.profile {
        meta_entries.push(("profile".to_string(), Value::String(profile.clone())));
    }
    if let Some(schema) = schema_value(module, metadata.secret_profile)? {
        meta_entries.push(("schema".to_string(), schema));
    }
    if let Some(version) = &metadata.schema_version {
        meta_entries.push(("schema_version".to_string(), Value::String(version.clone())));
    }
    meta_entries.push(("tainted".to_string(), Value::Bool(metadata.tainted)));
    let meta = table(meta_entries);

    let hash = content_hash(&collapsed, metadata);
    let wrapper = table(vec![
        ("content_hash".to_string(), Value::String(hash.clone())),
        ("metadata".to_string(), meta),
        ("value".to_string(), stripped),
        ("view".to_string(), Value::String("machine".to_string())),
    ]);

    let effective = options.max_view_bytes.min(MACHINE_IMAGE_CEILING);
    let bytes = match active_rpc::document::value_to_canonical_bytes(&wrapper) {
        Ok(bytes) => bytes,
        Err(active_rpc::Error::BudgetExceeded(_)) => {
            return Err(ViewError::X008 {
                surface: "machine",
                len: effective.saturating_add(1),
                ceiling: effective,
            });
        }
        Err(error) => return Err(ViewError::Machine(error)),
    };
    let len = bytes.len() as u64;
    if len > effective {
        return Err(ViewError::X008 {
            surface: "machine",
            len,
            ceiling: effective,
        });
    }
    Ok(ViewBytes {
        bytes,
        content_hash: Some(hash),
    })
}
