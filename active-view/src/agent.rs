//! The agent view: canonical JSON of the redacted value plus identity inputs.

use active_core::convert::{redact_value, value_to_json};
use active_core::envelope::canonical_json;
use active_core::{Budget, Module, Value};

use crate::{
    collapse_tainted, content_hash, mode_str, schema_json, ViewBytes, ViewError, ViewMetadata,
    ViewOptions,
};

fn budget_json(budget: &Budget) -> serde_json::Value {
    serde_json::json!({
        "array_len": budget.max_array_len,
        "depth": budget.max_depth,
        "keys": budget.max_keys,
        "nodes": budget.max_nodes,
        "total_size": budget.max_total_value_size,
        "value_size": budget.max_value_size,
        "wall_ms": budget.max_wall_ms,
    })
}

pub(crate) fn render(
    module: &Module,
    value: &Value,
    metadata: &ViewMetadata<'_>,
    options: &ViewOptions,
) -> Result<ViewBytes, ViewError> {
    let redacted = redact_value(metadata.secret_profile, value);
    let view_value = collapse_tainted(redacted.as_value());
    let value_json = value_to_json(&view_value);

    let mut metadata_json = serde_json::Map::new();
    metadata_json.insert("budget".to_string(), budget_json(&metadata.budget));
    if let Some(capability) = metadata.capability {
        metadata_json.insert(
            "capability".to_string(),
            serde_json::Value::String(capability.as_str().to_string()),
        );
    }
    metadata_json.insert(
        "mode".to_string(),
        serde_json::Value::String(mode_str(metadata.mode).to_string()),
    );
    if let Some(profile) = &metadata.profile {
        metadata_json.insert(
            "profile".to_string(),
            serde_json::Value::String(profile.clone()),
        );
    }
    if let Some(schema) = schema_json(module, metadata.secret_profile)? {
        metadata_json.insert("schema".to_string(), schema);
    }
    if let Some(version) = &metadata.schema_version {
        metadata_json.insert(
            "schema_version".to_string(),
            serde_json::Value::String(version.clone()),
        );
    }
    metadata_json.insert(
        "tainted".to_string(),
        serde_json::Value::Bool(metadata.tainted),
    );

    let hash = content_hash(&view_value, metadata);
    let mut wrapper = serde_json::Map::new();
    wrapper.insert(
        "content_hash".to_string(),
        serde_json::Value::String(hash.clone()),
    );
    wrapper.insert(
        "metadata".to_string(),
        serde_json::Value::Object(metadata_json),
    );
    wrapper.insert("value".to_string(), value_json);
    wrapper.insert(
        "view".to_string(),
        serde_json::Value::String("agent".to_string()),
    );

    let mut bytes = canonical_json(&serde_json::Value::Object(wrapper)).into_bytes();
    bytes.push(b'\n');
    let len = bytes.len() as u64;
    if len > options.max_view_bytes {
        return Err(ViewError::X008 {
            surface: "agent",
            len,
            ceiling: options.max_view_bytes,
        });
    }
    Ok(ViewBytes {
        bytes,
        content_hash: Some(hash),
    })
}
