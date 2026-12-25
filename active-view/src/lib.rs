//! Active multi-modal views (L-P56): one source, three projections.
//!
//! `render_view` is the sole rendering entry point. The CLI evaluates once,
//! builds the metadata, and calls this function; the library resolves no
//! budget, reads no environment, clock or filesystem, and never evaluates.

mod agent;
mod human;
mod machine;

use active_core::fmt::FormatError;
use active_core::secret::SecretProfile;
use active_core::{Budget, BudgetProfileName, Mode, Module, Style, Value};

/// Schema extraction failures are static messages, not coded diagnostics.
pub type ExtractError = &'static str;

/// The three projections. `Copy` because the CLI selects one per invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Human,
    Agent,
    Machine,
}

impl View {
    pub fn as_str(self) -> &'static str {
        match self {
            View::Human => "human",
            View::Agent => "agent",
            View::Machine => "machine",
        }
    }
}

/// Rendering options. `max_view_bytes` binds every view; `style` is read only
/// by the human projection (agent/machine ignore it).
#[derive(Debug, Clone, Copy)]
pub struct ViewOptions {
    pub style: Style,
    pub max_view_bytes: u64,
}

/// The identity inputs for one render. The CLI supplies every field; the
/// library never fills one in.
#[derive(Debug)]
pub struct ViewMetadata<'a> {
    pub budget: Budget,
    pub capability: Option<BudgetProfileName>,
    pub mode: Mode,
    pub profile: Option<String>,
    pub schema_version: Option<String>,
    pub tainted: bool,
    pub secret_profile: &'a SecretProfile,
}

/// A fully rendered view. `bytes` is the complete view before any CLI
/// `--payload`/`--hash` projection; `content_hash` is Some for agent/machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewBytes {
    pub bytes: Vec<u8>,
    pub content_hash: Option<String>,
}

/// Total view failure mapping. There is deliberately no `Eval` variant:
/// evaluation happens in the CLI before render.
#[derive(Debug)]
pub enum ViewError {
    X008 {
        surface: &'static str,
        len: u64,
        ceiling: u64,
    },
    /// L-P63 (CN-6): the machine view cannot represent an Instant at any
    /// depth (Active Infinity has no Instant value); refused before any
    /// byte is emitted, never lossy-encoded. Unit variant, no fields.
    X009,
    Format(FormatError),
    Extract(ExtractError),
    Machine(active_rpc::Error),
    Usage(String),
}

impl ViewError {
    pub fn code(&self) -> Option<&'static str> {
        match self {
            ViewError::X008 { .. } => Some("X008"),
            ViewError::X009 => Some("X009"),
            _ => None,
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            ViewError::Usage(_) => 2,
            _ => 1,
        }
    }
}

impl std::fmt::Display for ViewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ViewError::X008 {
                surface,
                len: _,
                ceiling,
            } => write!(
                f,
                "X008: marshalled {surface} output exceeds the {surface} byte ceiling (limit {ceiling} bytes)"
            ),
            ViewError::X009 => write!(
                f,
                "X009: machine view cannot represent Instant (Active Infinity has no Instant value)"
            ),
            ViewError::Format(error) => write!(f, "{error}"),
            ViewError::Extract(error) => write!(f, "{error}"),
            ViewError::Machine(error) => write!(f, "{error}"),
            ViewError::Usage(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for ViewError {}

/// Render one view. The caller has already evaluated and built the metadata.
/// A human render requires `None`; agent and machine require `Some`.
pub fn render_view(
    module: &Module,
    value: Option<&Value>,
    metadata: &ViewMetadata<'_>,
    view: View,
    options: &ViewOptions,
) -> Result<ViewBytes, ViewError> {
    match view {
        View::Human => {
            if value.is_some() {
                return Err(ViewError::Usage(
                    "human view does not take an evaluated value".to_string(),
                ));
            }
            human::render(module, options)
        }
        View::Agent => {
            let value = value.ok_or_else(|| {
                ViewError::Usage("agent view requires an evaluated value".to_string())
            })?;
            agent::render(module, value, metadata, options)
        }
        View::Machine => {
            let value = value.ok_or_else(|| {
                ViewError::Usage("machine view requires an evaluated value".to_string())
            })?;
            machine::render(module, value, metadata, options)
        }
    }
}

/// Build a `Value::Table` without naming the map type (the item's
/// dependency ruling allows no direct `indexmap` edge).
pub(crate) fn table<I>(entries: I) -> Value
where
    I: IntoIterator<Item = (String, Value)>,
{
    let mut value = Value::Table(Default::default());
    if let Value::Table(fields) = &mut value {
        for (key, item) in entries {
            fields.insert(key, item);
        }
    }
    value
}

/// Collapse a tainted blob to the secret marker before a view value or hash
/// is built. The identity hash, size and media type are withheld.
pub(crate) fn collapse_tainted(value: &Value) -> Value {
    match value {
        Value::Blob { tainted: true, .. } => Value::Secret("***SECRET***".to_string().into()),
        Value::Array(items) => Value::Array(items.iter().map(collapse_tainted).collect()),
        Value::Table(fields) => Value::Table(
            fields
                .iter()
                .map(|(key, value)| (key.clone(), collapse_tainted(value)))
                .collect(),
        ),
        other => other.clone(),
    }
}

pub(crate) fn mode_str(mode: Mode) -> &'static str {
    match mode {
        Mode::Config => "config",
        Mode::Data => "data",
    }
}

pub(crate) fn budget_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// RFC 4648 standard base64: `A-Za-z0-9+/`, `=` padding to a multiple of
/// four, no line breaks. The item rules that the crate carries no base64
/// dependency, so the encoder lives here.
pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        out.push(BASE64_ALPHABET[(first >> 2) as usize] as char);
        out.push(BASE64_ALPHABET[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64_ALPHABET[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_ALPHABET[(third & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// The live schema-form header (L-P56/L-P22): magic then a u32 LE version.
const SCHEMA_FORM_MAGIC: &[u8] = b"active-live-schema\0";

/// Read the emitted schema-form version from the bytes, never a hardcode
/// (the encoder raises it to 3 for contracts or per-table checks, to 4
/// for a Match, and to 5 for a Clock/Instant in the encoded schema
/// closure; L-P63).
fn schema_form_version(bytes: &[u8]) -> Result<u32, ViewError> {
    if bytes.len() < 23 || &bytes[..19] != SCHEMA_FORM_MAGIC {
        return Err(ViewError::Extract("schema form header is invalid"));
    }
    Ok(u32::from_le_bytes([
        bytes[19], bytes[20], bytes[21], bytes[22],
    ]))
}

pub(crate) fn schema_json(
    module: &Module,
    profile: &SecretProfile,
) -> Result<Option<serde_json::Value>, ViewError> {
    match active_core::convert::schema_extract::extract_schema_form(module, profile) {
        Err(message) => Err(ViewError::Extract(message)),
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => {
            let version = schema_form_version(&bytes)?;
            let encoded = base64_encode(&bytes);
            Ok(Some(serde_json::json!({
                "bytes_b64": encoded,
                "format": "active-live-schema",
                "version": version,
            })))
        }
    }
}

pub(crate) fn schema_value(
    module: &Module,
    profile: &SecretProfile,
) -> Result<Option<Value>, ViewError> {
    match active_core::convert::schema_extract::extract_schema_form(module, profile) {
        Err(message) => Err(ViewError::Extract(message)),
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => {
            let version = schema_form_version(&bytes)?;
            let encoded = base64_encode(&bytes);
            Ok(Some(table(vec![
                ("bytes_b64".to_string(), Value::String(encoded)),
                (
                    "format".to_string(),
                    Value::String("active-live-schema".to_string()),
                ),
                ("version".to_string(), Value::Int(version as i64)),
            ])))
        }
    }
}

pub(crate) fn content_hash(value: &Value, metadata: &ViewMetadata<'_>) -> String {
    active_core::envelope::bound_content_hash(
        value,
        metadata.schema_version.as_deref(),
        metadata.profile.as_deref(),
        &metadata.budget,
        metadata.mode,
        metadata.capability.map(BudgetProfileName::as_str),
        metadata.tainted,
    )
}
