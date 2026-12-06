//! Values, arguments and results crossing an Active RPC boundary.
//!
//! The value model is small on purpose: it carries what domain operations and
//! tools need, and it never carries secret material. A secret is represented as
//! [`Value::Secret`] — a marker — so no code path in this crate can put secret
//! bytes on the wire.
//!
//! # Depth
//!
//! `Value` is recursive and its derived `Drop`, `Clone` and `PartialEq`
//! recurse once per level, so a value nested beyond the stack overflows when
//! it is copied, compared or dropped. Construction from the wire is bounded
//! (`wire::MAX_VALUE_DEPTH`); an in-process caller that builds a deeper value
//! owns that hazard, and every kernel walk over a value is iterative. See the
//! security model's non-goals.

use std::collections::BTreeMap;

use crate::cap::CapId;
use crate::promise::PromiseId;

/// A value crossing the RPC boundary.
#[derive(Clone)]
pub enum Value {
    /// Absent value.
    Null,
    /// Boolean.
    Bool(bool),
    /// Integer.
    Int(i64),
    /// Floating-point number.
    Float(f64),
    /// UTF-8 text.
    Text(String),
    /// Ordered list.
    List(Vec<Value>),
    /// Key-sorted map (deterministic wire order).
    Map(BTreeMap<String, Value>),
    /// Redaction marker: a secret existed here. Never carries content.
    Secret,
    /// A serialized Active Infinity module.
    Module(Vec<u8>),
    /// A dotted path inside a module.
    Path(String),
}

impl std::fmt::Debug for Value {
    /// Marks only, never content: a `Module` is the one variant that carries
    /// arbitrary bytes (a wasm guest's output, a provider's blob), and a
    /// derived formatter printed every byte into a log line or a panic message.
    /// `Secret` was already a marker and stays one (round 3, F-5).
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Null => formatter.write_str("Null"),
            Value::Bool(value) => formatter.debug_tuple("Bool").field(value).finish(),
            Value::Int(value) => formatter.debug_tuple("Int").field(value).finish(),
            Value::Float(value) => formatter.debug_tuple("Float").field(value).finish(),
            Value::Text(text) => formatter.debug_tuple("Text").field(text).finish(),
            Value::Path(path) => formatter.debug_tuple("Path").field(path).finish(),
            Value::Secret => formatter.write_str("Secret"),
            Value::Module(bytes) => write!(formatter, "Module(<{} bytes>)", bytes.len()),
            Value::List(items) => formatter.debug_list().entries(items).finish(),
            Value::Map(entries) => formatter.debug_map().entries(entries).finish(),
        }
    }
}

impl Value {
    /// Convenience constructor for a text value.
    pub fn text(value: impl Into<String>) -> Value {
        Value::Text(value.into())
    }

    /// Convenience constructor for a path value.
    pub fn path(value: impl Into<String>) -> Value {
        Value::Path(value.into())
    }

    /// Convenience constructor for a list.
    pub fn list(items: impl IntoIterator<Item = Value>) -> Value {
        Value::List(items.into_iter().collect())
    }

    /// Convenience constructor for a map (keys sorted on construction).
    pub fn map<K: Into<String>, I: IntoIterator<Item = (K, Value)>>(entries: I) -> Value {
        Value::Map(
            entries
                .into_iter()
                .map(|(key, value)| (key.into(), value))
                .collect(),
        )
    }

    /// Read as text, if it is text.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    /// Read as a path, if it is a path.
    pub fn as_path(&self) -> Option<&str> {
        match self {
            Value::Path(path) => Some(path),
            _ => None,
        }
    }

    /// Bytes this value occupies on the wire (upper bound; used for budgets).
    ///
    /// Computed by [`Value::shape`], so the walk is iterative: a value nested
    /// deeper than the stack can hold is measured (and then refused by the
    /// depth ceiling), never an abort. It used to recurse, which meant the
    /// ceiling that exists to stop such a value was applied after the walk that
    /// fell over on it.
    pub fn wire_size(&self) -> u64 {
        self.shape().size
    }

    /// Bytes this value pins in memory, including spare capacity.
    ///
    /// The wire image is not the memory cost: a `Text` with a 1 GiB capacity
    /// and one byte is 6 bytes on the wire and 1 GiB resident. A queue that
    /// charges `wire_size` alone therefore cannot bound what it holds, and a
    /// `Vec::with_capacity` or a `String` built by a provider is exactly the
    /// shape an adversary sends (R-17 round 7, F-1). The walk is iterative for
    /// the same reason as [`Value::shape`].
    ///
    /// The estimate tracks what the allocator holds: every inline slot, a
    /// container's header and spare slots, each key's capacity and the
    /// `BTreeMap` leaf node a map's first entry allocates. It is deliberately
    /// conservative on a small map (a node reserves eleven slots), never an
    /// order of magnitude under.
    pub fn memory_bytes(&self) -> u64 {
        let mut work = vec![self];
        let mut total = 0u64;
        while let Some(value) = work.pop() {
            let value_slot = std::mem::size_of::<Value>() as u64;
            let charged = match value {
                Value::Null | Value::Bool(_) | Value::Int(_) | Value::Float(_) | Value::Secret => {
                    value_slot
                }
                Value::Text(text) | Value::Path(text) => {
                    value_slot.saturating_add(text.capacity() as u64)
                }
                Value::Module(bytes) => value_slot.saturating_add(bytes.capacity() as u64),
                Value::List(items) => {
                    // The vector header, its spare slots (the occupied ones are
                    // charged as children) and then the children (R-17 round 8,
                    // #2: the old form charged both).
                    work.extend(items.iter());
                    let spare = (items.capacity() as u64).saturating_sub(items.len() as u64);
                    value_slot.saturating_add(spare.saturating_mul(value_slot))
                }
                Value::Map(entries) => {
                    // A `BTreeMap` allocates an 11-slot leaf node on the first
                    // insert, so a one-entry map pins a whole node; charging a
                    // per-entry share undercharged it ~5x (R-17 round 8, #1).
                    // Occupied slots are charged through their key and child;
                    // the node header and the spare slots are charged here.
                    let mut keys = 0u64;
                    for (key, item) in entries {
                        keys = keys
                            .saturating_add(std::mem::size_of::<String>() as u64)
                            .saturating_add(key.capacity() as u64);
                        work.push(item);
                    }
                    let occupied = entries.len() as u64;
                    let nodes = occupied.saturating_add(10) / 11;
                    let spare = nodes.saturating_mul(11).saturating_sub(occupied);
                    let node_overhead = nodes
                        .saturating_mul(3 * std::mem::size_of::<usize>() as u64)
                        .saturating_add(
                            spare.saturating_mul(std::mem::size_of::<String>() as u64 + value_slot),
                        );
                    value_slot
                        .saturating_add(keys)
                        .saturating_add(node_overhead)
                }
            };
            total = total.saturating_add(charged);
        }
        total
    }

    /// True when this value or any descendant is a secret marker.
    ///
    /// Iterative like [`Value::shape`]: a caller can build a value deeper than
    /// the Rust stack, and a public predicate over it must not be the thing that
    /// overflows.
    pub fn is_tainted(&self) -> bool {
        enum Work<'a> {
            Visit(&'a Value),
            NextList(std::slice::Iter<'a, Value>),
            NextMap(std::collections::btree_map::Iter<'a, String, Value>),
        }

        let mut work = vec![Work::Visit(self)];
        loop {
            let Some(item) = work.pop() else {
                return false;
            };
            match item {
                Work::Visit(Value::Secret) => return true,
                Work::Visit(Value::List(items)) => work.push(Work::NextList(items.iter())),
                Work::Visit(Value::Map(entries)) => work.push(Work::NextMap(entries.iter())),
                Work::Visit(_) => {}
                // One frame per open container, like `shape`: pushing every child
                // of a wide value first costs the width before the first element
                // is looked at (round 3, #4).
                Work::NextList(mut items) => {
                    if let Some(item) = items.next() {
                        work.push(Work::NextList(items));
                        work.push(Work::Visit(item));
                    }
                }
                Work::NextMap(mut entries) => {
                    if let Some((_, item)) = entries.next() {
                        work.push(Work::NextMap(entries));
                        work.push(Work::Visit(item));
                    }
                }
            }
        }
    }

    /// The first shape ceiling `budget` sets that this value exceeds, if any.
    ///
    /// [`Value::shape`] measures the whole value before the caller compares it
    /// to the ceilings. That is fine for a value that arrived over the wire,
    /// where the frame budget already bounded it, but an in-process caller can
    /// build a list with a million elements under a ceiling of three and the
    /// full walk would push a million work items before refusing it. This walk
    /// stops at the first violation, so the cost of the refusal is bounded by
    /// the work the ceiling allows rather than by the value's real shape.
    ///
    /// It reports the same dimensions as [`Value::shape`] and never reports a
    /// violation the full walk would accept: sizes only accumulate here, so an
    /// accumulator that is already over the ceiling stays over it.
    pub fn shape_exceeded(&self, budget: &crate::budget::Budget) -> Option<&'static str> {
        use std::collections::btree_map;

        /// Where the walk is inside a container.
        enum Work<'a> {
            Visit(&'a Value, u64),
            /// The next element of a list, at its child depth.
            NextList(std::slice::Iter<'a, Value>, u64),
            /// The next entry of a map, at its child depth.
            NextMap(btree_map::Iter<'a, String, Value>, u64),
            /// A container finished: fold its size into its parent.
            Fold(u64),
        }

        let mut work = vec![Work::Visit(self, 0)];
        let mut open: Vec<u64> = Vec::new();
        let mut total = 0u64;
        loop {
            let item = work.pop()?;
            match item {
                Work::Visit(value, depth) => {
                    let scalar = match value {
                        Value::Null | Value::Secret => Some(1u64),
                        Value::Bool(_) => Some(2),
                        Value::Int(_) | Value::Float(_) => Some(9),
                        Value::Text(text) | Value::Path(text) => {
                            Some(5u64.saturating_add(text.len() as u64))
                        }
                        Value::Module(bytes) => Some(5u64.saturating_add(bytes.len() as u64)),
                        Value::List(_) | Value::Map(_) => None,
                    };
                    if let Some(size) = scalar {
                        match open.last_mut() {
                            Some(top) => {
                                *top = top.saturating_add(size);
                                // The accumulator is part of the value's size
                                // and only grows, so a container that is over
                                // the ceiling is refused before its parent
                                // folds it: waiting for the fold would visit
                                // every element of a hostile list first.
                                if *top > budget.max_value_size {
                                    return Some("value_size");
                                }
                            }
                            None => {
                                total = total.saturating_add(size);
                                if total > budget.max_value_size {
                                    return Some("value_size");
                                }
                            }
                        }
                        continue;
                    }
                    if depth + 1 > budget.max_depth {
                        return Some("depth");
                    }
                    match value {
                        Value::List(items) => {
                            if items.len() as u64 > budget.max_array_len {
                                return Some("array_len");
                            }
                            open.push(0);
                            work.push(Work::Fold(5));
                            // One frame per open container, visited in order:
                            // pushing every child up front would make a wide
                            // list cost its width before the first element was
                            // looked at.
                            work.push(Work::NextList(items.iter(), depth + 1));
                        }
                        Value::Map(entries) => {
                            if entries.len() as u64 > budget.max_array_len {
                                return Some("array_len");
                            }
                            open.push(0);
                            work.push(Work::Fold(5));
                            work.push(Work::NextMap(entries.iter(), depth + 1));
                        }
                        _ => unreachable!("only containers open an accumulator"),
                    }
                }
                Work::NextList(mut items, depth) => {
                    if let Some(item) = items.next() {
                        work.push(Work::NextList(items, depth));
                        work.push(Work::Visit(item, depth));
                    }
                }
                Work::NextMap(mut entries, depth) => {
                    if let Some((key, item)) = entries.next() {
                        // A key is payload too, and it is charged to the map
                        // that holds it.
                        if let Some(top) = open.last_mut() {
                            *top = top.saturating_add(5u64.saturating_add(key.len() as u64));
                            if *top > budget.max_value_size {
                                return Some("value_size");
                            }
                        }
                        work.push(Work::NextMap(entries, depth));
                        work.push(Work::Visit(item, depth));
                    }
                }
                Work::Fold(constant) => {
                    let inner = open.pop().unwrap_or(0).saturating_add(constant);
                    match open.last_mut() {
                        Some(top) => {
                            *top = top.saturating_add(inner);
                            // A completed child is part of its parent's size:
                            // without this check a list of small lists is only
                            // refused at the root, after every one was built.
                            if *top > budget.max_value_size {
                                return Some("value_size");
                            }
                        }
                        None => {
                            total = total.saturating_add(inner);
                            if total > budget.max_value_size {
                                return Some("value_size");
                            }
                        }
                    }
                }
            }
        }
    }

    /// Measure the shape of this value in one iterative pass.
    ///
    /// A budget's `max_depth`, `max_array_len` and `max_value_size` are checked
    /// against this, so a caller cannot hand a provider a value deeper, wider or
    /// larger than its grant names. The walk uses an explicit stack: a caller can
    /// build a value deeper than the Rust stack, and the check that is supposed
    /// to bound it must not be the thing that overflows.
    pub fn shape(&self) -> Shape {
        enum Work<'a> {
            Visit(&'a Value, u64),
            /// The next element of a list, at its child depth.
            NextList(std::slice::Iter<'a, Value>, u64),
            /// The next entry of a map, at its child depth.
            NextMap(std::collections::btree_map::Iter<'a, String, Value>, u64),
            /// A container finished: fold its size into its parent.
            Fold(u64),
        }

        let mut shape = Shape::default();
        let mut work = vec![Work::Visit(self, 0)];
        // Accumulators, one per open container. A scalar at the top level (no
        // open container) lands in `total` directly.
        let mut open: Vec<u64> = Vec::new();
        let mut total = 0u64;
        while let Some(item) = work.pop() {
            match item {
                Work::Visit(value, depth) => {
                    shape.nodes = shape.nodes.saturating_add(1);
                    let scalar = match value {
                        Value::Null | Value::Secret => Some(1u64),
                        Value::Bool(_) => Some(2),
                        Value::Int(_) | Value::Float(_) => Some(9),
                        Value::Text(text) | Value::Path(text) => {
                            Some(5u64.saturating_add(text.len() as u64))
                        }
                        Value::Module(bytes) => Some(5u64.saturating_add(bytes.len() as u64)),
                        Value::List(_) | Value::Map(_) => None,
                    };
                    if let Some(size) = scalar {
                        match open.last_mut() {
                            Some(top) => *top = top.saturating_add(size),
                            None => total = total.saturating_add(size),
                        }
                        continue;
                    }
                    shape.depth = shape.depth.max(depth + 1);
                    open.push(0);
                    work.push(Work::Fold(5));
                    match value {
                        Value::List(items) => {
                            shape.widest = shape.widest.max(items.len() as u64);
                            work.push(Work::NextList(items.iter(), depth + 1));
                        }
                        Value::Map(entries) => {
                            shape.widest = shape.widest.max(entries.len() as u64);
                            work.push(Work::NextMap(entries.iter(), depth + 1));
                        }
                        _ => unreachable!("only containers open an accumulator"),
                    }
                }
                Work::NextList(mut items, depth) => {
                    if let Some(item) = items.next() {
                        work.push(Work::NextList(items, depth));
                        work.push(Work::Visit(item, depth));
                    }
                }
                Work::NextMap(mut entries, depth) => {
                    if let Some((key, item)) = entries.next() {
                        // A key is payload too: a grant that bounds the size of a
                        // value must bound the name it arrives under.
                        let key_size = 5u64.saturating_add(key.len() as u64);
                        match open.last_mut() {
                            Some(top) => *top = top.saturating_add(key_size),
                            None => total = total.saturating_add(key_size),
                        }
                        work.push(Work::NextMap(entries, depth));
                        work.push(Work::Visit(item, depth));
                    }
                }
                Work::Fold(constant) => {
                    let inner = open.pop().unwrap_or(0).saturating_add(constant);
                    match open.last_mut() {
                        Some(top) => *top = top.saturating_add(inner),
                        None => total = total.saturating_add(inner),
                    }
                }
            }
        }
        shape.size = total;
        shape
    }
}

impl PartialEq for Value {
    /// Structural equality with bit-exact floats.
    ///
    /// The derived implementation answered `NaN != NaN`, so two identical wire
    /// images compared unequal (an idempotency and replay bypass) and `0.0`
    /// equalled `-0.0` although the bytes differ. Comparing the bit pattern is
    /// the only equality consistent with the codec (round 2, #3).
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Value::Null, Value::Null) => true,
            (Value::Bool(left), Value::Bool(right)) => left == right,
            (Value::Int(left), Value::Int(right)) => left == right,
            (Value::Float(left), Value::Float(right)) => left.to_bits() == right.to_bits(),
            (Value::Text(left), Value::Text(right)) => left == right,
            (Value::Path(left), Value::Path(right)) => left == right,
            (Value::Module(left), Value::Module(right)) => left == right,
            (Value::Secret, Value::Secret) => true,
            (Value::List(left), Value::List(right)) => left == right,
            (Value::Map(left), Value::Map(right)) => left == right,
            _ => false,
        }
    }
}

/// The structure a budget bounds: nesting, width and materialised size.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Shape {
    /// Nesting depth: a scalar is 0, a list holding a scalar is 1.
    pub depth: u64,
    /// Length of the longest list or map anywhere in the value.
    pub widest: u64,
    /// Bytes the value occupies on the wire, matching [`Value::wire_size`].
    pub size: u64,
    /// Values in the tree, every scalar and every container counted once.
    ///
    /// A queued value is not its wire image: the kernel stores one `Value`
    /// (32 bytes inline) per node, so a channel's memory ceiling must charge
    /// this as well as `size` (R-17 round 6, N-1).
    pub nodes: u64,
}

/// One call argument.
#[derive(Debug, Clone, PartialEq)]
pub enum Arg {
    /// A concrete value.
    Value(Value),
    /// A promise: the call is pipelined and starts as soon as it resolves.
    Promise(PromiseId),
    /// A capability handle (capability passing).
    Cap(CapId),
}

impl Arg {
    /// Build a value argument.
    pub fn value(value: Value) -> Arg {
        Arg::Value(value)
    }

    /// Build a text argument.
    pub fn text(value: impl Into<String>) -> Arg {
        Arg::Value(Value::Text(value.into()))
    }

    /// The promise this argument waits for, if any.
    pub fn promise(&self) -> Option<PromiseId> {
        match self {
            Arg::Promise(id) => Some(*id),
            _ => None,
        }
    }

    /// Bytes this argument occupies on the wire (used for budget accounting).
    pub fn wire_size(&self) -> u64 {
        // The tag byte is part of the wire size: an argument is a tag and then
        // its body, and a budget that counts one and not the other undercharges
        // every argument by a byte.
        match self {
            Arg::Value(value) => value.wire_size().saturating_add(1),
            Arg::Promise(_) => 9,
            Arg::Cap(_) => 17,
        }
    }
}

/// The reserved stable-actor marker for local/in-process dispatch.
///
/// The kernel replaces it with a domain-separated hash of the verified peer
/// fingerprint for peer calls. A host that constructs a [`Call`] directly
/// without kernel dispatch keeps this marker; a live-config provider maps it
/// to its configured local actor id. A remote call with no verified identity
/// carries `stable = None` instead and is refused for mutations.
pub const LOCAL_ACTOR: &str = "active-rpc/local";

/// Domain separator for the stable actor derived from a peer fingerprint.
pub(crate) const ACTOR_HASH_DOMAIN: &[u8] = b"active-rpc/live-config/actor/v1\0";

/// Domain separator for the opaque correlation token derived from a
/// presented capability id. Receipts carry this token, never the raw id.
pub(crate) const CORRELATION_HASH_DOMAIN: &[u8] = b"active-rpc/live-config/correlation/v1\0";

/// The caller identity the kernel derives for a dispatched call.
///
/// `stable` survives capability re-mint and attenuation for the same verified
/// peer; `correlation` names the presented capability and is for correlation
/// with the authorization log only. Neither is caller-supplied text: wire
/// decoding never reads them, [`Call::new`] uses [`LOCAL_ACTOR`], and only
/// kernel dispatch overwrites them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallActor {
    /// Stable identity; `None` when a remote caller presented no identity.
    pub stable: Option<String>,
    /// Per-capability correlation id (an opaque hash of the capability id).
    pub correlation: String,
}

impl Default for CallActor {
    fn default() -> Self {
        Self {
            stable: Some(LOCAL_ACTOR.to_string()),
            correlation: String::new(),
        }
    }
}

/// A request as a provider sees it.
///
/// `Debug` is written by hand: the payload is opaque bytes and a derived
/// formatter would dump them into every provider log line (F-02). Formatting
/// shows sizes, flags and a bounded method label.
#[non_exhaustive]
#[derive(Clone, PartialEq)]
pub struct Call {
    /// Method name.
    pub method: String,
    /// Arguments in order.
    pub args: Vec<Arg>,
    /// Path restriction inherited from the capability, when present.
    pub path_scope: Option<String>,
    /// Whether the caller asked for redacted output.
    pub redact: bool,
    /// Whether the capability is read-only.
    pub read_only: bool,
    /// Whether the capability's tool policy grants process execution.
    pub tool_allows_process: bool,
    /// The caller identity the kernel derived at dispatch.
    pub actor: CallActor,
    /// Effective budget (capability ∩ lane) for this call.
    pub budget: crate::budget::Budget,
    /// The envelope payload this call carried, if any.
    ///
    /// A provider that moves large bodies (bulk transfer, blob upload) reads it
    /// here. The bytes were charged against the caller's grant on ingress, so a
    /// provider must not charge them again.
    pub payload: Vec<u8>,
    /// The kernel's clock at dispatch.
    ///
    /// A provider that needs a time (a sandboxed guest reading a clock, a
    /// timestamp in a log) reads it here instead of asking the operating system,
    /// so the call follows the kernel's clock policy: deterministic in the
    /// default virtual mode and real when the kernel was switched to the wall
    /// clock.
    pub now_ms: u64,
}

impl std::fmt::Debug for Call {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut method = String::new();
        for (index, character) in self.method.chars().enumerate() {
            if index == 64 {
                method.push('…');
                break;
            }
            method.push(character);
        }
        write!(
            formatter,
            "Call {{ method: {:?}, args: {}, path_scope: {:?}, redact: {}, read_only: {}, \
             tool_allows_process: {}, payload: {} bytes, now_ms: {} }}",
            method,
            self.args.len(),
            self.path_scope
                .as_deref()
                .map(|scope| scope.chars().take(64).collect::<String>()),
            self.redact,
            self.read_only,
            self.tool_allows_process,
            self.payload.len(),
            self.now_ms,
        )
    }
}

impl Call {
    /// Build a call.
    pub fn new(method: impl Into<String>, args: Vec<Arg>) -> Call {
        Call {
            method: method.into(),
            args,
            path_scope: None,
            redact: false,
            read_only: false,
            tool_allows_process: false,
            actor: CallActor::default(),
            budget: crate::budget::Budget::default(),
            payload: Vec::new(),
            now_ms: 0,
        }
    }

    /// The first argument, when present.
    pub fn first(&self) -> Option<&Arg> {
        self.args.first()
    }

    /// Attach the envelope payload this call carries.
    pub fn with_payload(mut self, payload: Vec<u8>) -> Self {
        self.payload = payload;
        self
    }
}

/// What a provider returns.
///
/// `#[non_exhaustive]` (R2-R08B-09 review rework 1, F4): a new variant is a
/// breaking change for a downstream exhaustive `match` -- ADR-0006 section 2
/// makes that a major change -- and the `Counted` variant added in this
/// release already broke one. The attribute seals the enum so a future
/// variant never breaks a downstream match again; match with a wildcard arm,
/// or read the value with `Response::into_value`. The release is unreleased
/// (2.3.0), so no published peer is affected.
#[non_exhaustive]
#[derive(Clone, PartialEq)]
pub enum Response {
    /// A plain value.
    Value(Value),
    /// A serialized Active Infinity module, or opaque provider bytes.
    ///
    /// A domain operation returns a canonical image here; the WASM adapter
    /// returns the guest's raw output, which is not a module at all. A consumer
    /// that needs an image validates it with `active_infinity::validate`; the
    /// kernel's egress gate treats a module with structural secrets as a leak and
    /// leaves opaque bytes alone.
    Module(Vec<u8>),
    /// An ordered list of labels (why/impact answers).
    Labels(Vec<String>),
    /// A plain value plus bytes the provider moved on the wire but did
    /// not return (R2-R08B-09).
    ///
    /// MCP notification frames skipped while waiting for the answer, the
    /// MCP answer line's bytes beyond the returned value, and HTTP
    /// response headers are read and discarded by the adapters: they are
    /// charged to the per-call grant inside the adapter, but the kernel's
    /// cumulative meter only ever saw the returned value's `wire_size()`,
    /// so a lane ceiling did not bound what the peer actually moved. The
    /// kernel charges `dropped_bytes` to the meter alongside the value, on
    /// every exit -- including a refusal after the provider ran
    /// (R2-R08B-09 review rework 1, F1/F2). A provider that returns plain
    /// `Value` reports zero dropped bytes. The value's own bytes are
    /// charged before any shape, depth or redaction refusal, so a refused
    /// value is charged too (review rework 2, F1); a failed charge counts
    /// the exhaustion, and sticks the lane when the charge kind calls for
    /// it -- always for dropped bytes, only on cumulative exhaustion for
    /// a value -- refusing later calls before the provider runs (review
    /// rework 2, F2; round 31, F1 for the value exception).
    Counted {
        /// The returned value.
        value: Value,
        /// Bytes the provider moved on the wire but did not return.
        dropped_bytes: u64,
    },
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `Module` may be a secret-bearing image or a guest's opaque output, so
        // it is printed by shape only, like `Value`'s own formatter
        // (R-16 round 5, #2).
        match self {
            Response::Value(value) => f.debug_tuple("Value").field(value).finish(),
            Response::Module(bytes) => f.debug_struct("Module").field("len", &bytes.len()).finish(),
            Response::Labels(labels) => f.debug_tuple("Labels").field(labels).finish(),
            Response::Counted {
                value,
                dropped_bytes,
            } => f
                .debug_struct("Counted")
                .field("value", value)
                .field("dropped_bytes", dropped_bytes)
                .finish(),
        }
    }
}

impl Response {
    /// Convert into a value for uniform handling by the kernel.
    pub fn into_value(self) -> Value {
        match self {
            Response::Value(value) => value,
            Response::Module(bytes) => Value::Module(bytes),
            Response::Labels(labels) => Value::List(labels.into_iter().map(Value::Text).collect()),
            Response::Counted { value, .. } => value,
        }
    }

    /// Bytes the provider moved on the wire but did not return (R2-R08B-09):
    /// skipped MCP notifications, the MCP answer line's bytes beyond the
    /// returned value, HTTP response headers. Zero for every other variant:
    /// a provider that returns plain `Value` reports nothing dropped, and
    /// the kernel charges the returned value alone. On a refused call there
    /// is no `Response` to carry the count; the adapter reports it through
    /// `Provider::invoke_measured` instead (review rework 1, F1).
    pub fn dropped_bytes(&self) -> u64 {
        match self {
            Response::Counted { dropped_bytes, .. } => *dropped_bytes,
            _ => 0,
        }
    }
}
