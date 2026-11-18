//! The durable capability profile (ADR-0010).
//!
//! A `CapabilityRecord` is the *authority metadata* of a durable capability:
//! provider name, object, methods, budget, flags, scope, topics, tool policy,
//! identity binding and absolute deadline. It carries no secret and no kernel
//! id: ids are derived from the kernel secret and are meaningless elsewhere.
//!
//! Restoring is a re-mint, not a resurrection: the kernel creates a fresh id
//! with the recorded authority, shortens the deadline to the original one, and
//! binds it to the peer the deployment admitted. A record alone is therefore
//! not authority: the deployment must enable durable capabilities *and* admit
//! the peer the record is restored for.

use std::collections::BTreeSet;

use serde_json::{Map, Value as Json};

use crate::budget::Budget;
use crate::cap::{CapAttrs, CapPersistence, ToolPolicy};
use crate::{Error, Result};

/// A durable home for the "already restored" set.
///
/// [`crate::Agent::restore_capability_in_process_only`] remembers restored
/// record ids only in the process that restored them. A record is a bearer
/// credential whose seal is deployment-wide, so without a durable set a
/// restart (or a second kernel) restores the same record again and mints a
/// second grant for the full recorded budget — which is why
/// [`crate::Agent::restore_capability`] refuses a restore with no store
/// (RPC-04) instead of minting on the in-process set alone. A deployment
/// with persistent storage implements this over it and calls
/// [`crate::Agent::restore_capability_with`].
///
/// Both methods are fallible in spirit: `is_restored` answers from the store, and
/// `mark_restored` must fail closed — a store that cannot write must return an
/// error, because the restore is then refused before any grant is minted.
/// A claim is single-use only if it is durable: see [`RecordStore::claim`].
pub trait RecordStore {
    /// True when this record id was restored by any kernel sharing the store.
    ///
    /// Advisory: the kernel calls [`RecordStore::claim`] for the restore
    /// decision itself, and calls this when it needs a witness that a record
    /// was never restored elsewhere — before returning an expired record's
    /// budget reservation (R2-PERSIST-02 review #1). The default answers
    /// `true` (fail closed): a store that cannot answer is treated as
    /// already-restored, so the reservation is kept rather than reissued.
    /// An embedder that keeps its own durable view implements this for its
    /// own checks (and must answer `true` on a read error: it would
    /// otherwise treat a restored record as fresh).
    ///
    /// The answer must come from durable state (R2-PERSIST-04): a userspace
    /// buffer a crash could lose is not an answer. A store that buffers
    /// claims must answer from the set its last successful
    /// [`RecordStore::sync`] made durable, or re-read the store.
    fn is_restored(&self, _record_id: &[u8; 32]) -> bool {
        // Fail closed: a store that cannot answer treats every record as
        // restored, so a forgotten implementation cannot mint a second grant
        // from one credential (round 3, F-3).
        true
    }

    /// True when this record id is KNOWN restored, for reaping exporter pins
    /// (R2-PERSIST-02 review #3).
    ///
    /// This is the reaping predicate, and it fails closed in the OPPOSITE
    /// direction from [`RecordStore::is_restored`]: `is_restored` defaults
    /// to `true` because the restore decision must refuse on doubt, but
    /// reaping must keep on doubt — releasing a pin on a guess reclaims an
    /// object whose record is still restorable (round 32, #3). So this
    /// defaults to `false` (keep the pin), and a store that tracks restores
    /// answers from the same durable set as `is_restored`. A store that
    /// implements only the required [`RecordStore::claim`] leaves this at
    /// its default, and [`crate::Agent::release_restored_pins`] releases
    /// nothing for it — which is correct, because such a store cannot prove
    /// any record was restored.
    fn is_restored_for_reap(&self, _record_id: &[u8; 32]) -> bool {
        false
    }

    /// Remember a restore, or refuse when the store cannot.
    ///
    /// Advisory for the same reason. A store whose backend accepts duplicates
    /// (an upsert) must detect the conflict in [`RecordStore::claim`] and
    /// return an error there: two restores of one record are two copies of its
    /// budget, and a revocation reaches only the one it knows. A mark is
    /// durable under the same rule as a claim (below): commit before
    /// returning `Ok`, or delegate to [`RecordStore::claim`].
    fn mark_restored(&mut self, _record_id: &[u8; 32]) -> Result<()> {
        // Fail closed: the default must not be a silent no-op. A store whose
        // `claim` delegates here (the `MemoryRecordStore` shape) would
        // otherwise accept every record twice (round 3, F-3).
        Err(Error::Persistence("this store cannot remember restores"))
    }

    /// Atomically take ownership of a record id.
    ///
    /// Required, with no default: a check-then-mark implementation races
    /// between two processes, and both would mint a grant for one record
    /// (audit ARPC-010). An implementation over shared storage must do an
    /// insert-if-absent (a unique key, a conditional write, a compare-and-swap)
    /// in one step, in the same transactional domain as its tombstones.
    /// [`MemoryRecordStore`] is atomic in one process only.
    ///
    /// The kernel calls this after the seal and the binding are verified and
    /// before the grant is minted.
    ///
    /// Durability (R2-PERSIST-04): a claim is single-use only if it survives
    /// a crash. `claim` must not return `Ok` for a claim that is still only
    /// buffered: either `claim` itself commits the claim before returning
    /// (flushed + fsynced, or committed in a transactional store), or the
    /// claim is made durable by the [`RecordStore::sync`] call the kernel
    /// makes immediately after `claim` and before the mint. A store whose
    /// `claim` only buffers and whose `sync` never flushes satisfies the
    /// atomicity sentence above and still loses every recent claim to a
    /// `kill -9`, a power loss, or an OOM-kill — with an 8 KiB buffer, every
    /// claim until ~125 accumulate — and the next kernel restores the record
    /// again. The kernel cannot conjure durability for such a store; the
    /// contract is the guarantee.
    ///
    /// A file-backed store flushes and fsyncs the claim (on Windows,
    /// `File::sync_all`, i.e. `FlushFileBuffers`); a store that creates its
    /// file must also make the creation itself durable (the receipt log's
    /// `sync_parent` is the in-crate precedent).
    fn claim(&mut self, record_id: &[u8; 32]) -> Result<()>;

    /// Make every claim accepted since the last successful `sync` durable.
    ///
    /// The kernel calls this immediately after [`RecordStore::claim`] and
    /// before the grant is minted (R2-PERSIST-04), so a store may batch the
    /// fsync instead of paying it inside every `claim`: buffer in `claim`,
    /// flush + fsync here. A store whose `claim` already commits durably
    /// (a transactional store, a file store that syncs on write) implements
    /// this as a no-op — that is the default, and [`MemoryRecordStore`]
    /// keeps it, because an in-memory store dies with the process and has
    /// nothing to flush.
    ///
    /// A failed `sync` refuses the restore with no grant minted. The claim
    /// stays where the store put it: a store that recorded it treats the
    /// record as spent (fail-closed, the same rule as a failed mint), and
    /// the operator reconciles (ADR-0010).
    fn sync(&mut self) -> Result<()> {
        Ok(())
    }
}

/// An in-memory [`RecordStore`], for tests and single-process deployments.
///
/// It buys nothing over the kernel's own set; it exists so an embedder can share
/// one set between several agents in one process.
#[derive(Debug, Default)]
pub struct MemoryRecordStore {
    ids: BTreeSet<[u8; 32]>,
}

impl MemoryRecordStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of record ids remembered.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// True when the store remembers nothing.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

impl RecordStore for MemoryRecordStore {
    fn is_restored(&self, record_id: &[u8; 32]) -> bool {
        self.ids.contains(record_id)
    }

    fn is_restored_for_reap(&self, record_id: &[u8; 32]) -> bool {
        // Same durable set as `is_restored`: the reaping predicate answers
        // from the claims, so the exporter reaps exactly the records this
        // store knows are restored (R2-PERSIST-02 review #3).
        self.ids.contains(record_id)
    }

    fn mark_restored(&mut self, record_id: &[u8; 32]) -> Result<()> {
        // The set is the store: a second insert of the same id is a conflict,
        // and accepting it would hand out a second copy of the budget.
        if self.ids.insert(*record_id) {
            Ok(())
        } else {
            Err(Error::persistence(
                "the record was already restored by this deployment",
            ))
        }
    }

    fn claim(&mut self, record_id: &[u8; 32]) -> Result<()> {
        // `insert` is the check and the write in one step. The store is
        // single-process by construction; a multi-process deployment must
        // implement `claim` over its own storage.
        self.mark_restored(record_id)
    }

    fn sync(&mut self) -> Result<()> {
        // Nothing to flush: the set is the store, and the store dies with
        // the process. A multi-process deployment must use a durable store
        // whose `sync` commits the claim (R2-PERSIST-04).
        Ok(())
    }
}

/// Format tag of a capability record.
pub const RECORD_FORMAT: &str = "active-rpc/capability-record/1";

/// Largest record accepted, in bytes.
///
/// A record is a fixed set of scalar fields and short lists; anything beyond
/// this is hostile input.
pub const MAX_RECORD_BYTES: usize = 64 << 10;

/// The fields a record may carry. Anything else is refused.
const RECORD_KEYS: &[&str] = &[
    "format",
    "provider",
    "object",
    "content_hash",
    "methods",
    "budget",
    "read_only",
    "redact",
    "path_scope",
    "topics",
    "publish",
    "tool_policy",
    "bound_to",
    "expires_at",
    "wall_clock",
    "lease_ms",
    "record_id",
    "ancestor_record_ids",
    "seal",
];

/// The fields a record's `budget` object may carry.
const BUDGET_KEYS: &[&str] = &[
    "calls",
    "bytes",
    "wall_ms",
    "nodes",
    "depth",
    "array_len",
    "value_size",
];

/// The fields a record's `tool_policy` object may carry.
const TOOL_POLICY_KEYS: &[&str] = &["allowed", "max_arg_bytes", "allow_process"];

/// Refuse a nested object key the format does not define.
///
/// The outer record map is checked; a nested extra key used to parse and seal,
/// so the text had a meaning the writer never produces (round 42, F1).
fn refuse_unknown_keys(
    object: &serde_json::Map<String, Json>,
    allowed: &[&str],
    what: &'static str,
) -> Result<()> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(Error::persistence(match what {
                "budget" => "the record's budget has an unknown field",
                _ => "the record's tool policy has an unknown field",
            }));
        }
    }
    Ok(())
}

/// Refuse a record whose text is not the canonical rendering of its value.
///
/// The seal is computed over the parsed value, so the *text* must have exactly
/// one meaning. `serde_json` keeps the last of two equal keys, so
/// `{"provider":"evil",…,"provider":"echo"}` parsed to `echo` and sealed while a
/// first-wins consumer of the same text read `evil`. Re-rendering the parsed
/// value gives the one form this crate produces (`to_json`), and any other text —
/// a repeated key, different whitespace, a different key order — is refused.
fn refuse_non_canonical(text: &str, value: &Json) -> Result<()> {
    let Some(object) = value.as_object() else {
        return Err(Error::persistence("record is not an object"));
    };
    let rendered = Json::Object(object.clone()).to_string();
    if rendered != text {
        return Err(Error::persistence(
            "record text is not the canonical rendering of its value",
        ));
    }
    Ok(())
}

/// A durable capability's authority, without its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityRecord {
    /// Name of the provider that owns the object.
    pub provider: String,
    /// Object within the provider.
    pub object: u64,
    /// Content address of the module the exported capability stands on, when
    /// the provider serves modules (R2-BND-03).
    ///
    /// The address is the domain `content_hash` value: the redacted
    /// projection's hash for a secret-bearing module, the raw canonical hash
    /// otherwise — never the raw hash of a secret image, or the record itself
    /// would carry an offline equality oracle over the secret. A restore
    /// refuses unless the target kernel's provider holds a module with this
    /// address at this object, so a record cannot rebind by bare object id to
    /// whatever module another kernel installed there. A patch changes the
    /// address, so a record exported before a patch does not silently rebind
    /// to the patched module either: the restore compares against the hash at
    /// export, which is what the seal covers.
    ///
    /// `None` for providers that do not serve modules, and for records sealed
    /// before this field existed. Those legacy records restore under the
    /// migration rule (the object must exist on a module provider; the hash
    /// cannot be checked) — a deployment that needs the binding re-exports
    /// them. The field is omitted from the JSON when `None`, so legacy records
    /// keep their seal and their canonical text, as `ancestor_record_ids`
    /// did (RPC-01).
    pub content_hash: Option<[u8; 32]>,
    /// Granted methods; never empty.
    pub methods: BTreeSet<String>,
    /// Resource budget.
    pub budget: Budget,
    /// May not mutate.
    pub read_only: bool,
    /// Redacts trace output.
    pub redact: bool,
    /// Dotted path scope.
    pub path_scope: Option<String>,
    /// Topic set, when restricted.
    pub topics: Option<BTreeSet<String>>,
    /// Whether the record carries the publish grant.
    pub publish: bool,
    /// Tool policy, when present.
    pub tool_policy: Option<ToolPolicy>,
    /// Peer this capability was bound to, if it was.
    pub bound_to: Option<[u8; 32]>,
    /// Absolute deadline in kernel milliseconds, if bounded.
    pub expires_at: Option<u64>,
    /// Clock mode the deadline was taken in: `true` for wall clock, `false`
    /// for the virtual round-trip clock. A bounded record is only meaningful in
    /// its own domain.
    pub wall_clock: bool,
    /// Remaining lifetime at export time, in milliseconds.
    ///
    /// An absolute deadline only means something inside the kernel that minted
    /// it: two virtual clocks have unrelated epochs, so `expires_at` alone would
    /// stretch a lease across a restart. The lease is the ground truth, sealed
    /// with the rest of the record, and restore takes the smaller of the two.
    pub lease_ms: Option<u64>,
    /// Stable identity of the exported capability.
    ///
    /// A record is accepted only if its id was never tombstoned by a
    /// revocation, so the id is authority-bearing metadata: it is derived from
    /// the kernel secret and is not a capability by itself.
    pub record_id: [u8; 32],
    /// Record ids of every ancestor the exported capability stands under,
    /// root first (RPC-01).
    ///
    /// A restore is refused when any id in this list was tombstoned by a
    /// revocation, so a kill switch on an ancestor reaches exported
    /// descendants even after every handle to the ancestor is dropped. The
    /// list is sealed with the rest of the record: stripping an ancestor
    /// breaks the seal. It is empty for a first-generation capability and
    /// for records sealed before this field existed; those legacy records
    /// cannot prove their ancestry, so they restore under the old rule
    /// (own id only) — a deployment that needs the guarantee re-exports
    /// them. The field is omitted from the JSON when empty, so legacy
    /// records keep their seal and their canonical text.
    pub ancestor_record_ids: Vec<[u8; 32]>,
    /// Keyed MAC over every other field, when the record was sealed.
    ///
    /// A record is a credential: whoever writes one can mint the authority it
    /// describes. The seal binds the fields to a deployment key so a record
    /// that was edited, truncated or fabricated is refused before it is
    /// re-minted.
    pub seal: Option<String>,
}

impl CapabilityRecord {
    /// The record's fields as a JSON map, without the seal.
    fn fields(&self) -> Map<String, Json> {
        let mut map = Map::new();
        map.insert("format".into(), RECORD_FORMAT.into());
        map.insert("provider".into(), self.provider.clone().into());
        map.insert("object".into(), self.object.into());
        // Omitted when `None`: a record for a provider that does not serve
        // modules, or one sealed before this field existed, must keep its seal
        // and its canonical text (R2-BND-03).
        if let Some(hash) = self.content_hash {
            map.insert("content_hash".into(), hex(&hash).into());
        }
        let methods: Vec<Json> = self.methods.iter().cloned().map(Json::String).collect();
        map.insert("methods".into(), Json::Array(methods));
        map.insert(
            "budget".into(),
            serde_json::json!({
                "calls": self.budget.max_calls,
                "bytes": self.budget.max_bytes,
                "wall_ms": self.budget.max_wall_ms,
                "nodes": self.budget.max_nodes,
                "depth": self.budget.max_depth,
                "array_len": self.budget.max_array_len,
                "value_size": self.budget.max_value_size,
            }),
        );
        map.insert("read_only".into(), self.read_only.into());
        map.insert("redact".into(), self.redact.into());
        map.insert(
            "path_scope".into(),
            match &self.path_scope {
                Some(scope) => scope.clone().into(),
                None => Json::Null,
            },
        );
        map.insert(
            "topics".into(),
            match &self.topics {
                Some(topics) => Json::Array(topics.iter().cloned().map(Json::String).collect()),
                None => Json::Null,
            },
        );
        map.insert("publish".into(), self.publish.into());
        map.insert(
            "tool_policy".into(),
            match &self.tool_policy {
                Some(policy) => serde_json::json!({
                    "allowed": policy.allowed.iter().cloned().collect::<Vec<String>>(),
                    "max_arg_bytes": policy.max_arg_bytes,
                    "allow_process": policy.allow_process,
                }),
                None => Json::Null,
            },
        );
        map.insert(
            "bound_to".into(),
            match &self.bound_to {
                Some(fingerprint) => hex(fingerprint).into(),
                None => Json::Null,
            },
        );
        map.insert(
            "expires_at".into(),
            match self.expires_at {
                Some(at) => at.into(),
                None => Json::Null,
            },
        );
        map.insert("wall_clock".into(), self.wall_clock.into());
        map.insert(
            "lease_ms".into(),
            match self.lease_ms {
                Some(lease) => lease.into(),
                None => Json::Null,
            },
        );
        map.insert("record_id".into(), hex(&self.record_id).into());
        // Omitted when empty: a first-generation capability has no
        // ancestors, and a record sealed before this field existed must
        // keep its seal and its canonical text (RPC-01).
        if !self.ancestor_record_ids.is_empty() {
            let ids: Vec<Json> = self
                .ancestor_record_ids
                .iter()
                .map(|id| Json::String(hex(id)))
                .collect();
            map.insert("ancestor_record_ids".into(), Json::Array(ids));
        }
        map
    }

    /// The bytes a seal covers: every field, canonically ordered, no seal.
    ///
    /// A purpose prefix separates this MAC from any other keyed hash a
    /// deployment might compute with the same 32-byte key: without it, a MAC
    /// from another protocol could be presented as a seal.
    pub fn seal_material(&self) -> Vec<u8> {
        let mut material = Vec::with_capacity(64);
        material.extend_from_slice(b"active-rpc/capability-record-seal/v1\0");
        material.extend_from_slice(Json::Object(self.fields()).to_string().as_bytes());
        material
    }

    /// Seal the record with a deployment key.
    pub fn seal_with(&mut self, key: &[u8; 32]) {
        let digest = blake3::keyed_hash(key, &self.seal_material());
        self.seal = Some(digest.to_hex().to_string());
    }

    /// True when the record carries a seal this key produced.
    ///
    /// The comparison is constant-time: an attacker who can submit records must
    /// not learn the seal byte by byte from timing.
    pub fn seal_is_valid(&self, key: &[u8; 32]) -> bool {
        let Some(seal) = self.seal.as_deref() else {
            return false;
        };
        if seal.len() != 64 {
            return false;
        }
        let digest = blake3::keyed_hash(key, &self.seal_material());
        let expected = digest.to_hex();
        let mut difference = 0u8;
        for (left, right) in seal.as_bytes().iter().zip(expected.as_bytes()) {
            difference |= left ^ right;
        }
        difference == 0
    }

    /// Render the record as JSON.
    pub fn to_json(&self) -> String {
        let mut map = self.fields();
        map.insert(
            "seal".into(),
            match &self.seal {
                Some(seal) => seal.clone().into(),
                None => Json::Null,
            },
        );
        Json::Object(map).to_string()
    }

    /// Parse a record, refusing anything malformed or out of range.
    pub fn from_json(text: &str) -> Result<Self> {
        if text.len() > MAX_RECORD_BYTES {
            return Err(Error::persistence("record exceeds its size ceiling"));
        }
        let value: Json =
            serde_json::from_str(text).map_err(|_| Error::persistence("record is not JSON"))?;
        if value.get("format").and_then(Json::as_str) != Some(RECORD_FORMAT) {
            return Err(Error::persistence("unknown record format"));
        }
        // The seal covers the parsed value, so the text must have one meaning:
        // a duplicate key, different whitespace or an unknown field would let two
        // consumers of the same stored text disagree.
        refuse_non_canonical(text, &value)?;
        let Some(object) = value.as_object() else {
            return Err(Error::persistence("record is not an object"));
        };
        for key in object.keys() {
            if !RECORD_KEYS.contains(&key.as_str()) {
                return Err(Error::persistence("record has an unknown field"));
            }
        }
        let provider = value
            .get("provider")
            .and_then(Json::as_str)
            // The same bound the introduction module applies to a provider
            // name: a kernel could describe a 129-byte name but never export a
            // record for it, so the two disagreed (R-17 round 5, L-5).
            .filter(|name| crate::security::valid_text(name, crate::intro::MAX_NAME_BYTES))
            .ok_or_else(|| Error::persistence("provider name is missing or out of range"))?;
        let object = value
            .get("object")
            .and_then(Json::as_u64)
            .ok_or_else(|| Error::persistence("missing object"))?;
        // Absent on records sealed before this field existed, and on records
        // for providers that do not serve modules: those restore under the
        // migration rule (R2-BND-03). Present as 64 lowercase hex characters;
        // anything else is a malformed record, not a missing hash.
        let content_hash = match value.get("content_hash") {
            None | Some(Json::Null) => None,
            Some(Json::String(text)) => Some(parse_hex32(text)?),
            Some(_) => return Err(Error::persistence("content hash is malformed")),
        };
        let methods =
            string_set(&value, "methods")?.ok_or_else(|| Error::persistence("missing methods"))?;
        if methods.is_empty() {
            return Err(Error::persistence("a record grants no methods"));
        }
        // The parser validates every text field it accepts: a record with an
        // empty or control-character method used to parse here and then fail in
        // the mint as `rpc/invalid-argument`, so the durable surface reported two
        // classes for one fault.
        for method in &methods {
            if !crate::receipts::valid_method(method) {
                return Err(Error::persistence("a record grants a malformed method"));
            }
        }
        // The count is a record-shape invariant too: a sealed record with
        // 65 methods used to parse here and then fail in the mint as
        // `rpc/invalid-argument`, so the durable surface reported two
        // classes for one fault (rework 12, #2).
        if methods.len() > crate::kernel::MAX_METHODS_PER_GRANT {
            return Err(Error::persistence(
                "a record grants too many methods (at most 64)",
            ));
        }
        let budget = value
            .get("budget")
            .and_then(Json::as_object)
            .ok_or_else(|| Error::persistence("missing budget"))?;
        // A nested key this format does not define is a text no writer
        // produces: the outer map is checked against `RECORD_KEYS`, and a
        // nested extra used to ride along under a valid seal (round 42, F1).
        refuse_unknown_keys(budget, BUDGET_KEYS, "budget")?;
        let number = |key: &str| -> Result<u64> {
            budget
                .get(key)
                .and_then(Json::as_u64)
                .ok_or_else(|| Error::persistence("a budget field is missing"))
        };
        let budget = Budget {
            max_calls: number("calls")?,
            max_bytes: number("bytes")?,
            max_wall_ms: number("wall_ms")?,
            max_nodes: number("nodes")?,
            max_depth: number("depth")?,
            max_array_len: number("array_len")?,
            max_value_size: number("value_size")?,
        };
        // A budget the parser refuses is a malformed record, not a bad argument:
        // the whole durable surface speaks `rpc/persistence`, and `restore` maps
        // the same check the same way.
        budget
            .check()
            .map_err(|_| Error::persistence("the record's budget is invalid"))?;
        let read_only = value
            .get("read_only")
            .and_then(Json::as_bool)
            .ok_or_else(|| Error::persistence("missing read_only"))?;
        let redact = value
            .get("redact")
            .and_then(Json::as_bool)
            .ok_or_else(|| Error::persistence("missing redact"))?;
        let path_scope = match value.get("path_scope") {
            None | Some(Json::Null) => None,
            Some(Json::String(scope))
                if crate::security::valid_text(scope, crate::kernel::MAX_PATH_SCOPE_BYTES) =>
            {
                Some(scope.clone())
            }
            // The mint refuses a scope that cannot be logged; refusing it here
            // makes the fault `rpc/persistence` before the store is claimed
            // (round 38, F6).
            Some(_) => return Err(Error::persistence("path scope is malformed")),
        };
        let topics = string_set(&value, "topics")?;
        if let Some(topics) = &topics {
            for topic in topics {
                if !crate::kernel::valid_topic(topic) {
                    return Err(Error::persistence("a record names a malformed topic"));
                }
            }
            // Same record-shape rule as `methods` (rework 12, #2).
            if topics.len() > crate::kernel::MAX_METHODS_PER_GRANT {
                return Err(Error::persistence(
                    "a record grants too many topics (at most 64)",
                ));
            }
        }
        // The writer always emits `publish`, so the canonical-text rule means
        // an absent field is refused before this default can apply. The default
        // stays as the reading of a parse that reaches here (a record built in
        // memory), and it narrows authority (no publishing) rather than widening
        // it; a record that names topics implies the grant (round 44, F-4).
        // A present field must have the type the record defines: `"publish":
        // "false"` used to parse as `true` (a non-empty string is not a bool, so
        // the default "topics imply publishing" applied), and a JSON-reading
        // policy tool disagreed with the kernel about the grant (round 41, F4).
        let publish = match value.get("publish") {
            None | Some(Json::Null) => topics.is_some(),
            Some(Json::Bool(flag)) => *flag,
            Some(_) => return Err(Error::persistence("publish is not a boolean")),
        };
        let tool_policy = match value.get("tool_policy") {
            None | Some(Json::Null) => None,
            Some(Json::Object(policy)) => {
                refuse_unknown_keys(policy, TOOL_POLICY_KEYS, "tool policy")?;
                // The same canonical list rule as `methods` and `topics`: a
                // reordered or duplicated allow-list used to parse into the
                // same set, so a sealed text did not have one meaning
                // (round 42, F1).
                let policy_value = Json::Object(policy.clone());
                let names = string_set(&policy_value, "allowed")?
                    .ok_or_else(|| Error::persistence("tool allow-list is missing"))?;
                for name in &names {
                    if !crate::receipts::valid_method(name) {
                        // The mint refuses such a name with `rpc/invalid-argument`
                        // after the store claim is spent; a record is checked
                        // against the same rule here (round 38, F6).
                        return Err(Error::persistence("a record names a malformed tool"));
                    }
                }
                // Same record-shape rule as `methods` (rework 12, #2).
                if names.len() > crate::kernel::MAX_METHODS_PER_GRANT {
                    return Err(Error::persistence(
                        "a record grants too many tools (at most 64)",
                    ));
                }
                Some(ToolPolicy {
                    allowed: names,
                    max_arg_bytes: policy
                        .get("max_arg_bytes")
                        .and_then(Json::as_u64)
                        .ok_or_else(|| Error::persistence("missing tool argument ceiling"))?,
                    allow_process: policy
                        .get("allow_process")
                        .and_then(Json::as_bool)
                        .ok_or_else(|| Error::persistence("missing allow_process"))?,
                })
            }
            Some(_) => return Err(Error::persistence("tool policy is malformed")),
        };
        let bound_to = match value.get("bound_to") {
            None | Some(Json::Null) => None,
            Some(Json::String(text)) => {
                let fingerprint = parse_hex32(text)?;
                // The all-zero fingerprint is the anonymous constant: a record
                // naming it would restore for a peer that proved nothing.
                if !crate::identity::bindable(fingerprint) {
                    return Err(Error::persistence(
                        "binding names an anonymous or loopback identity",
                    ));
                }
                Some(fingerprint)
            }
            Some(_) => return Err(Error::persistence("binding is malformed")),
        };
        let expires_at = match value.get("expires_at") {
            None | Some(Json::Null) => None,
            Some(number) => Some(
                number
                    .as_u64()
                    .ok_or_else(|| Error::persistence("deadline is malformed"))?,
            ),
        };
        // Same rule as `publish`: the clock mode decides how an absolute
        // deadline is read, so a text that is not a boolean must not silently
        // default it (round 41, F4).
        let wall_clock = match value.get("wall_clock") {
            None | Some(Json::Null) => false,
            Some(Json::Bool(flag)) => *flag,
            Some(_) => return Err(Error::persistence("wall_clock is not a boolean")),
        };
        let lease_ms = match value.get("lease_ms") {
            None | Some(Json::Null) => None,
            Some(number) => Some(
                number
                    .as_u64()
                    .ok_or_else(|| Error::persistence("lease is malformed"))?,
            ),
        };
        // A lease with no deadline would restore with no deadline at all: the
        // restorer takes its TTL from `expires_at`, so the lease would be
        // silently widened to "forever".
        if lease_ms.is_some() && expires_at.is_none() {
            return Err(Error::persistence(
                "a record carries a lease without a deadline",
            ));
        }
        // The mirror shape: restore always refuses a bounded record with no
        // lease (`a bounded record carries no lease`), so the parser must not
        // advertise it (round 39, L-5).
        if expires_at.is_some() && lease_ms.is_none() {
            return Err(Error::persistence("a bounded record carries no lease"));
        }
        // A zero lease would restore with no lifetime at all: the restorer
        // takes its TTL from the lease, so `ttl_ms` is `Some(0)`, the
        // pre-claim expiry check sees the record's future `expires_at` and
        // passes, and only the final block refuses — after the store claim
        // is spent (rework 12, #1). The export can never produce lease 0,
        // so the parser (the documented boundary) rejects it here.
        if lease_ms == Some(0) {
            return Err(Error::persistence("a record carries a zero lease"));
        }
        let record_id = match value.get("record_id") {
            Some(Json::String(text)) => parse_hex32(text)?,
            _ => return Err(Error::persistence("missing record id")),
        };
        if record_id == [0u8; 32] {
            return Err(Error::persistence("the record id is not a record id"));
        }
        // Absent on records sealed before this field existed: those
        // restore under the old rule (own id only). Present as an array of
        // lowercase-hex record ids, root first; the chain order is
        // meaningful, so it is kept as written and the final canonical-text
        // comparison refuses any reordering. A zero id is not a record id,
        // a duplicate names one ancestor twice, and the list can never be
        // longer than the lineage ceiling (RPC-01).
        let ancestor_record_ids = match value.get("ancestor_record_ids") {
            None | Some(Json::Null) => Vec::new(),
            Some(Json::Array(items)) => {
                if items.len() > crate::kernel::MAX_LINEAGE_DEPTH {
                    return Err(Error::persistence(
                        "ancestor record list exceeds the lineage ceiling",
                    ));
                }
                let mut ids = Vec::with_capacity(items.len());
                for item in items {
                    let text = item
                        .as_str()
                        .ok_or_else(|| Error::persistence("ancestor record id is not a string"))?;
                    let id = parse_hex32(text)?;
                    if id == [0u8; 32] {
                        return Err(Error::persistence("ancestor record id is not a record id"));
                    }
                    if ids.contains(&id) {
                        return Err(Error::persistence("ancestor record list repeats an id"));
                    }
                    // A record that names its own id as an ancestor restores
                    // and attenuates, but the child can never be exported
                    // (rework 12, #8).
                    if id == record_id {
                        return Err(Error::persistence(
                            "the ancestor record list names its own record id",
                        ));
                    }
                    ids.push(id);
                }
                ids
            }
            Some(_) => return Err(Error::persistence("ancestor record list is malformed")),
        };
        let seal = match value.get("seal") {
            None | Some(Json::Null) => None,
            // Lowercase hex only: `to_json` writes the seal in that form, and a
            // parser that accepted `ZZZZ…` or uppercase hex would hand back a
            // record `seal_is_valid` can never accept, so an operator's "it
            // parses" check would promise a restore that always fails
            // (round 3, F-4).
            Some(Json::String(text))
                if text.len() == 64
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
            {
                Some(text.clone())
            }
            Some(_) => return Err(Error::persistence("the seal is malformed")),
        };
        let record = Self {
            provider: provider.to_string(),
            object,
            content_hash,
            methods,
            budget,
            read_only,
            redact,
            path_scope,
            topics,
            publish,
            tool_policy,
            bound_to,
            expires_at,
            wall_clock,
            lease_ms,
            record_id,
            ancestor_record_ids,
            seal,
        };
        // The text must be the one this crate writes, key order included.
        // `refuse_non_canonical` re-renders the *parsed* map, and `serde_json`
        // carries `preserve_order` here, so it echoed the input order: a
        // reordered text parsed and kept a valid seal (round 43, F2).
        if record.to_json() != text {
            return Err(Error::persistence(
                "record text is not the canonical rendering of its value",
            ));
        }
        Ok(record)
    }

    /// The attributes a *restore* mints with.
    ///
    /// Crate-internal on purpose: this converts a parsed record into authority
    /// attributes without looking at the seal, so exposing it would publish a
    /// bridge that skips authentication (a record with `seal: null` would mint).
    /// The audited path is [`crate::Agent::restore_capability_with`], which
    /// verifies the seal, the tombstone and the binding first (and claims the
    /// record in the deployment's store); an embedder that needs the
    /// attributes should go through it.
    ///
    /// `ttl_ms` is the remaining lifetime, so the restored capability keeps the
    /// original absolute deadline. Persistence is `Durable`: this is a durable
    /// record by construction.
    pub(crate) fn attrs(&self, ttl_ms: Option<u64>) -> CapAttrs {
        let refs: Vec<&str> = self.methods.iter().map(String::as_str).collect();
        let mut attrs = CapAttrs::new(&refs).with_budget(self.budget);
        attrs.read_only = self.read_only;
        attrs.redact = self.redact;
        attrs.path_scope = self.path_scope.clone();
        attrs.topics = self.topics.clone();
        attrs.publish = self.publish;
        attrs.tool_policy = self.tool_policy.clone();
        attrs.bound_to = self.bound_to;
        attrs.persistence = CapPersistence::Durable;
        attrs.ttl_ms = ttl_ms;
        attrs
    }

    /// Length of the sealed record a durable mint or attenuation of `attrs`
    /// would produce, at worst, in bytes.
    ///
    /// The mint refuses a durable grant whose record would pass
    /// `MAX_RECORD_BYTES` (rework 12, #7): the count ceiling
    /// (`MAX_METHODS_PER_GRANT`) bounds how many names a grant carries, not
    /// how long they are, so 64 near-1024-byte methods mint fine and then
    /// fail every export at the re-parse — a grant that can never be
    /// exported. `attenuate` re-checks the same bound with the child's
    /// ancestor list (rework 13, #1): each attenuation appends one ancestor
    /// id, so a grant that minted and exported near the ceiling tips past
    /// the ceiling on a later attenuation. This measures the record the
    /// export would build, with the fields the caller cannot know taken at
    /// their largest: a module provider's content hash is assumed present,
    /// the binding is assumed present, and the seal is a full 64 hex
    /// characters. `ancestor_count` is the sealed list the export would
    /// carry — 0 for a fresh mint, the parent's count plus one for an
    /// attenuated child — and `lease_ms` is the remaining lease at its
    /// largest (the mint-time TTL, or the child's remaining lease at
    /// attenuate time); the deadline and lease only shrink after that, and
    /// the budget the export carries is the remaining one, so the probe is
    /// an upper bound on the export's record, exact except for at most
    /// ~180 bytes of assumed-present fields — a grant refused in that band
    /// would have exported with almost nothing to spare.
    pub(crate) fn fresh_durable_record_len(
        provider: &str,
        object: u64,
        attrs: &CapAttrs,
        expires_at: Option<u64>,
        lease_ms: Option<u64>,
        wall_clock: bool,
        ancestor_count: usize,
    ) -> usize {
        let probe = Self {
            provider: provider.to_string(),
            object,
            content_hash: Some([0u8; 32]),
            methods: attrs.methods.clone(),
            budget: attrs.budget,
            read_only: attrs.read_only,
            redact: attrs.redact,
            path_scope: attrs.path_scope.clone(),
            topics: attrs.topics.clone(),
            publish: attrs.publish,
            tool_policy: attrs.tool_policy.clone(),
            bound_to: attrs.bound_to.or(Some([0u8; 32])),
            expires_at,
            wall_clock,
            lease_ms,
            record_id: [0u8; 32],
            ancestor_record_ids: vec![[0u8; 32]; ancestor_count],
            seal: Some("0".repeat(64)),
        };
        probe.to_json().len()
    }
}

fn string_set(value: &Json, key: &str) -> Result<Option<BTreeSet<String>>> {
    match value.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Array(items)) => {
            let mut set = BTreeSet::new();
            let mut previous: Option<&str> = None;
            for item in items {
                let text = item
                    .as_str()
                    .ok_or_else(|| Error::persistence("a record list holds a non-string"))?;
                // The writer renders a sorted set, and the canonicality check
                // compares the parsed value with the text: an unsorted or
                // duplicated array parsed to the same set and passed, so two
                // texts shared one record and one seal (round 41, F4).
                if let Some(previous) = previous {
                    if text <= previous {
                        return Err(Error::persistence(
                            "a record list is not in canonical order",
                        ));
                    }
                }
                previous = Some(text);
                set.insert(text.to_string());
            }
            Ok(Some(set))
        }
        Some(_) => Err(Error::persistence("a record list is malformed")),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Parse 64 hex characters into 32 bytes.
///
/// ASCII is required before slicing: a 64-byte string of multi-byte characters
/// would otherwise be cut inside a code point and panic. A record that arrives
/// from a store or a peer must never turn a parse fault into a process fault.
fn parse_hex32(text: &str) -> Result<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return Err(Error::persistence("fingerprint must be 64 hex characters"));
    }
    // `from_str_radix` accepts a leading `+` and uppercase digits; a
    // fingerprint is lowercase hex, so the parser applies that rule itself
    // instead of leaving it to the later canonical-text comparison
    // (R-16 round 8, #5).
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::persistence("fingerprint is not hex"));
    }
    let mut out = [0u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| Error::persistence("fingerprint is not hex"))?;
    }
    Ok(out)
}
