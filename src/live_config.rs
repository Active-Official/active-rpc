//! RELAY-8: L-P59 live config — transactional hot reload with rollback
//! receipts.
//!
//! # What this module owns
//!
//! A running service holds one immutable config generation behind an atomic
//! pointer. A candidate generation is validated completely — parse, gate,
//! evaluate, redact, bind, compatibility, policy — before anything
//! observable changes. The current-generation pointer then swaps once, and
//! every apply, rejection, no-op, and rollback appends one receipt to a
//! hash-chained journal.
//!
//! # Durability order (normative)
//!
//! Validate → journal the receipt and fsync → publish the pointer → return
//! the receipt. No generation is observable before its receipt is durable.
//! A journal append/fsync error is ambiguous (the record may or may not be
//! durable), so it is fail-stop: nothing publishes, the service enters
//! degraded state, and no further append is attempted until recovery
//! re-establishes the true chain head.
//!
//! # Locking
//!
//! Readers clone the current `Arc` behind a short read lock and are never
//! blocked by validation, policy, journal append, or fsync. Validation runs
//! with no lock held. The writer lock serialises mutation; the journal
//! append happens while it is held, and the pointer swaps only after the
//! append returns. Expectation, idempotency, and predecessor identity are
//! rechecked inside the writer lock.
//!
//! # What a receipt never contains
//!
//! Config values (outside the journal-only redacted snapshot payload),
//! source text, diagnostic message text, invariant data, secret material,
//! tainted blob identity or payload, sender keys or signatures, capability
//! ids, or free text. Reasons are a closed code set. Time is a caller claim;
//! ordering authority is sequence and generation.
//!
//! # Scope
//!
//! Single-service, single-writer v1. Multi-file overlays, fleet rollout,
//! consensus, secret provisioning, receipt-history reads, and pruning are
//! explicitly out of scope (see the relay design §14).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, RwLock};

use active_core::Value;

use crate::error::{Error, Result as RpcResult};
use crate::value::{Arg, Call, Response, Value as RpcValue};

/// Domain separator for a receipt hash. Bumping it is a format change.
const RECEIPT_HASH_DOMAIN: &[u8] = b"active-rpc/live-config/receipt/v1\0";
/// Domain separator for the retained snapshot payload hash.
const SNAPSHOT_HASH_DOMAIN: &[u8] = b"active-rpc/live-config/snapshot/v1\0";
/// Domain separator for the field-defined request identity.
const REQUEST_HASH_DOMAIN: &[u8] = b"active-rpc/live-config/request/v1\0";

/// The chain's genesis link: an all-zero digest of the hash width.
pub const GENESIS_RECEIPT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Retained generations: snapshots and their schema forms. Receipts are
/// retained forever. The minimum is two; changing the default is a policy
/// decision, not a wire change.
pub const DEFAULT_RETENTION: usize = 8;

/// The idempotency-key ceiling, in bytes.
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;

/// The sender-claim ceiling, in bytes. The claim is journaled verbatim for
/// correlation; a longer one is a shape refusal before any receipt.
pub const MAX_SENDER_CLAIM_BYTES: usize = 256;

/// The actor identity ceiling, in bytes (stable id and correlation).
pub const MAX_ACTOR_BYTES: usize = 256;

/// The largest result-value node count accepted. Infinity's canonical
/// encoder refuses past ~4.19M nodes; a live config result must be
/// representable, so evaluation is clamped below that.
pub const MAX_LIVE_VALUE_NODES: u64 = 4_000_000;

/// The frozen budget component of a config's content identity. It is
/// deliberately independent of `Budget::default()`: changing the shipped
/// defaults must not change every retained `result_hash`.
pub const CONTENT_IDENTITY_BUDGET: crate::budget::Budget = crate::budget::Budget {
    max_calls: 10_000,
    max_bytes: 64 << 20,
    max_wall_ms: 5_000,
    max_nodes: 100_000,
    max_depth: 256,
    max_array_len: 100_000,
    max_value_size: 10_000_000,
};

/// Stable live-config refusal code: the compare-and-swap expectation failed.
pub const CODE_EXPECTATION_CONFLICT: &str = "live/expectation-conflict";
/// Stable live-config refusal code: the rollback target is not retained.
pub const CODE_PRUNED_TARGET: &str = "live/pruned-target";
/// Stable live-config refusal code: the rollback target never existed.
pub const CODE_UNKNOWN_TARGET: &str = "live/unknown-target";
/// Stable live-config refusal code: host policy refused the candidate.
pub const CODE_POLICY_DENIED: &str = "live/policy-denied";
/// Stable fallback code when every supplied refusal code is invalid.
pub const CODE_REFUSAL: &str = "live/refusal";

/// A stable authenticated actor.
///
/// `stable` survives capability re-mint and attenuation for the same
/// verified peer; `correlation` names the presented capability and is for
/// correlation with the kernel authorization log only. Neither is ever
/// caller-supplied text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ActorId {
    /// Stable authenticated identity; survives re-mint and attenuation.
    pub stable: String,
    /// Per-capability correlation id; never an identity or policy key.
    pub correlation: String,
}

/// The closed reason-code set. No free text exists in a receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReasonCode {
    /// The first configuration ever installed.
    InitialInstall,
    /// A routine, planned change.
    PlannedChange,
    /// A change made to correct an active incident.
    EmergencyChange,
    /// A rollback to the last known good generation.
    RollbackToKnownGood,
    /// A rollback after an incident was detected.
    RollbackAfterIncident,
    /// A drill or test; still receipted, never a bypass.
    TestOrDrill,
    /// The caller gave no reason.
    Unspecified,
}

impl ReasonCode {
    /// Every code, in wire order.
    pub const ALL: [ReasonCode; 7] = [
        ReasonCode::InitialInstall,
        ReasonCode::PlannedChange,
        ReasonCode::EmergencyChange,
        ReasonCode::RollbackToKnownGood,
        ReasonCode::RollbackAfterIncident,
        ReasonCode::TestOrDrill,
        ReasonCode::Unspecified,
    ];

    /// The documented wire/journal spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            ReasonCode::InitialInstall => "initial-install",
            ReasonCode::PlannedChange => "planned-change",
            ReasonCode::EmergencyChange => "emergency-change",
            ReasonCode::RollbackToKnownGood => "rollback-to-known-good",
            ReasonCode::RollbackAfterIncident => "rollback-after-incident",
            ReasonCode::TestOrDrill => "test-or-drill",
            ReasonCode::Unspecified => "unspecified",
        }
    }

    /// Parse a documented spelling; unknown text is `None`.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.as_str() == text)
    }
}

/// One receipt outcome. Generation minting follows from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveOutcome {
    /// A candidate became the current generation.
    Applied,
    /// A mutation was refused; no generation minted.
    Rejected,
    /// A prior generation was reinstalled as a new generation.
    RolledBack,
    /// The request would not change anything; no generation minted.
    NoOp,
}

impl LiveOutcome {
    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            LiveOutcome::Applied => "applied",
            LiveOutcome::Rejected => "rejected",
            LiveOutcome::RolledBack => "rolled-back",
            LiveOutcome::NoOp => "no-op",
        }
    }

    /// Parse the wire spelling.
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "applied" => LiveOutcome::Applied,
            "rejected" => LiveOutcome::Rejected,
            "rolled-back" => LiveOutcome::RolledBack,
            "no-op" => LiveOutcome::NoOp,
            _ => return None,
        })
    }

    /// Whether this outcome mints a new generation.
    pub fn mints_generation(self) -> bool {
        matches!(self, LiveOutcome::Applied | LiveOutcome::RolledBack)
    }
}

/// The mutating operation a receipt records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveOperation {
    /// Install a candidate generation.
    Propose,
    /// Reinstall a prior generation.
    Rollback,
}

impl LiveOperation {
    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            LiveOperation::Propose => "propose",
            LiveOperation::Rollback => "rollback",
        }
    }

    /// Parse the wire spelling.
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "propose" => LiveOperation::Propose,
            "rollback" => LiveOperation::Rollback,
            _ => return None,
        })
    }
}

/// One immutable config generation.
#[derive(Debug, Clone)]
pub struct ConfigSnapshot {
    /// Monotonic generation number; 1 is the first install.
    pub generation: u64,
    /// `bound_content_hash` of the redacted evaluated value.
    pub result_hash: String,
    /// The schema version the document declared, if any.
    pub schema_version: Option<String>,
    /// Identity of the retained schema-only extraction (`sha256:<hex>`).
    pub schema_hash: Option<String>,
    /// Redacted evaluated value. Secrets are markers, always.
    pub value: Value,
    /// Whether the evaluated value carries taint.
    pub tainted: bool,
    /// Receipt hash that installed this generation.
    pub installed_by: String,
    /// Source generation for a rollback-installed snapshot.
    pub rolled_back_from: Option<u64>,
}

/// The redacted candidate a host policy inspects. Never secret material.
pub struct CandidateView<'a> {
    /// The redacted evaluated value.
    pub value: &'a Value,
    /// `bound_content_hash` of the redacted value.
    pub result_hash: &'a str,
    /// The declared schema version, if any.
    pub schema_version: Option<&'a str>,
    /// The retained schema form's identity, if any.
    pub schema_hash: Option<&'a str>,
    /// Whether the value carries taint.
    pub tainted: bool,
    /// Stable codes produced so far (evaluation diagnostics and
    /// compatibility findings), sorted and deduplicated.
    pub codes: &'a [String],
}

/// A propose request. The envelope carries the candidate source.
#[derive(Debug, Clone)]
pub struct ProposeRequest {
    /// The generation the caller expects to replace.
    pub expected_generation: u64,
    /// The result hash the caller expects, when it pins content.
    pub expected_result_hash: Option<String>,
    /// Caller key, scoped to the stable actor.
    pub idempotency_key: String,
    /// Caller-supplied time claim; ordering authority is sequence.
    pub at_ms: u64,
    /// The closed reason code.
    pub reason: ReasonCode,
    /// Re-apply identical content as a new generation.
    pub force: bool,
    /// Canonical `DocumentEnvelope` bytes.
    pub envelope_bytes: Vec<u8>,
}

/// A rollback request.
#[derive(Debug, Clone)]
pub struct RollbackRequest {
    /// The generation the caller expects to replace.
    pub expected_generation: u64,
    /// The result hash the caller expects, when it pins content.
    pub expected_result_hash: Option<String>,
    /// An explicit target generation; `None` chooses the previous distinct.
    pub target_generation: Option<u64>,
    /// Caller key, scoped to the stable actor.
    pub idempotency_key: String,
    /// Caller-supplied time claim; ordering authority is sequence.
    pub at_ms: u64,
    /// The closed reason code.
    pub reason: ReasonCode,
}

/// One journal record: the receipt, plus the retained snapshot for
/// applied/rolled-back generations.
#[derive(Debug, Clone)]
pub struct JournalRecord {
    /// The receipt that names this record's decision.
    pub receipt: LiveReceipt,
    /// The retained snapshot, present iff the outcome mints a generation.
    pub snapshot: Option<SnapshotPayload>,
}

/// What recovery needs to republish a generation. Redacted only.
#[derive(Debug, Clone)]
pub struct SnapshotPayload {
    /// The bound result hash of the retained value. Bound into the payload
    /// hash and required to equal the receipt's `result_hash_after`.
    pub result_hash: String,
    /// The redacted evaluated value.
    pub value: Value,
    /// Whether the value carries taint.
    pub tainted: bool,
    /// The declared schema version, if any.
    pub schema_version: Option<String>,
    /// Canonical bytes of the redacted schema-only extraction.
    pub schema_form: Vec<u8>,
    /// The extraction's identity, if the generation declared a schema.
    pub schema_hash: Option<String>,
}

/// A mutation receipt. Every field is a hash, a generation, a stable code,
/// an actor identity, or a validated token; there is no value field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveReceipt {
    /// Chain position, from 1.
    pub sequence: u64,
    /// The previous receipt hash; the genesis constant when first.
    pub prev_receipt_hash: String,
    /// This receipt's field-defined hash.
    pub receipt_hash: String,
    /// The decision this receipt records.
    pub outcome: LiveOutcome,
    /// The operation that produced it.
    pub operation: LiveOperation,
    /// The generation current when the request was decided.
    pub generation_before: u64,
    /// The generation after; equal to `before` for rejected/no-op.
    pub generation_after: u64,
    /// The current result hash before the decision.
    pub result_hash_before: Option<String>,
    /// The current result hash after the decision.
    pub result_hash_after: Option<String>,
    /// The validated candidate's bound hash, when one was produced.
    pub candidate_hash: Option<String>,
    /// The rollback source generation, when this is a rollback.
    pub target_generation: Option<u64>,
    /// Stable codes only, sorted and deduplicated before hashing.
    pub codes: Vec<String>,
    /// The authenticated actor.
    pub actor: ActorId,
    /// The envelope `sender.id` claim, if present. Never an identity.
    pub sender_claim: Option<String>,
    /// The caller's idempotency key, scoped to the stable actor.
    pub idempotency_key: String,
    /// The field-defined request identity (non-secret fields only).
    pub request_hash: String,
    /// Caller-supplied time claim; ordering authority is sequence.
    pub at_ms: u64,
    /// The closed reason code.
    pub reason: ReasonCode,
}

impl LiveReceipt {
    /// The receipt hash over the field-defined, length-prefixed encoding.
    /// The stored `receipt_hash` is not an input. A journal record binds its
    /// snapshot payload hash; this form is for the payload-free view.
    pub fn computed_hash(&self) -> String {
        self.computed_hash_with_snapshot_hash(None)
    }

    /// The receipt hash with the journal record's snapshot payload hash (or
    /// its absent marker) appended after the receipt fields. The record's
    /// stored `receipt_hash` is this value.
    pub fn computed_hash_with_snapshot_hash(&self, snapshot_hash: Option<&str>) -> String {
        let mut hasher = FieldHasher::new(RECEIPT_HASH_DOMAIN);
        hasher.u64(self.sequence);
        hasher.text(&self.prev_receipt_hash);
        hasher.text(self.outcome.as_str());
        hasher.text(self.operation.as_str());
        hasher.u64(self.generation_before);
        hasher.u64(self.generation_after);
        hasher.optional_text(self.result_hash_before.as_deref());
        hasher.optional_text(self.result_hash_after.as_deref());
        hasher.optional_text(self.candidate_hash.as_deref());
        hasher.optional_u64(self.target_generation);
        hasher.count(self.codes.len());
        for code in &self.codes {
            hasher.text(code);
        }
        hasher.text(&self.actor.stable);
        hasher.text(&self.actor.correlation);
        hasher.optional_text(self.sender_claim.as_deref());
        hasher.text(&self.idempotency_key);
        hasher.text(&self.request_hash);
        hasher.u64(self.at_ms);
        hasher.text(self.reason.as_str());
        hasher.optional_text(snapshot_hash);
        hasher.finish()
    }
}

impl SnapshotPayload {
    /// A payload hash over the canonical value bytes, the schema form, and
    /// the metadata. Bound into the receipt hash via `snapshot_hash`.
    pub fn computed_hash(&self) -> Result<String, LiveError> {
        let value = crate::document::value_to_canonical_bytes(&self.value)
            .map_err(|_| LiveError::RecordTooLarge)?;
        let mut hasher = FieldHasher::new(SNAPSHOT_HASH_DOMAIN);
        hasher.text(&self.result_hash);
        hasher.bytes(&value);
        hasher.bytes(&self.schema_form);
        hasher.optional_text(self.schema_version.as_deref());
        hasher.optional_text(self.schema_hash.as_deref());
        hasher.bool(self.tainted);
        Ok(hasher.finish())
    }
}

/// The journal is the single durable artefact: append a receipt, recover
/// state. Implementations must fsync before `append_receipt` returns.
pub trait LiveJournal {
    /// Append one receipt and fsync before returning. An error is
    /// ambiguous: the record may or may not be durable.
    fn append_receipt(&mut self, record: &JournalRecord) -> Result<(), LiveError>;
    /// Verify the chain and rebuild the state recovery may publish.
    fn recover(&mut self) -> Result<RecoveredState, LiveError>;
}

/// What recovery proves before the service may mutate again.
#[derive(Debug, Clone)]
pub struct RecoveredState {
    /// Verified records, in sequence order.
    pub records: Vec<JournalRecord>,
    /// The last published generation, if any.
    pub current: Option<ConfigSnapshot>,
    /// Bytes truncated from a torn tail (never observable state).
    pub truncated_bytes: u64,
}

/// An in-memory journal for tests and explicitly non-durable use. Its name
/// says `Memory`: it loses the chain on restart.
#[derive(Debug, Default)]
pub struct MemoryJournal {
    records: Vec<JournalRecord>,
}

impl MemoryJournal {
    /// An empty in-memory journal. Not durable across a restart.
    pub fn new() -> Self {
        Self::default()
    }

    /// The records appended so far, in order.
    pub fn records(&self) -> &[JournalRecord] {
        &self.records
    }
}

impl LiveJournal for MemoryJournal {
    fn append_receipt(&mut self, record: &JournalRecord) -> Result<(), LiveError> {
        self.records.push(record.clone());
        Ok(())
    }

    fn recover(&mut self) -> Result<RecoveredState, LiveError> {
        verify_chain(&self.records)?;
        Ok(RecoveredState {
            current: republish(&self.records),
            records: self.records.clone(),
            truncated_bytes: 0,
        })
    }
}

/// The host policy hook. It sees redacted values only, runs synchronously
/// outside the writer lock, and must not call back into the service.
pub trait LivePolicy {
    /// Check host invariants on a redacted candidate. `Err` carries stable
    /// refusal codes.
    fn check_candidate(
        &self,
        current: Option<&ConfigSnapshot>,
        candidate: &CandidateView<'_>,
    ) -> Result<(), Vec<String>>;
    /// Whether this actor may install a breaking schema change.
    fn allow_breaking(&self, actor: &ActorId) -> bool {
        let _ = actor;
        false
    }
    /// Whether this actor may roll back past host invariants.
    fn allow_emergency_rollback(&self, actor: &ActorId) -> bool {
        let _ = actor;
        false
    }
}

/// The default policy: evaluation/compat/budget-clean candidates pass;
/// breaking changes and emergency rollbacks are denied.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPolicy;

impl LivePolicy for DefaultPolicy {
    fn check_candidate(
        &self,
        current: Option<&ConfigSnapshot>,
        candidate: &CandidateView<'_>,
    ) -> Result<(), Vec<String>> {
        let _ = (current, candidate);
        Ok(())
    }
}

/// The current state, as status exposes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveStatus {
    /// The current generation; 0 before the first install.
    pub generation: u64,
    /// The current result hash, if any.
    pub result_hash: Option<String>,
    /// The current schema version, if any.
    pub schema_version: Option<String>,
    /// The current schema form identity, if any.
    pub schema_hash: Option<String>,
    /// Whether the current value carries taint.
    pub tainted: bool,
    /// The chain head hash; the genesis constant when empty.
    pub chain_head_hash: String,
    /// The number of receipts in the chain.
    pub receipt_count: u64,
    /// Whether mutations are refused until recovery verifies the chain.
    pub degraded: bool,
}

/// The service state machine over a journal.
pub struct LiveConfig<J: LiveJournal> {
    current: RwLock<Option<std::sync::Arc<ConfigSnapshot>>>,
    meta: Mutex<Meta>,
    writer: Mutex<()>,
    journal: Mutex<J>,
    policy: std::sync::Arc<dyn LivePolicy + Send + Sync>,
    retention: usize,
}

struct Meta {
    history: Vec<std::sync::Arc<ConfigSnapshot>>,
    forms: HashMap<u64, Vec<u8>>,
    chain_head: String,
    receipt_count: u64,
    degraded: bool,
    /// The first broken chain position, when the service opened degraded.
    broken_at: Option<u64>,
    /// Bytes removed from a torn journal tail by this open.
    truncated_bytes: u64,
    idempotency: HashMap<(String, String), (String, LiveReceipt)>,
}

impl<J: LiveJournal> std::fmt::Debug for LiveConfig<J> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let meta = self.meta.lock();
        match meta {
            Ok(meta) => f
                .debug_struct("LiveConfig")
                .field("receipt_count", &meta.receipt_count)
                .field("chain_head", &meta.chain_head)
                .field("degraded", &meta.degraded)
                .field("retention", &self.retention)
                .finish(),
            Err(_) => f
                .debug_struct("LiveConfig")
                .field("receipt_count", &"<poisoned>")
                .finish(),
        }
    }
}

impl<J: LiveJournal> LiveConfig<J> {
    /// Open over a journal after verifying its chain, with the default
    /// policy and retention. A broken chain opens degraded so status can
    /// report it; use `open_with_head` to refuse it outright. History is
    /// never truncated.
    pub fn open(journal: J) -> Result<Self, LiveError> {
        Self::with_policy(journal, std::sync::Arc::new(DefaultPolicy))
    }

    /// Open over a journal with a host policy and default retention.
    pub fn with_policy(
        journal: J,
        policy: std::sync::Arc<dyn LivePolicy + Send + Sync>,
    ) -> Result<Self, LiveError> {
        Self::with_options(journal, policy, DEFAULT_RETENTION)
    }

    /// Open over a journal with a host policy and a retention window. The
    /// window is clamped to at least two generations.
    pub fn with_options(
        journal: J,
        policy: std::sync::Arc<dyn LivePolicy + Send + Sync>,
        retention: usize,
    ) -> Result<Self, LiveError> {
        Self::with_options_and_head(journal, policy, retention, None)
    }

    /// Open over a journal and require its chain head to equal a head the
    /// host learned out of band. This is the external anchor for an unkeyed
    /// chain: a wipe, a valid-prefix truncation, a transplant, or a forged
    /// append changes the head and is refused. A host that does not pin gets
    /// accidental-corruption detection only (relay §11.1).
    pub fn open_with_head(journal: J, expected_head: &str) -> Result<Self, LiveError> {
        Self::with_options_and_head(
            journal,
            std::sync::Arc::new(DefaultPolicy),
            DEFAULT_RETENTION,
            Some(expected_head),
        )
    }

    fn with_options_and_head(
        mut journal: J,
        policy: std::sync::Arc<dyn LivePolicy + Send + Sync>,
        retention: usize,
        expected_head: Option<&str>,
    ) -> Result<Self, LiveError> {
        let retention = retention.max(2);
        let recovered = match journal.recover() {
            Ok(recovered) => recovered,
            // A broken chain is reported as degraded, not as a failed start:
            // status is still queryable and every mutation is refused until
            // an operator resolves the chain. The unverified prefix is not
            // republished; the service reports generation 0 and degraded.
            Err(LiveError::ChainBroken { sequence, .. }) => {
                if expected_head.is_some() {
                    return Err(LiveError::ChainBroken {
                        sequence,
                        reason: "chain is broken under a pinned head",
                    });
                }
                return Ok(Self {
                    current: RwLock::new(None),
                    meta: Mutex::new(Meta {
                        history: Vec::new(),
                        forms: HashMap::new(),
                        chain_head: GENESIS_RECEIPT_HASH.to_string(),
                        receipt_count: 0,
                        degraded: true,
                        broken_at: Some(sequence),
                        truncated_bytes: 0,
                        idempotency: HashMap::new(),
                    }),
                    writer: Mutex::new(()),
                    journal: Mutex::new(journal),
                    policy,
                    retention,
                });
            }
            Err(other) => return Err(other),
        };
        let RecoveredState {
            records,
            current: _,
            truncated_bytes,
        } = recovered;
        let receipt_count = records.len() as u64;
        // Publish only the generation the verified receipt chain republished;
        // a third-party LiveJournal cannot inject a mismatched `current`.
        let current = republish(&records);
        let chain_head = records
            .last()
            .map(|record| record.receipt.receipt_hash.clone())
            .unwrap_or_else(|| GENESIS_RECEIPT_HASH.to_string());
        if expected_head.is_some_and(|expected| expected != chain_head) {
            return Err(LiveError::ChainBroken {
                sequence: receipt_count + 1,
                reason: "chain head does not match the pinned head",
            });
        }
        let mut history: Vec<std::sync::Arc<ConfigSnapshot>> = Vec::new();
        let mut forms = HashMap::new();
        let mut idempotency = HashMap::new();
        for record in records {
            if record.receipt.outcome.mints_generation() {
                if let Some(snapshot) = snapshot_from_record(&record) {
                    if let Some(payload) = &record.snapshot {
                        if snapshot.schema_hash.is_some() {
                            forms.insert(snapshot.generation, payload.schema_form.clone());
                        }
                    }
                    history.push(std::sync::Arc::new(snapshot));
                }
            }
            let stable = record.receipt.actor.stable.clone();
            let key = record.receipt.idempotency_key.clone();
            let request_hash = record.receipt.request_hash.clone();
            // Move the receipt rather than cloning the whole record: peak
            // open memory stays one receipt set, not two.
            idempotency.insert((stable, key), (request_hash, record.receipt));
        }
        prune(&mut history, &mut forms, retention);
        Ok(Self {
            current: RwLock::new(current.map(std::sync::Arc::new)),
            meta: Mutex::new(Meta {
                history,
                forms,
                chain_head,
                receipt_count,
                degraded: false,
                broken_at: None,
                truncated_bytes,
                idempotency,
            }),
            writer: Mutex::new(()),
            journal: Mutex::new(journal),
            policy,
            retention,
        })
    }

    /// The current generation, if any. Readers clone the `Arc` and never
    /// observe a mixture. A poisoned lock still yields the last published
    /// value; it never silently reports generation 0.
    pub fn current(&self) -> Option<std::sync::Arc<ConfigSnapshot>> {
        match self.current.read() {
            Ok(guard) => guard.clone(),
            Err(poison) => poison.into_inner().clone(),
        }
    }

    /// The retained generation history, oldest first.
    pub fn history(&self) -> Vec<std::sync::Arc<ConfigSnapshot>> {
        self.meta
            .lock()
            .map(|meta| meta.history.clone())
            .unwrap_or_default()
    }

    /// The current status view.
    pub fn status(&self) -> LiveStatus {
        let meta = self.lock_meta();
        let current = self.current();
        let chain_head_hash = meta.chain_head.clone();
        let receipt_count = meta.receipt_count;
        let degraded = meta.degraded;
        drop(meta);
        match current {
            Some(snapshot) => LiveStatus {
                generation: snapshot.generation,
                result_hash: Some(snapshot.result_hash.clone()),
                schema_version: snapshot.schema_version.clone(),
                schema_hash: snapshot.schema_hash.clone(),
                tainted: snapshot.tainted,
                chain_head_hash,
                receipt_count,
                degraded,
            },
            None => LiveStatus {
                generation: 0,
                result_hash: None,
                schema_version: None,
                schema_hash: None,
                tainted: false,
                chain_head_hash,
                receipt_count,
                degraded,
            },
        }
    }

    /// The journal, for this module's tests only. A host that owns the
    /// service must not bypass its sequence bookkeeping; reopen through
    /// `into_journal`.
    #[cfg(test)]
    pub(crate) fn journal(&self) -> MutexGuard<'_, J> {
        self.journal
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Consume the service and return its journal, for reopening or tests.
    pub fn into_journal(self) -> J {
        self.journal
            .into_inner()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// The current chain head (the genesis constant when empty).
    pub fn chain_head(&self) -> String {
        self.meta
            .lock()
            .map(|meta| meta.chain_head.clone())
            .unwrap_or_else(|_| GENESIS_RECEIPT_HASH.to_string())
    }

    /// The number of receipts in the chain.
    pub fn receipt_count(&self) -> u64 {
        self.meta
            .lock()
            .map(|meta| meta.receipt_count)
            .unwrap_or_default()
    }

    /// Whether an ambiguous journal failure or chain break put the service
    /// into the fail-stop state where mutations are refused.
    pub fn is_degraded(&self) -> bool {
        self.meta.lock().map(|meta| meta.degraded).unwrap_or(true)
    }

    /// The first broken chain position, when the service opened degraded.
    /// This is host-facing; the wire status map stays fixed at eight keys.
    pub fn broken_at(&self) -> Option<u64> {
        self.meta.lock().map(|meta| meta.broken_at).unwrap_or(None)
    }

    /// Bytes removed from a torn journal tail when this service opened.
    /// Host-facing; a non-zero value means recovery discarded an incomplete
    /// final append that was never published.
    pub fn truncated_bytes(&self) -> u64 {
        self.meta
            .lock()
            .map(|meta| meta.truncated_bytes)
            .unwrap_or_default()
    }

    /// Validate and install a candidate generation.
    ///
    /// `Ok` returns a receipt whose outcome is `Applied`, `Rejected`, or
    /// `NoOp`; a state-machine refusal is a receipt, not an error. `Err`
    /// covers transport/shape/idempotency misuse, journal failure, degraded
    /// state, and chain break — none of which is receipted.
    pub fn propose(
        &self,
        actor: &ActorId,
        request: &ProposeRequest,
        budget: &crate::budget::Budget,
    ) -> Result<LiveReceipt, LiveError> {
        if self.is_degraded() {
            return Err(LiveError::Degraded);
        }
        validate_actor(actor)?;
        validate_key(&request.idempotency_key)?;
        let envelope = crate::document::from_canonical_bytes(&request.envelope_bytes)
            .map_err(|_| LiveError::Shape("envelope bytes"))?;
        envelope
            .validate()
            .map_err(|_| LiveError::Shape("envelope shape"))?;
        if envelope.sender.as_ref().is_some_and(|sender| {
            sender.id.len() > MAX_SENDER_CLAIM_BYTES
                || sender
                    .id
                    .chars()
                    .any(|c| c.is_control() || crate::security::is_invisible_or_reordering(c))
        }) {
            return Err(LiveError::Shape("sender claim"));
        }
        let sender_claim = envelope.sender.as_ref().map(|sender| sender.id.clone());
        let unvalidated =
            |codes: Vec<String>, candidate_hash: Option<String>, check_expectation: bool| Refusal {
                actor,
                operation: LiveOperation::Propose,
                expected_generation: request.expected_generation,
                expected_result_hash: request.expected_result_hash.as_deref(),
                idempotency_key: &request.idempotency_key,
                request_hash: unvalidated_request_hash(
                    request.expected_generation,
                    request.expected_result_hash.as_deref(),
                    request.force,
                    request.reason,
                ),
                at_ms: request.at_ms,
                reason: request.reason,
                sender_claim: sender_claim.clone(),
                codes,
                candidate_hash,
                check_expectation,
            };

        // §8.3: a live-config candidate declares exactly `evaluate`.
        if !declares_only_evaluate(&envelope) {
            return self.refuse(unvalidated(vec!["E049".to_string()], None, false));
        }

        let source = match &envelope.payload {
            Value::String(source) => source.clone(),
            _ => return Err(LiveError::Shape("envelope payload")),
        };

        let module = match active_core::parse(&source, "live-config") {
            Ok(module) => module,
            Err(diagnostics) => {
                let codes = diagnostics.iter().map(|d| d.code.clone()).collect();
                return self.refuse(unvalidated(codes, None, false));
            }
        };

        // §8.3: held authorities are exactly `{evaluate}`, overriding the
        // hermetic engine's all-authorities default.
        let active_budget = budget.to_active_budget();
        let mut engine = active_core::Engine::hermetic();
        // A live config generation is a contract, not a resilient tool
        // result: a schema, blob-bound, or closed-table violation must refuse
        // the candidate instead of becoming a diagnostic on an applied value.
        engine.resilient = false;
        // The snapshot must be representable by the journal codec and the
        // document bridge; a caller's wider budget must not let a candidate
        // evaluate into a value the journal cannot decode or re-hash.
        let bridge_depth = crate::wire::MAX_VALUE_DEPTH as u64;
        let bridge_size = crate::document::MAX_DOCUMENT_BYTES as u64;
        let mut engine_budget = active_budget;
        engine_budget.max_depth = active_budget.max_depth.min(bridge_depth);
        engine_budget.max_value_size = active_budget.max_value_size.min(bridge_size);
        engine_budget.max_total_value_size = active_budget
            .max_total_value_size
            .min(bridge_size)
            .min(MAX_LIVE_VALUE_NODES);
        engine.budget = engine_budget;
        engine.capabilities = active_core::authority::CapabilitySet::parse_list(["evaluate"])
            .expect("evaluate is a known capability");
        // Content authority is enforced twice: the envelope must declare
        // exactly `evaluate` above, and the engine holds exactly that set, so
        // its own E049 gate refuses a candidate that reads secrets/env.
        let profile = active_core::secret::SecretProfile::analyze(&module);
        let (value, diagnostics) = match engine.evaluate(&module) {
            Ok(evaluated) => evaluated,
            Err(error) => {
                return self.refuse(unvalidated(eval_codes(&error), None, false));
            }
        };
        let payload_value = active_core::convert::redact_value(&profile, &value).into_value();
        let tainted = active_core::envelope::payload_tainted(&payload_value);
        let schema_version = active_core::envelope::document_schema_version(&module);
        let schema_form =
            match active_core::convert::schema_extract::extract_schema_form(&module, &profile) {
                Ok(form) => form,
                Err(_) => return Err(LiveError::Shape("schema extraction")),
            };
        let schema_hash = schema_form
            .as_deref()
            .map(active_core::convert::schema_extract::schema_form_hash);
        let result_hash = active_core::envelope::bound_content_hash(
            &payload_value,
            schema_version.as_deref(),
            None,
            // Content identity must not depend on the caller's capability or
            // lane budget, and must not drift when the shipped budget defaults
            // change: this frozen component identifies the configuration.
            &CONTENT_IDENTITY_BUDGET.to_active_budget(),
            module.mode,
            Some("strict"),
            tainted,
        );
        let payload = SnapshotPayload {
            result_hash: result_hash.clone(),
            value: payload_value.clone(),
            tainted,
            schema_version: schema_version.clone(),
            schema_form: schema_form.clone().unwrap_or_default(),
            schema_hash: schema_hash.clone(),
        };

        let (current, current_form) = {
            let meta = self.lock_meta();
            let current = self.current();
            let form = current.as_ref().and_then(|snapshot| {
                snapshot
                    .schema_hash
                    .as_ref()
                    .and_then(|_| meta.forms.get(&snapshot.generation).cloned())
            });
            if current
                .as_ref()
                .is_some_and(|snapshot| snapshot.schema_hash.is_some() && form.is_none())
            {
                return Err(LiveError::Shape("retained schema form"));
            }
            (current, form)
        };
        let mut codes: Vec<String> = diagnostics.iter().map(|d| d.code.clone()).collect();
        let (compat_codes, breaking) = compatibility(
            current.as_deref(),
            current_form.as_deref(),
            schema_form.as_deref(),
        )?;
        codes.extend(compat_codes);
        let mut normalized = normalize_codes(codes);
        let validated_refusal = |codes: Vec<String>, candidate_hash: Option<String>| Refusal {
            actor,
            operation: LiveOperation::Propose,
            expected_generation: request.expected_generation,
            expected_result_hash: request.expected_result_hash.as_deref(),
            idempotency_key: &request.idempotency_key,
            request_hash: propose_request_hash(
                request,
                &result_hash,
                schema_hash.as_deref(),
                schema_version.as_deref(),
                tainted,
            ),
            at_ms: request.at_ms,
            reason: request.reason,
            sender_claim: sender_claim.clone(),
            codes,
            candidate_hash,
            check_expectation: true,
        };
        let view = CandidateView {
            value: &payload.value,
            result_hash: &result_hash,
            schema_version: schema_version.as_deref(),
            schema_hash: schema_hash.as_deref(),
            tainted,
            codes: &normalized,
        };
        if breaking && !self.policy.allow_breaking(actor) {
            return self.refuse(validated_refusal(normalized, Some(result_hash.clone())));
        }
        if let Err(policy_codes) = self.policy.check_candidate(current.as_deref(), &view) {
            normalized.extend(policy_codes);
            let mut refused = normalize_codes(normalized);
            if refused.is_empty() {
                refused.push(CODE_POLICY_DENIED.to_string());
            }
            return self.refuse(validated_refusal(refused, Some(result_hash.clone())));
        }

        let request_hash = propose_request_hash(
            request,
            &result_hash,
            schema_hash.as_deref(),
            schema_version.as_deref(),
            tainted,
        );
        let no_op = !request.force
            && current_form.as_deref() == schema_form.as_deref()
            && current
                .as_ref()
                .is_some_and(|snapshot| snapshot.result_hash == result_hash);

        self.commit_propose(
            actor,
            request,
            ProposalCommit {
                payload,
                result_hash,
                request_hash,
                codes: normalized,
                no_op,
                sender_claim,
            },
        )
    }

    /// Validate and install a prior generation as a new generation.
    ///
    /// Re-validation compares the current schema to the target (the
    /// direction consumers experience) and runs host invariants against the
    /// target value. Breaking rollback needs `allow_breaking`; an
    /// invariant-violating rollback needs `allow_emergency_rollback`.
    pub fn rollback(
        &self,
        actor: &ActorId,
        request: &RollbackRequest,
    ) -> Result<LiveReceipt, LiveError> {
        if self.is_degraded() {
            return Err(LiveError::Degraded);
        }
        validate_actor(actor)?;
        validate_key(&request.idempotency_key)?;
        let request_hash = rollback_request_hash(request);
        let refuse_rollback =
            |codes: Vec<String>, candidate_hash: Option<String>, check_expectation: bool| Refusal {
                actor,
                operation: LiveOperation::Rollback,
                expected_generation: request.expected_generation,
                expected_result_hash: request.expected_result_hash.as_deref(),
                idempotency_key: &request.idempotency_key,
                request_hash: request_hash.clone(),
                at_ms: request.at_ms,
                reason: request.reason,
                sender_claim: None,
                codes,
                candidate_hash,
                check_expectation,
            };
        let (current, history) = {
            let meta = self.lock_meta();
            (self.current(), meta.history.clone())
        };
        let Some(current) = current else {
            return self.refuse(refuse_rollback(
                vec![CODE_UNKNOWN_TARGET.to_string()],
                None,
                true,
            ));
        };
        let target = match resolve_target(&history, current.generation, request.target_generation) {
            Ok(target) => target,
            Err(code) => {
                return self.refuse(refuse_rollback(vec![code.to_string()], None, true));
            }
        };
        // Fetch only the two forms this call needs, under one short lock;
        // cloning the whole retained form map before a no-op decision could
        // allocate retention * 32 MiB per call.
        let (current_form, target_form) = {
            let meta = self.lock_meta();
            if !meta
                .history
                .iter()
                .any(|snapshot| snapshot.generation == target.generation)
            {
                drop(meta);
                return self.refuse(refuse_rollback(
                    vec![CODE_PRUNED_TARGET.to_string()],
                    None,
                    true,
                ));
            }
            let form = |snapshot: &std::sync::Arc<ConfigSnapshot>| {
                snapshot
                    .schema_hash
                    .as_ref()
                    .and_then(|_| meta.forms.get(&snapshot.generation).cloned())
            };
            let current_form = form(&current);
            let target_form = form(&target);
            if (current.schema_hash.is_some() && current_form.is_none())
                || (target.schema_hash.is_some() && target_form.is_none())
            {
                return Err(LiveError::Shape("retained schema form"));
            }
            (current_form, target_form)
        };
        let (compat_codes, breaking) = compatibility(
            Some(current.as_ref()),
            current_form.as_deref(),
            target_form.as_deref(),
        )?;
        let mut normalized = normalize_codes(compat_codes);
        let view = CandidateView {
            value: &target.value,
            result_hash: &target.result_hash,
            schema_version: target.schema_version.as_deref(),
            schema_hash: target.schema_hash.as_deref(),
            tainted: target.tainted,
            codes: &normalized,
        };
        if breaking && !self.policy.allow_breaking(actor) {
            return self.refuse(refuse_rollback(
                normalized,
                Some(target.result_hash.clone()),
                true,
            ));
        }
        if let Err(policy_codes) = self.policy.check_candidate(Some(current.as_ref()), &view) {
            normalized.extend(policy_codes);
            normalized = normalize_codes(normalized);
            if !self.policy.allow_emergency_rollback(actor) {
                let mut refused = normalized;
                if refused.is_empty() {
                    refused.push(CODE_POLICY_DENIED.to_string());
                }
                return self.refuse(refuse_rollback(
                    refused,
                    Some(target.result_hash.clone()),
                    true,
                ));
            }
        }
        // A rollback is a no-op only when it restores the same contract as
        // well as the same value: two generations can share the bound value
        // hash (a schema without a version) while their schema forms differ.
        let no_op =
            target.result_hash == current.result_hash && target.schema_hash == current.schema_hash;
        self.commit_rollback(
            actor,
            request,
            RollbackCommit {
                request_hash,
                target,
                target_form,
                codes: normalized,
                no_op,
            },
        )
    }
}

/// Everything one refusal receipt needs. A struct keeps the call sites
/// readable and the function signature lint-clean.
struct Refusal<'a> {
    actor: &'a ActorId,
    operation: LiveOperation,
    expected_generation: u64,
    expected_result_hash: Option<&'a str>,
    idempotency_key: &'a str,
    request_hash: String,
    at_ms: u64,
    reason: ReasonCode,
    sender_claim: Option<String>,
    codes: Vec<String>,
    candidate_hash: Option<String>,
    check_expectation: bool,
}

/// The validated parts of a propose request, ready for the commit section.
struct ProposalCommit {
    payload: SnapshotPayload,
    result_hash: String,
    request_hash: String,
    codes: Vec<String>,
    no_op: bool,
    sender_claim: Option<String>,
}

/// The validated parts of a rollback request, ready for the commit section.
struct RollbackCommit {
    request_hash: String,
    target: std::sync::Arc<ConfigSnapshot>,
    target_form: Option<Vec<u8>>,
    codes: Vec<String>,
    no_op: bool,
}

impl<J: LiveJournal> LiveConfig<J> {
    fn lock_meta(&self) -> MutexGuard<'_, Meta> {
        match self.meta.lock() {
            Ok(guard) => guard,
            Err(poison) => {
                // A panic under the meta guard may have interrupted a commit
                // between the append and the head update. Fail closed.
                let mut guard = poison.into_inner();
                guard.degraded = true;
                guard
            }
        }
    }

    fn lock_writer(&self) -> MutexGuard<'_, ()> {
        match self.writer.lock() {
            Ok(guard) => guard,
            Err(poison) => {
                self.lock_meta().degraded = true;
                poison.into_inner()
            }
        }
    }

    /// Journal a refusal receipt. `check_expectation` selects whether the
    /// refusal happened before the commit section (authority/parse/eval:
    /// expectation is not consulted) or after candidate validation
    /// (compatibility/policy/target: an expectation mismatch is reported
    /// as the conflict it is).
    fn refuse(&self, refusal: Refusal<'_>) -> Result<LiveReceipt, LiveError> {
        let Refusal {
            actor,
            operation,
            expected_generation,
            expected_result_hash,
            idempotency_key,
            request_hash,
            at_ms,
            reason,
            sender_claim,
            codes,
            candidate_hash,
            check_expectation,
        } = refusal;
        let _writer = self.lock_writer();
        let (generation_before, result_hash_before, chain_head, sequence, conflict) = {
            let meta = self.lock_meta();
            if meta.degraded {
                return Err(LiveError::Degraded);
            }
            if let Some((stored_hash, receipt)) = meta
                .idempotency
                .get(&(actor.stable.clone(), idempotency_key.to_string()))
            {
                if stored_hash == &request_hash {
                    return Ok(receipt.clone());
                }
                return Err(LiveError::Misuse);
            }
            let current = self.current();
            let generation = current.as_ref().map_or(0, |snapshot| snapshot.generation);
            let result_hash = current
                .as_ref()
                .map(|snapshot| snapshot.result_hash.clone());
            let conflict = check_expectation
                && (generation != expected_generation
                    || expected_result_hash
                        .is_some_and(|expected| result_hash.as_deref() != Some(expected)));
            (
                generation,
                result_hash,
                meta.chain_head.clone(),
                meta.receipt_count + 1,
                conflict,
            )
        };
        let (mut codes, candidate_hash) = if conflict {
            (vec![CODE_EXPECTATION_CONFLICT.to_string()], None)
        } else {
            (normalize_codes(codes), candidate_hash)
        };
        if !conflict && codes.is_empty() {
            // A refusal must always carry a stable code; an invalid-only set
            // is replaced rather than journaled empty.
            codes.push(CODE_REFUSAL.to_string());
        }
        let mut receipt = LiveReceipt {
            sequence,
            prev_receipt_hash: chain_head,
            receipt_hash: String::new(),
            outcome: LiveOutcome::Rejected,
            operation,
            generation_before,
            generation_after: generation_before,
            result_hash_before,
            result_hash_after: None,
            candidate_hash,
            target_generation: None,
            codes,
            actor: actor.clone(),
            sender_claim,
            idempotency_key: idempotency_key.to_string(),
            request_hash,
            at_ms,
            reason,
        };
        receipt.result_hash_after = receipt.result_hash_before.clone();
        receipt.receipt_hash = receipt.computed_hash_with_snapshot_hash(None);
        self.append_and_record(receipt, None)
    }

    fn commit_propose(
        &self,
        actor: &ActorId,
        request: &ProposeRequest,
        commit: ProposalCommit,
    ) -> Result<LiveReceipt, LiveError> {
        let ProposalCommit {
            payload,
            result_hash,
            request_hash,
            codes,
            no_op,
            sender_claim,
        } = commit;
        let _writer = self.lock_writer();
        let (generation_before, result_hash_before, chain_head, sequence) = {
            let meta = self.lock_meta();
            if meta.degraded {
                return Err(LiveError::Degraded);
            }
            if let Some((stored_hash, receipt)) = meta
                .idempotency
                .get(&(actor.stable.clone(), request.idempotency_key.clone()))
            {
                if stored_hash == &request_hash {
                    return Ok(receipt.clone());
                }
                return Err(LiveError::Misuse);
            }
            let current = self.current();
            let generation = current.as_ref().map_or(0, |snapshot| snapshot.generation);
            let current_hash = current
                .as_ref()
                .map(|snapshot| snapshot.result_hash.clone());
            if generation != request.expected_generation
                || request
                    .expected_result_hash
                    .as_deref()
                    .is_some_and(|expected| current_hash.as_deref() != Some(expected))
            {
                let mut receipt = rejection_receipt(Rejection {
                    actor,
                    operation: LiveOperation::Propose,
                    sequence: meta.receipt_count + 1,
                    chain_head: &meta.chain_head,
                    generation,
                    result_hash: current_hash,
                    request_hash: &request_hash,
                    idempotency_key: &request.idempotency_key,
                    at_ms: request.at_ms,
                    reason: request.reason,
                    sender_claim,
                    codes: vec![CODE_EXPECTATION_CONFLICT.to_string()],
                    candidate_hash: None,
                });
                receipt.receipt_hash = receipt.computed_hash_with_snapshot_hash(None);
                drop(meta);
                return self.append_and_record(receipt, None);
            }
            let chain_head = meta.chain_head.clone();
            let sequence = meta.receipt_count + 1;
            (generation, current_hash, chain_head, sequence)
        };
        let outcome = if no_op {
            LiveOutcome::NoOp
        } else {
            LiveOutcome::Applied
        };
        let generation_after = if no_op {
            generation_before
        } else {
            generation_before + 1
        };
        let result_hash_after = if no_op {
            result_hash_before.clone()
        } else {
            Some(result_hash.clone())
        };
        let snapshot = if no_op { None } else { Some(payload) };
        let mut receipt = LiveReceipt {
            sequence,
            prev_receipt_hash: chain_head,
            receipt_hash: String::new(),
            outcome,
            operation: LiveOperation::Propose,
            generation_before,
            generation_after,
            result_hash_before,
            result_hash_after,
            candidate_hash: Some(result_hash),
            target_generation: None,
            codes,
            actor: actor.clone(),
            sender_claim,
            idempotency_key: request.idempotency_key.clone(),
            request_hash,
            at_ms: request.at_ms,
            reason: request.reason,
        };
        let snapshot_payload = snapshot
            .as_ref()
            .map(|payload| payload.computed_hash())
            .transpose()?;
        receipt.receipt_hash =
            receipt.computed_hash_with_snapshot_hash(snapshot_payload.as_deref());
        if let Some(payload) = snapshot {
            let built = snapshot_from_payload(receipt.generation_after, payload, &receipt);
            self.append_and_record_with_snapshot(receipt, Some(built.0), Some(built.1))
        } else {
            self.append_and_record(receipt, None)
        }
    }

    fn commit_rollback(
        &self,
        actor: &ActorId,
        request: &RollbackRequest,
        commit: RollbackCommit,
    ) -> Result<LiveReceipt, LiveError> {
        let RollbackCommit {
            request_hash,
            target,
            target_form,
            codes,
            no_op,
        } = commit;
        let _writer = self.lock_writer();
        let (generation_before, result_hash_before, chain_head, sequence) = {
            let meta = self.lock_meta();
            if meta.degraded {
                return Err(LiveError::Degraded);
            }
            if let Some((stored_hash, receipt)) = meta
                .idempotency
                .get(&(actor.stable.clone(), request.idempotency_key.clone()))
            {
                if stored_hash == &request_hash {
                    return Ok(receipt.clone());
                }
                return Err(LiveError::Misuse);
            }
            let current = self.current();
            let generation = current.as_ref().map_or(0, |snapshot| snapshot.generation);
            let result_hash = current
                .as_ref()
                .map(|snapshot| snapshot.result_hash.clone());
            if generation != request.expected_generation
                || request
                    .expected_result_hash
                    .as_deref()
                    .is_some_and(|expected| result_hash.as_deref() != Some(expected))
            {
                let mut receipt = rejection_receipt(Rejection {
                    actor,
                    operation: LiveOperation::Rollback,
                    sequence: meta.receipt_count + 1,
                    chain_head: &meta.chain_head,
                    generation,
                    result_hash,
                    request_hash: &request_hash,
                    idempotency_key: &request.idempotency_key,
                    at_ms: request.at_ms,
                    reason: request.reason,
                    sender_claim: None,
                    codes: vec![CODE_EXPECTATION_CONFLICT.to_string()],
                    candidate_hash: None,
                });
                receipt.receipt_hash = receipt.computed_hash_with_snapshot_hash(None);
                drop(meta);
                return self.append_and_record(receipt, None);
            }
            let target_still_retained = meta
                .history
                .iter()
                .any(|snapshot| snapshot.generation == target.generation);
            if !target_still_retained {
                let earliest = meta
                    .history
                    .iter()
                    .map(|snapshot| snapshot.generation)
                    .min()
                    .unwrap_or(0);
                let code = if target.generation < earliest {
                    CODE_PRUNED_TARGET
                } else {
                    CODE_UNKNOWN_TARGET
                };
                let mut receipt = rejection_receipt(Rejection {
                    actor,
                    operation: LiveOperation::Rollback,
                    sequence: meta.receipt_count + 1,
                    chain_head: &meta.chain_head,
                    generation,
                    result_hash,
                    request_hash: &request_hash,
                    idempotency_key: &request.idempotency_key,
                    at_ms: request.at_ms,
                    reason: request.reason,
                    sender_claim: None,
                    codes: vec![code.to_string()],
                    candidate_hash: None,
                });
                receipt.receipt_hash = receipt.computed_hash_with_snapshot_hash(None);
                drop(meta);
                return self.append_and_record(receipt, None);
            }
            let chain_head = meta.chain_head.clone();
            let sequence = meta.receipt_count + 1;
            (generation, result_hash, chain_head, sequence)
        };
        let outcome = if no_op {
            LiveOutcome::NoOp
        } else {
            LiveOutcome::RolledBack
        };
        let generation_after = if no_op {
            generation_before
        } else {
            generation_before + 1
        };
        let result_hash_after = if no_op {
            result_hash_before.clone()
        } else {
            Some(target.result_hash.clone())
        };
        let payload = if no_op {
            None
        } else {
            Some(SnapshotPayload {
                result_hash: target.result_hash.clone(),
                value: target.value.clone(),
                tainted: target.tainted,
                schema_version: target.schema_version.clone(),
                schema_form: target_form.unwrap_or_default(),
                schema_hash: target.schema_hash.clone(),
            })
        };
        let snapshot_hash = payload
            .as_ref()
            .map(|payload| payload.computed_hash())
            .transpose()?;
        let mut receipt = LiveReceipt {
            sequence,
            prev_receipt_hash: chain_head,
            receipt_hash: String::new(),
            outcome,
            operation: LiveOperation::Rollback,
            generation_before,
            generation_after,
            result_hash_before,
            result_hash_after,
            candidate_hash: Some(target.result_hash.clone()),
            target_generation: Some(target.generation),
            codes,
            actor: actor.clone(),
            sender_claim: None,
            idempotency_key: request.idempotency_key.clone(),
            request_hash,
            at_ms: request.at_ms,
            reason: request.reason,
        };
        receipt.receipt_hash = receipt.computed_hash_with_snapshot_hash(snapshot_hash.as_deref());
        if let Some(payload) = payload {
            let built = snapshot_from_payload(receipt.generation_after, payload, &receipt);
            self.append_and_record_with_snapshot(receipt, Some(built.0), Some(built.1))
        } else {
            self.append_and_record(receipt, None)
        }
    }

    fn append_and_record(
        &self,
        receipt: LiveReceipt,
        snapshot: Option<SnapshotPayload>,
    ) -> Result<LiveReceipt, LiveError> {
        self.append_and_record_with_snapshot(receipt, snapshot, None)
    }

    fn append_and_record_with_snapshot(
        &self,
        receipt: LiveReceipt,
        snapshot: Option<SnapshotPayload>,
        built: Option<std::sync::Arc<ConfigSnapshot>>,
    ) -> Result<LiveReceipt, LiveError> {
        let record = JournalRecord {
            receipt: receipt.clone(),
            snapshot: snapshot.clone(),
        };
        match self
            .journal
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .append_receipt(&record)
        {
            Ok(()) => {}
            // A byte-ceiling refusal is deterministic and writes nothing:
            // the journal is intact, so the service stays usable.
            Err(LiveError::Full) => return Err(LiveError::Full),
            Err(LiveError::RecordTooLarge) => return Err(LiveError::RecordTooLarge),
            Err(_) => {
                self.lock_meta().degraded = true;
                return Err(LiveError::Journal);
            }
        }
        let mut meta = self.lock_meta();
        meta.chain_head = receipt.receipt_hash.clone();
        meta.receipt_count = receipt.sequence;
        meta.idempotency.insert(
            (
                receipt.actor.stable.clone(),
                receipt.idempotency_key.clone(),
            ),
            (receipt.request_hash.clone(), receipt.clone()),
        );
        if let Some(built) = &built {
            meta.history.push(built.clone());
            if let Some(snapshot) = &snapshot {
                if snapshot.schema_hash.is_some() {
                    meta.forms
                        .insert(built.generation, snapshot.schema_form.clone());
                } else {
                    meta.forms.remove(&built.generation);
                }
            }
            let Meta { history, forms, .. } = &mut *meta;
            prune(history, forms, self.retention);
        }
        // Publish while the meta guard is held so status() observes one
        // atomic (generation, chain head, receipt count) tuple. The lock
        // order is meta -> current everywhere.
        if let Some(built) = built {
            let mut current = match self.current.write() {
                Ok(guard) => guard,
                Err(poison) => poison.into_inner(),
            };
            *current = Some(built);
        }
        drop(meta);
        Ok(receipt)
    }
}

/// Everything a rejection receipt needs. A struct keeps the constructor
/// readable and lint-clean.
struct Rejection<'a> {
    actor: &'a ActorId,
    operation: LiveOperation,
    sequence: u64,
    chain_head: &'a str,
    generation: u64,
    result_hash: Option<String>,
    request_hash: &'a str,
    idempotency_key: &'a str,
    at_ms: u64,
    reason: ReasonCode,
    sender_claim: Option<String>,
    codes: Vec<String>,
    candidate_hash: Option<String>,
}

fn rejection_receipt(rejection: Rejection<'_>) -> LiveReceipt {
    let Rejection {
        actor,
        operation,
        sequence,
        chain_head,
        generation,
        result_hash,
        request_hash,
        idempotency_key,
        at_ms,
        reason,
        sender_claim,
        codes,
        candidate_hash,
    } = rejection;
    LiveReceipt {
        sequence,
        prev_receipt_hash: chain_head.to_string(),
        receipt_hash: String::new(),
        outcome: LiveOutcome::Rejected,
        operation,
        generation_before: generation,
        generation_after: generation,
        result_hash_before: result_hash.clone(),
        result_hash_after: result_hash,
        candidate_hash,
        target_generation: None,
        codes: normalize_codes(codes),
        actor: actor.clone(),
        sender_claim,
        idempotency_key: idempotency_key.to_string(),
        request_hash: request_hash.to_string(),
        at_ms,
        reason,
    }
}

fn snapshot_from_payload(
    generation: u64,
    payload: SnapshotPayload,
    receipt: &LiveReceipt,
) -> (SnapshotPayload, std::sync::Arc<ConfigSnapshot>) {
    let snapshot = std::sync::Arc::new(ConfigSnapshot {
        generation,
        result_hash: receipt.result_hash_after.clone().unwrap_or_default(),
        schema_version: payload.schema_version.clone(),
        schema_hash: payload.schema_hash.clone(),
        value: payload.value.clone(),
        tainted: payload.tainted,
        installed_by: receipt.receipt_hash.clone(),
        rolled_back_from: receipt.target_generation,
    });
    (payload, snapshot)
}

/// The last applied/rolled-back generation, rebuilt from verified records.
fn republish(records: &[JournalRecord]) -> Option<ConfigSnapshot> {
    let mut current: Option<ConfigSnapshot> = None;
    for record in records {
        match record.receipt.outcome {
            LiveOutcome::Applied | LiveOutcome::RolledBack => {
                current = snapshot_from_record(record);
            }
            LiveOutcome::Rejected | LiveOutcome::NoOp => {}
        }
    }
    current
}

fn snapshot_from_record(record: &JournalRecord) -> Option<ConfigSnapshot> {
    let payload = record.snapshot.as_ref()?;
    Some(ConfigSnapshot {
        generation: record.receipt.generation_after,
        result_hash: payload.result_hash.clone(),
        schema_version: payload.schema_version.clone(),
        schema_hash: payload.schema_hash.clone(),
        value: payload.value.clone(),
        tainted: payload.tainted,
        installed_by: record.receipt.receipt_hash.clone(),
        rolled_back_from: record.receipt.target_generation,
    })
}

/// Verify a journal's receipt chain. Returns the first break, never a
/// repaired chain: the caller decides between torn-tail repair and
/// degraded refusal.
pub fn verify_chain(records: &[JournalRecord]) -> Result<(), LiveError> {
    let mut previous_hash = GENESIS_RECEIPT_HASH.to_string();
    let mut generation = 0u64;
    let mut result_hash: Option<String> = None;
    // One live receipt per (stable actor, idempotency key). Misuse is never
    // receipted, so a second record for one key is chain corruption.
    let mut keys: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    // Generations installed by an applied or rolled-back record. A rollback
    // may name only one of these, and only an earlier one.
    let mut minted: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for (index, record) in records.iter().enumerate() {
        let sequence = index as u64 + 1;
        let receipt = &record.receipt;
        let fail = |reason: &'static str| Err(LiveError::ChainBroken { sequence, reason });
        if receipt.sequence != sequence {
            return fail("sequence discontinuity");
        }
        if receipt.prev_receipt_hash != previous_hash {
            return fail("previous-hash discontinuity");
        }
        let snapshot_hash = match &record.snapshot {
            Some(payload) => match payload.computed_hash() {
                Ok(hash) => Some(hash),
                Err(_) => return fail("snapshot payload hash failed"),
            },
            None => None,
        };
        if receipt.computed_hash_with_snapshot_hash(snapshot_hash.as_deref())
            != receipt.receipt_hash
        {
            return fail("receipt hash mismatch");
        }
        if receipt.generation_before != generation {
            return fail("generation-before discontinuity");
        }
        if receipt.result_hash_before != result_hash {
            return fail("result-hash-before discontinuity");
        }
        let expected_after = if receipt.outcome.mints_generation() {
            generation + 1
        } else {
            generation
        };
        if receipt.generation_after != expected_after {
            return fail("generation-after is not monotonic");
        }
        if receipt.outcome.mints_generation() {
            let Some(payload) = record.snapshot.as_ref() else {
                return fail("a minted generation has no retained snapshot");
            };
            let Some(after) = receipt.result_hash_after.as_ref() else {
                return fail("a minted generation has no result hash");
            };
            if receipt.candidate_hash.as_deref() != Some(after.as_str()) {
                return fail("candidate hash disagrees with the result hash");
            }
            if &payload.result_hash != after {
                return fail("payload result hash disagrees with the receipt");
            }
            if payload.schema_form.len()
                > active_core::convert::schema_extract::MAX_SCHEMA_FORM_BYTES
            {
                return fail("retained schema form exceeds its size ceiling");
            }
            match &payload.schema_hash {
                Some(hash) => {
                    if hash
                        != &active_core::convert::schema_extract::schema_form_hash(
                            &payload.schema_form,
                        )
                    {
                        return fail("schema hash disagrees with the retained form");
                    }
                }
                None => {
                    if !payload.schema_form.is_empty() {
                        return fail("a schema-less generation carries a schema form");
                    }
                }
            }
            match (
                receipt.outcome,
                receipt.operation,
                receipt.target_generation,
            ) {
                (LiveOutcome::Applied, LiveOperation::Propose, None) => {}
                (LiveOutcome::RolledBack, LiveOperation::Rollback, Some(target))
                    if minted.contains(&target) && target < receipt.generation_after => {}
                _ => return fail("a minted generation has an invalid outcome/operation"),
            }
            minted.insert(receipt.generation_after);
        } else if record.snapshot.is_some() {
            return fail("a non-minted record carries a snapshot");
        }
        if !keys.insert((
            receipt.actor.stable.clone(),
            receipt.idempotency_key.clone(),
        )) {
            return fail("two receipts for one actor and idempotency key");
        }
        if normalize_codes(receipt.codes.clone()) != receipt.codes {
            return fail("receipt codes are not normalized");
        }
        if validate_key(&receipt.idempotency_key).is_err() {
            return fail("receipt idempotency key is invalid");
        }
        if validate_actor(&receipt.actor).is_err() {
            return fail("receipt actor identity is invalid");
        }
        if let Some(claim) = &receipt.sender_claim {
            if claim.len() > MAX_SENDER_CLAIM_BYTES
                || claim
                    .chars()
                    .any(|c| c.is_control() || crate::security::is_invisible_or_reordering(c))
            {
                return fail("receipt sender claim is invalid");
            }
        }
        if !receipt.outcome.mints_generation()
            && receipt.result_hash_after != receipt.result_hash_before
        {
            return fail("a non-minted receipt changed the result hash");
        }
        if receipt.operation == LiveOperation::Propose && receipt.target_generation.is_some() {
            return fail("a propose receipt names a target generation");
        }
        previous_hash = receipt.receipt_hash.clone();
        generation = receipt.generation_after;
        result_hash = receipt.result_hash_after.clone();
    }
    Ok(())
}

/// Validate and normalize a caller idempotency key.
/// Validate an actor identity before it can enter a receipt. A host-supplied
/// local actor or a malformed correlation id must not create a receipt that
/// recovery would reject.
fn validate_actor(actor: &ActorId) -> Result<(), LiveError> {
    let valid = |text: &str| {
        !text.is_empty()
            && text.len() <= MAX_ACTOR_BYTES
            && !text
                .chars()
                .any(|c| c.is_control() || crate::security::is_invisible_or_reordering(c))
    };
    if valid(&actor.stable) && valid(&actor.correlation) {
        Ok(())
    } else {
        Err(LiveError::Shape("actor"))
    }
}

fn validate_key(key: &str) -> Result<(), LiveError> {
    if key.is_empty()
        || key.len() > MAX_IDEMPOTENCY_KEY_BYTES
        || key
            .chars()
            .any(|c| c.is_control() || crate::security::is_invisible_or_reordering(c))
    {
        return Err(LiveError::Shape("idempotency key"));
    }
    Ok(())
}

fn declares_only_evaluate(envelope: &active_core::envelope::DocumentEnvelope) -> bool {
    matches!(envelope.capabilities.as_deref(), Some([only]) if only == "evaluate")
}

fn eval_codes(error: &active_core::EvalError) -> Vec<String> {
    match error {
        active_core::EvalError::ValidationFailed { diagnostics } => {
            diagnostics.iter().map(|d| d.code.clone()).collect()
        }
        other => vec![other.code().to_string()],
    }
}

/// Stable-code validation: ASCII letters, digits, `-`, `_`, `.`, `/`, at
/// most 64 bytes. Anything else is dropped rather than journaled.
fn normalize_codes(codes: Vec<String>) -> Vec<String> {
    let mut codes: Vec<String> = codes
        .into_iter()
        .filter(|code| {
            !code.is_empty()
                && code.len() <= 64
                && code.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/')
                })
        })
        .collect();
    codes.sort();
    codes.dedup();
    codes
}

fn compatibility(
    current: Option<&ConfigSnapshot>,
    current_form: Option<&[u8]>,
    candidate_form: Option<&[u8]>,
) -> Result<(Vec<String>, bool), LiveError> {
    let _ = current;
    match (current_form, candidate_form) {
        (None, None) => Ok((Vec::new(), false)),
        (None, Some(_)) => Ok((
            vec![active_core::convert::compat::code::SCHEMA_APPEARED.to_string()],
            false,
        )),
        (Some(_), None) => Ok((
            vec![active_core::convert::compat::code::SCHEMA_REMOVED.to_string()],
            true,
        )),
        (Some(old), Some(new)) => {
            let old_module = active_core::convert::schema_extract::module_from_schema_form(old)
                .map_err(|_| LiveError::Shape("retained schema form"))?;
            let new_module = active_core::convert::schema_extract::module_from_schema_form(new)
                .map_err(|_| LiveError::Shape("candidate schema form"))?;
            let findings = active_core::convert::compat::compare(&old_module, &new_module)
                .map_err(|_| LiveError::Shape("schema compatibility"))?;
            let breaking = findings.iter().any(|finding| finding.is_breaking());
            Ok((
                findings.into_iter().map(|finding| finding.code).collect(),
                breaking,
            ))
        }
    }
}

fn resolve_target(
    history: &[std::sync::Arc<ConfigSnapshot>],
    current_generation: u64,
    explicit: Option<u64>,
) -> Result<std::sync::Arc<ConfigSnapshot>, &'static str> {
    let current = history
        .iter()
        .find(|snapshot| snapshot.generation == current_generation)
        .cloned();
    let Some(current) = current else {
        return Err(CODE_UNKNOWN_TARGET);
    };
    let target = match explicit {
        Some(generation) => history
            .iter()
            .find(|snapshot| snapshot.generation == generation)
            .cloned()
            .ok_or_else(|| {
                let earliest = history.iter().map(|s| s.generation).min().unwrap_or(0);
                if generation < earliest {
                    CODE_PRUNED_TARGET
                } else {
                    CODE_UNKNOWN_TARGET
                }
            })?,
        None => history
            .iter()
            .rev()
            .find(|snapshot| {
                snapshot.generation != current.generation
                    && (snapshot.result_hash != current.result_hash
                        || snapshot.schema_hash != current.schema_hash)
            })
            .cloned()
            .ok_or(CODE_UNKNOWN_TARGET)?,
    };
    Ok(target)
}

fn prune(
    history: &mut Vec<std::sync::Arc<ConfigSnapshot>>,
    forms: &mut HashMap<u64, Vec<u8>>,
    retention: usize,
) {
    while history.len() > retention {
        let dropped = history.remove(0);
        forms.remove(&dropped.generation);
    }
}

fn propose_request_hash(
    request: &ProposeRequest,
    result_hash: &str,
    schema_hash: Option<&str>,
    schema_version: Option<&str>,
    tainted: bool,
) -> String {
    let mut hasher = FieldHasher::new(REQUEST_HASH_DOMAIN);
    hasher.text("propose");
    hasher.u64(request.expected_generation);
    hasher.optional_text(request.expected_result_hash.as_deref());
    hasher.bool(request.force);
    hasher.text(request.reason.as_str());
    hasher.text(result_hash);
    hasher.optional_text(schema_hash);
    hasher.optional_text(schema_version);
    hasher.bool(tainted);
    hasher.finish()
}

/// The request identity of a refusal that happened before evaluation. The
/// redacted candidate identity does not exist yet, so the hash covers the
/// request metadata and an explicit `unvalidated` marker: two malformed
/// candidates under one key replay the same refusal instead of pretending
/// the service validated and distinguished them.
fn unvalidated_request_hash(
    expected_generation: u64,
    expected_result_hash: Option<&str>,
    force: bool,
    reason: ReasonCode,
) -> String {
    let mut hasher = FieldHasher::new(REQUEST_HASH_DOMAIN);
    hasher.text("propose");
    hasher.u64(expected_generation);
    hasher.optional_text(expected_result_hash);
    hasher.bool(force);
    hasher.text("unvalidated");
    hasher.text(reason.as_str());
    hasher.finish()
}

fn rollback_request_hash(request: &RollbackRequest) -> String {
    let mut hasher = FieldHasher::new(REQUEST_HASH_DOMAIN);
    hasher.text("rollback");
    hasher.u64(request.expected_generation);
    hasher.optional_text(request.expected_result_hash.as_deref());
    hasher.optional_u64(request.target_generation);
    hasher.text(request.reason.as_str());
    hasher.finish()
}

/// Length-prefixed, domain-separated field hashing. Length prefixes make
/// field-boundary ambiguity impossible.
struct FieldHasher {
    hasher: blake3::Hasher,
}

impl FieldHasher {
    fn new(domain: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&(domain.len() as u64).to_le_bytes());
        hasher.update(domain);
        Self { hasher }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.hasher.update(&(bytes.len() as u64).to_le_bytes());
        self.hasher.update(bytes);
    }

    fn text(&mut self, text: &str) {
        self.bytes(text.as_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.hasher.update(&value.to_le_bytes());
    }

    fn bool(&mut self, value: bool) {
        self.hasher.update(&[u8::from(value)]);
    }

    fn count(&mut self, value: usize) {
        self.u64(value as u64);
    }

    fn optional_text(&mut self, value: Option<&str>) {
        match value {
            Some(text) => {
                self.hasher.update(&[1]);
                self.text(text);
            }
            None => {
                self.hasher.update(&[0]);
            }
        }
    }

    fn optional_u64(&mut self, value: Option<u64>) {
        match value {
            Some(number) => {
                self.hasher.update(&[1]);
                self.u64(number);
            }
            None => {
                self.hasher.update(&[0]);
            }
        }
    }

    fn finish(self) -> String {
        self.hasher.finalize().to_hex().to_string()
    }
}

/// A live-config failure. Shape, conflict, journal, degraded and chain
/// failures travel the provider error channel; a state-machine refusal
/// returns a receipt instead.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LiveError {
    /// A request shape or field validation failed.
    #[error("live-config shape refusal: {0}")]
    Shape(&'static str),
    /// The same actor and idempotency key carried a different request
    /// identity. Never receipted; the original receipt stands.
    #[error("live-config idempotency misuse")]
    Misuse,
    /// A journal append or recovery failed. Ambiguous when returned by
    /// `append_receipt`.
    #[error("live-config journal failure")]
    Journal,
    /// The journal's byte ceiling would be exceeded. Deterministic and
    /// nothing was written; the service is not degraded.
    #[error("live-config journal is full")]
    Full,
    /// One record would exceed the record ceiling or the code ceiling.
    /// Deterministic and nothing was written.
    #[error("live-config record is too large")]
    RecordTooLarge,
    /// The service is in the fail-stop degraded state.
    #[error("live-config is degraded")]
    Degraded,
    /// The receipt chain failed verification.
    #[error("live-config chain is broken at sequence {sequence}: {reason}")]
    ChainBroken {
        /// The chain position where verification failed.
        sequence: u64,
        /// A stable description of the first defect.
        reason: &'static str,
    },
}

/// The largest number of receipt codes one record may carry. The state
/// machine's diagnostic set is budget-bounded far below this; the cap keeps a
/// hostile record from allocating an unbounded string vector.
const MAX_JOURNAL_CODES: usize = 65_536;

/// The largest single journal record accepted. A record carries the redacted
/// value (32 MiB ceiling) plus the schema form (32 MiB ceiling); the frame
/// checks this before allocating or writing.
pub const MAX_JOURNAL_RECORD_BYTES: usize = 96 * 1024 * 1024;

/// The default journal byte ceiling. Appends that would cross it are
/// refused before writing; the service stays usable. Recovery materializes
/// the file, so this also bounds the restart peak.
pub const DEFAULT_MAX_JOURNAL_BYTES: u64 = 128 * 1024 * 1024;

/// Frame magic: `ARLC` (Active RPC live config).
const FRAME_MAGIC: &[u8; 4] = b"ARLC";
/// Frame format version. A bump is a format change. Version 2 adds the
/// header integrity hash that distinguishes a corrupt length from a torn
/// append.
const FRAME_VERSION: u16 = 2;
/// Magic + version + record length.
const FRAME_HEADER_PREFIX_BYTES: usize = 4 + 2 + 4;
/// The header prefix plus its 8-byte integrity hash.
const FRAME_HEADER_BYTES: usize = FRAME_HEADER_PREFIX_BYTES + 8;
/// The trailing frame integrity hash width.
const FRAME_HASH_BYTES: usize = 32;
/// Domain separator for the per-frame integrity hash.
const FRAME_HASH_DOMAIN: &[u8] = b"active-rpc/live-config/frame/v1\0";
/// Domain separator for the header integrity hash.
const FRAME_HEADER_HASH_DOMAIN: &[u8] = b"active-rpc/live-config/frame-header/v1\0";

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// A durable journal: one append-only file, one frame per receipt.
///
/// The file is opened with a symlink/reparse refusal, a regular-file check,
/// an owner-only mode on unix, and an exclusive single-writer lock held for
/// the service lifetime. The file identity is pinned at open and re-checked
/// before every append, so a swapped path is detected rather than written
/// through. Every append writes one framed record and fsyncs the file and its
/// parent directory before returning.
#[derive(Debug)]
pub struct FileJournal {
    path: std::path::PathBuf,
    file: std::fs::File,
    identity: Option<(u64, u64)>,
    max_bytes: u64,
}

impl FileJournal {
    /// Open or create the journal at `path` and take its single-writer lock.
    ///
    /// A second opener of the same path refuses while the first handle lives.
    pub fn open(path: impl Into<std::path::PathBuf>) -> Result<Self, LiveError> {
        let path = path.into();
        let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
        if !parent.is_dir() {
            return Err(LiveError::Journal);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(parent).map_err(|_| LiveError::Journal)?;
            // Group- or other-writable would let a different user substitute
            // or append the journal; single-tenant deployment is the premise.
            if meta.permissions().mode() & 0o022 != 0 {
                return Err(LiveError::Journal);
            }
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(LiveError::Journal);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(LiveError::Journal),
        }
        let existed = path.exists();
        let pre_identity = if existed {
            journal_path_identity(&path)
        } else {
            None
        };
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // GENERIC_READ | GENERIC_WRITE | WRITE_DAC: the journal needs the
            // DACL right to replace an inherited read-for-Users ACE with an
            // owner-only one.
            options
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .access_mode(0x8000_0000 | 0x4000_0000 | 0x0004_0000);
        }
        let file = options.open(&path).map_err(|_| LiveError::Journal)?;
        let meta = file.metadata().map_err(|_| LiveError::Journal)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(LiveError::Journal);
            }
            // A file created under an inherited DACL (for example a Users:RX
            // temp directory) is rewritten to owner-only before any journal
            // data is written, then verified with the same check the CLI uses
            // for its receipt key.
            active_rpc_key_acl::restrict_key_file_acl(&file).map_err(|_| LiveError::Journal)?;
            active_rpc_key_acl::check_key_file_acl(&file).map_err(|_| LiveError::Journal)?;
        }
        if !meta.file_type().is_file() {
            return Err(LiveError::Journal);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(LiveError::Journal);
            }
        }
        file.try_lock().map_err(|_| LiveError::Journal)?;
        let identity = journal_file_identity(&file);
        // The lstat check and the open cannot be atomic. Pin the identity the
        // open actually reached and refuse if a regular file was swapped in
        // between; the mode/type checks alone would adopt the replacement.
        if let (Some(before), Some(after)) = (pre_identity, identity) {
            if before != after {
                return Err(LiveError::Journal);
            }
        }
        if !existed {
            let _ = active_rpc_dir_sync::sync_parent_dir(&path);
        }
        Ok(Self {
            path,
            file,
            identity,
            max_bytes: DEFAULT_MAX_JOURNAL_BYTES,
        })
    }

    /// Set the journal byte ceiling. An append that would cross it returns
    /// `LiveError::Full` before writing; the chain stays intact.
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes.max(1);
        self
    }

    /// The journal path.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn check_identity(&self) -> Result<(), LiveError> {
        let current = journal_path_identity(&self.path);
        match (self.identity, current) {
            (Some(pinned), Some(current)) if pinned != current => Err(LiveError::Journal),
            (Some(_), None) => Err(LiveError::Journal),
            _ => Ok(()),
        }
    }
}

impl LiveJournal for FileJournal {
    fn append_receipt(&mut self, record: &JournalRecord) -> Result<(), LiveError> {
        self.check_identity()?;
        let body = encode_record(record)?;
        if body.len() > MAX_JOURNAL_RECORD_BYTES {
            return Err(LiveError::RecordTooLarge);
        }
        let frame = FRAME_HEADER_BYTES as u64 + body.len() as u64 + FRAME_HASH_BYTES as u64;
        let length = self.file.metadata().map_err(|_| LiveError::Journal)?.len();
        if length.saturating_add(frame) > self.max_bytes {
            return Err(LiveError::Full);
        }
        let mut header = [0u8; FRAME_HEADER_BYTES];
        header[..4].copy_from_slice(FRAME_MAGIC);
        header[4..6].copy_from_slice(&FRAME_VERSION.to_le_bytes());
        header[6..10].copy_from_slice(&(body.len() as u32).to_le_bytes());
        let mut header_hasher = blake3::Hasher::new();
        header_hasher.update(FRAME_HEADER_HASH_DOMAIN);
        header_hasher.update(&header[..FRAME_HEADER_PREFIX_BYTES]);
        header[FRAME_HEADER_PREFIX_BYTES..]
            .copy_from_slice(&header_hasher.finalize().as_bytes()[..8]);
        let mut hasher = blake3::Hasher::new();
        hasher.update(FRAME_HASH_DOMAIN);
        hasher.update(&header);
        hasher.update(&body);
        let hash = hasher.finalize();
        use std::io::{Seek, SeekFrom, Write};
        self.file
            .seek(SeekFrom::End(0))
            .map_err(|_| LiveError::Journal)?;
        self.file
            .write_all(&header)
            .and_then(|_| self.file.write_all(&body))
            .and_then(|_| self.file.write_all(hash.as_bytes()))
            .map_err(|_| LiveError::Journal)?;
        self.file.sync_all().map_err(|_| LiveError::Journal)?;
        let _ = active_rpc_dir_sync::sync_parent_dir(&self.path);
        Ok(())
    }

    fn recover(&mut self) -> Result<RecoveredState, LiveError> {
        use std::io::{Seek, SeekFrom};
        let total = self.file.metadata().map_err(|_| LiveError::Journal)?.len();
        if total > self.max_bytes {
            return Err(LiveError::Full);
        }
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|_| LiveError::Journal)?;
        let mut records = Vec::new();
        let mut offset = 0u64;
        let mut torn_at: Option<u64> = None;
        loop {
            let mut header = [0u8; FRAME_HEADER_BYTES];
            let read = read_up_to(&mut self.file, &mut header)?;
            if read == 0 {
                break;
            }
            if read < FRAME_HEADER_BYTES {
                torn_at = Some(offset);
                break;
            }
            if &header[..4] != FRAME_MAGIC
                || u16::from_le_bytes([header[4], header[5]]) != FRAME_VERSION
            {
                return Err(LiveError::ChainBroken {
                    sequence: records.len() as u64 + 1,
                    reason: "frame header is invalid",
                });
            }
            let mut header_hasher = blake3::Hasher::new();
            header_hasher.update(FRAME_HEADER_HASH_DOMAIN);
            header_hasher.update(&header[..FRAME_HEADER_PREFIX_BYTES]);
            if header_hasher.finalize().as_bytes()[..8] != header[FRAME_HEADER_PREFIX_BYTES..] {
                // A corrupted length (or any header bit) is indistinguishable
                // from a torn append without this check. It is corruption, not
                // a tail: never truncate a durable record because its length
                // field was damaged.
                return Err(LiveError::ChainBroken {
                    sequence: records.len() as u64 + 1,
                    reason: "frame header integrity mismatch",
                });
            }
            let length = u32::from_le_bytes([header[6], header[7], header[8], header[9]]) as usize;
            if length > MAX_JOURNAL_RECORD_BYTES {
                return Err(LiveError::ChainBroken {
                    sequence: records.len() as u64 + 1,
                    reason: "frame length exceeds the record ceiling",
                });
            }
            let mut body = vec![0u8; length];
            if read_up_to(&mut self.file, &mut body)? < length {
                torn_at = Some(offset);
                break;
            }
            let mut hash = [0u8; FRAME_HASH_BYTES];
            if read_up_to(&mut self.file, &mut hash)? < FRAME_HASH_BYTES {
                torn_at = Some(offset);
                break;
            }
            let frame_end =
                offset + FRAME_HEADER_BYTES as u64 + length as u64 + FRAME_HASH_BYTES as u64;
            let mut hasher = blake3::Hasher::new();
            hasher.update(FRAME_HASH_DOMAIN);
            hasher.update(&header);
            hasher.update(&body);
            if hasher.finalize().as_bytes() != &hash {
                // The header, body, and hash were all present: this is a
                // complete frame, so a mismatch is corruption, not a torn
                // append. Deleting it would silently erase a durable,
                // published generation; refuse and open degraded instead.
                return Err(LiveError::ChainBroken {
                    sequence: records.len() as u64 + 1,
                    reason: "frame integrity hash mismatch",
                });
            }
            records.push(match decode_record(&body) {
                Ok(record) => record,
                Err(_) => {
                    return Err(LiveError::ChainBroken {
                        sequence: records.len() as u64 + 1,
                        reason: "record is undecodable",
                    })
                }
            });
            offset = frame_end;
        }
        let truncated_bytes = match torn_at {
            Some(at) => {
                self.file.set_len(at).map_err(|_| LiveError::Journal)?;
                self.file.sync_all().map_err(|_| LiveError::Journal)?;
                let _ = active_rpc_dir_sync::sync_parent_dir(&self.path);
                total - at
            }
            None => 0,
        };
        verify_chain(&records)?;
        Ok(RecoveredState {
            current: republish(&records),
            records,
            truncated_bytes,
        })
    }
}

/// Read until `buffer` is full or the file ends; returns the byte count. An
/// I/O error is fail-stop: it never masquerades as a torn tail.
fn read_up_to(file: &mut std::fs::File, buffer: &mut [u8]) -> Result<usize, LiveError> {
    use std::io::Read;
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(LiveError::Journal),
        }
    }
    Ok(filled)
}

#[cfg(unix)]
fn journal_file_identity(file: &std::fs::File) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().ok().map(|meta| (meta.dev(), meta.ino()))
}

#[cfg(unix)]
fn journal_path_identity(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

#[cfg(windows)]
fn journal_file_identity(file: &std::fs::File) -> Option<(u64, u64)> {
    active_rpc_file_identity::file_identity(file)
}

#[cfg(windows)]
fn journal_path_identity(path: &std::path::Path) -> Option<(u64, u64)> {
    let file = std::fs::File::open(path).ok()?;
    active_rpc_file_identity::file_identity(&file)
}

#[cfg(not(any(unix, windows)))]
fn journal_file_identity(_file: &std::fs::File) -> Option<(u64, u64)> {
    None
}

#[cfg(not(any(unix, windows)))]
fn journal_path_identity(_path: &std::path::Path) -> Option<(u64, u64)> {
    None
}

fn encode_record(record: &JournalRecord) -> Result<Vec<u8>, LiveError> {
    let mut writer = RecordWriter::new();
    let receipt = &record.receipt;
    writer.u64(receipt.sequence);
    writer.text(&receipt.prev_receipt_hash);
    writer.text(&receipt.receipt_hash);
    writer.u8(match receipt.outcome {
        LiveOutcome::Applied => 0,
        LiveOutcome::Rejected => 1,
        LiveOutcome::RolledBack => 2,
        LiveOutcome::NoOp => 3,
    });
    writer.u8(match receipt.operation {
        LiveOperation::Propose => 0,
        LiveOperation::Rollback => 1,
    });
    writer.u64(receipt.generation_before);
    writer.u64(receipt.generation_after);
    writer.optional_text(receipt.result_hash_before.as_deref());
    writer.optional_text(receipt.result_hash_after.as_deref());
    writer.optional_text(receipt.candidate_hash.as_deref());
    writer.optional_u64(receipt.target_generation);
    if receipt.codes.len() > MAX_JOURNAL_CODES {
        return Err(LiveError::RecordTooLarge);
    }
    let code_count = writer.checked_len(receipt.codes.len());
    writer.u32(code_count);
    for code in &receipt.codes {
        writer.text(code);
    }
    writer.text(&receipt.actor.stable);
    writer.text(&receipt.actor.correlation);
    writer.optional_text(receipt.sender_claim.as_deref());
    writer.text(&receipt.idempotency_key);
    writer.text(&receipt.request_hash);
    writer.u64(receipt.at_ms);
    writer.u8(reason_tag(receipt.reason));
    match &record.snapshot {
        Some(payload) => {
            writer.u8(1);
            writer.text(&payload.result_hash);
            let value = crate::document::value_to_canonical_bytes(&payload.value)
                .map_err(|_| LiveError::RecordTooLarge)?;
            writer.bytes(&value);
            writer.u8(u8::from(payload.tainted));
            writer.optional_text(payload.schema_version.as_deref());
            writer.bytes(&payload.schema_form);
            writer.optional_text(payload.schema_hash.as_deref());
        }
        None => writer.u8(0),
    }
    writer.finish()
}

/// Decode one journal record body. Hidden: the fuzz target and recovery use
/// the same fail-closed decoder; hosts use `LiveJournal`/`LiveConfig`.
#[doc(hidden)]
pub fn journal_record_from_bytes(bytes: &[u8]) -> Result<JournalRecord, LiveError> {
    decode_record(bytes)
}

fn decode_record(bytes: &[u8]) -> Result<JournalRecord, LiveError> {
    let mut reader = RecordReader::new(bytes);
    let sequence = reader.u64()?;
    let prev_receipt_hash = reader.text()?;
    let receipt_hash = reader.text()?;
    let outcome = match reader.u8()? {
        0 => LiveOutcome::Applied,
        1 => LiveOutcome::Rejected,
        2 => LiveOutcome::RolledBack,
        3 => LiveOutcome::NoOp,
        _ => return Err(LiveError::Journal),
    };
    let operation = match reader.u8()? {
        0 => LiveOperation::Propose,
        1 => LiveOperation::Rollback,
        _ => return Err(LiveError::Journal),
    };
    let generation_before = reader.u64()?;
    let generation_after = reader.u64()?;
    let result_hash_before = reader.optional_text()?;
    let result_hash_after = reader.optional_text()?;
    let candidate_hash = reader.optional_text()?;
    let target_generation = reader.optional_u64()?;
    let code_count = reader.count()?;
    let mut codes = Vec::with_capacity(code_count);
    for _ in 0..code_count {
        codes.push(reader.text()?);
    }
    let stable = reader.text()?;
    let correlation = reader.text()?;
    let sender_claim = reader.optional_text()?;
    let idempotency_key = reader.text()?;
    let request_hash = reader.text()?;
    let at_ms = reader.u64()?;
    let reason = reason_from_tag(reader.u8()?).ok_or(LiveError::Journal)?;
    let receipt = LiveReceipt {
        sequence,
        prev_receipt_hash,
        receipt_hash,
        outcome,
        operation,
        generation_before,
        generation_after,
        result_hash_before,
        result_hash_after,
        candidate_hash,
        target_generation,
        codes,
        actor: ActorId {
            stable,
            correlation,
        },
        sender_claim,
        idempotency_key,
        request_hash,
        at_ms,
        reason,
    };
    let snapshot = match reader.u8()? {
        0 => None,
        1 => {
            let result_hash = reader.text()?;
            let value = reader.bytes()?;
            let value = crate::document::value_from_canonical_bytes(value)
                .map_err(|_| LiveError::Journal)?;
            let tainted = reader.u8()? != 0;
            let schema_version = reader.optional_text()?;
            let schema_form = reader.bytes()?.to_vec();
            let schema_hash = reader.optional_text()?;
            Some(SnapshotPayload {
                result_hash,
                value,
                tainted,
                schema_version,
                schema_form,
                schema_hash,
            })
        }
        _ => return Err(LiveError::Journal),
    };
    if !reader.is_empty() {
        return Err(LiveError::Journal);
    }
    Ok(JournalRecord { receipt, snapshot })
}

fn reason_tag(reason: ReasonCode) -> u8 {
    match reason {
        ReasonCode::InitialInstall => 0,
        ReasonCode::PlannedChange => 1,
        ReasonCode::EmergencyChange => 2,
        ReasonCode::RollbackToKnownGood => 3,
        ReasonCode::RollbackAfterIncident => 4,
        ReasonCode::TestOrDrill => 5,
        ReasonCode::Unspecified => 6,
    }
}

fn reason_from_tag(tag: u8) -> Option<ReasonCode> {
    Some(match tag {
        0 => ReasonCode::InitialInstall,
        1 => ReasonCode::PlannedChange,
        2 => ReasonCode::EmergencyChange,
        3 => ReasonCode::RollbackToKnownGood,
        4 => ReasonCode::RollbackAfterIncident,
        5 => ReasonCode::TestOrDrill,
        6 => ReasonCode::Unspecified,
        _ => return None,
    })
}

struct RecordWriter {
    bytes: Vec<u8>,
    /// A length or count did not fit the u32 field; `finish` refuses the
    /// record rather than writing a prefix that disagrees with its bytes.
    invalid: bool,
}

impl RecordWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            invalid: false,
        }
    }

    fn checked_len(&mut self, length: usize) -> u32 {
        match u32::try_from(length) {
            Ok(value) => value,
            Err(_) => {
                self.invalid = true;
                u32::MAX
            }
        }
    }

    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn text(&mut self, text: &str) {
        let length = self.checked_len(text.len());
        self.u32(length);
        self.bytes.extend_from_slice(text.as_bytes());
    }

    fn bytes(&mut self, value: &[u8]) {
        let length = self.checked_len(value.len());
        self.u32(length);
        self.bytes.extend_from_slice(value);
    }

    fn optional_text(&mut self, value: Option<&str>) {
        match value {
            Some(text) => {
                self.u8(1);
                self.text(text);
            }
            None => self.u8(0),
        }
    }

    fn optional_u64(&mut self, value: Option<u64>) {
        match value {
            Some(number) => {
                self.u8(1);
                self.u64(number);
            }
            None => self.u8(0),
        }
    }

    fn finish(self) -> Result<Vec<u8>, LiveError> {
        if self.invalid {
            return Err(LiveError::RecordTooLarge);
        }
        Ok(self.bytes)
    }
}

struct RecordReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> RecordReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], LiveError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(LiveError::Journal)?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(LiveError::Journal)?;
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, LiveError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, LiveError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().map_err(|_| LiveError::Journal)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, LiveError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().map_err(|_| LiveError::Journal)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn text(&mut self) -> Result<String, LiveError> {
        let length = self.u32()? as usize;
        let bytes = self.take(length)?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|_| LiveError::Journal)
    }

    fn bytes(&mut self) -> Result<&'a [u8], LiveError> {
        let length = self.u32()? as usize;
        self.take(length)
    }

    fn count(&mut self) -> Result<usize, LiveError> {
        let count = self.u32()? as usize;
        if count > self.bytes.len().saturating_sub(self.position) || count > MAX_JOURNAL_CODES {
            return Err(LiveError::Journal);
        }
        Ok(count)
    }

    fn optional_text(&mut self) -> Result<Option<String>, LiveError> {
        Ok(match self.u8()? {
            0 => None,
            1 => Some(self.text()?),
            _ => return Err(LiveError::Journal),
        })
    }

    fn optional_u64(&mut self) -> Result<Option<u64>, LiveError> {
        Ok(match self.u8()? {
            0 => None,
            1 => Some(self.u64()?),
            _ => return Err(LiveError::Journal),
        })
    }
}

/// The provider object id a live-config service registers.
pub const LIVE_CONFIG_OBJECT: u64 = 1;
/// The status method name.
pub const CONFIG_STATUS: &str = "config_status";
/// The propose method name.
pub const CONFIG_PROPOSE: &str = "config_propose";
/// The rollback method name.
pub const CONFIG_ROLLBACK: &str = "config_rollback";

/// The live-config provider: three method grants over one in-memory or file
/// journal.
///
/// `invoke` runs synchronously on the dispatch thread (the kernel provider
/// contract), so wire calls serialise; the service API's readers remain
/// concurrent. The provider enforces `read_only` per operation, refuses a path
/// scope and a redacted mutation, validates the exact argument shape, and maps
/// a state-machine refusal to a receipt value. Authorization failures and
/// shape violations are provider errors with stable local codes and append no
/// live receipt.
pub struct LiveConfigProvider<J: LiveJournal + 'static> {
    config: std::sync::Arc<LiveConfig<J>>,
    local_actor: String,
}

impl<J: LiveJournal + 'static> LiveConfigProvider<J> {
    /// Build a provider over an open service. `local_actor` is the actor id
    /// used for local/in-process calls, which carry no verified peer identity.
    pub fn new(config: std::sync::Arc<LiveConfig<J>>, local_actor: impl Into<String>) -> Self {
        Self {
            config,
            local_actor: local_actor.into(),
        }
    }

    /// The service this provider drives.
    pub fn config(&self) -> &std::sync::Arc<LiveConfig<J>> {
        &self.config
    }

    fn actor(&self, call: &Call) -> RpcResult<ActorId> {
        let actor = match call.actor.stable.as_deref() {
            Some(crate::value::LOCAL_ACTOR) => ActorId {
                stable: self.local_actor.clone(),
                correlation: call.actor.correlation.clone(),
            },
            Some(stable) => ActorId {
                stable: stable.to_string(),
                correlation: call.actor.correlation.clone(),
            },
            None => return Err(provider_error("live/no-actor")),
        };
        validate_actor(&actor).map_err(|_| provider_error("live/no-actor"))?;
        Ok(actor)
    }
}

impl<J: LiveJournal + 'static> crate::kernel::Provider for LiveConfigProvider<J> {
    fn name(&self) -> &'static str {
        "live-config"
    }

    fn methods(&self) -> Vec<String> {
        vec![
            CONFIG_STATUS.to_string(),
            CONFIG_PROPOSE.to_string(),
            CONFIG_ROLLBACK.to_string(),
        ]
    }

    fn mutating(&self, method: &str) -> bool {
        matches!(method, CONFIG_PROPOSE | CONFIG_ROLLBACK)
    }

    fn invoke(&mut self, object: u64, call: &Call) -> RpcResult<Response> {
        if object != LIVE_CONFIG_OBJECT {
            return Err(provider_error("live/object"));
        }
        if call.path_scope.is_some() {
            return Err(provider_error("live/path-scope"));
        }
        match call.method.as_str() {
            CONFIG_STATUS => {
                if !call.read_only {
                    return Err(provider_error("live/read-only"));
                }
                if !call.payload.is_empty() {
                    return Err(provider_error("live/shape"));
                }
                let map = argument_map(call)?;
                if !map.is_empty() {
                    return Err(provider_error("live/shape"));
                }
                Ok(Response::Value(status_value(&self.config.status())?))
            }
            CONFIG_PROPOSE => {
                if call.read_only {
                    return Err(provider_error("live/read-only"));
                }
                if call.redact {
                    return Err(provider_error("live/redact"));
                }
                let actor = self.actor(call)?;
                if call.payload.len() > crate::document::MAX_DOCUMENT_BYTES {
                    return Err(provider_error("live/record-too-large"));
                }
                let request = propose_request(call)?;
                let receipt = self
                    .config
                    .propose(&actor, &request, &call.budget)
                    .map_err(provider_live_error)?;
                Ok(Response::Value(receipt_value(&receipt)?))
            }
            CONFIG_ROLLBACK => {
                if call.read_only {
                    return Err(provider_error("live/read-only"));
                }
                if call.redact {
                    return Err(provider_error("live/redact"));
                }
                let actor = self.actor(call)?;
                if !call.payload.is_empty() {
                    return Err(provider_error("live/shape"));
                }
                let request = rollback_request(call)?;
                let receipt = self
                    .config
                    .rollback(&actor, &request)
                    .map_err(provider_live_error)?;
                Ok(Response::Value(receipt_value(&receipt)?))
            }
            _ => Err(Error::MethodNotGranted {
                method: call.method.clone(),
            }),
        }
    }
}

fn provider_error(code: &str) -> Error {
    Error::Provider {
        code: code.to_string(),
    }
}

fn provider_live_error(error: LiveError) -> Error {
    let code = match error {
        LiveError::Shape(_) => "live/shape",
        LiveError::Misuse => "live/idempotency-misuse",
        LiveError::Journal => "live/journal",
        LiveError::Full => "live/journal-full",
        LiveError::RecordTooLarge => "live/record-too-large",
        LiveError::Degraded => "live/degraded",
        LiveError::ChainBroken { .. } => "live/chain-broken",
    };
    provider_error(code)
}

fn argument_map(call: &Call) -> RpcResult<&std::collections::BTreeMap<String, RpcValue>> {
    match call.args.as_slice() {
        [Arg::Value(RpcValue::Map(map))] => Ok(map),
        _ => Err(provider_error("live/shape")),
    }
}

fn exact_keys(map: &std::collections::BTreeMap<String, RpcValue>, keys: &[&str]) -> bool {
    map.len() == keys.len() && keys.iter().all(|key| map.contains_key(*key))
}

fn int_arg(map: &std::collections::BTreeMap<String, RpcValue>, key: &str) -> RpcResult<u64> {
    match map.get(key) {
        Some(RpcValue::Int(number)) if *number >= 0 => Ok(*number as u64),
        _ => Err(provider_error("live/shape")),
    }
}

fn text_arg(map: &std::collections::BTreeMap<String, RpcValue>, key: &str) -> RpcResult<String> {
    match map.get(key) {
        Some(RpcValue::Text(text)) => Ok(text.clone()),
        _ => Err(provider_error("live/shape")),
    }
}

fn optional_text_arg(
    map: &std::collections::BTreeMap<String, RpcValue>,
    key: &str,
) -> RpcResult<Option<String>> {
    match map.get(key) {
        Some(RpcValue::Null) => Ok(None),
        Some(RpcValue::Text(text)) => Ok(Some(text.clone())),
        _ => Err(provider_error("live/shape")),
    }
}

fn optional_int_arg(
    map: &std::collections::BTreeMap<String, RpcValue>,
    key: &str,
) -> RpcResult<Option<u64>> {
    match map.get(key) {
        Some(RpcValue::Null) => Ok(None),
        Some(RpcValue::Int(number)) if *number >= 0 => Ok(Some(*number as u64)),
        _ => Err(provider_error("live/shape")),
    }
}

fn bool_arg(map: &std::collections::BTreeMap<String, RpcValue>, key: &str) -> RpcResult<bool> {
    match map.get(key) {
        Some(RpcValue::Bool(flag)) => Ok(*flag),
        _ => Err(provider_error("live/shape")),
    }
}

fn reason_arg(map: &std::collections::BTreeMap<String, RpcValue>) -> RpcResult<ReasonCode> {
    let text = text_arg(map, "reason")?;
    ReasonCode::parse(&text).ok_or_else(|| provider_error("live/shape"))
}

fn propose_request(call: &Call) -> RpcResult<ProposeRequest> {
    let map = argument_map(call)?;
    if !exact_keys(
        map,
        &[
            "expected_generation",
            "expected_result_hash",
            "idempotency_key",
            "at_ms",
            "reason",
            "force",
        ],
    ) {
        return Err(provider_error("live/shape"));
    }
    Ok(ProposeRequest {
        expected_generation: int_arg(map, "expected_generation")?,
        expected_result_hash: optional_text_arg(map, "expected_result_hash")?,
        idempotency_key: text_arg(map, "idempotency_key")?,
        at_ms: int_arg(map, "at_ms")?,
        reason: reason_arg(map)?,
        force: bool_arg(map, "force")?,
        envelope_bytes: call.payload.clone(),
    })
}

fn rollback_request(call: &Call) -> RpcResult<RollbackRequest> {
    let map = argument_map(call)?;
    if !exact_keys(
        map,
        &[
            "expected_generation",
            "expected_result_hash",
            "target_generation",
            "idempotency_key",
            "at_ms",
            "reason",
        ],
    ) {
        return Err(provider_error("live/shape"));
    }
    Ok(RollbackRequest {
        expected_generation: int_arg(map, "expected_generation")?,
        expected_result_hash: optional_text_arg(map, "expected_result_hash")?,
        target_generation: optional_int_arg(map, "target_generation")?,
        idempotency_key: text_arg(map, "idempotency_key")?,
        at_ms: int_arg(map, "at_ms")?,
        reason: reason_arg(map)?,
    })
}

fn int_value(number: u64) -> RpcResult<RpcValue> {
    i64::try_from(number)
        .map(RpcValue::Int)
        .map_err(|_| provider_error("live/shape"))
}

fn optional_text_value(value: Option<&str>) -> RpcValue {
    value.map_or(RpcValue::Null, |text| RpcValue::Text(text.to_string()))
}

fn status_value(status: &LiveStatus) -> RpcResult<RpcValue> {
    let mut map = std::collections::BTreeMap::new();
    map.insert("generation".to_string(), int_value(status.generation)?);
    map.insert(
        "result_hash".to_string(),
        optional_text_value(status.result_hash.as_deref()),
    );
    map.insert(
        "schema_version".to_string(),
        optional_text_value(status.schema_version.as_deref()),
    );
    map.insert(
        "schema_hash".to_string(),
        optional_text_value(status.schema_hash.as_deref()),
    );
    map.insert("tainted".to_string(), RpcValue::Bool(status.tainted));
    map.insert(
        "chain_head_hash".to_string(),
        RpcValue::Text(status.chain_head_hash.clone()),
    );
    map.insert(
        "receipt_count".to_string(),
        int_value(status.receipt_count)?,
    );
    map.insert("degraded".to_string(), RpcValue::Bool(status.degraded));
    Ok(RpcValue::Map(map))
}

fn receipt_value(receipt: &LiveReceipt) -> RpcResult<RpcValue> {
    let mut map = std::collections::BTreeMap::new();
    map.insert("sequence".to_string(), int_value(receipt.sequence)?);
    map.insert(
        "prev_receipt_hash".to_string(),
        RpcValue::Text(receipt.prev_receipt_hash.clone()),
    );
    map.insert(
        "receipt_hash".to_string(),
        RpcValue::Text(receipt.receipt_hash.clone()),
    );
    map.insert(
        "outcome".to_string(),
        RpcValue::Text(receipt.outcome.as_str().to_string()),
    );
    map.insert(
        "operation".to_string(),
        RpcValue::Text(receipt.operation.as_str().to_string()),
    );
    map.insert(
        "generation_before".to_string(),
        int_value(receipt.generation_before)?,
    );
    map.insert(
        "generation_after".to_string(),
        int_value(receipt.generation_after)?,
    );
    map.insert(
        "result_hash_before".to_string(),
        optional_text_value(receipt.result_hash_before.as_deref()),
    );
    map.insert(
        "result_hash_after".to_string(),
        optional_text_value(receipt.result_hash_after.as_deref()),
    );
    map.insert(
        "candidate_hash".to_string(),
        optional_text_value(receipt.candidate_hash.as_deref()),
    );
    map.insert(
        "target_generation".to_string(),
        match receipt.target_generation {
            Some(generation) => int_value(generation)?,
            None => RpcValue::Null,
        },
    );
    map.insert(
        "codes".to_string(),
        RpcValue::List(
            receipt
                .codes
                .iter()
                .map(|code| RpcValue::Text(code.clone()))
                .collect(),
        ),
    );
    map.insert(
        "actor".to_string(),
        RpcValue::Text(receipt.actor.stable.clone()),
    );
    map.insert(
        "correlation".to_string(),
        RpcValue::Text(receipt.actor.correlation.clone()),
    );
    map.insert(
        "sender_claim".to_string(),
        optional_text_value(receipt.sender_claim.as_deref()),
    );
    map.insert(
        "idempotency_key".to_string(),
        RpcValue::Text(receipt.idempotency_key.clone()),
    );
    map.insert(
        "request_hash".to_string(),
        RpcValue::Text(receipt.request_hash.clone()),
    );
    map.insert("at_ms".to_string(), int_value(receipt.at_ms)?);
    map.insert(
        "reason".to_string(),
        RpcValue::Text(receipt.reason.as_str().to_string()),
    );
    Ok(RpcValue::Map(map))
}

fn value_map(value: &RpcValue) -> RpcResult<&std::collections::BTreeMap<String, RpcValue>> {
    match value {
        RpcValue::Map(map) => Ok(map),
        _ => Err(Error::Wire("a live-config response is not a map")),
    }
}

fn parse_status_value(value: &RpcValue) -> RpcResult<LiveStatus> {
    let map = value_map(value)?;
    if !exact_keys(
        map,
        &[
            "generation",
            "result_hash",
            "schema_version",
            "schema_hash",
            "tainted",
            "chain_head_hash",
            "receipt_count",
            "degraded",
        ],
    ) {
        return Err(Error::Wire("a live-config status map has the wrong keys"));
    }
    Ok(LiveStatus {
        generation: report_int(map, "generation")?,
        result_hash: report_optional_text(map, "result_hash")?,
        schema_version: report_optional_text(map, "schema_version")?,
        schema_hash: report_optional_text(map, "schema_hash")?,
        tainted: report_bool(map, "tainted")?,
        chain_head_hash: report_text(map, "chain_head_hash")?,
        receipt_count: report_int(map, "receipt_count")?,
        degraded: report_bool(map, "degraded")?,
    })
}

fn parse_receipt_value(value: &RpcValue) -> RpcResult<LiveReceipt> {
    let map = value_map(value)?;
    if !exact_keys(
        map,
        &[
            "sequence",
            "prev_receipt_hash",
            "receipt_hash",
            "outcome",
            "operation",
            "generation_before",
            "generation_after",
            "result_hash_before",
            "result_hash_after",
            "candidate_hash",
            "target_generation",
            "codes",
            "actor",
            "correlation",
            "sender_claim",
            "idempotency_key",
            "request_hash",
            "at_ms",
            "reason",
        ],
    ) {
        return Err(Error::Wire("a live-config receipt map has the wrong keys"));
    }
    let outcome = LiveOutcome::parse(&report_text(map, "outcome")?)
        .ok_or(Error::Wire("a live-config receipt has an unknown outcome"))?;
    let operation = LiveOperation::parse(&report_text(map, "operation")?).ok_or(Error::Wire(
        "a live-config receipt has an unknown operation",
    ))?;
    let reason = ReasonCode::parse(&report_text(map, "reason")?)
        .ok_or(Error::Wire("a live-config receipt has an unknown reason"))?;
    let codes = match map.get("codes") {
        Some(RpcValue::List(items)) => items
            .iter()
            .map(|item| match item {
                RpcValue::Text(code) => Ok(code.clone()),
                _ => Err(Error::Wire("a live-config receipt code is not text")),
            })
            .collect::<RpcResult<Vec<_>>>()?,
        _ => return Err(Error::Wire("a live-config receipt code list is invalid")),
    };
    Ok(LiveReceipt {
        sequence: report_int(map, "sequence")?,
        prev_receipt_hash: report_text(map, "prev_receipt_hash")?,
        receipt_hash: report_text(map, "receipt_hash")?,
        outcome,
        operation,
        generation_before: report_int(map, "generation_before")?,
        generation_after: report_int(map, "generation_after")?,
        result_hash_before: report_optional_text(map, "result_hash_before")?,
        result_hash_after: report_optional_text(map, "result_hash_after")?,
        candidate_hash: report_optional_text(map, "candidate_hash")?,
        target_generation: report_optional_int(map, "target_generation")?,
        codes,
        actor: ActorId {
            stable: report_text(map, "actor")?,
            correlation: report_text(map, "correlation")?,
        },
        sender_claim: report_optional_text(map, "sender_claim")?,
        idempotency_key: report_text(map, "idempotency_key")?,
        request_hash: report_text(map, "request_hash")?,
        at_ms: report_int(map, "at_ms")?,
        reason,
    })
}

fn report_int(map: &std::collections::BTreeMap<String, RpcValue>, key: &str) -> RpcResult<u64> {
    match map.get(key) {
        Some(RpcValue::Int(number)) if *number >= 0 => Ok(*number as u64),
        _ => Err(Error::Wire("a live-config report integer is invalid")),
    }
}

fn report_text(map: &std::collections::BTreeMap<String, RpcValue>, key: &str) -> RpcResult<String> {
    match map.get(key) {
        Some(RpcValue::Text(text)) => Ok(text.clone()),
        _ => Err(Error::Wire("a live-config report text is invalid")),
    }
}

fn report_optional_text(
    map: &std::collections::BTreeMap<String, RpcValue>,
    key: &str,
) -> RpcResult<Option<String>> {
    match map.get(key) {
        Some(RpcValue::Null) => Ok(None),
        Some(RpcValue::Text(text)) => Ok(Some(text.clone())),
        _ => Err(Error::Wire("a live-config report text is invalid")),
    }
}

fn report_optional_int(
    map: &std::collections::BTreeMap<String, RpcValue>,
    key: &str,
) -> RpcResult<Option<u64>> {
    match map.get(key) {
        Some(RpcValue::Null) => Ok(None),
        Some(RpcValue::Int(number)) if *number >= 0 => Ok(Some(*number as u64)),
        _ => Err(Error::Wire("a live-config report integer is invalid")),
    }
}

fn report_bool(map: &std::collections::BTreeMap<String, RpcValue>, key: &str) -> RpcResult<bool> {
    match map.get(key) {
        Some(RpcValue::Bool(flag)) => Ok(*flag),
        _ => Err(Error::Wire("a live-config report boolean is invalid")),
    }
}

fn exchange(
    agent: &crate::kernel::Agent,
    cap: &crate::cap::CapHandle,
    method: &str,
    map: std::collections::BTreeMap<String, RpcValue>,
    payload: Vec<u8>,
    read_only: bool,
    transport: &mut dyn crate::transport::Transport,
) -> RpcResult<RpcValue> {
    static NEXT_REQUEST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let request_id = NEXT_REQUEST.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let descriptor = agent.descriptor_for(cap, method)?;
    // A descriptor is permission for this call, not a copy of every method
    // the capability holds: advertise exactly the method on the wire.
    let mut descriptor = descriptor;
    descriptor.methods = std::iter::once(method.to_string()).collect();
    let mut request =
        crate::wire::Envelope::request(request_id, method, vec![Arg::Value(RpcValue::Map(map))]);
    request.payload = payload;
    request.caps = vec![descriptor];
    request.read_only = read_only;
    request.redact = false;
    transport.send(&request)?;
    let response = loop {
        match transport.recv()? {
            Some(response) if response.answers(request_id) => break response,
            Some(_) => continue,
            None => return Err(Error::Timeout),
        }
    };
    if response.kind == crate::wire::Kind::Error {
        return Err(Error::Provider {
            code: response.method,
        });
    }
    match response.args.as_slice() {
        [Arg::Value(value)] => Ok(value.clone()),
        _ => Err(Error::Wire(
            "a live-config response must carry exactly one value",
        )),
    }
}

fn status_request_map() -> std::collections::BTreeMap<String, RpcValue> {
    std::collections::BTreeMap::new()
}

fn propose_request_map(
    request: &ProposeRequest,
) -> RpcResult<std::collections::BTreeMap<String, RpcValue>> {
    let mut map = std::collections::BTreeMap::new();
    map.insert(
        "expected_generation".to_string(),
        int_value(request.expected_generation)?,
    );
    map.insert(
        "expected_result_hash".to_string(),
        optional_text_value(request.expected_result_hash.as_deref()),
    );
    map.insert(
        "idempotency_key".to_string(),
        RpcValue::Text(request.idempotency_key.clone()),
    );
    map.insert("at_ms".to_string(), int_value(request.at_ms)?);
    map.insert(
        "reason".to_string(),
        RpcValue::Text(request.reason.as_str().to_string()),
    );
    map.insert("force".to_string(), RpcValue::Bool(request.force));
    Ok(map)
}

fn rollback_request_map(
    request: &RollbackRequest,
) -> RpcResult<std::collections::BTreeMap<String, RpcValue>> {
    let mut map = std::collections::BTreeMap::new();
    map.insert(
        "expected_generation".to_string(),
        int_value(request.expected_generation)?,
    );
    map.insert(
        "expected_result_hash".to_string(),
        optional_text_value(request.expected_result_hash.as_deref()),
    );
    map.insert(
        "target_generation".to_string(),
        match request.target_generation {
            Some(generation) => int_value(generation)?,
            None => RpcValue::Null,
        },
    );
    map.insert(
        "idempotency_key".to_string(),
        RpcValue::Text(request.idempotency_key.clone()),
    );
    map.insert("at_ms".to_string(), int_value(request.at_ms)?);
    map.insert(
        "reason".to_string(),
        RpcValue::Text(request.reason.as_str().to_string()),
    );
    Ok(map)
}

/// Read the live-config status over a transport.
pub fn config_status(
    agent: &crate::kernel::Agent,
    _lane: crate::lane::LaneId,
    cap: &crate::cap::CapHandle,
    transport: &mut dyn crate::transport::Transport,
) -> RpcResult<LiveStatus> {
    let value = exchange(
        agent,
        cap,
        CONFIG_STATUS,
        status_request_map(),
        Vec::new(),
        true,
        transport,
    )?;
    parse_status_value(&value)
}

/// Propose a candidate generation over a transport.
pub fn propose_config(
    agent: &crate::kernel::Agent,
    _lane: crate::lane::LaneId,
    cap: &crate::cap::CapHandle,
    request: &ProposeRequest,
    transport: &mut dyn crate::transport::Transport,
) -> RpcResult<LiveReceipt> {
    let value = exchange(
        agent,
        cap,
        CONFIG_PROPOSE,
        propose_request_map(request)?,
        request.envelope_bytes.clone(),
        false,
        transport,
    )?;
    parse_receipt_value(&value)
}

/// Roll back to a retained generation over a transport.
pub fn rollback_config(
    agent: &crate::kernel::Agent,
    _lane: crate::lane::LaneId,
    cap: &crate::cap::CapHandle,
    request: &RollbackRequest,
    transport: &mut dyn crate::transport::Transport,
) -> RpcResult<LiveReceipt> {
    let value = exchange(
        agent,
        cap,
        CONFIG_ROLLBACK,
        rollback_request_map(request)?,
        Vec::new(),
        false,
        transport,
    )?;
    parse_receipt_value(&value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cap::{CapAttrs, CapHandle};
    use crate::kernel::Agent;
    use crate::lane::LaneId;
    use crate::value::{Arg, Value as RpcValue};
    use active_core::envelope::DocumentEnvelope;
    use std::collections::BTreeMap;

    fn actor() -> ActorId {
        ActorId {
            stable: "actor-1".to_string(),
            correlation: "cap-1".to_string(),
        }
    }

    fn actor_id(stable: &str) -> ActorId {
        ActorId {
            stable: stable.to_string(),
            correlation: "cap-1".to_string(),
        }
    }

    fn envelope(source: &str) -> Vec<u8> {
        let envelope = DocumentEnvelope {
            version: "2.0.0".into(),
            profile: "strict".into(),
            capabilities: Some(vec!["evaluate".into()]),
            tainted: false,
            payload: Value::String(source.to_string()),
            budget: None,
            diagnostics: Vec::new(),
            repair: None,
            receipt: None,
            sender: None,
            result: None,
        };
        crate::document::to_canonical_bytes(&envelope).expect("encode envelope")
    }

    fn envelope_with_sender(source: &str, sender_id: &str) -> Vec<u8> {
        let envelope = DocumentEnvelope {
            version: "2.0.0".into(),
            profile: "strict".into(),
            capabilities: Some(vec!["evaluate".into()]),
            tainted: false,
            payload: Value::String(source.to_string()),
            budget: None,
            diagnostics: Vec::new(),
            repair: None,
            receipt: None,
            sender: Some(active_core::envelope::DocumentSender {
                id: sender_id.to_string(),
                key: None,
                signature: None,
            }),
            result: None,
        };
        crate::document::to_canonical_bytes(&envelope).expect("encode envelope")
    }

    fn live_agent() -> (
        Agent,
        crate::ProviderId,
        CapHandle,
        CapHandle,
        CapHandle,
        LaneId,
        std::sync::Arc<LiveConfig<MemoryJournal>>,
    ) {
        let config = std::sync::Arc::new(LiveConfig::open(MemoryJournal::new()).expect("open"));
        let provider = LiveConfigProvider::new(config.clone(), "local-actor");
        let agent = Agent::with_secret([9u8; 32]);
        let provider_id = agent.register(Box::new(provider)).expect("register");
        let status = agent
            .mint(
                provider_id,
                LIVE_CONFIG_OBJECT,
                CapAttrs::new(&[CONFIG_STATUS]).read_only(),
            )
            .expect("status cap");
        let propose = agent
            .mint(
                provider_id,
                LIVE_CONFIG_OBJECT,
                CapAttrs::new(&[CONFIG_PROPOSE]),
            )
            .expect("propose cap");
        let rollback = agent
            .mint(
                provider_id,
                LIVE_CONFIG_OBJECT,
                CapAttrs::new(&[CONFIG_ROLLBACK]),
            )
            .expect("rollback cap");
        let lane = agent
            .create_lane("live", crate::budget::Budget::default())
            .expect("lane");
        (agent, provider_id, status, propose, rollback, lane, config)
    }

    fn status_args() -> Vec<Arg> {
        vec![Arg::Value(RpcValue::Map(BTreeMap::new()))]
    }

    fn propose_args(request: &ProposeRequest) -> Vec<Arg> {
        vec![Arg::Value(RpcValue::Map(
            propose_request_map(request).expect("propose map"),
        ))]
    }

    fn rollback_args(request: &RollbackRequest) -> Vec<Arg> {
        vec![Arg::Value(RpcValue::Map(
            rollback_request_map(request).expect("rollback map"),
        ))]
    }

    fn kernel_propose(
        agent: &Agent,
        lane: LaneId,
        cap: &CapHandle,
        request: &ProposeRequest,
    ) -> LiveReceipt {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let key = format!(
            "kernel-{}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let promise = agent
            .call_idempotent_as_with_body(
                None,
                lane,
                cap,
                CONFIG_PROPOSE,
                propose_args(request),
                &request.envelope_bytes,
                &key,
            )
            .expect("queue propose");
        let value = promise.value().expect("propose settles");
        parse_receipt_value(&value).expect("receipt shape")
    }

    fn kernel_rollback(
        agent: &Agent,
        lane: LaneId,
        cap: &CapHandle,
        request: &RollbackRequest,
    ) -> LiveReceipt {
        let promise = agent
            .call(lane, cap, CONFIG_ROLLBACK, rollback_args(request))
            .expect("queue rollback");
        let value = promise.value().expect("rollback settles");
        parse_receipt_value(&value).expect("receipt shape")
    }

    fn kernel_status(agent: &Agent, lane: LaneId, cap: &CapHandle) -> LiveStatus {
        let promise = agent
            .call(lane, cap, CONFIG_STATUS, status_args())
            .expect("queue status");
        let value = promise.value().expect("status settles");
        parse_status_value(&value).expect("status shape")
    }

    fn propose(source: &str, generation: u64, key: &str) -> ProposeRequest {
        ProposeRequest {
            expected_generation: generation,
            expected_result_hash: None,
            idempotency_key: key.to_string(),
            at_ms: 1,
            reason: ReasonCode::PlannedChange,
            force: false,
            envelope_bytes: envelope(source),
        }
    }

    fn rollback(generation: u64, target: Option<u64>, key: &str) -> RollbackRequest {
        RollbackRequest {
            expected_generation: generation,
            expected_result_hash: None,
            target_generation: target,
            idempotency_key: key.to_string(),
            at_ms: 1,
            reason: ReasonCode::RollbackToKnownGood,
        }
    }

    fn budget() -> crate::budget::Budget {
        crate::budget::Budget::default()
    }

    fn temp_journal_path(tag: &str) -> std::path::PathBuf {
        let base =
            std::env::temp_dir().join(format!("active-live-journal-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))
                .expect("private temp dir");
        }
        base.join("journal")
    }

    fn drop_dir(path: &std::path::Path) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    fn receipt(
        sequence: u64,
        prev: &str,
        prev_result: Option<String>,
        outcome: LiveOutcome,
        generation: u64,
    ) -> LiveReceipt {
        let after = if outcome.mints_generation() {
            generation + 1
        } else {
            generation
        };
        let after_hash = format!("sha256:after-{after}");
        let mut receipt = LiveReceipt {
            sequence,
            prev_receipt_hash: prev.to_string(),
            receipt_hash: String::new(),
            outcome,
            operation: LiveOperation::Propose,
            generation_before: generation,
            generation_after: after,
            result_hash_before: prev_result.clone(),
            result_hash_after: if outcome.mints_generation() {
                Some(after_hash.clone())
            } else {
                prev_result
            },
            candidate_hash: outcome.mints_generation().then(|| after_hash.clone()),
            target_generation: None,
            codes: Vec::new(),
            actor: actor(),
            sender_claim: None,
            idempotency_key: format!("key-{sequence}"),
            request_hash: format!("request-{sequence}"),
            at_ms: sequence,
            reason: ReasonCode::PlannedChange,
        };
        receipt.receipt_hash = receipt.computed_hash();
        receipt
    }

    fn record(receipt: LiveReceipt) -> JournalRecord {
        let snapshot = receipt.outcome.mints_generation().then(|| SnapshotPayload {
            result_hash: receipt.result_hash_after.clone().unwrap_or_default(),
            value: Value::Int(receipt.generation_after as i64),
            tainted: false,
            schema_version: None,
            schema_form: Vec::new(),
            schema_hash: None,
        });
        let snapshot_hash = snapshot
            .as_ref()
            .and_then(|payload| payload.computed_hash().ok());
        let mut receipt = receipt;
        receipt.receipt_hash = receipt.computed_hash_with_snapshot_hash(snapshot_hash.as_deref());
        JournalRecord { receipt, snapshot }
    }

    #[test]
    fn the_reason_set_round_trips_and_refuses_free_text() {
        for code in ReasonCode::ALL {
            assert_eq!(ReasonCode::parse(code.as_str()), Some(code));
        }
        assert!(ReasonCode::parse("because I said so").is_none());
        assert!(ReasonCode::parse("").is_none());
        assert_eq!(
            LiveOutcome::parse("rolled-back"),
            Some(LiveOutcome::RolledBack)
        );
        assert_eq!(
            LiveOperation::parse("rollback"),
            Some(LiveOperation::Rollback)
        );
    }

    #[test]
    fn a_receipt_hash_covers_every_field_and_resists_boundary_ambiguity() {
        let base = receipt(1, GENESIS_RECEIPT_HASH, None, LiveOutcome::Applied, 0);
        let mut changed = base.clone();
        changed.codes = vec!["E001".to_string(), "C047".to_string()];
        assert_ne!(changed.computed_hash(), base.computed_hash());

        // Moving bytes across a field boundary must change the hash: the
        // length prefixes make "ab"+"c" differ from "a"+"bc".
        let mut one = base.clone();
        one.idempotency_key = "ab".to_string();
        one.request_hash = "c".to_string();
        let mut two = base.clone();
        two.idempotency_key = "a".to_string();
        two.request_hash = "bc".to_string();
        assert_ne!(one.computed_hash(), two.computed_hash());
    }

    #[test]
    fn a_broken_chain_opens_degraded_and_refuses_mutations() {
        let mut journal = MemoryJournal::new();
        let mut bad = receipt(1, GENESIS_RECEIPT_HASH, None, LiveOutcome::Applied, 0);
        bad.codes = vec!["E999".to_string()];
        journal
            .append_receipt(&JournalRecord {
                receipt: bad,
                snapshot: None,
            })
            .expect("append raw");
        let config = LiveConfig::open(journal).expect("degraded open");
        assert!(config.is_degraded());
        assert_eq!(config.broken_at(), Some(1));
        assert!(config.current().is_none());
        let status = config.status();
        assert!(status.degraded);
        assert_eq!(status.generation, 0);
        assert_eq!(status.chain_head_hash, GENESIS_RECEIPT_HASH);
        assert_eq!(
            config.propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget()),
            Err(LiveError::Degraded)
        );
    }

    #[test]
    fn the_chain_binds_the_payload_candidate_and_schema_metadata() {
        // Payload result hash disagrees with the receipt, even after the
        // receipt hash is recomputed over the new payload.
        let mut first = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));
        first.snapshot.as_mut().expect("snapshot").result_hash = "sha256:other".to_string();
        let snapshot_hash = first.snapshot.as_ref().unwrap().computed_hash().unwrap();
        first.receipt.receipt_hash = first
            .receipt
            .computed_hash_with_snapshot_hash(Some(&snapshot_hash));
        assert!(matches!(
            verify_chain(&[first]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));

        // Candidate hash must equal the installed result hash.
        let mut first = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));
        first.receipt.candidate_hash = Some("sha256:candidate".to_string());
        let snapshot_hash = first.snapshot.as_ref().unwrap().computed_hash().unwrap();
        first.receipt.receipt_hash = first
            .receipt
            .computed_hash_with_snapshot_hash(Some(&snapshot_hash));
        assert!(matches!(
            verify_chain(&[first]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));

        // A schema hash must be the hash of the retained form.
        let mut first = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));
        {
            let payload = first.snapshot.as_mut().expect("snapshot");
            payload.schema_form = b"form".to_vec();
            payload.schema_hash = Some("sha256:wrong".to_string());
        }
        let snapshot_hash = first.snapshot.as_ref().unwrap().computed_hash().unwrap();
        first.receipt.receipt_hash = first
            .receipt
            .computed_hash_with_snapshot_hash(Some(&snapshot_hash));
        assert!(matches!(
            verify_chain(&[first]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));
    }

    #[test]
    fn a_rollback_mint_must_name_an_earlier_minted_generation() {
        let first = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));
        let mut rollback = receipt(
            2,
            &first.receipt.receipt_hash,
            first.receipt.result_hash_after.clone(),
            LiveOutcome::RolledBack,
            1,
        );
        rollback.operation = LiveOperation::Rollback;
        rollback.target_generation = Some(999);
        rollback.result_hash_after = Some("sha256:rolled".to_string());
        rollback.candidate_hash = Some("sha256:rolled".to_string());
        let rollback = record(rollback);
        assert!(matches!(
            verify_chain(&[first, rollback]),
            Err(LiveError::ChainBroken { sequence: 2, .. })
        ));
    }

    #[test]
    fn a_tampered_snapshot_payload_breaks_the_chain() {
        let mut first = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));
        if let Some(payload) = &mut first.snapshot {
            payload.value = Value::Int(999);
        }
        assert!(matches!(
            verify_chain(&[first]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));
    }

    #[test]
    fn a_mixed_chain_verifies_and_each_tamper_is_reported_at_its_sequence() {
        let first = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));
        let second = record(receipt(
            2,
            &first.receipt.receipt_hash,
            first.receipt.result_hash_after.clone(),
            LiveOutcome::Rejected,
            1,
        ));
        let third = record(receipt(
            3,
            &second.receipt.receipt_hash,
            second.receipt.result_hash_after.clone(),
            LiveOutcome::NoOp,
            1,
        ));
        let chain = vec![first, second, third];
        verify_chain(&chain).expect("a mixed chain verifies");

        let mut edited = chain.clone();
        edited[1].receipt.codes = vec!["E999".to_string()];
        assert!(matches!(
            verify_chain(&edited),
            Err(LiveError::ChainBroken { sequence: 2, .. })
        ));

        let mut reordered = chain.clone();
        reordered.swap(1, 2);
        assert!(matches!(
            verify_chain(&reordered),
            Err(LiveError::ChainBroken { sequence: 2, .. })
        ));

        let mut dropped = chain.clone();
        dropped.remove(1);
        assert!(matches!(
            verify_chain(&dropped),
            Err(LiveError::ChainBroken { sequence: 2, .. })
        ));

        let mut rewound = chain.clone();
        rewound[2].receipt.generation_after = 7;
        rewound[2].receipt.receipt_hash = rewound[2].receipt.computed_hash();
        assert!(matches!(
            verify_chain(&rewound),
            Err(LiveError::ChainBroken { sequence: 3, .. })
        ));
    }

    #[test]
    fn two_receipts_for_one_actor_and_key_are_chain_corruption() {
        let first = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));
        let mut second = receipt(
            2,
            &first.receipt.receipt_hash,
            first.receipt.result_hash_after.clone(),
            LiveOutcome::Rejected,
            1,
        );
        second.idempotency_key = first.receipt.idempotency_key.clone();
        let second = record(second);
        assert!(matches!(
            verify_chain(&[first, second]),
            Err(LiveError::ChainBroken { sequence: 2, .. })
        ));
    }

    #[test]
    fn a_minted_record_needs_its_snapshot_and_a_non_minted_record_must_not_have_one() {
        let mut minted = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));
        minted.snapshot = None;
        assert!(matches!(
            verify_chain(&[minted]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));

        let mut rejected = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Rejected,
            0,
        ));
        rejected.snapshot = Some(SnapshotPayload {
            result_hash: "sha256:after-1".to_string(),
            value: Value::Int(1),
            tainted: false,
            schema_version: None,
            schema_form: Vec::new(),
            schema_hash: None,
        });
        let hash = rejected.snapshot.as_ref().unwrap().computed_hash().unwrap();
        rejected.receipt.receipt_hash = rejected
            .receipt
            .computed_hash_with_snapshot_hash(Some(&hash));
        assert!(matches!(
            verify_chain(&[rejected]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));
    }

    #[test]
    fn the_memory_journal_opens_at_the_last_minted_generation() {
        let mut journal = MemoryJournal::new();
        let first = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));
        let second = record(receipt(
            2,
            &first.receipt.receipt_hash,
            first.receipt.result_hash_after.clone(),
            LiveOutcome::Rejected,
            1,
        ));
        journal.append_receipt(&first).expect("append");
        journal.append_receipt(&second).expect("append");
        let config = LiveConfig::open(journal).expect("open");
        assert_eq!(config.current().expect("generation").generation, 1);
        assert_eq!(config.history().len(), 1);
        assert_eq!(config.receipt_count(), 2);
        assert!(!config.is_degraded());
    }

    #[test]
    fn snapshot_payload_hashes_are_deterministic_and_cover_the_schema_form() {
        let payload = SnapshotPayload {
            result_hash: "sha256:value".to_string(),
            value: Value::Table(indexmap::IndexMap::from([(
                "port".to_string(),
                Value::Int(8080),
            )])),
            tainted: false,
            schema_version: Some("1.0.0".to_string()),
            schema_form: b"schema".to_vec(),
            schema_hash: None,
        };
        let first = payload.computed_hash().expect("hash");
        assert_eq!(payload.computed_hash().expect("hash"), first);
        let mut changed = payload.clone();
        changed.schema_form = b"schema2".to_vec();
        assert_ne!(changed.computed_hash().expect("hash"), first);
    }

    #[test]
    fn genesis_status_is_empty_and_the_first_apply_mints_generation_one() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let status = config.status();
        assert_eq!(status.generation, 0);
        assert_eq!(status.result_hash, None);
        assert_eq!(status.chain_head_hash, GENESIS_RECEIPT_HASH);
        assert_eq!(status.receipt_count, 0);

        let applied = config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("propose");
        assert_eq!(applied.outcome, LiveOutcome::Applied);
        assert_eq!(applied.generation_before, 0);
        assert_eq!(applied.generation_after, 1);
        assert_eq!(applied.generation_before, 0);
        assert!(applied.result_hash_after.is_some());
        assert_eq!(applied.candidate_hash, applied.result_hash_after);
        assert_eq!(config.receipt_count(), 1);
        assert_eq!(config.status().generation, 1);
        assert_eq!(config.history().len(), 1);
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn the_first_apply_requires_expectation_zero() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let rejected = config
            .propose(&actor(), &propose("port = 8080\n", 3, "k1"), &budget())
            .expect("receipt");
        assert_eq!(rejected.outcome, LiveOutcome::Rejected);
        assert!(rejected
            .codes
            .contains(&CODE_EXPECTATION_CONFLICT.to_string()));
        assert_eq!(config.status().generation, 0);
        assert_eq!(config.receipt_count(), 1);
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn identical_content_is_a_no_op_and_force_mints_again() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let first = config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply");
        let again = config
            .propose(&actor(), &propose("port = 8080\n", 1, "k2"), &budget())
            .expect("noop");
        assert_eq!(again.outcome, LiveOutcome::NoOp);
        assert_eq!(again.generation_after, 1);
        assert_eq!(again.candidate_hash, first.result_hash_after);
        assert_eq!(config.status().generation, 1);

        let mut forced = propose("port = 8080\n", 1, "k3");
        forced.force = true;
        let forced = config
            .propose(&actor(), &forced, &budget())
            .expect("forced");
        assert_eq!(forced.outcome, LiveOutcome::Applied);
        assert_eq!(forced.generation_after, 2);
        assert_eq!(forced.result_hash_after, first.result_hash_after);
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn a_replay_returns_the_original_receipt_and_misuse_is_not_receipted() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let first = config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply");
        let replay = config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("replay");
        assert_eq!(replay.sequence, first.sequence);
        assert_eq!(replay.receipt_hash, first.receipt_hash);
        assert_eq!(config.receipt_count(), 1);

        let misuse = config.propose(&actor(), &propose("port = 9090\n", 1, "k1"), &budget());
        assert_eq!(misuse, Err(LiveError::Misuse));
        assert_eq!(config.receipt_count(), 1);
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn malformed_candidates_under_one_key_replay_the_refusal_and_burn_it() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let first = config
            .propose(&actor(), &propose("port = \n", 0, "k1"), &budget())
            .expect("receipt");
        let second = config
            .propose(&actor(), &propose("port = = \n", 0, "k1"), &budget())
            .expect("receipt");
        assert_eq!(first.outcome, LiveOutcome::Rejected);
        // The unvalidated identity covers the request metadata, not the
        // source bytes (a hash of source could be an oracle), so two
        // malformed candidates under one key alias to one refusal.
        assert_eq!(second.receipt_hash, first.receipt_hash);
        assert_eq!(config.receipt_count(), 1);
        // The key is burned: a later valid candidate cannot reuse it.
        assert_eq!(
            config.propose(&actor(), &propose("port = 1\n", 0, "k1"), &budget()),
            Err(LiveError::Misuse)
        );
    }

    #[test]
    fn the_same_key_for_another_actor_is_a_distinct_scope() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let first = config
            .propose(
                &actor_id("a"),
                &propose("port = 8080\n", 0, "k1"),
                &budget(),
            )
            .expect("apply");
        let second = config
            .propose(
                &actor_id("b"),
                &propose("port = 9090\n", 1, "k1"),
                &budget(),
            )
            .expect("apply");
        assert_eq!(first.sequence, 1);
        assert_eq!(second.sequence, 2);
        assert_eq!(second.generation_after, 2);
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn two_racing_proposals_with_one_expectation_leave_one_applied_one_conflict() {
        let config = std::sync::Arc::new(LiveConfig::open(MemoryJournal::new()).expect("open"));
        let mut handles = Vec::new();
        for index in 0..2 {
            let config = config.clone();
            handles.push(std::thread::spawn(move || {
                let actor = actor_id(&format!("actor-{index}"));
                let source = format!("port = {}\n", 8000 + index);
                config
                    .propose(&actor, &propose(&source, 0, "race"), &budget())
                    .expect("receipt")
            }));
        }
        let receipts: Vec<LiveReceipt> = handles
            .into_iter()
            .map(|handle| handle.join().expect("thread"))
            .collect();
        let applied = receipts
            .iter()
            .filter(|receipt| receipt.outcome == LiveOutcome::Applied)
            .count();
        let conflicts = receipts
            .iter()
            .filter(|receipt| {
                receipt.outcome == LiveOutcome::Rejected
                    && receipt
                        .codes
                        .contains(&CODE_EXPECTATION_CONFLICT.to_string())
            })
            .count();
        assert_eq!(applied, 1, "{receipts:?}");
        assert_eq!(conflicts, 1, "{receipts:?}");
        assert_eq!(config.status().generation, 1);
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn a_secret_candidate_is_refused_under_the_exact_evaluate_authority() {
        // §8.3 holds exactly `evaluate`, so a candidate that reads secrets
        // is refused at evaluation time (E049). The refusal receipt and the
        // journal contain no material; nothing is published.
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let source = "let pw = secret(\"hunter2\")\n[out]\npass = pw\n";
        let receipt = config
            .propose(&actor(), &propose(source, 0, "k1"), &budget())
            .expect("receipt");
        assert_eq!(receipt.outcome, LiveOutcome::Rejected);
        assert!(receipt.codes.contains(&"E049".to_string()));
        assert_eq!(config.status().generation, 0);
        assert!(config.current().is_none());
        let journal = format!("{:?}", config.journal().records());
        assert!(!journal.contains("hunter2"), "{journal}");
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn rollback_mints_a_new_generation_and_names_its_source() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("first");
        config
            .propose(&actor(), &propose("port = 9090\n", 1, "k2"), &budget())
            .expect("second");
        let rolled = config
            .rollback(&actor(), &rollback(2, None, "k3"))
            .expect("rollback");
        assert_eq!(rolled.outcome, LiveOutcome::RolledBack);
        assert_eq!(rolled.generation_before, 2);
        assert_eq!(rolled.generation_after, 3);
        assert_eq!(rolled.target_generation, Some(1));
        assert_eq!(config.status().generation, 3);
        let snapshot = config.current().expect("current");
        assert_eq!(snapshot.rolled_back_from, Some(1));
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn a_candidate_deeper_than_the_bridge_is_receipted_refused() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let depth = crate::wire::MAX_VALUE_DEPTH + 8;
        let source = format!("v = {}1{}\n", "[".repeat(depth), "]".repeat(depth));
        let receipt = config
            .propose(&actor(), &propose(&source, 0, "k1"), &budget())
            .expect("receipt");
        assert_eq!(receipt.outcome, LiveOutcome::Rejected);
        assert!(!receipt.codes.is_empty());
        assert!(config.current().is_none());
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn a_value_past_the_canonical_ceiling_is_refused_without_a_journal() {
        let value = Value::String("x".repeat(crate::document::MAX_DOCUMENT_BYTES + 1));
        assert!(matches!(
            crate::document::value_to_canonical_bytes(&value),
            Err(crate::Error::BudgetExceeded(_))
        ));
    }

    #[test]
    fn a_schema_invalid_candidate_is_rejected_in_strict_mode() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let receipt = config
            .propose(
                &actor(),
                &propose("schema = { port = Int }\nport = \"not-a-port\"\n", 0, "k1"),
                &budget(),
            )
            .expect("receipt");
        assert_eq!(receipt.outcome, LiveOutcome::Rejected);
        assert!(!receipt.codes.is_empty());
        assert!(config.current().is_none());
        assert_eq!(config.status().generation, 0);
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn a_breaking_propose_is_refused_by_default_and_allowed_by_policy() {
        struct AllowBreaking;
        impl LivePolicy for AllowBreaking {
            fn check_candidate(
                &self,
                _current: Option<&ConfigSnapshot>,
                _candidate: &CandidateView<'_>,
            ) -> Result<(), Vec<String>> {
                Ok(())
            }
            fn allow_breaking(&self, _actor: &ActorId) -> bool {
                true
            }
        }
        let old = "schema = { port = Int }\nport = 8080\n";
        let new = "schema = { port = String }\nport = \"8080\"\n";

        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        config
            .propose(&actor(), &propose(old, 0, "k1"), &budget())
            .expect("first");
        let refused = config
            .propose(&actor(), &propose(new, 1, "k2"), &budget())
            .expect("refusal receipt");
        assert_eq!(refused.outcome, LiveOutcome::Rejected);
        assert!(refused.codes.iter().any(|code| code == "C042"));
        assert_eq!(config.status().generation, 1);

        let permissive =
            LiveConfig::with_policy(MemoryJournal::new(), std::sync::Arc::new(AllowBreaking))
                .expect("open");
        permissive
            .propose(&actor(), &propose(old, 0, "k1"), &budget())
            .expect("first");
        let applied = permissive
            .propose(&actor(), &propose(new, 1, "k2"), &budget())
            .expect("apply");
        assert_eq!(applied.outcome, LiveOutcome::Applied);
        assert!(applied.codes.iter().any(|code| code == "C042"));
    }

    #[test]
    fn a_schema_appearance_is_informational_and_a_removal_is_breaking() {
        let without = "port = 8080\n";
        let with = "schema = { port = Int }\nport = 8080\n";
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let first = config
            .propose(&actor(), &propose(without, 0, "k1"), &budget())
            .expect("first");
        assert_eq!(first.outcome, LiveOutcome::Applied);
        let appeared = config
            .propose(&actor(), &propose(with, 1, "k2"), &budget())
            .expect("appeared");
        assert_eq!(appeared.outcome, LiveOutcome::Applied);
        assert!(appeared.codes.iter().any(|code| code == "C048"));

        let removed = config
            .propose(&actor(), &propose(without, 2, "k3"), &budget())
            .expect("removed");
        assert_eq!(removed.outcome, LiveOutcome::Rejected);
        assert!(removed.codes.iter().any(|code| code == "C049"));
    }

    #[test]
    fn malformed_keys_and_authority_excess_are_refused_with_the_right_channel() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let mut bad = propose("port = 1\n", 0, "k1");
        bad.idempotency_key = "bad\nkey".to_string();
        assert_eq!(
            config.propose(&actor(), &bad, &budget()),
            Err(LiveError::Shape("idempotency key"))
        );
        let mut bidi = propose("port = 1\n", 0, "k1");
        bidi.idempotency_key = "bad\u{202E}key".to_string();
        assert_eq!(
            config.propose(&actor(), &bidi, &budget()),
            Err(LiveError::Shape("idempotency key"))
        );

        let envelope = DocumentEnvelope {
            version: "2.0.0".into(),
            profile: "strict".into(),
            capabilities: Some(vec!["evaluate".into(), "apply".into()]),
            tainted: false,
            payload: Value::String("port = 1\n".into()),
            budget: None,
            diagnostics: Vec::new(),
            repair: None,
            receipt: None,
            sender: None,
            result: None,
        };
        let mut request = propose("port = 1\n", 0, "k2");
        request.envelope_bytes = crate::document::to_canonical_bytes(&envelope).expect("encode");
        let refused = config
            .propose(&actor(), &request, &budget())
            .expect("receipt");
        assert_eq!(refused.outcome, LiveOutcome::Rejected);
        assert!(refused.codes.contains(&"E049".to_string()));
        assert_eq!(config.receipt_count(), 1);
    }

    #[test]
    fn readers_never_observe_a_mixture_during_apply() {
        let config = std::sync::Arc::new(LiveConfig::open(MemoryJournal::new()).expect("open"));
        config
            .propose(
                &actor(),
                &propose("[out]\na = 1\nb = 1\n", 0, "k0"),
                &budget(),
            )
            .expect("seed");
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let config = config.clone();
                std::thread::spawn(move || {
                    for _ in 0..500 {
                        if let Some(snapshot) = config.current() {
                            if let Value::Table(table) = &snapshot.value {
                                let a = table.get("a");
                                let b = table.get("b");
                                assert!(
                                    format!("{a:?}") == format!("{b:?}"),
                                    "torn generation {snapshot:?}"
                                );
                            }
                        }
                    }
                })
            })
            .collect();
        for generation in 1..20 {
            let value = generation + 1;
            let source = format!("[out]\na = {value}\nb = {value}\n");
            let receipt = config
                .propose(
                    &actor(),
                    &propose(&source, generation, &format!("k{generation}")),
                    &budget(),
                )
                .expect("apply");
            assert_eq!(receipt.outcome, LiveOutcome::Applied);
        }
        for reader in readers {
            reader.join().expect("reader");
        }
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn status_never_reports_receipts_without_a_generation() {
        let config = std::sync::Arc::new(LiveConfig::open(MemoryJournal::new()).expect("open"));
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let config = config.clone();
                std::thread::spawn(move || {
                    for _ in 0..1_000 {
                        let status = config.status();
                        assert!(
                            status.generation > 0 || status.receipt_count == 0,
                            "status mixed an old generation with a new chain head: {status:?}"
                        );
                    }
                })
            })
            .collect();
        for generation in 0..10 {
            let source = format!("port = {}\n", 8080 + generation);
            config
                .propose(
                    &actor(),
                    &propose(&source, generation, &format!("k{generation}")),
                    &budget(),
                )
                .expect("apply");
        }
        for reader in readers {
            reader.join().expect("reader");
        }
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn a_schema_survives_restart_and_still_drives_compatibility() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let v1 = "schema = { version = \"1.0.0\", port = Int }\nport = 8080\n";
        config
            .propose(&actor(), &propose(v1, 0, "k1"), &budget())
            .expect("apply");
        let journal = config.into_journal();
        let reopened = LiveConfig::open(journal).expect("reopen");
        assert_eq!(reopened.status().schema_version, Some("1.0.0".to_string()));
        let v2 = "schema = { version = \"1.1.0\", port = String }\nport = \"8080\"\n";
        let refused = reopened
            .propose(&actor(), &propose(v2, 1, "k2"), &budget())
            .expect("receipt");
        assert_eq!(refused.outcome, LiveOutcome::Rejected);
        assert!(refused.codes.iter().any(|code| code == "C042"));
        verify_chain(reopened.journal().records()).expect("chain verifies");
    }

    #[test]
    fn idempotency_replays_across_a_restart() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let first = config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply");
        let journal = config.into_journal();
        let reopened = LiveConfig::open(journal).expect("reopen");
        let replay = reopened
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("replay");
        assert_eq!(replay.receipt_hash, first.receipt_hash);
        assert_eq!(reopened.receipt_count(), 1);
    }

    #[test]
    fn pruned_and_unknown_rollback_targets_are_receipted_refusals() {
        let config =
            LiveConfig::with_options(MemoryJournal::new(), std::sync::Arc::new(DefaultPolicy), 2)
                .expect("open");
        for generation in 0..3 {
            let source = format!("port = {}\n", 8080 + generation);
            config
                .propose(
                    &actor(),
                    &propose(&source, generation, &format!("k{generation}")),
                    &budget(),
                )
                .expect("apply");
        }
        let pruned = config
            .rollback(&actor(), &rollback(3, Some(1), "r1"))
            .expect("receipt");
        assert_eq!(pruned.outcome, LiveOutcome::Rejected);
        assert!(pruned.codes.contains(&CODE_PRUNED_TARGET.to_string()));

        let unknown = config
            .rollback(&actor(), &rollback(3, Some(99), "r2"))
            .expect("receipt");
        assert_eq!(unknown.outcome, LiveOutcome::Rejected);
        assert!(unknown.codes.contains(&CODE_UNKNOWN_TARGET.to_string()));
        assert_eq!(config.status().generation, 3);
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn a_breaking_rollback_needs_the_breaking_allowance() {
        struct AllowBreaking;
        impl LivePolicy for AllowBreaking {
            fn check_candidate(
                &self,
                _current: Option<&ConfigSnapshot>,
                _candidate: &CandidateView<'_>,
            ) -> Result<(), Vec<String>> {
                Ok(())
            }
            fn allow_breaking(&self, _actor: &ActorId) -> bool {
                true
            }
        }
        let config =
            LiveConfig::with_policy(MemoryJournal::new(), std::sync::Arc::new(AllowBreaking))
                .expect("open");
        config
            .propose(
                &actor(),
                &propose("schema = { port = Int }\nport = 8080\n", 0, "k1"),
                &budget(),
            )
            .expect("first");
        config
            .propose(
                &actor(),
                &propose("schema = { port = String }\nport = \"8080\"\n", 1, "k2"),
                &budget(),
            )
            .expect("second");
        let rolled = config
            .rollback(&actor(), &rollback(2, None, "r1"))
            .expect("rollback");
        assert_eq!(rolled.outcome, LiveOutcome::RolledBack);
        assert!(rolled.codes.iter().any(|code| code == "C042"));
        assert_eq!(rolled.target_generation, Some(1));
    }

    #[test]
    fn an_emergency_rollback_needs_its_own_allowance() {
        struct Emergency;
        impl LivePolicy for Emergency {
            fn check_candidate(
                &self,
                current: Option<&ConfigSnapshot>,
                candidate: &CandidateView<'_>,
            ) -> Result<(), Vec<String>> {
                if current.is_some_and(|snapshot| snapshot.generation >= 2)
                    && candidate.codes.iter().any(|code| code == "C042")
                {
                    Err(vec!["host/invariant".to_string()])
                } else {
                    Ok(())
                }
            }
            fn allow_breaking(&self, _actor: &ActorId) -> bool {
                true
            }
            fn allow_emergency_rollback(&self, _actor: &ActorId) -> bool {
                true
            }
        }
        let config = LiveConfig::with_policy(MemoryJournal::new(), std::sync::Arc::new(Emergency))
            .expect("open");
        config
            .propose(
                &actor(),
                &propose("schema = { port = Int }\nport = 8080\n", 0, "k1"),
                &budget(),
            )
            .expect("first");
        config
            .propose(
                &actor(),
                &propose("schema = { port = String }\nport = \"8080\"\n", 1, "k2"),
                &budget(),
            )
            .expect("second");
        let rolled = config
            .rollback(&actor(), &rollback(2, None, "r1"))
            .expect("rollback");
        assert_eq!(rolled.outcome, LiveOutcome::RolledBack);
        assert!(rolled.codes.iter().any(|code| code == "host/invariant"));
    }

    #[test]
    fn a_rollback_with_an_equal_value_but_a_different_schema_form_mints() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        config
            .propose(
                &actor(),
                &propose("schema = { x = Int }\nx = 1\n", 0, "k1"),
                &budget(),
            )
            .expect("first");
        let first = config.current().expect("generation one");
        let applied = config
            .propose(
                &actor(),
                &propose("schema = { x = Int(deprecated = true) }\nx = 1\n", 1, "k2"),
                &budget(),
            )
            .expect("second");
        assert_eq!(applied.outcome, LiveOutcome::Applied, "{applied:?}");
        assert!(applied.codes.iter().any(|code| code == "C047"));
        let second = config.current().expect("generation two");
        assert_eq!(first.result_hash, second.result_hash);
        assert_ne!(first.schema_hash, second.schema_hash);

        let rolled = config
            .rollback(&actor(), &rollback(2, None, "r1"))
            .expect("rollback");
        assert_eq!(rolled.outcome, LiveOutcome::RolledBack);
        assert_eq!(rolled.generation_after, 3);
        assert_eq!(
            config.current().expect("restored").schema_hash,
            first.schema_hash
        );
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    #[test]
    fn a_deprecation_change_is_informational_and_never_blocks() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        config
            .propose(
                &actor(),
                &propose("schema = { x = Int }\nx = 1\n", 0, "k1"),
                &budget(),
            )
            .expect("first");
        let applied = config
            .propose(
                &actor(),
                &propose("schema = { x = Int(deprecated = true) }\nx = 1\n", 1, "k2"),
                &budget(),
            )
            .expect("second");
        assert_eq!(applied.outcome, LiveOutcome::Applied);
        assert!(applied.codes.iter().any(|code| code == "C047"));
    }

    struct FailingJournal {
        inner: MemoryJournal,
        fail_next: bool,
    }

    impl LiveJournal for FailingJournal {
        fn append_receipt(&mut self, record: &JournalRecord) -> Result<(), LiveError> {
            if self.fail_next {
                self.fail_next = false;
                return Err(LiveError::Journal);
            }
            self.inner.append_receipt(record)
        }

        fn recover(&mut self) -> Result<RecoveredState, LiveError> {
            self.inner.recover()
        }
    }

    #[test]
    fn an_append_failure_is_fail_stop_and_publishes_nothing() {
        let journal = FailingJournal {
            inner: MemoryJournal::new(),
            fail_next: true,
        };
        let config = LiveConfig::open(journal).expect("open");
        assert_eq!(
            config.propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget()),
            Err(LiveError::Journal)
        );
        assert!(config.is_degraded());
        assert!(config.current().is_none());
        assert_eq!(config.status().generation, 0);
        assert_eq!(config.receipt_count(), 0);
        assert_eq!(
            config.propose(&actor(), &propose("port = 8080\n", 0, "k2"), &budget()),
            Err(LiveError::Degraded)
        );
        // A degraded service refuses before parsing or evaluating: even a
        // syntactically invalid candidate returns the fail-stop error, not a
        // receipt.
        assert_eq!(
            config.propose(&actor(), &propose("port = \n", 0, "k3"), &budget()),
            Err(LiveError::Degraded)
        );
        assert_eq!(config.receipt_count(), 0);
    }

    #[test]
    fn a_file_journal_survives_restart_and_replays_idempotently() {
        let path = temp_journal_path("restart");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        let first = config
            .propose(
                &actor(),
                &propose(
                    "schema = { version = \"1.0.0\", port = Int }\nport = 8080\n",
                    0,
                    "k1",
                ),
                &budget(),
            )
            .expect("apply");
        assert_eq!(first.outcome, LiveOutcome::Applied);
        drop(config);

        let journal = FileJournal::open(&path).expect("reopen journal");
        let config = LiveConfig::open(journal).expect("reopen service");
        assert_eq!(config.status().generation, 1);
        assert_eq!(config.status().schema_version, Some("1.0.0".into()));
        let replay = config
            .propose(
                &actor(),
                &propose(
                    "schema = { version = \"1.0.0\", port = Int }\nport = 8080\n",
                    0,
                    "k1",
                ),
                &budget(),
            )
            .expect("replay");
        assert_eq!(replay.receipt_hash, first.receipt_hash);
        assert_eq!(config.receipt_count(), 1);
        let refused = config
            .propose(
                &actor(),
                &propose(
                    "schema = { version = \"1.1.0\", port = String }\nport = \"8080\"\n",
                    1,
                    "k2",
                ),
                &budget(),
            )
            .expect("receipt");
        assert_eq!(refused.outcome, LiveOutcome::Rejected);
        assert!(refused.codes.iter().any(|code| code == "C042"));
        drop(config);
        drop_dir(&path);
    }

    #[test]
    fn a_torn_final_record_is_truncated_and_the_chain_is_kept() {
        let path = temp_journal_path("torn");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply");
        drop(config);
        let length = std::fs::metadata(&path).expect("metadata").len();
        use std::io::Write;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open")
            .write_all(&[0u8; 5])
            .expect("partial frame");

        let mut journal = FileJournal::open(&path).expect("reopen journal");
        let recovered = journal.recover().expect("recover");
        assert_eq!(
            recovered.truncated_bytes,
            5,
            "records={} len={length}",
            recovered.records.len()
        );
        assert_eq!(recovered.records.len(), 1);
        assert_eq!(std::fs::metadata(&path).expect("metadata").len(), length);
        drop(journal);

        let journal = FileJournal::open(&path).expect("reopen journal");
        let config = LiveConfig::open(journal).expect("reopen service");
        assert_eq!(config.status().generation, 1);
        assert_eq!(config.receipt_count(), 1);
        drop(config);
        drop_dir(&path);
    }

    #[test]
    fn a_torn_tail_is_reported_by_the_service() {
        let path = temp_journal_path("torn-report");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply");
        drop(config);
        use std::io::Write;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open")
            .write_all(&[0u8; 5])
            .expect("partial frame");

        let journal = FileJournal::open(&path).expect("reopen journal");
        let config = LiveConfig::open(journal).expect("reopen service");
        assert_eq!(config.truncated_bytes(), 5);
        assert_eq!(config.status().generation, 1);
        drop(config);
        drop_dir(&path);
    }

    #[test]
    fn a_pinned_head_refuses_a_truncated_or_replaced_chain() {
        let path = temp_journal_path("pinned");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply");
        let head = config.chain_head();
        drop(config);

        let journal = FileJournal::open(&path).expect("reopen journal");
        let config = LiveConfig::open_with_head(journal, &head).expect("pinned head matches");
        assert_eq!(config.status().generation, 1);
        drop(config);

        let length = std::fs::metadata(&path).expect("metadata").len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open")
            .set_len(length - 5)
            .expect("truncate");
        let journal = FileJournal::open(&path).expect("reopen journal");
        assert!(matches!(
            LiveConfig::open_with_head(journal, &head),
            Err(LiveError::ChainBroken { .. })
        ));

        let journal = FileJournal::open(&path).expect("reopen journal");
        let config = LiveConfig::open_with_head(journal, GENESIS_RECEIPT_HASH)
            .expect("the repaired empty chain matches genesis");
        assert_eq!(config.status().generation, 0);
        drop(config);
        drop_dir(&path);
    }

    #[cfg(windows)]
    #[test]
    fn a_created_journal_has_an_owner_only_acl() {
        // `FileJournal::open` rewrites an inherited DACL to an owner-only,
        // protected one; the check would refuse the journal otherwise.
        let path = temp_journal_path("acl");
        let journal = FileJournal::open(&path).expect("owner-only journal");
        drop(journal);
        drop_dir(&path);
    }

    #[cfg(unix)]
    #[test]
    fn a_group_writable_parent_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_journal_path("groupparent");
        let parent = path.parent().expect("parent");
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o770))
            .expect("group-writable");
        assert!(matches!(FileJournal::open(&path), Err(LiveError::Journal)));
        drop_dir(&path);
    }

    #[test]
    fn an_invalid_actor_is_refused_before_any_receipt() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let empty_correlation = ActorId {
            stable: "host".to_string(),
            correlation: String::new(),
        };
        assert_eq!(
            config.propose(
                &empty_correlation,
                &propose("port = 8080\n", 0, "k1"),
                &budget()
            ),
            Err(LiveError::Shape("actor"))
        );
        let bidi = ActorId {
            stable: "host".to_string(),
            correlation: "cap\u{202E}".to_string(),
        };
        assert_eq!(
            config.propose(&bidi, &propose("port = 8080\n", 0, "k2"), &budget()),
            Err(LiveError::Shape("actor"))
        );
        assert_eq!(config.receipt_count(), 0);
    }

    #[test]
    fn a_valid_prefix_truncation_and_a_transplant_are_refused_by_the_pin() {
        let path = temp_journal_path("prefix");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("first");
        config
            .propose(&actor(), &propose("port = 9090\n", 1, "k2"), &budget())
            .expect("second");
        let head = config.chain_head();
        drop(config);

        let bytes = std::fs::read(&path).expect("read");
        let first_len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as u64;
        let first_end = FRAME_HEADER_BYTES as u64 + first_len + FRAME_HASH_BYTES as u64;
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open")
            .set_len(first_end)
            .expect("truncate to a frame boundary");
        let journal = FileJournal::open(&path).expect("reopen journal");
        assert!(matches!(
            LiveConfig::open_with_head(journal, &head),
            Err(LiveError::ChainBroken { .. })
        ));

        let other = temp_journal_path("transplant");
        let journal = FileJournal::open(&other).expect("open other");
        let config = LiveConfig::open(journal).expect("open other service");
        config
            .propose(&actor(), &propose("port = 7070\n", 0, "k9"), &budget())
            .expect("other");
        let other_head = config.chain_head();
        drop(config);
        let journal = FileJournal::open(&path).expect("reopen journal");
        assert!(matches!(
            LiveConfig::open_with_head(journal, &other_head),
            Err(LiveError::ChainBroken { .. })
        ));
        drop_dir(&path);
        drop_dir(&other);
    }

    #[test]
    fn the_client_helpers_narrow_the_descriptor_to_their_method() {
        let (agent, provider_id, _status_cap, _propose_cap, _rollback, lane, _config) =
            live_agent();
        let wide = agent
            .mint(
                provider_id,
                LIVE_CONFIG_OBJECT,
                CapAttrs::new(&[CONFIG_STATUS, CONFIG_PROPOSE]).read_only(),
            )
            .expect("wide cap");
        let reported = kernel_status(&agent, lane, &wide);
        let mut transport = CannedTransport {
            value: status_value(&reported).expect("status value"),
            request: None,
            queued: None,
        };
        let _ = config_status(&agent, lane, &wide, &mut transport).expect("status");
        let descriptor = &transport.request.expect("request").caps[0];
        assert_eq!(descriptor.methods.len(), 1);
        assert!(descriptor.methods.contains(CONFIG_STATUS));
    }

    #[test]
    fn a_full_journal_can_be_archived_and_restarted() {
        let path = temp_journal_path("rotation");
        let journal = FileJournal::open(&path)
            .expect("open journal")
            .with_max_bytes(1);
        let config = LiveConfig::open(journal).expect("open service");
        assert_eq!(
            config.propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget()),
            Err(LiveError::Full)
        );
        drop(config);

        // Operator recovery for a full journal: archive the file and start a
        // new chain. The archive keeps the old audit trail; the new service
        // reports genesis and accepts mutations again.
        let archive = path.with_extension("archive");
        std::fs::rename(&path, &archive).expect("archive");
        let journal = FileJournal::open(&path).expect("new journal");
        let config = LiveConfig::open(journal).expect("new service");
        let applied = config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply after rotation");
        assert_eq!(applied.outcome, LiveOutcome::Applied);
        assert_eq!(config.status().generation, 1);
        assert!(archive.exists());
        drop(config);
        drop_dir(&path);
    }

    #[test]
    fn the_record_codec_never_writes_secret_or_tainted_blob_material() {
        let value = Value::Table(indexmap::IndexMap::from([
            (
                "pw".to_string(),
                Value::Secret(zeroize::Zeroizing::new("hunter2".to_string())),
            ),
            (
                "blob".to_string(),
                Value::Blob {
                    hash: [7u8; 32],
                    size: 7,
                    tainted: true,
                    media_type: "text/plain".to_string(),
                    payload: Some(b"hunter2".to_vec()),
                },
            ),
            ("plain".to_string(), Value::Int(1)),
        ]));
        let payload = SnapshotPayload {
            result_hash: "sha256:canary".to_string(),
            value,
            tainted: true,
            schema_version: None,
            schema_form: Vec::new(),
            schema_hash: None,
        };
        let record = JournalRecord {
            receipt: receipt(1, GENESIS_RECEIPT_HASH, None, LiveOutcome::Applied, 0),
            snapshot: Some(payload),
        };
        let encoded = encode_record(&record).expect("encode");
        let text = String::from_utf8_lossy(&encoded);
        assert!(!text.contains("hunter2"), "{text}");
        let decoded = decode_record(&encoded).expect("decode");
        let rendered = format!("{:?}", decoded.snapshot.expect("snapshot").value);
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(rendered.contains("Secret(***)"), "{rendered}");
    }

    #[test]
    fn verify_chain_rejects_unshaped_receipt_fields() {
        let base = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));

        let mut unsorted = base.clone();
        unsorted.receipt.codes = vec!["b".to_string(), "a".to_string()];
        let snapshot_hash = unsorted.snapshot.as_ref().unwrap().computed_hash().unwrap();
        unsorted.receipt.receipt_hash = unsorted
            .receipt
            .computed_hash_with_snapshot_hash(Some(&snapshot_hash));
        assert!(matches!(
            verify_chain(&[unsorted]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));

        let mut empty_key = base.clone();
        empty_key.receipt.idempotency_key.clear();
        let snapshot_hash = empty_key
            .snapshot
            .as_ref()
            .unwrap()
            .computed_hash()
            .unwrap();
        empty_key.receipt.receipt_hash = empty_key
            .receipt
            .computed_hash_with_snapshot_hash(Some(&snapshot_hash));
        assert!(matches!(
            verify_chain(&[empty_key]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));

        let mut changed_no_op = receipt(1, GENESIS_RECEIPT_HASH, None, LiveOutcome::NoOp, 0);
        changed_no_op.result_hash_after = Some("sha256:different".to_string());
        let changed_record = JournalRecord {
            receipt: changed_no_op,
            snapshot: None,
        };
        assert!(matches!(
            verify_chain(&[changed_record]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));

        let mut wrong_pair = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));
        wrong_pair.receipt.operation = LiveOperation::Rollback;
        wrong_pair.receipt.target_generation = Some(0);
        let snapshot_hash = wrong_pair
            .snapshot
            .as_ref()
            .unwrap()
            .computed_hash()
            .unwrap();
        wrong_pair.receipt.receipt_hash = wrong_pair
            .receipt
            .computed_hash_with_snapshot_hash(Some(&snapshot_hash));
        assert!(matches!(
            verify_chain(&[wrong_pair]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));

        let mut oversized_actor = record(receipt(
            1,
            GENESIS_RECEIPT_HASH,
            None,
            LiveOutcome::Applied,
            0,
        ));
        oversized_actor.receipt.actor.stable = "x".repeat(MAX_ACTOR_BYTES + 1);
        let snapshot_hash = oversized_actor
            .snapshot
            .as_ref()
            .unwrap()
            .computed_hash()
            .unwrap();
        oversized_actor.receipt.receipt_hash = oversized_actor
            .receipt
            .computed_hash_with_snapshot_hash(Some(&snapshot_hash));
        assert!(matches!(
            verify_chain(&[oversized_actor]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));
    }

    #[test]
    fn a_journal_byte_ceiling_refuses_without_degrading() {
        let path = temp_journal_path("ceiling");
        let journal = FileJournal::open(&path)
            .expect("open journal")
            .with_max_bytes(16);
        let config = LiveConfig::open(journal).expect("open service");
        assert_eq!(
            config.propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget()),
            Err(LiveError::Full)
        );
        assert!(!config.is_degraded());
        assert!(config.current().is_none());
        assert_eq!(config.receipt_count(), 0);
        assert_eq!(std::fs::metadata(&path).expect("metadata").len(), 0);
        drop(config);

        let journal = FileJournal::open(&path).expect("reopen journal");
        let config = LiveConfig::open(journal).expect("reopen service");
        let applied = config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply under the default ceiling");
        assert_eq!(applied.outcome, LiveOutcome::Applied);
        drop(config);
        drop_dir(&path);
    }

    #[test]
    fn a_corrupted_frame_length_is_corruption_not_a_torn_tail() {
        let path = temp_journal_path("length");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply");
        drop(config);
        let length = std::fs::metadata(&path).expect("metadata").len();
        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open");
        file.seek(SeekFrom::Start(6)).expect("seek");
        file.write_all(&0x00FF_FFFFu32.to_le_bytes())
            .expect("inflate length");
        drop(file);

        let mut journal = FileJournal::open(&path).expect("reopen journal");
        assert!(matches!(
            journal.recover(),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));
        drop(journal);
        assert_eq!(
            std::fs::metadata(&path).expect("metadata").len(),
            length,
            "a damaged length never truncates the file"
        );
        let journal = FileJournal::open(&path).expect("reopen journal");
        let config = LiveConfig::open(journal).expect("degraded open");
        assert!(config.is_degraded());
        assert_eq!(config.broken_at(), Some(1));
        drop(config);
        drop_dir(&path);
    }

    #[test]
    fn a_final_frame_hash_mismatch_is_chain_corruption_not_a_torn_tail() {
        let path = temp_journal_path("tail-hash");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply");
        drop(config);
        let length = std::fs::metadata(&path).expect("metadata").len();
        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open");
        file.seek(SeekFrom::Start(length - 1)).expect("seek");
        file.write_all(&[0xFF]).expect("damage hash");
        drop(file);

        let mut journal = FileJournal::open(&path).expect("reopen journal");
        assert!(matches!(
            journal.recover(),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));
        drop(journal);
        assert_eq!(
            std::fs::metadata(&path).expect("metadata").len(),
            length,
            "a complete frame is never truncated"
        );

        let journal = FileJournal::open(&path).expect("reopen journal");
        let config = LiveConfig::open(journal).expect("degraded open");
        assert!(config.is_degraded());
        assert_eq!(config.broken_at(), Some(1));
        assert!(config.current().is_none());
        drop(config);
        drop_dir(&path);
    }

    #[test]
    fn an_undecodable_frame_opens_degraded() {
        let path = temp_journal_path("undecodable");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply");
        drop(config);
        let mut bytes = std::fs::read(&path).expect("read");
        let length = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        assert!(length > 0);
        bytes[FRAME_HEADER_BYTES] ^= 0xFF;
        let mut hasher = blake3::Hasher::new();
        hasher.update(FRAME_HASH_DOMAIN);
        hasher.update(&bytes[..FRAME_HEADER_BYTES + length]);
        let hash = hasher.finalize();
        bytes[FRAME_HEADER_BYTES + length..FRAME_HEADER_BYTES + length + FRAME_HASH_BYTES]
            .copy_from_slice(hash.as_bytes());
        std::fs::write(&path, &bytes).expect("rewrite frame");

        let journal = FileJournal::open(&path).expect("reopen journal");
        let config = LiveConfig::open(journal).expect("degraded open");
        assert!(config.is_degraded());
        assert_eq!(config.broken_at(), Some(1));
        drop(config);
        drop_dir(&path);
    }

    #[test]
    fn a_record_with_too_many_codes_is_refused_before_append() {
        let path = temp_journal_path("code-cap");
        let mut journal = FileJournal::open(&path).expect("open journal");
        let mut receipt = receipt(1, GENESIS_RECEIPT_HASH, None, LiveOutcome::Rejected, 0);
        receipt.codes = (0..=MAX_JOURNAL_CODES)
            .map(|index| format!("c{index}"))
            .collect();
        receipt.receipt_hash = receipt.computed_hash();
        let record = JournalRecord {
            receipt,
            snapshot: None,
        };
        assert_eq!(
            journal.append_receipt(&record),
            Err(LiveError::RecordTooLarge)
        );
        assert_eq!(std::fs::metadata(&path).expect("metadata").len(), 0);
        drop(journal);
        drop_dir(&path);
    }

    #[test]
    fn mid_chain_frame_corruption_is_refused() {
        let path = temp_journal_path("corrupt");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("first");
        config
            .propose(&actor(), &propose("port = 9090\n", 1, "k2"), &budget())
            .expect("second");
        drop(config);

        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open");
        file.seek(SeekFrom::Start(FRAME_HEADER_BYTES as u64 + 1))
            .expect("seek");
        let mut byte = [0u8; 1];
        {
            use std::io::Read;
            file.read_exact(&mut byte).expect("read byte");
        }
        file.seek(SeekFrom::Start(FRAME_HEADER_BYTES as u64 + 1))
            .expect("seek");
        file.write_all(&[byte[0] ^ 0xFF]).expect("flip");
        drop(file);

        let mut journal = FileJournal::open(&path).expect("reopen journal");
        assert!(matches!(
            journal.recover(),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));
        drop(journal);
        drop_dir(&path);
    }

    #[test]
    fn a_second_opener_is_refused_until_the_first_releases() {
        let path = temp_journal_path("exclusive");
        let first = FileJournal::open(&path).expect("first opener");
        assert!(matches!(FileJournal::open(&path), Err(LiveError::Journal)));
        drop(first);
        let second = FileJournal::open(&path).expect("second opener");
        drop(second);
        drop_dir(&path);
    }

    #[test]
    fn a_directory_journal_path_is_refused() {
        let path = temp_journal_path("directory");
        std::fs::create_dir_all(&path).expect("directory");
        assert!(matches!(FileJournal::open(&path), Err(LiveError::Journal)));
        drop_dir(&path);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_journal_path_is_refused() {
        use std::os::unix::fs::symlink;
        let path = temp_journal_path("symlink");
        let target = path.with_extension("target");
        std::fs::write(&target, b"").expect("target");
        symlink(&target, &path).expect("symlink");
        assert!(matches!(FileJournal::open(&path), Err(LiveError::Journal)));
        drop_dir(&path);
    }

    #[cfg(unix)]
    #[test]
    fn a_loose_mode_journal_is_refused_and_a_new_one_is_owner_only() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let path = temp_journal_path("mode");
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&path)
            .expect("create loose");
        assert!(matches!(FileJournal::open(&path), Err(LiveError::Journal)));
        std::fs::remove_file(&path).expect("remove");
        let journal = FileJournal::open(&path).expect("create strict");
        drop(journal);
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        drop_dir(&path);
    }

    #[cfg(unix)]
    #[test]
    fn a_swapped_journal_path_is_detected_before_append() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let path = temp_journal_path("swap");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        let moved = path.with_extension("moved");
        std::fs::rename(&path, &moved).expect("rename");
        let mode = std::fs::metadata(&moved)
            .expect("metadata")
            .permissions()
            .mode();
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode & 0o777)
            .open(&path)
            .expect("replacement");
        assert_eq!(
            config.propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget()),
            Err(LiveError::Journal)
        );
        assert!(config.is_degraded());
        drop(config);
        drop_dir(&path);
    }

    #[test]
    fn a_refused_secret_candidate_leaves_no_material_in_journal_bytes() {
        let path = temp_journal_path("canary");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        let source = "let pw = secret(\"hunter2\")\n# CANARY-COMMENT\n[out]\npass = pw\n";
        let receipt = config
            .propose(&actor(), &propose(source, 0, "k1"), &budget())
            .expect("receipt");
        assert_eq!(receipt.outcome, LiveOutcome::Rejected);
        assert!(receipt.codes.contains(&"E049".to_string()));
        drop(config);
        let bytes = std::fs::read(&path).expect("read journal");
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains("CANARY-COMMENT"), "{text}");
        assert!(!text.contains("secret("), "{text}");
        drop_dir(&path);
    }

    #[test]
    fn a_rollback_works_across_a_file_restart() {
        let path = temp_journal_path("rollback");
        let journal = FileJournal::open(&path).expect("open journal");
        let config = LiveConfig::open(journal).expect("open service");
        config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("first");
        config
            .propose(&actor(), &propose("port = 9090\n", 1, "k2"), &budget())
            .expect("second");
        drop(config);

        let journal = FileJournal::open(&path).expect("reopen journal");
        let config = LiveConfig::open(journal).expect("reopen service");
        let rolled = config
            .rollback(&actor(), &rollback(2, None, "r1"))
            .expect("rollback");
        assert_eq!(rolled.outcome, LiveOutcome::RolledBack);
        assert_eq!(rolled.generation_after, 3);
        assert_eq!(rolled.target_generation, Some(1));
        drop(config);

        let journal = FileJournal::open(&path).expect("reopen journal");
        let config = LiveConfig::open(journal).expect("reopen service");
        assert_eq!(config.status().generation, 3);
        assert_eq!(config.receipt_count(), 3);
        drop(config);
        drop_dir(&path);
    }

    #[test]
    fn the_provider_status_is_read_only_and_reports_genesis() {
        let (agent, provider_id, status_cap, _propose, _rollback, lane, _config) = live_agent();
        let reported = kernel_status(&agent, lane, &status_cap);
        assert_eq!(reported.generation, 0);
        assert_eq!(reported.chain_head_hash, GENESIS_RECEIPT_HASH);
        assert_eq!(reported.receipt_count, 0);
        assert!(!reported.degraded);

        let writable = agent
            .mint(
                provider_id,
                LIVE_CONFIG_OBJECT,
                CapAttrs::new(&[CONFIG_STATUS]),
            )
            .expect("writable status");
        let error = agent
            .call(lane, &writable, CONFIG_STATUS, status_args())
            .expect("queue")
            .value()
            .expect_err("writable status is refused");
        assert_eq!(error.provider_code(), Some("live/read-only"));

        let mut envelope = crate::wire::Envelope::request(1, CONFIG_STATUS, status_args());
        envelope.payload = b"x".to_vec();
        let error = agent
            .call_from_envelope(None, lane, &status_cap, &envelope)
            .expect("queue")
            .value()
            .expect_err("payload on status");
        assert_eq!(error.provider_code(), Some("live/shape"));
    }

    #[test]
    fn the_provider_applies_replays_and_rolls_back_through_the_kernel() {
        let (agent, _provider_id, status_cap, propose_cap, rollback_cap, lane, config) =
            live_agent();
        let apply = kernel_propose(
            &agent,
            lane,
            &propose_cap,
            &propose("port = 8080\n", 0, "k1"),
        );
        assert_eq!(apply.outcome, LiveOutcome::Applied);
        assert_eq!(apply.sequence, 1);
        assert_eq!(apply.actor.stable, "local-actor");
        let reported = kernel_status(&agent, lane, &status_cap);
        assert_eq!(reported.generation, 1);
        assert_eq!(reported.receipt_count, 1);
        verify_chain(config.journal().records()).expect("chain verifies");

        // A re-minted capability for the same local actor replays the receipt.
        let reminted = agent
            .mint(
                agent
                    .register(Box::new(LiveConfigProvider::new(
                        config.clone(),
                        "local-actor",
                    )))
                    .expect("second provider"),
                LIVE_CONFIG_OBJECT,
                CapAttrs::new(&[CONFIG_PROPOSE]),
            )
            .expect("reminted");
        let replay = kernel_propose(&agent, lane, &reminted, &propose("port = 8080\n", 0, "k1"));
        assert_eq!(replay.receipt_hash, apply.receipt_hash);
        assert_eq!(config.receipt_count(), 1);

        let unknown = kernel_rollback(&agent, lane, &rollback_cap, &rollback(1, None, "r1"));
        assert_eq!(unknown.outcome, LiveOutcome::Rejected);
        assert!(unknown.codes.contains(&CODE_UNKNOWN_TARGET.to_string()));
    }

    #[test]
    fn the_provider_refuses_shape_read_only_path_and_redaction_violations() {
        let (agent, provider_id, _status, propose_cap, _rollback, lane, _config) = live_agent();
        let request = propose("port = 8080\n", 0, "k1");

        let mut extra = propose_request_map(&request).expect("map");
        extra.insert("extra".to_string(), RpcValue::Null);
        let error = agent
            .call_idempotent_as_with_body(
                None,
                lane,
                &propose_cap,
                CONFIG_PROPOSE,
                vec![Arg::Value(RpcValue::Map(extra))],
                &request.envelope_bytes,
                "shape-probe",
            )
            .expect("queue")
            .value()
            .expect_err("extra key");
        assert_eq!(error.provider_code(), Some("live/shape"));

        let mut bad_reason = propose_request_map(&request).expect("map");
        bad_reason.insert("reason".to_string(), RpcValue::Text("because".to_string()));
        let error = agent
            .call(
                lane,
                &propose_cap,
                CONFIG_PROPOSE,
                vec![Arg::Value(RpcValue::Map(bad_reason))],
            )
            .expect("queue")
            .value()
            .expect_err("bad reason");
        assert_eq!(error.provider_code(), Some("live/shape"));

        let read_only = agent
            .mint(
                provider_id,
                LIVE_CONFIG_OBJECT,
                CapAttrs::new(&[CONFIG_PROPOSE]).read_only(),
            )
            .expect("read-only cap");
        let error = agent
            .call(lane, &read_only, CONFIG_PROPOSE, propose_args(&request))
            .expect_err("kernel refuses a read-only mutation");
        assert_eq!(error.code(), "rpc/read-only");

        let scoped = agent
            .mint(
                provider_id,
                LIVE_CONFIG_OBJECT,
                CapAttrs::new(&[CONFIG_STATUS])
                    .read_only()
                    .with_path("somewhere"),
            )
            .expect("scoped cap");
        let error = agent
            .call(lane, &scoped, CONFIG_STATUS, status_args())
            .expect("queue")
            .value()
            .expect_err("path scope");
        assert_eq!(error.provider_code(), Some("live/path-scope"));

        let redacted = agent
            .mint(
                provider_id,
                LIVE_CONFIG_OBJECT,
                CapAttrs::new(&[CONFIG_PROPOSE]).redacted(),
            )
            .expect("redacted cap");
        let error = kernel_propose_error(&agent, lane, &redacted, &request);
        assert_eq!(error.provider_code(), Some("live/redact"));
    }

    fn kernel_propose_error(
        agent: &Agent,
        lane: LaneId,
        cap: &CapHandle,
        request: &ProposeRequest,
    ) -> crate::Error {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let key = format!(
            "error-probe-{}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let promise = agent
            .call_idempotent_as_with_body(
                None,
                lane,
                cap,
                CONFIG_PROPOSE,
                propose_args(request),
                &request.envelope_bytes,
                &key,
            )
            .expect("queue");
        promise.value().expect_err("proposal is refused")
    }

    #[test]
    fn a_remote_call_without_identity_has_no_actor_and_no_receipt() {
        let (agent, _provider_id, _status, propose_cap, _rollback, lane, config) = live_agent();
        let request = propose("port = 8080\n", 0, "k1");
        let mut envelope =
            crate::wire::Envelope::request(9, CONFIG_PROPOSE, propose_args(&request));
        envelope.payload = request.envelope_bytes.clone();
        let error = agent
            .call_from_envelope(None, lane, &propose_cap, &envelope)
            .expect("queue")
            .value()
            .expect_err("no stable actor");
        assert_eq!(error.provider_code(), Some("live/no-actor"));
        assert_eq!(config.receipt_count(), 0);

        // The actor is resolved before the argument shape, so an anonymous
        // caller cannot probe shape validation order.
        let mut malformed = crate::wire::Envelope::request(
            10,
            CONFIG_PROPOSE,
            vec![Arg::Value(RpcValue::Map(BTreeMap::new()))],
        );
        malformed.payload = request.envelope_bytes.clone();
        let error = agent
            .call_from_envelope(None, lane, &propose_cap, &malformed)
            .expect("queue")
            .value()
            .expect_err("no stable actor before shape");
        assert_eq!(error.provider_code(), Some("live/no-actor"));
    }

    #[test]
    fn a_replay_and_a_no_op_are_independent_of_the_callers_budget() {
        let (agent, provider_id, _status_cap, propose_cap, _rollback, lane, _config) = live_agent();
        let first = kernel_propose(
            &agent,
            lane,
            &propose_cap,
            &propose("port = 8080\n", 0, "k1"),
        );
        let strict = agent
            .mint(
                provider_id,
                LIVE_CONFIG_OBJECT,
                CapAttrs::new(&[CONFIG_PROPOSE]).with_budget(crate::budget::Budget::strict()),
            )
            .expect("strict-budget cap");
        let reapplied = kernel_propose(&agent, lane, &strict, &propose("port = 8080\n", 1, "k2"));
        assert_eq!(reapplied.outcome, LiveOutcome::NoOp, "{reapplied:?}");
        assert_eq!(reapplied.result_hash_after, first.result_hash_after);
        let replay = kernel_propose(&agent, lane, &strict, &propose("port = 8080\n", 0, "k1"));
        assert_eq!(replay.receipt_hash, first.receipt_hash);
    }

    #[test]
    fn the_content_identity_is_pinned() {
        let config = LiveConfig::open(MemoryJournal::new()).expect("open");
        let receipt = config
            .propose(&actor(), &propose("port = 8080\n", 0, "k1"), &budget())
            .expect("apply");
        assert_eq!(
            receipt.result_hash_after.as_deref(),
            Some("sha256:98639a661534f9876fadabd8b7af84ff1e24d820bcf39cf07c27481d5f2bcbb5"),
            "the content identity must not drift with budget defaults or the caller's grant"
        );
    }

    #[test]
    fn a_replay_under_a_narrower_grant_is_documented_misuse() {
        let (agent, provider_id, _status_cap, propose_cap, _rollback, lane, _config) = live_agent();
        let source = format!("v = \"{}\"\n", "x".repeat(1536 * 1024));
        kernel_propose(&agent, lane, &propose_cap, &propose(&source, 0, "k1"));
        let strict = agent
            .mint(
                provider_id,
                LIVE_CONFIG_OBJECT,
                CapAttrs::new(&[CONFIG_PROPOSE]).with_budget(crate::budget::Budget {
                    max_calls: 1_000,
                    max_bytes: 8 << 20,
                    max_wall_ms: 5_000,
                    max_nodes: 100_000,
                    max_depth: 256,
                    max_array_len: 100_000,
                    max_value_size: 1 << 20,
                }),
            )
            .expect("strict cap");
        // Evaluation precedes the idempotency lookup; a replay that cannot
        // be evaluated under the present grant is misuse, not a replay.
        let error = kernel_propose_error(&agent, lane, &strict, &propose(&source, 0, "k1"));
        assert_eq!(error.provider_code(), Some("live/idempotency-misuse"));
    }

    #[test]
    fn a_sender_claim_is_recorded_but_never_becomes_the_actor() {
        let (agent, _provider_id, _status, propose_cap, _rollback, lane, _config) = live_agent();
        let mut request = propose("port = 8080\n", 0, "k1");
        request.envelope_bytes = envelope_with_sender("port = 8080\n", "victim");
        let receipt = kernel_propose(&agent, lane, &propose_cap, &request);
        assert_eq!(receipt.actor.stable, "local-actor");
        assert_eq!(receipt.actor.correlation.len(), 64);
        assert_eq!(receipt.sender_claim.as_deref(), Some("victim"));
    }

    #[test]
    fn an_oversized_sender_claim_is_refused_before_any_receipt() {
        let (agent, _provider_id, _status, propose_cap, _rollback, lane, config) = live_agent();
        let mut request = propose("port = 8080\n", 0, "k1");
        request.envelope_bytes =
            envelope_with_sender("port = 8080\n", &"x".repeat(MAX_SENDER_CLAIM_BYTES + 1));
        let error = kernel_propose_error(&agent, lane, &propose_cap, &request);
        assert_eq!(error.provider_code(), Some("live/shape"));
        assert_eq!(config.receipt_count(), 0);

        let mut invisible = propose("port = 8080\n", 0, "k2");
        invisible.envelope_bytes = envelope_with_sender("port = 8080\n", "x\u{2028}y");
        let error = kernel_propose_error(&agent, lane, &propose_cap, &invisible);
        assert_eq!(error.provider_code(), Some("live/shape"));
        assert_eq!(config.receipt_count(), 0);
    }

    struct CannedTransport {
        value: RpcValue,
        request: Option<crate::wire::Envelope>,
        queued: Option<crate::wire::Envelope>,
    }

    impl crate::transport::Transport for CannedTransport {
        fn name(&self) -> &'static str {
            "canned"
        }

        fn send(&mut self, envelope: &crate::wire::Envelope) -> crate::Result<()> {
            self.request = Some(envelope.clone());
            self.queued = Some(crate::wire::Envelope::response(
                envelope.request_id,
                self.value.clone(),
            ));
            Ok(())
        }

        fn recv(&mut self) -> crate::Result<Option<crate::wire::Envelope>> {
            Ok(self.queued.take())
        }
    }

    #[test]
    fn the_client_helpers_encode_and_decode_the_wire() {
        let (agent, _provider_id, status_cap, propose_cap, rollback_cap, lane, _config) =
            live_agent();
        let reported = kernel_status(&agent, lane, &status_cap);
        let mut transport = CannedTransport {
            value: status_value(&reported).expect("status value"),
            request: None,
            queued: None,
        };
        let decoded = config_status(&agent, lane, &status_cap, &mut transport).expect("status");
        assert_eq!(decoded, reported);
        let request = transport.request.expect("request captured");
        assert_eq!(request.method, CONFIG_STATUS);
        assert!(request.read_only);
        assert!(request.payload.is_empty());
        assert_eq!(request.caps.len(), 1);
        match request.args.as_slice() {
            [Arg::Value(RpcValue::Map(map))] => assert!(map.is_empty()),
            other => panic!("status args: {other:?}"),
        }

        let apply_request = propose("port = 8080\n", 0, "k1");
        let applied = kernel_propose(&agent, lane, &propose_cap, &apply_request);
        let mut transport = CannedTransport {
            value: receipt_value(&applied).expect("receipt value"),
            request: None,
            queued: None,
        };
        let decoded = propose_config(&agent, lane, &propose_cap, &apply_request, &mut transport)
            .expect("propose");
        assert_eq!(decoded, applied);
        let request = transport.request.expect("request captured");
        assert_eq!(request.method, CONFIG_PROPOSE);
        assert!(!request.read_only);
        assert_eq!(request.payload, apply_request.envelope_bytes);

        kernel_propose(
            &agent,
            lane,
            &propose_cap,
            &propose("port = 9090\n", 1, "k2"),
        );
        let rollback_request = rollback(2, None, "r1");
        let rolled = kernel_rollback(&agent, lane, &rollback_cap, &rollback_request);
        let mut transport = CannedTransport {
            value: receipt_value(&rolled).expect("receipt value"),
            request: None,
            queued: None,
        };
        let decoded = rollback_config(
            &agent,
            lane,
            &rollback_cap,
            &rollback_request,
            &mut transport,
        )
        .expect("rollback");
        assert_eq!(decoded, rolled);
        assert!(transport.request.expect("request").payload.is_empty());
    }

    #[test]
    fn a_tcp_loopback_round_trip_proposes_statuses_and_rolls_back() {
        use crate::transport::{TcpTransport, Transport};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let (descriptor_tx, descriptor_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let config = std::sync::Arc::new(LiveConfig::open(MemoryJournal::new()).expect("open"));
            let provider = LiveConfigProvider::new(config.clone(), "local-actor");
            let agent = Agent::with_secret([11u8; 32]);
            let provider_id = agent.register(Box::new(provider)).expect("register");
            let status_cap = agent
                .mint(
                    provider_id,
                    LIVE_CONFIG_OBJECT,
                    CapAttrs::new(&[CONFIG_STATUS]).read_only(),
                )
                .expect("status cap");
            let propose_cap = agent
                .mint(
                    provider_id,
                    LIVE_CONFIG_OBJECT,
                    CapAttrs::new(&[CONFIG_PROPOSE]),
                )
                .expect("propose cap");
            let rollback_cap = agent
                .mint(
                    provider_id,
                    LIVE_CONFIG_OBJECT,
                    CapAttrs::new(&[CONFIG_ROLLBACK]),
                )
                .expect("rollback cap");
            let lane = agent
                .create_lane("live", crate::budget::Budget::default())
                .expect("lane");
            descriptor_tx
                .send((
                    agent
                        .descriptor_for(&status_cap, CONFIG_STATUS)
                        .expect("status descriptor"),
                    agent
                        .descriptor_for(&propose_cap, CONFIG_PROPOSE)
                        .expect("propose descriptor"),
                    agent
                        .descriptor_for(&rollback_cap, CONFIG_ROLLBACK)
                        .expect("rollback descriptor"),
                ))
                .expect("send descriptor");
            let (stream, _) = listener.accept().expect("accept");
            let mut transport = TcpTransport::new(stream).expect("transport");
            for _ in 0..6 {
                let Some(envelope) = transport.recv().expect("recv") else {
                    break;
                };
                let reply = match envelope.method.as_str() {
                    CONFIG_STATUS => {
                        let promise = agent
                            .call(lane, &status_cap, CONFIG_STATUS, envelope.args.clone())
                            .expect("queue status");
                        respond(promise, envelope.request_id)
                    }
                    CONFIG_PROPOSE => {
                        let key = format!("tcp-{}", envelope.request_id);
                        let promise = agent
                            .call_idempotent_as_with_body(
                                None,
                                lane,
                                &propose_cap,
                                CONFIG_PROPOSE,
                                envelope.args.clone(),
                                &envelope.payload,
                                &key,
                            )
                            .expect("queue propose");
                        respond(promise, envelope.request_id)
                    }
                    CONFIG_ROLLBACK => {
                        let promise = agent
                            .call(lane, &rollback_cap, CONFIG_ROLLBACK, envelope.args.clone())
                            .expect("queue rollback");
                        respond(promise, envelope.request_id)
                    }
                    other => crate::wire::Envelope::error(
                        envelope.request_id,
                        &Error::MethodNotGranted {
                            method: other.to_string(),
                        },
                    ),
                };
                transport.send(&reply).expect("send reply");
            }
            config
        });

        let (status_descriptor, propose_descriptor, rollback_descriptor) =
            descriptor_rx.recv().expect("descriptor");
        let mut transport = TcpTransport::connect(&address).expect("connect");
        let status = parse_status_value(&tcp_call(
            &mut transport,
            &status_descriptor,
            CONFIG_STATUS,
            1,
            status_args(),
            Vec::new(),
            true,
        ))
        .expect("status");
        assert_eq!(status.generation, 0);

        let first = parse_receipt_value(&tcp_call(
            &mut transport,
            &propose_descriptor,
            CONFIG_PROPOSE,
            2,
            propose_args(&propose("port = 8080\n", 0, "k1")),
            propose("port = 8080\n", 0, "k1").envelope_bytes,
            false,
        ))
        .expect("first");
        assert_eq!(first.outcome, LiveOutcome::Applied);

        let status = parse_status_value(&tcp_call(
            &mut transport,
            &status_descriptor,
            CONFIG_STATUS,
            3,
            status_args(),
            Vec::new(),
            true,
        ))
        .expect("status");
        assert_eq!(status.generation, 1);

        let second = parse_receipt_value(&tcp_call(
            &mut transport,
            &propose_descriptor,
            CONFIG_PROPOSE,
            4,
            propose_args(&propose("port = 9090\n", 1, "k2")),
            propose("port = 9090\n", 1, "k2").envelope_bytes,
            false,
        ))
        .expect("second");
        assert_eq!(second.generation_after, 2);

        let rolled = parse_receipt_value(&tcp_call(
            &mut transport,
            &rollback_descriptor,
            CONFIG_ROLLBACK,
            5,
            rollback_args(&rollback(2, None, "r1")),
            Vec::new(),
            false,
        ))
        .expect("rollback");
        assert_eq!(rolled.outcome, LiveOutcome::RolledBack);
        assert_eq!(rolled.generation_after, 3);

        let replay = parse_receipt_value(&tcp_call(
            &mut transport,
            &propose_descriptor,
            CONFIG_PROPOSE,
            6,
            propose_args(&propose("port = 8080\n", 0, "k1")),
            propose("port = 8080\n", 0, "k1").envelope_bytes,
            false,
        ))
        .expect("replay");
        assert_eq!(replay.receipt_hash, first.receipt_hash);
        drop(transport);

        let config = server.join().expect("server thread");
        assert_eq!(config.status().generation, 3);
        verify_chain(config.journal().records()).expect("chain verifies");
    }

    fn respond(promise: crate::PromiseHandle, request_id: u64) -> crate::wire::Envelope {
        match promise.value() {
            Ok(value) => crate::wire::Envelope::response(request_id, value),
            Err(error) => crate::wire::Envelope::error(request_id, &error),
        }
    }

    fn tcp_call(
        transport: &mut crate::transport::TcpTransport,
        descriptor: &crate::wire::CapDescriptor,
        method: &str,
        request_id: u64,
        args: Vec<Arg>,
        payload: Vec<u8>,
        read_only: bool,
    ) -> RpcValue {
        use crate::transport::Transport;
        let mut request = crate::wire::Envelope::request(request_id, method, args);
        request.payload = payload;
        request.caps = vec![descriptor.clone()];
        request.read_only = read_only;
        transport.send(&request).expect("send");
        let response = loop {
            match transport.recv().expect("recv") {
                Some(response) if response.answers(request_id) => break response,
                Some(_) => continue,
                None => panic!("connection closed"),
            }
        };
        assert_eq!(response.kind, crate::wire::Kind::Response, "{response:?}");
        match response.args.as_slice() {
            [Arg::Value(value)] => value.clone(),
            other => panic!("response args: {other:?}"),
        }
    }
}
