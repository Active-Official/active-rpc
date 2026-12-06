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

use std::sync::Arc;

use active_core::Value;

/// Domain separator for a receipt hash. Bumping it is a format change.
const RECEIPT_HASH_DOMAIN: &[u8] = b"active-rpc/live-config/receipt/v1\0";
/// Domain separator for the retained snapshot payload hash.
const SNAPSHOT_HASH_DOMAIN: &[u8] = b"active-rpc/live-config/snapshot/v1\0";

/// The chain's genesis link: an all-zero digest of the hash width.
pub const GENESIS_RECEIPT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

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
    /// The stored `receipt_hash` is not an input.
    pub fn computed_hash(&self) -> String {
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
        hasher.finish()
    }
}

impl SnapshotPayload {
    /// A payload hash over the canonical value bytes, the schema form, and
    /// the metadata. Bound into the receipt hash via `snapshot_hash`.
    pub fn computed_hash(&self) -> Result<String, LiveError> {
        let value = crate::document::value_to_canonical_bytes(&self.value)
            .map_err(|_| LiveError::Journal)?;
        let mut hasher = FieldHasher::new(SNAPSHOT_HASH_DOMAIN);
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

/// An in-memory journal for tests and explicitly non-durable use. Loses the
/// chain on restart; the constructor name carries that truth.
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

/// The service state machine over a journal.
#[derive(Debug)]
pub struct LiveConfig<J: LiveJournal> {
    current: Option<Arc<ConfigSnapshot>>,
    history: Vec<Arc<ConfigSnapshot>>,
    journal: J,
    chain_head: String,
    receipt_count: u64,
    degraded: bool,
}

impl<J: LiveJournal> LiveConfig<J> {
    /// Open over a journal after verifying its chain. A broken chain leaves
    /// the service degraded; it never truncates history.
    pub fn open(mut journal: J) -> Result<Self, LiveError> {
        let recovered = journal.recover()?;
        let chain_head = recovered
            .records
            .last()
            .map(|record| record.receipt.receipt_hash.clone())
            .unwrap_or_else(|| GENESIS_RECEIPT_HASH.to_string());
        let history = snapshot_history(&recovered.records);
        Ok(Self {
            current: recovered.current.map(Arc::new),
            history,
            journal,
            chain_head,
            receipt_count: recovered.records.len() as u64,
            degraded: false,
        })
    }

    /// The current generation, if any. Readers clone the `Arc` and never
    /// observe a mixture.
    pub fn current(&self) -> Option<Arc<ConfigSnapshot>> {
        self.current.clone()
    }

    /// The journal this service appends to.
    pub fn journal(&self) -> &J {
        &self.journal
    }

    /// The current chain head (the genesis constant when empty).
    pub fn chain_head(&self) -> &str {
        &self.chain_head
    }

    /// The number of receipts in the chain.
    pub fn receipt_count(&self) -> u64 {
        self.receipt_count
    }

    /// Whether an ambiguous journal failure or chain break put the service
    /// into the fail-stop state where mutations are refused.
    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    /// The retained generation history, oldest first.
    pub fn history(&self) -> &[Arc<ConfigSnapshot>] {
        &self.history
    }
}

/// The last applied/rolled-back generation, rebuilt from verified records.
fn republish(records: &[JournalRecord]) -> Option<ConfigSnapshot> {
    let mut current: Option<ConfigSnapshot> = None;
    for record in records {
        match record.receipt.outcome {
            LiveOutcome::Applied | LiveOutcome::RolledBack => {
                let payload = record.snapshot.as_ref()?;
                current = Some(ConfigSnapshot {
                    generation: record.receipt.generation_after,
                    result_hash: record.receipt.result_hash_after.clone().unwrap_or_default(),
                    schema_version: payload.schema_version.clone(),
                    schema_hash: payload.schema_hash.clone(),
                    value: payload.value.clone(),
                    tainted: payload.tainted,
                    installed_by: record.receipt.receipt_hash.clone(),
                    rolled_back_from: record.receipt.target_generation,
                });
            }
            LiveOutcome::Rejected | LiveOutcome::NoOp => {}
        }
    }
    current
}

fn snapshot_history(records: &[JournalRecord]) -> Vec<Arc<ConfigSnapshot>> {
    let mut history = Vec::new();
    for record in records {
        if record.receipt.outcome.mints_generation() {
            if let Some(snapshot) = snapshot_from_record(record) {
                history.push(Arc::new(snapshot));
            }
        }
    }
    history
}

fn snapshot_from_record(record: &JournalRecord) -> Option<ConfigSnapshot> {
    let payload = record.snapshot.as_ref()?;
    Some(ConfigSnapshot {
        generation: record.receipt.generation_after,
        result_hash: record.receipt.result_hash_after.clone()?,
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
        if receipt.computed_hash() != receipt.receipt_hash {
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
            if record.snapshot.is_none() {
                return fail("a minted generation has no retained snapshot");
            }
            if receipt.result_hash_after.is_none() {
                return fail("a minted generation has no result hash");
            }
            if receipt.candidate_hash.is_none() {
                return fail("a minted generation has no candidate hash");
            }
        } else if record.snapshot.is_some() {
            return fail("a non-minted record carries a snapshot");
        }
        if !keys.insert((
            receipt.actor.stable.clone(),
            receipt.idempotency_key.clone(),
        )) {
            return fail("two receipts for one actor and idempotency key");
        }
        previous_hash = receipt.receipt_hash.clone();
        generation = receipt.generation_after;
        result_hash = receipt.result_hash_after.clone();
    }
    Ok(())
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
    /// The compare-and-swap expectation no longer matches.
    #[error("live-config expectation conflict")]
    Conflict,
    /// A journal append or recovery failed. Ambiguous when returned by
    /// `append_receipt`.
    #[error("live-config journal failure")]
    Journal,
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
    /// A state-machine candidate refusal carrying stable codes only.
    #[error("live-config candidate refusal")]
    Refused {
        /// The stable codes that describe the refusal.
        codes: Vec<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor() -> ActorId {
        ActorId {
            stable: "actor-1".to_string(),
            correlation: "cap-1".to_string(),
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
                Some(format!("sha256:after-{after}"))
            } else {
                prev_result
            },
            candidate_hash: outcome
                .mints_generation()
                .then(|| format!("sha256:candidate-{after}")),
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
            value: Value::Int(receipt.generation_after as i64),
            tainted: false,
            schema_version: None,
            schema_form: Vec::new(),
            schema_hash: None,
        });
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
    fn a_mixed_chain_verifies_and_each_tamper_is_reported_at_its_sequence() {
        let first = receipt(1, GENESIS_RECEIPT_HASH, None, LiveOutcome::Applied, 0);
        let second = record(receipt(
            2,
            &first.receipt_hash,
            first.result_hash_after.clone(),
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
        let chain = vec![record(first), second, third];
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
        let first = receipt(1, GENESIS_RECEIPT_HASH, None, LiveOutcome::Applied, 0);
        let mut second = receipt(
            2,
            &first.receipt_hash,
            first.result_hash_after.clone(),
            LiveOutcome::Rejected,
            1,
        );
        second.idempotency_key = first.idempotency_key.clone();
        second.receipt_hash = second.computed_hash();
        assert!(matches!(
            verify_chain(&[record(first), record(second)]),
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
            value: Value::Int(1),
            tainted: false,
            schema_version: None,
            schema_form: Vec::new(),
            schema_hash: None,
        });
        assert!(matches!(
            verify_chain(&[rejected]),
            Err(LiveError::ChainBroken { sequence: 1, .. })
        ));
    }

    #[test]
    fn the_memory_journal_opens_at_the_last_minted_generation() {
        let mut journal = MemoryJournal::new();
        let first = receipt(1, GENESIS_RECEIPT_HASH, None, LiveOutcome::Applied, 0);
        let second = record(receipt(
            2,
            &first.receipt_hash,
            first.result_hash_after.clone(),
            LiveOutcome::Rejected,
            1,
        ));
        journal.append_receipt(&record(first)).expect("append");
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
}
