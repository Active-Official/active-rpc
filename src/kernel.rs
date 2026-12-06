//! The kernel: one agent's capability table, promise graph, lanes, channels and
//! dispatch loop.
//!
//! The kernel is a deterministic state machine. Nothing here does I/O, timing or
//! threading: providers are ordinary objects, the clock is a counter, and the
//! dispatch loop is driven by [`Agent::run`]. That makes capability semantics,
//! attenuation and pipelining observable and reproducible in tests — and it
//! means a transport is a thin adapter over the same machine (ADR-0002 in this
//! crate).
//!
//! # Dispatch and round-trips
//!
//! A *batch* is every queued job for one provider, ordered so that a job whose
//! promise dependencies are produced in the same batch runs after its producer.
//! One batch is one provider round-trip. A client that waits for each result and
//! then issues the next call produces one batch per call; a client that passes
//! promises as arguments produces one batch for the whole chain. That difference
//! is what the pipelining tests measure.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use crate::budget::{Budget, BudgetMeter, Stuck};
use crate::cap::{
    CapAttrs, CapControl, CapHandle, CapId, CapPersistence, CapRecord, ProviderId, ToolPolicy,
};
use crate::channel::{Channel, ChannelId, Direction, Message};
use crate::error::{Error, Result};
use crate::identity::{AdmittedIdentity, PeerIdentity, FINGERPRINT_LEN};
use crate::lane::{Lane, LaneId};
use crate::promise::{PromiseId, PromiseRecord, PromiseState};
use crate::value::{Arg, Call, Response, Value};

/// Global ceiling on lanes in one kernel.
///
/// Lane creation is a local operation, but a caller that can create lanes
/// without bound can exhaust memory. The ceiling is high enough for any real
/// agent and finite, so a hostile or buggy caller fails closed.
pub const MAX_LANES: usize = 4_096;

/// Global ceiling on providers registered in one kernel.
///
/// A provider is a registry entry (a boxed adapter plus its captured surface
/// in `facts`), so an unbounded registry is an unbounded allocation a peer
/// could drive by registering providers. The value matches [`MAX_LANES`] and
/// [`MAX_CHANNELS`]: the other per-kernel registries of the same weight, and
/// far above any real deployment (tens of providers). Past the ceiling a new
/// registration is refused with `BudgetExceeded("providers")` (RPC-51) instead
/// of growing the registry without bound.
pub const MAX_PROVIDERS: usize = 4_096;

/// Global ceiling on live capabilities in one kernel.
///
/// A capability is a registry entry, so an unbounded registry is an
/// unbounded allocation a peer could drive by asking for attenuations.
pub const MAX_CAPS: usize = 65_536;

/// Ceiling on tombstoned durable record ids.
///
/// A tombstone is authority metadata that must never be evicted (eviction is
/// fail-open), so the set is bounded instead: past this point a new durable
/// capability is refused rather than letting an operator lose a kill switch.
pub const MAX_TOMBSTONES: usize = 65_536;

/// Ceiling on the record ids one kernel remembers as exported or restored.
///
/// The two sets exist so one credential cannot be exported or restored twice;
/// without a ceiling a kernel that keeps exporting would remember a 32-byte id
/// per export forever, because the capability itself can be dropped. Past the
/// ceiling a new export or restore is refused (fail-closed) rather than growing
/// the set without bound.
pub const MAX_RECORD_IDS: usize = 65_536;

/// Deepest capability chain attenuation may build.
///
/// Each link copies its ancestors, so the memory of a chain grows with the
/// square of its length; a chain is also the unit revocation walks.
pub const MAX_LINEAGE_DEPTH: usize = 64;

/// Largest idempotency key a caller may present.
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 256;

/// Most live idempotency claims one kernel keeps.
///
/// The ceiling is fail-closed (RPC-06): a new key past this count is refused
/// with `BudgetExceeded("idempotency")` instead of evicting a live claim —
/// eviction silently re-executed the mutating call a replayed key named.
/// Claims whose promise can no longer answer a replay (rejected, cancelled,
/// or gone) are dead weight, not live claims: they are reclaimed when a new
/// key arrives at the ceiling, so ordinary failures can never brick
/// idempotent calls for the life of the kernel.
pub const MAX_IDEMPOTENCY: usize = 1024;

/// Aggregate stored message-record bytes every channel in one kernel may hold.
///
/// The per-channel ceiling alone is not a memory bound: 4 096 channels of 64 MiB
/// is 256 GiB. This counter is what a sender actually pays for.
pub const MAX_QUEUED_CHANNEL_BYTES: u64 = 256 << 20;

/// Largest lane or channel name accepted, in bytes.
pub const MAX_OBJECT_NAME_BYTES: usize = 128;

/// Channels one lane may subscribe to.
pub const MAX_CHANNELS_PER_LANE: usize = 1_024;

/// Global ceiling on channels in one kernel.
pub const MAX_CHANNELS: usize = 4_096;

/// Most capabilities one channel message may carry.
///
/// A message is a bounded transfer, not a sweep of the registry: the duplicate
/// check was a linear scan per capability, so 65 536 handles meant ~2×10⁹
/// comparisons on the dispatch thread before any budget was charged.
pub const MAX_CAPS_PER_MESSAGE: usize = 1_024;

/// Global ceiling on live promise and job records in one kernel.
///
/// The ceiling covers a kernel that keeps issuing calls on long-lived lanes and
/// is a backpressure valve, not a lifetime quota: after each dispatched batch
/// the kernel trims settled promise records to [`MAX_SETTLED_PROMISES`] and
/// [`MAX_SETTLED_BYTES`] (R2-R02-01), and completed jobs are removed
/// immediately. Only live records count against it: see the check in
/// `call_inner_payload`.
pub const MAX_PROMISES: usize = 100_000;

/// Target number of settled promise records retained after a batch or a drain.
///
/// Retention is handle-pinned: a record with a live [`PromiseHandle`] is never
/// evicted, so a caller that holds handles for a large batch can read every
/// result. Only records with no live handle are candidates; pending records are
/// never evicted.
pub const MAX_SETTLED_PROMISES: usize = 1_024;

/// Target bytes of settled values retained per kernel after a batch or a drain.
///
/// Values can be large; this bounds the payload memory an *unreferenced*
/// completed call chain pins. Handle-pinned records are exempt because the
/// caller can still read them.
pub const MAX_SETTLED_BYTES: usize = 64 << 20;

/// Ceiling on the retained event log.
///
/// The log is diagnostic, not a durable audit trail. Keeping it finite means a
/// peer that issues calls forever cannot grow kernel memory without bound; the
/// oldest events are dropped first and [`Metrics`] keeps the totals.
pub const MAX_EVENTS: usize = 16_384;

/// A provider of capabilities: a module, a tool, a peer.
///
/// # Introduction rule
///
/// `name` and every entry of `methods` must be 1..=1024 bytes and free of
/// control, invisible and reordering characters: [`Agent::intro`] carries them
/// in a module. A provider whose name or methods the module cannot carry makes
/// that provider *undescribable*: [`Agent::intro`] omits it and tapes
/// `intro.skipped` once, and every other provider still crosses (R-17 rounds 8
/// and 10). The kernel cannot refuse it at [`Agent::register`], so an adapter
/// with an invalid name is a defect in that adapter (R-17 round 7, F-5).
///
/// The kernel captures a provider's surface — its name, the methods it answers
/// and which of those mutate — once, at [`Agent::register`], with no kernel
/// borrow held. These three methods are never called again on the dispatch,
/// export, restore or introspection paths. A provider that consults the agent
/// while it describes itself therefore cannot panic the kernel with a
/// re-borrow, and the advertised surface cannot disagree with the surface
/// dispatch enforces (R-17 round 3, M-1 and M-2). A provider whose surface
/// changes after registration must be registered again.
pub trait Provider {
    /// Stable adapter name. Captured once, at registration.
    fn name(&self) -> &'static str;
    /// Methods this provider answers.
    ///
    /// Captured once, at registration: this set is the surface dispatch,
    /// [`Agent::export_capability`], [`Agent::restore_capability`] and
    /// [`Agent::intro`] read afterwards, so the list must be final here.
    fn methods(&self) -> Vec<String>;
    /// Whether this provider answers `method`, for adapters that query a
    /// provider directly.
    ///
    /// The kernel reads the surface captured at registration instead of calling
    /// this on a hot path, so an override can answer more cheaply but cannot
    /// widen what dispatch admits.
    fn has_method(&self, method: &str) -> bool {
        self.methods().iter().any(|name| name == method)
    }
    /// Whether `method` mutates provider state (refused on read-only caps).
    ///
    /// Captured once, at registration, for every method in [`Self::methods`],
    /// so this must be a pure function of the method: the kernel never asks
    /// again, and a provider whose answer depends on runtime state keeps the
    /// answer it gave at registration (R-17 round 4, residual R-1).
    fn mutating(&self, method: &str) -> bool;
    /// Invoke a method on `object`.
    ///
    /// The kernel cannot preempt a running provider: `invoke` runs
    /// synchronously on the dispatch thread, so a slow provider stalls
    /// dispatch for the full duration of the call -- no other job in the
    /// batch runs until it returns. The wall ceiling
    /// (`call.budget.max_wall_ms`) is therefore enforced by refusing the
    /// result after the provider returns, and only when the agent opted
    /// into the wall clock (`Agent::use_wall_clock`, ADR-0022): in the
    /// default deterministic mode the ceiling is not enforced in dispatch
    /// at all (R2-BUDGET-01). A provider that can run long should
    /// self-enforce its wall budget instead of relying on the backstop --
    /// a provider-layer monotonic-clock check exactly as `domain.rs` does
    /// (`check_wall_budget`), which is the ADR-0022-blessed place to read
    /// a clock -- and answer `Error::BudgetExceeded("wall")` promptly, so
    /// the caller is refused without waiting out the whole call. That
    /// answer is only safe *before* the provider has applied its effect:
    /// a mutating method that may already have applied its effect must
    /// instead answer `Error::Provider` with code
    /// `provider/reply-withheld` (round 31), so the receipt says the
    /// write was admitted and an idempotent retry does not run the
    /// mutation a second time. Answering `BudgetExceeded("wall")` after
    /// the effect landed would seal a `Refused` receipt on a write that
    /// already happened, and the retry would execute it twice
    /// (R2-BUDGET-01 review finding 1).
    fn invoke(&mut self, object: u64, call: &Call) -> Result<Response>;
    /// Invoke a method and report the bytes the provider moved on the wire
    /// but did not return (R2-R08B-09 review rework 1, F1/F2).
    ///
    /// `invoke` returns `Result<Response>`, so an error has no channel for
    /// the count the adapter already measured: a refused call discarded its
    /// dropped bytes, and the meter was bypassable at will by making the
    /// call fail. This method returns the count alongside the outcome, on
    /// every exit -- a provider error, a shape or redaction refusal, a wall
    /// or depth refusal, or a success. Dispatch charges it before the value
    /// gates, so a refusal never discards it.
    ///
    /// The count is the bytes the provider moved but did not return:
    /// skipped MCP notification frames, the MCP answer line's bytes beyond
    /// the returned value, HTTP response headers (and a body already read
    /// when the answer is then refused). The request itself is not dropped:
    /// it was charged at queue time. A provider that returns plain `Value`
    /// reports zero.
    ///
    /// The default calls `invoke` and reads the count the `Response`
    /// carries (`Response::Counted`, zero otherwise): a provider that does
    /// not override this method can only report dropped bytes on a success,
    /// because a refusal has no `Response`. An adapter that moves bytes it
    /// may have to refuse must override this method and report the count
    /// from its own locals on every exit, including the `Counted` payload
    /// it returns on success, so the two channels never disagree.
    fn invoke_measured(&mut self, object: u64, call: &Call) -> (Result<Response>, u64) {
        let result = self.invoke(object, call);
        let dropped = match &result {
            Ok(response) => response.dropped_bytes(),
            Err(_) => 0,
        };
        (result, dropped)
    }
    /// Called when the last capability referencing `object` is dropped.
    ///
    /// Once per object, not once per capability: this is the signal a provider
    /// uses to reclaim per-object state, so it must not fire while a sibling
    /// capability on the same object can still call. Delivery happens with no
    /// kernel borrow held (see `Agent::flush_drops`).
    fn on_drop(&mut self, _object: u64, _cap: CapId) {}

    /// Drain provider-side drop notifications recorded by [`Provider::on_drop`].
    ///
    /// The kernel owns providers, so tests and operators read the notifications
    /// through [`Agent::take_drops`].
    fn take_drop_notifications(&mut self) -> Vec<(u64, CapId)> {
        Vec::new()
    }

    /// The content address of the module at `object`, when this provider serves
    /// modules (R2-BND-03).
    ///
    /// The default is [`ModuleIdentity::NotAModuleProvider`]: most providers do
    /// not serve modules, and the kernel must record that the hash check is
    /// skipped for them rather than assume it. A module provider overrides this
    /// to return the domain `content_hash` value for the slot. The method runs
    /// with no kernel borrow held (the kernel checks the provider out first, as
    /// dispatch does), so it may read and fill the provider's own caches but
    /// must not call back into the agent.
    fn module_content_hash(&mut self, _object: u64) -> Result<ModuleIdentity> {
        Ok(ModuleIdentity::NotAModuleProvider)
    }

    /// The tool policy a minted capability over this provider carries unless
    /// the minter supplies one (RPC-41).
    ///
    /// The default is `None`: most providers carry no tool-level gate, and
    /// mint leaves their capabilities exactly as minted. A tool provider
    /// overrides this to return the policy its own `policy()` method builds
    /// -- the method allowlist and the per-call argument ceiling the adapter
    /// enforces -- so `Agent::mint` attaches it when the minter did not
    /// supply one. Without the attach, the kernel's tool-policy gate
    /// (`rpc/tool-policy`) never ran for such a capability: only the method
    /// set and the budget applied, and an oversized tool argument sailed
    /// through. The attach is a default, not a ceiling: an explicit policy
    /// the minter supplies wins, and attenuation may only narrow what the
    /// parent carries. Captured once, at registration, like `methods` and
    /// `mutating`.
    fn tool_policy(&self) -> Option<ToolPolicy> {
        None
    }
}

/// What a provider can say about the module at an object (R2-BND-03).
///
/// The three cases are distinct on purpose: the restore path must refuse a
/// module provider that holds no module at the object, refuse a record that
/// seals a module hash when the named provider serves no modules, and
/// record explicitly — never implicitly — when the hash check is skipped
/// because the provider cannot carry modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleIdentity {
    /// This provider does not serve modules: it has no content address to
    /// bind a record to.
    NotAModuleProvider,
    /// This provider serves modules, but no module lives at the object.
    NoSuchObject,
    /// This provider serves modules, and the module at the object has this
    /// content address — the domain `content_hash` value: the redacted
    /// projection's hash for a secret-bearing module, the raw canonical hash
    /// otherwise. Never the raw hash of a secret image, or the address itself
    /// would be an offline equality oracle over the secret.
    Hash([u8; 32]),
}

/// Observable kernel events. Tests and operators assert on these.
///
/// `#[non_exhaustive]`: the enum grows as the kernel gains observable work (this
/// is how `ReceiptsDropped` arrived), and a downstream crate should match with a
/// wildcard arm rather than break on a minor release.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// A capability was minted.
    CapMinted {
        /// New capability.
        cap: CapId,
        /// Owning provider.
        provider: ProviderId,
    },
    /// A capability handle gained a reference.
    CapRetained(CapId),
    /// A capability handle dropped a reference.
    CapReleased(CapId),
    /// The last reference to a capability went away; the provider was notified.
    CapDropped(CapId),
    /// A capability was revoked.
    CapRevoked(CapId),
    /// Provider code panicked; the kernel recovered and the panic continues.
    ProviderPanicked {
        /// Provider whose callback unwound.
        provider: ProviderId,
        /// Which callback: `invoke` or `on_drop`.
        phase: String,
    },
    /// A provider's captured surface cannot go into an introduction module
    /// (a name or a method the module cannot carry, or too many methods), so
    /// `intro` leaves it out instead of failing for the whole kernel
    /// (R-17 round 8, #4).
    IntroSkipped {
        /// Provider left out of the description.
        provider: ProviderId,
        /// Why the surface cannot be described.
        reason: String,
    },
    /// A capability's lifetime elapsed; it is refused exactly like a revocation.
    CapExpired(CapId),
    /// A capability was exported as a sealed, durable record.
    CapExported(CapId),
    /// A sealed durable record was restored as a live capability.
    CapRestored(CapId),
    /// A sealed durable record was restored under the previous seal key.
    ///
    /// The record verified against the key [`Agent::rotate_record_seal_key`]
    /// replaced, not the current one: the deployment is still migrating that
    /// population. The operator retires the previous key with
    /// [`Agent::retire_previous_record_seal_key`] once this event stops
    /// appearing (R2-PERSIST-05).
    CapRestoredUnderPreviousSealKey(CapId),
    /// The record seal key was rotated: the replaced key stays an accepted
    /// verifier until the operator retires it (R2-PERSIST-05 rework).
    ///
    /// A transition, not a capability event: it carries no capability id,
    /// no key material, and no key fingerprint — only the fact that the
    /// window opened. The operator reads it beside
    /// [`Event::CapRestoredUnderPreviousSealKey`] to know which key a
    /// migration drain belongs to.
    RecordSealKeyRotated,
    /// A record seal key stopped being accepted: the previous key was
    /// retired, or [`Agent::set_record_seal_key`] replaced the current
    /// key (R2-PERSIST-05 rework 3, #5).
    ///
    /// A transition, like `RecordSealKeyRotated`: no capability id, no key
    /// material, no key fingerprint. Emitted when a window closes — by
    /// [`Agent::retire_previous_record_seal_key`], by a `set` that closes
    /// a window with a different key, or by a `set` that replaces the
    /// current key with no window open — and never for a reinstatement:
    /// when `set` makes the previous key current again, that is
    /// [`Event::RecordSealKeyReinstated`], not a retirement, because
    /// those bytes stay accepted. Retiring with no window open is a no-op
    /// and emits nothing. The event carries no fingerprint, so one event
    /// covers both keys when a `set` displaces two at once.
    RecordSealKeyRetired,
    /// The previous record seal key was reinstated as the current key:
    /// [`Agent::set_record_seal_key`] was given the previous key's bytes
    /// while a window was open, so the window closed and the old current
    /// key stopped being accepted, but the "retired" bytes did not
    /// (R2-PERSIST-05 rework 3, #5).
    ///
    /// A transition, like `RecordSealKeyRetired`: no capability id, no key
    /// material, no key fingerprint — only the fact that the window closed
    /// by reinstatement, so an auditor reading "retired" never mistakes
    /// these bytes for dead.
    RecordSealKeyReinstated,
    /// A capability bound to one peer was rebound to its rotated successor.
    CapRebound {
        /// Capability whose binding moved.
        cap: CapId,
        /// Fingerprint it was bound to before the rotation.
        from: [u8; FINGERPRINT_LEN],
        /// Fingerprint it is bound to now.
        to: [u8; FINGERPRINT_LEN],
    },
    /// A rotation carried the peer's own work to the successor certificate.
    ///
    /// The binding event alone cannot distinguish a rotation that moved answers
    /// from one that moved none, and a peer's promise or idempotency claim
    /// changing owner is exactly what an auditor needs to see
    /// (R-11 round 12, F5). Counts are `0` for a rotation that carried nothing.
    RotationCarried {
        /// Capability whose rotation carried the work (the one being rotated).
        cap: CapId,
        /// Queued jobs whose recorded caller moved.
        jobs: u64,
        /// Pending promise records whose owner moved.
        promises: u64,
        /// Cached idempotency claims that moved.
        claims: u64,
    },
    /// The last live handle of an *exported* durable capability was dropped.
    ///
    /// The sealed record can still be restored while the key that sealed
    /// it is accepted; a deployment that treats a dropped handle as a dead
    /// credential must tombstone it (STATUS.md, residual). The event exists
    /// so the window is observable (audit AR-03). When the sealing key is
    /// no longer accepted, the drop reports [`Event::CapRecordStranded`]
    /// instead (R2-PERSIST-05 rework 2, F6). When the record is expired,
    /// or under a tombstoned sealed ancestor, the drop reports neither
    /// event (rework 3, #4): the record is dead, not stranded.
    CapRecordOrphaned(CapId),
    /// The last live handle of an *exported* durable capability was dropped,
    /// but the record cannot restore on this kernel while the key that
    /// sealed it stays unaccepted (retired, or replaced by
    /// [`Agent::set_record_seal_key`]).
    ///
    /// The pin is kept — a rotate-back to the old key bytes, or a `set` of
    /// them, can make the record restorable again — so the provider must
    /// not reclaim the object yet, and the record is not an orphan: the
    /// orphan event's "still restorable" claim would be false for it
    /// (R2-PERSIST-05 rework 2, F6).
    CapRecordStranded(CapId),
    /// A capability was introduced to an authenticated peer and bound to it.
    CapIntroduced {
        /// Introduced capability.
        cap: CapId,
        /// Peer fingerprint the capability is now bound to.
        fingerprint: [u8; FINGERPRINT_LEN],
    },
    /// A lane was created.
    LaneCreated(LaneId),
    /// A lane was destroyed, with the number of queued jobs it dropped.
    LaneDestroyed {
        /// Lane that was removed.
        lane: LaneId,
        /// Queued jobs failed with it.
        jobs: u64,
    },
    /// A channel was created.
    ChannelCreated(ChannelId),
    /// A lane subscribed to a channel.
    ChannelSubscribed {
        /// Subscribing lane.
        lane: LaneId,
        /// Channel it may now receive from.
        channel: ChannelId,
    },
    /// A lane released its subscription to a channel.
    ChannelUnsubscribed {
        /// Lane that withdrew.
        lane: LaneId,
        /// Channel it no longer receives from.
        channel: ChannelId,
    },
    /// A channel was closed to further sends.
    ChannelClosed(ChannelId),
    /// A channel was destroyed, with the number of messages it still held.
    ChannelDestroyed {
        /// Channel that was removed.
        channel: ChannelId,
        /// Messages dropped with it.
        dropped: u64,
    },
    /// A call was queued.
    CallQueued {
        /// Job id.
        job: u64,
        /// Issuing lane.
        lane: LaneId,
        /// Target capability.
        cap: CapId,
        /// Method name, truncated to `MAX_METHOD_EVENT_BYTES`.
        ///
        /// The decision trace needs the method: no other record names what a
        /// queued call asked for, so a replay package that carried only the
        /// capability could be edited from one granted method to another and
        /// still compare equal.
        method: String,
        /// Argument bytes the call was charged for.
        args_bytes: u64,
        /// Caller of the queued call, when the call arrived from an
        /// authenticated peer: the first 128 bits of the presented
        /// fingerprint (RPC-56). `None` for a local call and for an anonymous
        /// peer, so an absent caller is absence, never a zero fingerprint.
        /// The receipt for this job seals the same prefix, and the trace
        /// carries it as `call.queued:<method>:<bytes>:caller=<hex>`.
        caller: Option<[u8; crate::identity::FINGERPRINT_PREFIX_LEN]>,
    },
    /// A batch of jobs was dispatched to a provider (one round-trip).
    BatchDispatched {
        /// Provider.
        provider: ProviderId,
        /// Number of jobs in the batch.
        jobs: usize,
        /// Number of distinct lanes represented in the batch.
        ///
        /// A count, not the set: the tape is bounded in records, and one batch
        /// can span every lane (`MAX_LANES`), so a retained `BTreeSet` per
        /// record could hold orders of magnitude more memory than the events.
        lane_count: usize,
    },
    /// A job completed.
    JobCompleted {
        /// Job id.
        job: u64,
        /// Issuing lane.
        lane: LaneId,
        /// Method the job ran, as the bounded label the queued event records
        /// it — the same string `call.queued` carried, so a collector can join
        /// the two records for one job (RPC-46).
        method: String,
    },
    /// A promise settled.
    PromiseResolved(PromiseId),
    /// A receipt left the bounded ring (evicted, or cleared by disabling).
    ReceiptsDropped {
        /// Total receipts dropped so far.
        count: u64,
    },
    /// Receipt recording was disabled; `count` is the total dropped so far.
    ///
    /// Emitted even when the ring was empty, so an exported log shows the
    /// interval in which decisions were not recorded (R-13 round 16, F7).
    ReceiptsDisabled {
        /// Total receipts dropped so far.
        count: u64,
    },
    /// Receipt recording was enabled again after a disabled interval.
    ReceiptsEnabled,
    /// A promise was rejected.
    PromiseRejected {
        /// Promise id.
        promise: PromiseId,
        /// Stable code.
        code: String,
    },
    /// A message was sent on a channel.
    ChannelSend {
        /// Channel.
        channel: ChannelId,
        /// Sequence number.
        sequence: u64,
    },
    /// A message was received from a channel.
    ChannelRecv {
        /// Channel.
        channel: ChannelId,
        /// Sequence number.
        sequence: u64,
    },
    /// A capability was transferred through a channel.
    CapTransferred {
        /// Capability.
        cap: CapId,
        /// Channel.
        channel: ChannelId,
    },
    /// A call was refused before the provider saw it.
    CallRefused {
        /// Issuing lane.
        lane: LaneId,
        /// Target capability, when the refusal names one.
        ///
        /// `None` is a refusal that happened before a capability was selected
        /// (a send with no capability, an unknown lane). It used to be reported
        /// as the all-zero id, whose correlation hash is the same in every
        /// deployment and indistinguishable from a real capability.
        cap: Option<CapId>,
        /// Stable error code (`rpc/...`).
        code: String,
        /// Method the refused call named, as the bounded label
        /// `method_event_label` records it — the same string `call.queued`
        /// carries for a queued call, so a collector can join a refusal to
        /// the call it refused (RPC-46).
        ///
        /// `None` is a refusal that names no call: a send, a publish, or a
        /// receive that failed before any method was selected. A refusal must
        /// not invent a method it never saw.
        method: Option<String>,
    },
    /// A budget ceiling refused work.
    BudgetExhausted {
        /// Capability whose budget (or lane ceiling) fired, when there is one.
        cap: Option<CapId>,
        /// Dimension: `call`, `byte`, `lane call`, `promises`, ...
        dimension: String,
    },
    /// A tool policy refused work.
    ToolRefused {
        /// Capability whose policy fired.
        cap: CapId,
        /// Stable reason string; never contains argument values.
        reason: String,
    },
}

impl Event {
    /// One of every [`Event`] variant, for the schema tests.
    ///
    /// The observability guard (`tests/observability_tests.rs`) projects
    /// these through [`crate::observability::project`] and asserts the
    /// projected names are exactly [`crate::observability::EVENT_NAMES`]
    /// and exactly the spec table — so a variant missing from this list
    /// is a variant the guard cannot see (R2-PERSIST-05 rework: the
    /// migration event was projected and emitted but in none of the three
    /// lists, and the old size-equality guard passed anyway). A second
    /// test in the same file scans the enum itself and asserts the
    /// variant identifiers are exactly the constructors listed here
    /// (R2-PERSIST-05 rework 2, F2), so a variant missing from this list
    /// fails even when every list still agrees in size. Adding a
    /// variant is a code + doc + test change in one commit (ADR-0014
    /// rule 4): add it here, in `project`, in `replay::trace_of`, in
    /// `EVENT_NAMES`, in `docs/spec/observability.md`, and in the control
    /// plane's `event_from_kernel`. `project` and `trace_of` are
    /// exhaustive matches with no wildcard, so the compiler forces their
    /// arms; this list is the single source the test enumerates from,
    /// kept beside the enum so the edit that adds a variant sees it.
    pub fn all_variants(cap: CapId) -> Vec<Event> {
        let lane = LaneId(3);
        let channel = ChannelId(2);
        vec![
            Event::CapMinted {
                cap,
                provider: ProviderId(1),
            },
            Event::IntroSkipped {
                provider: ProviderId(1),
                reason: "test".to_string(),
            },
            Event::CapRetained(cap),
            Event::CapReleased(cap),
            Event::CapDropped(cap),
            Event::CapRevoked(cap),
            Event::CapExpired(cap),
            Event::CapExported(cap),
            Event::CapRestored(cap),
            Event::CapRestoredUnderPreviousSealKey(cap),
            Event::RecordSealKeyRotated,
            Event::RecordSealKeyRetired,
            Event::RecordSealKeyReinstated,
            Event::CapRecordOrphaned(cap),
            Event::CapRecordStranded(cap),
            Event::RotationCarried {
                cap,
                jobs: 1,
                promises: 1,
                claims: 0,
            },
            Event::CapRebound {
                cap,
                from: [0x22; 32],
                to: [0x33; 32],
            },
            Event::CapIntroduced {
                cap,
                fingerprint: [0x11; 32],
            },
            Event::CapTransferred { cap, channel },
            Event::LaneCreated(lane),
            Event::LaneDestroyed { lane, jobs: 3 },
            Event::CallQueued {
                job: 9,
                lane,
                cap,
                method: "echo".to_string(),
                args_bytes: 4,
                caller: None,
            },
            Event::CallRefused {
                lane,
                cap: Some(cap),
                code: "rpc/method-not-granted".to_string(),
                method: Some("nope".to_string()),
            },
            Event::BatchDispatched {
                provider: ProviderId(1),
                jobs: 2,
                lane_count: 1,
            },
            Event::JobCompleted {
                job: 9,
                lane,
                method: "echo".to_string(),
            },
            Event::PromiseResolved(PromiseId(5)),
            Event::PromiseRejected {
                promise: PromiseId(6),
                code: "rpc/budget-exceeded".to_string(),
            },
            Event::ChannelSend {
                channel,
                sequence: 1,
            },
            Event::ChannelRecv {
                channel,
                sequence: 1,
            },
            Event::ChannelCreated(channel),
            Event::ChannelSubscribed { lane, channel },
            Event::ChannelUnsubscribed { lane, channel },
            Event::ChannelClosed(channel),
            Event::ChannelDestroyed {
                channel,
                dropped: 2,
            },
            Event::BudgetExhausted {
                cap: Some(cap),
                dimension: "call".to_string(),
            },
            Event::ReceiptsDropped { count: 1 },
            Event::ReceiptsDisabled { count: 1 },
            Event::ReceiptsEnabled,
            Event::ProviderPanicked {
                provider: ProviderId(1),
                phase: "invoke".to_string(),
            },
            Event::ToolRefused {
                cap,
                reason: "tool not allowed".to_string(),
            },
        ]
    }
}

/// Point-in-time kernel counters for operators and metrics exporters.
///
/// Counters carry no capability ids, arguments or secret material: they are
/// safe to export by default. Per-capability detail stays in [`Event`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Metrics {
    /// Calls accepted into the queue.
    pub calls_queued: u64,
    /// Calls, sends and publishes refused before dispatch.
    ///
    /// Named for calls because that is the common case, but a refused send or
    /// publish is the same kind of event and lands here; a dashboard that
    /// divides it by `calls_queued` must not read it as a call-only rate.
    pub calls_refused: u64,
    /// Refusals caused by a budget ceiling.
    pub budget_exhaustions: u64,
    /// Refusals caused by tool policy.
    pub tool_refusals: u64,
    /// Capabilities revoked.
    pub revocations: u64,
    /// Promises resolved.
    pub promises_resolved: u64,
    /// Promises rejected.
    pub promises_rejected: u64,
    /// Provider round trips.
    pub round_trips: u64,
    /// Capability transfers through channels.
    pub transfers: u64,
    /// Settlements attempted on an already-settled promise.
    pub promises_double_settled: u64,
    /// Calls refused because the local queue ceiling was reached.
    pub backpressure_refusals: u64,
    /// Calls refused because the peer's identity did not match the capability.
    pub identity_refusals: u64,
    /// Events this kernel has ever recorded (a total, not the tape length).
    ///
    /// A decrease means a *different* kernel: the tape is bounded, so
    /// `events_retained` can shrink legitimately while `events_total` cannot.
    pub events_total: u64,
    /// Events currently on the bounded tape.
    pub events_retained: u64,
    /// Events the bounded tape discarded to stay bounded.
    pub events_evicted: u64,
    /// Receipts the ring evicted, or that disabling cleared.
    pub receipts_dropped: u64,
    /// Promise records that are still pending.
    pub promises_pending: u64,
    /// Promise records retained (pending plus settled-but-readable).
    pub promises_retained: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobState {
    Queued,
    /// The job is in the current batch and its provider may be running right
    /// now. A lane destroyed at this point must not settle its promise: this
    /// dispatch owns the settlement, and a rejection here would disagree with
    /// the receipt the same dispatch seals.
    Running,
}

#[derive(Debug, Clone)]
struct Job {
    id: u64,
    lane: LaneId,
    cap: CapId,
    call: Call,
    deps: Vec<PromiseId>,
    promise: PromiseId,
    state: JobState,
    /// Argument bytes measured when the call was queued, with promises counted
    /// at their placeholder size. Dispatch charges the difference once the
    /// promises resolve.
    args_bytes: u64,
    /// True once a receipt records this job's decision, so a later failure path
    /// does not record a second one.
    receipted: bool,
    /// Fingerprint the caller presented when the call was queued.
    ///
    /// Dispatch re-checks the binding against this value, not against whatever
    /// peer the batch is dispatched for: a capability introduced while the call
    /// waits must not hand the queued caller authority the operator withdrew
    /// after it was authorized.
    identity: Option<[u8; crate::identity::FINGERPRINT_LEN]>,
    /// Whether a *peer* queued this call.
    ///
    /// A `None` identity is ambiguous: it is also the in-process caller, so
    /// promise and idempotency ownership compare this flag as well as the
    /// fingerprint (R-11 round 10, F1).
    from_peer: bool,
}

/// The deterministic kernel: providers, capabilities, budgets and promises.
///
/// One export pin: the object it keeps alive, the capability that exported it,
/// that capability's binding and its lineage, plus the sealed payload it
/// stands for — a digest of the seal material, and the sealed ancestor list
/// itself — and the keys that sealed it: a deduplicated set of digests, the
/// export key plus every key a re-seal used (R2-PERSIST-05 rework 3, #1/#2).
///
/// The lineage is what lets a rotation select the record of an exporting
/// capability whose handle is already gone without retiring every record the
/// same peer holds (round 41, F2).
struct RecordPin {
    provider: ProviderId,
    object: u64,
    cap: CapId,
    binding: Option<[u8; 32]>,
    lineage: Vec<CapId>,
    /// The sealed deadline of the record this pin holds the object for
    /// (`None` when the record never expires), and the clock domain the
    /// deadline belongs to (R2-PERSIST-02). An expired record can never be
    /// restored, so its pin is dead state, not live authority: the reaper
    /// releases it, and the reservation below with it.
    expires_at: Option<u64>,
    wall_clock: bool,
    /// What the export reserved on every meter in `reservation_chain`: the
    /// record's whole remaining grant at export time. The reservation is the
    /// transfer's accounting (ADR-0010: export is a transfer, not a copy),
    /// so it is returned only when the record can never be spent — when its
    /// deadline has passed. A restore, same-kernel or cross-kernel, keeps
    /// it: the restored grant is the continuation of that budget, and
    /// returning it would mint a second copy of the grant.
    reserved_calls: u64,
    reserved_bytes: u64,
    /// The budget chain the reservation was applied to: the exporting
    /// capability's budget lineage plus the exporter itself. (This is the
    /// budget chain, not `lineage`, which is the tree lineage revocation
    /// and rotation select by.)
    reservation_chain: Vec<CapId>,
    /// The sealed ancestor record ids at export time (R2-PERSIST-05
    /// rework 3, #1/#3): the list itself, not just its digest, so a restore
    /// — and the restorable predicate — can check the ancestors the export
    /// actually sealed against the tombstone set. A record whose ancestor
    /// list was stripped after export still names the tombstoned ancestor
    /// here, so it is refused with `rpc/revoked` even though its own
    /// (stripped) list passes the tombstone check. Bounded by
    /// `MAX_LINEAGE_DEPTH` at export and by the parser on restore; a live
    /// capability's list is bounded the same way by the attenuate refusal
    /// (rework 11, F5) — a restored grant's sealed list plus later
    /// attenuations cannot pass the ceiling either.
    ancestor_record_ids: Vec<[u8; 32]>,
    /// Blake3 digest of the record's seal material at export time
    /// (R2-PERSIST-05 rework 2, F1): the pin binds the sealed payload, not
    /// just the record id, so `reseal_capability_record` refuses a record
    /// whose budget, binding, methods or ancestor list was changed after
    /// export and re-sealed under the previous key. The digest covers every
    /// sealed field (`CapabilityRecord::seal_material`); the seal itself is
    /// excluded, so re-sealing the same payload under a new key keeps the
    /// digest.
    seal_material: [u8; 32],
    /// Blake3 digests of the keys that sealed the record: the export key,
    /// plus every key a later re-seal used (R2-PERSIST-05 rework 3, #2).
    /// `reseal_capability_record` appends the re-sealing key here, so the
    /// normal export-K0, rotate-K1, reseal-K1, retire-K0 migration leaves
    /// the pin restorable — the re-sealed record restores under K1, and the
    /// count and the drop must agree with that. The original fingerprint
    /// is KEPT, not overwritten: a rotate-back to the old key bytes, or a
    /// `set` of them, makes the pin restorable again exactly when a restore
    /// of the record would succeed. Deduplicated; bounded by the distinct
    /// seal keys ever configured on this kernel — one entry per rotation or
    /// `set`, never per record or per call — so the set stays small. No
    /// key material is kept, only digests.
    seal_key_fingerprints: Vec<[u8; 32]>,
}

/// What a restore mints under: the budget/tree lineage the restored grant
/// stands in, the sealed ancestor record ids it carries, and the absolute
/// deadline it must not outlive.
///
/// The three travel together because `mint_restored` takes seven arguments
/// without them (clippy's `too_many_arguments`); they are also one idea —
/// the restored grant's recorded provenance. The deadline is fixed in
/// `restore_capability_with` before the provider and store callouts
/// (rework 5, #4): a callout that advances the clock must not stretch it,
/// so the mint takes the absolute value instead of recomputing `now + ttl`.
struct RestoreProvenance<'a> {
    lineage: &'a [CapId],
    ancestor_record_ids: &'a [[u8; 32]],
    expires_at: Option<u64>,
}

/// It performs no I/O of its own; transports hand it envelopes and take the
/// results back. Holding the kernel is the only way to reach a provider.
pub struct Kernel {
    secret: [u8; 32],
    /// Key that seals receipts, derived from `secret` so a verifier can be given
    /// the receipt key without being handed the authority that mints ids.
    receipt_key: [u8; 32],
    providers: BTreeMap<ProviderId, Box<dyn Provider>>,
    /// Providers whose surface `intro` already reported as undescribable.
    intro_skipped: BTreeSet<ProviderId>,
    /// The surface each provider declared at registration.
    ///
    /// Kept apart from `providers`, which is temporarily emptied for a
    /// dispatch: the facts are stable for the life of the kernel and are what
    /// the call, export, restore and introspection paths read.
    facts: BTreeMap<ProviderId, ProviderFacts>,
    caps: BTreeMap<CapId, CapRecord>,
    meters: BTreeMap<CapId, BudgetMeter>,
    promises: BTreeMap<PromiseId, PromiseRecord>,
    lanes: BTreeMap<LaneId, Lane>,
    channels: BTreeMap<ChannelId, Channel>,
    jobs: BTreeMap<u64, Job>,
    queue: VecDeque<u64>,
    events: VecDeque<Event>,
    /// Monotonic count of events ever appended, including evicted ones.
    events_total: u64,
    /// Events the bounded tape discarded.
    events_evicted: u64,
    /// Settled promises in settlement order, with the retained value size.
    settled: VecDeque<(PromiseId, usize)>,
    settled_bytes: usize,
    metrics: Metrics,
    next_promise: u64,
    next_job: u64,
    next_lane: u64,
    next_channel: u64,
    next_serial: u64,
    next_provider: u64,
    queue_ceiling: usize,
    channel_ceiling: usize,
    /// Drops whose provider was checked out for a call.
    deferred_drops: Vec<(ProviderId, u64, CapId)>,
    /// Records whose last handle died during a dispatch batch.
    ///
    /// The removal is deferred to the batch tail so the in-flight job's
    /// egress charge still sees the grant it was admitted under
    /// (R2-BUDGET-02); see `HandleControl::apply`.
    deferred_record_drops: Vec<CapId>,
    /// Reverse index: for each capability, the capabilities derived from it.
    ///
    /// Maintained on attenuation and on drop so revocation walks the subtree
    /// instead of rescanning every capability per doomed id.
    children: BTreeMap<CapId, BTreeSet<CapId>>,
    /// Reverse index: for each record id, the live capabilities that carry it.
    ///
    /// A record id expands a revocation to every capability restored from it,
    /// and those capabilities' descendants follow through `children`. Building
    /// this index inside `revoke_subtree` made every revocation O(caps), so N
    /// sequential leaf revokes were quadratic; it is maintained on insert,
    /// remove and the restore-time id rewrite instead (round 47, F3).
    record_index: BTreeMap<[u8; 32], BTreeSet<CapId>>,
    /// Reverse index: for each sealed ancestor record id, the live
    /// capabilities that stand under it (rework 5, #1).
    ///
    /// A tombstone names one record id, but the kill switch must reach
    /// every live capability restored or attenuated under it: a restored
    /// grant carries the tombstoned id only in `ancestor_record_ids`, not
    /// as its own `record_id`, so `record_index` cannot see it. This index
    /// answers `tombstone_record` in one lookup per id instead of scanning
    /// every capability. Maintained on insert and remove, like
    /// `record_index`.
    ancestor_index: BTreeMap<[u8; 32], BTreeSet<CapId>>,
    /// Reverse index: for each sealed ancestor record id, the export pins
    /// whose sealed ancestor list names it (rework 5, #2).
    ///
    /// A tombstone releases the pin it names, but a descendant pin — an
    /// export from a capability standing under the tombstoned id — is dead
    /// too (`pin_dead`) and would otherwise hold its provider object until
    /// the kernel dies. Maintained with `record_pins`: added on export,
    /// removed by `release_pin`.
    pin_ancestor_index: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    /// Record ids whose pins were released by a tombstone that did not
    /// tombstone the ids themselves — a replay tombstone (no live cap
    /// names the id) or a peer rotation (rework 5, #7; rework 6, #7).
    ///
    /// The pin is gone, so a later restore or re-seal of the record cannot
    /// consult its ancestor list — but the refusal is still a revocation,
    /// not a missing pin: a stripped record must not come back as
    /// `rpc/persistence` ("no longer outstanding" / "not an outstanding
    /// record") when the reason its pin is gone is a tombstoned ancestor.
    /// A replay tombstone records here, and so does a peer rotation:
    /// when the tombstone revoked a live chain the descendant ids are
    /// tombstoned directly (see `mark_tombstoned`) and no receipt is
    /// needed — but `reintroduce_to` retires unrestored records with
    /// `mark_tombstoned(..., false)`, so a rotation's released descendant
    /// pins are recorded here the same way, and a later restore or re-seal
    /// of one still answers `rpc/revoked`. One entry per released
    /// pin, insert-only like `consumed_records`, which the record-id
    /// ceiling already bounds: a pin exists only for an exported
    /// (consumed) record id, so this set can never hold more ids than
    /// `consumed_records` does.
    ancestor_tombstoned_pins: BTreeSet<[u8; 32]>,
    /// Live capability records per `(provider, object)`.
    ///
    /// `on_drop` fires once per object, when its last record goes. Scanning
    /// every capability to answer that was quadratic: dropping 20k capabilities
    /// took 1.33 s in a release build.
    object_records: BTreeMap<(ProviderId, u64), usize>,
    /// Objects held alive by an exported, not-yet-restored durable record,
    /// keyed by record id.
    ///
    /// A record names its object, so the provider must not reclaim it while the
    /// record is restorable. The key is the record, not the object: two
    /// deployment records can name the same provider object, and releasing by
    /// object let an unrelated restore (or revoke) drop another record's pin
    /// (round 32, #3; round 38, F1-F3). Kept apart from `object_records`,
    /// which mirrors the live capability registry exactly.
    ///
    /// The pin also carries the exporting capability's binding: the handle may
    /// be dropped before a rotation, and a record that names a retired peer is
    /// authority the rotation must withdraw even when no capability record can
    /// be matched to it (round 40, R-07-2).
    record_pins: BTreeMap<[u8; 32], RecordPin>,
    /// How many pins name each capability as their exporter or an ancestor.
    ///
    /// The orphan scan must run only when a doomed capability can match a pin;
    /// the counts answer that in O(doomed) lookups instead of walking every
    /// pin on every distinct revoke (R-12 round 13, F2).
    pin_roots: BTreeMap<CapId, usize>,
    /// How many times `revoke_subtree` ran the export-pin orphan scan.
    ///
    /// A test-only counter: the scan is O(pins), and a repeated revoke must
    /// return before it (R-12 round 10).
    #[cfg(test)]
    pin_scans: std::cell::Cell<usize>,
    /// Pins the orphan scan actually visited.
    ///
    /// A test-only counter for the distinct-revoke shape: the root-count guard
    /// must keep it at zero when no doomed id names a pin (R-12 round 13, F2).
    #[cfg(test)]
    pin_visits: std::cell::Cell<usize>,
    /// Live durable capabilities, maintained on every insert, revoke and drop.
    ///
    /// `durable_ceiling_reached` used to scan the whole registry per durable
    /// mint and per restore, so a 65k-cap kill list or restore set was
    /// quadratic at startup (R-12 round 8, F5).
    live_durable_caps: usize,
    /// How many pins name each object: `drop_record` must not scan the map on
    /// the unbudgeted drop path (round 39, L-3).
    pin_counts: BTreeMap<(ProviderId, u64), usize>,
    /// Reference operations that arrived while the kernel was borrowed.
    ///
    /// Shared with the handle control, which cannot borrow the kernel from a
    /// `Drop` that runs inside a dispatch phase.
    deferred_refops: Rc<std::cell::RefCell<VecDeque<(CapId, bool)>>>,
    /// True while a dispatch batch has its provider checked out.
    dispatching: bool,
    /// Providers whose `on_drop` is running right now.
    delivering: BTreeSet<ProviderId>,
    /// Stored message-record bytes queued across every channel.
    queued_channel_bytes: u64,
    /// Cached idempotency claims: the promise, the request fingerprint, and the
    /// fingerprint of the peer that claimed the key.
    idempotency: BTreeMap<IdempotencyKey, IdempotencyEntry>,
    allow_durable: bool,
    now_ms: u64,
    latency_ms: u64,
    /// When true, dispatch advances the clock to wall time instead of by one
    /// simulated round trip. The clock never decreases in either mode.
    wall_clock: bool,
    receipts: std::collections::VecDeque<crate::receipts::Receipt>,
    receipts_enabled: bool,
    next_receipt: u64,
    /// Receipts evicted from the ring (or cleared when receipts were disabled).
    receipts_dropped: u64,
    /// Deployment key that seals durable records. Without it a record cannot
    /// be exported or restored: an unverifiable credential is not accepted.
    record_key: Option<[u8; 32]>,
    /// The seal key the current one replaced, while its rotation window is open.
    ///
    /// [`Agent::rotate_record_seal_key`] moves the current key here instead of
    /// dropping it, so records sealed under it still restore until the
    /// operator retires it with [`Agent::retire_previous_record_seal_key`]
    /// (R2-PERSIST-05). A record that verifies under this key restores and
    /// emits [`Event::CapRestoredUnderPreviousSealKey`], so the operator can
    /// see the migration draining. [`Agent::set_record_seal_key`] clears this:
    /// it is the immediate replacement, with no window. The window is
    /// one-deep: [`Agent::rotate_record_seal_key`] refuses while this is set,
    /// so a second rotation can never silently replace it (R2-PERSIST-05
    /// rework).
    previous_record_key: Option<[u8; 32]>,
    /// Record ids tombstoned by a revocation.
    revoked_records: BTreeSet<[u8; 32]>,
    /// Record ids already exported (consumed) by this kernel.
    consumed_records: BTreeSet<[u8; 32]>,
    /// Record ids already restored by this kernel.
    restored_records: BTreeSet<[u8; 32]>,
    /// Ceiling on either record-id set.
    record_id_ceiling: usize,
}

/// Control half of a capability handle: reference counting and provider
/// notification. Keeping it separate from the kernel cell lets handles hold an
/// `Rc<dyn CapControl>` without exposing the kernel itself.
pub(crate) struct HandleControl {
    cell: KernelCell,
    /// Reference operations that could not take the kernel borrow.
    deferred_refops: Rc<std::cell::RefCell<VecDeque<(CapId, bool)>>>,
    /// Drop work that could not be written back (see `ParkedDrops`).
    parked: ParkedCell,
}

impl HandleControl {
    /// Apply one reference operation to the kernel.
    fn apply(kernel: &mut Kernel, id: CapId, retain: bool) {
        if retain {
            if let Some(record) = kernel.caps.get_mut(&id) {
                record.refs = record.refs.saturating_add(1);
                kernel.push_event(Event::CapRetained(id));
            }
            return;
        }
        let Some(record) = kernel.caps.get_mut(&id) else {
            return;
        };
        record.refs = record.refs.saturating_sub(1);
        let last = record.refs == 0;
        kernel.push_event(Event::CapReleased(id));
        if last {
            if kernel.dispatching {
                // The batch owns the egress charge: the record and its meter
                // stay until the batch finishes, so the in-flight response
                // is still charged against the grant it was admitted under
                // (R2-BUDGET-02). The removal (and the provider's `on_drop`)
                // is deferred to the batch tail, like the notification.
                if !kernel.deferred_record_drops.contains(&id) {
                    kernel.deferred_record_drops.push(id);
                }
            } else {
                Kernel::drop_record(kernel, id);
            }
        }
    }
}

impl HandleControl {
    /// Apply now, or queue behind earlier operations.
    ///
    /// The kernel is borrowed by the dispatch phase that is running a provider;
    /// losing an operation would leave a handle that is never matched by a
    /// release (or a release that never balances a retain). Queueing behind a
    /// non-empty queue also keeps FIFO order across the two paths: a retain
    /// queued from `on_drop` must not be overtaken by a release that can take
    /// the borrow immediately.
    fn enqueue_or_apply(&self, id: CapId, retain: bool) {
        if !self.deferred_refops.borrow().is_empty() {
            self.deferred_refops.borrow_mut().push_back((id, retain));
            return;
        }
        match self.cell.try_borrow_mut() {
            Ok(mut kernel) => {
                Self::apply(&mut kernel, id, retain);
                drop(kernel);
                // A release may have queued a provider notification; deliver it
                // now, with the borrow released.
                deliver_pending_drops(&self.cell, &self.parked);
            }
            Err(_) => self.deferred_refops.borrow_mut().push_back((id, retain)),
        }
    }
}

impl CapControl for HandleControl {
    fn retain(&self, id: CapId) {
        self.enqueue_or_apply(id, true);
    }

    fn release(&self, id: CapId) {
        self.enqueue_or_apply(id, false);
    }
}

/// Shared kernel cell.
pub type KernelCell = Rc<RefCell<Kernel>>;

/// The provider surface the kernel enforces, captured once at registration.
///
/// Dispatch, export, restore and introspection read this snapshot instead of
/// calling back into the provider, so provider code never runs while a kernel
/// borrow is held (R-17 round 3, M-2). It also makes `intro()` independent of
/// which providers are checked out for a dispatch at that moment, and cheaper:
/// one capture per provider instead of a method-table walk per admitted call.
#[derive(Debug)]
struct ProviderFacts {
    name: String,
    methods: BTreeSet<String>,
    mutating: BTreeSet<String>,
    /// The tool policy `Agent::mint` attaches when the minter supplies none
    /// (RPC-41). `None` means the provider carries no tool-level gate.
    /// Captured as returned, not truncated: a policy naming more than 64
    /// tools is refused at mint by `check_method_names`, never silently
    /// narrowed here.
    tool_policy: Option<ToolPolicy>,
    /// The provider's surface passed the introduction bound, so `methods` is a
    /// prefix and the provider is undescribable (R-17 round 10, R10-4).
    over_bound: bool,
}

impl ProviderFacts {
    /// Capture the surface once, bounded.
    ///
    /// The returned list used to be materialised whole and only bounded later
    /// in `intro()`, so a provider with a million method names pinned the
    /// memory before the bound could refuse it. Capture stops one past the
    /// bound and records the fact; dispatch admits the captured prefix, which
    /// is a narrowing and fails closed.
    fn capture(provider: &dyn Provider) -> Self {
        let raw = provider.methods();
        let over_bound = raw.len() > crate::intro::MAX_METHODS_PER_PROVIDER;
        let methods: BTreeSet<String> = raw
            .iter()
            .take(crate::intro::MAX_METHODS_PER_PROVIDER)
            .cloned()
            .collect();
        let mutating = methods
            .iter()
            .filter(|method| provider.mutating(method.as_str()))
            .cloned()
            .collect();
        Self {
            name: provider.name().to_string(),
            methods,
            mutating,
            tool_policy: provider.tool_policy(),
            over_bound,
        }
    }

    fn has_method(&self, method: &str) -> bool {
        self.methods.contains(method)
    }

    fn mutates(&self, method: &str) -> bool {
        self.mutating.contains(method)
    }
}

/// Restores the kernel after one dispatch batch, on the normal path and on
/// unwind.
///
/// A provider runs with no borrow held and may panic; without this guard a
/// caught panic would leave `dispatching` set and the provider removed, so
/// every later `run()` would be a no-op and queued work would never settle.
fn deliver_pending_drops(cell: &KernelCell, parked: &ParkedCell) {
    /// Puts an entry and the entries after it back on the queue, or parks them
    /// when a provider still holds a `Ref` (R-17 round 7, F-3).
    fn requeue(
        cell: &KernelCell,
        parked: &ParkedCell,
        entry: (ProviderId, u64, CapId),
        rest: std::collections::VecDeque<(ProviderId, u64, CapId)>,
    ) {
        if let Ok(mut kernel) = cell.try_borrow_mut() {
            kernel.deferred_drops.push(entry);
            kernel.deferred_drops.extend(rest);
        } else {
            let mut parked = parked.borrow_mut();
            parked.entries.push_back(entry);
            parked.entries.extend(rest);
        }
    }

    // Work an earlier attempt could not write back. The borrow may be free
    // now; if it is not, this call leaves everything parked and returns, and
    // the next delivery tries again. Losing it would skip a provider's
    // `on_drop` with nothing on the tape (F-2/F-3).
    if !drain_parked(cell, parked) {
        return;
    }

    // Records whose last handle died during a dispatch are removed only
    // once the batch is over: the in-flight job's egress charge must still
    // see the grant it was admitted under (R2-BUDGET-02). The removal
    // queues the provider's `on_drop`, which the loop below delivers in
    // this same call. Skipped while a batch runs — the tail flush is what
    // drains the queue.
    if let Ok(mut kernel) = cell.try_borrow_mut() {
        if !kernel.dispatching {
            let doomed: Vec<CapId> = std::mem::take(&mut kernel.deferred_record_drops);
            for id in doomed {
                Kernel::drop_record(&mut kernel, id);
            }
        }
    }

    for _ in 0..65_536 {
        let mut pending: std::collections::VecDeque<(ProviderId, u64, CapId)> = {
            let Ok(mut kernel) = cell.try_borrow_mut() else {
                return;
            };
            if kernel.dispatching {
                // An outer dispatch owns the checked-out provider; its tail
                // flushes when it is done.
                return;
            }
            std::mem::take(&mut kernel.deferred_drops).into()
        };
        if pending.is_empty() {
            return;
        }
        let mut requeued = 0usize;
        while let Some(entry) = pending.pop_front() {
            let (provider_id, object, cap) = entry;
            // R2-R07-01: a drop means "the last capability on this object
            // is gone". A re-mint (or a fresh export pin) after the drop was
            // queued makes that false again, so the entry is stale and must
            // not reach the provider: delivering it would delete state a live
            // capability depends on. Re-validate the queue-time condition at
            // delivery time, the one choke point every provider shares, and
            // drop the entry instead of delivering it.
            let stale = match cell.try_borrow_mut() {
                Ok(kernel) => {
                    kernel.object_records.contains_key(&(provider_id, object))
                        || kernel.pin_counts.contains_key(&(provider_id, object))
                }
                Err(_) => {
                    // The borrow is held: park the entry and retry later
                    // rather than guessing about liveness.
                    requeue(cell, parked, entry, pending);
                    return;
                }
            };
            if stale {
                continue;
            }
            // Take the marker before the provider: an early return must not
            // leave a provider marked as delivering for ever (that wedged it)
            // and must not abandon the entries after this one (R-17 round 6,
            // N-2).
            let marked_here = match cell.try_borrow_mut() {
                Ok(mut kernel) => {
                    if kernel.delivering.contains(&provider_id) {
                        false
                    } else {
                        kernel.delivering.insert(provider_id);
                        true
                    }
                }
                Err(_) => {
                    requeue(cell, parked, entry, pending);
                    return;
                }
            };
            if !marked_here {
                // A drop raised from inside this provider's own `on_drop`. The
                // provider is not in the registry while its callback runs, so
                // the entry waits for the outer delivery to finish.
                if let Ok(mut kernel) = cell.try_borrow_mut() {
                    kernel.deferred_drops.push(entry);
                } else {
                    parked.borrow_mut().entries.push_back(entry);
                }
                requeued += 1;
                continue;
            }
            let provider = match cell.try_borrow_mut() {
                Ok(mut kernel) => kernel.providers.remove(&provider_id),
                Err(_) => {
                    if let Ok(mut kernel) = cell.try_borrow_mut() {
                        kernel.delivering.remove(&provider_id);
                    } else {
                        parked.borrow_mut().markers.push(provider_id);
                    }
                    requeue(cell, parked, entry, pending);
                    return;
                }
            };
            let Some(mut provider) = provider else {
                // The provider is gone: there is nobody to notify.
                if let Ok(mut kernel) = cell.try_borrow_mut() {
                    kernel.delivering.remove(&provider_id);
                } else {
                    parked.borrow_mut().markers.push(provider_id);
                }
                continue;
            };
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                provider.on_drop(object, cap);
            }))
            .is_err();
            // Keep the provider owned here: the write-back may fail and park
            // it instead (F-2/F-3).
            let mut provider = Some(provider);
            let restored = if let Ok(mut kernel) = cell.try_borrow_mut() {
                if let Some(provider) = provider.take() {
                    kernel.providers.insert(provider_id, provider);
                }
                kernel.delivering.remove(&provider_id);
                if unwound {
                    // `on_drop` often runs from a `Drop`; letting this panic
                    // escape would abort the process on the second one, and the
                    // provider would stay out of the registry.
                    kernel.push_event(Event::ProviderPanicked {
                        provider: provider_id,
                        phase: "on_drop".to_string(),
                    });
                }
                // The callback may have dropped handles, which queue more work.
                kernel.apply_deferred_refops();
                true
            } else {
                false
            };
            if !restored {
                // A provider kept a `Ref` across `on_drop`. Park the provider,
                // its marker and the tail instead of dropping them; the next
                // delivery writes them back (F-2/F-3).
                {
                    let mut parked = parked.borrow_mut();
                    if let Some(provider) = provider.take() {
                        parked.providers.push((provider_id, provider));
                    }
                    parked.markers.push(provider_id);
                    parked.entries.extend(pending.drain(..));
                }
                return;
            }
        }
        if requeued > 0 {
            // The outer delivery owns the rest; it runs again as soon as its
            // own callback returns.
            return;
        }
    }
}

/// Work a delivery could not write back because a provider held a `Ref`.
///
/// Owned by the agent, not a thread-local: a parked provider written into
/// another kernel that later ran on the same thread would be a cross-kernel
/// state leak (R-17 round 7, F-2/F-3).
#[derive(Default)]
pub(crate) struct ParkedDrops {
    entries: std::collections::VecDeque<(ProviderId, u64, CapId)>,
    providers: Vec<(ProviderId, Box<dyn Provider>)>,
    /// Providers whose `delivering` marker the parked work owns.
    markers: Vec<ProviderId>,
    /// A dispatch that could not take the kernel borrow on unwind: the
    /// provider is parked above and `dispatching` must be cleared with it
    /// (R-17 round 10, R10-3).
    dispatch_release: bool,
    /// Jobs a batch guard could not fail because the borrow was held.
    fail_jobs: Vec<u64>,
}

pub(crate) type ParkedCell = Rc<std::cell::RefCell<ParkedDrops>>;

/// Write parked work back into the kernel. False when the borrow is still
/// unavailable, in which case everything stays parked.
fn drain_parked(cell: &KernelCell, parked: &ParkedCell) -> bool {
    let (providers, markers, entries, dispatch_release, fail_jobs) = {
        let mut parked = parked.borrow_mut();
        (
            std::mem::take(&mut parked.providers),
            std::mem::take(&mut parked.markers),
            std::mem::take(&mut parked.entries),
            std::mem::take(&mut parked.dispatch_release),
            std::mem::take(&mut parked.fail_jobs),
        )
    };
    if providers.is_empty()
        && markers.is_empty()
        && entries.is_empty()
        && !dispatch_release
        && fail_jobs.is_empty()
    {
        return true;
    }
    match cell.try_borrow_mut() {
        Ok(mut kernel) => {
            for (id, provider) in providers {
                kernel.providers.insert(id, provider);
            }
            for id in markers {
                kernel.delivering.remove(&id);
            }
            if dispatch_release {
                kernel.dispatching = false;
            }
            for id in fail_jobs {
                if kernel.jobs.contains_key(&id) {
                    kernel.fail_job(
                        id,
                        Error::Provider {
                            code: "rpc/provider".to_string(),
                        },
                        true,
                    );
                }
            }
            kernel.deferred_drops.extend(entries);
            true
        }
        Err(_) => {
            let mut parked = parked.borrow_mut();
            parked.providers = providers;
            parked.markers = markers;
            parked.entries = entries;
            parked.dispatch_release = dispatch_release;
            parked.fail_jobs = fail_jobs;
            false
        }
    }
}

struct DispatchGuard<'a> {
    agent: &'a Agent,
    provider_id: ProviderId,
    provider: Option<Box<dyn Provider>>,
}

/// Re-inserts a provider checked out for a module-identity query (R2-BND-03).
///
/// The same shape as `DispatchGuard`: the query runs with no kernel borrow
/// held, and the provider goes back even if the query unwinds. A borrow that
/// cannot be re-taken parks the provider instead of dropping it, so `facts`
/// never advertises a provider that no longer exists (R-17 round 10, R10-3).
struct IdentityGuard<'a> {
    agent: &'a Agent,
    provider_id: ProviderId,
    provider: Option<Box<dyn Provider>>,
}

impl Drop for IdentityGuard<'_> {
    fn drop(&mut self) {
        match self.agent.cell.try_borrow_mut() {
            Ok(mut kernel) => {
                if let Some(provider) = self.provider.take() {
                    kernel.providers.insert(self.provider_id, provider);
                }
            }
            Err(_) => {
                if let Some(provider) = self.provider.take() {
                    let mut parked = self.agent.parked.borrow_mut();
                    parked.providers.push((self.provider_id, provider));
                }
            }
        }
    }
}

/// Fails the jobs of a batch that a panic prevented from running.
///
/// Provider code is contained by `catch_unwind`, but a panic in phase 1 (a
/// substitution) or phase 3 (a settlement) would unwind past the batch and
/// leave the remaining jobs dequeued and never scheduled: pending forever. The
/// guard fails them on the way out.
struct BatchGuard<'a> {
    agent: &'a Agent,
    pending: BTreeSet<u64>,
}

impl Drop for BatchGuard<'_> {
    fn drop(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let ids = std::mem::take(&mut self.pending);
        match self.agent.cell.try_borrow_mut() {
            Ok(mut kernel) => {
                for id in ids {
                    if kernel.jobs.contains_key(&id) {
                        kernel.fail_job(
                            id,
                            Error::Provider {
                                code: "rpc/provider".to_string(),
                            },
                            true,
                        );
                    }
                }
            }
            Err(_) => {
                // Park the ids: leaving them queued behind a borrow nobody
                // will release is a promise that never settles (R-17 round 10,
                // R10-3).
                self.agent.parked.borrow_mut().fail_jobs.extend(ids);
            }
        }
    }
}

impl DispatchGuard<'_> {
    fn provider_mut(&mut self) -> &mut Box<dyn Provider> {
        self.provider
            .as_mut()
            .expect("the guard holds the provider")
    }
}

impl Drop for DispatchGuard<'_> {
    fn drop(&mut self) {
        match self.agent.cell.try_borrow_mut() {
            Ok(mut kernel) => {
                kernel.dispatching = false;
                if let Some(provider) = self.provider.take() {
                    kernel.providers.insert(self.provider_id, provider);
                }
            }
            Err(_) => {
                // A leaked `Ref` held the cell on unwind. Destroying the
                // provider here left `facts` advertising a provider that no
                // longer existed and `dispatching` stuck, which made later
                // batches return empty with every promise pending and nothing
                // on the tape. Park both; `drain_parked` runs before the
                // `dispatching` check (R-17 round 10, R10-3).
                if let Some(provider) = self.provider.take() {
                    let mut parked = self.agent.parked.borrow_mut();
                    parked.providers.push((self.provider_id, provider));
                    parked.dispatch_release = true;
                }
            }
        }
    }
}

/// One agent: an owner of lanes, channels, capabilities and promises.
#[derive(Clone)]
pub struct Agent {
    cell: KernelCell,
    control: Rc<dyn CapControl>,
    /// Drop work that could not be written back (see `ParkedDrops`).
    parked: ParkedCell,
    /// Promise reference operations that could not take the kernel borrow.
    promise_ops: Rc<std::cell::RefCell<VecDeque<(PromiseId, bool)>>>,
}

impl Default for Agent {
    fn default() -> Self {
        Self::new()
    }
}

/// What an egress charge is billing.
///
/// The distinction decides whether a failed charge sticks the lane
/// (R2-R08B-09 review rework 2, F2). Dropped bytes already moved on the
/// wire and the meter records nothing for them, so a failed dropped
/// charge always sticks: the next call would otherwise be admitted and
/// move another grant for free. A value's bytes are withheld when the
/// charge fails, so a failed value charge sticks only when the meter is
/// cumulatively exhausted -- the charge would fit a fresh meter. A reply
/// larger than the meter's whole ceiling is a per-call refusal, not
/// exhaustion: sticking the lane for it would brick later small calls
/// (round 31, F1 -- a mutating patch whose reply exceeds a 256-byte
/// grant must still let the follow-up `content_hash` through).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EgressCharge {
    /// Bytes the provider moved but did not return (skipped frames, a
    /// response head, a body read before a refusal).
    Dropped,
    /// A delivered value's `wire_size()`, or a refused value kept for
    /// charging (wall/depth arms).
    Value,
}

impl Agent {
    /// Create an agent kernel with an unpredictable capability secret.
    ///
    /// The secret comes from the operating system's CSPRNG. A clock-derived
    /// seed would make capability ids guessable to a peer that can estimate the
    /// start time, which defeats unforgeability.
    pub fn new() -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("the operating system CSPRNG must be available");
        Self::with_secret(seed)
    }

    /// Create an agent with a fixed secret (tests, deterministic replays).
    pub fn with_secret(secret: [u8; 32]) -> Self {
        let deferred_refops = Rc::new(std::cell::RefCell::new(VecDeque::new()));
        let kernel = Kernel {
            secret,
            receipt_key: crate::receipts::derive_receipt_key(&secret),
            providers: BTreeMap::new(),
            facts: BTreeMap::new(),
            intro_skipped: BTreeSet::new(),
            caps: BTreeMap::new(),
            meters: BTreeMap::new(),
            promises: BTreeMap::new(),
            lanes: BTreeMap::new(),
            channels: BTreeMap::new(),
            jobs: BTreeMap::new(),
            queue: VecDeque::new(),
            events: VecDeque::new(),
            events_total: 0,
            events_evicted: 0,
            settled: VecDeque::new(),
            settled_bytes: 0,
            metrics: Metrics::default(),
            next_promise: 0,
            next_job: 0,
            next_lane: 0,
            next_channel: 0,
            next_serial: 0,
            next_provider: 0,
            queue_ceiling: MAX_PROMISES,
            channel_ceiling: crate::channel::MAX_QUEUED_PER_CHANNEL,
            deferred_drops: Vec::new(),
            deferred_record_drops: Vec::new(),
            dispatching: false,
            delivering: BTreeSet::new(),
            queued_channel_bytes: 0,
            idempotency: BTreeMap::new(),
            allow_durable: false,
            now_ms: 0,
            latency_ms: 1,
            wall_clock: false,

            receipts: std::collections::VecDeque::new(),
            receipts_enabled: false,
            next_receipt: 0,
            receipts_dropped: 0,
            record_key: None,
            previous_record_key: None,
            revoked_records: BTreeSet::new(),
            consumed_records: BTreeSet::new(),
            restored_records: BTreeSet::new(),
            record_id_ceiling: MAX_RECORD_IDS,
            children: BTreeMap::new(),
            record_index: BTreeMap::new(),
            ancestor_index: BTreeMap::new(),
            pin_ancestor_index: BTreeMap::new(),
            ancestor_tombstoned_pins: BTreeSet::new(),
            object_records: BTreeMap::new(),
            record_pins: BTreeMap::new(),
            pin_roots: BTreeMap::new(),
            #[cfg(test)]
            pin_scans: std::cell::Cell::new(0),
            #[cfg(test)]
            pin_visits: std::cell::Cell::new(0),
            live_durable_caps: 0,
            pin_counts: BTreeMap::new(),
            deferred_refops: Rc::clone(&deferred_refops),
        };
        let cell: KernelCell = Rc::new(RefCell::new(kernel));
        let parked: ParkedCell = Rc::new(std::cell::RefCell::new(ParkedDrops::default()));
        let control: Rc<dyn CapControl> = Rc::new(HandleControl {
            cell: Rc::clone(&cell),
            deferred_refops,
            parked: Rc::clone(&parked),
        });
        Agent {
            cell,
            control,
            parked,
            promise_ops: Rc::new(std::cell::RefCell::new(VecDeque::new())),
        }
    }

    /// Describe this agent's surface as a canonical Active Infinity module.
    ///
    /// The module lists provider names, granted methods and the default budget
    /// ceilings. It carries no capability ids, arguments or secrets, and its
    /// bytes are deterministic for a given provider table.
    ///
    /// It reads the surface captured at registration, so no provider code runs
    /// here: an introspection cannot re-enter the kernel or destroy queued work,
    /// and it lists every registered provider even while one is checked out for
    /// a dispatch (R-17 round 3, M-1 and M-2).
    pub fn intro(&self) -> Result<Vec<u8>> {
        // A provider whose name or methods the module cannot carry is left out
        // and taped, not allowed to deny every peer the description
        // (R-17 round 8, #4). A surface that does not fit is the adapter's
        // defect; the healthy surface still crosses.
        let mut surface: Vec<(String, Vec<String>)> = Vec::new();
        let mut skipped: Vec<(ProviderId, String)> = Vec::new();
        {
            let kernel = self.cell.borrow();
            for (id, facts) in &kernel.facts {
                // The count check before the copy: the whole point of the
                // ceiling is not to materialise a million-name surface
                // (R-17 round 9, F-3). Capture already dropped everything past
                // the bound, so the flag is the fact to read now
                // (R-17 round 10, R10-4).
                if facts.over_bound {
                    skipped.push((*id, "a provider advertises too many methods".to_string()));
                    continue;
                }
                let methods: Vec<String> = facts.methods.iter().cloned().collect();
                match crate::intro::surface_error(&facts.name, &methods) {
                    None => surface.push((facts.name.clone(), methods)),
                    Some(reason) => skipped.push((*id, reason.to_string())),
                }
            }
        }
        if !skipped.is_empty() {
            let mut kernel = self.cell.borrow_mut();
            for (provider, reason) in skipped {
                // Once per provider, not once per call: an introspection loop
                // would otherwise flush real audit records out of the tape
                // (R-17 round 9, F-9).
                if kernel.intro_skipped.insert(provider) {
                    kernel.push_event(Event::IntroSkipped { provider, reason });
                }
            }
        }
        crate::intro::build(
            &format!("active-rpc/{}", crate::VERSION),
            &surface,
            &Budget::default(),
        )
    }

    /// Enable or disable capability receipts.
    ///
    /// When enabled, every call that reaches dispatch appends a
    /// [`crate::Receipt`] to a bounded ring, recording the decision taken there
    /// (admitted, or refused with the code). A call that never reaches dispatch
    /// because the kernel refused it first (an unorderable pipeline, a provider
    /// that vanished, a destroyed lane) is recorded when it is failed, so a
    /// refusal never leaves the ring silent. Disabling also clears the ring;
    /// [`Agent::receipts_dropped`] counts what was cleared or evicted, so an
    /// exported window never pretends to be the whole history.
    pub fn enable_receipts(&self, enabled: bool) {
        let mut kernel = self.cell.borrow_mut();
        if kernel.receipts_enabled == enabled {
            // A no-op call is not a transition and must not tape a marker.
            return;
        }
        kernel.receipts_enabled = enabled;
        if enabled {
            kernel.push_event(Event::ReceiptsEnabled);
        } else {
            let cleared = kernel.receipts.len() as u64;
            kernel.receipts.clear();
            kernel.receipts_dropped = kernel.receipts_dropped.saturating_add(cleared);
            let total = kernel.receipts_dropped;
            // Always a marker, even with an empty ring: the log must show that
            // decisions taken from here were not recorded (R-13 round 16, F7).
            kernel.push_event(Event::ReceiptsDisabled { count: total });
        }
    }

    /// The receipts recorded so far, oldest first.
    pub fn receipts(&self) -> Vec<crate::Receipt> {
        self.cell.borrow().receipts.iter().cloned().collect()
    }

    /// The key that seals receipts, derived from the kernel secret.
    ///
    /// Hand this to a verifier ([`crate::ReceiptLog::verify_macs`]) instead of
    /// the kernel secret: the secret mints capability ids, and a verifier that
    /// only needs to check an audit log must not be able to create authority.
    pub fn receipt_key(&self) -> [u8; 32] {
        self.cell.borrow().receipt_key
    }

    /// Set the sequence the next receipt will carry.
    ///
    /// A kernel that continues an existing log across a restart adopts the log's
    /// next sequence here. Sequences are otherwise monotonic from 1, and a log
    /// refuses a receipt that does not follow its own order. Zero is not a
    /// sequence, and `u64::MAX` would be issued twice, so both are refused.
    pub fn set_receipt_sequence(&self, next: u64) -> crate::Result<()> {
        // The last sequence a log can hold: a window starting above this would
        // seal receipts no `create_starting_at` accepts, so the session's
        // evidence could never be exported.
        let ceiling = u64::MAX - crate::receipts::MAX_LOG_RECORDS;
        if next == 0 || next > ceiling {
            return Err(Error::InvalidArgument(
                "a receipt sequence must be 1..=u64::MAX - MAX_LOG_RECORDS",
            ));
        }
        let mut kernel = self.cell.borrow_mut();
        if kernel.next_receipt > 0 && next <= kernel.next_receipt {
            // A rewind reuses a sequence the ring already holds: both copies
            // verify, and the batch can no longer be exported.
            return Err(Error::InvalidArgument(
                "a receipt sequence cannot move backwards",
            ));
        }
        // A gap is a hole in the evidence, so it is counted like an eviction:
        // an auditor could not otherwise tell a continued log from a truncated
        // one. The ring cannot hold a hole — the log format has no gap encoding,
        // and `append` refuses a sequence that does not follow its own order — so
        // a session that adopts a sequence after sealing receipts drops what it
        // sealed instead of producing a window it could never export
        // (R-13 round 5, #2).
        if kernel.next_receipt > 0 {
            let gap = next - kernel.next_receipt - 1;
            if gap > 0 {
                let cleared = kernel.receipts.len() as u64;
                kernel.receipts.clear();
                kernel.receipts_dropped = kernel
                    .receipts_dropped
                    .saturating_add(gap)
                    .saturating_add(cleared);
                let total = kernel.receipts_dropped;
                kernel.push_event(Event::ReceiptsDropped { count: total });
            }
        }
        // `next_receipt` holds the last sequence issued, so the seal increments
        // before using it: storing `next - 1` makes the next receipt `next`.
        kernel.next_receipt = next - 1;
        Ok(())
    }

    /// Receipts the ring evicted, or that disabling cleared, plus any gap an
    /// adopted sequence opened (`set_receipt_sequence`).
    ///
    /// Three terms share this counter because they answer one question: how much
    /// history a window does not contain. A window can therefore start above 1
    /// with the counter at zero — a fresh kernel that adopts a sequence before it
    /// seals anything has dropped nothing — so an auditor reads the window's
    /// start, not this counter alone (R-13 round 6, L4).
    pub fn receipts_dropped(&self) -> u64 {
        self.cell.borrow().receipts_dropped
    }

    /// Verify that a receipt came from this kernel and was not edited.
    pub fn verify_receipt(&self, receipt: &crate::Receipt) -> bool {
        let key = self.cell.borrow().receipt_key;
        receipt.verify(&key)
    }

    /// The shared cell, for transports and adapters that need direct access.
    pub fn cell(&self) -> &KernelCell {
        &self.cell
    }

    /// Register a provider and return its id.
    ///
    /// The provider's surface is captured here, before the kernel is borrowed:
    /// `name`, `methods`, `mutating` and the tool policy run with no borrow held,
    /// so a provider that consults the agent while it describes itself is safe
    /// (R-17 round 3, M-2).
    ///
    /// At most [`MAX_PROVIDERS`] providers may be registered in one kernel: a
    /// further registration is refused with `BudgetExceeded("providers")`
    /// (RPC-51), the same fail-closed shape as the lane, channel and capability
    /// ceilings. The refusal happens before the provider is inserted, so a
    /// refused registration leaves the registry exactly as it was.
    pub fn register(&self, provider: Box<dyn Provider>) -> Result<ProviderId> {
        let facts = ProviderFacts::capture(provider.as_ref());
        let mut kernel = self.cell.borrow_mut();
        if kernel.providers.len() >= MAX_PROVIDERS {
            return Err(Error::BudgetExceeded("providers"));
        }
        let id = ProviderId(kernel.next_provider);
        kernel.next_provider += 1;
        kernel.facts.insert(id, facts);
        kernel.providers.insert(id, provider);
        Ok(id)
    }

    /// Configure the simulated provider latency (milliseconds per batch).
    pub fn set_latency(&self, latency_ms: u64) {
        self.cell.borrow_mut().latency_ms = latency_ms;
    }

    /// Set the per-channel queued-message ceiling. Zero is refused.
    pub fn set_channel_queue_ceiling(&self, ceiling: usize) -> Result<()> {
        if ceiling == 0 {
            return Err(Error::InvalidArgument("channel ceiling must be non-zero"));
        }
        self.cell.borrow_mut().channel_ceiling =
            ceiling.min(crate::channel::MAX_QUEUED_PER_CHANNEL);
        Ok(())
    }

    /// Current per-channel queued-message ceiling.
    pub fn channel_queue_ceiling(&self) -> usize {
        self.cell.borrow().channel_ceiling
    }

    /// Allow or refuse durable capability minting. Default: refused.
    pub fn set_durable_capabilities(&self, allow: bool) {
        self.cell.borrow_mut().allow_durable = allow;
    }

    /// Set the key that seals capability records.
    ///
    /// A record is a credential: whoever can write one can mint the authority
    /// it describes. The key binds every field to the deployment, so a record
    /// that was edited, fabricated or copied from another deployment is refused
    /// before any capability is minted. Without a key the kernel exports and
    /// restores nothing, which is the fail-closed default.
    ///
    /// This replaces the key IMMEDIATELY, with no window: any previous key
    /// is cleared too, so a record sealed under the old key is refused from
    /// this call on. That is the emergency answer to a compromised key. A
    /// deployment that must keep outstanding records working while it
    /// migrates uses [`Agent::rotate_record_seal_key`] instead
    /// (R2-PERSIST-05). The cleared previous key's bytes are dropped, not
    /// zeroized — the residual documented on
    /// [`Agent::retire_previous_record_seal_key`].
    ///
    /// Every displacement is on the tape (R2-PERSIST-05 rework 3, #5):
    /// closing a window emits [`Event::RecordSealKeyRetired`], except when
    /// the new key IS the previous key — those bytes stay accepted as the
    /// current key, so that emits [`Event::RecordSealKeyReinstated`]
    /// instead of a false retirement — and replacing the current key with
    /// no window open emits `RecordSealKeyRetired` too: the emergency
    /// compromised-key path used to be invisible. Setting the first key
    /// displaces nothing and emits nothing. Setting the identical bytes
    /// is a no-op ONLY with no window open: a set while a window is open
    /// still closes the window and retires the previous key (rework 5,
    /// #5) — the set always clears the previous key, even when the new
    /// bytes are the current key's.
    pub fn set_record_seal_key(&self, key: [u8; 32]) {
        let mut kernel = self.cell.borrow_mut();
        let previous = kernel.previous_record_key.take();
        let old_current = kernel.record_key;
        kernel.record_key = Some(key);
        if let Some(previous_key) = previous {
            if previous_key == key {
                // The previous key is reinstated as the current key: those
                // exact bytes stay accepted, so calling it retired would
                // lie. The key that actually stopped being accepted is the
                // old current key, and the window is closed — that is what
                // the reinstatement event says (rework 3, #5).
                kernel.push_event(Event::RecordSealKeyReinstated);
            } else {
                // A window closed and a key stopped being accepted: the old
                // current key, and the previous key too when the new key is
                // a third key. One retirement covers both displaced keys.
                kernel.push_event(Event::RecordSealKeyRetired);
            }
        } else if old_current.is_some_and(|old| old != key) {
            // No window, but the current key was replaced: the emergency
            // compromised-key path is a retirement too, and it must be
            // visible on the tape — it used to be invisible (rework 3, #5).
            // Setting the identical bytes, or the first key, displaces
            // nothing and emits nothing.
            kernel.push_event(Event::RecordSealKeyRetired);
        }
    }

    /// The record seal key, if one is configured.
    fn record_key(&self) -> Option<[u8; 32]> {
        self.cell.borrow().record_key
    }

    /// Rotate the key that seals capability records, keeping the old key as
    /// an accepted verifier until it is retired (R2-PERSIST-05).
    ///
    /// Rotating used to orphan every outstanding record: `set_record_seal_key`
    /// replaced the one key wholesale, so a record sealed under it was refused
    /// the moment the key changed, and the only recovery was hand re-sealing
    /// each stored record outside any kernel API. Rotation keeps the replaced
    /// key as the previous key, so records sealed under either key restore
    /// while the window is open; a restore under the previous key emits
    /// [`Event::CapRestoredUnderPreviousSealKey`], so the operator can see
    /// the migration draining, and retires the previous key with
    /// [`Agent::retire_previous_record_seal_key`] once it stops appearing.
    /// New exports always seal under the new key, so the population migrates
    /// without a flag day; a deployment that holds its records centrally
    /// re-seals them with [`Agent::reseal_capability_record`] instead of
    /// waiting for a restore.
    ///
    /// The window is bounded by the explicit retire call, not by a clock:
    /// the kernel stays deterministic, and no wall-clock opt-in is needed to
    /// rotate. A compromised key is the other case, and rotation is the wrong
    /// tool for it: while the window is open a record sealed under the
    /// compromised key still restores, so a deployment answering a compromise
    /// uses [`Agent::set_record_seal_key`], which replaces immediately with
    /// no window.
    ///
    /// Rotating before any key is set only sets the new key; the previous key
    /// stays unset.
    ///
    /// The window is one-deep (R2-PERSIST-05 rework): rotating while a window
    /// is open is refused with `rpc/persistence`, so a second rotation can
    /// never silently discard the un-retired previous key and strand its
    /// population while `has_previous_record_seal_key` still reports a
    /// window. The operator retires the previous key first, then rotates.
    /// A rotation that replaces a key emits [`Event::RecordSealKeyRotated`];
    /// rotating before any key is set only sets the new key and emits
    /// nothing — no key was replaced and no window opened
    /// (R2-PERSIST-05 rework 2, F4). Rotating to the bytes that are already
    /// the current key is a no-op: no window opens and nothing is emitted
    /// (R2-PERSIST-05 rework 4, #2).
    pub fn rotate_record_seal_key(&self, key: [u8; 32]) -> Result<()> {
        let mut kernel = self.cell.borrow_mut();
        // Rotating to the bytes that are already current replaces nothing:
        // no window opens and no transition event is emitted (rework 4,
        // #2) — the tape must not claim a replacement that never happened.
        // This holds even with a window open: the current bytes stay
        // current either way.
        if kernel.record_key == Some(key) {
            return Ok(());
        }
        if kernel.previous_record_key.is_some() {
            return Err(Error::persistence(
                "a rotation window is already open; retire the previous seal key first",
            ));
        }
        let replaced = kernel.record_key.is_some();
        kernel.previous_record_key = kernel.record_key;
        kernel.record_key = Some(key);
        if replaced {
            kernel.push_event(Event::RecordSealKeyRotated);
        }
        Ok(())
    }

    /// Retire the previous seal key, closing the rotation window.
    ///
    /// After this call a record sealed under the replaced key is refused, so
    /// it is only called once the migration has drained — when
    /// [`Event::CapRestoredUnderPreviousSealKey`] has stopped appearing and
    /// centrally stored records have been re-sealed. Retiring with no window
    /// open is a no-op. A retire that closes a window emits
    /// [`Event::RecordSealKeyRetired`]; a no-op emits nothing — and a
    /// retire of a previous key that IS the current key's bytes emits
    /// nothing either, because those bytes stay accepted (rework 4, #2).
    ///
    /// The retired bytes are dropped, not zeroized: the crate carries no
    /// zeroize dependency (and forbids `unsafe`), so a retired key's bytes
    /// stay in freed memory until reused. A holder of the `Agent` is
    /// trusted code, so this is a documented residual, not a boundary.
    pub fn retire_previous_record_seal_key(&self) {
        let mut kernel = self.cell.borrow_mut();
        if let Some(previous) = kernel.previous_record_key.take() {
            // The retirement is emitted only when the retired bytes
            // actually stopped being accepted (rework 4, #2): when the
            // previous key IS the current key — a window of identical
            // bytes — the bytes stay accepted and stay the sealing key,
            // so a retirement event would lie. No window can open that
            // way now (rotating to the current bytes is a no-op), so this
            // guards a state only a pre-fix rotation could make.
            if Some(previous) != kernel.record_key {
                kernel.push_event(Event::RecordSealKeyRetired);
            }
        }
    }

    /// True while a rotation window is open: a previous seal key is still
    /// accepted for restores.
    pub fn has_previous_record_seal_key(&self) -> bool {
        self.cell.borrow().previous_record_key.is_some()
    }

    /// The previous record seal key, if a rotation window is open.
    fn previous_record_key(&self) -> Option<[u8; 32]> {
        self.cell.borrow().previous_record_key
    }

    /// The module identity of `object` on `provider`, with no kernel borrow
    /// held (R2-BND-03).
    ///
    /// The provider is checked out of the registry, asked, and put back — the
    /// same rule dispatch follows: provider code never runs under a kernel
    /// borrow, so a provider that calls back into the agent cannot panic on a
    /// re-entrant borrow. An [`IdentityGuard`] re-inserts the provider even if
    /// the query unwinds. A provider that is not in the registry is an
    /// internal inconsistency (the registry and `facts` move together), so it
    /// is refused rather than treated as "not a module provider".
    fn module_identity(&self, provider: ProviderId, object: u64) -> Result<ModuleIdentity> {
        let checked_out = {
            let mut kernel = self.cell.borrow_mut();
            kernel
                .providers
                .remove(&provider)
                .ok_or(Error::InvalidArgument("unknown provider"))?
        };
        let mut guard = IdentityGuard {
            agent: self,
            provider_id: provider,
            provider: Some(checked_out),
        };
        let identity = guard
            .provider
            .as_mut()
            .expect("the guard holds the provider")
            .module_content_hash(object)?;
        // Put it back explicitly; the guard is a no-op on the normal path.
        let provider = guard.provider.take().expect("the guard holds the provider");
        self.cell
            .borrow_mut()
            .providers
            .insert(guard.provider_id, provider);
        Ok(identity)
    }

    /// Export a durable capability's authority as a record.
    ///
    /// Only a `Durable` capability can be exported, only while it is live, and
    /// only through the handle that owns it: an imported (id-only) handle has no
    /// authority of its own to persist. The record carries no capability id and
    /// no secret; it carries the capability's record id, which a revocation
    /// tombstones. The record-id ceiling is re-checked after the provider
    /// callout, before anything is reserved, so a nested export during the
    /// callout cannot push the consumed set past the ceiling (rework 9, F1).
    pub fn export_capability(
        &self,
        cap: &CapHandle,
    ) -> Result<crate::persistence::CapabilityRecord> {
        if !cap.is_owning() {
            return Err(Error::persistence(
                "an imported handle cannot export authority",
            ));
        }
        let mut kernel = self.cell.borrow_mut();
        refresh_clock(&mut kernel);
        // A clone: the export reserves the budget on the meters, which needs a
        // mutable borrow.
        let record = kernel
            .caps
            .get(&cap.id())
            .cloned()
            .ok_or(Error::UnknownCapability(cap_token(cap.id())))?;
        if record.attrs.persistence != CapPersistence::Durable {
            return Err(Error::persistence(
                "only a durable capability can be exported",
            ));
        }
        if !kernel.allow_durable {
            return Err(Error::persistence(
                "durable capabilities are not enabled for this agent",
            ));
        }
        if record.revoked {
            return Err(Error::Revoked(cap_token(cap.id())));
        }
        // Export obeys the same expiry rule as dispatch: a deadline minted in
        // the other clock domain cannot be read here, and ADR-0015's amendment
        // asks the operator to re-export from the target domain
        // (round 43, F5). A domain mismatch is not an expiry: the capability is
        // neither revoked nor past its lease, so it gets a durable refusal and
        // no `cap.expired` on the tape (round 44, F-6).
        if record.expires_at.is_some() && record.wall_clock != kernel.wall_clock {
            return Err(Error::Persistence(
                "the deadline belongs to another clock domain",
            ));
        }
        if is_expired(&kernel, &record) {
            kernel.push_event(Event::CapExpired(cap.id()));
            return Err(Error::Revoked(cap_token(cap.id())));
        }
        let provider_name = kernel
            .facts
            .get(&record.provider)
            .map(|facts| facts.name.clone())
            .ok_or_else(|| Error::persistence("the provider is no longer registered"))?;
        // Restore resolves a provider by name, so a record naming one of two
        // providers is a credential no kernel can spend. Refuse before the
        // reserve, like every other record that cannot be built (R-17 round 4,
        // #5).
        if kernel
            .facts
            .values()
            .filter(|facts| facts.name == provider_name)
            .count()
            > 1
        {
            return Err(Error::persistence(
                "the record's provider name is ambiguous",
            ));
        }
        let key = kernel
            .record_key
            .ok_or_else(|| Error::persistence("no record seal key is configured"))?;
        if record.attrs.bound_to.is_none() {
            // A credential that names no peer would restore for anybody. The
            // record's binding is a snapshot, so an earlier unbound export
            // would also escape a later `introduce_to`.
            return Err(Error::Identity(
                "a durable record must name the peer it was bound to",
            ));
        }
        if !record.attrs.bound_to.is_some_and(crate::identity::bindable) {
            return Err(Error::Identity(
                "a durable record cannot name an anonymous or loopback identity",
            ));
        }
        // Every refusal that means "this record cannot be built" comes before
        // the reserve: a grant must not be burned by a record that is never
        // handed out. `from_json` refuses an empty scope, so such a record
        // could never be restored either.
        if record
            .attrs
            .path_scope
            .as_deref()
            .is_some_and(str::is_empty)
        {
            return Err(Error::persistence("an empty path scope is not a scope"));
        }
        // A record describes what is left, not what was granted, and the
        // transfer is real: what the record carries is reserved on this
        // capability *and* on every ancestor, so restoring it cannot create a
        // second copy of a grant the subtree already spent.
        if kernel.consumed_records.contains(&record.record_id) {
            return Err(Error::persistence(
                "the record was already exported and consumed",
            ));
        }
        if kernel.restored_records.contains(&record.record_id) {
            // A restored capability carries the record id it came from. Sealing
            // it again would mint a second artifact under one credential id,
            // visible only to a deployment with a shared `RecordStore`
            // (round 42, F5).
            return Err(Error::persistence(
                "the record was already restored; export the new grant instead",
            ));
        }
        if kernel.revoked_records.contains(&record.record_id) {
            // A restarted kernel with the same secret re-issues serials, so a
            // fresh capability can carry an id a replayed kill list already
            // holds: exporting it would burn the grant and hand out a dead
            // credential (round 38, F2).
            return Err(Error::Revoked(record_token(&record.record_id)));
        }
        // The mark set is bounded: past the ceiling a new export is refused
        // rather than letting a long-lived kernel remember ids forever.
        if kernel.consumed_records.len() >= kernel.record_id_ceiling {
            return Err(Error::BudgetExceeded("records"));
        }
        let meter = kernel
            .meters
            .get(&record.id)
            .ok_or_else(|| Error::persistence("the capability has no meter"))?;
        let own_calls = meter.remaining_calls();
        let own_bytes = meter.remaining_bytes();
        let mut remaining_calls = own_calls;
        let mut remaining_bytes = own_bytes;
        for ancestor in &record.lineage {
            // An export hands out the grant the whole chain still has. A
            // skipped ancestor would let the record carry more than that
            // ancestor allows, so a missing meter fails the export (round 4).
            let parent_meter = meter_for(&kernel, *ancestor)?
                .ok_or(Error::Persistence("the capability has no meter"))?;
            remaining_calls = remaining_calls.min(parent_meter.remaining_calls());
            remaining_bytes = remaining_bytes.min(parent_meter.remaining_bytes());
        }
        if remaining_calls == 0 || remaining_bytes == 0 {
            return Err(Error::persistence("the capability's grant is spent"));
        }
        let lineage = record.lineage.clone();
        let mut chain: Vec<CapId> = lineage.clone();
        chain.push(record.id);
        // The pin's ancestry is the *tree* the credential stands in, not the
        // budget chain. A restored capability's ancestors are tree edges, so
        // `record.lineage` stops at the restored capability (round 44, F-1).
        // Revocation and rotation select pins by this list, so a pin that
        // stopped there let a record exported from a descendant of a restored
        // copy survive the revocation (and the rotation) of the original root
        // and restore live authority afterwards (round 46, F-1).
        let mut pin_lineage = record.tree_ancestors.clone();
        for id in &lineage {
            if let Some(parent) = kernel.caps.get(id) {
                for ancestor in &parent.tree_ancestors {
                    if !pin_lineage.contains(ancestor) {
                        pin_lineage.push(*ancestor);
                    }
                }
            }
            if !pin_lineage.contains(id) {
                pin_lineage.push(*id);
            }
        }
        // A pin that reaches the restore ceiling would mint a record this
        // kernel can never restore: `restore_capability_with` appends the
        // exported capability to the pin, so a pin of `MAX - 1` already yields
        // a `MAX`-link restore. Another kernel has no local pin and could still
        // take the record, but a same-kernel restore is the common case and
        // exporting would spend the grant with no error at the point the
        // credential is minted. A deep chain can attenuate to a shallower
        // ancestor first (round 47, F1-F2).
        if pin_lineage.len() + 1 >= MAX_LINEAGE_DEPTH {
            return Err(Error::Escalation("capability chain is too deep"));
        }
        for id in &chain {
            let meter = meter_for(&kernel, *id)?
                .ok_or(Error::Persistence("the capability has no meter"))?;
            meter
                .check_reserve(remaining_calls, remaining_bytes)
                .map_err(|_| Error::persistence("the grant is already committed"))?;
        }
        // A restorable record pins its object: dropping the last handle before
        // the restore must not let the provider reclaim state the record names,
        // or the restore would mint authority over a dead object (round 32,
        // #3). The pin is released when the record is restored.
        let pinned = (record.provider, record.object);
        // R2-BND-03: the content address the record seals. It is computed
        // here — after every check that can refuse the export, before the
        // record is built and before any grant is reserved — so a provider
        // fault fails the export with the grant intact, like every other
        // refusal that means "this record cannot be built". The kernel borrow
        // is released for the query and re-taken afterwards: provider code
        // never runs under a kernel borrow (see `module_identity`). Every
        // value the rest of the export needs is already in owned locals
        // (`record`, `remaining_calls`, `remaining_bytes`, `lineage`,
        // `pin_lineage`) — but they are snapshots, and the re-borrow below
        // CAN observe a changed kernel: the provider may call back into
        // this `Agent` during the callout and revoke, rebind, or re-key
        // (rework 7, F1/F2), so the re-validation block re-checks the
        // tombstone set, the deadline, the binding, the durable policy,
        // the seal key, and the meters before anything is reserved.
        // A module provider with no module at the object names a dead object:
        // the export is refused rather than sealing a record no kernel can
        // restore. A provider that does not serve modules seals no hash.
        let content_hash = {
            let provider_id = record.provider;
            let object = record.object;
            drop(kernel);
            let hash = match self.module_identity(provider_id, object)? {
                ModuleIdentity::Hash(hash) => Some(hash),
                ModuleIdentity::NoSuchObject => {
                    return Err(Error::persistence(
                        "the capability's module is not installed on its provider",
                    ));
                }
                ModuleIdentity::NotAModuleProvider => None,
            };
            kernel = self.cell.borrow_mut();
            hash
        };
        // (rework 5, #4) Re-validate after the provider callout, before
        // anything is reserved: `module_identity` runs with no kernel
        // borrow held, and the provider may call back into this `Agent` —
        // revoking the capability, tombstoning its record id or a sealed
        // ancestor, letting its deadline pass, or spending the grant the
        // pre-callout checks measured. A refusal here burns nothing: the
        // reserve below has not run yet.
        {
            // (rework 8, #2) Refresh the wall clock FIRST, before any
            // re-validation reads it: in wall-clock mode `now_ms` only
            // advances by `refresh_clock`, so without this the `is_expired`
            // check below compares against the pre-callout timestamp and a
            // provider callout that outlives the lease passes — sealing an
            // already-expired record and burning the grant. The rework-5
            // comment's "letting its deadline pass" holds in wall-clock
            // mode only with this refresh (in virtual mode a re-entrant
            // dispatch advances `now_ms` on its own). This matches the
            // restore's post-claim block, which refreshes first too.
            refresh_clock(&mut kernel);
            let fresh = kernel
                .caps
                .get(&cap.id())
                .cloned()
                .ok_or(Error::UnknownCapability(cap_token(cap.id())))?;
            if kernel.revoked_records.contains(&fresh.record_id) {
                return Err(Error::Revoked(record_token(&fresh.record_id)));
            }
            if let Some(tombstoned) = fresh
                .ancestor_record_ids
                .iter()
                .find(|id| kernel.revoked_records.contains(*id))
            {
                return Err(Error::Revoked(record_token(tombstoned)));
            }
            if fresh.expires_at.is_some() && fresh.wall_clock != kernel.wall_clock {
                return Err(Error::Persistence(
                    "the deadline belongs to another clock domain",
                ));
            }
            if is_expired(&kernel, &fresh) {
                kernel.push_event(Event::CapExpired(cap.id()));
                return Err(Error::Revoked(cap_token(cap.id())));
            }
            // (rework 6, #6) Re-read the seal key after the provider
            // callout: `module_identity` runs with no kernel borrow held,
            // and the provider may call back into this `Agent` — rotating,
            // setting, or retiring the seal key. Sealing under the
            // pre-callout key would mint a record under a replaced (or
            // dead) key, so any change refuses before the reserve (the
            // reserve below has not run yet, so the refusal burns
            // nothing). A set of the identical bytes changes nothing and
            // still exports.
            if kernel.record_key != Some(key) {
                return Err(Error::persistence(
                    "the record seal key changed during the export",
                ));
            }
            // (rework 7, F1) Re-check the peer binding after the provider
            // callout: `module_identity` runs with no kernel borrow held,
            // and the provider may call back into this `Agent` —
            // `reintroduce_to` mutates a live capability's
            // `attrs.bound_to` with no kernel borrow of its own, so it
            // can run inside the callout and rebind the very capability
            // being exported. The sealed record below is built from the
            // pre-callout clone, so sealing without this comparison would
            // hand out a record bound to the retired peer — and the pin
            // created afterwards would escape the rotation's sweep, which
            // selects only existing pins. Any change refuses before the
            // reserve, so the refusal burns nothing.
            if fresh.attrs.bound_to != record.attrs.bound_to {
                return Err(Error::persistence(
                    "the capability binding changed during the export",
                ));
            }
            // (rework 7, F2) Re-check the durable policy after the
            // provider callout, mirroring the restore: a provider that
            // calls `set_durable_capabilities(false)` inside
            // `module_identity` must not get its record sealed, the
            // grant reserved, and the id consumed — an operator
            // tightening the policy mid-flight (possibly incident
            // response) would otherwise be bypassed, and the record
            // would become restorable the moment durable is re-enabled.
            if !kernel.allow_durable {
                return Err(Error::persistence(
                    "durable capabilities are not enabled for this agent",
                ));
            }
            // (rework 8, #1) Re-count the provider-name facts after the
            // provider callout: `Agent::register` performs no
            // name-uniqueness check, and it is callable from a provider's
            // `module_content_hash` (the provider is checked out, so no
            // borrow conflict). A provider that lazily registers a second
            // provider with the same name during the callout would make
            // the sealed record permanently unrestorable — restore
            // refuses "the record's provider name is ambiguous" — while
            // the export succeeds, reserving the whole remaining grant,
            // consuming the record id, and pinning the object for the
            // kernel's lifetime. Repeat the pre-callout count for the
            // same name, with the same message, before the reserve.
            if kernel
                .facts
                .values()
                .filter(|facts| facts.name == provider_name)
                .count()
                > 1
            {
                return Err(Error::persistence(
                    "the record's provider name is ambiguous",
                ));
            }
            // (rework 9, F1) Re-check the record-id ceiling after the
            // provider callout, mirroring the restore's final re-check: a
            // provider that exports on another provider inside
            // `module_content_hash` consumes a record id while this export
            // already passed its pre-callout ceiling check, and the outer
            // export would otherwise consume one more past the ceiling.
            // The refusal is before the reserve, so it burns nothing.
            if kernel.consumed_records.len() >= kernel.record_id_ceiling {
                return Err(Error::BudgetExceeded("records"));
            }
            for id in &chain {
                let meter = meter_for(&kernel, *id)?
                    .ok_or(Error::Persistence("the capability has no meter"))?;
                meter
                    .check_reserve(remaining_calls, remaining_bytes)
                    .map_err(|_| Error::persistence("the grant is already committed"))?;
            }
        }
        let mut record = crate::persistence::CapabilityRecord {
            provider: provider_name,
            object: record.object,
            content_hash,
            methods: record.attrs.methods.clone(),
            budget: crate::budget::Budget {
                max_calls: remaining_calls,
                max_bytes: remaining_bytes,
                ..record.attrs.budget
            },
            read_only: record.attrs.read_only,
            redact: record.attrs.redact,
            path_scope: record.attrs.path_scope.clone(),
            topics: record.attrs.topics.clone(),
            publish: record.attrs.publish,
            tool_policy: record.attrs.tool_policy.clone(),
            bound_to: record.attrs.bound_to,
            expires_at: record.expires_at,
            wall_clock: record.wall_clock,
            lease_ms: record
                .expires_at
                .map(|expires_at| expires_at.saturating_sub(kernel.now_ms)),
            record_id: record.record_id,
            ancestor_record_ids: record.ancestor_record_ids.clone(),
            seal: None,
        };
        record.seal_with(&key);
        // The record must be one this crate can read back, and that is checked
        // *before* anything is reserved or consumed: exporting an artifact the
        // parser refuses used to burn the grant and the record id, so the caller
        // got `rpc/persistence` and a dead capability. An unexportable
        // capability now fails with its authority intact.
        crate::persistence::CapabilityRecord::from_json(&record.to_json())?;
        for id in &chain {
            let meter = meter_mut_for(&mut kernel, *id)?
                .ok_or(Error::Persistence("the capability has no meter"))?;
            meter
                .reserve(remaining_calls, remaining_bytes)
                .map_err(|_| Error::persistence("the grant is already committed"))?;
        }
        kernel.consumed_records.insert(record.record_id);
        // The pin carries the record's sealed deadline and what the export
        // reserved, so the reaper can tell a dead record from a live one and
        // return the reservation (R2-PERSIST-02). The deadline and the
        // reservation are the sealed values: `record` is the sealed
        // `CapabilityRecord` here, and `chain` is the budget chain the
        // reserve loop just committed.
        let pin = RecordPin {
            provider: pinned.0,
            object: pinned.1,
            cap: cap.id(),
            binding: record.bound_to,
            lineage: pin_lineage,
            expires_at: record.expires_at,
            wall_clock: record.wall_clock,
            reserved_calls: remaining_calls,
            reserved_bytes: remaining_bytes,
            reservation_chain: chain.clone(),
            // The pin records the sealed payload and its sealing key
            // (R2-PERSIST-05 rework 2, F1/F6; rework 3, #1/#2): the digest
            // of the seal material, the sealed ancestor list itself, and
            // the set of key fingerprints, seeded here with the export key
            // and extended by every later re-seal. `seal_material`
            // excludes the seal itself, so it is the same digest before and
            // after the `seal_with` above.
            ancestor_record_ids: record.ancestor_record_ids.clone(),
            seal_material: *blake3::hash(&record.seal_material()).as_bytes(),
            seal_key_fingerprints: vec![*blake3::hash(&key).as_bytes()],
        };
        pin_root_add(&mut kernel, &pin);
        pin_ancestor_add(&mut kernel, record.record_id, &pin);
        kernel.record_pins.insert(record.record_id, pin);
        *kernel.pin_counts.entry(pinned).or_insert(0) += 1;
        kernel.push_event(Event::CapExported(cap.id()));
        Ok(record)
    }

    /// Re-seal a centrally stored record under the current seal key
    /// (R2-PERSIST-05).
    ///
    /// A deployment that holds its records centrally migrates them through a
    /// rotation by re-sealing each one, instead of waiting for its peer to
    /// restore and re-export: the returned record carries every field of the
    /// input, sealed under the current key, so it restores after the previous
    /// key is retired.
    ///
    /// Re-sealing moves a record's signature from the previous key to the
    /// current key, and a seal alone proves only that the old key signed
    /// these fields — the old key is the key being retired. So the seal is
    /// not the gate; the witness is (R2-PERSIST-05 rework). The input is
    /// re-sealed only when all of these hold: durable capabilities are
    /// enabled; the seal verifies under the current key or the previous key
    /// (while its window is open); the record id — or any sealed ancestor's
    /// id — was never tombstoned, so a re-sealed record cannot outlive a
    /// revocation or a retire; and this kernel still holds an export pin
    /// for the id, which is exactly the centrally stored population the
    /// re-seal exists for: a record this kernel exported and that is still
    /// outstanding (not restored, tombstoned, or reaped). The witness binds
    /// the payload too (rework 2, F1): the pin carries a Blake3 digest of
    /// the seal material at export, so a record whose sealed fields were
    /// changed after export — a bigger budget, a rebound peer, a stripped
    /// ancestor list — is refused even when its seal verifies under the
    /// previous key. A record sealed under any other key — fabricated, or
    /// from another deployment — is refused, and a record with no seal at
    /// all is refused, as is a record this kernel never issued, even when
    /// its seal verifies under the previous key. A successful re-seal also
    /// records the current key in the pin (rework 3, #2), so the re-sealed
    /// record stays restorable after the old key is retired. Re-sealing does
    /// not mint or claim: a re-sealed expired record is still refused at
    /// restore, exactly as the input would be.
    ///
    /// Run the migration on the kernel that exported the record: pins are
    /// per-kernel and in-memory, like the keys themselves, and a restart
    /// forgets them as it forgets the window.
    pub fn reseal_capability_record(
        &self,
        record: &crate::persistence::CapabilityRecord,
    ) -> Result<crate::persistence::CapabilityRecord> {
        if !self.durable_capabilities_allowed() {
            return Err(Error::persistence(
                "durable capabilities are not enabled for this agent",
            ));
        }
        let key = self
            .record_key()
            .ok_or_else(|| Error::persistence("no record seal key is configured"))?;
        let verified = record.seal_is_valid(&key)
            || self
                .previous_record_key()
                .is_some_and(|previous| record.seal_is_valid(&previous));
        if !verified {
            return Err(Error::persistence(
                "the record is not sealed by this deployment",
            ));
        }
        // The tombstone check comes before the witness: tombstoning releases
        // the pin, so a tombstoned record would fail the witness with the
        // wrong code. The seal stays first — an unsealed record must not be
        // able to probe the tombstone set — and the refusal matches the
        // restore's, own id and sealed ancestors alike (RPC-01).
        {
            let kernel = self.cell.borrow();
            if kernel.revoked_records.contains(&record.record_id) {
                return Err(Error::Revoked(record_token(&record.record_id)));
            }
            if let Some(tombstoned) = record
                .ancestor_record_ids
                .iter()
                .find(|id| kernel.revoked_records.contains(*id))
            {
                return Err(Error::Revoked(record_token(tombstoned)));
            }
            // (rework 5, #7) The pin is gone, but the reason it is gone
            // matters: when a sealed ancestor's tombstone released it, the
            // refusal is still a revocation, not a missing pin.
            if kernel.ancestor_tombstoned_pins.contains(&record.record_id) {
                return Err(Error::Revoked(record_token(&record.record_id)));
            }
            // The witness (R2-PERSIST-05 rework): the pin is the kernel's own
            // record that this id is an outstanding export of this kernel.
            // A forged id this deployment never issued has no pin, and a
            // spent record's pin was released on restore — so neither can be
            // carried past the retire under the current key. `consumed_records`
            // would not do: it is insert-only and still names spent records.
            // The witness binds the payload too (rework 2, F1): the pin
            // carries a Blake3 digest of the seal material at export, and a
            // record whose sealed fields differ — a bigger budget, a rebound
            // peer, a stripped ancestor list — is refused even though its id
            // is pinned and its seal verifies under the previous key. The
            // seal alone cannot do this: the previous key is the key being
            // retired, and it signed the forged fields.
            let Some(pin) = kernel.record_pins.get(&record.record_id) else {
                return Err(Error::persistence(
                    "the record is not an outstanding record issued by this kernel",
                ));
            };
            // (rework 5, #7) The pin's own ancestor list, before the
            // digest: a stripped list is caught with `rpc/revoked`, not
            // the payload code — the same order restore already uses.
            if let Some(tombstoned) = pin
                .ancestor_record_ids
                .iter()
                .find(|id| kernel.revoked_records.contains(*id))
            {
                return Err(Error::Revoked(record_token(tombstoned)));
            }
            if *blake3::hash(&record.seal_material()).as_bytes() != pin.seal_material {
                return Err(Error::persistence(
                    "the record's sealed fields differ from the record this kernel exported",
                ));
            }
        }
        let mut resealed = record.clone();
        resealed.seal_with(&key);
        // The re-seal succeeded under the current key, so the pin now
        // records that key too (R2-PERSIST-05 rework 3, #2): the re-sealed
        // record restores under it, and the count and the drop must say so
        // after the old key is retired. The original fingerprint stays — a
        // rotate-back to the old key bytes must keep working — and the set
        // is deduplicated, so a repeated re-seal under one key adds
        // nothing. The pin is present here: the witness scope above just
        // read it, and nothing between the two scopes can release it.
        {
            let mut kernel = self.cell.borrow_mut();
            if let Some(pin) = kernel.record_pins.get_mut(&record.record_id) {
                let fingerprint = *blake3::hash(&key).as_bytes();
                if !pin.seal_key_fingerprints.contains(&fingerprint) {
                    pin.seal_key_fingerprints.push(fingerprint);
                }
            }
        }
        Ok(resealed)
    }

    /// Restore a durable capability as a fresh, peer-bound capability.
    ///
    /// The restored capability has a new id (ids are kernel-specific), the
    /// recorded authority, the original absolute deadline and a binding to
    /// `peer`. Restoring is refused unless durable capabilities are enabled, a
    /// record seal key is configured, the record's seal verifies, its record id
    /// — or any sealed ancestor's record id — was never tombstoned by a
    /// revocation (RPC-01), the provider is registered, the
    /// deadline has not passed and the record is not bound to a different peer.
    /// A record alone is therefore not authority: it must have been sealed by
    /// this deployment, and the peer must be admitted too. When this kernel
    /// exported the record it still holds the pin, and the restore enforces
    /// the pin's payload witness too (rework 3, #1): the sealed fields must
    /// match the export, the sealed ancestors must not be tombstoned, and
    /// the budget must not exceed the export's reservation. A record this
    /// kernel never exported has no pin, so the witness cannot apply to it
    /// (residual R1, ADR-0010).
    ///
    /// Durable restore requires a [`crate::persistence::RecordStore`]: pass
    /// one to [`Agent::restore_capability_with`]. This method refuses
    /// unconditionally (RPC-04): without a shared store the "already
    /// restored" set is in-process only, so a second kernel — or a restart —
    /// would restore the same sealed record again and mint a second live
    /// grant for the full recorded budget, which no revocation could reach
    /// as one credential. A deployment whose restore path is genuinely
    /// single-process uses [`Agent::restore_capability_in_process_only`]
    /// instead, and accepts that limitation explicitly.
    pub fn restore_capability(
        &self,
        _record: &crate::persistence::CapabilityRecord,
        _peer: &crate::identity::AdmittedIdentity,
    ) -> Result<CapHandle> {
        Err(Error::persistence(
            "durable restore requires a RecordStore: pass one to \
             restore_capability_with, or use restore_capability_in_process_only \
             for a single-process-only restore",
        ))
    }

    /// Restore a durable capability with no shared store: single-process only.
    ///
    /// This is the old [`Agent::restore_capability`] behaviour, kept under an
    /// explicit name (RPC-04): the restored record ids are remembered only in
    /// this process, so a restart — or a second kernel in the same deployment
    /// — restores the same sealed record again and mints a second live grant
    /// for the full recorded budget. Use it only when the deployment is
    /// genuinely single-process (tests, a single embedded agent); every
    /// production restore path passes a shared
    /// [`crate::persistence::RecordStore`] to
    /// [`Agent::restore_capability_with`] instead.
    pub fn restore_capability_in_process_only(
        &self,
        record: &crate::persistence::CapabilityRecord,
        peer: &crate::identity::AdmittedIdentity,
    ) -> Result<CapHandle> {
        self.restore_capability_inner(record, peer, None)
    }

    /// Restore a durable capability, checking a durable "already restored" set.
    ///
    /// [`Agent::restore_capability_in_process_only`] remembers restored record
    /// ids *in this process*: a restart, or a second kernel in the same
    /// deployment, would restore the same sealed record again and mint a fresh
    /// grant for the full recorded budget. A deployment that stores records
    /// passes a [`crate::persistence::RecordStore`] here, so the record is
    /// single-use across kernels and restarts.
    ///
    /// The record is claimed atomically before the mint: `claim` is the
    /// check-and-mark step, so a failed mint leaves the claim spent rather than
    /// letting a second process restore the same record (fail-closed, ADR-0010;
    /// round 39, L-1). The claim is also made durable before the mint: the
    /// kernel calls [`crate::persistence::RecordStore::sync`] right after
    /// `claim`, so a buffered store flushes + fsyncs before the grant exists
    /// (R2-PERSIST-04); a failed `sync` refuses the restore with no grant minted.
    ///
    /// The record-id ceiling is re-checked at the last point before minting,
    /// after the store callouts, so a callback that restored ids during the
    /// claim cannot push the restored set past the ceiling (rework 9, F1). A
    /// record whose id is `[0; 32]` is refused after the seal verifies — the id
    /// is not a record id (rework 9, F2). The record is also re-parsed through
    /// `CapabilityRecord::from_json` after the seal verifies, so every parser
    /// invariant (lease/deadline pairing, zero lease, name counts, ancestor
    /// ids, self-ancestor, lineage ceiling) holds on the in-process path too
    /// (rework 10, L1; rework 12, #1/#2/#8). The already-restored /
    /// already-live /
    /// no-longer-outstanding refusals share one order (restored -> live ->
    /// stranded) at the pre-claim, post-claim and final checks, so the same
    /// state answers identically at every site (rework 9, F3).
    ///
    /// The store is required, not optional (rework 11, F1): a caller with
    /// no store uses [`Agent::restore_capability_in_process_only`]
    /// explicitly, so a wrapper cannot silently forward a missing store
    /// into a single-process restore.
    pub fn restore_capability_with(
        &self,
        record: &crate::persistence::CapabilityRecord,
        peer: &crate::identity::AdmittedIdentity,
        store: &mut dyn crate::persistence::RecordStore,
    ) -> Result<CapHandle> {
        self.restore_capability_inner(record, peer, Some(store))
    }

    /// Shared restore body: `restore_capability_with` (with a store)
    /// and `restore_capability_in_process_only` (without one) run the
    /// same checks in the same order; only the store differs. The
    /// `Option` lives here, private, so no public caller can pass
    /// `None` by accident — or by forwarding a missing store: a
    /// store-less restore is only the explicit
    /// `restore_capability_in_process_only` (rework 11, F1).
    fn restore_capability_inner(
        &self,
        record: &crate::persistence::CapabilityRecord,
        peer: &crate::identity::AdmittedIdentity,
        store: Option<&mut dyn crate::persistence::RecordStore>,
    ) -> Result<CapHandle> {
        // The store is consulted *after* the seal and the binding, not before:
        // an unsealed record must not be able to probe the deployment's restore
        // set.
        if !self.durable_capabilities_allowed() {
            return Err(Error::persistence(
                "durable capabilities are not enabled for this agent",
            ));
        }
        let key = self
            .record_key()
            .ok_or_else(|| Error::persistence("no record seal key is configured"))?;
        // The seal comes before every other field: a forged record must not be
        // able to steer which check reports the refusal. A record sealed
        // under the previous key still verifies while its rotation window is
        // open (R2-PERSIST-05): the current key is tried first, and the
        // previous key only when the current one does not verify, so a record
        // sealed under the current key pays no second check. For a restore
        // that succeeds, which key verified is already named by the event —
        // a restore under the previous key emits
        // `Event::CapRestoredUnderPreviousSealKey` beside `CapRestored` —
        // so the short-circuit reveals nothing the event does not already
        // name. That is the whole claim: a restore refused after the seal
        // still takes one constant-time MAC for current-key material and
        // two for previous-key material, so an in-process holder of several
        // candidate keys can tell them apart by timing (a local-only
        // residual, not a wire signal). The peer-free seal oracle
        // `reseal_capability_record` used to be is closed the same way:
        // re-sealing is a witnessed operation now, not a bare seal check.
        let sealed_under_current = record.seal_is_valid(&key);
        // (rework 6, #2) The previous key is captured here, beside the
        // current key, so the post-callout re-validation can tell whether
        // the key the record verified under is still accepted.
        let previous_key = self.previous_record_key();
        let verified_under_previous = !sealed_under_current
            && previous_key.is_some_and(|previous| record.seal_is_valid(&previous));
        if !sealed_under_current && !verified_under_previous {
            return Err(Error::persistence(
                "the record is not sealed by this deployment",
            ));
        }
        // (rework 9, F2) A zero id is not a record id:
        // `CapabilityRecord::from_json` refuses it, and so does
        // `tombstone_record`, so the restore path must too — an
        // in-process-built record with `record_id == [0; 32]` would
        // otherwise mint, share `record_index[0]` with every other
        // zero-id grant, and consume a tombstone slot on revoke. The
        // check runs after the seal verifies, so an unsealed record
        // cannot steer the refusal. The message matches the parser's.
        if record.record_id == [0u8; 32] {
            return Err(Error::persistence("the record id is not a record id"));
        }
        // (rework 10, L1) The zero id is only one of the parser's
        // invariants: `CapabilityRecord::from_json` also refuses a lease
        // without a deadline, a deadline without a lease, a zero or
        // duplicate ancestor id, and an ancestor list past
        // `MAX_LINEAGE_DEPTH` — and the restore path enforced none of
        // them, so a sealed lease-without-deadline record restored with
        // no deadline at all. Re-parse the record's own canonical
        // rendering after the seal verifies: the rendering is canonical
        // by construction, so the only refusals this can produce are the
        // parser's field validations, each naming a condition the
        // restore refuses later anyway (or one of the L1 conditions).
        // The parsed record is discarded; the already-sealed value
        // stays the authority.
        crate::persistence::CapabilityRecord::from_json(&record.to_json())?;
        // The binding is about the caller, so it is reported before any state
        // of this kernel: a wrong peer learns nothing about whether a record id
        // was tombstoned (round 4, #3). A record that names no peer would
        // restore for anyone.
        let Some(bound) = record.bound_to else {
            return Err(Error::Identity("the record names no peer"));
        };
        if !crate::identity::matches(
            crate::identity::presented_fingerprint(Some(peer.identity())),
            bound,
        ) {
            return Err(Error::Identity("the record is bound to a different peer"));
        }
        {
            let kernel = self.cell.borrow();
            if kernel.revoked_records.contains(&record.record_id) {
                return Err(Error::Revoked(record_token(&record.record_id)));
            }
            // RPC-01: the record seals the record ids of every ancestor the
            // exported capability stood under. A tombstone on any of them
            // is a kill switch on the whole subtree, and it must reach a
            // restore even after every handle to the ancestor is dropped —
            // a dropped ancestor is absent from the registry, so no
            // live-cap check can see it. The check runs before the store
            // claim, like every other deterministic refusal here. A
            // record sealed before this field existed carries an empty
            // list and restores under the old rule (own id only).
            // Cross-kernel, the tombstone reaches this kernel the same way
            // every kill list does: the deployment replays it with
            // `tombstone_record` before the restore.
            if let Some(tombstoned) = record
                .ancestor_record_ids
                .iter()
                .find(|id| kernel.revoked_records.contains(*id))
            {
                return Err(Error::Revoked(record_token(tombstoned)));
            }
            // (rework 5, #7) As in `reseal_capability_record`: the pin
            // may already be gone — released when a sealed ancestor was
            // tombstoned — but the refusal is still a revocation.
            if kernel.ancestor_tombstoned_pins.contains(&record.record_id) {
                return Err(Error::Revoked(record_token(&record.record_id)));
            }
        }
        // The record's deadline is sealed, and this kernel can read it in its
        // own domain: if it has passed, the record can never be restored
        // again on this kernel, so release its export pin now and refuse
        // here with the deadline (rework 10, L3) (R2-PERSIST-02). But the release
        // is gated on the PIN's own sealed deadline, not the presented
        // one (rework 4, #1): the presented deadline is sealed by
        // whichever key is accepted, including the previous key during
        // the rotation window, so a forged expired record releases
        // nothing here. The chain reservation goes only when the shared
        // store witnesses that the record was never restored elsewhere
        // (rework 5, #3: the presented payload's digest is not the gate —
        // the store witness is keyed by record id, not by payload):
        // expiry proves it can never be spent in the future, not that it
        // was never spent in the past, and another kernel may have restored
        // it before the deadline and still hold its grant (review #1). With
        // no store to ask, or when the store reports restored (or cannot
        // answer, since `is_restored` defaults to `true`), the pin is
        // released and the reservation stays. This runs after the seal, the
        // binding and the tombstone checks above, so a wrong peer and a
        // tombstoned record (whose pin is already gone, and whose
        // reservation stays because another kernel may hold the restored
        // grant) trigger no release; a forged record that is also expired
        // releases nothing here, and the deadline refusal here still
        // applies (the pin witness runs after the attrs validation,
        // before the claim); and before the "already live"
        // check below, so an expired record whose exporting handle is still
        // live is released too — that is the common case. The expiry branch
        // further down stays as a second chance for a record whose deadline
        // passes between the two clock refreshes. A record
        // this kernel never exported has no pin here and this is a no-op.
        // The store is consulted with no kernel borrow held: a store may
        // call back into this `Agent`.
        let expired = {
            let mut kernel = self.cell.borrow_mut();
            refresh_clock(&mut kernel);
            let now = kernel.now_ms;
            record.expires_at.is_some_and(|expires_at| {
                record.wall_clock == kernel.wall_clock && now >= expires_at
            })
        };
        if expired {
            let never_restored = store
                .as_deref()
                .map(|store| !store.is_restored(&record.record_id))
                .unwrap_or(false);
            let mut kernel = self.cell.borrow_mut();
            release_expired_pin(&mut kernel, record, never_restored);
            // (rework 10, L3) The refusal happens HERE, before the
            // pre-claim helper below: the release above drops the pin,
            // so the helper would otherwise answer "no longer
            // outstanding" for a record whose deadline has passed — the
            // post-claim and final sites answer expiry first, and
            // ADR-0010 says a passed deadline is the refusal. The
            // deadline arm further down stays as a second chance for a
            // record whose deadline passes between the two clock
            // refreshes.
            return Err(Error::persistence("the record's deadline has passed"));
        }
        {
            let kernel = self.cell.borrow();
            // (rework 9, F3) One shared order with the post-claim and
            // final re-checks (restored -> live -> stranded): the
            // hand-rolled pre-claim copies were reversed (live before
            // restored), so a record that is both restored here and live
            // answered "already live" before the claim and "already
            // restored" after it. The helper keeps the indexed lookup (a
            // scan of every capability made a restore set quadratic at the
            // ceiling, R-12 round 8, F5). The ceiling checks stay where
            // they are, below.
            check_restore_still_outstanding(&kernel, &record.record_id)?;
            if kernel.restored_records.len() >= kernel.record_id_ceiling {
                return Err(Error::BudgetExceeded("records"));
            }
            // A restore is a durable mint, so it obeys the same tombstone
            // budget: without this a restore/revoke cycle grew the set past
            // what a mint could ever create (round 40, residual R-3).
            if durable_ceiling_reached(&kernel) {
                return Err(Error::BudgetExceeded("tombstones"));
            }
        }
        let provider = {
            let kernel = self.cell.borrow();
            let mut matches = kernel
                .facts
                .iter()
                .filter(|(_, facts)| facts.name == record.provider)
                .map(|(id, _)| *id);
            let first = matches
                .next()
                .ok_or_else(|| Error::persistence("the record names an unknown provider"))?;
            if matches.next().is_some() {
                return Err(Error::persistence(
                    "the record's provider name is ambiguous",
                ));
            }
            first
        };
        // A bounded deadline is expressed in the exporting kernel's clock
        // domain; interpreting it in the other mode turns a short lease into
        // an effectively unbounded one.
        if record.expires_at.is_some() && record.wall_clock != self.uses_wall_clock() {
            return Err(Error::persistence(
                "the record's clock mode differs from this kernel's",
            ));
        }
        let now = {
            let mut kernel = self.cell.borrow_mut();
            refresh_clock(&mut kernel);
            kernel.now_ms
        };
        // The absolute deadline is compared in its own domain only, and a
        // virtual clock has a different epoch in every kernel. Refusing a record
        // whose deadline already passed therefore denies a live credential when
        // the restorer's virtual clock is ahead; restoring it on the lease alone
        // would instead hand a *fresh* lease to a record that expired in its own
        // domain. Refusing is the safe side, and ADR-0015 records it.
        let ttl_ms = match record.expires_at {
            // (rework 10, L3) Second chance: the primary expiry refusal is
            // above, before the pre-claim helper; this arm fires only for a
            // deadline that passes between the two clock refreshes.
            Some(expires_at) if expires_at <= now => {
                // The record can never be restored again on this kernel, so
                // release its export pin instead of leaking it for the
                // kernel's lifetime (R2-PERSIST-02). The release is gated
                // on the PIN's own sealed deadline, not the presented one
                // (rework 4, #1): the presented deadline is sealed by
                // whichever key is accepted, including the previous key,
                // so a forged expired record releases nothing here — the
                // pin is this kernel's own export state, and only its own
                // deadline is trusted for the release. A record this kernel
                // never exported has no pin here and this is a no-op. The
                // chain reservation goes only when the shared store
                // witnesses that the record was never restored elsewhere
                // (review #1; rework 5, #3: the presented payload's digest
                // is not the gate): expiry proves it can never be spent in the
                // future, not that it was never spent in the past. With no
                // store, or when the store reports restored (or cannot
                // answer), the pin is released and the reservation stays.
                let never_restored = store
                    .as_deref()
                    .map(|store| !store.is_restored(&record.record_id))
                    .unwrap_or(false);
                let mut kernel = self.cell.borrow_mut();
                release_expired_pin(&mut kernel, record, never_restored);
                return Err(Error::persistence("the record's deadline has passed"));
            }
            Some(expires_at) => {
                // Two wall clocks share an epoch, but the absolute deadline
                // alone would still stretch the lease across a restart, so the
                // sealed remaining lifetime is the ceiling.
                let Some(lease) = record.lease_ms else {
                    return Err(Error::persistence("a bounded record carries no lease"));
                };
                Some((expires_at - now).min(lease))
            }
            None => None,
        };
        // (rework 5, #4) The restored absolute deadline is fixed HERE,
        // before the provider and store callouts below: `mint_restored`
        // used to recompute `now_ms + ttl` after them, so a callout that
        // advanced the clock stretched the sealed deadline past the
        // original — a restored capability that outlived its record. The
        // mint takes this absolute value directly.
        let restored_expires_at = ttl_ms.map(|ttl| now.saturating_add(ttl));
        // (rework 13, #2) The rework-12 belt-and-braces `ttl_ms == Some(0)`
        // arm that stood here is deleted: it could never execute. `ttl_ms`
        // is `Some(0)` only when the sealed lease is 0, and the re-parse
        // above already refuses `lease_ms: Some(0)` — the parser owns the
        // boundary (`from_json`, "a record carries a zero lease"), and the
        // zero-lease test exercises the parser, not this arm. The arm was
        // a live second layer only with the parser check removed (verified
        // in rework 13: parser-only break, test still passed 1/0); with the
        // parser intact it was dead code of the same shape rework 10
        // already deleted once.
        // A record whose budget disables a ceiling is not restorable; it is a
        // durable refusal, not a bad argument from the caller.
        record
            .budget
            .check()
            .map_err(|_| Error::persistence("the record's budget disables a ceiling"))?;
        let attrs = record.attrs(ttl_ms);
        // Every deterministic refusal the mint would apply is settled before
        // the claim, except the ceiling re-checks (rework 10, L4): a
        // registry at its ceiling or a malformed method name used to burn
        // the record's single-use claim for a transient refusal, so the
        // credential could never be restored even after capacity freed
        // (round 41, F7). The ceilings cannot be settled here — a
        // provider/store callback between this point and the mint can fill
        // the set, so the record-id ceiling and the durable-tombstone
        // ceiling are re-checked at the last point before minting, and
        // `MAX_CAPS` is re-checked inside `mint_restored`. A refusal at
        // any of those re-checks spends the claim, fail-closed: the record
        // cannot be restored again from that store (ADR-0010).
        if !peer.can_bind() {
            return Err(Error::Identity("the peer cannot be bound"));
        }
        check_binding(&attrs)?;
        if attrs.methods.is_empty() {
            return Err(Error::InvalidArgument("capability grants no methods"));
        }
        check_method_names(&attrs)?;
        // (rework 10, L2) The stranded check that used to sit here is gone:
        // it tested the identical predicate as the pre-claim helper
        // (`check_restore_still_outstanding`, above), with no callout or
        // state change between them, so the block was unreachable and the
        // "defence in depth" comment claimed a second layer that did not
        // exist. The check lives in the helper, at the pre-claim, post-claim
        // and final sites — no test can distinguish the deleted block, which
        // is the finding.
        // The pin witness (R2-PERSIST-05 rework 3, #1): the re-seal is not
        // the only path that mints authority from a sealed record — restore
        // is, and until now it never consulted the pin's payload binding.
        // When this kernel exported the record it still holds the pin, so
        // a record sealed under the previous key with attacker-chosen
        // fields is refused here, before the store claim, exactly as at
        // re-seal: the sealed ancestor list the pin recorded is checked
        // against the tombstone set first — a stripped list is caught with
        // `rpc/revoked`, not the payload code — then the seal-material
        // digest, then the budget against the export's reservation (a
        // restored grant is minted from the record's budget, so a budget
        // past the reservation would mint a second copy of the grant).
        // It runs AFTER the attrs validation above, not before it: a
        // record that fails its own ceilings is refused with the ceiling
        // code (RPC-07), not the forgery code — validity before
        // provenance. The seal, binding and tombstone checks above still
        // run first, and no kernel borrow is held past this block: the
        // claim and the mint below run without one, as before. The expiry
        // branches above already gated any pin release on the pin's own
        // sealed deadline (rework 4, #1), so a forged expired record
        // cannot release the pin before this block runs; and a record
        // this kernel exported whose pin is gone is refused by the
        // pre-claim helper as no longer outstanding. A record this kernel
        // never exported
        // has no pin, and the check cannot apply to it: a forged record
        // with a fresh id restores while the window is open (residual
        // R1, ADR-0010).
        {
            let kernel = self.cell.borrow();
            if let Some(pin) = kernel.record_pins.get(&record.record_id) {
                if let Some(tombstoned) = pin
                    .ancestor_record_ids
                    .iter()
                    .find(|id| kernel.revoked_records.contains(*id))
                {
                    return Err(Error::Revoked(record_token(tombstoned)));
                }
                if *blake3::hash(&record.seal_material()).as_bytes() != pin.seal_material {
                    return Err(Error::persistence(
                        "the record's sealed fields differ from the record this kernel exported",
                    ));
                }
                if record.budget.max_calls > pin.reserved_calls {
                    return Err(Error::persistence(
                        "the record's max_calls exceeds the reservation this kernel exported",
                    ));
                }
                if record.budget.max_bytes > pin.reserved_bytes {
                    return Err(Error::persistence(
                        "the record's max_bytes exceeds the reservation this kernel exported",
                    ));
                }
            }
        }
        {
            let kernel = self.cell.borrow();
            // `facts` is the registry: it survives a dispatch checking the
            // provider out, so a provider that mints for itself from `invoke`
            // is registered (R-17 round 4, #7).
            if !kernel.facts.contains_key(&provider) {
                return Err(Error::InvalidArgument("unknown provider"));
            }
            if kernel.caps.len() >= MAX_CAPS {
                return Err(Error::BudgetExceeded("caps"));
            }
        }
        // R2-BND-03: the record's sealed content hash binds the credential to
        // the module it was exported for. A restore onto a provider that holds
        // a different module at the same object id — or no module at all — is
        // a rebind, not a restore. The check runs before the claim, like every
        // other deterministic refusal: a hash refusal must not burn the
        // record's single use. A record that seals a hash but names a provider
        // that serves no modules cannot be verified, so it is refused rather
        // than restored on trust. A record sealed before the hash existed
        // restores under the migration rule: the object must exist on a module
        // provider (the dead-credential half), but the hash cannot be checked
        // — a deployment that needs the binding re-exports it.
        match (
            record.content_hash,
            self.module_identity(provider, record.object)?,
        ) {
            (Some(expected), ModuleIdentity::Hash(actual)) if actual == expected => {}
            (Some(_), ModuleIdentity::Hash(_)) => {
                return Err(Error::persistence(
                    "the record's module does not match the module installed on this provider",
                ));
            }
            (Some(_), ModuleIdentity::NoSuchObject) => {
                return Err(Error::persistence(
                    "the record's module is not installed on this provider",
                ));
            }
            (Some(_), ModuleIdentity::NotAModuleProvider) => {
                return Err(Error::persistence(
                    "the record names a module but the provider does not serve modules",
                ));
            }
            (None, ModuleIdentity::NoSuchObject) => {
                return Err(Error::persistence(
                    "the record's module is not installed on this provider",
                ));
            }
            (None, _) => {}
        }
        // The export pin remembers where the credential stood. A record
        // restored on another kernel has no local pin, so its grant starts a
        // new tree there, which is correct: no ancestor of it is live here.
        let lineage = self
            .cell
            .borrow()
            .record_pins
            .get(&record.record_id)
            .map(|pin| {
                // The exporter's own ancestors, then the exporter: the restored
                // copy stands exactly where the exported capability stood, so
                // every walk that reaches one reaches the other.
                let mut lineage = pin.lineage.clone();
                lineage.push(pin.cap);
                lineage
            })
            .unwrap_or_default();
        // Every deterministic refusal the mint would apply is settled before
        // the claim, and the chain depth is one of them: a 64-generation chain
        // yields a 65-link restore, which the mint refuses after the claim had
        // already spent the credential (round 45, F-2).
        if lineage.len() >= MAX_LINEAGE_DEPTH {
            return Err(Error::Escalation("capability chain is too deep"));
        }
        // Claim the record *before* minting, and make the claim durable
        // before the grant exists. `claim` is atomic where the store can
        // make it so: a check-then-mark pair let two processes restore one
        // record into two grants, and the second grant's budget was a second
        // copy that no revocation reached. A claim left behind by a failed mint
        // is fail-closed: the record is spent, not duplicated.
        // Durability (R2-PERSIST-04): `claim` alone is not enough. A
        // buffered file-backed store returns `Ok` with the claim still in
        // userspace, and a crash loses it, so the next kernel restores the
        // record again. `sync` runs after `claim` and before the mint, so a
        // store that buffers must flush + fsync here and a store whose
        // `claim` already commits answers with a no-op. The sync runs
        // before the mint (not after it, as the audit's defence-in-depth
        // note suggests): a failed `sync` then refuses the restore with no
        // grant to unwind, and a claim that landed is spent, fail-closed.
        // A store that neither commits in `claim` nor flushes in `sync`
        // violates the `RecordStore` contract, and the kernel cannot save
        // it -- the regression test pins that boundary.
        if let Some(store) = store {
            store.claim(&record.record_id)?;
            store.sync()?;
        }
        // (rework 5, #4) Re-validate after the callouts, before the mint:
        // the provider's `module_identity` and the store's `claim`/`sync`
        // run with no kernel borrow held, and either may call back into
        // this `Agent` — advancing the clock, tombstoning the record or an
        // ancestor, restoring the record, or releasing its pin. Every
        // deterministic refusal the pre-callout checks settled is settled
        // again here, against the clock as it stands now; a re-validation
        // failure refuses with the claim already spent (fail-closed, as a
        // failed mint would).
        {
            let mut kernel = self.cell.borrow_mut();
            refresh_clock(&mut kernel);
            let now = kernel.now_ms;
            if kernel.revoked_records.contains(&record.record_id) {
                return Err(Error::Revoked(record_token(&record.record_id)));
            }
            if let Some(tombstoned) = record
                .ancestor_record_ids
                .iter()
                .find(|id| kernel.revoked_records.contains(*id))
            {
                return Err(Error::Revoked(record_token(tombstoned)));
            }
            if kernel.ancestor_tombstoned_pins.contains(&record.record_id) {
                return Err(Error::Revoked(record_token(&record.record_id)));
            }
            if let Some(pin) = kernel.record_pins.get(&record.record_id) {
                if let Some(tombstoned) = pin
                    .ancestor_record_ids
                    .iter()
                    .find(|id| kernel.revoked_records.contains(*id))
                {
                    return Err(Error::Revoked(record_token(tombstoned)));
                }
            }
            // (rework 6, #1) The clock-domain equality check lives
            // after the content-hash re-verification, at the last point
            // before minting — see below. The expiry check here only
            // refuses when the domains still agree, so a flipped domain
            // falls through to that final check.
            if record.expires_at.is_some_and(|expires_at| {
                record.wall_clock == kernel.wall_clock && now >= expires_at
            }) {
                return Err(Error::persistence("the record's deadline has passed"));
            }
            // (rework 8, #3) The already-restored / already-live /
            // no-longer-outstanding checks, shared with the final F3 block
            // below — one helper, so the two sites cannot drift apart.
            check_restore_still_outstanding(&kernel, &record.record_id)?;
        }
        // (rework 6, #2) The seal-key / durable-policy re-validation
        // lives after the content-hash re-verification, at the last point
        // before minting — see below.
        // (rework 6, #4) Re-verify the content hash after the store
        // callouts, before minting: the store may call back into this
        // `Agent` and swap the module the record was exported for, and
        // the pre-callout check ran before the claim. The same match as
        // the pre-callout check, so a swapped module, a removed module,
        // or a provider that stopped serving modules all refuse here,
        // with the claim already spent (fail-closed, as any
        // re-validation failure after the claim).
        match (
            record.content_hash,
            self.module_identity(provider, record.object)?,
        ) {
            (Some(expected), ModuleIdentity::Hash(actual)) if actual == expected => {}
            (Some(_), ModuleIdentity::Hash(_)) => {
                return Err(Error::persistence(
                    "the record's module does not match the module installed on this provider",
                ));
            }
            (Some(_), ModuleIdentity::NoSuchObject) => {
                return Err(Error::persistence(
                    "the record's module is not installed on this provider",
                ));
            }
            (Some(_), ModuleIdentity::NotAModuleProvider) => {
                return Err(Error::persistence(
                    "the record names a module but the provider does not serve modules",
                ));
            }
            (None, ModuleIdentity::NoSuchObject) => {
                return Err(Error::persistence(
                    "the record's module is not installed on this provider",
                ));
            }
            (None, _) => {}
        }
        // (rework 6, #1) Re-run the clock-domain equality check from
        // before the callouts, at the last point before minting: the
        // content-hash re-verification above is itself a provider
        // callout, and a provider that flips the clock domain inside
        // `module_identity` must be caught here — a check placed before
        // it would miss exactly that flip. The store may also call back
        // into this `Agent` and flip the domain inside `claim`/`sync`
        // (the store is explicitly allowed to call back), and minting
        // after a flip would stamp the sealed deadline in the wrong
        // domain — a wall deadline read as a virtual one (expiry
        // bypass) or a virtual deadline read as a wall one (born
        // expired). Refuse, as the pre-callout check does. The `kernel`
        // borrow of the post-claim block is out of scope here, so the
        // check reads the domain through the public accessor (a fresh
        // borrow, the same value, at the last point before minting).
        if record.expires_at.is_some() && record.wall_clock != self.uses_wall_clock() {
            return Err(Error::persistence(
                "the record's clock mode differs from this kernel's",
            ));
        }
        // (rework 6, #2) Re-read the seal key and the durable policy
        // after the store callouts — and after the content-hash
        // re-verification above, which is itself a provider callout: a
        // provider that rotates the seal key or disables durable
        // capabilities inside `module_identity` must be caught here,
        // before minting, not at the post-claim block. The seal was
        // verified against the pre-callout key, so minting after a change
        // would mint under trust inputs that no longer hold. Any change
        // to the current key refuses, as does losing the previous key a
        // record verified under — a rotate therefore refuses too, because
        // the current key changed (the stricter reading; the record
        // carries the call for the next review to relax if it disagrees).
        // A set of the identical bytes with no window open changes
        // nothing and still mints; a set while a window is open closes
        // the window, which refuses only a record that verified under
        // the previous key.
        if !self.durable_capabilities_allowed() {
            return Err(Error::persistence(
                "durable capabilities are not enabled for this agent",
            ));
        }
        let key_now = self
            .record_key()
            .ok_or_else(|| Error::persistence("no record seal key is configured"))?;
        if key_now != key {
            return Err(Error::persistence(
                "the record seal key changed during the restore",
            ));
        }
        if verified_under_previous && self.previous_record_key() != previous_key {
            return Err(Error::persistence(
                "the record seal key changed during the restore",
            ));
        }
        // (rework 7, F3) Final expiry/tombstone re-validation after
        // the last provider callout, immediately before minting: the
        // content-hash re-verification above is itself a provider
        // callout, and a provider that dispatches inside
        // `module_identity` advances the virtual clock past the sealed
        // deadline, or revokes the exporter there — both after the
        // post-claim block ran its last expiry/tombstone checks. Minting
        // after either would mint an already-expired grant, or a grant
        // whose record id is already tombstoned, and burn the claim.
        // The deadline compared here is the absolute
        // `restored_expires_at` fixed before the callouts, against the
        // clock as it stands now; the domain was just re-checked above,
        // so the comparison reads the deadline in its own domain.
        // (rework 8, #3) The already-restored / already-live /
        // no-longer-outstanding checks are repeated here too, through
        // the shared helper: the post-claim block's comment claims
        // "Every deterministic refusal … is settled again here", and
        // this final block must hold that line as well. Defence in
        // depth today — the provider checkout in `module_identity`
        // makes a nested restore of the same record fail ("unknown
        // provider"), and every store callout runs before the
        // post-claim block, so no reachable double-mint could be
        // constructed — but a future callout after this block would
        // reopen it, so these checks stay at this last point before
        // minting. (rework 8, #4) The durable ceiling is re-checked
        // here too: a store/provider callback during the callouts can
        // push revoked + live durable to `MAX_TOMBSTONES`, and a
        // restore is a mint — the ADR's invariant is enforced at the
        // last point that can observe it, not just before the claim.
        {
            let mut kernel = self.cell.borrow_mut();
            refresh_clock(&mut kernel);
            let now = kernel.now_ms;
            if kernel.revoked_records.contains(&record.record_id) {
                return Err(Error::Revoked(record_token(&record.record_id)));
            }
            if let Some(tombstoned) = record
                .ancestor_record_ids
                .iter()
                .find(|id| kernel.revoked_records.contains(*id))
            {
                return Err(Error::Revoked(record_token(tombstoned)));
            }
            if kernel.ancestor_tombstoned_pins.contains(&record.record_id) {
                return Err(Error::Revoked(record_token(&record.record_id)));
            }
            if let Some(pin) = kernel.record_pins.get(&record.record_id) {
                if let Some(tombstoned) = pin
                    .ancestor_record_ids
                    .iter()
                    .find(|id| kernel.revoked_records.contains(*id))
                {
                    return Err(Error::Revoked(record_token(tombstoned)));
                }
            }
            if restored_expires_at.is_some_and(|expires_at| {
                record.wall_clock == kernel.wall_clock && now >= expires_at
            }) {
                return Err(Error::persistence("the record's deadline has passed"));
            }
            check_restore_still_outstanding(&kernel, &record.record_id)?;
            if durable_ceiling_reached(&kernel) {
                return Err(Error::BudgetExceeded("tombstones"));
            }
            // (rework 9, F1) Re-check the record-id ceiling at the last
            // point before minting, beside the durable-ceiling re-check: a
            // store/provider callback during the callouts can restore
            // records itself, and the outer restore already passed its
            // pre-claim ceiling check — without this, the mint would push
            // the restored set one past the ceiling per nesting level. A
            // refusal here spends the claim, as any re-validation failure
            // after the claim does (rework 10, L4).
            if kernel.restored_records.len() >= kernel.record_id_ceiling {
                return Err(Error::BudgetExceeded("records"));
            }
        }
        let restored = self.mint_restored(
            peer,
            provider,
            record.object,
            attrs,
            RestoreProvenance {
                lineage: &lineage,
                ancestor_record_ids: &record.ancestor_record_ids,
                expires_at: restored_expires_at,
            },
        )?;
        // A restore under the previous key is a migration in progress, not a
        // plain restore: the operator watches this event drain to know when
        // the previous key can be retired (R2-PERSIST-05). It is emitted
        // beside `CapRestored`, which `mint_restored` already pushed.
        if verified_under_previous {
            self.cell
                .borrow_mut()
                .push_event(Event::CapRestoredUnderPreviousSealKey(restored.id()));
        }
        self.cell
            .borrow_mut()
            .restored_records
            .insert(record.record_id);
        // The record is spent and the restored capability now holds the object:
        // release exactly this record's pin (round 32, #3; round 38, F1). A
        // failed mint above left the pin in place, the fail-closed side.
        release_pin(&mut self.cell.borrow_mut(), record.record_id);
        // Keep the record identity: a revocation that reaches this capability
        // must tombstone the same record id the credential carries. The
        // reverse index moves with it (round 47, F3).
        {
            let mut kernel = self.cell.borrow_mut();
            let old = kernel
                .caps
                .get(&restored.id())
                .map(|live| live.record_id)
                .unwrap_or(record.record_id);
            if let Some(live) = kernel.caps.get_mut(&restored.id()) {
                live.record_id = record.record_id;
            }
            if old != record.record_id {
                if let Some(ids) = kernel.record_index.get_mut(&old) {
                    ids.remove(&restored.id());
                    if ids.is_empty() {
                        kernel.record_index.remove(&old);
                    }
                }
                kernel
                    .record_index
                    .entry(record.record_id)
                    .or_default()
                    .insert(restored.id());
            }
        }
        Ok(restored)
    }

    /// The kernel's current logical time, in milliseconds.
    ///
    /// Always monotonic. In the default (virtual) mode it advances by one
    /// simulated round trip per dispatch; in wall-clock mode it tracks
    /// `SystemTime` and never moves backwards.
    pub fn now_ms(&self) -> u64 {
        self.cell.borrow().now_ms
    }

    /// Select the clock the kernel uses for deadlines.
    ///
    /// The default is virtual: deterministic and replayable. Wall-clock mode is
    /// for a long-running agent that mints capabilities whose lifetime must
    /// follow real time. Enabling it jumps `now_ms` forward to the wall clock
    /// (never backwards), so a pending deadline can only expire earlier, never
    /// later. Disabling it keeps the current time and returns to simulated
    /// advancement.
    pub fn use_wall_clock(&self, enabled: bool) {
        let mut kernel = self.cell.borrow_mut();
        kernel.wall_clock = enabled;
        if enabled {
            kernel.now_ms = kernel.now_ms.max(wall_now_ms());
        }
    }

    /// Whether the kernel follows the wall clock.
    pub fn uses_wall_clock(&self) -> bool {
        self.cell.borrow().wall_clock
    }

    /// Whether durable capability minting is allowed.
    pub fn durable_capabilities_allowed(&self) -> bool {
        self.cell.borrow().allow_durable
    }

    /// Mint a first-generation capability.
    ///
    /// When the attributes carry no tool policy, the provider's policy is
    /// attached instead (RPC-41): a capability over an MCP, HTTP or process
    /// tool always carries the gate its adapter declares, unless the minter
    /// supplied an explicit policy, which wins. A durable mint is refused
    /// when the sealed record it would produce would pass
    /// `MAX_RECORD_BYTES` (rework 12, #7), and every attenuation re-checks
    /// the same bound with the child's ancestor list (rework 13, #1):
    /// the mint/attenuate size bound no longer makes a grant unexportable on its own.
    /// The claim is that far only: the export's own refusals still apply — a
    /// restored grant, an ambiguous provider name, a module provider with no
    /// module at the object, and the record-id ceiling (rework 14, #1) — as do
    /// the earlier exclusions: an unbound durable grant can never export (export
    /// refuses a record that names no peer), and neither can a grant whose
    /// deadline already passed — including a `ttl_ms: Some(0)` mint, which
    /// is born expired.
    pub fn mint(
        &self,
        provider: ProviderId,
        object: u64,
        mut attrs: CapAttrs,
    ) -> Result<CapHandle> {
        if attrs.persistence == crate::cap::CapPersistence::Durable
            && !self.cell.borrow().allow_durable
        {
            return Err(Error::persistence(
                "durable capabilities are not enabled for this agent",
            ));
        }
        attrs.budget.check()?;
        check_binding(&attrs)?;
        if attrs.methods.is_empty() {
            return Err(Error::InvalidArgument("capability grants no methods"));
        }
        let mut kernel = self.cell.borrow_mut();
        // `facts` is the registry, as in `Agent::mint` (R-17 round 4, #7).
        if !kernel.facts.contains_key(&provider) {
            return Err(Error::InvalidArgument("unknown provider"));
        }
        // RPC-41: a tool provider's policy is the default, not an opt-in.
        // Minting a capability over an MCP, HTTP or process tool without
        // attaching the provider's policy left the kernel's tool-policy gate
        // with nothing to enforce -- only the method set and the budget
        // applied -- so an oversized tool argument sailed through. The
        // policy is captured at registration, and mint attaches it here
        // when the minter did not supply one; an explicit policy wins.
        // The name validation runs after the attach, so a hostile
        // provider's tool names get the same refusal as a minter-supplied
        // policy's: a policy naming more than 64 tools, or a name the wire
        // cannot carry, refuses the mint. Refusal precedence changes by one
        // step: an unknown provider is now reported before an invalid
        // method name.
        if attrs.tool_policy.is_none() {
            if let Some(policy) = kernel
                .facts
                .get(&provider)
                .and_then(|facts| facts.tool_policy.clone())
            {
                attrs.tool_policy = Some(policy);
            }
        }
        check_method_names(&attrs)?;
        // (rework 12, #7) A durable grant whose sealed record would pass
        // `MAX_RECORD_BYTES` is refused here, at mint, not at export: the
        // count ceiling bounds how many names a grant carries, not how long
        // they are, so 64 near-1024-byte methods mint fine and then fail
        // every export at the re-parse — a grant that can never be exported.
        // The probe measures the record the export would build (fields the
        // mint cannot know taken at their largest); it runs after the
        // provider-policy attach above, so the measured policy is the final
        // one, and before any state is consumed (no serial, no meter, no
        // cap), so the refusal burns nothing. Non-durable grants never
        // touch a record and are unaffected. `attenuate` re-checks the same
        // bound with the child's ancestor list (rework 13, #1): each
        // attenuation appends one ancestor id, so the mint bound alone
        // cannot keep a near-ceiling grant exportable.
        if attrs.persistence == crate::cap::CapPersistence::Durable {
            let provider_name = kernel
                .facts
                .get(&provider)
                .map(|facts| facts.name.clone())
                .ok_or(Error::InvalidArgument("unknown provider"))?;
            let expires_at = attrs.ttl_ms.map(|ttl| kernel.now_ms.saturating_add(ttl));
            let record_len = crate::persistence::CapabilityRecord::fresh_durable_record_len(
                &provider_name,
                object,
                &attrs,
                expires_at,
                attrs.ttl_ms,
                kernel.wall_clock,
                0,
            );
            if record_len > crate::persistence::MAX_RECORD_BYTES {
                return Err(Error::InvalidArgument(
                    "a durable capability's record would exceed its size ceiling",
                ));
            }
        }
        if kernel.caps.len() >= MAX_CAPS {
            return Err(Error::BudgetExceeded("caps"));
        }
        if attrs.persistence == crate::cap::CapPersistence::Durable
            && durable_ceiling_reached(&kernel)
        {
            return Err(Error::BudgetExceeded("tombstones"));
        }
        // RPC-02: a fixed secret restarts serials at 0, so a restart
        // followed by a kill-list replay would re-issue a tombstoned
        // record id. Skip past any serial whose record id the kill list
        // already holds, so a fresh mint never resurrects a revoked
        // credential.
        let serial = skip_tombstoned_serials(&mut kernel, None);
        kernel.next_serial += 1;
        let id = CapId::derive(&kernel.secret, serial, None);
        let expires_at = attrs.ttl_ms.map(|ttl| kernel.now_ms.saturating_add(ttl));
        let mut record = CapRecord::new(id, provider, object, attrs.clone());
        record.expires_at = expires_at;
        record.wall_clock = kernel.wall_clock;
        record.record_id = CapId::derive_record(&kernel.secret, serial, None);
        kernel.meters.insert(id, BudgetMeter::new(attrs.budget));
        kernel.insert_cap_record(record);
        kernel.push_event(Event::CapMinted { cap: id, provider });
        Ok(CapHandle::new(Rc::clone(&self.control), id))
    }

    /// Mint a capability bound to one admitted peer.
    ///
    /// The binding is recorded on the capability and enforced at dispatch: the
    /// same id presented by another peer, or with no identity, is refused with
    /// `rpc/identity`. The parameter is an [`AdmittedIdentity`]: an identity
    /// `admit` accepted, which for a certificate peer means a transport verified
    /// the chain - `admit` refuses an unverified certificate identity (RPC-55).
    pub fn mint_bound(
        &self,
        peer: &AdmittedIdentity,
        provider: ProviderId,
        object: u64,
        attrs: CapAttrs,
    ) -> Result<CapHandle> {
        if !peer.can_bind() {
            return Err(Error::Identity(
                "cannot bind a capability to an unauthenticated peer",
            ));
        }
        if attrs
            .bound_to
            .is_some_and(|bound| !crate::identity::matches(Some(peer.fingerprint()), bound))
        {
            return Err(Error::Identity(
                "the capability is already bound to a different peer",
            ));
        }
        // One trust check is enough: the second `can_bind` here was unreachable
        // (round 6, F7).
        self.mint(provider, object, attrs.bound_to(peer.fingerprint()))
    }

    /// Mint a restored capability, bypassing the tombstone ceiling.
    ///
    /// A restore adds no tombstone and consumes no new record id, so a full
    /// kill list must not turn a valid credential into a budget error.
    fn mint_restored(
        &self,
        peer: &AdmittedIdentity,
        provider: ProviderId,
        object: u64,
        attrs: CapAttrs,
        provenance: RestoreProvenance<'_>,
    ) -> Result<CapHandle> {
        if !peer.can_bind() {
            return Err(Error::Identity(
                "cannot bind a capability to an unauthenticated peer",
            ));
        }
        let attrs = attrs.bound_to(peer.fingerprint());
        attrs.budget.check()?;
        check_binding(&attrs)?;
        if attrs.methods.is_empty() {
            return Err(Error::InvalidArgument("capability grants no methods"));
        }
        check_method_names(&attrs)?;
        if provenance.lineage.len() >= MAX_LINEAGE_DEPTH {
            return Err(Error::Escalation("capability chain is too deep"));
        }
        let mut kernel = self.cell.borrow_mut();
        // `facts` is the registry, as in `Agent::mint` (R-17 round 4, #7).
        if !kernel.facts.contains_key(&provider) {
            return Err(Error::InvalidArgument("unknown provider"));
        }
        // (rework 10, L4) The `MAX_CAPS` re-check, mirroring the pre-claim
        // check: a provider/store callback between the two can fill the
        // capability set, and a refusal here spends the claim.
        if kernel.caps.len() >= MAX_CAPS {
            return Err(Error::BudgetExceeded("caps"));
        }
        // A revoked ancestor's subtree was already revoked, and
        // `revoke_subtree` does not descend into a revoked node: a restore
        // linked under one would be a live child no revocation could reach.
        // This live check catches an ancestor still in the registry; a
        // dropped ancestor is caught earlier, in
        // `restore_capability_with`, against the record's sealed
        // ancestor list (RPC-01). Both stay: neither subsumes the other.
        // (R-12 round 8, F7).
        for ancestor in provenance.lineage {
            if kernel
                .caps
                .get(ancestor)
                .is_some_and(|record| record.revoked)
            {
                return Err(Error::Revoked(cap_token(*ancestor)));
            }
        }
        // RPC-02: as in `mint` — the derived record id is transient
        // here (restore overwrites it with the record's own id), but
        // the serial must still not be one the kill list holds.
        let serial = skip_tombstoned_serials(&mut kernel, None);
        kernel.next_serial += 1;
        let id = CapId::derive(&kernel.secret, serial, None);
        // The absolute deadline was fixed before the callouts, in
        // `restore_capability_with` (rework 5, #4): recomputing it here
        // from the live clock would let a callout that advanced the clock
        // stretch the sealed deadline.
        let mut record = CapRecord::new(id, provider, object, attrs.clone());
        record.expires_at = provenance.expires_at;
        record.wall_clock = kernel.wall_clock;
        record.record_id = CapId::derive_record(&kernel.secret, serial, None);
        if let Some(parent) = provenance.lineage.last() {
            record.parent = Some(*parent);
        }
        record.tree_ancestors = provenance.lineage.to_vec();
        // The restored grant stands under the same ancestors the exported
        // record did, so a later export of this capability seals the same
        // list (and a later attenuation extends it): the kill switch keeps
        // reaching through restores (RPC-01).
        record.ancestor_record_ids = provenance.ancestor_record_ids.to_vec();
        // The restored grant stands where the exported capability stood: it is
        // linked under every ancestor still live, so `revoke` and
        // `reintroduce_to`, which walk the child index, reach it (round 44,
        // F-1). Without this a revoked parent left a live restored copy behind,
        // and the peer a rotation retired kept its grant.
        //
        // The link is the child index only: `lineage` also drives budget
        // charging, and the export already reserved this grant out of every
        // ancestor's meter, so charging them again would refuse a call the
        // record is entitled to.
        kernel.meters.insert(id, BudgetMeter::new(attrs.budget));
        kernel.insert_cap_record(record);
        for ancestor in provenance.lineage {
            // The same edge `attenuate` builds: the child index entry and the
            // ancestor's descendant count, which is what keeps the ancestor's
            // record and meter alive while a descendant can call through it.
            if let Some(parent_record) = kernel.caps.get_mut(ancestor) {
                parent_record.descendants = parent_record.descendants.saturating_add(1);
            }
            if kernel.caps.contains_key(ancestor) {
                kernel.children.entry(*ancestor).or_default().insert(id);
            }
        }
        kernel.push_event(Event::CapMinted { cap: id, provider });
        // A restore is a mint of a sealed record: the trace names both, so an
        // operator reading only this tape sees where the authority came from.
        kernel.push_event(Event::CapRestored(id));
        Ok(CapHandle::new(Rc::clone(&self.control), id))
    }

    /// The wire view of a capability this kernel minted.
    ///
    /// A caller that builds a transport envelope itself (RELAY-7's document
    /// adapter) needs the descriptor the kernel would send: id, methods,
    /// budget, read-only/redaction flags, and path scope. The descriptor
    /// grants nothing on the peer; the registry remains the authority.
    pub fn descriptor(&self, cap: &CapHandle) -> Result<crate::wire::CapDescriptor> {
        self.descriptor_inner(cap, None)
    }

    /// The descriptor for a specific method, with the method grant and the
    /// provider surface checked at issue time.
    ///
    /// A caller that builds a transport envelope itself must not put a
    /// capability on the wire for a method it does not grant. Lane byte and
    /// call accounting stays the host's responsibility on that path; the
    /// normal queued call is still the preferred route.
    pub fn descriptor_for(
        &self,
        cap: &CapHandle,
        method: &str,
    ) -> Result<crate::wire::CapDescriptor> {
        self.descriptor_inner(cap, Some(method))
    }

    fn descriptor_inner(
        &self,
        cap: &CapHandle,
        method: Option<&str>,
    ) -> Result<crate::wire::CapDescriptor> {
        let mut kernel = self.cell.borrow_mut();
        refresh_clock(&mut kernel);
        let record = kernel
            .caps
            .get(&cap.id())
            .ok_or(Error::UnknownCapability(cap_token(cap.id())))?;
        // A descriptor is permission to put this capability on the wire, so
        // liveness is re-checked at issue time, not only at dispatch:
        // revoked, expired, or clock-mode-mismatched capabilities get no
        // descriptor at all.
        if record.revoked {
            return Err(Error::Revoked(cap_token(cap.id())));
        }
        if let Some(expires_at) = record.expires_at {
            if record.wall_clock != kernel.wall_clock || kernel.now_ms >= expires_at {
                return Err(Error::Revoked(cap_token(cap.id())));
            }
        }
        if let Some(method) = method {
            if !record.attrs.grants(method) {
                return Err(Error::MethodNotGranted {
                    method: method.to_string(),
                });
            }
            let facts = kernel.facts.get(&record.provider).ok_or(Error::Provider {
                code: "rpc/provider".to_string(),
            })?;
            if !facts.has_method(method) {
                return Err(Error::MethodNotGranted {
                    method: method.to_string(),
                });
            }
            if record.attrs.read_only && facts.mutates(method) {
                return Err(Error::ReadOnly);
            }
        }
        Ok(crate::wire::CapDescriptor::from_attrs(
            record.id,
            &record.attrs,
        ))
    }

    /// Introduce an existing capability to an admitted peer.
    ///
    /// Binds the capability to that peer's authenticated fingerprint and returns
    /// the descriptor to send over the transport. A capability already bound to
    /// a different peer is refused rather than rebound, so a peer can never move
    /// authority between principals. The *owning* handle may later rotate the
    /// binding with [`Agent::reintroduce_to`]; that is the granting principal
    /// withdrawing and re-placing its own grant, not a second introduction
    /// (ADR-0017, R-17 round 3, L-2).
    pub fn introduce_to(
        &self,
        cap: &CapHandle,
        peer: &AdmittedIdentity,
    ) -> Result<crate::wire::CapDescriptor> {
        if !peer.can_bind() {
            return Err(Error::Identity(
                "cannot introduce a capability to an unauthenticated peer",
            ));
        }
        // Trust level and fingerprint shape are different questions: a
        // zero or loopback digest would be a wildcard binding
        // (round 4, F2).
        if !crate::identity::bindable(peer.fingerprint()) {
            return Err(Error::Identity(
                "cannot bind a capability to an unbindable fingerprint",
            ));
        }
        // Introducing authority requires holding it: an imported handle is a
        // borrowed id, not ownership. A channel message shows ids, so without
        // this a receiver could bind the sender's capability to a peer of its
        // choosing and lock the owner out.
        if !cap.is_owning() {
            return Err(Error::Identity(
                "an imported handle cannot introduce authority",
            ));
        }
        let fingerprint = peer.fingerprint();
        let mut kernel = self.cell.borrow_mut();
        refresh_clock(&mut kernel);
        let (revoked, state, already_bound) = {
            let record = kernel
                .caps
                .get(&cap.id())
                .ok_or(Error::UnknownCapability(cap_token(cap.id())))?;
            (
                record.revoked,
                liveness(&kernel, record),
                record.attrs.bound_to,
            )
        };
        match state {
            Liveness::Live => {}
            Liveness::Dead => {
                // A revocation is not an expiry: an introduction retry must not
                // stamp `cap.expired` for a lease that never ended
                // (round 6, F1).
                if !revoked {
                    kernel.push_event(Event::CapExpired(cap.id()));
                }
                return Err(Error::Revoked(cap_token(cap.id())));
            }
            // Not an expiry: the capability may be live in the domain that
            // minted its deadline, so binding it here would move authority this
            // clock cannot judge (round 5, F2).
            Liveness::ForeignClock => {
                return Err(Error::Identity(
                    "the capability's deadline is in another clock domain",
                ))
            }
        }
        match already_bound {
            Some(bound) if bound != fingerprint => {
                return Err(Error::Identity(
                    "capability is already bound to another peer",
                ))
            }
            _ => {}
        }
        // Bind the live subtree, not only this capability. A child minted before
        // the introduction would otherwise stay usable by another peer and
        // transferable over a channel while its parent is locked to this one.
        let subtree = descendants_of(&kernel.children, cap.id());
        let mut live: Vec<CapId> = vec![cap.id()];
        for id in &subtree {
            if let Some(child) = kernel.caps.get(id) {
                match liveness(&kernel, child) {
                    // A revoked or expired record is dead authority: its binding
                    // is history, and letting it block the introduction would
                    // make a dead child permanent denial of service on a live
                    // capability.
                    Liveness::Dead => continue,
                    // A child judged in the other clock domain is neither dead
                    // nor safe to bind: refusing the introduction leaves every
                    // record as it was (round 5, F1).
                    Liveness::ForeignClock => {
                        return Err(Error::Identity(
                            "a descendant's deadline is in another clock domain",
                        ))
                    }
                    Liveness::Live => {}
                }
                if let Some(bound) = child.attrs.bound_to {
                    if bound != fingerprint {
                        return Err(Error::Identity(
                            "a descendant is already bound to another peer",
                        ));
                    }
                }
                live.push(*id);
            }
        }
        // Only a live record is rebound. Rewriting a revoked or expired child's
        // binding moved authority between principals the moment a clock-domain
        // mismatch made that child readable again (round 4, F1).
        let mut changed: Vec<CapId> = Vec::new();
        for id in &live {
            if let Some(child) = kernel.caps.get_mut(id) {
                if child.attrs.bound_to != Some(fingerprint) {
                    child.attrs.bound_to = Some(fingerprint);
                    changed.push(*id);
                }
            }
        }
        let record = kernel
            .caps
            .get(&cap.id())
            .ok_or(Error::UnknownCapability(cap_token(cap.id())))?;
        let root_id = record.id;
        let descriptor = crate::wire::CapDescriptor::from_attrs(root_id, &record.attrs);
        // Introducing a capability to the peer that already holds it changes
        // nothing: the tape must not report a second introduction
        // (round 44, F-5).
        if already_bound != Some(fingerprint) {
            kernel.push_event(Event::CapIntroduced {
                cap: root_id,
                fingerprint,
            });
        }
        // The subtree changed binding too, and the tape has to explain it
        // (round 5, F3).
        for id in changed {
            if id != root_id {
                kernel.push_event(Event::CapIntroduced {
                    cap: id,
                    fingerprint,
                });
            }
        }
        Ok(descriptor)
    }

    /// Move a peer-bound capability (and its live subtree) to the peer's
    /// rotated successor certificate.
    ///
    /// A fingerprint is the whole DER, so a leaf renewal invalidated every
    /// binding at once (audit AR-04). The caller owns the handle and presents
    /// the binding's fingerprint: this is knowledge of the fingerprint
    /// (`PeerIdentity::from_certificate` builds an unverified claim from raw
    /// bytes), not a proof that the old peer agreed. The move is owner-scoped,
    /// so a third party gains nothing;
    /// an operator that needs the stronger guarantee takes the new peer's
    /// consent out of band. The caller names the new admitted peer, and
    /// authority does not change: the same records, budgets, expiry and policy
    /// move to the new binding.
    ///
    /// The peer's **work** moves too: a job this peer queued, the promise it is
    /// waiting on, and an idempotency key it claimed are stamped with the
    /// fingerprint it presented, so a rotation carries them to the successor.
    /// Without that, the renewal would break the one thing an idempotency key
    /// exists for: the peer's retry of an applied mutating call would answer
    /// `rpc/identity` until the claim is evicted, and its only alternative (a
    /// fresh key) would apply the write twice (R-11 round 11, #1).
    pub fn reintroduce_to(
        &self,
        cap: &CapHandle,
        from: &crate::identity::PeerIdentity,
        to: &AdmittedIdentity,
    ) -> Result<crate::wire::CapDescriptor> {
        if !cap.is_owning() {
            return Err(Error::Identity(
                "an imported handle cannot rebind authority",
            ));
        }
        if !to.can_bind() {
            return Err(Error::Identity(
                "cannot rebind a capability to an unauthenticated peer",
            ));
        }
        if !crate::identity::bindable(to.fingerprint()) {
            return Err(Error::Identity(
                "cannot bind a capability to an unbindable fingerprint",
            ));
        }
        let from_fingerprint = from.fingerprint();
        let to_fingerprint = to.fingerprint();
        let mut kernel = self.cell.borrow_mut();
        refresh_clock(&mut kernel);
        let (revoked, state, bound) = {
            let record = kernel
                .caps
                .get(&cap.id())
                .ok_or(Error::UnknownCapability(cap_token(cap.id())))?;
            (
                record.revoked,
                liveness(&kernel, record),
                record.attrs.bound_to,
            )
        };
        match state {
            Liveness::Live => {}
            Liveness::Dead => {
                if !revoked {
                    kernel.push_event(Event::CapExpired(cap.id()));
                }
                return Err(Error::Revoked(cap_token(cap.id())));
            }
            Liveness::ForeignClock => {
                return Err(Error::Identity(
                    "the capability's deadline is in another clock domain",
                ))
            }
        }
        if bound != Some(from_fingerprint) {
            return Err(Error::Identity(
                "the capability is not bound to the peer being rotated",
            ));
        }
        let subtree = descendants_of(&kernel.children, cap.id());
        let mut live: Vec<CapId> = vec![cap.id()];
        for id in &subtree {
            if let Some(child) = kernel.caps.get(id) {
                match liveness(&kernel, child) {
                    Liveness::Dead => continue,
                    Liveness::ForeignClock => {
                        return Err(Error::Identity(
                            "a descendant's deadline is in another clock domain",
                        ))
                    }
                    Liveness::Live => {}
                }
                // A descendant bound to a different peer is somebody else's
                // authority; moving it would hand them a rotated identity. A
                // descendant already bound to the *successor* is not in the way:
                // its own rotation moved it (and its work) first, which is the
                // order an operator rotating a tree child-first walks, and the
                // refusal left the tree split with no way back
                // (R-11 round 13, M-1).
                if child
                    .attrs
                    .bound_to
                    .is_some_and(|other| other != from_fingerprint && other != to_fingerprint)
                {
                    return Err(Error::Identity("a descendant is bound to another peer"));
                }
                live.push(*id);
            }
        }
        // A credential exported for the old peer is authority the rotation
        // exists to remove: tombstone every exported, unrestored record in the
        // subtree (round 39, M-2). An export pinned before its handle was
        // dropped has no capability record to match, so the pin's own binding
        // is the second selector (round 40, R-07-2). Both the set and its
        // ceiling are settled before anything is mutated: a rotation that
        // reports a refusal must leave the subtree bound to the old peer
        // (round 40, R-07-1).
        let in_subtree: Vec<CapId> = std::iter::once(cap.id()).chain(subtree).collect();
        // A rotation to the peer that already holds the binding removes
        // nothing, so it must tombstone nothing: collecting outside this guard
        // destroyed the subtree's own restorable records (round 42, F3). Every
        // exported capability is bound, and the lineage selector below covers
        // the whole subtree, including a capability whose handle is gone.
        let mut records: Vec<[u8; 32]> = Vec::new();
        if from_fingerprint != to_fingerprint {
            let rotated: std::collections::BTreeSet<CapId> = in_subtree.iter().copied().collect();
            records.extend(kernel.record_pins.iter().filter_map(|(record_id, pin)| {
                let inside = rotated.contains(&pin.cap)
                    || pin
                        .lineage
                        .iter()
                        .any(|ancestor| rotated.contains(ancestor));
                (inside
                    && pin.binding == Some(from_fingerprint)
                    && !kernel.revoked_records.contains(record_id))
                .then_some(*record_id)
            }));
        }
        records.sort_unstable();
        records.dedup();
        let fresh = records
            .iter()
            .filter(|record_id| !kernel.revoked_records.contains(*record_id))
            .count();
        if kernel.revoked_records.len().saturating_add(fresh) > MAX_TOMBSTONES {
            return Err(Error::BudgetExceeded("tombstones"));
        }
        // The tombstone set covers the whole subtree (a dead child's export is
        // still the old peer's authority), but only a live record is rebound
        // (round 4, F1).
        let mut moved: Vec<CapId> = Vec::new();
        for id in &live {
            if let Some(child) = kernel.caps.get_mut(id) {
                if child.attrs.bound_to == Some(from_fingerprint) {
                    child.attrs.bound_to = Some(to_fingerprint);
                    moved.push(*id);
                }
            }
        }
        for record_id in records {
            mark_tombstoned(&mut kernel, record_id, false);
        }
        // The peer's own work is bound to the certificate as well, so a rotation
        // has to carry it or the rotated peer's retry of an applied mutating call
        // answers `rpc/identity` forever and it can never learn whether the
        // mutation landed, while a fresh key would apply it twice (R-11 round 11,
        // #1). Only records whose capability is in the rebound set move: a
        // descendant bound to another peer was refused above, and an in-process
        // promise carries no fingerprint to move.
        if from_fingerprint != to_fingerprint {
            let rebound: std::collections::BTreeSet<CapId> = moved.iter().copied().collect();
            let mut carried: Vec<PromiseId> = Vec::new();
            let mut carried_jobs = 0u64;
            for job in kernel.jobs.values_mut() {
                if rebound.contains(&job.cap) && job.identity == Some(from_fingerprint) {
                    job.identity = Some(to_fingerprint);
                    carried.push(job.promise);
                    carried_jobs += 1;
                }
            }
            let mut carried_promises = 0u64;
            for id in carried {
                if let Some(record) = kernel.promises.get_mut(&id) {
                    if record.identity == Some(from_fingerprint) {
                        record.identity = Some(to_fingerprint);
                        carried_promises += 1;
                    }
                }
            }
            let mut claims = 0u64;
            for (key, entry) in kernel.idempotency.iter_mut() {
                if rebound.contains(&key.0) && entry.3 == Some(from_fingerprint) {
                    entry.3 = Some(to_fingerprint);
                    claims += 1;
                }
            }
            // The tape says what changed hands, not only that a binding did
            // (R-11 round 12, F5).
            kernel.push_event(Event::RotationCarried {
                cap: cap.id(),
                jobs: carried_jobs,
                promises: carried_promises,
                claims,
            });
        }
        let record = kernel
            .caps
            .get(&cap.id())
            .ok_or(Error::UnknownCapability(cap_token(cap.id())))?;
        let descriptor = crate::wire::CapDescriptor::from_attrs(record.id, &record.attrs);
        // A no-op rotation is not a rebind: the tape must not report an
        // authority move that did not happen (round 43, F4).
        if from_fingerprint != to_fingerprint {
            let rebound = record.id;
            for id in moved {
                if id != rebound {
                    kernel.push_event(Event::CapRebound {
                        cap: id,
                        from: from_fingerprint,
                        to: to_fingerprint,
                    });
                }
            }
            kernel.push_event(Event::CapRebound {
                cap: rebound,
                from: from_fingerprint,
                to: to_fingerprint,
            });
        }
        Ok(descriptor)
    }

    /// Attenuate a capability. Refuses any widening.
    pub fn attenuate(&self, parent: &CapHandle, attrs: CapAttrs) -> Result<CapHandle> {
        // A borrowed (imported) handle names a capability this kernel minted for
        // someone else: attenuating it would launder a grant out of a borrow and
        // pin the owner's record alive through `descendants` (round 4, #1).
        if !parent.is_owning() {
            return Err(Error::Identity(
                "an imported handle cannot attenuate authority",
            ));
        }
        let parent_id = parent.id();
        let mut kernel = self.cell.borrow_mut();
        refresh_clock(&mut kernel);
        // Read-only checks on a borrow, then only the fields the child needs
        // are copied. Cloning the whole record up front copied up to 64 method
        // names of 1 KiB each per attenuation, ~6.4 GB for 100 000 ops
        // (R-12 round 6, L3).
        let expired_now = {
            let record = kernel
                .caps
                .get(&parent_id)
                .ok_or(Error::UnknownCapability(cap_token(parent_id)))?;
            if record.revoked {
                return Err(Error::Revoked(cap_token(parent_id)));
            }
            record.wall_clock == kernel.wall_clock && is_expired(&kernel, record)
        };
        if expired_now {
            // Only a deadline this clock can read is "expired"; a deadline from
            // the other domain is the dedicated refusal below, which names the
            // mismatch instead of reporting a revocation (round 42, F4).
            kernel.push_event(Event::CapExpired(parent_id));
            return Err(Error::Revoked(cap_token(parent_id)));
        }
        let (
            provider,
            object,
            lineage,
            ancestor_record_ids,
            parent_record_id,
            child_expires_at,
            attrs,
        ) = {
            let record = kernel
                .caps
                .get(&parent_id)
                .ok_or(Error::UnknownCapability(cap_token(parent_id)))?;
            attrs.budget.check()?;
            if !kernel.allow_durable
                && (record.attrs.persistence == CapPersistence::Durable
                    || attrs.persistence == CapPersistence::Durable)
            {
                return Err(Error::persistence(
                    "durable capabilities are not enabled for this agent",
                ));
            }
            if attrs.persistence == CapPersistence::Durable && durable_ceiling_reached(&kernel) {
                return Err(Error::BudgetExceeded("tombstones"));
            }
            if kernel.caps.len() >= MAX_CAPS {
                return Err(Error::BudgetExceeded("caps"));
            }
            if record.lineage.len() >= MAX_LINEAGE_DEPTH {
                return Err(Error::Escalation("capability chain is too deep"));
            }
            // (rework 11, F5) The sealed ancestor list is the same ceiling
            // by the other name: `mint_restored` never sets `record.lineage`
            // (it stays empty on a restored grant), so a restored grant's
            // sealed list — up to `MAX_LINEAGE_DEPTH` entries — never trips
            // the check above, and each attenuation pushed one more id onto
            // a live list the parser and the export path both refuse. A
            // list already at the ceiling refuses here, with the same code
            // and message: the child would carry one entry past it.
            if record.ancestor_record_ids.len() >= MAX_LINEAGE_DEPTH {
                return Err(Error::Escalation("capability chain is too deep"));
            }
            if record.expires_at.is_some() && record.wall_clock != kernel.wall_clock {
                // The parent's absolute deadline lives in another clock
                // domain; the clamp below would mix the two. One condition,
                // one code (round 9, F1).
                return Err(Error::Identity(
                    "the parent's deadline is in another clock domain",
                ));
            }
            let attrs = record.attrs.attenuate(attrs)?;
            check_binding(&attrs)?;
            check_method_names(&attrs)?;
            // (rework 13, #1) The mint bound, re-checked for the child: a
            // derived capability never outlives its parent, so the child's
            // absolute expiry is the parent's clamped by the child's TTL —
            // computed here, once, and reused below for the record, so the
            // probe and the sealed child agree on the deadline.
            let child_expires_at = match (record.expires_at, attrs.ttl_ms) {
                (Some(parent_expiry), Some(ttl)) => {
                    Some(parent_expiry.min(kernel.now_ms.saturating_add(ttl)))
                }
                (Some(parent_expiry), None) => Some(parent_expiry),
                (None, Some(ttl)) => Some(kernel.now_ms.saturating_add(ttl)),
                (None, None) => None,
            };
            // Each attenuation appends one 64-hex ancestor id to the sealed
            // list, so a grant that minted and exported near the ceiling
            // tips past `MAX_RECORD_BYTES` on a later attenuation and can
            // then never be exported again — the grant intact, permanently
            // unpersistable. The probe measures the record the child's
            // export would build, with the child's ancestor count (the
            // parent's list plus the parent itself) and the child's
            // remaining lease at its largest; it runs before any state is
            // consumed (no serial, no meter, no cap), like the mint bound,
            // and with the same code and message. A child that is not
            // durable never touches a record and is unaffected.
            if attrs.persistence == CapPersistence::Durable {
                let provider_name = kernel
                    .facts
                    .get(&record.provider)
                    .map(|facts| facts.name.clone())
                    .ok_or(Error::InvalidArgument("unknown provider"))?;
                let record_len = crate::persistence::CapabilityRecord::fresh_durable_record_len(
                    &provider_name,
                    record.object,
                    &attrs,
                    child_expires_at,
                    child_expires_at.map(|expires_at| expires_at.saturating_sub(kernel.now_ms)),
                    kernel.wall_clock,
                    record.ancestor_record_ids.len() + 1,
                );
                if record_len > crate::persistence::MAX_RECORD_BYTES {
                    return Err(Error::InvalidArgument(
                        "a durable capability's record would exceed its size ceiling",
                    ));
                }
            }
            (
                record.provider,
                record.object,
                record.lineage.clone(),
                record.ancestor_record_ids.clone(),
                record.record_id,
                child_expires_at,
                attrs,
            )
        };
        // RPC-02: as in `mint` — a restarted kernel re-derives child
        // record ids from the same (serial, parent) pairs, so a child
        // minted after a kill-list replay must skip a tombstoned pair.
        let serial = skip_tombstoned_serials(&mut kernel, Some(&parent_id));
        kernel.next_serial += 1;
        let id = CapId::derive(&kernel.secret, serial, Some(&parent_id));
        let mut child = CapRecord::new(id, provider, object, attrs.clone());
        child.parent = Some(parent_id);
        child.record_id = CapId::derive_record(&kernel.secret, serial, Some(&parent_id));
        child.lineage = lineage;
        child.lineage.push(parent_id);
        // The child stands under every ancestor the parent stood under,
        // plus the parent itself: the parent is live here, so its record
        // id is known — after the parent handle is dropped no lookup can
        // recover it, yet a tombstone names exactly that id (RPC-01).
        child.ancestor_record_ids = ancestor_record_ids;
        child.ancestor_record_ids.push(parent_record_id);
        // A derived capability never outlives its parent: keep the parent's
        // absolute expiry when the child asked for a longer (or no) lifetime.
        // The value was computed in the block above (rework 13, #1), where
        // the size probe already used it, so the sealed child and the probe
        // agree on the deadline.
        child.expires_at = child_expires_at;
        child.wall_clock = kernel.wall_clock;
        // Every ancestor now has a live descendant: its record and meter must
        // survive the parent handle, or the subtree's budget is freed and each
        // child spends the grant again.
        for ancestor in &child.lineage {
            if let Some(parent_record) = kernel.caps.get_mut(ancestor) {
                parent_record.descendants = parent_record.descendants.saturating_add(1);
            }
            kernel.children.entry(*ancestor).or_default().insert(id);
        }
        kernel.meters.insert(id, BudgetMeter::new(attrs.budget));
        kernel.insert_cap_record(child);
        kernel.push_event(Event::CapMinted { cap: id, provider });
        Ok(CapHandle::new(Rc::clone(&self.control), id))
    }

    /// Import a capability id without owning a reference.
    ///
    /// This is how a peer handle is reconstructed from the wire: the id must
    /// already exist in this kernel, otherwise the first call fails with
    /// `rpc/unknown-capability`. Importing never proves authority; the registry
    /// does.
    pub fn import(&self, id: CapId) -> CapHandle {
        CapHandle::borrowed(Rc::clone(&self.control), id)
    }

    /// Revoke a capability and every capability derived from it.
    ///
    /// The subtree is found once, through a parent/lineage index, instead of
    /// rescanning every capability per doomed id: revoking a wide tree is a
    /// linear walk. Each doomed record also tombstones its durable record id,
    /// so a record exported before the revocation cannot restore the authority.
    pub fn revoke(&self, cap: &CapHandle) -> Result<()> {
        // Revocation is an owner action: a borrowed handle travels on a channel,
        // and any receiver holding one could otherwise kill the sender's grant
        // (round 4, #2).
        if !cap.is_owning() {
            return Err(Error::Identity(
                "an imported handle cannot revoke authority",
            ));
        }
        let mut kernel = self.cell.borrow_mut();
        let id = cap.id();
        if !kernel.caps.contains_key(&id) {
            return Err(Error::UnknownCapability(cap_token(id)));
        }
        revoke_subtree(&mut kernel, [id]);
        Ok(())
    }

    /// Record a revocation tombstone from a deployment's persistent store.
    ///
    /// Tombstones live in memory, so process restarts would otherwise resurrect
    /// every exported record. A deployment replays its kill list here at
    /// startup; the ceiling is checked so the set can never grow without bound.
    ///
    /// A tombstone is a kill switch, so it also revokes every live capability
    /// carrying the id: a restore path that ran before the replay would
    /// otherwise keep a copy of a revoked credential alive for its whole lease,
    /// because dispatch never consults the tombstone set.
    ///
    /// A zero id is not a record id: `[0; 32]` is refused with
    /// `rpc/invalid-argument` and adds nothing, so a corrupt or truncated kill
    /// list cannot consume one of `MAX_TOMBSTONES` (rework 8, #5). The code is
    /// `rpc/invalid-argument` because this API validates a caller-supplied
    /// argument; the record parser reports the same condition on a persisted
    /// artifact as `rpc/persistence` — same message, different fault domain
    /// (rework 9, F4).
    pub fn tombstone_record(&self, record_id: [u8; 32]) -> Result<()> {
        // (rework 8, #5) A zero id is not a record id:
        // `CapabilityRecord::from_json` refuses it, so the kill-list API
        // must too — a deployment replaying a corrupt/truncated kill list
        // would otherwise insert `[0; 32]`, consuming one of
        // `MAX_TOMBSTONES`, and a later genuine replay could then be
        // refused `rpc/budget-exceeded`, which ADR-0010 says must be
        // treated as fatal. Refuse before the preview, so nothing is
        // added; the message matches the parser's.
        if record_id == [0u8; 32] {
            return Err(Error::InvalidArgument("the record id is not a record id"));
        }
        let mut kernel = self.cell.borrow_mut();
        // The registry keeps record id -> capabilities, so the caps a
        // tombstone must revoke come from one lookup instead of a scan of
        // every capability (R-12 round 8, F5). The kill switch reaches
        // further than the id itself (rework 5, #1): a live capability
        // restored or attenuated under the tombstoned id carries it only in
        // `ancestor_record_ids`, so the ancestor index contributes those
        // caps too — without them a restored grant stayed callable and
        // exportable after its sealed ancestor was tombstoned. The live set
        // is read before the tombstone lands, because it decides what the
        // tombstone reaches: when a live cap names the id, the descendant
        // record ids are tombstoned with their pins (rework 5, gate
        // regression); when no live cap does, the tombstone is a replay and
        // the descendant ids survive, with only the receipt recording why
        // their pins are gone (rework 5, #7). The read is safe to move
        // first: the helper touches neither `record_index` nor
        // `ancestor_index`, so the set is the same either way.
        let mut live: Vec<CapId> = kernel
            .record_index
            .get(&record_id)
            .map(|sharing| sharing.iter().copied().collect())
            .unwrap_or_default();
        if let Some(standing) = kernel.ancestor_index.get(&record_id) {
            live.extend(standing.iter().copied());
        }
        // (rework 6, #5) The live chain counts only live caps: an entry
        // naming a revoked capability is a dead chain, not a live one,
        // and counting it would upgrade a replay to a live tombstone. An
        // entry naming a dropped cap counts only when it is the kept index
        // entry of a restored copy — `remove_cap_record` removes every
        // other entry on drop, so a missing cap in the index can only be
        // one this kernel restored, and its chain was live here (the
        // dropped-restored-copy test pins that). Revoked seeds are dropped
        // from the walk too: `revoke_subtree` skips them either way.
        live.retain(|id| {
            kernel
                .caps
                .get(id)
                .map_or(kernel.restored_records.contains(&record_id), |cap| {
                    !cap.revoked
                })
        });
        // (rework 6, #3) The gate charges every tombstone the call would
        // add — the id, its descendant pins, and the revoke walk's own
        // additions — not just the id: descendant tombstones used to
        // bypass the gate, so a chain could push the set past
        // `MAX_TOMBSTONES` and wedge the durable surface. The preview is
        // computed before anything is mutated, so a refusal adds nothing;
        // a call that adds nothing (a pure replay) is never refused, so a
        // kernel the revokes already pushed past the ceiling can still
        // replay its kill list.
        let new_tombstones = tombstone_preview(&kernel, record_id, &live);
        if new_tombstones > 0 && kernel.revoked_records.len() + new_tombstones > MAX_TOMBSTONES {
            return Err(Error::BudgetExceeded("tombstones"));
        }
        // A tombstoned record can never be restored, and the documented
        // orphan workflow drops the handle before the tombstone, so no live
        // capability may be left to revoke: the helper releases the pin and,
        // when nothing else names the object, lets the provider reclaim it
        // (round 38, F3). The helper also releases every descendant pin
        // (rework 5, #2).
        mark_tombstoned(&mut kernel, record_id, !live.is_empty());
        if !live.is_empty() {
            revoke_subtree(&mut kernel, live);
        }
        Ok(())
    }

    /// Number of tombstoned durable record ids, for operators and tests.
    pub fn record_tombstone_count(&self) -> usize {
        self.cell.borrow().revoked_records.len()
    }

    /// True when a record id was tombstoned by a revocation.
    pub fn record_is_tombstoned(&self, record_id: &[u8; 32]) -> bool {
        self.cell.borrow().revoked_records.contains(record_id)
    }

    /// Set the ceiling on the record ids a kernel remembers. Zero is refused.
    pub fn set_record_id_ceiling(&self, ceiling: usize) -> Result<()> {
        if ceiling == 0 {
            return Err(Error::InvalidArgument("record id ceiling must be non-zero"));
        }
        self.cell.borrow_mut().record_id_ceiling = ceiling.min(MAX_RECORD_IDS);
        Ok(())
    }

    /// Current record-id ceiling.
    pub fn record_id_ceiling(&self) -> usize {
        self.cell.borrow().record_id_ceiling
    }

    /// Record ids this kernel has exported and consumed.
    pub fn consumed_record_count(&self) -> usize {
        self.cell.borrow().consumed_records.len()
    }

    /// Record ids this kernel has restored.
    pub fn restored_record_count(&self) -> usize {
        self.cell.borrow().restored_records.len()
    }

    /// Live export pins.
    ///
    /// A pin keeps an exported record's object resident until the record is
    /// tombstoned or the provider object is reclaimed; an operator surface and
    /// the cost the revocation walk must not scan per call
    /// (R-12 round 12). This counts every live pin, including a stranded
    /// one: a record whose sealing key was retired or replaced keeps its
    /// pin (a rotate-back can make it restorable again), so it still holds
    /// its object — it is just not restorable. The restorable population
    /// is [`Agent::restorable_export_pin_count`].
    pub fn export_pin_count(&self) -> usize {
        self.cell.borrow().record_pins.len()
    }

    /// Live export pins whose records can still restore on this kernel.
    ///
    /// This is the shared restorable predicate (`pin_restorable`, rework 3,
    /// #3), not a key-and-deadline approximation: a pin counts only when
    /// durable capabilities are enabled, the key that sealed its record is
    /// still an accepted verifier (the current key, or the previous key
    /// while its window is open), a bounded pin is in this kernel's clock
    /// domain, its sealed deadline has not passed, and neither its own id
    /// nor any sealed ancestor's id is tombstoned. After a retire, the
    /// old-key population drops out of this count while
    /// [`Agent::export_pin_count`] still names it — the pins are kept, the
    /// authority is gone.
    ///
    /// The count is a LOCAL pin/key/deadline view (residual R2): it cannot
    /// see the shared store, so a record restored on another kernel still
    /// counts here until the exporter reaps it with
    /// [`Agent::release_restored_pins`]. Use
    /// [`Agent::restorable_export_pin_count_with`] when the deployment's
    /// shared store is at hand. The wall clock is refreshed first, so a
    /// pin past its wall-clock deadline is not counted until some other
    /// operation happens to advance the clock. The refresh is skipped
    /// when the cell is busy — a caller holding a shared borrow through
    /// [`Agent::cell`] still gets the count, with the clock as last
    /// refreshed (rework 4, #3).
    pub fn restorable_export_pin_count(&self) -> usize {
        self.restorable_export_pin_count_inner(None)
    }

    /// Live export pins whose records can still restore, consulting the
    /// deployment's shared store as well (R2-PERSIST-05 rework 3, #3).
    ///
    /// As [`Agent::restorable_export_pin_count`], plus a record the store
    /// reports restored elsewhere does not count: the store's
    /// [`crate::persistence::RecordStore::is_restored_for_reap`] is the
    /// reaping predicate, so a store that cannot answer keeps the pin
    /// counted (it defaults to `false`, keep on doubt), exactly as
    /// [`Agent::release_restored_pins`] keeps the pin. The store is
    /// consulted with no kernel borrow held.
    pub fn restorable_export_pin_count_with(
        &self,
        store: &dyn crate::persistence::RecordStore,
    ) -> usize {
        self.restorable_export_pin_count_inner(Some(store))
    }

    /// The count, with an optional store witness.
    fn restorable_export_pin_count_inner(
        &self,
        store: Option<&dyn crate::persistence::RecordStore>,
    ) -> usize {
        // A query must not panic on a shared borrow: the clock refresh
        // takes the cell mutably, so it is attempted with `try_borrow_mut`
        // and skipped when the cell is busy — an embedder holding a read
        // borrow through the public `Agent::cell()` still gets the count
        // (rework 4, #3). The count itself only ever takes shared borrows.
        if let Ok(mut kernel) = self.cell.try_borrow_mut() {
            refresh_clock(&mut kernel);
        }
        let ids: Vec<[u8; 32]> = self.cell.borrow().record_pins.keys().copied().collect();
        let mut count = 0;
        for record_id in ids {
            let restorable = {
                let kernel = self.cell.borrow();
                kernel
                    .record_pins
                    .get(&record_id)
                    .is_some_and(|pin| pin_restorable(&kernel, &record_id, pin))
            };
            if !restorable {
                continue;
            }
            if store.is_some_and(|store| store.is_restored_for_reap(&record_id)) {
                continue;
            }
            count += 1;
        }
        count
    }

    /// Release every export pin whose record's sealed deadline has passed
    /// (R2-PERSIST-02).
    ///
    /// The PIN is always released: an expired record can never be restored
    /// on this kernel again, so keeping its object serves no security
    /// purpose. The CHAIN RESERVATION is returned only when the shared
    /// store witnesses that the record was never restored elsewhere — and
    /// never with no store. Expiry proves the record can never be spent in
    /// the future, but not that it was never spent in the past: another
    /// kernel may have restored it before the deadline, and its grant is
    /// still live there, so returning the reservation then would mint a
    /// second copy of the grant (the export is a transfer, not a copy;
    /// R2-PERSIST-02 review #1). Pass `Some` with the deployment's shared
    /// store (the same store the restore claimed in): a record the store
    /// reports never restored gets pin + reservation back; a record it
    /// reports restored — or one it cannot answer for, since
    /// [`crate::persistence::RecordStore::is_restored`] defaults to
    /// `true` — gets the pin only, and the reservation stays to back the
    /// grant that may be live elsewhere. Pass `None` and every expired pin
    /// is released pin-only; the reservations stay. A failed restore of an
    /// expired record releases that record's pin the same way, so this is
    /// the periodic reaper for records nobody ever tries to restore again.
    ///
    /// The release is judged by this kernel's clock, in the record's own
    /// clock domain: a pin whose deadline belongs to the other domain is
    /// left alone (a clock-mode switch is reversible, and the deadline
    /// cannot be read in this domain), and a record that never expires is
    /// never released. In wall-clock mode the deadline is
    /// deployment-global (one shared epoch). In virtual mode it is this
    /// kernel's virtual domain only: a second kernel whose virtual clock
    /// still lags the deadline could restore the record afterwards, the
    /// same skew the restore path already documents, so a multi-kernel
    /// virtual-clock deployment reaps only once every peer's clock has
    /// passed the deadline (or runs its kernels in wall-clock mode) — and
    /// rotates before it reaps, so a reaped record cannot escape the
    /// rotation's tombstones (review #4).
    ///
    /// The store is consulted with no kernel borrow held: a store may call
    /// back into this `Agent`, and a callout under a borrow would panic.
    ///
    /// Returns the number of pins released. Idempotent: a second call
    /// finds nothing left to release and returns 0.
    pub fn release_expired_pins(
        &self,
        store: Option<&mut dyn crate::persistence::RecordStore>,
    ) -> usize {
        let mut kernel = self.cell.borrow_mut();
        refresh_clock(&mut kernel);
        let expired: Vec<[u8; 32]> = kernel
            .record_pins
            .iter()
            .filter(|(_, pin)| pin_expired(&kernel, pin))
            .map(|(record_id, _)| *record_id)
            .collect();
        drop(kernel);
        // The witness first, with no borrow held: only a record the store
        // proves was never restored gets its reservation back.
        let (returnable, pin_only): (Vec<[u8; 32]>, Vec<[u8; 32]>) = match store.as_deref() {
            Some(store) => expired.into_iter().partition(|id| !store.is_restored(id)),
            None => (Vec::new(), expired),
        };
        let mut kernel = self.cell.borrow_mut();
        let released = returnable.len() + pin_only.len();
        for record_id in returnable {
            release_pin_and_reservation(&mut kernel, record_id);
        }
        for record_id in pin_only {
            release_pin(&mut kernel, record_id);
        }
        released
    }

    /// Release every export pin the shared [`crate::persistence::RecordStore`]
    /// reports as restored on another kernel, and return how many were
    /// released (R2-PERSIST-02).
    ///
    /// A record restored elsewhere is spent: no kernel can restore it again,
    /// so the exporter's pin has no purpose left — the object it held can be
    /// reclaimed on this kernel once the exporting handle is gone too. The
    /// export's budget reservation is deliberately NOT returned here: it now
    /// backs the restored grant on the other kernel, and returning it would
    /// hand out a second copy of the grant (the export is a transfer, not a
    /// copy; ADR-0010). Only the pin goes; the reservation stays until the
    /// restored grant itself dies, exactly as on a same-kernel restore.
    ///
    /// This needs the deployment's shared store (the same store the restore
    /// claimed in): the exporter holds no cross-kernel channel of its own.
    /// The reaping predicate is
    /// [`crate::persistence::RecordStore::is_restored_for_reap`], which
    /// defaults to `false` (keep the pin on doubt): a store that implements
    /// only the required `claim` cannot prove any record was restored, so
    /// this releases nothing for it — releasing on the `is_restored`
    /// default (`true`) would reclaim objects whose records are still
    /// restorable (R2-PERSIST-02 review #3). A store that tracks restores
    /// answers from the same durable set as `is_restored`.
    ///
    /// The store is consulted with no kernel borrow held: a store may call
    /// back into this `Agent`, and a callout under a borrow would panic
    /// (review #7).
    ///
    /// Returns the number of pins released. Idempotent.
    pub fn release_restored_pins(&self, store: &mut dyn crate::persistence::RecordStore) -> usize {
        let ids: Vec<[u8; 32]> = self.cell.borrow().record_pins.keys().copied().collect();
        let restored: Vec<[u8; 32]> = ids
            .into_iter()
            .filter(|record_id| store.is_restored_for_reap(record_id))
            .collect();
        let mut kernel = self.cell.borrow_mut();
        let released = restored.len();
        for record_id in restored {
            release_pin(&mut kernel, record_id);
        }
        released
    }

    /// Create a lane.
    pub fn create_lane(&self, name: impl Into<String>, budget: Budget) -> Result<LaneId> {
        budget.check()?;
        let name = name.into();
        // A lane name is a label an operator reads, so it follows the same rule
        // as a channel name and a topic: non-empty, bounded, no control or
        // reordering characters (round 2, #3).
        if !crate::security::valid_text(&name, MAX_OBJECT_NAME_BYTES) {
            return Err(Error::InvalidArgument(
                "a lane name must be 1..=128 bytes without control or reordering characters",
            ));
        }
        let mut kernel = self.cell.borrow_mut();
        let open = kernel.lanes.values().filter(|lane| !lane.closed).count();
        if open >= MAX_LANES {
            return Err(Error::BudgetExceeded("lanes"));
        }
        let id = LaneId(kernel.next_lane);
        kernel.next_lane += 1;
        kernel.lanes.insert(id, Lane::new(id, name, budget));
        kernel.push_event(Event::LaneCreated(id));
        Ok(id)
    }

    /// Attenuate a lane's budget.
    pub fn attenuate_lane(&self, lane: LaneId, budget: Budget) -> Result<()> {
        budget.check()?;
        let mut kernel = self.cell.borrow_mut();
        let record = kernel
            .lanes
            .get_mut(&lane)
            .ok_or(Error::UnknownLane(lane.0))?;
        record.attenuate(budget)
    }

    /// Destroy a lane and drop its queued work.
    ///
    /// Queued jobs are removed from the dispatch queue and their promises are
    /// rejected, so a destroyed lane cannot keep spending budget or produce side
    /// effects after the fact.
    pub fn destroy_lane(&self, lane: LaneId) -> Result<()> {
        let mut kernel = self.cell.borrow_mut();
        {
            let record = kernel
                .lanes
                .get_mut(&lane)
                .ok_or(Error::UnknownLane(lane.0))?;
            record.destroy();
        }
        // A set: `doomed.contains` inside `retain` is quadratic, and a full
        // lane (100 000 queued jobs) is exactly the case that matters.
        let doomed: BTreeSet<u64> = kernel
            .jobs
            .iter()
            .filter(|(_, job)| job.lane == lane && job.state == JobState::Queued)
            .map(|(id, _)| *id)
            .collect();
        kernel.queue.retain(|id| !doomed.contains(id));
        let failed = doomed.len() as u64;
        for job_id in doomed {
            // Quiet: a destroyed lane can hold thousands of jobs, and one
            // rejection + completion event each would evict the whole bounded
            // tape (16 384 records) on a single legitimate operation. The
            // receipts still record every refusal, and `LaneDestroyed` carries
            // the count (round 4, #3).
            kernel.fail_job(job_id, Error::UnknownLane(lane.0), false);
        }
        // `doomed` never holds a running job (its state is `Running`), so the
        // retain below keeps that one record until its dispatch settles it.
        // Reclaim the dispatch records this lane owns. Promise records stay:
        // a caller that holds a handle must still see the settled value (or a
        // rejected one) rather than an unrelated `unknown-promise`. The promise
        // ceiling bounds them; the kernel itself is the lifetime.
        // No waiter sweep: `fail_job` already released the dependencies of
        // every doomed job, and a running job (kept below) releases its own when
        // its dispatch settles. A sweep released them a second time, which
        // `saturating_sub` hid while the waiter count drifted (round 2, #2).
        kernel
            .jobs
            .retain(|_, job| job.lane != lane || job.state == JobState::Running);
        for channel in kernel.channels.values_mut() {
            channel.subscribers.remove(&lane.0);
        }
        kernel.lanes.remove(&lane);
        kernel.push_event(Event::LaneDestroyed { lane, jobs: failed });
        Ok(())
    }

    /// Destroy a channel and remove it from every lane's subscription set.
    pub fn destroy_channel(&self, channel: ChannelId) -> Result<()> {
        let mut kernel = self.cell.borrow_mut();
        let removed = kernel
            .channels
            .remove(&channel)
            .ok_or(Error::UnknownChannel(channel.0))?;
        kernel.queued_channel_bytes = kernel
            .queued_channel_bytes
            .saturating_sub(removed.queued_bytes());
        for lane in kernel.lanes.values_mut() {
            lane.channels.remove(&channel.0);
        }
        // A destroy can drop a backlog. Without an event an operator cannot tell
        // "destroyed empty" from "destroyed with 4 000 messages".
        kernel.push_event(Event::ChannelDestroyed {
            channel,
            dropped: removed.queued() as u64,
        });
        Ok(())
    }

    /// Create a channel.
    pub fn create_channel(
        &self,
        name: impl Into<String>,
        direction: Direction,
    ) -> Result<ChannelId> {
        let name = name.into();
        // A channel name reaches a log line and an event, so it is bounded text
        // like a topic: control and reordering characters would let it render
        // as two records or as a different name.
        if !crate::security::valid_text(&name, MAX_OBJECT_NAME_BYTES) {
            return Err(Error::InvalidArgument(
                "a channel name must be 1..=128 bytes without control or reordering characters",
            ));
        }
        let mut kernel = self.cell.borrow_mut();
        if kernel.channels.len() >= MAX_CHANNELS {
            return Err(Error::BudgetExceeded("channels"));
        }
        let id = ChannelId(kernel.next_channel);
        kernel.next_channel += 1;
        kernel
            .channels
            .insert(id, Channel::new(id, name, direction));
        kernel.push_event(Event::ChannelCreated(id));
        Ok(id)
    }

    /// Close a channel: further sends are refused, queued messages stay
    /// receivable.
    ///
    /// [`Agent::channel`] returns a snapshot, so closing the snapshot would
    /// leave the kernel's channel live.
    pub fn close_channel(&self, channel: ChannelId) -> Result<()> {
        let mut kernel = self.cell.borrow_mut();
        let record = kernel
            .channels
            .get_mut(&channel)
            .ok_or(Error::UnknownChannel(channel.0))?;
        // `closed` is the state the event reports, so a receive-only channel
        // that is open still changes: `can_send` was false from the start and
        // the event would be lost.
        let was_open = !record.is_closed();
        record.close();
        if was_open {
            kernel.push_event(Event::ChannelClosed(channel));
        }
        Ok(())
    }

    /// Subscribe a lane to a channel.
    pub fn subscribe(&self, lane: LaneId, channel: ChannelId) -> Result<()> {
        let mut kernel = self.cell.borrow_mut();
        let lane_record = kernel.lanes.get(&lane).ok_or(Error::UnknownLane(lane.0))?;
        if lane_record.closed {
            return Err(Error::UnknownLane(lane.0));
        }
        kernel
            .channels
            .get(&channel)
            .ok_or(Error::UnknownChannel(channel.0))?;
        let inserted = match kernel.lanes.get_mut(&lane) {
            Some(lane) => {
                if lane.channels.len() >= MAX_CHANNELS_PER_LANE
                    && !lane.channels.contains(&channel.0)
                {
                    return Err(Error::BudgetExceeded("subscriptions"));
                }
                lane.channels.insert(channel.0)
            }
            None => false,
        };
        let record = kernel
            .channels
            .get_mut(&channel)
            .ok_or(Error::UnknownChannel(channel.0))?;
        let subscribed = record.subscribers.insert(lane.0);
        // A repeat subscription changes nothing, and an event per call would let
        // a loop evict the tape (round 4, #2).
        if inserted || subscribed {
            kernel.push_event(Event::ChannelSubscribed { lane, channel });
        }
        Ok(())
    }

    /// Remove a lane's subscription to a channel.
    ///
    /// Subscriptions only grow otherwise (a destroy clears them), and a lane at
    /// its subscription ceiling could never subscribe again even after it no
    /// longer needed a channel. `Ok` when the lane was not subscribed.
    pub fn unsubscribe(&self, lane: LaneId, channel: ChannelId) -> Result<()> {
        let mut kernel = self.cell.borrow_mut();
        let lane_record = kernel.lanes.get(&lane).ok_or(Error::UnknownLane(lane.0))?;
        if lane_record.closed {
            return Err(Error::UnknownLane(lane.0));
        }
        // The channel must exist: silently accepting a destroyed id would hide
        // a use-after-destroy, and every other channel operation answers
        // `rpc/unknown-channel` for one.
        kernel
            .channels
            .get(&channel)
            .ok_or(Error::UnknownChannel(channel.0))?;
        let removed = match kernel.lanes.get_mut(&lane) {
            Some(lane) => lane.channels.remove(&channel.0),
            None => false,
        };
        let unsubscribed = match kernel.channels.get_mut(&channel) {
            Some(record) => record.subscribers.remove(&lane.0),
            None => false,
        };
        if removed || unsubscribed {
            kernel.push_event(Event::ChannelUnsubscribed { lane, channel });
        }
        Ok(())
    }

    /// Count and log a refused send or publish, exactly as a refused call is.
    /// Record a refusal once, with the metrics and the event that describe it.
    ///
    /// One function so every refusing entry point (`call`, `send`, `send_as`,
    /// `publish`, `publish_as`) reports the same counters and the same event:
    /// the transport-facing `*_as` variants used to bypass this entirely, so a
    /// peer-initiated refusal produced no metric and no event.
    /// `method` is the refused call's method when the refusal names a call,
    /// `None` for a send/publish/receive refusal (RPC-46).
    fn note_refusal(
        &self,
        lane: LaneId,
        cap: Option<CapId>,
        method: Option<&str>,
        result: Result<u64>,
    ) -> Result<u64> {
        if let Err(error) = &result {
            self.record_refusal(lane, cap, method, error);
        }
        result
    }

    /// Record one refusal: the counter, the dimension when it is a budget, and
    /// the trace event.
    ///
    /// Every refusing entry point goes through here. The idempotent path used to
    /// return early without it, so the highest-value replay denials (`rpc/revoked`
    /// on a cache hit, a key reused with different arguments) were invisible.
    fn record_refusal(
        &self,
        lane: LaneId,
        cap: Option<CapId>,
        method: Option<&str>,
        error: &Error,
    ) {
        let mut kernel = self.cell.borrow_mut();
        Self::record_refusal_in(&mut kernel, lane, cap, method, error);
    }

    /// [`Agent::record_refusal`] for a caller that already holds the kernel.
    fn record_refusal_in(
        kernel: &mut Kernel,
        lane: LaneId,
        cap: Option<CapId>,
        method: Option<&str>,
        error: &Error,
    ) {
        kernel.metrics.calls_refused = kernel.metrics.calls_refused.saturating_add(1);
        if matches!(error, Error::BudgetExceeded(_)) {
            kernel.metrics.budget_exhaustions = kernel.metrics.budget_exhaustions.saturating_add(1);
            kernel.push_event(Event::BudgetExhausted {
                cap,
                dimension: budget_dimension(error).to_string(),
            });
        }
        if matches!(error, Error::Identity(_)) {
            kernel.metrics.identity_refusals = kernel.metrics.identity_refusals.saturating_add(1);
        }
        // The same classes the inline recorder in `call_with_origin_payload`
        // counts: a refusal routed through here must not be invisible in the
        // metrics an operator reads (R-15 round 3, #3).
        // The tool class is counted whether or not the refusal names a
        // capability; the event carries the capability, so it is pushed only when
        // there is one (R-15 round 5, #5).
        if let Error::ToolPolicy(reason) = error {
            kernel.metrics.tool_refusals = kernel.metrics.tool_refusals.saturating_add(1);
            if let Some(cap_id) = cap {
                kernel.push_event(Event::ToolRefused {
                    cap: cap_id,
                    reason: (*reason).to_string(),
                });
            }
        }
        // Backpressure is *not* counted here: `send_inner`/`publish_inner` count
        // it where the window is found, and both are wrapped by `note_refusal`,
        // so counting it again would double every full-queue refusal
        // (R-15 round 3, #3).
        kernel.push_event(Event::CallRefused {
            lane,
            cap,
            code: error.code().to_string(),
            // The label is computed once, here, from the raw name: the
            // projection carries it verbatim, and re-labelling a label would
            // change its digest and break the queued/refused join (RPC-46).
            method: method.map(method_event_label),
        });
    }

    /// Send a message, transferring capabilities with it.
    pub fn send(
        &self,
        lane: LaneId,
        channel: ChannelId,
        payload: Value,
        caps: &[CapHandle],
    ) -> Result<u64> {
        self.send_as(None, lane, channel, payload, caps)
    }

    /// Send a message on behalf of the peer the transport authenticated.
    ///
    /// A capability bound to a peer may only be sent by that peer, and a bound
    /// capability cannot be transferred at all: a channel cannot prove who will
    /// read the message, so delegation across an identity boundary must use
    /// [`Agent::introduce_to`] explicitly.
    ///
    /// A refusal is recorded here, not only in [`Agent::send`]: a transport
    /// calls this variant directly, and its refusals used to produce no metric
    /// and no event.
    ///
    /// Like [`Agent::call_as`], this takes a raw [`PeerIdentity`] and never
    /// calls [`crate::identity::IdentityPolicy::admit`] (RPC-57, R11-4):
    /// transport-side dispatch must admit first and pass the admitted
    /// identity. See [`Agent::call_as`] for the deprecation for peer traffic.
    pub fn send_as(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        channel: ChannelId,
        payload: Value,
        caps: &[CapHandle],
    ) -> Result<u64> {
        let result = self.send_inner(peer, lane, channel, payload, caps);
        // Attribute the refusal only when the message carried one capability: a
        // transfer names several, and a refusal caused by the third must not be
        // taped against the first (R-15 round 3, #1). With several, the refusal
        // is recorded against the lane alone, which is honest.
        let cause = match caps {
            [only] => Some(only.id()),
            _ => None,
        };
        self.note_refusal(lane, cause, None, result)
    }

    fn send_inner(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        channel: ChannelId,
        payload: Value,
        caps: &[CapHandle],
    ) -> Result<u64> {
        let mut kernel = self.cell.borrow_mut();
        refresh_clock(&mut kernel);
        let (lane_closed, lane_budget, lane_bytes, lane_capacity) = {
            let lane_record = kernel.lanes.get(&lane).ok_or(Error::UnknownLane(lane.0))?;
            (
                lane_record.closed,
                lane_record.budget,
                lane_record.bytes,
                lane_record.has_capacity(),
            )
        };
        if lane_closed {
            return Err(Error::UnknownLane(lane.0));
        }
        if !lane_capacity {
            return Err(Error::BudgetExceeded("lane call"));
        }
        let channel_record = kernel
            .channels
            .get(&channel)
            .ok_or(Error::UnknownChannel(channel.0))?;
        // A closed or receive-only channel is not "busy": reporting
        // backpressure for it would tell the sender to retry a send that can
        // never succeed.
        if !channel_record.can_send() {
            return Err(Error::InvalidArgument("channel is closed or receive-only"));
        }
        if channel_record.queued() >= kernel.channel_ceiling {
            kernel.metrics.backpressure_refusals =
                kernel.metrics.backpressure_refusals.saturating_add(1);
            return Err(Error::Backpressure("channel queue ceiling reached"));
        }
        if caps.len() > MAX_CAPS_PER_MESSAGE {
            return Err(Error::BudgetExceeded("caps per message"));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut cap_ids = Vec::with_capacity(caps.len());
        for cap in caps {
            if !seen.insert(cap.id()) {
                return Err(Error::InvalidArgument(
                    "a message cannot transfer the same capability twice",
                ));
            }
            let record = kernel
                .caps
                .get(&cap.id())
                .ok_or(Error::UnknownCapability(cap_token(cap.id())))?;
            if record.revoked {
                return Err(Error::Revoked(cap_token(cap.id())));
            }
            if record.expires_at.is_some_and(|expires_at| {
                kernel.now_ms >= expires_at || record.wall_clock != kernel.wall_clock
            }) {
                // A deadline this clock cannot read is `rpc/identity` on every
                // path; only a real expiry is `rpc/revoked` with an event
                // (round 7, L2; round 9, F1).
                if record.wall_clock != kernel.wall_clock {
                    return Err(Error::Identity(
                        "the capability's deadline is in another clock domain",
                    ));
                }
                kernel.push_event(Event::CapExpired(cap.id()));
                return Err(Error::Revoked(cap_token(cap.id())));
            }
            if let Some(bound) = record.attrs.bound_to {
                if !crate::identity::matches(crate::identity::presented_fingerprint(peer), bound) {
                    return Err(Error::Identity(
                        "capability is bound to a different peer identity",
                    ));
                }
                return Err(Error::Identity(
                    "a bound capability cannot be transferred over a channel",
                ));
            }
            // A channel shares (borrows) the capability: the id travels with
            // the message and the sender keeps its handle. No reference is
            // created, so a channel cannot keep a capability alive after its
            // holder drops it (see `channel.rs`).
            cap_ids.push(cap.id());
        }
        // A message is lane traffic like a call: the lane's byte and call
        // ceilings bound it, and every transferred id costs its wire size. A
        // lane that spends nothing while filling a channel would let 4 096
        // messages of 64 MiB sit in kernel memory it never paid for.
        if let Some(error) = shape_refusal(&payload, &lane_budget) {
            return Err(error);
        }
        if value_too_deep(&payload, crate::wire::MAX_VALUE_DEPTH) {
            return Err(Error::BudgetExceeded("depth"));
        }
        // The channel path enforces the call path's egress policy: a value
        // carrying structural secrets must not cross it (R2-BND-01). The one
        // call also proves canonical form for a decodable image and fails
        // closed on a corrupt one, so no separate `check_module_payload`
        // call is needed here: opaque bytes pass, a secret image is refused
        // as `provider/secret-material`, and a non-canonical image as a
        // payload fault. The check runs after the shape/depth ceilings, so
        // the policy walk never runs on a value deeper than the stack
        // (round 30, L-8), and before any meter is charged, so a refused
        // send spends nothing. The decode runs on bytes a guest may have
        // chosen, so a panic in it is contained and reported as a provider
        // fault, exactly as the call path contains it.
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::security::assert_no_structural_secrets(&payload)
        }))
        .unwrap_or_else(|_| {
            Err(Error::Provider {
                code: "provider/egress-panic".to_string(),
            })
        });
        checked?;
        // Two quantities, each with one owner. The caller's grant pays for the
        // payload it moves, which is what `Budget::max_bytes` documents. The
        // channel and the kernel pay for the whole stored record, which is what
        // their memory ceilings must bound: charging only the payload let a
        // 1-byte flood hold about 100x the records the ceiling promised, and it
        // made the add side disagree with the subtract side (R-17 round 4, #1).
        let payload_bytes = payload
            .wire_size()
            .checked_add((cap_ids.len() as u64).saturating_mul(16))
            .ok_or(Error::BudgetExceeded("byte"))?;
        let stored_bytes = crate::channel::Channel::message_bytes(&payload, &cap_ids, None);
        if payload_bytes > lane_budget.max_bytes {
            return Err(Error::BudgetExceeded("byte"));
        }
        if lane_bytes
            .checked_add(payload_bytes)
            .ok_or(Error::BudgetExceeded("lane byte"))?
            > lane_budget.max_bytes
        {
            return Err(Error::BudgetExceeded("lane byte"));
        }
        // Channel capacity is checked before the lane and the meters are
        // charged: a refused send must not spend the sender's grant.
        if !channel_record.has_room_for(stored_bytes) {
            kernel.metrics.backpressure_refusals =
                kernel.metrics.backpressure_refusals.saturating_add(1);
            return Err(Error::Backpressure("channel byte ceiling reached"));
        }
        if kernel.queued_channel_bytes.saturating_add(stored_bytes) > MAX_QUEUED_CHANNEL_BYTES {
            kernel.metrics.backpressure_refusals =
                kernel.metrics.backpressure_refusals.saturating_add(1);
            return Err(Error::Backpressure("the kernel's channel byte ceiling"));
        }
        // A send exercises every transferred capability's grant, exactly like
        // a publish or a call: the payload is charged against each cap's
        // meter plus its ancestors (RPC-03, SEC-F2). The check runs for
        // every chain before any meter is charged, so a refused send spends
        // nothing -- the same check-then-charge shape `publish_inner` uses.
        // A shared ancestor is charged once per chain that reaches it: the
        // send exercises each transferred grant, and each grant draws on
        // its ancestors.
        let mut chains: Vec<Vec<CapId>> = Vec::with_capacity(cap_ids.len());
        for id in &cap_ids {
            let mut chain: Vec<CapId> = kernel
                .caps
                .get(id)
                .map(|record| record.lineage.clone())
                .unwrap_or_default();
            chain.push(*id);
            chains.push(chain);
        }
        for chain in &chains {
            for id in chain {
                if let Some(meter) = meter_for(&kernel, *id)? {
                    meter.check(payload_bytes)?;
                }
            }
        }
        for chain in &chains {
            for id in chain {
                if let Some(meter) = meter_mut_for(&mut kernel, *id)? {
                    meter.charge(payload_bytes)?;
                }
            }
        }
        let record = kernel
            .channels
            .get_mut(&channel)
            .ok_or(Error::UnknownChannel(channel.0))?;
        let sequence = record.send_sequence(lane, payload, cap_ids.clone())?;
        kernel.queued_channel_bytes = kernel.queued_channel_bytes.saturating_add(stored_bytes);
        if let Some(lane_record) = kernel.lanes.get_mut(&lane) {
            lane_record.bytes = lane_record
                .bytes
                .checked_add(payload_bytes)
                .ok_or(Error::BudgetExceeded("lane byte"))?;
            lane_record.completed = lane_record.completed.saturating_add(1);
        }
        kernel.push_event(Event::ChannelSend { channel, sequence });
        for id in cap_ids {
            kernel.metrics.transfers = kernel.metrics.transfers.saturating_add(1);
            kernel.push_event(Event::CapTransferred { cap: id, channel });
        }
        Ok(sequence)
    }

    /// Publish a message on a topic under a capability.
    ///
    /// The capability is the authority: it must be live (not revoked and not
    /// expired), and when it carries a topic set the topic must be in it. A
    /// capability bound to a peer publishes only through
    /// [`Agent::publish_as`]: a channel cannot prove who published, so an
    /// unauthenticated publish cannot exercise a bound capability. The payload
    /// is charged against the capability's byte budget intersected with the
    /// lane's. The message transfers no capabilities; use [`Agent::send`] for
    /// that.
    pub fn publish(
        &self,
        lane: LaneId,
        channel: ChannelId,
        cap: &CapHandle,
        topic: &str,
        payload: Value,
    ) -> Result<u64> {
        self.publish_as(None, lane, channel, cap, topic, payload)
    }

    /// [`Agent::publish`] on behalf of the peer the transport authenticated.
    ///
    /// A refusal is recorded here, not only in [`Agent::publish`].
    ///
    /// Like [`Agent::call_as`], this takes a raw [`PeerIdentity`] and never
    /// calls [`crate::identity::IdentityPolicy::admit`] (RPC-57, R11-4):
    /// transport-side dispatch must admit first and pass the admitted
    /// identity. See [`Agent::call_as`] for the deprecation for peer traffic.
    pub fn publish_as(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        channel: ChannelId,
        cap: &CapHandle,
        topic: &str,
        payload: Value,
    ) -> Result<u64> {
        let result = self.publish_inner(peer, lane, channel, cap, topic, payload);
        self.note_refusal(lane, Some(cap.id()), None, result)
    }

    fn publish_inner(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        channel: ChannelId,
        cap: &CapHandle,
        topic: &str,
        payload: Value,
    ) -> Result<u64> {
        let mut kernel = self.cell.borrow_mut();
        refresh_clock(&mut kernel);
        let (lane_closed, lane_budget, lane_bytes, lane_capacity) = {
            let lane_record = kernel.lanes.get(&lane).ok_or(Error::UnknownLane(lane.0))?;
            (
                lane_record.closed,
                lane_record.budget,
                lane_record.bytes,
                lane_record.has_capacity(),
            )
        };
        if lane_closed {
            return Err(Error::UnknownLane(lane.0));
        }
        if !lane_capacity {
            return Err(Error::BudgetExceeded("lane call"));
        }
        let record = kernel
            .caps
            .get(&cap.id())
            .ok_or(Error::UnknownCapability(cap_token(cap.id())))?
            .clone();
        if record.revoked {
            return Err(Error::Revoked(cap_token(cap.id())));
        }
        if record.expires_at.is_some_and(|expires_at| {
            kernel.now_ms >= expires_at || record.wall_clock != kernel.wall_clock
        }) {
            if record.wall_clock != kernel.wall_clock {
                return Err(Error::Identity(
                    "the capability's deadline is in another clock domain",
                ));
            }
            kernel.push_event(Event::CapExpired(cap.id()));
            return Err(Error::Revoked(cap_token(cap.id())));
        }
        if let Some(bound) = record.attrs.bound_to {
            if !crate::identity::matches(crate::identity::presented_fingerprint(peer), bound) {
                return Err(Error::Identity(
                    "capability is bound to a different peer identity",
                ));
            }
        }
        if record.attrs.read_only {
            // Publishing writes to a channel; a read-only grant cannot mutate.
            return Err(Error::ReadOnly);
        }
        // Publishing is a grant of its own: holding a capability for some other
        // provider must not let a lane speak on a channel under a topic a
        // subscriber trusts.
        if !record.attrs.publish {
            return Err(Error::MethodNotGranted {
                method: "publish".to_string(),
            });
        }
        // The topic is attacker-controlled text that reaches an event and an
        // error message, so it is validated here like a method name, before it
        // can be copied anywhere.
        check_topic(topic)?;
        if let Some(topics) = &record.attrs.topics {
            if !topics.contains(topic) {
                return Err(Error::TopicNotGranted(topic.to_string()));
            }
        }
        // Channel state is checked before the budget is charged: a refused
        // publish must not consume the capability's bytes.
        let (can_send, queued) = {
            let channel_record = kernel
                .channels
                .get(&channel)
                .ok_or(Error::UnknownChannel(channel.0))?;
            (channel_record.can_send(), channel_record.queued())
        };
        if !can_send {
            return Err(Error::InvalidArgument("channel is closed or receive-only"));
        }
        let ceiling = kernel.channel_ceiling;
        if queued >= ceiling {
            kernel.metrics.backpressure_refusals =
                kernel.metrics.backpressure_refusals.saturating_add(1);
            return Err(Error::Backpressure("channel queue ceiling reached"));
        }
        let effective = record.attrs.budget.intersect(&lane_budget);
        // The shape gate runs before the measurement, exactly as on the call
        // path: `wire_size` walks the whole value, and a publish that the ceiling
        // refuses must not pay that walk first (round 6, #1).
        if let Some(error) = shape_refusal(&payload, &effective) {
            return Err(error);
        }
        if value_too_deep(&payload, crate::wire::MAX_VALUE_DEPTH) {
            return Err(Error::BudgetExceeded("depth"));
        }
        // The channel path enforces the call path's egress policy: a value
        // carrying structural secrets must not cross it (R2-BND-01). The one
        // call also proves canonical form for a decodable image and fails
        // closed on a corrupt one, so no separate `check_module_payload`
        // call is needed here: opaque bytes pass, a secret image is refused
        // as `provider/secret-material`, and a non-canonical image as a
        // payload fault. The check runs after the shape/depth ceilings, so
        // the policy walk never runs on a value deeper than the stack
        // (round 30, L-8), and before any meter is charged, so a refused
        // publish spends nothing. The decode runs on bytes a guest may have
        // chosen, so a panic in it is contained and reported as a provider
        // fault, exactly as the call path contains it.
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::security::assert_no_structural_secrets(&payload)
        }))
        .unwrap_or_else(|_| {
            Err(Error::Provider {
                code: "provider/egress-panic".to_string(),
            })
        });
        checked?;
        // The topic name is metadata the channel stores and forwards, so it is
        // payload as far as the grant is concerned: charging only the value let
        // a 1 KiB topic ride through a 32-byte budget.
        let payload_bytes = payload
            .wire_size()
            .checked_add(topic.len() as u64)
            .ok_or(Error::BudgetExceeded("byte"))?;
        // The stored record, not the payload, is what the channel and the
        // kernel hold. It is measured with the same function `enqueue` uses, so
        // this pre-check is conclusive and a publish it passes cannot be
        // refused after the grant was spent (R-17 round 4, #1-#2).
        let stored_bytes = crate::channel::Channel::message_bytes(&payload, &[], Some(topic));
        // Channel capacity comes before the charge: a publish the channel would
        // refuse must not spend the grant or queue nothing silently.
        {
            let channel_record = kernel
                .channels
                .get(&channel)
                .ok_or(Error::UnknownChannel(channel.0))?;
            if !channel_record.has_room_for(stored_bytes) {
                kernel.metrics.backpressure_refusals =
                    kernel.metrics.backpressure_refusals.saturating_add(1);
                return Err(Error::Backpressure("channel byte ceiling reached"));
            }
        }
        if kernel.queued_channel_bytes.saturating_add(stored_bytes) > MAX_QUEUED_CHANNEL_BYTES {
            kernel.metrics.backpressure_refusals =
                kernel.metrics.backpressure_refusals.saturating_add(1);
            return Err(Error::Backpressure("the kernel's channel byte ceiling"));
        }
        if payload_bytes > effective.max_bytes {
            return Err(Error::BudgetExceeded("byte"));
        }
        if lane_bytes
            .checked_add(payload_bytes)
            .ok_or(Error::BudgetExceeded("lane byte"))?
            > lane_budget.max_bytes
        {
            return Err(Error::BudgetExceeded("lane byte"));
        }
        // A publish is a call through the capability and through every
        // ancestor, exactly like `call_inner`.
        let mut chain: Vec<CapId> = record.lineage.clone();
        chain.push(cap.id());
        for id in &chain {
            if let Some(meter) = meter_for(&kernel, *id)? {
                meter.check(payload_bytes)?;
            }
        }
        for id in &chain {
            if let Some(meter) = meter_mut_for(&mut kernel, *id)? {
                meter.charge(payload_bytes)?;
            }
        }
        let record = kernel
            .channels
            .get_mut(&channel)
            .ok_or(Error::UnknownChannel(channel.0))?;
        // A publish needs the sequence, not the message: `send_topic` would
        // copy the whole payload for a value this path discards (round 2, #1).
        let sequence = record.send_topic_sequence(lane, topic, payload, Vec::new())?;
        kernel.queued_channel_bytes = kernel.queued_channel_bytes.saturating_add(stored_bytes);
        if let Some(lane_record) = kernel.lanes.get_mut(&lane) {
            lane_record.bytes = lane_record
                .bytes
                .checked_add(payload_bytes)
                .ok_or(Error::BudgetExceeded("lane byte"))?;
            lane_record.completed = lane_record.completed.saturating_add(1);
        }
        kernel.push_event(Event::ChannelSend { channel, sequence });
        Ok(sequence)
    }

    /// Receive the next message published on `topic`, as `lane`.
    ///
    /// `lane` must be subscribed to the channel. Receiving used to need nothing
    /// but a channel id, and ids were a sequential counter, so any lane in the
    /// kernel could drain any other lane's messages. A lane that may not read a
    /// channel gets the same answer as one that names a channel which does not
    /// exist, so the refusal is not an oracle.
    pub fn recv_topic(
        &self,
        lane: LaneId,
        channel: ChannelId,
        topic: &str,
    ) -> Result<Option<Message>> {
        let outcome = {
            let mut kernel = self.cell.borrow_mut();
            (|| -> Result<Option<Message>> {
                check_subscriber(&kernel, lane, channel)?;
                // A topic the channel could never hold is invalid text, not "no
                // message". The subscriber check comes first so an unsubscribed
                // lane still cannot tell an invalid topic from a valid one.
                check_topic(topic)?;
                let record = kernel
                    .channels
                    .get_mut(&channel)
                    .ok_or(Error::UnknownChannel(channel.0))?;
                let message = record.recv_topic(topic)?;
                if let Some(message) = &message {
                    let bytes = Channel::message_bytes(
                        &message.payload,
                        &message.caps,
                        message.topic.as_deref(),
                    );
                    kernel.queued_channel_bytes = kernel.queued_channel_bytes.saturating_sub(bytes);
                    kernel.push_event(Event::ChannelRecv {
                        channel,
                        sequence: message.sequence,
                    });
                }
                Ok(message)
            })()
        };
        if let Err(error) = &outcome {
            // A refused receive is a refusal like any other: a lane scanning
            // channel ids must not be invisible in the metrics (R-17 round 5,
            // L-6).
            self.record_refusal(lane, None, None, error);
        }
        outcome
    }

    /// Receive the next message on a channel, as `lane`.
    ///
    /// `lane` must be subscribed to the channel; see [`Agent::recv_topic`].
    pub fn recv(&self, lane: LaneId, channel: ChannelId) -> Result<Option<Message>> {
        let outcome = {
            let mut kernel = self.cell.borrow_mut();
            (|| -> Result<Option<Message>> {
                check_subscriber(&kernel, lane, channel)?;
                let record = kernel
                    .channels
                    .get_mut(&channel)
                    .ok_or(Error::UnknownChannel(channel.0))?;
                let message = record.recv()?;
                if let Some(message) = &message {
                    let bytes = Channel::message_bytes(
                        &message.payload,
                        &message.caps,
                        message.topic.as_deref(),
                    );
                    kernel.queued_channel_bytes = kernel.queued_channel_bytes.saturating_sub(bytes);
                    kernel.push_event(Event::ChannelRecv {
                        channel,
                        sequence: message.sequence,
                    });
                }
                Ok(message)
            })()
        };
        if let Err(error) = &outcome {
            self.record_refusal(lane, None, None, error);
        }
        outcome
    }

    /// Issue a call. The returned promise is pending until the kernel runs.
    ///
    /// Refusals are recorded as [`Event::CallRefused`] plus a specific
    /// budget/tool event, and in [`Metrics`]. Argument values never enter the
    /// event log.
    pub fn call(
        &self,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
    ) -> Result<PromiseHandle> {
        self.call_as(None, lane, cap, method, args)
    }

    /// Issue a call that carries an envelope payload of `payload_bytes`.
    ///
    /// Transport dispatchers use this so the payload bytes an envelope carries
    /// are charged against the same `max_bytes` ceiling as the arguments. A
    /// peer cannot move a large Infinity image for free.
    pub fn call_with_payload(
        &self,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
        payload_bytes: u64,
    ) -> Result<PromiseHandle> {
        self.call_as_with_payload(None, lane, cap, method, args, payload_bytes)
    }

    /// Issue a call on behalf of the peer the transport authenticated.
    ///
    /// `None` means no identity was presented. A capability bound with
    /// [`Agent::introduce_to`] is refused unless the presented fingerprint
    /// matches, which is how a capability handed to one peer stays useless to
    /// every other one.
    ///
    /// # Deprecated for peer traffic (RPC-57, R11-4)
    ///
    /// This takes a raw [`PeerIdentity`] and never calls
    /// [`crate::identity::IdentityPolicy::admit`]: a fabricated peer that
    /// presents a copied certificate's bytes runs as that peer. Transport-side
    /// dispatch must go through [`Agent::call_peer`] (admit first, then call
    /// with the admitted identity) or [`Agent::dispatch_envelope`]; use this
    /// only for in-process calls where the caller already holds an admitted
    /// identity, as `src/bin/peer.rs` does.
    pub fn call_as(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
    ) -> Result<PromiseHandle> {
        self.call_as_with_payload(peer, lane, cap, method, args, 0)
    }

    /// [`Agent::call_as`] with an envelope payload charged against the budget.
    ///
    /// See [`Agent::call_as`] for the deprecation for peer traffic (RPC-57,
    /// R11-4): this takes the same raw peer and also skips `admit`.
    pub fn call_as_with_payload(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
        payload_bytes: u64,
    ) -> Result<PromiseHandle> {
        self.call_with_origin(peer, lane, cap, method, args, payload_bytes, false)
    }

    /// One call with an explicit origin.
    ///
    /// `from_peer` marks arguments that a transport decoded: those can never
    /// carry authority, because a promise id names a result this kernel computed
    /// for someone else and a capability id in an argument is opaque data.
    #[allow(clippy::too_many_arguments)]
    fn call_with_origin(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
        payload_bytes: u64,
        from_peer: bool,
    ) -> Result<PromiseHandle> {
        self.call_with_origin_payload(
            peer,
            lane,
            cap,
            method,
            args,
            payload_bytes,
            Vec::new(),
            from_peer,
        )
    }

    /// One call with an explicit origin and the payload bytes it carried.
    ///
    /// The payload is what a bulk or blob provider reads; it was already charged
    /// as `payload_bytes`, so it travels to the provider instead of being
    /// discarded after the charge.
    #[allow(clippy::too_many_arguments)]
    fn call_with_origin_payload(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
        payload_bytes: u64,
        payload: Vec<u8>,
        from_peer: bool,
    ) -> Result<PromiseHandle> {
        if from_peer
            && args
                .iter()
                .any(|arg| matches!(arg, Arg::Promise(_) | Arg::Cap(_)))
        {
            // An uncounted refusal is an operator blind spot, and a peer could
            // hide an identity refusal behind it (round 8, F2).
            let error = Error::Wire("an envelope cannot carry a promise or capability argument");
            self.record_refusal(lane, Some(cap.id()), Some(method), &error);
            return Err(error);
        }
        let cap_id = cap.id();
        let result = self.call_inner_payload(
            peer,
            lane,
            cap,
            method,
            args,
            payload_bytes,
            payload,
            from_peer,
        );
        if let Err(error) = &result {
            let mut kernel = self.cell.borrow_mut();
            kernel.metrics.calls_refused = kernel.metrics.calls_refused.saturating_add(1);
            kernel.push_event(Event::CallRefused {
                lane,
                cap: Some(cap_id),
                code: error.code().to_string(),
                method: Some(method_event_label(method)),
            });
            match error {
                Error::BudgetExceeded(dimension) => {
                    kernel.metrics.budget_exhaustions =
                        kernel.metrics.budget_exhaustions.saturating_add(1);
                    kernel.push_event(Event::BudgetExhausted {
                        cap: Some(cap_id),
                        dimension: (*dimension).to_string(),
                    });
                }
                Error::Backpressure(_) => {
                    kernel.metrics.backpressure_refusals =
                        kernel.metrics.backpressure_refusals.saturating_add(1);
                }
                Error::Identity(_) => {
                    kernel.metrics.identity_refusals =
                        kernel.metrics.identity_refusals.saturating_add(1);
                }
                Error::ToolPolicy(reason) => {
                    kernel.metrics.tool_refusals = kernel.metrics.tool_refusals.saturating_add(1);
                    kernel.push_event(Event::ToolRefused {
                        cap: cap_id,
                        reason: (*reason).to_string(),
                    });
                }
                _ => {}
            }
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn call_inner_payload(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
        payload_bytes: u64,
        payload: Vec<u8>,
        from_peer: bool,
    ) -> Result<PromiseHandle> {
        // Either selector alone is wrong: `call_as` builds its arguments
        // in-process yet still queues for a peer (`peer.is_some()`), and a
        // transport that decoded an envelope but could not name the peer
        // (`from_peer`) must not have that peer's work filed as the agent's own,
        // or it becomes indistinguishable from an in-process promise and key
        // (R-11 round 11, #4).
        //
        // The guard is repeated rather than asserted: a release build compiles an
        // assertion out, and this is the choke point every entry point reaches
        // (the red-team battery, H2.33).
        if from_peer
            && args
                .iter()
                .any(|arg| matches!(arg, Arg::Promise(_) | Arg::Cap(_)))
        {
            let error = Error::Wire("an envelope cannot carry a promise or capability argument");
            self.record_refusal(lane, Some(cap.id()), Some(method), &error);
            return Err(error);
        }
        // A method name is caller-controlled text that reaches a refusal
        // message, an event and a receipt. A granted name is bounded at mint
        // (1..=1024 bytes), so a longer one cannot be granted and is refused
        // before anything clones or walks it (round 6, #6).
        if method.len() > MAX_GRANTED_METHOD_BYTES {
            return Err(Error::InvalidArgument(
                "a method name must be at most 1024 bytes",
            ));
        }
        // The wire bounds a message's argument list; an in-process caller is
        // bounded here, before any per-argument walk (round 7, F4).
        if args.len() > MAX_ARGS_PER_CALL {
            return Err(Error::BudgetExceeded("args"));
        }
        let mut kernel = self.cell.borrow_mut();
        // The expiry check below compares against `now_ms`. In wall-clock mode
        // that value only moves when someone refreshes it, so a capability whose
        // TTL elapsed since the last call used to be queued (and charged) and
        // refused only at dispatch.
        refresh_clock(&mut kernel);
        let cap_id = cap.id();
        let record = kernel
            .caps
            .get(&cap_id)
            .ok_or(Error::UnknownCapability(cap_token(cap_id)))?
            .clone();
        if record.revoked {
            return Err(Error::Revoked(cap_token(cap_id)));
        }
        if record.expires_at.is_some_and(|expires_at| {
            kernel.now_ms >= expires_at || record.wall_clock != kernel.wall_clock
        }) {
            // An expired capability is refused exactly like a revoked one. The
            // event lets an operator see the difference, and only a deadline
            // this clock can read is an expiry (round 7, L2). A deadline from
            // the other domain is `rpc/identity` on every path, so one call
            // answers one code (round 8, F3).
            if record.wall_clock != kernel.wall_clock {
                return Err(Error::Identity(
                    "the capability's deadline is in another clock domain",
                ));
            }
            kernel.push_event(Event::CapExpired(cap_id));
            return Err(Error::Revoked(cap_token(cap_id)));
        }
        // Identity binding is checked before any authority is exercised: a
        // capability introduced to one peer must be useless to another, even
        // with the exact same id.
        if let Some(bound) = record.attrs.bound_to {
            if !crate::identity::matches(crate::identity::presented_fingerprint(peer), bound) {
                return Err(Error::Identity(
                    "capability is bound to a different peer identity",
                ));
            }
        }
        let (lane_closed, lane_capacity, lane_budget, lane_bytes) = {
            let lane_record = kernel.lanes.get(&lane).ok_or(Error::UnknownLane(lane.0))?;
            (
                lane_record.closed,
                lane_record.has_capacity(),
                lane_record.budget,
                lane_record.bytes,
            )
        };
        if lane_closed {
            return Err(Error::UnknownLane(lane.0));
        }
        if !lane_capacity {
            return Err(Error::BudgetExceeded("lane call"));
        }
        if !record.attrs.grants(method) {
            return Err(Error::MethodNotGranted {
                method: method.to_string(),
            });
        }
        // The captured surface, not the provider: this runs under the kernel
        // borrow, and a provider whose `methods()` consults the agent must not
        // see `RefCell already borrowed` (R-17 round 3, M-2).
        let facts = kernel.facts.get(&record.provider).ok_or(Error::Provider {
            code: "rpc/provider".to_string(),
        })?;
        if !facts.has_method(method) {
            return Err(Error::MethodNotGranted {
                method: method.to_string(),
            });
        }
        if record.attrs.read_only && facts.mutates(method) {
            return Err(Error::ReadOnly);
        }
        let effective = record.attrs.budget.intersect(&lane_budget);
        // The shape ceilings bound the work every later check does: the path
        // walk, the tool ceiling and the byte measurement all traverse the
        // value, so an oversized value is refused first, by the bounded walk.
        // Measuring with `wire_size` before this point walked a hostile value in
        // full (round 5, N2).
        for arg in &args {
            let Arg::Value(value) = arg else { continue };
            if let Some(error) = shape_refusal(value, &effective) {
                return Err(error);
            }
            // The wire's absolute ceiling binds an in-process caller too: a
            // value deeper than that cannot be dropped or cloned safely
            // (round 10, #2). It runs after the budget gate, which refuses a
            // wide value in constant time.
            if value_too_deep(value, crate::wire::MAX_VALUE_DEPTH) {
                return Err(Error::BudgetExceeded("depth"));
            }
        }
        // Path scope is enforced here, before the provider sees the call. The
        // walk is recursive: a `Path` nested in a list or map is the same
        // argument to a provider that flattens it.
        if let Some(scope) = &record.attrs.path_scope {
            for arg in &args {
                if let Arg::Value(value) = arg {
                    if let Some(path) = path_outside_scope(value, scope) {
                        return Err(Error::PathNotGranted(path));
                    }
                }
            }
        }
        // Tool policy is enforced here too.
        let mut args_bytes = 0u64;
        for arg in &args {
            args_bytes = args_bytes
                .checked_add(Arg::wire_size(arg))
                .ok_or(Error::BudgetExceeded("byte"))?;
        }
        if let Some(policy) = &record.attrs.tool_policy {
            if !policy.allowed.contains(method) {
                return Err(Error::ToolPolicy("tool not allowed"));
            }
            // Count every argument shape, recursively: a nested list or map
            // must not slip past the tool's payload ceiling.
            if args_bytes > policy.max_arg_bytes {
                return Err(Error::ToolPolicy("argument too large"));
            }
        }
        let call_bytes: u64 = args_bytes
            .checked_add(payload_bytes)
            .ok_or(Error::BudgetExceeded("byte"))?;
        if call_bytes > effective.max_bytes {
            return Err(Error::BudgetExceeded("byte"));
        }
        // A lane's byte ceiling is cumulative, not a per-call limit: otherwise
        // any number of calls each just under it would pass.
        if lane_bytes
            .checked_add(call_bytes)
            .ok_or(Error::BudgetExceeded("lane byte"))?
            > lane_budget.max_bytes
        {
            return Err(Error::BudgetExceeded("lane byte"));
        }
        // Every dependency must exist before anything is charged, recorded or
        // receipted: a refused call must leave no trace and cost nothing.
        let deps: Vec<PromiseId> = args.iter().filter_map(|arg| arg.promise()).collect();
        for dep in &deps {
            // A promise is the private result of one lane. Accepting an id from
            // another lane would deliver that lane's value to this caller and
            // turn the id space into a membership oracle.
            match kernel.promises.get(dep) {
                Some(record) if record.lane == lane.0 => {}
                _ => return Err(Error::UnknownPromise(dep.0)),
            }
        }
        // Registry ceilings are checked before charging: a refused call must
        // not consume budget, and the job/promise maps must stay finite even
        // when the caller never destroys its lane.
        //
        // The promise ceiling counts live records only (R2-R02-01): settled
        // records awaiting trim are dead weight, and counting them turned the
        // valve into a wall — a run that never drained filled the ceiling
        // with completed work and refused every new call. `settled` holds
        // each settled id exactly once (`record_settled` runs only on the
        // single settlement transition, and `trim_settled` removes a record
        // and its settled entry together), so live is exactly
        // `promises.len() - settled.len()`.
        if kernel.promises.len().saturating_sub(kernel.settled.len()) >= MAX_PROMISES {
            return Err(Error::BudgetExceeded("promises"));
        }
        if kernel.jobs.len() >= MAX_PROMISES {
            return Err(Error::BudgetExceeded("jobs"));
        }
        if kernel.jobs.len() >= kernel.queue_ceiling {
            return Err(Error::Backpressure("queue ceiling reached"));
        }
        // The budget of a capability bounds its whole subtree: a call through a
        // child is also a call through every ancestor, so the grant of a parent
        // is not multiplied by the branching factor of its delegations. Every
        // meter in the chain is checked before any is charged.
        let mut chain: Vec<CapId> = record.lineage.clone();
        chain.push(cap_id);
        for id in &chain {
            if let Some(meter) = meter_for(&kernel, *id)? {
                meter.check(call_bytes)?;
            }
        }
        for id in &chain {
            if let Some(meter) = meter_mut_for(&mut kernel, *id)? {
                meter.charge(call_bytes)?;
            }
        }
        if let Some(lane_record) = kernel.lanes.get_mut(&lane) {
            lane_record.bytes = lane_record
                .bytes
                .checked_add(call_bytes)
                .ok_or(Error::BudgetExceeded("lane byte"))?;
        }

        let promise_id = PromiseId(kernel.next_promise);
        kernel.next_promise += 1;
        kernel.promises.insert(
            promise_id,
            PromiseRecord::new_for(
                promise_id,
                lane.0,
                peer.is_some() || from_peer,
                crate::identity::presented_fingerprint(peer),
            ),
        );

        // The call is authorized at queue time, but the receipt is written at
        // dispatch: that is where revocation, expiry and identity are re-checked,
        // and a receipt must record the decision the kernel actually took.

        let job_id = kernel.next_job;
        kernel.next_job += 1;
        for dep in &deps {
            if let Some(record) = kernel.promises.get_mut(dep) {
                record.waiters = record.waiters.saturating_add(1);
            }
        }
        let call = Call {
            method: method.to_string(),
            args,
            path_scope: record.attrs.path_scope.clone(),
            redact: record.attrs.redact,
            read_only: record.attrs.read_only,
            tool_allows_process: record
                .attrs
                .tool_policy
                .as_ref()
                .map(|policy| policy.allow_process)
                .unwrap_or(false),
            actor: derived_call_actor(peer, peer.is_some() || from_peer, record.id),
            budget: effective,
            payload,
            // The queue time is only a placeholder; dispatch stamps the clock it
            // actually decided at (see `dispatch`).
            now_ms: kernel.now_ms,
        };
        let job = Job {
            id: job_id,
            lane,
            cap: cap_id,
            call,
            deps,
            promise: promise_id,
            state: JobState::Queued,
            args_bytes,
            receipted: false,
            identity: crate::identity::presented_fingerprint(peer),
            from_peer: peer.is_some() || from_peer,
        };
        kernel.jobs.insert(job_id, job);
        kernel.queue.push_back(job_id);
        if let Some(lane_record) = kernel.lanes.get_mut(&lane) {
            lane_record.pending += 1;
        }
        kernel.push_event(Event::CallQueued {
            job: job_id,
            lane,
            cap: cap_id,
            method: method_event_label(method),
            args_bytes,
            caller: crate::identity::presented_fingerprint(peer)
                .map(crate::identity::fingerprint_prefix),
        });
        kernel.metrics.calls_queued = kernel.metrics.calls_queued.saturating_add(1);
        // Budgets are charged here, before the call is queued. Dispatch
        // re-checks existence and revocation; providers receive the effective
        // budget in `Call` and tool adapters must enforce their wall ceiling.
        //
        // The handle below is the only owner of this promise now; set the
        // reference immediately before constructing it, so an earlier error
        // leaves an unreferenced (and therefore trimmable) record.
        if let Some(record) = kernel.promises.get_mut(&promise_id) {
            record.handles = 1;
        }
        Ok(PromiseHandle {
            agent: self.clone(),
            id: promise_id,
        })
    }

    /// Run until no job is queued. Returns the number of provider round-trips.
    pub fn run(&self) -> u64 {
        self.flush_promise_refops();
        self.flush_drops();
        loop {
            let batch = {
                let mut kernel = self.cell.borrow_mut();
                if kernel.dispatching {
                    // A provider called back into `run`. Its own provider is
                    // checked out, so a nested batch could not run and must not
                    // fail the queued work; the outer dispatch continues.
                    return kernel.metrics.round_trips;
                }
                if kernel.queue.is_empty() {
                    kernel.apply_deferred_refops();
                    kernel.trim_settled();
                    return kernel.metrics.round_trips;
                }
                // Reference operations that arrived during a provider call are
                // applied before the next batch is chosen.
                kernel.apply_deferred_refops();
                match kernel.next_batch() {
                    Ok(batch) if batch.is_empty() => {
                        // Work is queued (for a provider being notified), so
                        // nothing may be trimmed: a queued consumer may still
                        // need its producer's record.
                        kernel.apply_deferred_refops();
                        return kernel.metrics.round_trips;
                    }
                    Ok(batch) => batch,
                    Err(stuck) => {
                        // Only the jobs that cannot be ordered are failed; work
                        // for other providers stays queued.
                        for job_id in stuck {
                            let error = match kernel.jobs.get(&job_id) {
                                Some(job) if kernel.caps.contains_key(&job.cap) => {
                                    Error::PipelinedCycle
                                }
                                Some(job) => Error::UnknownCapability(cap_token(job.cap)),
                                None => Error::PipelinedCycle,
                            };
                            kernel.fail_job(job_id, error, true);
                        }
                        continue;
                    }
                }
            };
            self.dispatch(batch);
            // R2-R02-01: reclaim settled records as they are produced. The
            // only trim used to run at a full drain, so a run whose queue
            // never drained filled `MAX_PROMISES` with dead records and then
            // refused every new call. `trim_settled` evicts only unpinned
            // records (no live handle, no idempotency key, no queued waiter),
            // so a queued consumer's producer record survives until the
            // consumer runs.
            {
                let mut kernel = self.cell.borrow_mut();
                kernel.trim_settled();
            }
        }
    }

    /// Round-trips observed so far.
    pub fn round_trips(&self) -> u64 {
        self.cell.borrow().metrics.round_trips
    }

    /// Whether this kernel issued `promise`.
    ///
    /// Promise ids are a per-kernel counter, so two agents in one process issue
    /// colliding ids. A handle index into the wrong kernel would read, cancel or
    /// answer another tenant's call (round 3, F1).
    fn owns_promise(&self, promise: &PromiseHandle) -> bool {
        std::rc::Rc::ptr_eq(&self.cell, &promise.agent.cell)
    }

    /// Await a promise, running the kernel until it settles.
    pub fn await_promise(&self, promise: &PromiseHandle) -> Result<Value> {
        if !self.owns_promise(promise) {
            return Err(Error::UnknownPromise(promise.id.0));
        }
        if self.cell.borrow().dispatching {
            // A provider is running and the kernel cannot make progress for it:
            // the outer dispatch owns the queue. Spinning here would burn CPU
            // with no error and no settlement, and `rpc/provider` would invite
            // a retry of work that never ran.
            return Err(Error::UnresolvablePromise(promise.id.0));
        }
        loop {
            {
                let kernel = self.cell.borrow();
                let record = kernel
                    .promises
                    .get(&promise.id)
                    .ok_or(Error::UnknownPromise(promise.id.0))?;
                if record.state.is_settled() {
                    return record.value();
                }
            }
            if self.cell.borrow().queue.is_empty() {
                return Err(Error::UnresolvablePromise(promise.id.0));
            }
            let before = self.round_trips();
            self.run();
            if self.round_trips() == before && !self.cell.borrow().queue.is_empty() {
                // No batch ran: the only queued work belongs to a provider that
                // is being notified (a drop handler awaiting its own call).
                // Spinning here would burn CPU with no settlement.
                return Err(Error::UnresolvablePromise(promise.id.0));
            }
        }
    }

    /// Resolve a pending promise manually (used by peers that answer out of band).
    ///
    /// The answer carries the identity the transport presented, so
    /// [`Agent::resolve_as`] is the entry point a transport uses. This one
    /// presents none: it is the agent's own act, and it refuses the answer to
    /// any promise a peer queued, bound or not (R-11 round 10/11).
    pub fn resolve(&self, promise: &PromiseHandle, value: Value) -> Result<()> {
        self.resolve_as(None, promise, value)
    }

    /// [`Agent::resolve`] on behalf of the peer the transport authenticated.
    ///
    /// An out-of-band answer settles the same call dispatch would have run, so
    /// it is held to the same authority: the capability must be live and
    /// unexpired, the lane must exist, the peer binding must match, and the
    /// value is charged and shape-checked against the call's grant (round 7 F1,
    /// round 8 #2, round 9 F2/F3).
    pub fn resolve_as(
        &self,
        peer: Option<&PeerIdentity>,
        promise: &PromiseHandle,
        value: Value,
    ) -> Result<()> {
        if !self.owns_promise(promise) {
            return Err(Error::UnknownPromise(promise.id.0));
        }
        let mut kernel = self.cell.borrow_mut();
        // The expiry comparison below is against `now_ms`, which only moves when
        // it is refreshed in wall-clock mode (round 9, F3).
        refresh_clock(&mut kernel);
        let job = kernel
            .jobs
            .values()
            .find(|job| job.promise == promise.id)
            .cloned();
        // Who may answer is a property of the promise, not of its producing job:
        // a settled promise has no job, and without this gate a non-owner could
        // learn its state — and so its existence — by guessing an id, across
        // lanes (R-11 round 14, F1).
        let owner_of_record = kernel.promises.get(&promise.id).map(|record| {
            let same_origin = record.from_peer == peer.is_some();
            let same_peer = match record.identity {
                Some(owner) => {
                    crate::identity::matches(crate::identity::presented_fingerprint(peer), owner)
                }
                None => crate::identity::presented_fingerprint(peer).is_none(),
            };
            (record.lane, same_origin && same_peer)
        });
        if let Some((record_lane, owned)) = owner_of_record {
            if !owned {
                let error =
                    Error::Identity("a promise can only be answered by the peer that queued it");
                let lane = LaneId(record_lane);
                Self::record_refusal_in(
                    &mut kernel,
                    lane,
                    None,
                    job.as_ref().map(|job| job.call.method.as_str()),
                    &error,
                );
                return Err(error);
            }
        }
        if job.is_none() {
            // A pending promise always has a job. One without a job is already
            // settled (the settle below reports that); a pending one is a broken
            // invariant, and an answer with no job has no grant to be checked
            // against, so it fails closed.
            let pending = kernel
                .promises
                .get(&promise.id)
                .is_some_and(|record| record.state == crate::promise::PromiseState::Pending);
            if pending {
                return Err(Error::UnresolvablePromise(promise.id.0));
            }
        }
        if let Some(job) = &job {
            // Who may answer comes first: a capability's state is a fact about
            // the capability, and a peer that does not own the promise must not
            // learn it by guessing a promise id (R-11 round 13, L-4).
            // The promise records who queued it: an out-of-band answer is that
            // peer's act, not any holder's (round 9, F3).
            let owner_refusal = match kernel.promises.get(&promise.id) {
                Some(record) => {
                    // Origin and fingerprint both: an anonymous peer has no
                    // fingerprint but is still a peer, and it may answer its own
                    // call (round 10, F1).
                    let same_origin = record.from_peer == peer.is_some();
                    let same_peer = match record.identity {
                        Some(owner) => crate::identity::matches(
                            crate::identity::presented_fingerprint(peer),
                            owner,
                        ),
                        None => crate::identity::presented_fingerprint(peer).is_none(),
                    };
                    (!same_origin || !same_peer).then_some(Error::Identity(
                        "a promise can only be answered by the peer that queued it",
                    ))
                }
                // A record is created with its job and dropped only once settled
                // and unowned, so a missing one here is a broken invariant.
                // Skipping the ownership check would fail open in the one place
                // a peer chooses an answer (R-11 round 11, #6).
                None => Some(Error::UnknownPromise(promise.id.0)),
            };
            if let Some(error) = owner_refusal {
                Self::record_refusal_in(
                    &mut kernel,
                    job.lane,
                    Some(job.cap),
                    Some(job.call.method.as_str()),
                    &error,
                );
                return Err(error);
            }
            // Everything the checks need is read out first: recording a refusal
            // takes the kernel mutably, which a live capability borrow forbids
            // (R-11 round 11, #5).
            let (revoked, expires_at, wall_clock, bound_to) = match kernel.caps.get(&job.cap) {
                Some(record) => (
                    record.revoked,
                    record.expires_at,
                    record.wall_clock,
                    record.attrs.bound_to,
                ),
                None => {
                    // The capability a queued promise names is gone (its last
                    // handle was dropped): a peer answering it must see the
                    // refusal on the tape too (R-15 round 5, #1).
                    let error = Error::UnknownCapability(cap_token(job.cap));
                    Self::record_refusal_in(
                        &mut kernel,
                        job.lane,
                        Some(job.cap),
                        Some(job.call.method.as_str()),
                        &error,
                    );
                    return Err(error);
                }
            };
            if revoked {
                Self::record_refusal_in(
                    &mut kernel,
                    job.lane,
                    Some(job.cap),
                    Some(job.call.method.as_str()),
                    &Error::Revoked(cap_token(job.cap)),
                );
                return Err(Error::Revoked(cap_token(job.cap)));
            }
            if expires_at.is_some_and(|expires_at| {
                kernel.now_ms >= expires_at || wall_clock != kernel.wall_clock
            }) {
                let error = if wall_clock != kernel.wall_clock {
                    Error::Identity("the capability's deadline is in another clock domain")
                } else {
                    Error::Revoked(cap_token(job.cap))
                };
                Self::record_refusal_in(
                    &mut kernel,
                    job.lane,
                    Some(job.cap),
                    Some(job.call.method.as_str()),
                    &error,
                );
                return Err(error);
            }
            if let Some(bound) = bound_to {
                if !crate::identity::matches(crate::identity::presented_fingerprint(peer), bound) {
                    let error = Error::Identity(
                        "a bound capability's promise can only be answered by its peer",
                    );
                    Self::record_refusal_in(
                        &mut kernel,
                        job.lane,
                        Some(job.cap),
                        Some(job.call.method.as_str()),
                        &error,
                    );
                    return Err(error);
                }
            }
            // The lane's current grant, copied out before anything records a
            // refusal: recording takes the kernel mutably.
            let lane_budget = kernel
                .lanes
                .get(&job.lane)
                .filter(|record| !record.closed)
                .map(|record| record.budget);
            let Some(lane_budget) = lane_budget else {
                let error = Error::UnknownLane(job.lane.0);
                Self::record_refusal_in(
                    &mut kernel,
                    job.lane,
                    Some(job.cap),
                    Some(job.call.method.as_str()),
                    &error,
                );
                return Err(error);
            };
            let budget = job.call.budget.intersect(&lane_budget);
            // An out-of-band answer is the one path where a peer chooses a value
            // that becomes a promise's answer, so its budget and shape refusals
            // must reach the metrics and the tape like every other refusal
            // (R-11 round 12, F2).
            if let Some(error) = shape_refusal(&value, &budget) {
                Self::record_refusal_in(
                    &mut kernel,
                    job.lane,
                    Some(job.cap),
                    Some(job.call.method.as_str()),
                    &error,
                );
                return Err(error);
            }
            // The absolute wire ceiling too: a redaction or a later clone walks
            // the value recursively (round 10, #1).
            if value_too_deep(&value, crate::wire::MAX_VALUE_DEPTH) {
                let error = Error::BudgetExceeded("depth");
                Self::record_refusal_in(
                    &mut kernel,
                    job.lane,
                    Some(job.cap),
                    Some(job.call.method.as_str()),
                    &error,
                );
                return Err(error);
            }
        }
        drop(kernel);
        // The same egress policy dispatch applies: a redacting call receives a
        // redacted value, and a call that did not ask for redaction must not
        // receive a module that still carries structural secrets.
        let value = match &job {
            Some(job) => {
                let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if job.call.redact {
                        Ok(crate::security::redact_value(value))
                    } else {
                        crate::security::assert_no_structural_secrets(&value).map(|()| value)
                    }
                }))
                .unwrap_or_else(|_| {
                    Err(Error::Provider {
                        code: "provider/egress-panic".to_string(),
                    })
                });
                checked?
            }
            None => value,
        };
        // Eligibility first: a cancelled or already-settled promise must not
        // debit the chain for a value the caller will never receive
        // (audit AR-02).
        {
            let state = {
                let kernel = self.cell.borrow();
                match kernel.promises.get(&promise.id) {
                    Some(record) => record.state.clone(),
                    None => return Err(Error::UnknownPromise(promise.id.0)),
                }
            };
            match state {
                crate::promise::PromiseState::Cancelled => {
                    return Err(Error::PromiseCancelled(promise.id.0));
                }
                crate::promise::PromiseState::Resolved(_)
                | crate::promise::PromiseState::Rejected(_) => {
                    // The refusal is counted, as the settle path counted it:
                    // an operator must see the attempt even though nothing was
                    // charged for it.
                    {
                        let mut kernel = self.cell.borrow_mut();
                        kernel.metrics.promises_double_settled =
                            kernel.metrics.promises_double_settled.saturating_add(1);
                    }
                    return Err(Error::PromiseAlreadyResolved(promise.id.0));
                }
                _ => {}
            }
        }
        if let Some(job) = &job {
            // Charged before the settlement: a value the grant cannot afford
            // must not become the promise's answer. When the job is still in the
            // queue it is removed below, so the dispatch egress charge cannot
            // double-charge; a job already executing may be charged a second
            // time, which errs on the refusing side. The refusal is counted and
            // taped after the borrow `charge_egress` holds is dropped
            // (R-11 round 12, F2).
            if let Err(error) = self.charge_egress(job, value.wire_size(), EgressCharge::Value) {
                let mut kernel = self.cell.borrow_mut();
                Self::record_refusal_in(
                    &mut kernel,
                    job.lane,
                    Some(job.cap),
                    Some(job.call.method.as_str()),
                    &error,
                );
                return Err(error);
            }
        }
        let mut kernel = self.cell.borrow_mut();
        let settled = {
            let record = kernel
                .promises
                .get_mut(&promise.id)
                .ok_or(Error::UnknownPromise(promise.id.0))?;
            let cancelled = record.state == crate::promise::PromiseState::Cancelled;
            (record.resolve(value), cancelled)
        };
        if settled.0.is_err() && !settled.1 {
            // A cancelled promise is a caller decision (round 6, #5).
            kernel.metrics.promises_double_settled =
                kernel.metrics.promises_double_settled.saturating_add(1);
        }
        settled.0?;
        // The answer is the decision: mark a *queued* job receipted before the
        // cleanup below, which would otherwise seal a refusal for a call that
        // was answered (R-02 round 4 #1). An in-flight job keeps the flag clear
        // so exactly one of resolve and dispatch seals the single admission
        // (R-13 round 11, M-2).
        if let Some(job) = &job {
            if kernel.queue.contains(&job.id) && kernel.receipts_enabled {
                if let Some(stored) = kernel.jobs.get_mut(&job.id) {
                    stored.receipted = true;
                }
            }
        }
        // A promise answered out of band must not still run its provider: the
        // side effect would happen after the caller already has the answer.
        if let Some(job_id) = kernel
            .jobs
            .iter()
            .find(|(id, job)| job.promise == promise.id && kernel.queue.contains(id))
            .map(|(id, _)| *id)
        {
            // The caller answered before the kernel ran the call; the queued
            // work is dropped, which is a refusal an audit must show.
            kernel.record_queued_refusal(job_id, &Error::PromiseAlreadyResolved(promise.id.0));
            kernel.queue.retain(|queued| *queued != job_id);
            let lane = kernel.jobs.get(&job_id).map(|job| job.lane);
            let method = kernel
                .jobs
                .get(&job_id)
                .map(|job| method_event_label(&job.call.method));
            let deps = kernel
                .jobs
                .get(&job_id)
                .map(|job| job.deps.clone())
                .unwrap_or_default();
            Kernel::release_waiters(&mut kernel, &deps);
            kernel.jobs.remove(&job_id);
            if let (Some(lane), Some(method)) = (lane, method) {
                if let Some(lane_record) = kernel.lanes.get_mut(&lane) {
                    lane_record.complete();
                }
                // The answered job never ran, but a tape that ends at
                // `call.queued` cannot tell that from a stranded job
                // (round 7, #3).
                kernel.push_event(Event::JobCompleted {
                    job: job_id,
                    lane,
                    method,
                });
            }
        }
        kernel.push_event(Event::PromiseResolved(promise.id));
        kernel.metrics.promises_resolved = kernel.metrics.promises_resolved.saturating_add(1);
        kernel.record_settled(promise.id);
        drop(kernel);
        if let Some(job) = &job {
            // The caller holds this value: seal the decision here, so a later
            // dispatch cannot seal a `Refused` receipt for a call that was
            // answered (round 4, #1).
            self.record_receipt(job, None);
        }
        Ok(())
    }

    /// Set the local queue ceiling. A value of zero is refused.
    pub fn set_queue_ceiling(&self, ceiling: usize) -> Result<()> {
        if ceiling == 0 {
            return Err(Error::InvalidArgument("queue ceiling must be non-zero"));
        }
        self.cell.borrow_mut().queue_ceiling = ceiling.min(MAX_PROMISES);
        Ok(())
    }

    /// Current local queue ceiling.
    pub fn queue_ceiling(&self) -> usize {
        self.cell.borrow().queue_ceiling
    }

    /// Issue the call an envelope describes, from a transport.
    ///
    /// An envelope is peer input, so its arguments cannot carry authority: a
    /// promise id would name a result this kernel computed for someone else,
    /// and a capability id in an argument is opaque data, not a grant. Both are
    /// refused as `rpc/wire`, and the envelope payload is charged like any
    /// other call.
    ///
    /// Transport-side dispatch should go through [`Agent::dispatch_envelope`],
    /// which admits the peer first; calling this directly with a raw
    /// [`PeerIdentity`] skips [`crate::identity::IdentityPolicy::admit`]
    /// entirely (RPC-55).
    ///
    /// # Deprecated for peer traffic (RPC-57, R11-4)
    ///
    /// A fabricated peer that presents a copied certificate's bytes runs as
    /// the peer it claims to be. The one legitimate direct use is in-process
    /// or local dispatch after `admit`: `src/bin/peer.rs` admits the peer,
    /// then calls this with the admitted identity.
    pub fn call_from_envelope(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        cap: &CapHandle,
        envelope: &crate::wire::Envelope,
    ) -> Result<PromiseHandle> {
        // The authority-argument guard is `call_with_origin_payload`'s, with
        // `from_peer` set: one choke point instead of a copy that a new entry
        // point can forget (round 4, #7).
        // The envelope's non-argument bytes are charged too: the method name
        // and any capability descriptors or table delta (RPC-52). Charging
        // only `payload.len()` let a peer move ~1.3 MiB of descriptor bytes
        // per call under a 100-byte grant. The charge is added to the payload
        // bytes the call already carries, so the existing `call_bytes`
        // accounting — capability ∩ lane, then the lane cumulative — enforces
        // it with no new machinery. In-process `call`/`call_as` have no
        // envelope, so they charge nothing extra.
        let payload_bytes = (envelope.payload.len() as u64)
            .checked_add(envelope.non_argument_wire_size())
            .ok_or(Error::BudgetExceeded("byte"))?;
        self.call_with_origin_payload(
            peer,
            lane,
            cap,
            &envelope.method,
            envelope.args.clone(),
            payload_bytes,
            envelope.payload.clone(),
            true,
        )
    }

    /// Issue a call with an idempotency key.
    ///
    /// A repeated key returns the existing promise when it is pending or
    /// resolved. A rejected/cancelled promise is forgotten so a mutating call
    /// can be retried. The key is scoped to the capability id and method.
    /// Mutating-domain semantics remain the provider's responsibility; this
    /// cache prevents a second invocation, it does not make a provider atomic.
    /// At most [`MAX_IDEMPOTENCY`] live claims are kept: a new key past the
    /// ceiling is refused with `BudgetExceeded("idempotency")` rather than
    /// evicting a live claim (RPC-06), so a flood can deny new idempotent
    /// calls but can never make a replayed key re-execute a mutation.
    pub fn call_idempotent(
        &self,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
        key: &str,
    ) -> Result<PromiseHandle> {
        self.call_idempotent_as(None, lane, cap, method, args, key)
    }

    /// [`Agent::call_idempotent`] on behalf of the peer the transport
    /// authenticated.
    ///
    /// A replay is a fresh exercise of the same authority: it re-checks that the
    /// capability is live and, when it is bound, that the caller is the bound
    /// peer. Caching the promise must not turn a revoked or rebound capability
    /// back on.
    ///
    /// # Deprecated for peer traffic (RPC-57, R11-4)
    ///
    /// This takes a raw [`PeerIdentity`] and never calls
    /// [`crate::identity::IdentityPolicy::admit`]: a fabricated peer that
    /// presents a copied certificate's bytes runs as that peer. Transport-side
    /// dispatch must go through [`Agent::call_peer`] (admit first, then call
    /// with the admitted identity) or [`Agent::dispatch_envelope`]; use this
    /// only for in-process calls where the caller already holds an admitted
    /// identity, as `src/bin/peer.rs` does.
    pub fn call_idempotent_as(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
        key: &str,
    ) -> Result<PromiseHandle> {
        self.call_idempotent_as_with_payload(peer, lane, cap, method, args, 0, key)
    }

    /// Issue a call on behalf of a peer the policy admitted.
    ///
    /// [`Agent::call_as`] takes a bare [`PeerIdentity`], which carries no proof
    /// on its own - an unverified certificate claim is a bare identity too, and
    /// `admit` refuses it (RPC-55); this takes the type
    /// [`crate::identity::IdentityPolicy::admit`] returned, so a dispatcher that
    /// has one has already run the policy and cannot silently drop the trust
    /// level.
    ///
    /// This is a transport-facing entry point (RPC-57, R11-4): together with
    /// [`Agent::dispatch_envelope`], it is the only entry point a
    /// transport-side dispatcher should use.
    pub fn call_peer(
        &self,
        lane: LaneId,
        cap: &CapHandle,
        peer: &crate::identity::AdmittedIdentity,
        method: &str,
        args: Vec<Arg>,
    ) -> Result<PromiseHandle> {
        // The typed peer gate is a transport-facing entry point: its
        // arguments can come from an envelope, so the authority guard applies
        // (round 8, F1).
        self.call_with_origin(Some(peer.identity()), lane, cap, method, args, 0, true)
    }

    /// Admit a transport peer under `policy`, then dispatch an envelope.
    ///
    /// This is the one call a transport-side dispatcher needs: the policy decides
    /// whether the peer may proceed at all, and the admitted identity is what the
    /// kernel checks a binding against. Calling [`Agent::call_from_envelope`]
    /// directly with a raw `PeerIdentity` skips [`crate::identity::IdentityPolicy::admit`]
    /// entirely.
    ///
    /// This is a transport-facing entry point (RPC-57, R11-4): together with
    /// [`Agent::call_peer`], it is the only entry point a transport-side
    /// dispatcher should use.
    ///
    /// `loopback` must come from the connection's own addresses (see
    /// [`crate::identity::IdentityPolicy::admit`]); it is never a header or a caller flag.
    pub fn dispatch_envelope(
        &self,
        policy: &crate::identity::IdentityPolicy,
        peer: Option<&PeerIdentity>,
        loopback: bool,
        lane: LaneId,
        cap: &CapHandle,
        envelope: &crate::wire::Envelope,
    ) -> Result<PromiseHandle> {
        if envelope.kind != crate::wire::Kind::Request {
            let error = Error::Wire("an envelope entry point takes a request");
            self.record_refusal(lane, Some(cap.id()), None, &error);
            return Err(error);
        }
        let admitted = match policy.admit(peer, loopback) {
            Ok(admitted) => admitted,
            Err(error) => {
                // An authentication refusal is an identity refusal an operator
                // must be able to see (round 7, L4).
                let mut kernel = self.cell.borrow_mut();
                Self::record_refusal_in(
                    &mut kernel,
                    lane,
                    Some(cap.id()),
                    Some(&envelope.method),
                    &error,
                );
                return Err(error);
            }
        };
        self.call_from_envelope(Some(admitted.identity()), lane, cap, envelope)
    }

    /// [`Agent::call_idempotent_as`] for a call that carries `payload_bytes`.
    ///
    /// Only the payload **size** is part of the fingerprint, because this entry
    /// point never sees the body: two payloads of the same length under one key
    /// are the same call to it. A caller that holds the body uses
    /// [`Agent::call_idempotent_as_with_body`], which fingerprints its content.
    /// The bytes are charged exactly as a non-idempotent call would charge them.
    ///
    /// See [`Agent::call_idempotent_as`] for the deprecation for peer traffic
    /// (RPC-57, R11-4): this takes the same raw peer and also skips `admit`.
    #[allow(clippy::too_many_arguments)]
    pub fn call_idempotent_as_with_payload(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
        payload_bytes: u64,
        key: &str,
    ) -> Result<PromiseHandle> {
        self.call_idempotent_inner(
            peer,
            lane,
            cap,
            method,
            args,
            payload_bytes,
            None,
            key,
            false,
        )
    }

    /// [`Agent::call_idempotent_as`] for a call that carries a `body`.
    ///
    /// The body's content is part of the fingerprint, so two same-length
    /// payloads are different calls and a replay with an edited body is
    /// refused.
    ///
    /// See [`Agent::call_idempotent_as`] for the deprecation for peer traffic
    /// (RPC-57, R11-4): this takes the same raw peer and also skips `admit`.
    #[allow(clippy::too_many_arguments)]
    pub fn call_idempotent_as_with_body(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
        body: &[u8],
        key: &str,
    ) -> Result<PromiseHandle> {
        self.call_idempotent_inner(
            peer,
            lane,
            cap,
            method,
            args,
            body.len() as u64,
            Some(body),
            key,
            false,
        )
    }

    /// [`Agent::call_idempotent_as`] for a call decoded from a peer's envelope.
    ///
    /// This is the peer-facing keyed entry point: it applies the same
    /// authority-argument guard as [`Agent::call_from_envelope`], so an envelope
    /// can never carry `Arg::Promise` or `Arg::Cap` into a provider through a
    /// retry (round 7, M-1).
    ///
    /// # Deprecated for peer traffic (RPC-57, R11-4)
    ///
    /// This takes a raw [`PeerIdentity`] and never calls
    /// [`crate::identity::IdentityPolicy::admit`]: a fabricated peer that
    /// presents a copied certificate's bytes runs as that peer. Transport-side
    /// dispatch must go through [`Agent::dispatch_envelope`], which admits
    /// the peer first; use this only for in-process calls where the caller
    /// already holds an admitted identity.
    pub fn call_idempotent_from_envelope(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        cap: &CapHandle,
        envelope: &crate::wire::Envelope,
        key: &str,
    ) -> Result<PromiseHandle> {
        // The envelope's non-argument bytes are charged exactly as in
        // `call_from_envelope` (RPC-52): the method name and any capability
        // descriptors or table delta ride on `payload_bytes`, so the miss
        // path charges them and the idempotency fingerprint covers them —
        // a retry with a changed descriptor table is a different call, not
        // a replay of the first one.
        let payload_bytes = (envelope.payload.len() as u64)
            .checked_add(envelope.non_argument_wire_size())
            .ok_or(Error::BudgetExceeded("byte"))?;
        self.call_idempotent_inner(
            peer,
            lane,
            cap,
            &envelope.method,
            envelope.args.clone(),
            payload_bytes,
            Some(&envelope.payload),
            key,
            true,
        )
    }

    /// The shared body of the keyed entries.
    ///
    /// `from_peer` selects the authority-argument guard: the `_as` variants are
    /// in-process (they pass `false`), and
    /// [`Agent::call_idempotent_from_envelope`] passes `true`. A dispatcher that
    /// serves decoded envelopes must use the latter (round 7, M-1).
    #[allow(clippy::too_many_arguments)]
    fn call_idempotent_inner(
        &self,
        peer: Option<&PeerIdentity>,
        lane: LaneId,
        cap: &CapHandle,
        method: &str,
        args: Vec<Arg>,
        payload_bytes: u64,
        body: Option<&[u8]>,
        key: &str,
        from_peer: bool,
    ) -> Result<PromiseHandle> {
        // The method goes into the key map and the fingerprint, so its bound
        // is checked before anything copies it (round 7, F3).
        if method.len() > MAX_GRANTED_METHOD_BYTES {
            let error = Error::InvalidArgument("a method name must be at most 1024 bytes");
            self.record_refusal(lane, Some(cap.id()), Some(method), &error);
            return Err(error);
        }
        if args.len() > MAX_ARGS_PER_CALL {
            let error = Error::BudgetExceeded("args");
            self.record_refusal(lane, Some(cap.id()), Some(method), &error);
            return Err(error);
        }
        if key.is_empty() {
            let error = Error::InvalidArgument("idempotency key is empty");
            self.record_refusal(lane, Some(cap.id()), Some(method), &error);
            return Err(error);
        }
        if key.len() > MAX_IDEMPOTENCY_KEY_BYTES {
            let error = Error::InvalidArgument("idempotency key is too long");
            self.record_refusal(lane, Some(cap.id()), Some(method), &error);
            return Err(error);
        }
        // The fingerprint hashes every byte of the arguments, so the shape
        // ceilings gate the work before anything traverses the value. The
        // capability's budget is the widest grant this call can run under; the
        // lane intersection is re-checked on the queue path (round 5, N3).
        if !self.cell.borrow().caps.contains_key(&cap.id()) {
            let error = Error::UnknownCapability(cap_token(cap.id()));
            self.record_refusal(lane, Some(cap.id()), Some(method), &error);
            return Err(error);
        }
        // Identity is checked before any authority is measured: a capability
        // bound to another peer answers `rpc/identity` whatever its arguments
        // look like, so the refusal cannot be an oracle for the budget shape
        // (round 5, F4).
        {
            let mut kernel = self.cell.borrow_mut();
            refresh_clock(&mut kernel);
            let (revoked, state, bound) = {
                let record = kernel
                    .caps
                    .get(&cap.id())
                    .ok_or(Error::UnknownCapability(cap_token(cap.id())))?;
                (
                    record.revoked,
                    liveness(&kernel, record),
                    record.attrs.bound_to,
                )
            };
            if revoked {
                let error = Error::Revoked(cap_token(cap.id()));
                Self::record_refusal_in(&mut kernel, lane, Some(cap.id()), Some(method), &error);
                return Err(error);
            }
            match state {
                Liveness::Live => {}
                Liveness::Dead => {
                    kernel.push_event(Event::CapExpired(cap.id()));
                    let error = Error::Revoked(cap_token(cap.id()));
                    Self::record_refusal_in(
                        &mut kernel,
                        lane,
                        Some(cap.id()),
                        Some(method),
                        &error,
                    );
                    return Err(error);
                }
                Liveness::ForeignClock => {
                    let error =
                        Error::Identity("the capability's deadline is in another clock domain");
                    Self::record_refusal_in(
                        &mut kernel,
                        lane,
                        Some(cap.id()),
                        Some(method),
                        &error,
                    );
                    return Err(error);
                }
            }
            if let Some(bound) = bound {
                if !crate::identity::matches(crate::identity::presented_fingerprint(peer), bound) {
                    let error = Error::Identity("capability is bound to a different peer identity");
                    Self::record_refusal_in(
                        &mut kernel,
                        lane,
                        Some(cap.id()),
                        Some(method),
                        &error,
                    );
                    return Err(error);
                }
            }
        }
        let shape_error = {
            let kernel = self.cell.borrow();
            let Some(cap_budget) = kernel.caps.get(&cap.id()).map(|record| record.attrs.budget)
            else {
                drop(kernel);
                let error = Error::UnknownCapability(cap_token(cap.id()));
                self.record_refusal(lane, Some(cap.id()), Some(method), &error);
                return Err(error);
            };
            // The lane may be narrower than the capability: gating on the cap
            // alone would let a wide capability hash a value that the lane will
            // refuse (round 6, #4).
            let budget = match kernel.lanes.get(&lane) {
                Some(lane_record) => cap_budget.intersect(&lane_record.budget),
                None => cap_budget,
            };
            let mut error = None;
            for arg in &args {
                let Arg::Value(value) = arg else { continue };
                if let Some(refusal) = shape_refusal(value, &budget) {
                    error = Some(refusal);
                    break;
                }
                if value_too_deep(value, crate::wire::MAX_VALUE_DEPTH) {
                    error = Some(Error::BudgetExceeded("depth"));
                    break;
                }
            }
            error
        };
        if let Some(error) = shape_error {
            self.record_refusal(lane, Some(cap.id()), Some(method), &error);
            return Err(error);
        }
        let fingerprint = fingerprint_with_payload(&args, payload_bytes, body);
        // A replay is an exercise of authority in one lane: the key is scoped
        // to it, and the lane must still exist and have capacity, exactly as a
        // fresh call requires.
        {
            let kernel = self.cell.borrow();
            let unknown = !kernel.lanes.contains_key(&lane)
                || kernel.lanes.get(&lane).is_some_and(|record| record.closed);
            drop(kernel);
            if unknown {
                let error = Error::UnknownLane(lane.0);
                self.record_refusal(lane, Some(cap.id()), Some(method), &error);
                return Err(error);
            }
            // Capacity is checked on the miss path only: a cached replay makes
            // no call, and refusing it at the ceiling would defeat the retry
            // idempotency exists for.
        }
        let map_key = (cap.id(), lane, method.to_string(), key.to_string());
        {
            let mut kernel = self.cell.borrow_mut();
            // A replay re-uses a cached promise; the capability it names must
            // still be live now, not as of the last refresh.
            refresh_clock(&mut kernel);
            if let Some((id, stored_args, stored_from_peer, stored_peer)) =
                kernel.idempotency.get(&map_key).copied()
            {
                // Who claimed the key comes first. The argument-fingerprint
                // answer ("used with different arguments") is a fact about
                // another principal's call, and a peer that guesses a key must not
                // learn it: the owner check runs first, so the two answers are
                // indistinguishable to a stranger (R-11 round 14, F2).
                // The comparison is against `peer.is_some() || from_peer`, the
                // same expression the miss path stores: an envelope call from
                // a peer that presents no identity stores `true` (F1-NF-06),
                // and comparing it against `peer.is_some()` alone made every
                // retry of such a key look like another peer's claim.
                if stored_from_peer != (peer.is_some() || from_peer)
                    || stored_peer != crate::identity::presented_fingerprint(peer)
                {
                    let error = Error::Identity("the idempotency key belongs to another peer");
                    Self::record_refusal_in(
                        &mut kernel,
                        lane,
                        Some(cap.id()),
                        Some(method),
                        &error,
                    );
                    return Err(error);
                }
                // A key names the principal that claimed it. A replay from
                // another peer would hand it a promise whose job was stamped for
                // the first caller, and dispatch would then refuse it — a
                // confusing failure for a request that is simply not the same
                // one.
                if stored_args != fingerprint {
                    let error = Error::InvalidArgument(
                        "the idempotency key was used with different arguments",
                    );
                    Self::record_refusal_in(
                        &mut kernel,
                        lane,
                        Some(cap.id()),
                        Some(method),
                        &error,
                    );
                    return Err(error);
                }
                {
                    let record = match kernel.caps.get(&cap.id()) {
                        Some(record) => record.clone(),
                        None => {
                            let error = Error::UnknownCapability(cap_token(cap.id()));
                            Self::record_refusal_in(
                                &mut kernel,
                                lane,
                                Some(cap.id()),
                                Some(method),
                                &error,
                            );
                            return Err(error);
                        }
                    };
                    if record.revoked {
                        let error = Error::Revoked(cap_token(cap.id()));
                        Self::record_refusal_in(
                            &mut kernel,
                            lane,
                            Some(cap.id()),
                            Some(method),
                            &error,
                        );
                        return Err(error);
                    }
                    match liveness(&kernel, &record) {
                        Liveness::Live => {}
                        Liveness::Dead => {
                            kernel.push_event(Event::CapExpired(cap.id()));
                            let error = Error::Revoked(cap_token(cap.id()));
                            Self::record_refusal_in(
                                &mut kernel,
                                lane,
                                Some(cap.id()),
                                Some(method),
                                &error,
                            );
                            return Err(error);
                        }
                        // The pre-check above already refused this; the branch
                        // keeps the class right if the order ever changes
                        // (round 6 residual).
                        Liveness::ForeignClock => {
                            let error = Error::Identity(
                                "the capability's deadline is in another clock domain",
                            );
                            Self::record_refusal_in(
                                &mut kernel,
                                lane,
                                Some(cap.id()),
                                Some(method),
                                &error,
                            );
                            return Err(error);
                        }
                    }
                    if let Some(bound) = record.attrs.bound_to {
                        if !crate::identity::matches(
                            crate::identity::presented_fingerprint(peer),
                            bound,
                        ) {
                            let error =
                                Error::Identity("capability is bound to a different peer identity");
                            Self::record_refusal_in(
                                &mut kernel,
                                lane,
                                Some(cap.id()),
                                Some(method),
                                &error,
                            );
                            return Err(error);
                        }
                    }
                }
                let reusable = idempotency_claim_reusable(&kernel, id);
                if reusable {
                    // The value was admitted under the grant at the time. A lane
                    // narrowed since then must not serve it again, or a replay
                    // becomes a way past the current ceiling (round 10, #3).
                    let current = match (kernel.caps.get(&cap.id()), kernel.lanes.get(&lane)) {
                        (Some(record), Some(lane_record)) => {
                            Some(record.attrs.budget.intersect(&lane_record.budget))
                        }
                        (Some(record), None) => Some(record.attrs.budget),
                        _ => None,
                    };
                    let Some(current) = current else {
                        let error = Error::UnknownCapability(cap_token(cap.id()));
                        Self::record_refusal_in(
                            &mut kernel,
                            lane,
                            Some(cap.id()),
                            Some(method),
                            &error,
                        );
                        return Err(error);
                    };
                    let over = match kernel.promises.get(&id) {
                        Some(record) => match &record.state {
                            PromiseState::Resolved(value) => shape_refusal(value, &current),
                            _ => None,
                        },
                        None => None,
                    };
                    if let Some(error) = over {
                        Self::record_refusal_in(
                            &mut kernel,
                            lane,
                            Some(cap.id()),
                            Some(method),
                            &error,
                        );
                        return Err(error);
                    }
                    if let Some(record) = kernel.promises.get_mut(&id) {
                        record.handles = record.handles.saturating_add(1);
                    }
                    return Ok(PromiseHandle {
                        agent: self.clone(),
                        id,
                    });
                }
                kernel.idempotency.remove(&map_key);
            }
        }
        if !self
            .cell
            .borrow()
            .lanes
            .get(&lane)
            .is_some_and(|record| record.has_capacity())
        {
            let error = Error::BudgetExceeded("lane call");
            self.record_refusal(lane, Some(cap.id()), Some(method), &error);
            return Err(error);
        }
        // The ceiling is fail-closed (RPC-06): a new key is refused before the
        // provider runs, never admitted by evicting a live claim. Refusing
        // after the call would be worse than eviction — the side effect would
        // have happened while the caller was told it had not — so the check
        // sits here, ahead of `call_with_origin_payload`, and after the
        // stale-entry removal above, which has already freed this key's slot
        // when the key was replayed against a dead promise. Dead claims are
        // reclaimed first: a full table of live claims refuses the new key,
        // but a table full of claims whose promises can no longer replay must
        // not brick idempotent calls for the life of the kernel.
        {
            let mut kernel = self.cell.borrow_mut();
            if kernel.idempotency.len() >= MAX_IDEMPOTENCY {
                reclaim_dead_idempotency_claims(&mut kernel);
                if kernel.idempotency.len() >= MAX_IDEMPOTENCY {
                    let error = Error::BudgetExceeded("idempotency");
                    Self::record_refusal_in(
                        &mut kernel,
                        lane,
                        Some(cap.id()),
                        Some(method),
                        &error,
                    );
                    return Err(error);
                }
            }
        }
        let promise = self.call_with_origin_payload(
            peer,
            lane,
            cap,
            method,
            args,
            payload_bytes,
            body.map(<[u8]>::to_vec).unwrap_or_default(),
            from_peer,
        )?;
        let id = promise.id();
        let mut kernel = self.cell.borrow_mut();
        // No eviction here (RPC-06): the ceiling check above refused the call
        // before the provider ran, so the table cannot be over the ceiling at
        // this point and every claim already in it stays live.
        kernel.idempotency.insert(
            map_key,
            (
                id,
                fingerprint,
                peer.is_some() || from_peer,
                crate::identity::presented_fingerprint(peer),
            ),
        );
        Ok(promise)
    }

    /// Cancel a promise.
    ///
    /// A job that has not been dispatched yet is removed from the queue, so a
    /// cancellation really prevents the provider call (and its side effects). A
    /// job already in flight cannot be stopped; its result is discarded.
    pub fn cancel(&self, promise: &PromiseHandle) -> Result<()> {
        if !self.owns_promise(promise) {
            return Err(Error::UnknownPromise(promise.id.0));
        }
        let mut kernel = self.cell.borrow_mut();
        {
            let record = kernel
                .promises
                .get_mut(&promise.id)
                .ok_or(Error::UnknownPromise(promise.id.0))?;
            record.cancel()?;
        }
        // A job whose provider is running cannot be stopped; a job that is in
        // the batch but has not started yet still can, and removing it is the
        // point of `cancel` (its provider would otherwise run after the caller
        // was told the call was cancelled).
        let queued: Option<u64> = kernel
            .jobs
            .iter()
            .find(|(_, job)| job.promise == promise.id && job.state == JobState::Queued)
            .map(|(id, _)| *id);
        if let Some(job_id) = queued {
            kernel.record_queued_refusal(job_id, &Error::PromiseCancelled(promise.id.0));
            kernel.queue.retain(|id| *id != job_id);
            let lane = kernel.jobs.get(&job_id).map(|job| job.lane);
            let method = kernel
                .jobs
                .get(&job_id)
                .map(|job| method_event_label(&job.call.method));
            let cap = kernel.jobs.get(&job_id).map(|job| job.cap);
            // A cancelled job never ran: count and trace the refusal exactly as
            // `fail_job` does, so the tape does not end at `call.queued`
            // (round 6, #2).
            kernel.metrics.calls_refused = kernel.metrics.calls_refused.saturating_add(1);
            if let Some(lane) = lane {
                kernel.push_event(Event::CallRefused {
                    lane,
                    cap,
                    code: "rpc/promise-cancelled".to_string(),
                    method: method.clone(),
                });
            }
            let deps = kernel
                .jobs
                .get(&job_id)
                .map(|job| job.deps.clone())
                .unwrap_or_default();
            Kernel::release_waiters(&mut kernel, &deps);
            kernel.jobs.remove(&job_id);
            kernel.record_settled(promise.id);
            if let (Some(lane), Some(method)) = (lane, method) {
                if let Some(lane_record) = kernel.lanes.get_mut(&lane) {
                    lane_record.complete();
                }
                kernel.push_event(Event::JobCompleted {
                    job: job_id,
                    lane,
                    method,
                });
            }
        } else if let Some(job) = kernel
            .jobs
            .values()
            .find(|job| job.promise == promise.id)
            .cloned()
        {
            // The job is in the current batch and its provider is running (or
            // about to). Its phase 3 cannot settle a cancelled record, so record
            // the terminal state here, and seal the decision: the provider may
            // have run, and a receipt that says nothing hides that
            // (round 5, #2). The decision is `Admitted`, not `Refused`: the
            // request reached the provider, the effect may stand and only the
            // answer was withheld — the same rule the withheld-reply contract
            // applies to a lost answer. A `Refused` here told an auditor the
            // provider never ran (R-13 round 7, #4).
            kernel.record_settled(promise.id);
            // The receipt records the decision dispatch took, and the call
            // reached the provider: no answer is delivered, but nothing was
            // refused either, so the decision is `Admitted` for a read-only
            // call as much as for a mutating one. A `Refused` here would deny an
            // admission the tape already made (R-13 round 9, F4). The flag is
            // set only when a receipt was sealed, so a cancel taken while
            // receipts were off does not suppress dispatch's seal later
            // (R-13 round 13, F5).
            if kernel.receipts_enabled && !job.receipted && kernel.seal_receipt(&job, None) {
                if let Some(stored) = kernel.jobs.get_mut(&job.id) {
                    stored.receipted = true;
                }
            }
        }
        Ok(())
    }

    /// Cancel a promise and every promise that depends on it.
    ///
    /// The tree walk follows queued job dependencies. A dependent whose job is
    /// still queued is removed before dispatch, so a cancellation prevents the
    /// provider call and its side effects. An already-settled root is refused;
    /// dependent promises that already settled are left untouched. The returned
    /// list holds the promises this call cancelled.
    pub fn cancel_tree(&self, promise: &PromiseHandle) -> Result<Vec<PromiseId>> {
        if !self.owns_promise(promise) {
            return Err(Error::UnknownPromise(promise.id.0));
        }
        let mut kernel = self.cell.borrow_mut();
        let root_state = kernel
            .promises
            .get(&promise.id)
            .ok_or(Error::UnknownPromise(promise.id.0))?
            .state
            .clone();
        if root_state != PromiseState::Pending {
            return Err(match root_state {
                PromiseState::Cancelled => Error::PromiseCancelled(promise.id.0),
                _ => Error::PromiseAlreadyResolved(promise.id.0),
            });
        }

        // One reverse index instead of a scan per target: a deep chain is the
        // normal shape of a pipeline, and a scan per link is quadratic.
        let mut dependents_of: BTreeMap<PromiseId, Vec<PromiseId>> = BTreeMap::new();
        for job in kernel.jobs.values() {
            for dep in &job.deps {
                dependents_of.entry(*dep).or_default().push(job.promise);
            }
        }
        let mut targets = vec![promise.id];
        let mut cancelled: Vec<PromiseId> = Vec::new();
        let mut seen: BTreeSet<PromiseId> = BTreeSet::new();
        seen.insert(promise.id);
        let mut index = 0;
        while index < targets.len() {
            let id = targets[index];
            if let Some(record) = kernel.promises.get_mut(&id) {
                if record.state == PromiseState::Pending {
                    record.cancel()?;
                    cancelled.push(id);
                }
            }
            if let Some(dependents) = dependents_of.get(&id) {
                for dependent in dependents {
                    if seen.insert(*dependent) {
                        targets.push(*dependent);
                    }
                }
            }
            index += 1;
        }

        let targets_set: BTreeSet<PromiseId> = seen;
        // A job the current batch has dequeued but not started still has state
        // `Queued`: it can be cancelled for real, exactly as `cancel` does, so it
        // is counted and traced rather than treated as a provider that already
        // ran (round 8, #1).
        let queued: Vec<(u64, PromiseId, u64, CapId, String)> = kernel
            .jobs
            .iter()
            .filter(|(_, job)| job.state == JobState::Queued && targets_set.contains(&job.promise))
            .map(|(id, job)| {
                (
                    *id,
                    job.promise,
                    job.lane.0,
                    job.cap,
                    method_event_label(&job.call.method),
                )
            })
            .collect();
        let mut queued_promises: BTreeSet<PromiseId> = BTreeSet::new();
        for (job_id, promise_id, lane, cap, method) in queued {
            kernel.record_queued_refusal(job_id, &Error::PromiseCancelled(promise_id.0));
            kernel.queue.retain(|queued_id| *queued_id != job_id);
            let deps = kernel
                .jobs
                .get(&job_id)
                .map(|job| job.deps.clone())
                .unwrap_or_default();
            Kernel::release_waiters(&mut kernel, &deps);
            kernel.jobs.remove(&job_id);
            kernel.record_settled(promise_id);
            queued_promises.insert(promise_id);
            kernel.metrics.calls_refused = kernel.metrics.calls_refused.saturating_add(1);
            kernel.push_event(Event::CallRefused {
                lane: LaneId(lane),
                cap: Some(cap),
                code: "rpc/promise-cancelled".to_string(),
                method: Some(method.clone()),
            });
            if let Some(lane_record) = kernel.lanes.get_mut(&LaneId(lane)) {
                lane_record.complete();
            }
            kernel.push_event(Event::JobCompleted {
                job: job_id,
                lane: LaneId(lane),
                method,
            });
        }
        // A promise cancelled while its job is in the current batch is removed
        // by that dispatch, which cannot settle a cancelled record: without this
        // the record is never evictable and repeated cancellations wedge the
        // promise ceiling (round 3, F3). Only a promise this call cancelled is
        // recorded, and only once: `record_settled` pushes to its deque on every
        // call, so a second record would inflate the settled size and evict live
        // records early (round 4, #2).
        for id in &cancelled {
            if !queued_promises.contains(id) {
                kernel.record_settled(*id);
                // The target's job is in the current batch and its provider is
                // running. Its dispatch will discard the outcome, so without a
                // receipt here the executed work leaves no decision on the tape
                // (round 7, #1). `Admitted` for the same reason as `cancel`: the
                // provider may have applied an effect and only the answer was
                // withheld (R-13 round 7, #4).
                if let Some(job) = kernel.jobs.values().find(|job| job.promise == *id).cloned() {
                    // The same rule as `cancel`: dispatch admitted the call and
                    // the provider ran, and the flag follows a real seal
                    // (R-13 round 9, F4; round 13, F5).
                    if !job.receipted && kernel.receipts_enabled && kernel.seal_receipt(&job, None)
                    {
                        if let Some(stored) = kernel.jobs.get_mut(&job.id) {
                            stored.receipted = true;
                        }
                    }
                }
            }
        }
        // The caller gets the promises this call cancelled, not every dependent
        // it walked: an already-settled dependent was left untouched.
        Ok(cancelled)
    }

    /// Reference a promise record from a handle.
    ///
    /// A handle cloned while the kernel is borrowed must not lose the
    /// operation: the count would fall to zero with a live handle and the record
    /// would be evicted underneath it (`rpc/unknown-promise` for a promise that
    /// settled). The operation is queued and applied at the next borrow point,
    /// exactly like a capability reference.
    fn retain_promise(&self, id: PromiseId) {
        self.promise_refop(id, true);
    }

    /// Drop a handle's reference to a promise record.
    fn release_promise(&self, id: PromiseId) {
        self.promise_refop(id, false);
    }

    fn promise_refop(&self, id: PromiseId, retain: bool) {
        if !self.promise_ops.borrow().is_empty() {
            self.promise_ops.borrow_mut().push_back((id, retain));
            return;
        }
        match self.cell.try_borrow_mut() {
            Ok(mut kernel) => Self::apply_promise_refop(&mut kernel, id, retain),
            Err(_) => self.promise_ops.borrow_mut().push_back((id, retain)),
        }
    }

    fn apply_promise_refop(kernel: &mut Kernel, id: PromiseId, retain: bool) {
        if let Some(record) = kernel.promises.get_mut(&id) {
            record.handles = if retain {
                record.handles.saturating_add(1)
            } else {
                record.handles.saturating_sub(1)
            };
        }
    }

    /// Apply promise reference operations queued behind a borrow.
    fn flush_promise_refops(&self) {
        for _ in 0..4096 {
            let Some((id, retain)) = self.promise_ops.borrow_mut().pop_front() else {
                return;
            };
            let Ok(mut kernel) = self.cell.try_borrow_mut() else {
                self.promise_ops.borrow_mut().push_front((id, retain));
                return;
            };
            Self::apply_promise_refop(&mut kernel, id, retain);
        }
    }

    /// Drain drop notifications recorded by one provider.
    ///
    /// The provider is taken out of the registry for the duration, so an
    /// implementation that consults the agent does not re-borrow the kernel
    /// (R-17 round 3, M-2). It is marked `delivering` while out, so a re-entrant
    /// `run()` leaves its jobs queued instead of failing them against an absent
    /// provider, and a drop raised during the drain waits for the next delivery
    /// instead of being discarded (R-17 round 4, #3). A guard puts the provider
    /// back on the normal path and on unwind (R-17 round 4, #6). While a
    /// dispatch has it checked out, there is nothing to drain and the answer is
    /// empty.
    pub fn take_drops(&self, provider: ProviderId) -> Vec<(u64, CapId)> {
        /// Puts the checked-out provider back, on the normal path and on unwind.
        struct DrainGuard<'a> {
            cell: &'a KernelCell,
            parked: &'a ParkedCell,
            provider: ProviderId,
            record: Option<Box<dyn Provider>>,
            /// This guard set `delivering` and must clear it.
            marked: bool,
        }

        impl Drop for DrainGuard<'_> {
            fn drop(&mut self) {
                let Some(record) = self.record.take() else {
                    return;
                };
                match self.cell.try_borrow_mut() {
                    Ok(mut kernel) => {
                        kernel.providers.insert(self.provider, record);
                        if self.marked {
                            kernel.delivering.remove(&self.provider);
                        }
                    }
                    Err(_) => {
                        // Park the provider and its marker instead of dropping
                        // it: a lost record made `intro()` advertise a provider
                        // that had been destroyed (R-17 round 10, R10-3).
                        let mut parked = self.parked.borrow_mut();
                        parked.providers.push((self.provider, record));
                        if self.marked {
                            parked.markers.push(self.provider);
                        }
                    }
                }
            }
        }

        let (record, marked) = {
            let Ok(mut kernel) = self.cell.try_borrow_mut() else {
                return Vec::new();
            };
            let marked = kernel.delivering.insert(provider);
            let record = kernel.providers.remove(&provider);
            if record.is_none() && marked {
                // A dispatch (or a drop delivery) owns it: leave no marker.
                kernel.delivering.remove(&provider);
            }
            (record, marked)
        };
        let Some(record) = record else {
            return Vec::new();
        };
        let mut guard = DrainGuard {
            cell: &self.cell,
            parked: &self.parked,
            provider,
            record: Some(record),
            marked,
        };
        let drained = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            guard
                .record
                .as_mut()
                .expect("just set")
                .take_drop_notifications()
        }));
        drop(guard);
        match drained {
            Ok(drops) => {
                // A drop raised inside the drain was requeued while the
                // provider was checked out; deliver it now instead of waiting
                // for unrelated traffic (R-17 round 5, L-1).
                deliver_pending_drops(&self.cell, &self.parked);
                drops
            }
            Err(_) => {
                // The guard restored the provider before this point; the tape
                // says why it briefly vanished (R-17 round 5, L-2). The borrow
                // is `try_`, like every other guard here: this path exists to
                // contain a provider panic and must not unwind itself
                // (R-17 round 6, N-3).
                if let Ok(mut kernel) = self.cell.try_borrow_mut() {
                    kernel.push_event(Event::ProviderPanicked {
                        provider,
                        phase: "take_drop_notifications".to_string(),
                    });
                }
                Vec::new()
            }
        }
    }

    /// Stored message-record bytes queued across every channel in this kernel.
    ///
    /// This is the counter the kernel-wide channel ceiling compares against,
    /// and it charges each message's whole record, exactly like the per-channel
    /// counter (see [`crate::channel::Channel::message_bytes`]).
    pub fn queued_channel_bytes(&self) -> u64 {
        self.cell.borrow().queued_channel_bytes
    }

    /// Live dependents of a promise, for operators and tests.
    pub fn promise_waiters(&self, promise: &PromiseHandle) -> u32 {
        if !self.owns_promise(promise) {
            return 0;
        }
        self.cell
            .borrow()
            .promises
            .get(&promise.id)
            .map(|record| record.waiters)
            .unwrap_or(0)
    }

    /// The event log.
    pub fn events(&self) -> Vec<Event> {
        self.cell.borrow().events.iter().cloned().collect()
    }

    /// Monotonic total of events ever appended, including evicted ones.
    ///
    /// Consumers that tail [`Agent::events`] use this to turn the retained
    /// suffix into a delta once the bounded tape has wrapped.
    pub fn total_events(&self) -> u64 {
        self.cell.borrow().events_total
    }

    /// The events the bounded tape gained since `seen_total`.
    ///
    /// `None` means the tape wrapped: some of the delta was evicted before it
    /// could be read, and a caller that needs every event (a recorder) must fail
    /// rather than pretend it saw a shorter history. Only the delta is cloned,
    /// so a consumer that captures per operation stays linear instead of
    /// copying the whole tape each time.
    pub fn events_since(&self, seen_total: u64) -> Option<Vec<Event>> {
        let kernel = self.cell.borrow();
        let total = kernel.events_total;
        let retained = kernel.events.len() as u64;
        // A `seen_total` above this kernel's total is a *different* kernel (a
        // restart reuses the number space from zero). Returning an empty delta
        // would tell a recorder it saw a silent stretch when in fact it must
        // fail: `saturating_sub` would make the miss look like zero.
        if seen_total > total {
            return None;
        }
        let missed = total - seen_total;
        if missed > retained {
            return None;
        }
        let skip = (retained - missed) as usize;
        Some(kernel.events.iter().skip(skip).cloned().collect())
    }

    /// Bytes this capability's own meter has left.
    ///
    /// The meter's ceiling, not an ancestor's: a caller that needs the
    /// intersected figure can compare with its lane. Exposed so an operator
    /// (and the audit regression) can prove a refused out-of-band resolve
    /// charged nothing (audit AR-02).
    pub fn remaining_bytes(&self, cap: &CapHandle) -> Result<u64> {
        let kernel = self.cell.borrow();
        let record = kernel
            .caps
            .get(&cap.id())
            .ok_or(Error::UnknownCapability(cap_token(cap.id())))?;
        Ok(kernel
            .meters
            .get(&record.id)
            .map(|meter| meter.remaining_bytes())
            .unwrap_or(record.attrs.budget.max_bytes))
    }

    /// Calls this capability's own meter has left.
    ///
    /// Reported by an operator surface that re-mints a long-lived fixture
    /// before its grant is spent: a lifetime meter that reaches zero refuses
    /// every later call, and the refusal is indistinguishable from a policy
    /// error on every other surface (R-19 round 3, M3).
    pub fn remaining_calls(&self, cap: &CapHandle) -> Result<u64> {
        let kernel = self.cell.borrow();
        let record = kernel
            .caps
            .get(&cap.id())
            .ok_or(Error::UnknownCapability(cap_token(cap.id())))?;
        Ok(kernel
            .meters
            .get(&record.id)
            .map(|meter| meter.remaining_calls())
            .unwrap_or(record.attrs.budget.max_calls))
    }

    /// Point-in-time counters. Contains no capability ids or payloads.
    pub fn metrics(&self) -> Metrics {
        let kernel = self.cell.borrow();
        let mut metrics = kernel.metrics;
        // Gauges that live on the kernel rather than in the counter struct are
        // copied here, so `metrics_json` can report them without a second
        // source that could drift.
        metrics.events_total = kernel.events_total;
        metrics.events_retained = kernel.events.len() as u64;
        metrics.events_evicted = kernel.events_evicted;
        metrics.receipts_dropped = kernel.receipts_dropped;
        metrics.promises_retained = kernel.promises.len() as u64;
        metrics.promises_pending = kernel
            .promises
            .values()
            .filter(|record| record.state == PromiseState::Pending)
            .count() as u64;
        metrics
    }

    /// Number of live promise records (pending plus retained settled).
    pub fn promise_count(&self) -> usize {
        self.cell.borrow().promises.len()
    }

    /// Number of live job records (queued or in flight).
    pub fn job_count(&self) -> usize {
        self.cell.borrow().jobs.len()
    }

    /// Project the retained event window into the observability schema.
    ///
    /// Sequences are monotonic across evictions: a reader can page with
    /// `last_sequence + 1` without missing or repeating a record.
    pub fn trace(&self) -> Vec<crate::observability::TraceEvent> {
        let kernel = self.cell.borrow();
        let total = kernel.events_total;
        let len = kernel.events.len() as u64;
        let first = total.saturating_sub(len);
        kernel
            .events
            .iter()
            .enumerate()
            .map(|(index, event)| crate::observability::project(event, first + index as u64))
            .collect()
    }

    /// The retained events as one JSON array in the observability schema.
    pub fn trace_json(&self) -> String {
        crate::observability::to_json_array(&self.trace())
    }

    /// Counters and gauges as JSON (`active-rpc/metrics/1`).
    pub fn metrics_json(&self) -> String {
        let metrics = self.metrics();
        crate::observability::metrics_json(
            &metrics,
            self.promise_count(),
            self.job_count(),
            self.lane_count(),
            self.channel_count(),
        )
    }

    /// Number of live lanes.
    pub fn lane_count(&self) -> usize {
        self.cell.borrow().lanes.len()
    }

    /// Number of live channels.
    pub fn channel_count(&self) -> usize {
        self.cell.borrow().channels.len()
    }

    /// Lane statistics.
    pub fn lane(&self, lane: LaneId) -> Result<Lane> {
        self.cell
            .borrow()
            .lanes
            .get(&lane)
            .cloned()
            .ok_or(Error::UnknownLane(lane.0))
    }

    /// Calls issued by `lane` that are still waiting to be dispatched.
    ///
    /// This is the part of [`Lane::pending`] the kernel has not handed to a
    /// provider yet. Linear in the number of queued calls; a caller that needs
    /// every lane wants [`Agent::lane_queue_depths`] instead.
    pub fn lane_queue_depth(&self, lane: LaneId) -> Result<usize> {
        let kernel = self.cell.borrow();
        if !kernel.lanes.contains_key(&lane) {
            return Err(Error::UnknownLane(lane.0));
        }
        Ok(kernel
            .queue
            .iter()
            .filter(|id| kernel.jobs.get(id).is_some_and(|job| job.lane == lane))
            .count())
    }

    /// Queued-call depth for every live lane, in one pass over the queue.
    ///
    /// A dashboard that asked per lane would walk the queue once per lane on
    /// every snapshot, on the same thread that dispatches.
    pub fn lane_queue_depths(&self) -> std::collections::BTreeMap<LaneId, usize> {
        let kernel = self.cell.borrow();
        let mut depths: std::collections::BTreeMap<LaneId, usize> =
            kernel.lanes.keys().map(|lane| (*lane, 0)).collect();
        for id in &kernel.queue {
            if let Some(job) = kernel.jobs.get(id) {
                if let Some(depth) = depths.get_mut(&job.lane) {
                    *depth += 1;
                }
            }
        }
        depths
    }

    /// Statistics for one channel, with no queue and no messages.
    ///
    /// This used to return a clone of the channel, which owns its queue and can
    /// `recv`: a lane that was refused a read could take the mailbox, payload and
    /// transferred capability ids included.
    pub fn channel(&self, channel: ChannelId) -> Result<crate::channel::ChannelStats> {
        self.cell
            .borrow()
            .channels
            .get(&channel)
            .map(crate::channel::Channel::stats)
            .ok_or(Error::UnknownChannel(channel.0))
    }

    /// Capability attributes, for tests and policy tooling.
    pub fn cap_attrs(&self, cap: &CapHandle) -> Result<CapAttrs> {
        self.cell
            .borrow()
            .caps
            .get(&cap.id())
            .map(|record| record.attrs.clone())
            .ok_or(Error::UnknownCapability(cap_token(cap.id())))
    }

    /// Charge the bytes a resolved promise added to a queued call.
    ///
    /// The call was charged at queue time with each promise counted at its
    /// placeholder size. A promise that resolves to a larger value must not
    /// deliver it for free: the difference is charged to the capability, to
    /// every ancestor and to the lane before the provider runs.
    fn charge_dispatch_delta(&self, job: &Job, extra: u64) -> Result<()> {
        if extra == 0 {
            return Ok(());
        }
        let mut kernel = self.cell.borrow_mut();
        if let Some(lane_record) = kernel.lanes.get(&job.lane) {
            if lane_record
                .bytes
                .checked_add(extra)
                .ok_or(Error::BudgetExceeded("lane byte"))?
                > lane_record.budget.max_bytes
            {
                return Err(Error::BudgetExceeded("lane byte"));
            }
        }
        let mut chain: Vec<CapId> = kernel
            .caps
            .get(&job.cap)
            .map(|record| record.lineage.clone())
            .unwrap_or_default();
        chain.push(job.cap);
        for id in &chain {
            if let Some(meter) = meter_for(&kernel, *id)? {
                meter.check_bytes(extra)?;
            }
        }
        for id in &chain {
            if let Some(meter) = meter_mut_for(&mut kernel, *id)? {
                meter.charge_bytes(extra)?;
            }
        }
        if let Some(lane_record) = kernel.lanes.get_mut(&job.lane) {
            lane_record.bytes = lane_record
                .bytes
                .checked_add(extra)
                .ok_or(Error::BudgetExceeded("lane byte"))?;
        }
        Ok(())
    }

    /// Charge a provider's response against the grant, before it is delivered.
    ///
    /// `max_bytes` is documented as the payload bytes moved *through* a
    /// capability, and a response moves through it. Charging here keeps the
    /// "charged before work" rule for the request and still makes the ceiling an
    /// egress bound: a response that does not fit settles as
    /// `rpc/budget-exceeded` instead of leaving the kernel for free.
    fn charge_egress(&self, job: &Job, bytes: u64, kind: EgressCharge) -> Result<()> {
        self.charge_egress_for(job.lane, job.cap, bytes, kind)
    }

    /// Charge `bytes` of egress on behalf of a capability and lane.
    ///
    /// [`Agent::call_from_envelope`] charges the *inbound* payload; a dispatcher
    /// that attaches a payload to the response envelope must charge that too,
    /// otherwise `max_bytes` ("both directions") only bounds one of them. The
    /// chain is checked in full before anything is charged.
    pub fn charge_egress_bytes(&self, lane: LaneId, cap: &CapHandle, bytes: u64) -> Result<()> {
        // A payload attached to a response envelope is a value's bytes,
        // so a failure sticks only on cumulative exhaustion (see
        // `EgressCharge`).
        self.charge_egress_for(lane, cap.id(), bytes, EgressCharge::Value)
    }

    fn charge_egress_for(
        &self,
        lane: LaneId,
        cap: CapId,
        bytes: u64,
        kind: EgressCharge,
    ) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        let mut kernel = self.cell.borrow_mut();
        // A lane that no longer exists cannot bound the response: fail closed
        // rather than deliver it against the capability alone (round 4, #2).
        // `checked_add`: a saturated counter would pass every later check.
        // Whether the failure sticks the lane depends on the kind (see
        // `EgressCharge`): a dropped charge always sticks, because the
        // bytes already moved and the meter records nothing for them --
        // without the flag the meter stays just below its ceiling and the
        // next call is admitted with tiny args, runs the provider again
        // and moves up to a full grant per call. A value charge sticks
        // only when the lane is cumulatively exhausted (the charge would
        // fit a fresh lane); a charge larger than the lane's whole
        // ceiling is a per-call refusal, not exhaustion (round 31, F1).
        // A saturated counter counts as exhausted: no later charge of
        // any size could pass it. The borrow of the lane record ends
        // with this block, so the flag can be set below.
        let (lane_over_ceiling, lane_overflowed, lane_max) = {
            let lane_record = kernel.lanes.get(&lane).ok_or(Error::UnknownLane(lane.0))?;
            let max = lane_record.budget.max_bytes;
            match lane_record.bytes.checked_add(bytes) {
                None => (true, true, max),
                Some(total) => (total > max, false, max),
            }
        };
        if lane_over_ceiling {
            if kind == EgressCharge::Dropped || lane_overflowed || bytes <= lane_max {
                mark_lane_byte_exhausted(&mut kernel, lane);
            }
            return Err(Error::BudgetExceeded("lane byte"));
        }
        // A capability whose record is gone cannot bound the response: fail
        // closed rather than deliver it against the lane alone (R2-BUDGET-02).
        let lineage = kernel
            .caps
            .get(&cap)
            .map(|record| record.lineage.clone())
            .ok_or(Error::UnknownCapability(cap_token(cap)))?;
        let mut chain: Vec<CapId> = lineage;
        chain.push(cap);
        for id in &chain {
            // The decision is computed in this block so the immutable
            // borrow of the meter ends before the mark below takes the
            // mutable one (R2-R08B-09 review rework 3, F1).
            let refusal = {
                let meter = meter_for(&kernel, *id)?;
                match meter {
                    Some(meter) => match meter.check_bytes(bytes) {
                        Ok(()) => None,
                        Err(error) => {
                            // Same rule as the lane check above, applied
                            // to the meter that refused: a dropped charge
                            // always sticks, and sticks permanently (its
                            // bytes already moved); a value charge sticks
                            // only when this meter is cumulatively
                            // exhausted (the charge would fit a fresh
                            // meter, or the counter is saturated), and
                            // records the charge that failed it so a
                            // later reservation return clears it only
                            // when the meter can cover that charge
                            // (R2-R08B-09 review rework 5).
                            let cumulative = meter.bytes().checked_add(bytes).is_none()
                                || bytes <= meter.budget().max_bytes;
                            let stuck = if kind == EgressCharge::Dropped {
                                Some(Stuck::Dropped)
                            } else if cumulative {
                                Some(Stuck::Value { bytes })
                            } else {
                                None
                            };
                            Some((error, stuck))
                        }
                    },
                    None => None,
                }
            };
            if let Some((error, stuck)) = refusal {
                if let Some(stuck) = stuck {
                    // The exhaustion belongs to the capability whose
                    // grant failed, not to the lane it happened to
                    // share: marking the lane would refuse every later
                    // call on it, including unrelated capabilities and
                    // local providers (R2-R08B-09 review rework 3, F1).
                    // The lane flag is reserved for the lane arm above.
                    if let Some(meter) = meter_mut_for(&mut kernel, *id)? {
                        meter.mark_byte_exhausted(stuck);
                    }
                }
                return Err(error);
            }
        }
        for id in &chain {
            if let Some(meter) = meter_mut_for(&mut kernel, *id)? {
                meter.charge_bytes(bytes)?;
            }
        }
        if let Some(lane_record) = kernel.lanes.get_mut(&lane) {
            lane_record.bytes = lane_record
                .bytes
                .checked_add(bytes)
                .ok_or(Error::BudgetExceeded("lane byte"))?;
        }
        Ok(())
    }

    /// Record a failed egress charge that phase 3 will not count.
    ///
    /// Phase 3 counts a budget exhaustion only for a `BudgetExceeded`
    /// outcome on a promise that settles here. A charge that fails when
    /// the outcome is already a non-budget error (a provider error, a
    /// 404) would otherwise be swallowed: the meter stays just below its
    /// ceiling and nothing on the tape says the grant is gone (R2-R08B-09
    /// review rework 2, F2). The same holds for a charge that fails on a
    /// promise already settled out of band: the outcome is discarded, so
    /// phase 3 never settles it and never counts it. Only the exhaustion
    /// pair is recorded here — `budget_exhaustions` and `BudgetExhausted`
    /// — the call's own refusal is counted once by phase 3 under its own
    /// class, so this never double-counts.
    fn note_failed_egress_charge(
        &self,
        job: &Job,
        outcome: &std::result::Result<Value, Error>,
        error: &Error,
        resolved_out_of_band: bool,
    ) {
        if !matches!(error, Error::BudgetExceeded(_)) {
            return;
        }
        if !resolved_out_of_band && matches!(outcome, Err(Error::BudgetExceeded(_))) {
            return;
        }
        let mut kernel = self.cell.borrow_mut();
        kernel.metrics.budget_exhaustions = kernel.metrics.budget_exhaustions.saturating_add(1);
        kernel.push_event(Event::BudgetExhausted {
            cap: Some(job.cap),
            dimension: budget_dimension(error).to_string(),
        });
    }

    /// Record the dispatch decision for a job, when receipts are enabled.
    ///
    /// `refusal` is the error the kernel settled the job with, if any. Marks the
    /// job as receipted so a later `fail_job` does not record the same decision
    /// twice.
    fn record_receipt(&self, job: &Job, refusal: Option<&Error>) {
        let mut kernel = self.cell.borrow_mut();
        if !kernel.receipts_enabled {
            return;
        }
        // One job, one receipt: the queued and cancel paths already guard on
        // this flag, and dispatch relied only on `resolved_out_of_band`, one
        // refactor away from a second decision for one call (R-13 round 10, F).
        if kernel
            .jobs
            .get(&job.id)
            .is_some_and(|stored| stored.receipted)
        {
            return;
        }
        // The flag records that a receipt exists, so it is set only when the
        // ring actually took one (sequence exhaustion has no room for it).
        if kernel.seal_receipt(job, refusal) {
            if let Some(stored) = kernel.jobs.get_mut(&job.id) {
                stored.receipted = true;
            }
        }
    }

    fn dispatch(&self, batch: Vec<u64>) {
        // No kernel borrow is held while a provider runs: a provider may hold an
        // `Agent` and call back into the kernel, and a re-entrant borrow would
        // panic (or, with `try_borrow_mut`, silently drop a refcount update).
        // Each phase takes a short borrow and returns owned data.
        let (provider_id, provider, now_ms) = {
            let mut kernel = self.cell.borrow_mut();
            let Some(first) = batch.first().and_then(|id| kernel.jobs.get(id)) else {
                return;
            };
            let provider_id = kernel
                .caps
                .get(&first.cap)
                .map(|record| record.provider)
                .unwrap_or(ProviderId(u64::MAX));
            // A batch whose provider has vanished is not a round trip: it used
            // to advance the counter and emit `BatchDispatched` before failing
            // every job (round 4, #6).
            if kernel.providers.contains_key(&provider_id) {
                kernel.metrics.round_trips = kernel.metrics.round_trips.saturating_add(1);
                kernel.now_ms = if kernel.wall_clock {
                    kernel.now_ms.max(wall_now_ms())
                } else {
                    kernel.now_ms.saturating_add(kernel.latency_ms)
                };
                let lane_count: usize = batch
                    .iter()
                    .filter_map(|id| kernel.jobs.get(id).map(|job| job.lane.0))
                    .collect::<BTreeSet<u64>>()
                    .len();
                kernel.push_event(Event::BatchDispatched {
                    provider: provider_id,
                    jobs: batch.len(),
                    lane_count,
                });
            }
            kernel.dispatching = true;
            let provider = kernel.providers.remove(&provider_id);
            // Captured with the provider so phase 2 (which holds no borrow) can
            // stamp the call time without borrowing the cell again.
            let now_ms = kernel.now_ms;
            (provider_id, provider, now_ms)
        };
        let Some(provider) = provider else {
            let mut kernel = self.cell.borrow_mut();
            kernel.dispatching = false;
            for job_id in batch {
                kernel.fail_job(
                    job_id,
                    Error::Provider {
                        code: "rpc/provider".to_string(),
                    },
                    true,
                );
            }
            return;
        };
        // The guard restores `dispatching` and re-inserts the provider even if
        // provider code unwinds: a panic must not leave the kernel wedged with
        // no provider and a queue that never drains.
        let mut guard = DispatchGuard {
            agent: self,
            provider_id,
            provider: Some(provider),
        };
        let mut first_panic: Option<Box<dyn std::any::Any + Send>> = None;
        // Dropped after `guard`, so a panic in any phase fails the jobs that
        // have not run yet instead of stranding them.
        let mut batch_guard = BatchGuard {
            agent: self,
            pending: batch.iter().copied().collect(),
        };

        for job_id in &batch {
            // Phase 1: decide, under a read borrow.
            let prepared = {
                let kernel = self.cell.borrow();
                let Some(job) = kernel.jobs.get(job_id).cloned() else {
                    continue;
                };
                let mut args = Vec::with_capacity(job.call.args.len());
                // The arguments were authorized when they were queued, possibly
                // under a wider lane. Gate them before this loop copies
                // anything: a `Value` clone recurses, and the substituted copy
                // below is the one that must not happen for a value the current
                // grant refuses (round 8, #1).
                // The grant as it is now: the capability's current budget
                // intersected with the lane's. The copy on the job is the one
                // taken at queue time, and an attenuation between queue and
                // dispatch would otherwise let a value the current grant refuses
                // be cloned before the refusal (round 8, #2).
                let gate_budget = match (kernel.caps.get(&job.cap), kernel.lanes.get(&job.lane)) {
                    (Some(record), Some(lane)) => record.attrs.budget.intersect(&lane.budget),
                    (Some(record), None) => record.attrs.budget,
                    (None, _) => job.call.budget,
                };
                // The caller may have cancelled or answered this job after the
                // batch was chosen. It must not run: the provider side effect
                // would land after the caller was told the call would not run
                // (round 5, #1).
                let mut failure = match kernel.promises.get(&job.promise) {
                    Some(record) if record.state.is_settled() => Some(match &record.state {
                        crate::promise::PromiseState::Cancelled => {
                            Error::PromiseCancelled(job.promise.0)
                        }
                        _ => Error::PromiseAlreadyResolved(job.promise.0),
                    }),
                    None => Some(Error::UnknownPromise(job.promise.0)),
                    Some(_) => None,
                };
                for arg in &job.call.args {
                    let Arg::Value(value) = arg else { continue };
                    if let Some(error) = shape_refusal(value, &gate_budget) {
                        failure = Some(error);
                        break;
                    }
                    // Budget-relative ceilings are not enough here: a lane may
                    // allow a depth the derived `Clone` cannot survive, and the
                    // substitution loop below copies every value (round 9, F1).
                    if value_too_deep(value, crate::wire::MAX_VALUE_DEPTH) {
                        failure = Some(Error::BudgetExceeded("depth"));
                        break;
                    }
                }
                if failure.is_none() {
                    for arg in &job.call.args {
                        match arg {
                            Arg::Promise(id) => match kernel.promises.get(id) {
                                // A pipelined argument may only name a promise
                                // the same peer queued: a shared lane would
                                // otherwise let one peer read another's answer
                                // through an echoing provider (round 8, F1). An
                                // in-process promise has no recorded peer, and a
                                // peer call must not read it either
                                // (round 9, F2).
                                Some(record)
                                    if record.from_peer != job.from_peer
                                        || record.identity != job.identity =>
                                {
                                    failure =
                                        Some(Error::Identity("a promise belongs to another peer"));
                                    break;
                                }
                                Some(record) if record.state.is_settled() => match &record.state {
                                    crate::promise::PromiseState::Resolved(value) => {
                                        // `Value::clone` recurses, so a deep value
                                        // must be refused before the copy is made
                                        // (round 7, F2). The shape ceiling is
                                        // checked here too: copying a value the
                                        // grant refuses doubles its memory before
                                        // the refusal.
                                        if value_too_deep(value, crate::wire::MAX_VALUE_DEPTH) {
                                            failure = Some(Error::BudgetExceeded("depth"));
                                            break;
                                        }
                                        if let Some(error) = shape_refusal(value, &gate_budget) {
                                            failure = Some(error);
                                            break;
                                        }
                                        args.push(Arg::Value(value.clone()));
                                    }
                                    crate::promise::PromiseState::Rejected(error) => {
                                        failure = Some(error.clone());
                                        break;
                                    }
                                    crate::promise::PromiseState::Cancelled => {
                                        failure = Some(Error::PromiseCancelled(id.0));
                                        break;
                                    }
                                    crate::promise::PromiseState::Pending => {
                                        failure = Some(Error::UnresolvablePromise(id.0));
                                        break;
                                    }
                                },
                                Some(_) => {
                                    failure = Some(Error::UnresolvablePromise(id.0));
                                    break;
                                }
                                None => {
                                    failure = Some(Error::UnknownPromise(id.0));
                                    break;
                                }
                            },
                            other => args.push(other.clone()),
                        }
                    }
                }
                // Authority is re-checked at dispatch: a capability revoked or
                // expired after the call was queued must not reach the
                // provider. Dispatch advances the virtual clock by one round
                // trip, so a call that was live when queued can expire before
                // it runs; that is the same refusal as a revocation.
                let record = kernel.caps.get(&job.cap).cloned();
                let mut expired = false;
                let mut failure = match &record {
                    None => Some(Error::UnknownCapability(cap_token(job.cap))),
                    Some(record) if record.revoked => Some(Error::Revoked(cap_token(record.id))),
                    // RPC-02: the tombstone set is the durable record of
                    // the revocation, so dispatch — the last gate before
                    // the provider — consults it too. A capability
                    // minted before its record id was tombstoned (or
                    // minted by a kernel that never saw the kill list)
                    // must not dispatch, whatever order the replay and
                    // the mint happened in. `tombstone_record` already
                    // revokes live copies it can see; this arm covers
                    // the copies it cannot, and any future tombstone
                    // path that inserts without revoking.
                    Some(record) if kernel.revoked_records.contains(&record.record_id) => {
                        Some(Error::Revoked(record_token(&record.record_id)))
                    }
                    // A record whose last handle died during this batch is
                    // a zombie: its removal is deferred so the in-flight
                    // job's egress charge can still see its grant, but no
                    // new job may be admitted on it (R2-BUDGET-02).
                    Some(record) if record.refs == 0 => {
                        Some(Error::UnknownCapability(cap_token(job.cap)))
                    }
                    Some(record) => {
                        if record.expires_at.is_some_and(|expires_at| {
                            kernel.now_ms >= expires_at || record.wall_clock != kernel.wall_clock
                        }) {
                            // One condition, one code: a foreign-clock deadline
                            // is `rpc/identity` and never stamps an expiry
                            // (round 9, F1).
                            if record.wall_clock != kernel.wall_clock {
                                Some(Error::Identity(
                                    "the capability's deadline is in another clock domain",
                                ))
                            } else {
                                expired = true;
                                Some(Error::Revoked(cap_token(record.id)))
                            }
                        } else {
                            failure
                        }
                    }
                };
                // The identity binding is re-checked here, not only at queue
                // time: a capability introduced to another peer after this call
                // was authorized must not hand the queued caller authority the
                // operator has since withdrawn.
                if failure.is_none() {
                    if let Some(record) = &record {
                        if let Some(bound) = record.attrs.bound_to {
                            if !crate::identity::matches(job.identity, bound) {
                                failure = Some(Error::Identity(
                                    "capability is bound to a different peer identity",
                                ));
                            }
                        }
                    }
                }
                // A lane's grant can be narrowed after a call was queued
                // (`Agent::attenuate_lane`). The budget a queued call is
                // re-checked against, and the one the provider receives, is the
                // capability's grant intersected with the lane's *current*
                // grant; the copy taken at queue time would let a call queued
                // under a wide lane run after the lane narrowed.
                // A missing lane is a refusal, not a wider grant: using the
                // capability's budget alone would dispatch work whose lane no
                // longer exists under a ceiling that no longer exists either
                // (round 3, F3). `destroy_lane` also fails queued jobs, so this
                // is the belt to that brace.
                let (effective_budget, lane_live, lane_byte_exhausted) =
                    match kernel.lanes.get(&job.lane) {
                        Some(lane_record) => (
                            record.as_ref().map_or(job.call.budget, |record| {
                                record.attrs.budget.intersect(&lane_record.budget)
                            }),
                            !lane_record.closed,
                            lane_record.byte_exhausted,
                        ),
                        None => (
                            record
                                .as_ref()
                                .map_or(job.call.budget, |record| record.attrs.budget),
                            false,
                            false,
                        ),
                    };
                if !lane_live && failure.is_none() {
                    failure = Some(Error::UnknownLane(job.lane.0));
                }
                // A capability whose own meter stuck refuses too, even on
                // a live lane: the meter that failed is the one
                // `charge_egress_for` marked, and a call through it -- or
                // through a descendant, whose chain includes it -- can
                // never charge its reply. An unrelated capability on the
                // same lane has no stuck meter in its chain and still runs
                // (R2-R08B-09 review rework 3, F1). The chain is the same
                // one the egress charge walks: the lineage, then the cap.
                let cap_byte_exhausted = record.as_ref().is_some_and(|record| {
                    record
                        .lineage
                        .iter()
                        .chain(std::iter::once(&job.cap))
                        .any(|id| {
                            kernel
                                .meters
                                .get(id)
                                .is_some_and(|meter| meter.is_byte_exhausted())
                        })
                });
                // A lane or capability whose egress charge already failed
                // cannot hold a response: refuse before the provider runs,
                // or the peer moves another full grant on a call the meter
                // can never charge (R2-R08B-09 review rework 2, F2). The
                // lane flag is sticky (set in `charge_egress_for`), so it
                // bites on every later call the lane covers: it is set
                // only when the lane itself failed -- a failed dropped
                // charge or a cumulatively exhausted value charge -- and
                // refuses every later call on the lane, even one whose
                // reply would fit: a refused charge may refuse later calls
                // on the same lane (R2-R08B-09 review rework 3, F1). The
                // meter flag is set only on the capability whose grant
                // failed, and refuses only calls through that capability
                // or its descendants, so an unrelated capability on the
                // same lane still runs; it is sticky for a dropped charge,
                // and for a value charge lasts only until a returned
                // reservation grows the meter's remaining bytes to cover
                // the charge that failed it (R2-R08B-09 review rework 5).
                // Either way a reply larger than the grant's whole ceiling
                // is a per-call refusal and does not stick (round 31, F1).
                if (lane_byte_exhausted || cap_byte_exhausted) && failure.is_none() {
                    failure = Some(Error::BudgetExceeded("byte"));
                }
                // A promise argument was a placeholder when the call was
                // queued. Its value is authority-bearing too, so the shape
                // ceilings gate the work first: the byte measurement and the
                // path walk both traverse the value, and the gate is the
                // bounded walk (round 6, #2).
                if failure.is_none() {
                    for arg in &args {
                        let Arg::Value(value) = arg else { continue };
                        if let Some(error) = shape_refusal(value, &effective_budget) {
                            failure = Some(error);
                            break;
                        }
                    }
                }
                let resolved_bytes: u64 = if failure.is_none() {
                    let mut total = 0u64;
                    for arg in &args {
                        match total.checked_add(Arg::wire_size(arg)) {
                            Some(next) => total = next,
                            None => {
                                failure = Some(Error::BudgetExceeded("byte"));
                                break;
                            }
                        }
                    }
                    total
                } else {
                    0
                };
                if failure.is_none() {
                    if let Some(record) = &record {
                        if let Some(scope) = &record.attrs.path_scope {
                            for arg in &args {
                                if let Arg::Value(value) = arg {
                                    if let Some(path) = path_outside_scope(value, scope) {
                                        failure = Some(Error::PathNotGranted(path));
                                        break;
                                    }
                                }
                            }
                        }
                        if failure.is_none() {
                            if let Some(policy) = &record.attrs.tool_policy {
                                if resolved_bytes > policy.max_arg_bytes {
                                    failure = Some(Error::ToolPolicy("argument too large"));
                                }
                            }
                        }
                        if failure.is_none() {
                            // The *complete* delivered request: a payload queued
                            // under a wide grant must not ride in when the lane
                            // or capability was narrowed afterwards
                            // (audit ARPC-001).
                            let payload = job.call.payload.len() as u64;
                            match resolved_bytes.checked_add(payload) {
                                Some(delivered) if delivered <= effective_budget.max_bytes => {}
                                Some(_) => {
                                    failure = Some(Error::BudgetExceeded("byte"));
                                }
                                None => {
                                    failure = Some(Error::BudgetExceeded("byte"));
                                }
                            }
                        }
                    }
                }
                let extra = if failure.is_none() {
                    resolved_bytes.saturating_sub(job.args_bytes)
                } else {
                    0
                };
                Some((
                    job,
                    args,
                    failure,
                    record.map(|record| record.object).unwrap_or(0),
                    expired,
                    extra,
                    effective_budget,
                ))
            };
            let Some((job, args, failure, object, expired, extra, effective_budget)) = prepared
            else {
                continue;
            };
            // The job is executing from here: a provider may destroy the lane it
            // is running on, and the promise then belongs to this dispatch until
            // the outcome is recorded.
            if let Some(entry) = self.cell.borrow_mut().jobs.get_mut(&job.id) {
                entry.state = JobState::Running;
            }
            if expired {
                self.cell
                    .borrow_mut()
                    .push_event(Event::CapExpired(job.cap));
            }
            // The bytes a promise resolved into are paid for before the
            // provider runs, by the capability and by every ancestor.
            let failure = match failure {
                Some(error) => Some(error),
                None => self.charge_dispatch_delta(&job, extra).err(),
            };
            // Phase 2: run provider code with no borrow held. Whether the
            // method mutates decides how a post-provider refusal is reported:
            // a provider that ran may already have changed its state
            // (round 31, F1).
            let mutating = self
                .cell
                .borrow()
                .facts
                .get(&provider_id)
                .is_some_and(|facts| facts.mutates(&job.call.method));
            let mut provider_succeeded = false;
            // Set when the R2-BUDGET-01 backstop fires (either arm, below):
            // the wall grant was exhausted, even if the refusal is later
            // reported as a withheld reply (review findings 3/4).
            let mut wall_overrun = false;
            // Bytes the provider moved on the wire but did not return on
            // this call (R2-R08B-09): skipped MCP notifications, the MCP
            // answer line's bytes beyond the value, HTTP response headers
            // (and a body already read when the answer is then refused).
            // Charged on every exit, before the value gates below; zero
            // unless the adapter reports a count.
            let mut dropped_bytes = 0u64;
            // A value the invoke arm refused at the wall/depth ceilings
            // (R2-R08B-09 review rework 2, F1): the provider returned it,
            // so its bytes moved even though no value is delivered. Kept
            // here so the charge below can bill it; `None` unless an
            // invoke arm refused a value.
            let mut refused_value: Option<Value> = None;
            let mut outcome = match failure {
                Some(error) => Err(error),
                None => {
                    let mut call = Call {
                        args,
                        budget: effective_budget,
                        ..job.call.clone()
                    };
                    // The decision time, from the kernel's clock, so a provider
                    // that reads a clock follows the kernel's policy.
                    call.now_ms = now_ms;
                    // The wall-clock backstop (R2-BUDGET-01) needs the time
                    // the provider started: the kernel cannot preempt a
                    // running provider, so a provider that sleeps past its
                    // wall grant is judged when it returns (below). The
                    // stamp is taken only in wall-clock mode (the ADR-0022
                    // opt-in `kernel.wall_clock`): in the default
                    // deterministic mode there is no clock to read and no
                    // backstop, so this stays `None` and nothing changes.
                    // `wall_now_ms` is the same gated path the batch-start
                    // advance above uses -- no new clock source.
                    let wall_clock = self.cell.borrow().wall_clock;
                    let wall_start_ms = if wall_clock {
                        Some(wall_now_ms())
                    } else {
                        None
                    };
                    // A provider panic settles this job as a provider fault and
                    // is resumed after the batch: a leaked job would leave its
                    // promise pending forever, and the host still sees the
                    // panic.
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        guard.provider_mut().invoke_measured(object, &call)
                    })) {
                        Ok((Ok(response), measured)) => {
                            provider_succeeded = true;
                            // The measured count is the adapter's own report
                            // for this call, including any count the response
                            // carries; take the larger so a provider that
                            // reports in only one channel never loses bytes
                            // (review rework 1, F1). The two agree for the
                            // adapters that override `invoke_measured`.
                            dropped_bytes = measured.max(response.dropped_bytes());
                            let value = response.into_value();
                            // Settlement hashes and walks the value; an
                            // unbounded one would abort the process where no
                            // catch_unwind can reach.
                            // The wall-clock backstop (R2-BUDGET-01) runs in
                            // the `if` below, BEFORE the depth ceiling: the
                            // provider has returned, so the wall grant can
                            // finally be judged -- the kernel cannot preempt
                            // a running provider, and a slow one stalls
                            // dispatch for the full duration. Wall first
                            // because it is an O(1) clock check and the
                            // grant is the more fundamental refusal: an
                            // overrun that also returns a too-deep value
                            // names `wall`, not `depth` (review finding 5).
                            // A too-deep value that arrived inside its
                            // grant is still refused by the depth ceiling
                            // below, so no unbounded value ever settles.
                            // `wall_start_ms` is `Some` only in wall-clock
                            // mode (the ADR-0022 opt-in), so in the default
                            // deterministic mode this cannot fire and no
                            // clock is read at all (`is_some_and`
                            // short-circuits on `None`). The ceiling is the
                            // grant the provider received
                            // (`effective_budget`, capability intersect
                            // lane); a zero grant expires on any positive
                            // elapsed time, and `Budget::check` forbids 0
                            // at mint/lane/restore, so 0 never arrives
                            // from a real budget (review finding 6 -- no
                            // silent 1 ms floor). `wall_overrun` records
                            // that the backstop fired, so the withheld
                            // conversion below can still emit the budget
                            // signal (review finding 4). A mutating
                            // provider that ran keeps the round-31
                            // treatment below: the refusal becomes
                            // `provider/reply-withheld`, because the
                            // effect already landed. Phase 3 turns the
                            // `BudgetExceeded("wall")` into `CallRefused` +
                            // `BudgetExhausted` with dimension `"wall"`
                            // for a non-mutating provider; the mutating
                            // case is counted at the conversion instead.
                            if wall_start_ms.is_some_and(|start_ms| {
                                wall_grant_exceeded(
                                    start_ms,
                                    wall_now_ms(),
                                    effective_budget.max_wall_ms,
                                )
                            }) {
                                wall_overrun = true;
                                // The value still moved: keep it so the
                                // charge below can bill its bytes instead
                                // of dropping them uncharged (R2-R08B-09
                                // review rework 2, F1).
                                refused_value = Some(value);
                                Err(Error::BudgetExceeded("wall"))
                            } else if value_too_deep(&value, crate::wire::MAX_VALUE_DEPTH) {
                                refused_value = Some(value);
                                Err(Error::BudgetExceeded("depth"))
                            } else {
                                Ok(value)
                            }
                        }
                        Ok((Err(error), measured)) => {
                            // The provider refused, but it may already have
                            // moved bytes the meter must charge: the count
                            // travels with the error (review rework 1, F1).
                            dropped_bytes = measured;
                            // A provider that overruns and then returns an
                            // error is judged the same way as one that
                            // returns a value (review finding 3): the wall
                            // grant expired, so the result is refused. A
                            // mutating method may already have applied its
                            // effect, so its refusal is a withheld reply
                            // (round 31) and the conversion below counts
                            // the exhaustion; a read-only method keeps the
                            // budget refusal, which phase 3 records.
                            if wall_start_ms.is_some_and(|start_ms| {
                                wall_grant_exceeded(
                                    start_ms,
                                    wall_now_ms(),
                                    effective_budget.max_wall_ms,
                                )
                            }) {
                                wall_overrun = true;
                                // A provider-authored `BudgetExceeded` is
                                // preserved as-is: it is the pre-effect
                                // answer the docs require, so it seals
                                // `Refused` and the idempotent retry is a
                                // fresh call (re-review #3, finding 4). A
                                // plain error from a mutating method may
                                // hide an effect that already landed, so
                                // it is withheld instead.
                                if matches!(error, Error::BudgetExceeded(_)) {
                                    Err(error)
                                } else if mutating {
                                    Err(Error::Provider {
                                        code: "provider/reply-withheld".to_string(),
                                    })
                                } else {
                                    Err(Error::BudgetExceeded("wall"))
                                }
                            } else {
                                Err(error)
                            }
                        }
                        Err(payload) => {
                            self.cell.borrow_mut().push_event(Event::ProviderPanicked {
                                provider: provider_id,
                                phase: "invoke".to_string(),
                            });
                            if first_panic.is_none() {
                                first_panic = Some(payload);
                            }
                            // The panic arm is a third arm of the
                            // backstop (re-review #3, finding 5): a
                            // provider that applied its effect, overran
                            // its grant, and then panicked is judged the
                            // same way as one that returned an error.
                            // The panic itself is still captured above
                            // and resumed after the batch, as before;
                            // only the job's outcome changes.
                            if wall_start_ms.is_some_and(|start_ms| {
                                wall_grant_exceeded(
                                    start_ms,
                                    wall_now_ms(),
                                    effective_budget.max_wall_ms,
                                )
                            }) {
                                wall_overrun = true;
                                if mutating {
                                    Err(Error::Provider {
                                        code: "provider/reply-withheld".to_string(),
                                    })
                                } else {
                                    Err(Error::BudgetExceeded("wall"))
                                }
                            } else {
                                Err(Error::Provider {
                                    code: "rpc/provider".to_string(),
                                })
                            }
                        }
                    }
                }
            };

            // Set when an out-of-band answer or a cancellation settled the
            // promise while the provider was running: phase 3 then discards this
            // outcome, which is not a kernel double settlement, and the decision
            // already sealed (by the resolve or the cancel) stands. It is the
            // promise's state that decides, not which branch of the outcome
            // produced it (round 6, #1).
            let resolved_out_of_band = self
                .cell
                .borrow()
                .promises
                .get(&job.promise)
                .is_some_and(|record| record.state.is_settled());
            // Bytes the provider moved but did not return are charged on
            // every exit, not only when a value is delivered (R2-R08B-09
            // review rework 1, F1): a refusal decided after the provider ran
            // -- a shape ceiling, the redaction policy, a wall or depth
            // refusal, a provider error -- must not discard the count, or
            // the meter is bypassable at will by making the call fail. The
            // charge is atomic (the lane and the whole lineage are checked
            // before anything is charged), so a failed charge records
            // nothing. When the outcome is a value the failure refuses it;
            // when the outcome is already an error the original error
            // survives -- but the failure is recorded, and sticks the lane
            // when the charge kind calls for it (review rework 2, F2; see
            // `EgressCharge`), so the next call is refused in prepare
            // before the provider runs. A promise resolved out of band keeps this
            // charge: the wire traffic happened even though the caller
            // already has its answer, and only the value itself is exempt
            // from a second charge (round 3, F4).
            if dropped_bytes > 0 {
                if let Err(error) = self.charge_egress(&job, dropped_bytes, EgressCharge::Dropped) {
                    if outcome.is_ok() {
                        outcome = Err(error.clone());
                    }
                    // A failed charge on an already-failed outcome would
                    // otherwise be swallowed (R2-R08B-09 review rework 2,
                    // F2): record the exhaustion here when phase 3 will
                    // not count it.
                    self.note_failed_egress_charge(&job, &outcome, &error, resolved_out_of_band);
                }
            }
            // A value refused at the wall/depth ceilings still moved: its
            // bytes are charged here, on every exit, like the dropped
            // bytes above (R2-R08B-09 review rework 2, F1). The outcome
            // is already a `BudgetExceeded` (wall/depth), so phase 3
            // counts the exhaustion; only the sticky flag (set inside
            // `charge_egress_for`) records the byte failure. A promise
            // resolved out of band keeps the value exempt (round 3, F4).
            if !resolved_out_of_band {
                if let Some(value) = &refused_value {
                    if let Err(error) =
                        self.charge_egress(&job, value.wire_size(), EgressCharge::Value)
                    {
                        self.note_failed_egress_charge(
                            &job,
                            &outcome,
                            &error,
                            resolved_out_of_band,
                        );
                    }
                }
            }
            // Egress is charged before settlement: a response larger than the
            // remaining grant never leaves the kernel. The value's bytes
            // are charged here, before any shape, depth or redaction
            // refusal (R2-R08B-09 review rework 2, F1): the peer moved
            // them whether or not the kernel delivers the value, so a
            // refusal decided after the provider ran must not discard
            // the count. A promise resolved out of band keeps the value
            // exempt (round 3, F4): only the dropped bytes above are
            // charged on that path. A failed charge refuses the value;
            // phase 3 counts the exhaustion unless the promise already
            // settled out of band.
            let value_size = match &outcome {
                Ok(value) => Some(value.wire_size()),
                Err(_) => None,
            };
            if let Some(size) = value_size {
                if !resolved_out_of_band {
                    if let Err(error) = self.charge_egress(&job, size, EgressCharge::Value) {
                        outcome = Err(error.clone());
                        self.note_failed_egress_charge(
                            &job,
                            &outcome,
                            &error,
                            resolved_out_of_band,
                        );
                    }
                }
            }
            let outcome = match outcome {
                Ok(value) => match shape_refusal(&value, &effective_budget) {
                    Some(error) => Err(error),
                    // The ceilings come before the policy walk: `redact_value`
                    // and `assert_no_structural_secrets` recurse, and a value
                    // deeper than the stack aborts the process where
                    // `catch_unwind` cannot help (round 30, L-8).
                    None if value_too_deep(&value, crate::wire::MAX_VALUE_DEPTH) => {
                        Err(Error::BudgetExceeded("depth"))
                    }
                    None => {
                        // The redaction policy is enforced here, not left to the
                        // provider: a redacting call gets a redacted value, and a
                        // call that did not ask for redaction must not receive a
                        // module that still carries structural secrets.
                        // The policy decodes `Value::Module` bytes, and those may be
                        // chosen by remote code (a WASM guest's output). The codec is
                        // fail-closed by contract, but a panic here would unwind
                        // outside the provider's `catch_unwind`, so it is contained
                        // and reported as a provider fault.
                        let checked =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                if job.call.redact {
                                    Ok(crate::security::redact_value(value))
                                } else {
                                    crate::security::assert_no_structural_secrets(&value)
                                        .map(|()| value)
                                }
                            }))
                            .unwrap_or_else(|_| {
                                Err(Error::Provider {
                                    code: "provider/egress-panic".to_string(),
                                })
                            });
                        match checked {
                            Err(error) => Err(error),
                            // The value was already charged before the
                            // shape, depth and redaction gates above
                            // (R2-R08B-09 review rework 2, F1): charging
                            // it again here would bill the same wire bytes
                            // twice. A resolve that won the race already
                            // delivered its value, so this one was exempt
                            // from that charge (round 3, F4).
                            Ok(value) => Ok(value),
                        }
                    }
                },
                Err(error) => Err(error),
            };

            // A mutating provider that ran already applied its effect. Any
            // refusal the kernel decides after a successful `invoke` (a shape
            // ceiling, the redaction policy, the egress charge) is a withheld
            // reply, not a call that did not happen: a retryable class would
            // invite a second, non-idempotent write, and a `Refused` receipt
            // would deny an effect that landed (round 31, F1; round 32, #2
            // decides it by provenance rather than by error class).
            let mut effect_withheld = false;
            // An adapter that reached the peer and then had to refuse says so
            // with `provider/reply-withheld`: the tool may have run, so the
            // receipt must record the admission and an idempotent retry must
            // reuse the outcome rather than execute a second time (round 42,
            // M-1).
            let withheld_by_code = mutating
                && matches!(
                    &outcome,
                    Err(error) if error.provider_code() == Some("provider/reply-withheld")
                );
            let outcome = if withheld_by_code || (provider_succeeded && mutating) {
                match outcome {
                    Err(error) => {
                        effect_withheld = true;
                        // A budget refusal that reaches the withheld
                        // conversion is still a budget exhaustion for
                        // the operator: emit the signal once, with the
                        // refusal's own dimension (re-review #3,
                        // finding 3). The wall case can arrive here as
                        // a withheld code (an overrun that returned a
                        // plain error), so the flag covers it; every
                        // other dimension arrives as `BudgetExceeded`
                        // itself (byte/depth/shape/value_size from
                        // egress). The receipt stays `Admitted` and
                        // the promise stays withheld; only the signal
                        // is added. Phase 3 emits the same pair for a
                        // non-mutating refusal, so an exhaustion is
                        // counted exactly once either way -- and a
                        // provider that answers `reply-withheld` on
                        // its own, with no overrun and no budget
                        // refusal, emits nothing here.
                        let dimension = if wall_overrun {
                            Some("wall")
                        } else if let Error::BudgetExceeded(_) = &error {
                            Some(budget_dimension(&error))
                        } else {
                            None
                        };
                        if let Some(dimension) = dimension {
                            let mut kernel = self.cell.borrow_mut();
                            kernel.metrics.budget_exhaustions =
                                kernel.metrics.budget_exhaustions.saturating_add(1);
                            kernel.push_event(Event::BudgetExhausted {
                                cap: Some(job.cap),
                                dimension: dimension.to_string(),
                            });
                        }
                        Err(Error::Provider {
                            code: "provider/reply-withheld".to_string(),
                        })
                    }
                    Ok(value) => Ok(value),
                }
            } else if matches!(
                &outcome,
                Err(error) if error.provider_code() == Some("provider/reply-withheld")
            ) {
                // A read-only method has no effect that could stand, so the
                // provider's claim is not trusted: it is a provider fault, and it
                // must not enter the replay class (round 43, F-6).
                Err(Error::Provider {
                    code: "rpc/provider".to_string(),
                })
            } else {
                outcome
            };

            // The decision is final here: dispatch's re-checks, provider code
            // and the egress policy (redaction, shape ceilings, the byte charge)
            // have all run. Seal exactly one receipt with the outcome the caller
            // will see: a refusal after that point (an egress budget, a module
            // carrying secret material) used to be sealed as `Admitted`, so the
            // audit artifact disagreed with the metric and the caller. When the
            // provider ran and only the reply was withheld, the effect stands
            // and the receipt records the admission.
            // Seal through the `receipted` flag alone. The old guard skipped
            // this call whenever the promise had been answered out of band, so
            // an in-flight resolve that did not seal (receipts disabled at that
            // moment) left a call whose provider ran with no receipt at all
            // (R-13 round 12, F10). `record_receipt` is idempotent through the
            // flag.
            if effect_withheld {
                self.record_receipt(&job, None);
            } else {
                self.record_receipt(&job, outcome.as_ref().err());
            }

            // Phase 3: settle under a write borrow.
            let mut kernel = self.cell.borrow_mut();
            let mut settled_now = false;
            match &outcome {
                Ok(value) => {
                    if let Some(record) = kernel.promises.get_mut(&job.promise) {
                        if record.resolve(value.clone()).is_ok() {
                            settled_now = true;
                        } else if record.state != crate::promise::PromiseState::Cancelled
                            && !resolved_out_of_band
                        {
                            // A cancelled promise is a caller decision, not a
                            // kernel double settlement: the outcome is
                            // discarded on purpose (round 5, N4).
                            kernel.metrics.promises_double_settled =
                                kernel.metrics.promises_double_settled.saturating_add(1);
                        }
                    }
                    if settled_now {
                        kernel.push_event(Event::PromiseResolved(job.promise));
                        kernel.metrics.promises_resolved =
                            kernel.metrics.promises_resolved.saturating_add(1);
                    }
                }
                Err(error) => {
                    if let Some(record) = kernel.promises.get_mut(&job.promise) {
                        if record.reject(error.clone()).is_ok() {
                            settled_now = true;
                        } else if record.state != crate::promise::PromiseState::Cancelled
                            && !resolved_out_of_band
                        {
                            kernel.metrics.promises_double_settled =
                                kernel.metrics.promises_double_settled.saturating_add(1);
                        }
                    }
                    if settled_now {
                        kernel.push_event(Event::PromiseRejected {
                            promise: job.promise,
                            // A withheld reply is kernel-authored, so its code
                            // is the tape's own: otherwise a landed write is
                            // visible only as a generic provider failure
                            // (round 32, #5).
                            code: if effect_withheld {
                                "provider/reply-withheld".to_string()
                            } else {
                                error.code().to_string()
                            },
                        });
                        kernel.metrics.promises_rejected =
                            kernel.metrics.promises_rejected.saturating_add(1);
                        // The dispatch re-checks (a promise's resolved bytes, a
                        // shape ceiling, a tool ceiling, the egress charge) are
                        // budget and tool refusals too. They used to settle as a
                        // bare rejection, so a dashboard read "no budget
                        // exhaustions" while calls were being refused for a
                        // budget, and the dimension was lost.
                        match error {
                            Error::BudgetExceeded(_) => {
                                kernel.metrics.calls_refused =
                                    kernel.metrics.calls_refused.saturating_add(1);
                                kernel.push_event(Event::CallRefused {
                                    lane: job.lane,
                                    cap: Some(job.cap),
                                    code: error.code().to_string(),
                                    method: Some(method_event_label(&job.call.method)),
                                });
                                kernel.metrics.budget_exhaustions =
                                    kernel.metrics.budget_exhaustions.saturating_add(1);
                                kernel.push_event(Event::BudgetExhausted {
                                    cap: Some(job.cap),
                                    dimension: budget_dimension(error).to_string(),
                                });
                            }
                            Error::ToolPolicy(_) => {
                                kernel.metrics.calls_refused =
                                    kernel.metrics.calls_refused.saturating_add(1);
                                kernel.push_event(Event::CallRefused {
                                    lane: job.lane,
                                    cap: Some(job.cap),
                                    code: error.code().to_string(),
                                    method: Some(method_event_label(&job.call.method)),
                                });
                                kernel.metrics.tool_refusals =
                                    kernel.metrics.tool_refusals.saturating_add(1);
                                kernel.push_event(Event::ToolRefused {
                                    cap: job.cap,
                                    reason: error.to_string(),
                                });
                            }
                            // An authority refusal that only surfaced at
                            // dispatch (a revoke, an expiry, a binding, a gone
                            // lane) was invisible to the counters and the tape
                            // (round 3, F7).
                            Error::Identity(_) => {
                                kernel.metrics.identity_refusals =
                                    kernel.metrics.identity_refusals.saturating_add(1);
                                kernel.metrics.calls_refused =
                                    kernel.metrics.calls_refused.saturating_add(1);
                                kernel.push_event(Event::CallRefused {
                                    lane: job.lane,
                                    cap: Some(job.cap),
                                    code: error.code().to_string(),
                                    method: Some(method_event_label(&job.call.method)),
                                });
                            }
                            Error::Revoked(_)
                            | Error::UnknownCapability(_)
                            | Error::UnknownLane(_)
                            | Error::PathNotGranted(_)
                            | Error::MethodNotGranted { .. }
                            | Error::ReadOnly
                            | Error::TopicNotGranted(_)
                            | Error::UnknownPromise(_)
                            | Error::UnresolvablePromise(_)
                            | Error::PromiseCancelled(_)
                            | Error::PromiseAlreadyResolved(_) => {
                                kernel.metrics.calls_refused =
                                    kernel.metrics.calls_refused.saturating_add(1);
                                kernel.push_event(Event::CallRefused {
                                    lane: job.lane,
                                    cap: Some(job.cap),
                                    code: error.code().to_string(),
                                    method: Some(method_event_label(&job.call.method)),
                                });
                            }
                            _ => {}
                        }
                    }
                }
            }
            if settled_now {
                kernel.record_settled(job.promise);
            }
            // A completed job no longer needs its Call or arguments. Removing it
            // here is what makes the jobs ceiling a transient bound rather than
            // a lifetime quota.
            Kernel::release_waiters(&mut kernel, &job.deps);
            kernel.jobs.remove(job_id);
            if let Some(lane_record) = kernel.lanes.get_mut(&job.lane) {
                lane_record.complete();
            }
            kernel.push_event(Event::JobCompleted {
                job: *job_id,
                lane: job.lane,
                method: method_event_label(&job.call.method),
            });
            batch_guard.pending.remove(job_id);
        }

        // Restore the kernel, then deliver the drops that happened during the
        // batch with no borrow held: `on_drop` is provider code and may call
        // back into the agent.
        drop(guard);
        self.flush_drops();
        if let Some(payload) = first_panic {
            // Every job in the batch is settled before the caller sees the
            // panic again.
            std::panic::resume_unwind(payload);
        }
    }

    /// Deliver queued provider notifications with no kernel borrow held.
    ///
    /// A drop can happen anywhere (a handle falling out of scope, a provider
    /// dropping its own object), including inside a callback that already holds
    /// a borrow. Delivery therefore always goes through the queue: take the
    /// list under a short borrow, release it, then run provider code.
    fn flush_drops(&self) {
        deliver_pending_drops(&self.cell, &self.parked);
    }
}

impl Kernel {
    /// Append an event, dropping the oldest when the log is full.
    fn push_event(&mut self, event: Event) {
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
            // A bounded tape must say what it dropped: without this an operator
            // cannot tell a quiet kernel from one whose history was overwritten.
            self.events_evicted = self.events_evicted.saturating_add(1);
        }
        self.events.push_back(event);
        self.events_total = self.events_total.saturating_add(1);
    }

    /// Release the waiter count of every promise a removed job depended on.
    fn release_waiters(kernel: &mut Kernel, deps: &[PromiseId]) {
        for dep in deps {
            if let Some(record) = kernel.promises.get_mut(dep) {
                record.waiters = record.waiters.saturating_sub(1);
            }
        }
    }

    /// Remember a settled promise for bounded retention.
    fn record_settled(&mut self, id: PromiseId) {
        let size = match self.promises.get(&id).map(|record| &record.state) {
            Some(PromiseState::Resolved(value)) => value.wire_size() as usize,
            // Provider-controlled error text is bounded only by the record
            // count otherwise; charge it like a value.
            Some(PromiseState::Rejected(error)) => error.to_string().len(),
            _ => 0,
        };
        self.settled.push_back((id, size));
        self.settled_bytes = self.settled_bytes.saturating_add(size);
    }

    /// Record a new capability and count it against its object.
    ///
    /// Every capability enters the registry through here, so the per-object
    /// count that drives `on_drop` cannot drift from the registry.
    fn insert_cap_record(&mut self, record: CapRecord) {
        *self
            .object_records
            .entry((record.provider, record.object))
            .or_insert(0) += 1;
        self.record_index
            .entry(record.record_id)
            .or_default()
            .insert(record.id);
        // (rework 5, #1) The kill switch's index: every sealed ancestor
        // this capability stands under maps to it, so `tombstone_record`
        // reaches a restored grant or attenuated descendant whose own
        // `record_id` is not the tombstoned id.
        for ancestor in &record.ancestor_record_ids {
            self.ancestor_index
                .entry(*ancestor)
                .or_default()
                .insert(record.id);
        }
        if record.attrs.persistence == CapPersistence::Durable {
            self.live_durable_caps = self.live_durable_caps.saturating_add(1);
        }
        self.caps.insert(record.id, record);
    }

    /// Remove a capability and decrement its object's count.
    fn remove_cap_record(&mut self, id: CapId) -> Option<CapRecord> {
        let record = self.caps.remove(&id)?;
        if record.attrs.persistence == CapPersistence::Durable && !record.revoked {
            self.live_durable_caps = self.live_durable_caps.saturating_sub(1);
        }
        // A restored credential's record id must keep an index entry after its
        // handle drops: `tombstone_record` seeds the revoke walk from this map,
        // and a descendant record exported through this copy would otherwise be
        // unreachable once the copy is gone, so the kill switch would miss it
        // (R-12 round 13, F1). Each restored record id keeps at most the
        // exporter and one restored copy, so the key space is bounded by the
        // restored-record set, which the record-id ceiling already bounds
        // (R-12 round 14, F4).
        if !self.restored_records.contains(&record.record_id) {
            if let Some(ids) = self.record_index.get_mut(&record.record_id) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.record_index.remove(&record.record_id);
                }
            }
        }
        // (rework 5, #1) The kill switch's index drops with the record. A
        // descendant carries its own ancestor list, so removing a dropped
        // capability's entries cannot orphan one.
        for ancestor in &record.ancestor_record_ids {
            if let Some(ids) = self.ancestor_index.get_mut(ancestor) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.ancestor_index.remove(ancestor);
                }
            }
        }
        let key = (record.provider, record.object);
        if let Some(count) = self.object_records.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.object_records.remove(&key);
            }
        }
        Some(record)
    }

    /// Remove a capability whose last reference died and notify its provider.
    ///
    /// The provider may be checked out for a call it is running; the drop is
    /// then queued and delivered when the batch finishes.
    fn drop_record(kernel: &mut Kernel, id: CapId) {
        let mut doomed = vec![id];
        while let Some(id) = doomed.pop() {
            let Some(record) = kernel.caps.get(&id) else {
                continue;
            };
            // A descendant can still call through this capability, so the
            // record, its meter and the provider's object stay alive.
            if record.refs > 0 || record.descendants > 0 {
                continue;
            }
            let Some(record) = kernel.remove_cap_record(id) else {
                continue;
            };
            kernel.meters.remove(&id);
            kernel.push_event(Event::CapDropped(id));
            if !record.revoked
                && !kernel.revoked_records.contains(&record.record_id)
                && kernel.consumed_records.contains(&record.record_id)
                && !kernel.restored_records.contains(&record.record_id)
                && kernel.record_pins.contains_key(&record.record_id)
            {
                // Exported and now unreferenced: the record is still
                // restorable while the shared predicate says so, which an
                // operator must be able to see (audit AR-03). A restored
                // capability carries the same record id, but its record is
                // spent, so dropping it is not an orphan (round 33, F4). A
                // revoked or tombstoned record is not restorable either, so
                // it is not an orphan (round 47, F1). An expired record whose
                // pin the reaper released is not restorable either
                // (R2-PERSIST-02): the pin is what says "restorable", so a
                // reaped record is no orphan. And a record whose sealing key
                // was retired or replaced is stranded, not restorable
                // (R2-PERSIST-05 rework 2, F6): the drop reports
                // `cap.record-stranded` instead of `cap.record-orphaned`,
                // and the pin is kept — a rotate-back or `set` of the old
                // key can make the record restorable again. But an expired
                // pin the reaper has not released yet, or a record under a
                // tombstoned sealed ancestor, is dead, not stranded
                // (rework 3, #4): the drop reports neither event — the
                // `cap.dropped` event above is the whole story — because
                // the orphan event's "still restorable" claim would be
                // false for it, and the stranded event's "the key stopped
                // being accepted" claim would be false too. That dead set
                // is complete: expired, tombstoned own id, tombstoned
                // sealed ancestor — and ONLY that set is silent
                // (rework 4, #4). A pin that is merely unrestorable right
                // now — durable capabilities disabled, or a bounded pin in
                // the other clock domain — is reported orphaned: the pin
                // is kept and the record becomes restorable again when
                // durable is re-enabled or the clock switches back, so
                // the AR-03 signal must not vanish for a live pin. The
                // clock is refreshed before judging expiry, so a wall-clock
                // deadline that passed since the last dispatch is seen here.
                refresh_clock(&mut *kernel);
                let pin = kernel.record_pins.get(&record.record_id);
                let dead = pin.is_some_and(|p| pin_dead(kernel, &record.record_id, p));
                let key_accepted = pin.is_some_and(|p| pin_seal_key_accepted(kernel, p));
                // A dead pin reports neither event; a live pin whose key is
                // still accepted is orphaned — even when it is merely
                // unrestorable right now (durable disabled, other clock
                // domain) — and a live pin whose key stopped being accepted
                // is stranded (rework 4, #4).
                if !dead && key_accepted {
                    kernel.push_event(Event::CapRecordOrphaned(id));
                } else if !dead {
                    kernel.push_event(Event::CapRecordStranded(id));
                }
            }
            // `on_drop` means "the last capability that referenced this object
            // is gone": a provider may use it to reclaim per-object state. It
            // used to fire for every capability, so a provider that freed the
            // object when its first capability was dropped would free it while
            // a sibling could still call it.
            let pinned = kernel
                .pin_counts
                .contains_key(&(record.provider, record.object));
            if !kernel
                .object_records
                .contains_key(&(record.provider, record.object))
                && !pinned
            {
                kernel.queue_provider_drop(record.provider, record.object, id);
            }
            // The counter is an index over the registry, and every insertion
            // and removal goes through `insert_cap_record`/`remove_cap_record`.
            // A path that bypassed either would make `on_drop` fire early (the
            // provider frees an object a sibling still calls) or never. A full
            // drain must empty both, which is cheap to assert on every drop; a
            // per-object cross-check would restore the quadratic scan this
            // counter removed.
            assert_eq!(
                kernel.caps.is_empty(),
                kernel.object_records.is_empty(),
                "the per-object record count disagrees with the registry"
            );
            // Both lists are children the record was linked under: the budget
            // lineage of a minted/attenuated capability, and the restore's
            // tree edges (which are not budget links). A restored capability
            // has an empty lineage, so the lists never overlap.
            for ancestor in record.lineage.iter().chain(record.tree_ancestors.iter()) {
                if let Some(parent) = kernel.caps.get_mut(ancestor) {
                    parent.descendants = parent.descendants.saturating_sub(1);
                    if parent.refs == 0 && parent.descendants == 0 {
                        doomed.push(*ancestor);
                    }
                }
                if let Some(children) = kernel.children.get_mut(ancestor) {
                    children.remove(&id);
                    if children.is_empty() {
                        kernel.children.remove(ancestor);
                    }
                }
            }
        }
    }

    /// Queue a provider notification. Delivery happens with no kernel borrow
    /// held (see [`Agent::flush_drops`]), because `on_drop` is provider code.
    fn queue_provider_drop(&mut self, provider: ProviderId, object: u64, cap: CapId) {
        self.deferred_drops.push((provider, object, cap));
    }

    /// Apply reference operations that arrived while the kernel was borrowed.
    ///
    /// Drained in a loop because applying one operation can queue another (an
    /// `on_drop` that clones a handle); the bound stops a pathological callback
    /// from pinning the drain.
    fn apply_deferred_refops(&mut self) {
        for _ in 0..4096 {
            let Some((id, retain)) = self.deferred_refops.borrow_mut().pop_front() else {
                return;
            };
            HandleControl::apply(self, id, retain);
        }
    }

    /// Trim settled promises to the retention targets.
    ///
    /// Called after the queue drains and, since R2-R02-01, after each
    /// dispatched batch: a run whose queue never drains must not let the
    /// settled backlog grow to `MAX_PROMISES`. The mid-run call is safe
    /// because eviction still skips every record a queued job can need: a
    /// record with a live handle is pinned, a record an idempotency key
    /// still names is pinned, and a record a queued job waits on
    /// (`waiters > 0`) is pinned — a pipelined consumer reads its
    /// producer's record at dispatch (ordering, then argument
    /// substitution), so evicting it would make the consumer read its
    /// dependency as unsettled and fail it as a pipelined cycle. If every
    /// record is pinned the limits are a target, not a reason to drop a
    /// result the caller can still read.
    fn trim_settled(&mut self) {
        while (self.settled.len() > MAX_SETTLED_PROMISES || self.settled_bytes > MAX_SETTLED_BYTES)
            && self.settled.len() > 1
        {
            let mut victim = None;
            for (index, (id, _)) in self.settled.iter().enumerate() {
                let pinned = self
                    .promises
                    .get(id)
                    // A queued job waits on this promise: its dispatch reads
                    // the record (R2-R02-01). `waiters` is incremented for
                    // every dependency when the job is queued and released
                    // when the job leaves the map, so this pin is exact.
                    .map(|record| record.handles > 0 || record.waiters > 0)
                    .unwrap_or(false)
                    // An idempotency key that still names this promise must keep
                    // it: replaying the key has to return the original result.
                    || self
                        .idempotency
                        .values()
                        .any(|(mapped, _, _, _)| mapped == id);
                if !pinned {
                    victim = Some(index);
                    break;
                }
            }
            let Some(index) = victim else {
                break;
            };
            let Some((id, size)) = self.settled.remove(index) else {
                break;
            };
            self.settled_bytes = self.settled_bytes.saturating_sub(size);
            self.promises.remove(&id);
        }
    }

    /// Build the next dispatch batch.
    ///
    /// A batch holds the runnable jobs of one provider, ordered so promise
    /// producers precede consumers. The provider is the first one in queue
    /// order with a runnable job: in a cross-provider pipeline the head job's
    /// provider can be blocked while the producer's provider has work, and
    /// pinning the batch to the head would livelock the kernel.
    fn next_batch(&mut self) -> std::result::Result<Vec<u64>, Vec<u64>> {
        // A job whose record or capability vanished can never run.
        let orphans: Vec<u64> = self
            .queue
            .iter()
            .copied()
            .filter(|id| {
                !self
                    .jobs
                    .get(id)
                    .map(|job| self.caps.contains_key(&job.cap))
                    .unwrap_or(false)
            })
            .collect();
        if !orphans.is_empty() {
            let doomed: std::collections::HashSet<u64> = orphans.iter().copied().collect();
            self.queue.retain(|id| !doomed.contains(id));
            return Err(orphans);
        }

        // Providers in queue order, then the first that can run a job now.
        let mut providers: Vec<ProviderId> = Vec::new();
        for id in self.queue.iter() {
            if let Some(provider) = self
                .jobs
                .get(id)
                .and_then(|job| self.caps.get(&job.cap))
                .map(|record| record.provider)
            {
                if !providers.contains(&provider) {
                    providers.push(provider);
                }
            }
        }
        let mut skipped_for_delivery = false;
        for provider in providers {
            if self.delivering.contains(&provider) {
                // The provider is running its own `on_drop`; its jobs wait for
                // the next run rather than being failed as a missing provider.
                skipped_for_delivery = true;
                continue;
            }
            let candidates: Vec<u64> = self
                .queue
                .iter()
                .copied()
                .filter(|id| {
                    self.jobs
                        .get(id)
                        .and_then(|job| self.caps.get(&job.cap))
                        .map(|record| record.provider == provider)
                        .unwrap_or(false)
                })
                .collect();
            let ordered = self.order_candidates(&candidates);
            if !ordered.is_empty() {
                let taken: std::collections::HashSet<u64> = ordered.iter().copied().collect();
                self.queue.retain(|id| !taken.contains(id));
                return Ok(ordered);
            }
        }

        if skipped_for_delivery {
            // Every queued job belongs to a provider that is being notified.
            // This is not a cycle: the outer pass resumes the queue.
            return Ok(Vec::new());
        }
        // Nothing can run: every queued job waits on a promise that no queued
        // job will settle.
        Err(self.queue.drain(..).collect())
    }

    /// Order one provider's queued jobs so producers precede consumers.
    ///
    /// Only jobs whose dependencies are settled or produced earlier in the
    /// same batch are returned; the rest stay queued for a later batch (their
    /// producer may be queued on another provider).
    fn order_candidates(&self, candidates: &[u64]) -> Vec<u64> {
        // Kahn's algorithm in waves: each wave emits, in candidate order, every
        // job whose remaining dependencies were produced by earlier waves. That
        // is the same output order as the old scan-and-remove loop, but linear
        // in the batch (audit AR-01; the old `pending.remove(index)` was
        // quadratic and stalled dispatch on a large queue).
        let count = candidates.len();
        let mut position: std::collections::HashMap<u64, usize> =
            std::collections::HashMap::with_capacity(count);
        for (index, id) in candidates.iter().enumerate() {
            position.insert(*id, index);
        }
        let mut producers: std::collections::HashMap<PromiseId, usize> =
            std::collections::HashMap::with_capacity(count);
        for (index, id) in candidates.iter().enumerate() {
            if let Some(job) = self.jobs.get(id) {
                producers.insert(job.promise, index);
            }
        }
        let mut indegree = vec![0usize; count];
        let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); count];
        // A dependency produced outside this batch that is not settled yet can
        // never be satisfied here: such a job is left out, as before.
        let mut blocked = vec![false; count];
        for (index, id) in candidates.iter().enumerate() {
            let Some(job) = self.jobs.get(id) else {
                continue;
            };
            for dep in &job.deps {
                let settled = match self.promises.get(dep) {
                    Some(record) => record.state.is_settled(),
                    None => false,
                };
                if settled {
                    continue;
                }
                match producers.get(dep) {
                    Some(producer) => {
                        indegree[index] += 1;
                        dependents[*producer].push(index);
                    }
                    None => blocked[index] = true,
                }
            }
        }
        let mut ready: BTreeSet<usize> = (0..count)
            .filter(|index| indegree[*index] == 0 && !blocked[*index])
            .collect();
        let mut ordered = Vec::with_capacity(count);
        while !ready.is_empty() {
            // The wave is the ready set at its start: a job that becomes ready
            // while this wave emits belongs to the next one, which is what the
            // old per-pass scan did.
            let wave: Vec<usize> = ready.iter().copied().collect();
            ready.clear();
            for index in wave {
                ordered.push(candidates[index]);
                for dependent in &dependents[index] {
                    indegree[*dependent] = indegree[*dependent].saturating_sub(1);
                    if indegree[*dependent] == 0 && !blocked[*dependent] {
                        ready.insert(*dependent);
                    }
                }
            }
        }
        ordered
    }

    /// Record a refusal for a queued job that is about to be dropped.
    ///
    /// A caller that cancels, resolves out of band or destroys a lane removes
    /// work the kernel never dispatched. That is a decision the audit must show,
    /// for the same reason `fail_job` records one.
    fn record_queued_refusal(&mut self, job_id: u64, error: &Error) {
        if !self.receipts_enabled {
            return;
        }
        let Some(job) = self.jobs.get(&job_id).filter(|job| !job.receipted).cloned() else {
            return;
        };
        if self.seal_receipt(&job, Some(error)) {
            if let Some(stored) = self.jobs.get_mut(&job_id) {
                stored.receipted = true;
            }
        }
    }

    /// Seal one receipt into the ring and update the ring's bookkeeping.
    ///
    /// Lives on `Kernel` so both the dispatch path (which borrows the cell) and
    /// `fail_job` (which is `&mut self`) record through the same code.
    fn seal_receipt(&mut self, job: &Job, refusal: Option<&Error>) -> bool {
        // A receipt records when the decision was taken. Only dispatch used to
        // advance the virtual clock, so a kernel that continued a log across a
        // restart and then refused a call before any dispatch sealed `at_ms = 0`
        // and poisoned the whole export. Refresh from the wall clock here when
        // the kernel follows it, and never move backwards.
        if self.wall_clock {
            self.now_ms = self.now_ms.max(wall_now_ms());
        }
        let Some(next) = self.next_receipt.checked_add(1) else {
            // The sequence space is exhausted; a repeated sequence would make
            // every later export fail, so the ring stops recording instead.
            self.receipts_dropped = self.receipts_dropped.saturating_add(1);
            return false;
        };
        self.next_receipt = next;
        let decision = match refusal {
            // The envelope collapses a provider failure to `rpc/provider`, but
            // a receipt is a local audit record: it keeps the provider's own
            // code when the format can carry it, so a `wasm/trap` in a receipt
            // is attributable (R-13 round 14, F5). A code the receipt format
            // refuses falls back to the envelope class, because a hostile
            // provider string must not make the ring unexportable.
            Some(error) => crate::receipts::Decision::Refused(receipt_refusal_code(error)),
            None => crate::receipts::Decision::Admitted,
        };
        let receipt = crate::receipts::Receipt::seal(
            &self.receipt_key,
            self.next_receipt,
            job.cap,
            &receipt_method(&job.call.method),
            self.now_ms,
            decision,
            job.identity.map(crate::identity::fingerprint_prefix),
        );
        self.receipts.push_back(receipt);
        if self.receipts.len() > crate::receipts::MAX_RECEIPTS {
            self.receipts.pop_front();
            self.receipts_dropped = self.receipts_dropped.saturating_add(1);
            // Report at 1, 2, 4, 8 … evictions, always with the running total.
            // One event per eviction would flush the useful history out of the
            // bounded tape; one event ever would leave a reader with "1" after a
            // thousand drops. The power-of-two ladder bounds both.
            let total = self.receipts_dropped;
            if total.is_power_of_two() {
                self.push_event(Event::ReceiptsDropped { count: total });
            }
        }
        true
    }

    fn fail_job(&mut self, job_id: u64, error: Error, events: bool) {
        // A job failed before dispatch (an unorderable pipeline, a provider that
        // vanished, a destroyed lane) still took a decision: record it, so an
        // auditor can tell "no call" from "refused and undocumented". A job that
        // already has a receipt (admitted or refused at dispatch) is not
        // recorded twice.
        self.record_queued_refusal(job_id, &error);
        // A job that never ran is still a refused call: the counters say so, and
        // the tape too unless the caller coalesced a mass destroy
        // (round 4, #3).
        self.metrics.calls_refused = self.metrics.calls_refused.saturating_add(1);
        if let Error::Identity(_) = &error {
            self.metrics.identity_refusals = self.metrics.identity_refusals.saturating_add(1);
        }
        if events {
            if let Some(job) = self.jobs.get(&job_id) {
                let lane = job.lane;
                let cap = job.cap;
                let code = error.code().to_string();
                let method = method_event_label(&job.call.method);
                self.push_event(Event::CallRefused {
                    lane,
                    cap: Some(cap),
                    code,
                    method: Some(method),
                });
            }
        }
        let deps = self
            .jobs
            .get(&job_id)
            .map(|job| job.deps.clone())
            .unwrap_or_default();
        Kernel::release_waiters(self, &deps);
        if let Some(job) = self.jobs.get_mut(&job_id) {
            let promise = job.promise;
            let lane = job.lane;
            let method = method_event_label(&job.call.method);
            let code = error.code().to_string();
            let mut settled_now = false;
            if let Some(record) = self.promises.get_mut(&promise) {
                if record.reject(error).is_ok() {
                    settled_now = true;
                }
                // A failed reject means the promise was already settled (a
                // cancel, an out-of-band answer, a duplicate failure). That is a
                // caller decision or a repeated failure, not a kernel double
                // settlement (round 8, #3).
            }
            if let Some(lane_record) = self.lanes.get_mut(&lane) {
                lane_record.complete();
            }
            if settled_now {
                // Only a settlement that happened is a rejection: a record that
                // was already settled (cancelled, resolved out of band) must not
                // appear as both settled and rejected.
                if events {
                    self.push_event(Event::PromiseRejected { promise, code });
                }
                self.metrics.promises_rejected = self.metrics.promises_rejected.saturating_add(1);
                self.record_settled(promise);
            }
            self.jobs.remove(&job_id);
            if events {
                self.push_event(Event::JobCompleted {
                    job: job_id,
                    lane,
                    method,
                });
            }
        }
    }
}

/// Longest topic a channel accepts, in bytes.
pub const MAX_TOPIC_BYTES: usize = 128;

/// Whether a topic can travel through a channel, an event and an error message.
///
/// A topic is caller-supplied text that a subscriber treats as provenance, so an
/// empty string, an unbounded string or a control character cannot be accepted:
/// the first is indistinguishable from "no topic", the second is a memory and
/// log problem, and the third forges a line in a terminal or a log file.
pub fn valid_topic(topic: &str) -> bool {
    crate::security::valid_text(topic, MAX_TOPIC_BYTES)
}

/// Refuse a topic the channel surfaces cannot represent.
fn check_topic(topic: &str) -> Result<()> {
    if !valid_topic(topic) {
        return Err(Error::InvalidArgument(
            "a topic must be 1..=128 bytes without control or reordering characters",
        ));
    }
    Ok(())
}

/// Refuse a receive from a lane that did not subscribe.
///
/// The same error as an unknown channel: a lane that may not read a channel must
/// not be able to tell it apart from one that does not exist, or the ids become
/// a membership oracle.
fn check_subscriber(kernel: &Kernel, lane: LaneId, channel: ChannelId) -> Result<()> {
    // The lane's liveness comes first: every other operation answers
    // `rpc/unknown-lane` for a lane that is gone, and a receive would otherwise
    // report the channel class for a lane that no longer exists (round 4, #1).
    let lane_record = kernel.lanes.get(&lane).ok_or(Error::UnknownLane(lane.0))?;
    if lane_record.closed {
        return Err(Error::UnknownLane(lane.0));
    }
    match kernel.channels.get(&channel) {
        Some(record) if record.subscribers.contains(&lane.0) => Ok(()),
        _ => Err(Error::UnknownChannel(channel.0)),
    }
}

/// Whether a wall grant has expired between two `wall_now_ms()` readings.
///
/// Fail-closed on a backwards clock step: `end_ms < start_ms` means the
/// clock moved backwards (NTP correction, VM snapshot/restore), and the
/// elapsed time is unknowable, so the grant is treated as expired rather
/// than as zero elapsed (R2-BUDGET-01 review finding 3). A forward step can
/// still refuse a call that was inside its grant; that is the safe
/// direction, the same as the pre-existing deadline behaviour (ADR-0022).
/// This stays on the gated `wall_now_ms()` path: no `Instant`, no ungated
/// clock read, so the default deterministic mode is unchanged.
/// A zero grant expires on any positive elapsed time: there is no silent
/// 1 ms floor (review finding 6). `Budget::check` forbids 0 at
/// mint/lane/restore, so 0 never arrives from a real budget.
fn wall_grant_exceeded(start_ms: u64, end_ms: u64, grant_ms: u64) -> bool {
    end_ms < start_ms || end_ms.saturating_sub(start_ms) > grant_ms
}

#[cfg(test)]
mod wall_grant_exceeded_tests {
    use super::*;

    /// The boundary is strict: exactly the grant is inside, one millisecond
    /// past it is expired.
    #[test]
    fn a_grant_expires_one_millisecond_past_the_ceiling() {
        assert!(!wall_grant_exceeded(1_000, 1_050, 50));
        assert!(wall_grant_exceeded(1_000, 1_051, 50));
        assert!(!wall_grant_exceeded(1_000, 1_000, 50));
    }

    /// A backwards clock step must fail closed: the elapsed time is
    /// unknowable, so the grant is expired rather than zero elapsed.
    #[test]
    fn a_backwards_clock_step_fails_closed() {
        assert!(wall_grant_exceeded(2_000, 1_500, 50));
        assert!(wall_grant_exceeded(2_000, 1_999, 50));
    }

    /// No silent 1 ms floor (review finding 6): a zero grant expires on
    /// any positive elapsed time. Zero never arrives from a real budget
    /// (`Budget::check` forbids it), but the helper is total and the
    /// contract is explicit.
    #[test]
    fn a_zero_grant_expires_on_any_elapsed_time() {
        assert!(!wall_grant_exceeded(0, 0, 0));
        assert!(wall_grant_exceeded(0, 1, 0));
        assert!(wall_grant_exceeded(0, 2, 0));
    }
}

/// Milliseconds since the Unix epoch, or 0 if the clock is before it.
fn wall_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// The budget dimension a refusal names, for the event that records it.
fn budget_dimension(error: &Error) -> &'static str {
    match error {
        Error::BudgetExceeded(dimension) => match &dimension[..] {
            "call" => "call",
            "byte" => "byte",
            "lane call" => "lane call",
            "lane byte" => "lane byte",
            "promises" => "promises",
            "jobs" => "jobs",
            "caps" => "caps",
            "lanes" => "lanes",
            "channels" => "channels",
            "subscriptions" => "subscriptions",
            "records" => "records",
            "tombstones" => "tombstones",
            "nodes" => "nodes",
            "keys" => "keys",
            "value" => "value",
            "wall" => "wall",
            "depth" => "depth",
            "array_len" => "array_len",
            "value_size" => "value_size",
            "caps per message" => "caps per message",
            "args" => "args",
            "channel queue" => "channel queue",
            _ => "other",
        },
        _ => "other",
    }
}

fn pad128(id: CapId) -> [u8; 16] {
    id.0
}

/// True when a capability's deadline has passed, or when it cannot be read in
/// this kernel's clock domain at all.
///
/// A deadline is an absolute number in the domain it was minted in. After a
/// `use_wall_clock` switch, comparing it with the other clock either extends a
/// lease by decades or truncates it to nothing; the virtual clock with
/// `set_latency(0)` does not advance at all, so a wall-clock deadline became
/// unbounded at dispatch even though export and restore refuse the same
/// mismatch (round 42, F4).
/// Whether a record can be exercised here, is permanently dead, or cannot be
/// judged in this clock domain.
///
/// A deadline minted under the other clock mode is not an expiry: the
/// capability may be live in the domain that minted it, and switching the mode
/// back revives it. Treating it as dead is how an introduction once rebound a
/// live child to another principal (round 4, F1) and, after that was fixed, how
/// it could leave one unbound for any peer (round 5, F1).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Liveness {
    Live,
    Dead,
    ForeignClock,
}

fn liveness(kernel: &Kernel, record: &CapRecord) -> Liveness {
    if record.revoked {
        return Liveness::Dead;
    }
    if record.expires_at.is_some() && record.wall_clock != kernel.wall_clock {
        return Liveness::ForeignClock;
    }
    if is_expired(kernel, record) {
        return Liveness::Dead;
    }
    Liveness::Live
}

fn is_expired(kernel: &Kernel, record: &CapRecord) -> bool {
    record.expires_at.is_some_and(|expires_at| {
        kernel.now_ms >= expires_at || record.wall_clock != kernel.wall_clock
    })
}

/// True when the durable grant budget is used up: every tombstone plus every
/// durable capability that is still live would exceed the set the kernel can
/// tombstone.
///
/// A revoked capability is excluded: its tombstone already exists, so it can
/// never add a second one. Counting it made a mint/revoke cycle grow the sum by
/// two per pair and let the set pass its ceiling (round 40, residual R-3).
///
/// A rotation tombstones an exported record whose capability stays live and
/// re-bound to the successor, so that pair counts twice. The over-count is
/// conservative (the ceiling arrives early, never late) and is recorded here
/// rather than special-cased: subtracting it would need a reverse index from a
/// tombstone to a still-live capability, which is the scan the counter exists
/// to avoid (R-12 round 12, F4).
///
/// `revoke` cannot refuse, so it bypasses this gate and can take the set past
/// it by the durable capabilities it kills. A deployment replaying a kill list
/// must treat a `tombstone_record` refusal as fatal and restore nothing it
/// could not replay (ADR-0010; R-12 round 15, L3).
fn durable_ceiling_reached(kernel: &Kernel) -> bool {
    kernel
        .revoked_records
        .len()
        .saturating_add(kernel.live_durable_caps)
        >= MAX_TOMBSTONES
}

/// The three already-restored / already-live / no-longer-outstanding checks
/// a restore runs before minting (rework 8, #3): a record already restored
/// here, a record whose copy is still live here, and a record this kernel
/// exported and consumed whose pin is gone (so the credential is no longer
/// outstanding) must all refuse, with the claim already spent.
///
/// One helper, called at all three re-validation points — the pre-claim
/// check, the post-claim block, and the final F3 block immediately before
/// `mint_restored` — so the sites cannot drift apart again. The final block
/// needs them because the
/// content-hash re-verification between the two blocks is itself a
/// provider callout: defence in depth today, since the provider checkout
/// in `module_identity` makes a nested restore of the same record fail
/// ("unknown provider") and every store callout (`claim`, `sync`,
/// `is_restored`) runs before the post-claim block, so no reachable
/// double-mint could be constructed — but a future callout after the
/// final block would reopen it, so these checks must stay at this last
/// point before minting. The messages match the pre-callout checks
/// verbatim.
fn check_restore_still_outstanding(kernel: &Kernel, record_id: &[u8; 32]) -> Result<()> {
    if kernel.restored_records.contains(record_id) {
        return Err(Error::persistence("the record was already restored"));
    }
    if kernel.record_index.get(record_id).is_some_and(|sharing| {
        sharing
            .iter()
            .any(|id| kernel.caps.get(id).is_some_and(|live| !live.revoked))
    }) {
        return Err(Error::persistence("the record is already live"));
    }
    // The `!restored_records` term used to sit here, but the early return
    // above makes it always true: an already-restored id never reaches
    // this arm (rework 10, L2).
    if kernel.consumed_records.contains(record_id) && !kernel.record_pins.contains_key(record_id) {
        return Err(Error::persistence(
            "the record this kernel exported is no longer outstanding",
        ));
    }
    Ok(())
}

/// Longest method label a queued-call event carries.
///
/// The trace needs the method to pin what a queued call asked for; a method
/// longer than this is represented by an escaped prefix plus a digest tail, so
/// two long names that share a prefix still differ.
pub const MAX_METHOD_EVENT_BYTES: usize = 64;

/// Largest method name a capability may grant, and therefore the largest one a
/// call may name. `receipts::valid_method` enforces the same bound at mint.
pub const MAX_GRANTED_METHOD_BYTES: usize = 1_024;

/// Most names one grant may carry: methods, topics, or tool names.
///
/// One ceiling for every name set a capability grants (RPC-07, BND-F5): the
/// wire carries at most 64 methods per descriptor
/// (`WireLimits::default().max_methods`) and the replay recorder refuses a
/// 65th (`replay::MAX_METHODS`), so a grant larger than this could never be
/// encoded or replayed — and a single minted cap could otherwise carry
/// ~1 GiB of method names. The introduction bound
/// (`intro::MAX_METHODS_PER_PROVIDER`) is the same number, so all three layers
/// agree by construction; a test pins the equality.
pub const MAX_METHODS_PER_GRANT: usize = 64;

/// Most arguments one call may carry.
///
/// The wire caps an envelope at 4 096 arguments, and the kernel holds an
/// in-process caller to the same bound: every check on the call path walks the
/// argument list, so an unbounded one makes a refusal cost its own length.
pub const MAX_ARGS_PER_CALL: usize = 4_096;

/// A log-safe, bounded label for a method name.
fn method_event_label(method: &str) -> String {
    // The fast path applies the receipt rule, not just "no control character":
    // `valid_text` also refuses line separators, bidi controls and zero-width
    // characters, and a method carrying one would be sealed into a receipt the
    // log then refuses to encode.
    if method.len() <= MAX_METHOD_EVENT_BYTES && crate::security::valid_text(method, method.len()) {
        return method.to_string();
    }
    let mut label: String = method
        .chars()
        .take(MAX_METHOD_EVENT_BYTES)
        .flat_map(char::escape_debug)
        .collect();
    let digest = blake3::hash(method.as_bytes());
    label.push('#');
    // 128 bits: a caller chooses the name, so a short tail would let two names
    // that share a prefix be confused for one another in a receipt or a trace.
    for byte in &digest.as_bytes()[..16] {
        label.push_str(&format!("{byte:02x}"));
    }
    label
}

/// The method name a receipt records.
///
/// A granted method is already representable (`check_method_names`), so it is
/// recorded exactly. A refused call can carry any caller-chosen name, including
/// one the receipt format cannot hold: that name is escaped and bounded like an
/// event label, so the refusal is still exportable and still distinguishes
/// names that share a prefix.
/// The code a receipt records for a refusal.
///
/// A provider's inner code when the receipt format can carry it, otherwise the
/// envelope class. Total by construction: [`crate::receipts::valid_method`]'s
/// sibling rule (`valid_code`) is the only gate, so a hostile provider string
/// cannot make the ring unexportable (R-13 round 14, F5).
///
/// The kernel's own `rpc/` namespace is reserved: a provider code there would
/// make a refusal look like a kernel decision, and a receipt has no origin bit.
/// Such a code is recorded as `rpc/provider` (R-13 round 16, F8).
fn receipt_refusal_code(error: &Error) -> String {
    match error {
        Error::Provider { code }
            if crate::receipts::valid_code(code) && !code.starts_with("rpc/") =>
        {
            code.clone()
        }
        Error::Provider { .. } => "rpc/provider".to_string(),
        other => other.code().to_string(),
    }
}

fn receipt_method(method: &str) -> String {
    if crate::receipts::valid_method(method) {
        return method.to_string();
    }
    let label = method_event_label(method);
    // The fallback must be total: an escaped label that still fails the receipt
    // rule would make the whole ring unexportable.
    if !crate::receipts::valid_method(&label) {
        return "<unrepresentable>".to_string();
    }
    if label.is_empty() {
        "<empty>".to_string()
    } else {
        label
    }
}

/// Refuse a granted method name the audit surfaces cannot represent.
///
/// A receipt stores the method in a `u16`-length field and must not carry a
/// control character, and the event label has the same rule. A name that breaks
/// either would be minted but never exportable, which turns one bad grant into
/// an audit log that cannot be written at all.
fn check_method_names(attrs: &CapAttrs) -> Result<()> {
    // The count is checked before any name is walked: a 100,000-name set is
    // refused on its length alone, and no grant larger than the wire and the
    // replay can carry is ever minted (RPC-07, BND-F5). The same ceiling
    // bounds every name set a grant carries, so a topic or tool list cannot
    // be the unbounded one instead.
    if attrs.methods.len() > MAX_METHODS_PER_GRANT {
        return Err(Error::InvalidArgument(
            "a capability grants too many methods (at most 64)",
        ));
    }
    if let Some(topics) = &attrs.topics {
        if topics.len() > MAX_METHODS_PER_GRANT {
            return Err(Error::InvalidArgument(
                "a capability grants too many topics (at most 64)",
            ));
        }
    }
    if let Some(policy) = &attrs.tool_policy {
        if policy.allowed.len() > MAX_METHODS_PER_GRANT {
            return Err(Error::InvalidArgument(
                "a capability grants too many tools (at most 64)",
            ));
        }
    }
    if attrs
        .methods
        .iter()
        .any(|method| !crate::receipts::valid_method(method))
    {
        return Err(Error::InvalidArgument(
            "a method name must be 1..=1024 bytes without control characters",
        ));
    }
    // A granted topic the channel cannot carry would mint a capability that can
    // never publish, and the name reaches an event: both are checked at the
    // grant, like a method name.
    if let Some(topics) = &attrs.topics {
        if topics.iter().any(|topic| !valid_topic(topic)) {
            return Err(Error::InvalidArgument(
                "a topic must be 1..=128 bytes without control or reordering characters",
            ));
        }
    }
    // A path scope reaches the same surfaces (an event, an error message, the
    // sealed record), and an empty scope is the one `from_json` refuses: a
    // capability that cannot be exported or restored is a mint that should have
    // failed (round 4, #6).
    if let Some(scope) = &attrs.path_scope {
        if !crate::security::valid_text(scope, MAX_PATH_SCOPE_BYTES) {
            return Err(Error::InvalidArgument(
                "a path scope must be 1..=1024 bytes without control or reordering characters",
            ));
        }
    }
    // A tool name is a method name on the other side of the policy.
    if let Some(policy) = &attrs.tool_policy {
        if policy
            .allowed
            .iter()
            .any(|name| !crate::receipts::valid_method(name))
        {
            return Err(Error::InvalidArgument(
                "a tool name must be 1..=1024 bytes without control characters",
            ));
        }
    }
    Ok(())
}

/// Longest path scope a capability may carry.
pub const MAX_PATH_SCOPE_BYTES: usize = 1_024;

/// Refuse a binding that names no real peer.
///
/// The all-zero fingerprint is the anonymous constant and the loopback
/// fingerprint is shared by every local process; a capability bound to either
/// would be usable by a peer that never proved anything.
fn check_binding(attrs: &CapAttrs) -> Result<()> {
    if let Some(bound) = attrs.bound_to {
        if !crate::identity::bindable(bound) {
            return Err(Error::Identity(
                "a capability cannot be bound to an anonymous or loopback identity",
            ));
        }
    }
    Ok(())
}

/// Every live descendant of `root` in the children index.
fn descendants_of(children: &BTreeMap<CapId, BTreeSet<CapId>>, root: CapId) -> Vec<CapId> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if let Some(descendants) = children.get(&id) {
            for child in descendants {
                if seen.insert(*child) {
                    stack.push(*child);
                }
            }
        }
    }
    seen.into_iter().collect()
}

/// Revoke `seeds`, every capability derived from them and every capability that
/// carries one of their record ids; tombstone each durable record.
///
/// One walk, shared by `revoke` and `tombstone_record`, so a kill switch cannot
/// reach a capability that a revocation would have reached.
fn revoke_subtree(kernel: &mut Kernel, seeds: impl IntoIterator<Item = CapId>) {
    let mut doomed = BTreeSet::new();
    let mut stack: Vec<CapId> = seeds.into_iter().collect();
    // A record id expands the walk to every capability restored from it, and
    // those capabilities' own descendants come with them: the expansion used to
    // be a single pass after the walk, so a child attenuated from a restored
    // copy survived (round 44, F-2).
    // The registry keeps record id -> capabilities (`record_index`), so the
    // walk expands by lookup instead of scanning every capability per reached
    // record id (round 45, F-1; round 47, F3).
    let mut record_ids: BTreeSet<[u8; 32]> = BTreeSet::new();
    // Every node this call newly revokes. A call that revokes nothing (the
    // repeated `Revoke` a replay makes) cannot create an orphan, so it must not
    // scan the pin table: that scan is O(pins) per call and made the skip in
    // the walk below pointless at the pin ceiling (R-12 round 7, F4).
    let mut newly_doomed = 0usize;
    while let Some(id) = stack.pop() {
        if !doomed.insert(id) {
            continue;
        }
        // A node already revoked had its whole subtree revoked with it: a new
        // child cannot appear under it (attenuation from a revoked capability
        // is refused, and a revoked durable record is tombstoned). The
        // `children` list is pruned only when a record drops, so descending
        // again made a repeated `Revoke` walk the same 16 000-node subtree
        // 84 000 times — quadratic replay (R-12 round 6, M1).
        if kernel.caps.get(&id).is_some_and(|record| record.revoked) {
            continue;
        }
        // Counted only here: a repeated revoke inserts the seed into `doomed`
        // and then skips it, and counting that visit kept the pin scan alive
        // (R-12 round 8).
        newly_doomed += 1;
        let record_id = kernel.caps.get(&id).map(|record| record.record_id);
        if let Some(record_id) = record_id {
            if record_ids.insert(record_id) {
                if let Some(sharing) = kernel.record_index.get(&record_id) {
                    stack.extend(sharing.iter().copied());
                }
            }
        }
        if let Some(descendants) = kernel.children.get(&id) {
            stack.extend(descendants.iter().copied());
        }
    }
    if newly_doomed == 0 {
        // Nothing changed: no pin can newly match, and every event for these
        // ids was emitted by the call that revoked them.
        return;
    }
    #[cfg(test)]
    kernel.pin_scans.set(kernel.pin_scans.get() + 1);
    // An exported record whose exporting capability was dropped before this
    // revocation has no live record to match, so the subtree walk cannot see
    // it. The pin carries its exporter and lineage, exactly as the rotation
    // selector uses them (round 40, R-07-2), and a dropped durable cap already
    // left the `live` term of `durable_ceiling_reached`, so this adds no
    // ceiling pressure (round 43, F1).
    // The root counts answer "can any pin match this revocation?" without
    // walking the table: a distinct revoke that names no pinned capability
    // must not scan every pin (R-12 round 13, F2).
    let orphans: Vec<[u8; 32]> = if doomed.iter().any(|id| kernel.pin_roots.contains_key(id)) {
        kernel
            .record_pins
            .iter()
            .filter(|(record_id, pin)| {
                #[cfg(test)]
                kernel.pin_visits.set(kernel.pin_visits.get() + 1);
                !kernel.revoked_records.contains(*record_id)
                    && (doomed.contains(&pin.cap)
                        || pin.lineage.iter().any(|ancestor| doomed.contains(ancestor)))
            })
            .map(|(record_id, _)| *record_id)
            .collect()
    } else {
        Vec::new()
    };
    for record_id in orphans {
        mark_tombstoned(kernel, record_id, true);
    }
    for id in doomed {
        let mut was_revoked = false;
        let record_id = match kernel.caps.get_mut(&id) {
            Some(record) => {
                was_revoked = record.revoked;
                record.revoked = true;
                if record.attrs.persistence == CapPersistence::Durable && !was_revoked {
                    kernel.live_durable_caps = kernel.live_durable_caps.saturating_sub(1);
                }
                // Only a durable record can ever be restored, so only its id
                // needs a tombstone; an ephemeral one would leak an entry per
                // mint/revoke cycle forever.
                if record.attrs.persistence == CapPersistence::Durable {
                    Some(record.record_id)
                } else {
                    None
                }
            }
            None => None,
        };
        if let Some(record_id) = record_id {
            let newly = kernel.revoked_records.insert(record_id);
            // Only the *first* tombstone of a record this kernel exported and
            // never restored releases an export pin. A repeated revoke, a
            // sibling revoke or a replayed tombstone must not release a pin
            // that belongs to another restorable record (round 37, A); the
            // object then stays alive until `drop_record` sees it unpinned.
            let pinned_here = kernel.consumed_records.contains(&record_id)
                && !kernel.restored_records.contains(&record_id);
            if newly && pinned_here {
                // The tombstone makes the record unrestorable, so the pin must
                // go with it, and the object is reclaimed when nothing else
                // names it (round 37, A; round 39, L-3 keeps the count).
                release_pin(kernel, record_id);
            }
        }
        // A second revoke of the same capability is authority-correct but is
        // not a second revocation: counting it let a retry loop over-report the
        // kill switch and flush the tape the incident review needs.
        if !was_revoked {
            kernel.push_event(Event::CapRevoked(id));
            kernel.metrics.revocations = kernel.metrics.revocations.saturating_add(1);
        }
    }
}

/// Release a record's export pin and, when no other pin and no live capability
/// names the object, let its provider reclaim it.
///
/// A restore calls this because the restored capability now holds the object; a
/// tombstone because the record can never be restored (round 38, F3).
/// Count a pin against its exporter and every ancestor in its lineage.
fn pin_root_add(kernel: &mut Kernel, pin: &RecordPin) {
    for id in std::iter::once(pin.cap).chain(pin.lineage.iter().copied()) {
        *kernel.pin_roots.entry(id).or_insert(0) += 1;
    }
}

/// Undo [`pin_root_add`].
fn pin_root_remove(kernel: &mut Kernel, pin: &RecordPin) {
    for id in std::iter::once(pin.cap).chain(pin.lineage.iter().copied()) {
        if let Some(count) = kernel.pin_roots.get_mut(&id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                kernel.pin_roots.remove(&id);
            }
        }
    }
}

/// Count a pin against every sealed ancestor in its ancestor list.
///
/// The mirror of [`pin_root_add`] for record ids (rework 5, #2): a
/// tombstone releases the pin it names, and this index is what finds the
/// descendant pins — exports from capabilities standing under the
/// tombstoned id — so they are released with it instead of holding their
/// provider objects until the kernel dies.
fn pin_ancestor_add(kernel: &mut Kernel, record_id: [u8; 32], pin: &RecordPin) {
    for ancestor in &pin.ancestor_record_ids {
        kernel
            .pin_ancestor_index
            .entry(*ancestor)
            .or_default()
            .insert(record_id);
    }
}

/// Undo [`pin_ancestor_add`].
fn pin_ancestor_remove(kernel: &mut Kernel, record_id: [u8; 32], pin: &RecordPin) {
    for ancestor in &pin.ancestor_record_ids {
        if let Some(ids) = kernel.pin_ancestor_index.get_mut(ancestor) {
            ids.remove(&record_id);
            if ids.is_empty() {
                kernel.pin_ancestor_index.remove(ancestor);
            }
        }
    }
}

/// Release a record's export pin and, when no other pin and no live capability
/// names the object, let its provider reclaim it.
///
/// A restore calls this because the restored capability now holds the object; a
/// tombstone because the record can never be restored (round 38, F3).
///
/// Returns the removed pin, so a caller that releases the pin because the
/// record can never be spent can also return the reservation it records
/// (R2-PERSIST-02). A restore ignores the return: the reservation stays,
/// because it now backs the restored grant.
fn release_pin(kernel: &mut Kernel, record_id: [u8; 32]) -> Option<RecordPin> {
    let pin = kernel.record_pins.remove(&record_id)?;
    pin_root_remove(kernel, &pin);
    pin_ancestor_remove(kernel, record_id, &pin);
    let (provider, object, cap) = (pin.provider, pin.object, pin.cap);
    let key = (provider, object);
    if let Some(count) = kernel.pin_counts.get_mut(&key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            kernel.pin_counts.remove(&key);
        }
    }
    if !kernel.pin_counts.contains_key(&key) && !kernel.object_records.contains_key(&key) {
        kernel.queue_provider_drop(provider, object, cap);
    }
    Some(pin)
}

/// Return the chain reservation a pin records: every meter in the pin's
/// reservation chain gets back what the export reserved on it
/// (R2-PERSIST-02). A meter whose capability was dropped since the export
/// is gone, and its budget died with it, so a missing meter is skipped, not
/// an error. Each pin's reservation is returned at most once: the pin is
/// removed from `record_pins` before this runs, so a second release finds
/// no pin and returns nothing.
fn release_reservation(kernel: &mut Kernel, pin: &RecordPin) {
    for id in &pin.reservation_chain {
        if let Some(meter) = kernel.meters.get_mut(id) {
            meter.release(pin.reserved_calls, pin.reserved_bytes);
        }
    }
}

/// Release a record's export pin and return the chain reservation it
/// implies (R2-PERSIST-02). Callers must already hold the witness: the
/// PIN's own sealed deadline has passed (the reaper, which judges
/// `pin_expired`, and the restore refusal below, which gates on it too —
/// rework 4, #1: the presented record's deadline is never the witness,
/// it is sealed by whichever key is accepted) AND the shared store
/// reports it was never restored elsewhere (rework 5, #3: the restore
/// refusal no longer asks the presented payload to digest to the pin's —
/// the store witness is keyed by record id, not by payload).
/// Expiry alone is not the witness — it proves the record can never be
/// spent in the future, not that it was never spent in the past, and
/// another kernel may have restored it before the deadline and still hold
/// its grant (review #1). With no witness, release the pin only
/// (`release_pin`) and keep the reservation. NOT for a restore either:
/// the restored grant is the continuation of that budget, so a restore
/// releases the pin only and the reservation stays. NOT for a tombstone
/// or a revocation: this kernel cannot know whether another kernel
/// already restored the record, and returning the reservation there would
/// hand out a second copy of a grant that is live elsewhere.
fn release_pin_and_reservation(kernel: &mut Kernel, record_id: [u8; 32]) {
    if let Some(pin) = release_pin(kernel, record_id) {
        release_reservation(kernel, &pin);
    }
}

/// Release an export pin on a refused restore of an expired record, gated
/// on the pin's own sealed deadline (R2-PERSIST-05 rework 4, #1).
///
/// The presented record's deadline is sealed by whichever key is
/// accepted, including the previous key during the rotation window —
/// exactly the key the pin witness exists to distrust — so it can never
/// be the witness for releasing the pin: a forged record with a past
/// deadline would release the pin (and, with a store witness, its
/// reservation) and then a widened same-id record would restore with no
/// witness at all. The release runs only when the pin's own sealed
/// deadline has passed (`pin_expired`), judged on the pin this kernel
/// recorded at export. The reservation returns when the shared store
/// witnesses that the record was never restored elsewhere (rework 5, #3):
/// once the pin's own deadline has passed the presented payload can no
/// longer restore, and the store witness is keyed by record id, not by
/// payload, so the presented payload's digest adds nothing — a forged
/// expired payload must not strand the reservation the genuine record
/// would have returned. A record this kernel never exported has no pin
/// here and this is a no-op.
fn release_expired_pin(
    kernel: &mut Kernel,
    record: &crate::persistence::CapabilityRecord,
    never_restored: bool,
) {
    let pin_expired_now = match kernel.record_pins.get(&record.record_id) {
        Some(pin) => pin_expired(kernel, pin),
        None => return,
    };
    if !pin_expired_now {
        return;
    }
    // (rework 5, #3) The reservation returns on the store witness alone:
    // once the pin's own deadline has passed, the presented payload can
    // no longer restore, and the store witness is keyed by record id, not
    // by payload — so the digest gate only let a forged payload destroy
    // the only handle to the reservation. This is the reaper's rule too
    // (`release_expired_pins` returns the reservation with no presented
    // payload at all).
    if never_restored {
        release_pin_and_reservation(kernel, record.record_id);
    } else {
        release_pin(kernel, record.record_id);
    }
}

/// True when a pin's record can never be restored again: its sealed deadline
/// has passed in this kernel's clock domain (R2-PERSIST-02). A pin whose
/// record never expires (`expires_at` is `None`) is never expired. A pin
/// whose deadline belongs to the other clock domain is NOT reaped here: a
/// clock-mode switch is reversible, and the deadline cannot be read in this
/// domain (ADR-0015's amendment) — the record is unrestorable while the
/// kernel stays in this domain, but the pin must survive a switch back, or
/// the restore afterwards would mint authority over a reclaimed object
/// (round 32, #3). The restore refusal below only fires in the matching
/// domain, so the lazy path and this predicate agree.
fn pin_expired(kernel: &Kernel, pin: &RecordPin) -> bool {
    pin.expires_at.is_some_and(|expires_at| {
        pin.wall_clock == kernel.wall_clock && kernel.now_ms >= expires_at
    })
}

/// True when the key that sealed this record's pin is still an accepted
/// verifier: the current key, or the previous key while its window is open
/// (R2-PERSIST-05 rework 2, F6; rework 3, #2). The comparison is on the
/// pin's Blake3 digests of the sealing keys — not key material — so a
/// rotate-back to the old key bytes, or a `set` of them, makes a stranded
/// pin restorable again exactly when a restore of the record would
/// succeed. Any recorded fingerprint may match: the export key, or a key
/// a later re-seal used.
fn pin_seal_key_accepted(kernel: &Kernel, pin: &RecordPin) -> bool {
    let fingerprint = |key: &[u8; 32]| *blake3::hash(key).as_bytes();
    kernel
        .record_key
        .is_some_and(|key| pin.seal_key_fingerprints.contains(&fingerprint(&key)))
        || kernel
            .previous_record_key
            .is_some_and(|key| pin.seal_key_fingerprints.contains(&fingerprint(&key)))
}

/// True when a pin's record could still restore on this kernel: the one
/// predicate the count and the drop share (R2-PERSIST-05 rework 3, #3/#4),
/// so the two surfaces can never disagree about a pin again. It requires
/// durable capabilities to be enabled, the sealing key to be accepted, a
/// bounded pin to be in this kernel's clock domain, the sealed deadline
/// not to have passed, and neither the record's own id nor any sealed
/// ancestor's id to be tombstoned. The domain clause is not redundant
/// with `pin_expired`: an expiry check cannot read a deadline in the
/// other domain, so `pin_expired` is false there by design, and the
/// clause is what excludes the pin. What it does NOT know is the shared
/// store: a record restored on another kernel keeps its pin until the
/// exporter reaps it — see `restorable_export_pin_count_with`
/// (residual R2).
fn pin_restorable(kernel: &Kernel, record_id: &[u8; 32], pin: &RecordPin) -> bool {
    kernel.allow_durable
        && pin_seal_key_accepted(kernel, pin)
        && (pin.expires_at.is_none() || pin.wall_clock == kernel.wall_clock)
        && !pin_expired(kernel, pin)
        && !kernel.revoked_records.contains(record_id)
        && !pin
            .ancestor_record_ids
            .iter()
            .any(|id| kernel.revoked_records.contains(id))
}

/// True when a pin's record can never restore again on any later state of
/// this kernel: its sealed deadline has passed, or its own id or a sealed
/// ancestor's id is tombstoned (rework 4, #4). This is the drop's silent
/// set: only a dead pin reports neither `cap.record-orphaned` nor
/// `cap.record-stranded`. A pin that is merely unrestorable right now —
/// durable capabilities disabled, or a bounded pin in the other clock
/// domain — is NOT dead: the pin is kept and the record becomes
/// restorable again when durable is re-enabled or the clock switches
/// back, so the drop reports `cap.record-orphaned` for it. A pin whose
/// sealing key is no longer accepted is stranded, unless it is dead.
/// The caller must have refreshed the clock first, so a wall-clock
/// deadline that passed since the last dispatch is seen here.
fn pin_dead(kernel: &Kernel, record_id: &[u8; 32], pin: &RecordPin) -> bool {
    pin_expired(kernel, pin)
        || kernel.revoked_records.contains(record_id)
        || pin
            .ancestor_record_ids
            .iter()
            .any(|id| kernel.revoked_records.contains(id))
}

/// Release every export pin whose sealed ancestor list names `record_id`,
/// keeping each pin's chain reservation (rework 5, #2).
///
/// A descendant pin is dead (`pin_dead`): its record can never restore
/// once a sealed ancestor is tombstoned, so keeping it would hold its
/// provider object until the kernel dies. The reservation stays — another
/// kernel may have restored the record before the tombstone and still hold
/// its grant — so this is `release_pin`, never
/// `release_pin_and_reservation`. Returns the released record ids, so the
/// caller can record what the tombstone reached: the ids are tombstoned
/// when the tombstone revoked a live chain, and recorded in
/// `ancestor_tombstoned_pins` when it is a replay (see `mark_tombstoned`).
fn release_descendant_pins(kernel: &mut Kernel, record_id: [u8; 32]) -> Vec<[u8; 32]> {
    let descendants: Vec<[u8; 32]> = kernel
        .pin_ancestor_index
        .get(&record_id)
        .map(|ids| ids.iter().copied().collect())
        .unwrap_or_default();
    for id in &descendants {
        release_pin(kernel, *id);
    }
    descendants
}

/// The tombstone ids one `tombstone_record` call would newly add
/// (rework 6, #3): the id itself, its descendant pins when the tombstone
/// revoked a live chain, and the revoke walk's own additions — one per
/// doomed durable capability, plus the orphan scan's pins and their
/// descendant pins. Ids already in the set are not counted: a replayed
/// id costs nothing.
///
/// The walk mirrors `revoke_subtree` exactly (same seed expansion, same
/// orphan predicate, same one-level descendant release) so the gate cannot
/// undercount: if the two ever disagree, the gate must be the one that
/// refuses, never the one that lets the set past the ceiling. Pins the
/// `mark_tombstoned` step already releases are skipped in the orphan scan
/// — the real scan runs after that release, so it never sees them — and
/// the scan is skipped entirely when no doomed id is a pin root, as the
/// real one is. A pin whose id the doomed loop will add is NOT skipped:
/// the loop runs after the scan, so the real scan still sees it.
fn tombstone_preview(kernel: &Kernel, record_id: [u8; 32], live: &[CapId]) -> usize {
    let mut new: BTreeSet<[u8; 32]> = BTreeSet::new();
    let already_tombstoned = |id: &[u8; 32]| kernel.revoked_records.contains(id);
    // The ids `mark_tombstoned` releases, so the orphan scan below can
    // tell them apart from the pins it will still see.
    let mut released_by_mark: BTreeSet<[u8; 32]> = BTreeSet::new();
    // `mark_tombstoned` inserts nothing when the id is already there.
    if !already_tombstoned(&record_id) {
        new.insert(record_id);
        released_by_mark.insert(record_id);
        if !live.is_empty() {
            if let Some(descendants) = kernel.pin_ancestor_index.get(&record_id) {
                for id in descendants {
                    if !already_tombstoned(id) {
                        new.insert(*id);
                        released_by_mark.insert(*id);
                    }
                }
            }
        }
    }
    if live.is_empty() {
        return new.len();
    }
    // The revoke walk, mirrored from `revoke_subtree`: the doomed closure
    // over the live seeds, expanded through the record index and the child
    // index, skipping already-revoked caps. A seed naming a dropped
    // restored copy still counts as newly doomed, as in the real walk.
    let mut doomed: BTreeSet<CapId> = BTreeSet::new();
    let mut stack: Vec<CapId> = live.to_vec();
    let mut record_ids: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut newly_doomed = 0usize;
    while let Some(id) = stack.pop() {
        if !doomed.insert(id) {
            continue;
        }
        if kernel.caps.get(&id).is_some_and(|record| record.revoked) {
            continue;
        }
        newly_doomed += 1;
        let cap_record_id = kernel.caps.get(&id).map(|record| record.record_id);
        if let Some(cap_record_id) = cap_record_id {
            if record_ids.insert(cap_record_id) {
                if let Some(sharing) = kernel.record_index.get(&cap_record_id) {
                    stack.extend(sharing.iter().copied());
                }
            }
        }
        if let Some(descendants) = kernel.children.get(&id) {
            stack.extend(descendants.iter().copied());
        }
    }
    // The doomed loop inserts one tombstone per doomed durable capability.
    for id in &doomed {
        if let Some(record) = kernel.caps.get(id) {
            if record.attrs.persistence == CapPersistence::Durable
                && !already_tombstoned(&record.record_id)
            {
                new.insert(record.record_id);
            }
        }
    }
    // The orphan scan, as in `revoke_subtree`: pins whose exporter or
    // lineage is doomed, each tombstoned with its own descendant pins.
    // (rework 7, F4) This branch is effectively unreachable from
    // `tombstone_record`: a genuine export pin always names the
    // tombstoned id in its cumulative ancestor list, so
    // `mark_tombstoned` releases it — and tombstones its descendants —
    // before the real scan runs. The branch stays as the mirror of
    // `revoke_subtree`, where a live chain can doom a pin without
    // tombstoning its id first.
    if newly_doomed > 0 && doomed.iter().any(|id| kernel.pin_roots.contains_key(id)) {
        for (pin_record_id, pin) in kernel.record_pins.iter() {
            if already_tombstoned(pin_record_id) || released_by_mark.contains(pin_record_id) {
                continue;
            }
            if doomed.contains(&pin.cap)
                || pin.lineage.iter().any(|ancestor| doomed.contains(ancestor))
            {
                new.insert(*pin_record_id);
                if let Some(descendants) = kernel.pin_ancestor_index.get(pin_record_id) {
                    for id in descendants {
                        if !already_tombstoned(id) {
                            new.insert(*id);
                        }
                    }
                }
            }
        }
    }
    new.len()
}

/// Insert a tombstone and release its pin; `false` when it was already
/// tombstoned.
///
/// `tombstone_descendants` decides what happens to the record ids whose
/// pins the tombstone releases (rework 5, #2): when the tombstone revoked
/// a live chain — `tombstone_record` with a live cap, or the orphan scan
/// inside `revoke_subtree` — the descendant ids are tombstoned with their
/// pins, as the old scan tombstoned them through the pin lineage; when it
/// is a replay — no live cap names the id — the descendant ids survive
/// and only `ancestor_tombstoned_pins` records why their pins are gone, so
/// a later restore or re-seal still answers `rpc/revoked` (rework 5, #7).
/// `reintroduce_to` passes `false` for the same reason — its records are
/// retired by rotation, not revoked — so a rotation's released descendant
/// pins are recorded here too (rework 6, #7).
fn mark_tombstoned(kernel: &mut Kernel, record_id: [u8; 32], tombstone_descendants: bool) -> bool {
    let newly = kernel.revoked_records.insert(record_id);
    if newly {
        release_pin(kernel, record_id);
        // (rework 5, #2) The tombstone kills the descendant pins too. The
        // release runs before `revoke_subtree`'s orphan scan can see the
        // pins, so the scan can no longer tombstone their record ids
        // through the pin lineage — the ids are tombstoned here directly
        // when the tombstone revoked a live chain (caught by
        // `a_tombstone_reaches_a_record_exported_through_a_dropped_restored_copy`
        // in the rework-5 native-all gate). On a replay tombstone the
        // descendant id survives — `reseal_refuses_a_forged_payload_for_a_pinned_id`
        // part (c) pins that — and only the receipt records the release.
        // The reservation stays either way: another kernel may have
        // restored the record.
        for released in release_descendant_pins(kernel, record_id) {
            if tombstone_descendants {
                kernel.revoked_records.insert(released);
            } else {
                kernel.ancestor_tombstoned_pins.insert(released);
            }
        }
    }
    newly
}

/// Fingerprint of an argument list: shape and content, no secret bytes.
///
/// An idempotency key must not answer a *different* request, so the cache
/// compares this before returning the stored promise. A secret contributes its
/// marker and size only: hashing its content would be an oracle.
fn fingerprint_with_payload(args: &[Arg], payload_bytes: u64, body: Option<&[u8]>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"active-rpc/idempotency-payload/v1\0");
    hasher.update(&args_fingerprint(args));
    hasher.update(&payload_bytes.to_le_bytes());
    // A body is fingerprinted by content. The size is all a caller that passes
    // only a length can offer, and the two forms are domain-separated so a
    // size-only key can never match a content key for the same length.
    match body {
        Some(bytes) => {
            hasher.update(b"body");
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
        None => {
            hasher.update(b"size");
        }
    }
    *hasher.finalize().as_bytes()
}

fn args_fingerprint(args: &[Arg]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(args.len() as u64).to_le_bytes());
    let mut stack: Vec<&Value> = Vec::new();
    for arg in args {
        match arg {
            Arg::Value(value) => {
                hasher.update(b"v");
                stack.push(value);
                while let Some(value) = stack.pop() {
                    match value {
                        Value::Null => {
                            hasher.update(b"\0");
                        }
                        Value::Bool(flag) => {
                            hasher.update(b"b");
                            hasher.update(&[u8::from(*flag)]);
                        }
                        Value::Int(number) => {
                            hasher.update(b"i");
                            hasher.update(&number.to_le_bytes());
                        }
                        Value::Float(number) => {
                            hasher.update(b"f");
                            hasher.update(&number.to_bits().to_le_bytes());
                        }
                        Value::Text(text) => {
                            hasher.update(b"t");
                            hasher.update(&(text.len() as u64).to_le_bytes());
                            hasher.update(text.as_bytes());
                        }
                        Value::Path(path) => {
                            hasher.update(b"p");
                            hasher.update(&(path.len() as u64).to_le_bytes());
                            hasher.update(path.as_bytes());
                        }
                        Value::Module(bytes) => {
                            hasher.update(b"m");
                            hasher.update(&(bytes.len() as u64).to_le_bytes());
                            hasher.update(bytes);
                        }
                        Value::Secret => {
                            hasher.update(b"s");
                        }
                        Value::List(items) => {
                            hasher.update(b"l");
                            hasher.update(&(items.len() as u64).to_le_bytes());
                            stack.extend(items.iter().rev());
                        }
                        Value::Map(entries) => {
                            hasher.update(b"o");
                            hasher.update(&(entries.len() as u64).to_le_bytes());
                            for (key, _) in entries.iter().rev() {
                                hasher.update(&(key.len() as u64).to_le_bytes());
                                hasher.update(key.as_bytes());
                            }
                            stack.extend(entries.values().rev());
                        }
                    }
                }
            }
            Arg::Promise(id) => {
                hasher.update(b"q");
                hasher.update(&id.0.to_le_bytes());
            }
            Arg::Cap(id) => {
                hasher.update(b"c");
                hasher.update(&id.0);
            }
        }
    }
    *hasher.finalize().as_bytes()
}

/// Key of the idempotency cache: capability, lane, method and caller key.
type IdempotencyKey = (CapId, LaneId, String, String);

/// One cached idempotency claim: the promise, the request fingerprint, and the
/// fingerprint of the peer that claimed the key (so a replay from another peer
/// is refused at the hit rather than at dispatch).
type IdempotencyEntry = (PromiseId, [u8; 32], bool, Option<[u8; 32]>);

/// Whether the promise an idempotency claim names can still answer a replay.
///
/// Pending or resolved promises replay as before. A rejected promise replays
/// only when the provider withheld its reply — the write landed, so the key
/// must keep returning that outcome instead of running the mutating provider
/// a second time (round 33, F2). Every other terminal state (an ordinary
/// rejection, a cancellation) and a promise that is gone altogether make the
/// claim dead: replaying its key is a fresh call, and the claim is reclaimable
/// at the ceiling (RPC-06). The hit path and the reclaimer share this one
/// predicate so the two can never disagree about which claims are live.
fn idempotency_claim_reusable(kernel: &Kernel, id: PromiseId) -> bool {
    kernel
        .promises
        .get(&id)
        .map(|record| match &record.state {
            PromiseState::Pending | PromiseState::Resolved(_) => true,
            // A withheld reply means the write landed, so replaying
            // the key returns the same outcome instead of running
            // the mutating provider a second time (round 33, F2).
            PromiseState::Rejected(error) => {
                error.provider_code() == Some("provider/reply-withheld")
            }
            _ => false,
        })
        .unwrap_or(false)
}

/// Drop every idempotency claim whose promise can no longer answer a replay.
///
/// Only called when a new key arrives at the ceiling (RPC-06): live claims
/// are never evicted, so a full table of live claims refuses the new key —
/// but dead claims are not live claims, and without this a kernel that had
/// served 1,024 failed or cancelled idempotent calls would refuse every
/// further idempotent call for the rest of its life. The scan is bounded by
/// `MAX_IDEMPOTENCY` (1,024 entries) and runs only at the ceiling, so it
/// costs nothing on the ordinary path.
fn reclaim_dead_idempotency_claims(kernel: &mut Kernel) {
    let dead: Vec<IdempotencyKey> = kernel
        .idempotency
        .iter()
        .filter(|(_, entry)| !idempotency_claim_reusable(kernel, entry.0))
        .map(|(key, _)| key.clone())
        .collect();
    for key in dead {
        kernel.idempotency.remove(&key);
    }
}

/// True when a provider's value nests deeper than the wire accepts.
///
/// The decoder caps nesting at 64; a provider can build anything. Settlement
/// hashes and walks the value, so an unbounded one overflows the stack and
/// aborts the process (a panic cannot be caught).
/// Refuse a value whose shape exceeds the grant it is moved under.
///
/// The same three ceilings apply wherever a value crosses the boundary: before
/// a provider runs (`call`), after a promise resolves (dispatch), on the
/// response a provider produced (egress), and on lane traffic (`send`,
/// `publish`). One helper keeps the four sites from drifting.
/// The meter that bounds a capability in a call chain, when it still has one.
///
/// Every live capability has a meter: mint, attenuation and restore insert it,
/// and `drop_record` removes the record and the meter together. A capability
/// with no record was dropped, which a provider may do during its own call (the
/// handle it holds is the last reference); its grant is gone with it and the
/// rest of the chain still bounds the call, so `None` means "charge the rest".
/// A capability that still has a record but no meter is a broken invariant, and
/// skipping its charge would hand it an unbounded grant, so that fails closed.
/// Mark a lane byte-exhausted: its remaining grant cannot hold a response,
/// so no further provider run may be admitted on it.
///
/// Set on every `BudgetExceeded` failure of an egress charge (R2-R08B-09
/// review rework 2, F2). Sticky by design: lane budgets only narrow, so
/// the flag never needs clearing.
fn mark_lane_byte_exhausted(kernel: &mut Kernel, lane: LaneId) {
    if let Some(record) = kernel.lanes.get_mut(&lane) {
        record.byte_exhausted = true;
    }
}

fn meter_for(kernel: &Kernel, id: CapId) -> Result<Option<&BudgetMeter>> {
    match kernel.meters.get(&id) {
        Some(meter) => Ok(Some(meter)),
        None if kernel.caps.contains_key(&id) => {
            Err(Error::Persistence("the capability has no meter"))
        }
        None => Ok(None),
    }
}

fn meter_mut_for(kernel: &mut Kernel, id: CapId) -> Result<Option<&mut BudgetMeter>> {
    if !kernel.meters.contains_key(&id) {
        return if kernel.caps.contains_key(&id) {
            Err(Error::Persistence("the capability has no meter"))
        } else {
            Ok(None)
        };
    }
    Ok(kernel.meters.get_mut(&id))
}

fn shape_refusal(value: &Value, budget: &Budget) -> Option<Error> {
    // The bounded walk stops at the first violation, so a hostile in-process
    // value is refused without materialising its whole shape.
    if let Some(dimension) = value.shape_exceeded(budget) {
        return Some(Error::BudgetExceeded(dimension));
    }
    let shape = value.shape();
    if shape.depth > budget.max_depth {
        return Some(Error::BudgetExceeded("depth"));
    }
    if shape.widest > budget.max_array_len {
        return Some(Error::BudgetExceeded("array_len"));
    }
    if shape.size > budget.max_value_size {
        return Some(Error::BudgetExceeded("value_size"));
    }
    None
}

pub(crate) fn value_too_deep(value: &Value, limit: usize) -> bool {
    // A bounded depth probe: `shape_exceeded` stops at the first violation
    // instead of pushing every child of a wide value first (round 8, #3). The
    // other ceilings are disabled by construction: this asks about depth alone.
    let budget = crate::budget::Budget {
        max_depth: limit as u64,
        max_array_len: u64::MAX,
        max_value_size: u64::MAX,
        ..crate::budget::Budget::default()
    };
    value.shape_exceeded(&budget).is_some()
}

/// Advance the wall clock before an authority check.
///
/// The stored clock moves on a dispatch. A kernel that only publishes, sends,
/// attenuates or introduces would otherwise compare a deadline against a stale
/// `now_ms`, so a time-bounded capability would never expire on those paths. The
/// virtual clock is left alone: it advances by a round trip per dispatch, which
/// is what makes replays deterministic.
fn refresh_clock(kernel: &mut Kernel) {
    if kernel.wall_clock {
        kernel.now_ms = kernel.now_ms.max(wall_now_ms());
    }
}

/// Advance `next_serial` past any serial whose record id was tombstoned,
/// and return the first usable serial (RPC-02).
///
/// A fixed secret restarts serials at 0, so after a restart + kill-list
/// replay the next mint would re-derive a tombstoned record id and hand
/// out a live capability for a revoked credential. Skipping keeps the
/// invariant "a tombstoned record id is dead forever" true across
/// restarts, whatever order the replay and the mint happen in. The loop
/// is bounded by the tombstone set itself (at most `MAX_TOMBSTONES`
/// entries can force a skip, plus one usable serial), and each step is
/// one keyed hash + one set lookup; the common case — no tombstone for
/// this serial — takes exactly one step. The caller still consumes the
/// returned serial (`next_serial += 1`); this function only moves the
/// cursor to usable ground first. `parent` must be the same parent the
/// caller derives the record id with, or the check answers for a
/// different id.
fn skip_tombstoned_serials(kernel: &mut Kernel, parent: Option<&CapId>) -> u64 {
    loop {
        let serial = kernel.next_serial;
        let record_id = CapId::derive_record(&kernel.secret, serial, parent);
        if !kernel.revoked_records.contains(&record_id) {
            return serial;
        }
        kernel.next_serial = kernel.next_serial.saturating_add(1);
    }
}

fn cap_token(id: CapId) -> crate::cap::CapToken {
    crate::cap::CapToken(u128::from_be_bytes(pad128(id)))
}

/// The caller identity dispatch records on a call.
///
/// A verified peer fingerprint becomes a domain-separated hash (stable across
/// capability re-mint and attenuation). A local/in-process call keeps the
/// reserved local marker. A peer call with no verified identity has no stable
/// actor; a provider that needs one refuses the mutation.
fn derived_call_actor(
    peer: Option<&PeerIdentity>,
    from_peer: bool,
    cap: CapId,
) -> crate::value::CallActor {
    // Only a certificate chain the transport verified may name an actor.
    // `presented_fingerprint` also admits an unverified certificate claim,
    // which any caller can mint from public bytes; using it here would let a
    // peer choose its own stable actor, idempotency scope, and receipt
    // attribution. Loopback is policy-admitted but unverified, so it has no
    // stable actor either; a local/in-process call uses the marker below.
    let fingerprint = peer
        .filter(|identity| identity.is_verified())
        .map(|identity| identity.fingerprint());
    let stable = match fingerprint {
        Some(fingerprint) => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(crate::value::ACTOR_HASH_DOMAIN);
            hasher.update(&fingerprint);
            Some(hasher.finalize().to_hex().to_string())
        }
        None if from_peer => None,
        None => Some(crate::value::LOCAL_ACTOR.to_string()),
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(crate::value::CORRELATION_HASH_DOMAIN);
    hasher.update(&cap.0);
    let correlation = hasher.finalize().to_hex().to_string();
    crate::value::CallActor {
        stable,
        correlation,
    }
}

/// Correlation token for a durable record id.
///
/// A revoked record is reported with the same `rpc/revoked` code as a revoked
/// capability; the token correlates to the record, never to a live capability.
fn record_token(record_id: &[u8; 32]) -> crate::cap::CapToken {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&record_id[..16]);
    crate::cap::CapToken(u128::from_be_bytes(bytes))
}

/// A handle to a pending or settled result.
pub struct PromiseHandle {
    agent: Agent,
    id: PromiseId,
}

impl Clone for PromiseHandle {
    fn clone(&self) -> Self {
        self.agent.retain_promise(self.id);
        Self {
            agent: self.agent.clone(),
            id: self.id,
        }
    }
}

impl Drop for PromiseHandle {
    fn drop(&mut self) {
        self.agent.release_promise(self.id);
    }
}

impl PromiseHandle {
    /// Promise id.
    pub fn id(&self) -> PromiseId {
        self.id
    }

    /// The owning agent.
    pub fn agent(&self) -> &Agent {
        &self.agent
    }

    /// Await the value, running the kernel as needed.
    pub fn value(&self) -> Result<Value> {
        self.agent.await_promise(self)
    }

    /// The settled value without running the kernel.
    ///
    /// A promise that is still pending is `rpc/invalid-argument`: it may still
    /// settle, so it is not `rpc/unresolvable-promise` (which means "can never
    /// settle").
    pub fn peek(&self) -> Result<Value> {
        let kernel = self.agent.cell.borrow();
        let record = kernel
            .promises
            .get(&self.id)
            .ok_or(Error::UnknownPromise(self.id.0))?;
        if record.state == PromiseState::Pending {
            return Err(Error::InvalidArgument("the promise is still pending"));
        }
        record.value()
    }

    /// Whether the promise has settled.
    pub fn is_settled(&self) -> bool {
        self.agent
            .cell
            .borrow()
            .promises
            .get(&self.id)
            .map(|record| record.state.is_settled())
            .unwrap_or(false)
    }
}

impl std::fmt::Debug for PromiseHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromiseHandle")
            .field("id", &self.id)
            .field("settled", &self.is_settled())
            .finish()
    }
}

/// Tool policy helper re-exported for callers building attenuated tools.
pub fn tool_policy_for(methods: &[&str]) -> ToolPolicy {
    ToolPolicy::allow(methods)
}

/// Promise state accessor for tests and diagnostics.
///
/// It takes the handle, not a bare id: ids are a per-kernel counter from zero,
/// so an id-taking accessor is a read of any promise's state by a guessable
/// number, which is the isolation the ownership rules exist to provide (R-11
/// round 11, #9).
pub fn promise_state(promise: &PromiseHandle) -> Option<PromiseState> {
    promise
        .agent()
        .cell
        .borrow()
        .promises
        .get(&promise.id())
        .map(|record| record.state.clone())
}

/// The first path in `value` (at any depth) that is outside `scope`.
fn path_outside_scope(value: &Value, scope: &str) -> Option<String> {
    // Iterative, for the same reason `shape` and `is_tainted` are: a value can
    // be nested deeper than the Rust stack, and this walk runs on the way in to
    // every scoped call, so a recursion here is an abort a caller can choose
    // (round 6, #3).
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Value::Path(path) => {
                if !crate::cap::is_path_prefix(scope, path) {
                    return Some(path.clone());
                }
            }
            Value::List(items) => stack.extend(items.iter().rev()),
            Value::Map(map) => stack.extend(map.values().rev()),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod fail_closed_tests {
    use super::*;

    struct Ping;

    impl Provider for Ping {
        fn name(&self) -> &'static str {
            "ping"
        }

        fn methods(&self) -> Vec<String> {
            vec!["ping".to_string()]
        }

        fn mutating(&self, _method: &str) -> bool {
            false
        }

        fn invoke(&mut self, _object: u64, _call: &Call) -> Result<Response> {
            Ok(Response::Value(Value::Int(1)))
        }
    }

    /// A capability in a chain without a meter has failed a kernel invariant.
    /// Charging nothing for it would hand it an unbounded grant, so the call is
    /// refused instead.
    #[test]
    fn a_capability_without_a_meter_fails_closed() {
        let agent = Agent::with_secret([0x5a; 32]);
        let provider = agent.register(Box::new(Ping)).expect("register provider");
        let cap = agent
            .mint(provider, 0, CapAttrs::new(&["ping"]))
            .expect("mint");
        let lane = agent
            .create_lane("no-meter", Budget::default())
            .expect("lane");
        agent.cell.borrow_mut().meters.remove(&cap.id());
        let error = agent
            .call(lane, &cap, "ping", Vec::new())
            .expect_err("a capability with no meter must not call unmetered");
        assert_eq!(error.code(), "rpc/persistence");
        assert_eq!(
            error.to_string(),
            "durable capability refused: the capability has no meter"
        );
    }

    /// RPC-41 guard: the attach is for tool providers only. A plain provider
    /// (no `tool_policy` override, so the trait default `None`) mints exactly
    /// as before -- no policy appears on the capability.
    #[test]
    fn a_plain_provider_mint_carries_no_tool_policy() {
        let agent = Agent::with_secret([0x5a; 32]);
        let provider = agent.register(Box::new(Ping)).expect("register provider");
        let cap = agent
            .mint(provider, 0, CapAttrs::new(&["ping"]))
            .expect("mint");
        let attrs = agent.cap_attrs(&cap).expect("minted cap attrs");
        assert!(
            attrs.tool_policy.is_none(),
            "a plain provider must not gain a policy at mint"
        );
    }

    /// The publish path charges the same chain; a meter-less capability in it
    /// must refuse the publish rather than send it unmetered.
    #[test]
    fn a_publish_from_a_capability_without_a_meter_fails_closed() {
        let agent = Agent::with_secret([0x5b; 32]);
        let provider = agent.register(Box::new(Ping)).expect("register provider");
        let attrs = CapAttrs::new(&["ping", "publish"]).restrict_topics(&["t"]);
        let cap = agent.mint(provider, 0, attrs).expect("mint");
        let lane = agent
            .create_lane("no-meter-publish", Budget::default())
            .expect("lane");
        let channel = agent
            .create_channel("c", crate::channel::Direction::Both)
            .expect("channel");
        agent.cell.borrow_mut().meters.remove(&cap.id());
        let error = agent
            .publish(lane, channel, &cap, "t", Value::Int(1))
            .expect_err("a publish through a capability with no meter must fail");
        assert!(
            error.to_string().ends_with("has no meter"),
            "unexpected refusal: {error}"
        );
    }

    /// An export hands out what the whole chain still has. An ancestor whose
    /// meter is gone must fail the export rather than be skipped, or the record
    /// would carry more authority than that ancestor allows (round 4, F3).
    #[test]
    fn an_export_with_a_meterless_ancestor_is_refused() {
        let agent = Agent::with_secret([0x5c; 32]);
        agent.set_durable_capabilities(true);
        agent.set_record_seal_key([0x92; 32]);
        let provider = agent.register(Box::new(Ping)).expect("register provider");
        let owner = crate::identity::IdentityPolicy::default()
            .admit(
                Some(&crate::identity::PeerIdentity::from_verified_certificate(
                    b"meter-owner",
                )),
                true,
            )
            .expect("admit");
        let parent = agent
            .mint_bound(&owner, provider, 0, CapAttrs::new(&["ping"]).durable())
            .expect("parent");
        let child = agent
            .attenuate(&parent, CapAttrs::new(&["ping"]).durable())
            .expect("child");
        agent.cell.borrow_mut().meters.remove(&parent.id());
        let error = agent
            .export_capability(&child)
            .expect_err("an export must not skip a meterless ancestor");
        assert!(
            error.to_string().ends_with("has no meter"),
            "unexpected refusal: {error}"
        );
    }
}

#[cfg(test)]
mod pin_scan_tests {
    use super::*;

    struct Echo;

    impl Provider for Echo {
        fn name(&self) -> &'static str {
            "echo"
        }
        fn methods(&self) -> Vec<String> {
            vec!["echo".to_string()]
        }
        fn mutating(&self, _method: &str) -> bool {
            false
        }
        fn invoke(&mut self, _object: u64, _call: &Call) -> Result<Response> {
            Ok(Response::Value(Value::Int(1)))
        }
    }

    /// A repeated revoke must return before the export-pin orphan scan: the
    /// round-6 timing test had no pins and the round-8 report showed the
    /// counter's first fix was dead, so this asserts the scan count directly
    /// (R-12 round 10).
    #[test]
    fn a_repeated_revoke_does_not_scan_the_pin_table() {
        let agent = Agent::new();
        let provider = agent.register(Box::new(Echo)).expect("register provider");
        let root = agent
            .mint(provider, 0, CapAttrs::new(&["echo"]))
            .expect("root");
        let _child = agent
            .attenuate(&root, CapAttrs::new(&["echo"]))
            .expect("child");
        agent.revoke(&root).expect("the first revoke scans once");
        let before = agent.cell.borrow().pin_scans.get();
        assert!(before >= 1, "the first revoke must run the scan");
        for _ in 0..10 {
            let _ = agent.revoke(&root);
        }
        let after = agent.cell.borrow().pin_scans.get();
        assert_eq!(
            after, before,
            "a repeated revoke of an already-revoked capability scanned the pin table"
        );
    }

    /// Recompute the root counts from the pins and compare.
    fn assert_pin_roots_match(agent: &Agent) {
        let kernel = agent.cell.borrow();
        let mut expected: BTreeMap<CapId, usize> = BTreeMap::new();
        for pin in kernel.record_pins.values() {
            for id in std::iter::once(pin.cap).chain(pin.lineage.iter().copied()) {
                *expected.entry(id).or_insert(0) += 1;
            }
        }
        assert_eq!(
            expected, kernel.pin_roots,
            "the root counts drifted from the pin table"
        );
        if kernel.record_pins.is_empty() {
            assert!(
                kernel.pin_roots.is_empty(),
                "a released pin must remove its root counts"
            );
        }
    }

    /// The same early return must hold while the pin table is non-empty: a
    /// surviving export table is what makes the scan costly, and a future
    /// `record_pins.is_empty()` shortcut or a scan moved above the
    /// `newly_doomed == 0` return would pass the empty-table test above while
    /// scanning every pin here (R-12 round 12, F1).
    #[test]
    fn a_repeated_revoke_does_not_scan_a_foreign_pin_table() {
        let agent = Agent::new();
        agent.set_durable_capabilities(true);
        agent.set_record_seal_key([0x66; 32]);
        let provider = agent.register(Box::new(Echo)).expect("register provider");
        let victim = agent
            .mint(provider, 0, CapAttrs::new(&["echo"]))
            .expect("victim root");
        let mut pinned_attrs = CapAttrs::new(&["echo"]);
        pinned_attrs.persistence = CapPersistence::Durable;
        let owner = crate::identity::IdentityPolicy::default()
            .admit(
                Some(&crate::identity::PeerIdentity::from_verified_certificate(
                    b"pins",
                )),
                false,
            )
            .expect("admitted");
        let pinned_root = agent
            .mint_bound(&owner, provider, 1, pinned_attrs)
            .expect("pinned root");
        let mut children = Vec::new();
        for _ in 0..64 {
            let mut attrs = CapAttrs::new(&["echo"]);
            attrs.persistence = CapPersistence::Durable;
            attrs.budget.max_calls = 1;
            attrs.budget.max_bytes = 1;
            let child = agent.attenuate(&pinned_root, attrs).expect("durable child");
            agent.export_capability(&child).expect("export");
            children.push(child);
        }
        // Dropping the handles leaves the export pins in place: the pin, not
        // the handle, keeps the record restorable.
        drop(children);
        assert_eq!(
            agent.export_pin_count(),
            64,
            "the export table must survive the dropped handles"
        );
        agent.revoke(&victim).expect("the first revoke scans once");
        let before = agent.cell.borrow().pin_scans.get();
        assert!(before >= 1, "the first revoke must run the scan");
        assert_eq!(
            agent.export_pin_count(),
            64,
            "an unrelated revoke must not release a foreign pin"
        );
        for _ in 0..200 {
            let _ = agent.revoke(&victim);
        }
        let after = agent.cell.borrow().pin_scans.get();
        assert_eq!(
            after, before,
            "a repeated revoke scanned a non-empty pin table"
        );
        assert_eq!(
            agent.export_pin_count(),
            64,
            "the repeats must not disturb the pins"
        );
    }

    /// A *distinct* revoke must not visit a pin table it cannot match: the
    /// root counts are maintained at export and release, so the scan is
    /// skipped unless a doomed id names a pin (R-12 round 13, F2).
    #[test]
    fn a_distinct_revoke_does_not_visit_a_foreign_pin_table() {
        let agent = Agent::new();
        agent.set_durable_capabilities(true);
        agent.set_record_seal_key([0x67; 32]);
        let provider = agent.register(Box::new(Echo)).expect("register provider");
        let victim = agent
            .mint(provider, 0, CapAttrs::new(&["echo"]))
            .expect("victim root");
        let mut pinned_attrs = CapAttrs::new(&["echo"]);
        pinned_attrs.persistence = CapPersistence::Durable;
        let owner = crate::identity::IdentityPolicy::default()
            .admit(
                Some(&crate::identity::PeerIdentity::from_verified_certificate(
                    b"pins",
                )),
                false,
            )
            .expect("admitted");
        let pinned_root = agent
            .mint_bound(&owner, provider, 1, pinned_attrs)
            .expect("pinned root");
        let mut pinned_children = Vec::new();
        for _ in 0..32 {
            let mut attrs = CapAttrs::new(&["echo"]);
            attrs.persistence = CapPersistence::Durable;
            attrs.budget.max_calls = 1;
            attrs.budget.max_bytes = 1;
            let child = agent.attenuate(&pinned_root, attrs).expect("durable child");
            agent.export_capability(&child).expect("export");
            pinned_children.push(child);
        }
        drop(pinned_children);
        assert_eq!(agent.export_pin_count(), 32, "32 pins are live");

        let victims: Vec<_> = (0..32)
            .map(|_| {
                agent
                    .attenuate(&victim, CapAttrs::new(&["echo"]))
                    .expect("victim leaf")
            })
            .collect();
        let visits = agent.cell.borrow().pin_visits.get();
        for child in &victims {
            agent.revoke(child).expect("distinct revoke");
        }
        assert_eq!(
            agent.cell.borrow().pin_visits.get(),
            visits,
            "a distinct revoke visited a pin table it cannot match"
        );
        assert_eq!(agent.export_pin_count(), 32, "the pins are untouched");
        // The guard is not a blanket skip: revoking the pinned root must visit
        // the table and release the pins.
        agent.revoke(&pinned_root).expect("revoke the pinned root");
        assert!(
            agent.cell.borrow().pin_visits.get() >= visits + 32,
            "the matching revoke must visit every pin"
        );
        assert_eq!(
            agent.export_pin_count(),
            0,
            "the matching revoke must release every pin it visits"
        );
    }

    /// The `pin_roots` decrement is load-bearing: without it a released pin
    /// keeps its key forever, the guard goes true for a capability that no
    /// longer has a pin, and every distinct revoke scans the whole table again
    /// (R-12 round 14, F1).
    #[test]
    fn pin_roots_tracks_export_release_and_rotation() {
        let agent = Agent::new();
        agent.set_durable_capabilities(true);
        agent.set_record_seal_key([0x68; 32]);
        let provider = agent.register(Box::new(Echo)).expect("register provider");
        let old = crate::identity::IdentityPolicy::default()
            .admit(
                Some(&crate::identity::PeerIdentity::from_verified_certificate(
                    b"old-pins",
                )),
                false,
            )
            .expect("admitted");
        let new = crate::identity::IdentityPolicy::default()
            .admit(
                Some(&crate::identity::PeerIdentity::from_verified_certificate(
                    b"new-pins",
                )),
                false,
            )
            .expect("admitted");
        let mut root_attrs = CapAttrs::new(&["echo"]);
        root_attrs.persistence = CapPersistence::Durable;
        let root = agent
            .mint_bound(&old, provider, 0, root_attrs)
            .expect("durable root");
        let small = || {
            let mut attrs = CapAttrs::new(&["echo"]);
            attrs.persistence = CapPersistence::Durable;
            attrs.budget.max_calls = 1;
            attrs.budget.max_bytes = 1;
            attrs
        };
        let child = agent.attenuate(&root, small()).expect("durable child");
        let record = agent.export_capability(&child).expect("export");
        assert_pin_roots_match(&agent);
        drop(child);
        assert_pin_roots_match(&agent);
        // A restore releases the pin too: the restored copy now holds the
        // object, so the pin and its root counts must be gone
        // (R-12 round 15, L1).
        let restored = agent
            .restore_capability_in_process_only(&record, &old)
            .expect("restore the record");
        assert_eq!(agent.export_pin_count(), 0, "the restore releases the pin");
        assert_pin_roots_match(&agent);
        drop(restored);
        assert_pin_roots_match(&agent);
        agent
            .tombstone_record(record.record_id)
            .expect("tombstone the record");
        assert_eq!(
            agent.export_pin_count(),
            0,
            "the tombstone releases the pin"
        );
        assert_pin_roots_match(&agent);

        // A rotation tombstones the old peer's exported record too, and the
        // released pin must not leave its root counts behind.
        let rotated = agent.attenuate(&root, small()).expect("another child");
        agent
            .export_capability(&rotated)
            .expect("export for rotation");
        assert_pin_roots_match(&agent);
        agent
            .reintroduce_to(&root, old.identity(), &new)
            .expect("rotate");
        assert_eq!(
            agent.export_pin_count(),
            0,
            "the rotation releases the old peer's pin"
        );
        assert_pin_roots_match(&agent);
        agent.revoke(&root).expect("revoke the tree");
        assert_pin_roots_match(&agent);
    }
}

#[cfg(test)]
mod durable_counter_tests {
    use super::*;
    use crate::cap::CapPersistence;
    use crate::identity::{IdentityPolicy, PeerIdentity};

    struct Echo;

    impl Provider for Echo {
        fn name(&self) -> &'static str {
            "echo"
        }
        fn methods(&self) -> Vec<String> {
            vec!["echo".to_string()]
        }
        fn mutating(&self, _method: &str) -> bool {
            false
        }
        fn invoke(&mut self, _object: u64, _call: &Call) -> Result<Response> {
            Ok(Response::Value(Value::Int(1)))
        }
    }

    fn durable() -> CapAttrs {
        let mut attrs = CapAttrs::new(&["echo"]);
        attrs.persistence = CapPersistence::Durable;
        attrs
    }

    /// A durable child grant small enough that several exports can each
    /// reserve their own copy from the parent (export reserves the child's
    /// remaining grant on every meter in its chain).
    fn small_durable() -> CapAttrs {
        let mut attrs = durable();
        attrs.budget.max_calls = 1;
        attrs.budget.max_bytes = 1;
        attrs
    }

    /// The counter and the registry must agree at every step.
    fn assert_counter_matches(agent: &Agent) {
        let kernel = agent.cell.borrow();
        let counted = kernel
            .caps
            .values()
            .filter(|record| record.attrs.persistence == CapPersistence::Durable && !record.revoked)
            .count();
        assert_eq!(
            counted, kernel.live_durable_caps,
            "the counter drifted from the registry"
        );
    }

    /// The counter `durable_ceiling_reached` reads must match a fresh count of
    /// the registry at every lifecycle step, or a drift silently raises or
    /// lowers the tombstone ceiling (R-12 round 11, F5).
    #[test]
    fn the_live_durable_counter_matches_the_registry() {
        let agent = Agent::new();
        agent.set_durable_capabilities(true);
        agent.set_record_seal_key([0x64; 32]);
        let provider = agent.register(Box::new(Echo)).expect("register provider");
        let owner = IdentityPolicy::default()
            .admit(
                Some(&PeerIdentity::from_verified_certificate(b"owner")),
                false,
            )
            .expect("admitted");
        let root = agent
            .mint_bound(&owner, provider, 0, durable())
            .expect("durable root");
        assert_counter_matches(&agent);
        let child = agent.attenuate(&root, durable()).expect("durable child");
        assert_counter_matches(&agent);
        let ephemeral = agent
            .mint(provider, 0, CapAttrs::new(&["echo"]))
            .expect("ephemeral");
        assert_counter_matches(&agent);
        drop(ephemeral);
        assert_counter_matches(&agent);
        agent.export_capability(&child).expect("export");
        assert_counter_matches(&agent);
        drop(child);
        assert_counter_matches(&agent);
        agent.revoke(&root).expect("revoke the tree");
        assert_counter_matches(&agent);
    }

    /// Restore, tombstone and rotation each move capabilities between durable
    /// and revoked (or leave them live while a record is tombstoned), so the
    /// counter must follow every one of them (R-12 round 12, F4).
    #[test]
    fn the_live_durable_counter_follows_restore_tombstone_and_rotation() {
        let agent = Agent::new();
        agent.set_durable_capabilities(true);
        agent.set_record_seal_key([0x65; 32]);
        let provider = agent.register(Box::new(Echo)).expect("register provider");
        let old = IdentityPolicy::default()
            .admit(
                Some(&PeerIdentity::from_verified_certificate(b"rotating-owner")),
                false,
            )
            .expect("admitted");
        let new = IdentityPolicy::default()
            .admit(
                Some(&PeerIdentity::from_verified_certificate(b"rotated-owner")),
                false,
            )
            .expect("admitted");
        let root = agent
            .mint_bound(&old, provider, 0, durable())
            .expect("durable root");
        assert_counter_matches(&agent);
        let child = agent
            .attenuate(&root, small_durable())
            .expect("durable child");
        assert_counter_matches(&agent);

        // Restore mints a fresh durable capability in the restoring kernel and
        // releases the record's pin; the counter counts the restored copy. The
        // record is refused by its exporting kernel while the original is live,
        // so the restore runs on a second kernel with the same seal key.
        let record = agent.export_capability(&child).expect("export");
        assert_counter_matches(&agent);
        let restorer = Agent::new();
        restorer.set_durable_capabilities(true);
        restorer.set_record_seal_key([0x65; 32]);
        restorer
            .register(Box::new(Echo))
            .expect("register provider");
        // A refused restore must not mint anything, so the counter stays put.
        let stranger = IdentityPolicy::default()
            .admit(
                Some(&PeerIdentity::from_verified_certificate(b"stranger")),
                false,
            )
            .expect("admitted");
        let error = restorer
            .restore_capability_in_process_only(&record, &stranger)
            .expect_err("a record restores only for its own peer");
        assert_eq!(error.code(), "rpc/identity", "{error}");
        assert_counter_matches(&restorer);
        let restored = restorer
            .restore_capability_in_process_only(&record, &old)
            .expect("restore the record");
        assert_counter_matches(&restorer);
        assert_eq!(
            restorer.restored_record_count(),
            1,
            "the record was restored exactly once"
        );
        drop(restored);
        assert_counter_matches(&restorer);

        // A tombstone revokes every live capability carrying the record id.
        assert_counter_matches(&agent);
        agent
            .tombstone_record(record.record_id)
            .expect("tombstone the record");
        assert_counter_matches(&agent);

        // The rotation tombstones the exported record of the old peer while
        // the capability itself stays live and re-bound. The tombstone is not
        // a capability revocation, so the live count must not move; a path that
        // decremented it here would drift from the registry.
        let rotated = agent
            .attenuate(&root, small_durable())
            .expect("a second durable child");
        assert_counter_matches(&agent);
        agent
            .export_capability(&rotated)
            .expect("export for rotation");
        assert_counter_matches(&agent);
        agent
            .reintroduce_to(&root, old.identity(), &new)
            .expect("rotate the tree");
        assert_counter_matches(&agent);
        assert!(
            agent.record_tombstone_count() >= 1,
            "the rotation must tombstone the old peer's record"
        );
        agent.revoke(&root).expect("revoke the tree");
        assert_counter_matches(&agent);
    }
}

#[cfg(test)]
mod restore_recheck_tests {
    use super::*;

    struct Echo;

    impl Provider for Echo {
        fn name(&self) -> &'static str {
            "echo"
        }

        fn methods(&self) -> Vec<String> {
            vec!["echo".to_string()]
        }

        fn mutating(&self, _method: &str) -> bool {
            false
        }

        fn invoke(&mut self, _object: u64, _call: &Call) -> Result<Response> {
            Ok(Response::Value(Value::Int(1)))
        }
    }

    /// Rework 8, #3. The shared restore re-check refuses each of its three
    /// cases at the helper level: an id already restored here, an id whose
    /// copy is still live here, and an id this kernel exported and consumed
    /// whose pin is gone (no longer outstanding) — and it passes a fresh
    /// id. No production path reaches the final F3 block's copy today
    /// (the provider checkout in `module_identity` makes a nested restore
    /// fail "unknown provider", and every store callout runs before the
    /// post-claim block), so the guard is unit-level: it pins the helper
    /// itself, so a future callout that reopens the double-mint cannot
    /// silently drop one of the three checks from either call site.
    #[test]
    fn the_shared_restore_recheck_refuses_restored_live_and_stranded_ids() {
        let agent = Agent::with_secret([0x5c; 32]);
        let provider = agent.register(Box::new(Echo)).expect("register provider");
        let fresh = [0x41; 32];
        {
            let kernel = agent.cell.borrow();
            assert!(
                check_restore_still_outstanding(&kernel, &fresh).is_ok(),
                "a fresh id passes the re-check"
            );
        }
        {
            let mut kernel = agent.cell.borrow_mut();
            kernel.restored_records.insert(fresh);
        }
        {
            let kernel = agent.cell.borrow();
            let error = check_restore_still_outstanding(&kernel, &fresh)
                .expect_err("an already-restored id must be refused");
            assert_eq!(error.code(), "rpc/persistence");
            assert!(
                format!("{error}").contains("already restored"),
                "the refusal names the already-restored record: {error}"
            );
        }
        {
            let mut kernel = agent.cell.borrow_mut();
            kernel.restored_records.remove(&fresh);
        }
        let live = agent
            .mint(provider, 0, CapAttrs::new(&["echo"]))
            .expect("mint a live capability");
        let live_record_id = agent
            .cell
            .borrow()
            .caps
            .get(&live.id())
            .expect("the minted cap is indexed")
            .record_id;
        {
            let kernel = agent.cell.borrow();
            let error = check_restore_still_outstanding(&kernel, &live_record_id)
                .expect_err("a still-live id must be refused");
            assert_eq!(error.code(), "rpc/persistence");
            assert!(
                format!("{error}").contains("already live"),
                "the refusal names the already-live record: {error}"
            );
        }
        let stranded = [0x42; 32];
        {
            let mut kernel = agent.cell.borrow_mut();
            kernel.consumed_records.insert(stranded);
        }
        {
            let kernel = agent.cell.borrow();
            let error = check_restore_still_outstanding(&kernel, &stranded)
                .expect_err("a consumed id with no pin must be refused");
            assert_eq!(error.code(), "rpc/persistence");
            assert!(
                format!("{error}").contains("no longer outstanding"),
                "the refusal names the stranded record: {error}"
            );
        }
    }

    /// Rework 9, F3. The helper reports "already restored" when an id is
    /// both restored and live: restored is checked first, so the pre-claim,
    /// post-claim and final sites — which all call this helper now — answer
    /// identically for the same state.
    #[test]
    fn the_shared_restore_recheck_reports_already_restored_when_an_id_is_both_restored_and_live() {
        let agent = Agent::with_secret([0x5d; 32]);
        let provider = agent.register(Box::new(Echo)).expect("register provider");
        let live = agent
            .mint(provider, 0, CapAttrs::new(&["echo"]))
            .expect("mint a live capability");
        let live_record_id = agent
            .cell
            .borrow()
            .caps
            .get(&live.id())
            .expect("the minted cap is indexed")
            .record_id;
        {
            let mut kernel = agent.cell.borrow_mut();
            kernel.restored_records.insert(live_record_id);
        }
        {
            let kernel = agent.cell.borrow();
            let error = check_restore_still_outstanding(&kernel, &live_record_id)
                .expect_err("a both-restored-and-live id must be refused");
            assert_eq!(error.code(), "rpc/persistence");
            assert!(
                format!("{error}").contains("already restored"),
                "the refusal names the already-restored record: {error}"
            );
        }
    }

    #[test]
    fn dispatch_derives_a_stable_actor_from_the_verified_fingerprint() {
        let local = derived_call_actor(None, false, CapId([1; 16]));
        assert_eq!(local.stable.as_deref(), Some(crate::value::LOCAL_ACTOR));
        assert_eq!(local.correlation.len(), 64);
        let remote = derived_call_actor(None, true, CapId([1; 16]));
        assert_eq!(remote.stable, None);

        let one = PeerIdentity::from_verified_certificate(b"cert-one");
        let two = PeerIdentity::from_verified_certificate(b"cert-two");
        let first = derived_call_actor(Some(&one), true, CapId([1; 16]));
        let same_peer = derived_call_actor(Some(&one), true, CapId([2; 16]));
        let other_peer = derived_call_actor(Some(&two), true, CapId([1; 16]));
        assert_eq!(first.stable, same_peer.stable);
        assert_ne!(first.stable, other_peer.stable);
        assert_eq!(first.stable.as_ref().map(String::len), Some(64));
        assert_ne!(first.correlation, same_peer.correlation);

        // An unverified certificate claim and a loopback identity are
        // admissible by some policies but never name a stable actor.
        let claimed = PeerIdentity::from_certificate(b"cert-claim");
        assert_eq!(
            derived_call_actor(Some(&claimed), true, CapId([1; 16])).stable,
            None
        );
        let loopback = PeerIdentity::loopback();
        assert_eq!(
            derived_call_actor(Some(&loopback), true, CapId([1; 16])).stable,
            None
        );
    }
}
