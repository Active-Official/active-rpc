//! Bulk (carousel) transfer for large Infinity bodies.
//!
//! An ARP1 envelope carries a payload bounded by [`crate::transport::MAX_FRAME_BYTES`]
//! (64 MiB). Active Infinity images can be larger than that, and a single
//! oversized frame is the wrong shape for a flaky link in any case: one lost TCP
//! segment or QUIC retransmission stalls the whole body.
//!
//! This module defines a resume-friendly chunk protocol on top of any byte
//! transport:
//!
//! 1. The sender sends a **plan**: chunk size, total length, per-chunk Blake3
//!    hashes and a root hash over the plan itself.
//! 2. The receiver asks for whatever is missing ([`BulkRequest`]). Each chunk
//!    frame carries its index, offset and hash, so it is self-verifying.
//! 3. After a disconnect, either side reconstructs the receiver from the plan
//!    and only the missing indexes travel again. A duplicate chunk is accepted
//!    when it is byte-identical and refused when it is not.
//! 4. [`BulkFinish`] closes the transfer: it names the root and the total so a
//!    receiver can refuse a body from another transfer, and `finish` requires
//!    every chunk and checks the total length.
//!
//! The root is a hash of the chunk hashes, not of the bytes: the sender can
//! hash once while streaming, and a receiver can verify a chunk without holding
//! the rest of the body. Hashing is domain-separated (`bulk-chunk`, `bulk-root`)
//! so a chunk digest can never be confused with an Infinity content hash.
//!
//! ## What the root does and does not prove
//!
//! The root proves the body is internally consistent with the plan that
//! described it. It does **not** prove who chose the plan: a peer that can
//! replace the plan can replace the body with it and every check still passes.
//! Authority comes from the ARP1 envelope that opened the transfer, so a caller
//! must pin the root it expects — [`BulkReceiver::with_expected_root`], or a
//! `context` that folds the envelope's request id and capability id into the
//! root ([`BulkPlan::new_with_context`]). With neither, a transfer is
//! integrity-checked against corruption only.

use std::collections::{BTreeMap, BTreeSet};

use crate::budget::{Budget, BudgetMeter};
use crate::error::{Error, Result};
use crate::value::{Call, Response, Value};

/// Magic prefix of a bulk plan.
pub const PLAN_MAGIC: [u8; 4] = *b"ARBL";
/// Magic prefix of a bulk chunk frame.
pub const CHUNK_MAGIC: [u8; 4] = *b"ARBC";
/// Magic prefix of a resume request.
pub const REQUEST_MAGIC: [u8; 4] = *b"ARBM";
/// Magic prefix of a finish marker.
pub const FINISH_MAGIC: [u8; 4] = *b"ARBF";
/// Protocol version for every frame kind.
pub const VERSION: u8 = 1;
/// Default chunk size (256 KiB): large enough to amortize framing, small enough
/// that one retransmission is cheap.
pub const DEFAULT_CHUNK: usize = 256 * 1024;
/// Largest chunk a receiver accepts.
pub const MAX_CHUNK: usize = 8 << 20;
/// Default ceiling on the body a receiver will assemble.
pub const MAX_TOTAL: u64 = 1 << 30;
/// Most chunks a plan may declare.
///
/// The plan frame names one hash per chunk, so an unbounded count turns a small
/// frame into a huge allocation. The bound is the size of the plan *envelope*
/// under `WireLimits::strict()`: that profile caps the whole frame at 1 MiB
/// (`max_bytes`, not only `max_payload`), so the header and 32 bytes per chunk
/// must leave room for the envelope framing as well, and for a capability
/// descriptor with a `max_path`-length scope plus a one-entry cap delta (about
/// 1.6 kB together). A full 1 GiB body therefore needs a chunk of at least
/// 32 837 bytes: `ceil(2^30 / 32 836)` is 32 701, one more than the ceiling
/// (round 3, F8; round 4, L-2; round 5, F5; round 6, L4; round 7, L4). A test
/// encodes and decodes the maximal plan under the strict profile with such a
/// descriptor and a delta attached.
pub const MAX_CHUNKS: u32 = 32_700;

/// Wire overhead of one chunk frame: magic, version, index, offset, length and
/// hash.
///
/// A grant carries frames, not body bytes, so a body of `total` bytes needs
/// `total + CHUNK_OVERHEAD * chunks` of grant to arrive at all
/// (round 3, F9).
pub const CHUNK_OVERHEAD: u64 = 4 + 1 + 4 + 8 + 4 + 32;

/// How many missing indexes a `missing` reply lists.
///
/// `Budget::strict()` allows 1 024 elements in one list, and a
/// [`MAX_CHUNKS`]-chunk plan cannot be resumed from a single unbounded reply,
/// so the reply is a window and the caller repeats it (round 3, F8).
pub const MISSING_PAGE: usize = 1_024;

/// Wire overhead of a plan frame: magic, version, chunk size, total length,
/// chunk count and the root hash.
pub const PLAN_OVERHEAD: u64 = 4 + 1 + 4 + 8 + 4 + 32;

/// Wire length of a finish marker: magic, version, total and root.
pub const FINISH_LEN: u64 = 4 + 1 + 8 + 32;

/// Per-call allowance for the provider's replies when a caller sizes a grant.
///
/// The measured fixed shapes are 162 bytes (plan), 67 (put), 84 (missing with
/// one index) and 205 (finish, an image with an address). 192 is a per-call
/// allowance, not a per-reply ceiling: a whole transfer gets `chunks + 3`
/// allowances, and the four fixed replies of a one-chunk transfer sum to 518,
/// which fits four allowances (768). The 128 value was six bytes short of that
/// sum (R-10 round 15, M1; round 16, L5). A missing page is larger, but a
/// caller that pages a [`MAX_CHUNKS`]-chunk plan has one allowance per chunk.
pub const REPLY_ALLOWANCE: u64 = 192;

/// Body copies the image classifier may retain at its peak.
///
/// Measured with a tracking allocator: 7x for a body with no secret nodes, 12x
/// for an image with one secret node, and **17-18x** for a dense image of
/// one-byte secret nodes (the worst shape a peer can choose), linear in the
/// body. The constant carries a margin over the measured worst case, and the
/// provider gate and [`BulkPlan::required_classification_bytes`] use this one
/// number (R-10 rounds 18-19).
pub const CLASSIFY_BODY_COPIES: u64 = 24;

/// Throughput the wall-sizing formula assumes for one `finish` pass.
///
/// Measured at about 700 MiB/s on the reference host (256 MiB finishes in 372 ms,
/// see `docs/spec/performance.md`); the formula assumes 128 MiB/s, a 5x margin
/// (round 8, M1).
pub const FINISH_BYTES_PER_MS: u64 = 128 * 1024 * 1024 / 1000;

/// Under-resourced `finish` attempts a transfer tolerates before it freezes.
///
/// Each one may assemble, verify and classify the whole body, so the budget is
/// what stops a 53-byte frame from buying a body-sized copy over and over
/// (R-10 round 13). Three is the number the spec states.
pub const WALL_REFUSAL_LIMIT: u8 = 3;

/// Funded assemblies a transfer may run.
///
/// A grant at the estimate always runs, which is correct, but the frame that
/// asks for it is 45 bytes: a caller paying the estimate on every attempt got
/// an unbounded sequence of full assemblies, each costing the estimate in CPU
/// (R-10 round 14, F1). Two attempts cover a host that is briefly slower than
/// the estimate; `abort` is the way out after that.
pub const FUNDED_ASSEMBLY_LIMIT: u8 = 2;

/// What the wall throttle decides for one `finish` attempt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Throttle {
    /// The attempt may run. `funded` says its grant can pay the body's own wall
    /// estimate, so it is a price this transfer has not refused; a funded run
    /// clears the failure count and is itself capped by
    /// [`FUNDED_ASSEMBLY_LIMIT`] (R-10 round 15, F4).
    Run { funded: bool },
    /// The wall attempts are spent: refuse before any work.
    Frozen,
}

/// Whether a `finish` attempt runs, given the caller's grant, the body's own
/// assembly estimate, and the failures already counted.
///
/// Only a grant that can pay [`BulkPlan::assembly_wall_ms`] is *funded*: it
/// runs and clears the count, because the host has paid the price the transfer
/// asked for, and [`FUNDED_ASSEMBLY_LIMIT`] caps how many funded runs one
/// transfer may make. Every grant below the estimate is counted and clears
/// nothing. The earlier rule ("wider than any grant that already failed") let a
/// caller walk the throttle one millisecond at a time — 1 ms, 2 ms, 3 ms, ... —
/// and each step bought a full assembly, because `grant > failed_at` held every
/// time, so the freeze never engaged (R-10 round 13, F1).
///
/// The freeze is monotone: once the funded allowance is spent, **no** grant
/// runs (an estimate grant used to be refused while `estimate - 1` still ran,
/// R-10 round 15 M1), and the total attempts per transfer are capped at
/// [`WALL_REFUSAL_LIMIT`] + [`FUNDED_ASSEMBLY_LIMIT`], so a funded success that
/// clears the refusal count cannot renew the cheap attempts. After that only
/// `abort` (or expiry) exists.
fn throttle(
    grant_wall_ms: u64,
    estimate_ms: u64,
    refusals: u8,
    funded_runs: u8,
    attempts: u8,
) -> Throttle {
    if funded_runs >= FUNDED_ASSEMBLY_LIMIT
        || attempts >= WALL_REFUSAL_LIMIT.saturating_add(FUNDED_ASSEMBLY_LIMIT)
    {
        // The funded allowance is spent: a grant that could pay is refused
        // too, and a smaller grant cannot buy the assembly the estimate grant
        // could not.
        Throttle::Frozen
    } else if grant_wall_ms >= estimate_ms {
        Throttle::Run { funded: true }
    } else if refusals >= WALL_REFUSAL_LIMIT {
        Throttle::Frozen
    } else {
        Throttle::Run { funded: false }
    }
}

/// How long a finished, untaken body is retained before its memory is released.
///
/// Longer than [`TRANSFER_IDLE_MS`] because the host polls for a completed body,
/// and bounded so a capability that expires by TTL without being dropped cannot
/// hold a gigabyte for the process lifetime (round 4, L-5). The digest reply
/// stays answerable after the bytes are released.
pub const COMPLETED_IDLE_MS: u64 = 600_000;

/// An absolute lifetime for one transfer, whatever its refreshes.
///
/// A peer that keeps polling `plan` or `missing` renews the idle window; this
/// bound is anchored at the opening call, so a transfer cannot be held forever
/// (round 5, F2).
pub const MAX_TRANSFER_LIFETIME_MS: u64 = 3_600_000;

/// How long a transfer may sit idle before its slot is released.
///
/// The kernel stamps `Call::now_ms`, so expiry is deterministic and a peer that
/// opens a transfer and sends nothing cannot hold the slot forever
/// (round 3, F1).
pub const TRANSFER_IDLE_MS: u64 = 60_000;

const CHUNK_DOMAIN: &[u8] = b"active-rpc/bulk-chunk/v1\0";
const ROOT_DOMAIN: &[u8] = b"active-rpc/bulk-root/v1\0";

/// Hash of one chunk's bytes.
pub fn chunk_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CHUNK_DOMAIN);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Root hash over a plan's shape, chunk hashes and transfer context.
///
/// `context` is not transmitted: both sides derive it from the exchange that
/// opened the transfer (for example the request id and capability id), so a plan
/// cannot float free of the envelope that authorized it.
fn root_hash(chunk: usize, total: u64, hashes: &[[u8; 32]], context: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ROOT_DOMAIN);
    hasher.update(&[VERSION]);
    hasher.update(&(chunk as u32).to_le_bytes());
    hasher.update(&total.to_le_bytes());
    hasher.update(&(hashes.len() as u32).to_le_bytes());
    for hash in hashes {
        hasher.update(hash);
    }
    hasher.update(&(context.len() as u32).to_le_bytes());
    hasher.update(context);
    *hasher.finalize().as_bytes()
}

/// The shape and integrity metadata of a body split into chunks.
#[derive(Clone, PartialEq, Eq)]
pub struct BulkPlan {
    chunk: usize,
    total: u64,
    chunks: u32,
    hashes: Vec<[u8; 32]>,
    root: [u8; 32],
    context: Vec<u8>,
}

impl std::fmt::Debug for BulkPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the hashes: a maximal plan would print about a megabyte. The
        // root commits the body, so a full root in a log is an offline equality
        // oracle; only a prefix is printed (R-10 round 15, L7; round 16, L11).
        f.debug_struct("BulkPlan")
            .field("chunk", &self.chunk)
            .field("total", &self.total)
            .field("chunks", &self.chunks)
            .field("root_prefix", &hex8(&self.root[..8]))
            .field("context_bytes", &self.context.len())
            .finish()
    }
}

impl BulkPlan {
    /// Plan a body.
    pub fn new(bytes: &[u8], chunk: usize) -> Result<Self> {
        Self::new_with_context(bytes, chunk, &[])
    }

    /// Plan a body bound to a transfer context.
    ///
    /// The context is folded into the root and never transmitted: a receiver
    /// must derive the same bytes or its root check fails.
    pub fn new_with_context(bytes: &[u8], chunk: usize, context: &[u8]) -> Result<Self> {
        check_chunk_size(chunk)?;
        let total = bytes.len() as u64;
        if total > MAX_TOTAL {
            // A sender must not build a plan its own decoder refuses
            // (round 3, F7).
            return Err(Error::Bulk("body exceeds the protocol ceiling"));
        }
        // The count is checked before the hash vector is built: a body of a
        // gigabyte at a one-byte chunk used to allocate 34 GB of hashes and
        // then refuse (round 4, M-4).
        let chunks = expected_chunks(total, chunk)?;
        let hashes: Vec<[u8; 32]> = bytes.chunks(chunk).map(chunk_hash).collect();
        // A real assertion, not a debug-only one: the file forbids them, and
        // the check is two integer loads (R-10 round 13, gate finding).
        assert_eq!(chunks as usize, hashes.len());
        let root = root_hash(chunk, total, &hashes, context);
        Ok(Self {
            chunk,
            total,
            chunks,
            hashes,
            root,
            context: context.to_vec(),
        })
    }

    /// Rebuild a plan from the hashes a sender transmitted.
    ///
    /// The root is recomputed from the hashes, so a plan cannot claim a root it
    /// does not match.
    pub fn from_hashes(chunk: usize, total: u64, hashes: Vec<[u8; 32]>) -> Result<Self> {
        Self::from_hashes_with_context(chunk, total, hashes, &[])
    }

    /// Rebuild a plan bound to a transfer context.
    pub fn from_hashes_with_context(
        chunk: usize,
        total: u64,
        hashes: Vec<[u8; 32]>,
        context: &[u8],
    ) -> Result<Self> {
        check_chunk_size(chunk)?;
        if total > MAX_TOTAL {
            return Err(Error::Bulk("body exceeds the protocol ceiling"));
        }
        let expected = expected_chunks(total, chunk)?;
        if hashes.len() as u32 != expected {
            return Err(Error::Bulk("plan chunk count does not match the total"));
        }
        let root = root_hash(chunk, total, &hashes, context);
        Ok(Self {
            chunk,
            total,
            chunks: expected,
            hashes,
            root,
            context: context.to_vec(),
        })
    }

    /// The byte grant a whole transfer needs through a kernel.
    ///
    /// The kernel charges ingress and egress against one meter, so this covers
    /// the plan frame, every chunk frame, the caller's resume request frames
    /// (`ARBM`, 9 + 4 bytes per index), the finish marker and a per-call reply
    /// allowance. `total + CHUNK_OVERHEAD * chunks` covers the chunk frames
    /// only: a transfer started with exactly that grant spends it on the plan
    /// and the chunks and then cannot pay for a reply (round 4, M-2;
    /// R-10 round 16, L9).
    pub fn required_grant(&self) -> u64 {
        let chunks = self.chunks as u64;
        self.total
            .saturating_add(CHUNK_OVERHEAD.saturating_mul(chunks))
            .saturating_add(PLAN_OVERHEAD.saturating_add(32u64.saturating_mul(chunks)))
            .saturating_add(FINISH_LEN)
            .saturating_add(REPLY_ALLOWANCE.saturating_mul(chunks.saturating_add(3)))
    }

    /// The call grant a whole transfer needs through a kernel, including a full
    /// resume.
    ///
    /// `plan`, one `put` per chunk and `finish` (`chunks + 2`), plus one
    /// `missing` page per 1 024 chunks for the gaps-only resume the module
    /// advertises: a caller that sizes its grant from this accessor can lose the
    /// connection, ask what is missing and finish rather than be refused
    /// mid-resume. A caller that re-sends every chunk instead uses
    /// [`BulkPlan::required_calls_with_resume`]. `Budget::default()`
    /// `.max_calls` is 10 000, which a large body with small chunks exceeds; the
    /// caller raises it with the grant (round 5, F3; round 6, L8).
    ///
    /// It does not include an `abort` call: a caller that may need the freeze
    /// escape should mint one more (R-10 round 16, L4).
    pub fn required_calls(&self) -> u64 {
        let chunks = self.chunks as u64;
        let pages = chunks.div_ceil(MISSING_PAGE as u64);
        chunks.saturating_add(2).saturating_add(pages)
    }

    /// The call grant a transfer needs if the sender re-sends every chunk.
    ///
    /// Two `plan` frames, two `put` per chunk and one `finish`: the resume
    /// [`BulkPlan::required_grant_with_resume`] pays for in bytes
    /// (round 7, M2).
    pub fn required_calls_with_resume(&self) -> u64 {
        (self.chunks as u64).saturating_mul(2).saturating_add(4)
    }

    /// The lane's wall grant a transfer needs.
    ///
    /// The kernel meters a call against the narrower of the capability and the
    /// lane on every axis, so the lane's `max_wall_ms` must carry the same bound
    /// as the capability's; a default lane (5 s) silently truncates it
    /// (round 9, M1).
    pub fn required_lane_wall_ms(&self) -> u64 {
        self.required_wall_ms()
    }

    /// The lane's cumulative byte ceiling a transfer needs.
    ///
    /// The kernel meters a call against the narrower of the capability and the
    /// lane, and a lane's `max_bytes` is cumulative over its life, so a lane
    /// created with `Budget::default()` (64 MiB) cannot carry a larger body
    /// whatever the capability says (round 8, M2). This is the no-resume bound;
    /// add [`BulkPlan::required_grant_with_resume`] when a resume is expected.
    pub fn required_lane_bytes(&self) -> u64 {
        self.required_grant()
    }

    /// The byte grant a transfer needs if it may have to resume.
    ///
    /// A resume re-sends the plan and the chunk frames, and every payload is
    /// charged on ingress again, so the worst case is two passes over the plan
    /// and the chunk frames plus the marker and the replies (round 7, M2). The
    /// plain [`BulkPlan::required_grant`] is the no-resume bound; this one is
    /// not the default because it roughly doubles what a caller must reserve.
    pub fn required_grant_with_resume(&self) -> u64 {
        let chunks = self.chunks as u64;
        let pass = self
            .total
            .saturating_add(CHUNK_OVERHEAD.saturating_mul(chunks))
            .saturating_add(PLAN_OVERHEAD)
            .saturating_add(32u64.saturating_mul(chunks));
        self.required_grant()
            .saturating_add(pass)
            .saturating_add(REPLY_ALLOWANCE.saturating_mul(chunks.saturating_add(2)))
    }

    /// The wall the body can be assembled, verified and classified under, in
    /// milliseconds.
    ///
    /// `finish` is linear in the body: the assembly hashes every chunk, the
    /// verification pass re-hashes it, and the content address adds the
    /// redaction pass. [`FINISH_BYTES_PER_MS`] is a 5x margin under the measured
    /// full-finish rate, so one pass at this rate covers all three. The bound
    /// carries 100 ms of slack for the scheduling around them.
    ///
    /// This is the *reachable* bound: the provider throttles repeated attempts
    /// whose grant is below it, and a caller that can obtain it always finishes
    /// (R-10 round 15, #2).
    pub fn assembly_wall_ms(&self) -> u64 {
        // The per-chunk term is not decoration: the verification pass builds and
        // finalises one hash per chunk and both passes read the clock per chunk,
        // so a maximal-chunk-count body measured 1.3-1.7x the byte-only estimate
        // (R-10 round 16, #4). Four microseconds per chunk keeps a ~4x margin on
        // top of the measured cost.
        let per_chunk = u64::from(self.chunks).div_ceil(250);
        self.total
            .div_ceil(FINISH_BYTES_PER_MS)
            .saturating_add(per_chunk)
            .saturating_add(Self::classification_wall_ms_for(self.total))
            .saturating_add(100)
    }

    /// Milliseconds the redaction path can need over a body of `total` bytes.
    ///
    /// The redaction is node-bound, not byte-bound: a dense image of one-byte
    /// secret nodes measured ~1.16 ms per secret node single-threaded (2.32 s
    /// for 2,000 secrets, probe `f1-r2r1002-probe2-native.log`), and a body
    /// has at most one node per 64 bytes (measured one per ~77). Under the
    /// gate's parallel load the same fixture took 3.72 s (1.54 ms/node, the
    /// nodft leg); on the ubuntu-26.04 CI runner the funded-estimate finish
    /// took 5.39 s against the 4.82 s redaction term (run 50607621087,
    /// 2d2ba3a), and the docker-default leg saw 6.1 s. The term is
    /// `total / 64 x 4.0 ms`, rounded up: ~1.6x margin over the slowest
    /// observed loaded pass -- the old 12 us/node model under-priced
    /// secret-dense redaction ~100x, so a caller paying the funded estimate
    /// got `wall` after the full phase instead of the address
    /// (R2-R10-02 review, F2; CI recalibration 2026-12-20).
    fn classification_wall_ms_for(total: u64) -> u64 {
        total.div_ceil(64).saturating_mul(4_000).div_ceil(1_000)
    }

    /// Milliseconds the classification of this body can need.
    pub fn classification_wall_ms(&self) -> u64 {
        Self::classification_wall_ms_for(self.total)
    }

    /// The wall grant a `finish` should be sized for, in milliseconds.
    ///
    /// A grant below this bound makes a large transfer permanently unfinishable,
    /// since attenuation can only narrow it (round 8, M1). It never asks for
    /// less than the default grant, because a deployment that mints capabilities
    /// with the default expects every transfer to fit: [`Self::assembly_wall_ms`]
    /// is the hard floor, this is the recommended sizing.
    pub fn required_wall_ms(&self) -> u64 {
        self.assembly_wall_ms().max(Budget::default().max_wall_ms)
    }

    /// Chunk size in bytes.
    pub fn chunk_size(&self) -> usize {
        self.chunk
    }

    /// Total body length.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Provider-wide footprint a complete transfer reserves.
    ///
    /// The provider counts each stored byte twice (the chunks and the assembly
    /// buffer) plus the 32-byte-per-chunk hash vector twice and the 53-byte
    /// header once, so a host that wants a body
    /// of [`BulkPlan::total`] bytes to complete must give
    /// [`BulkProvider::with_max_live_bytes`] at least this value. Comparing it
    /// at open turns the mid-transfer refusal into an up-front answer
    /// (R-10 round 15, F5).
    ///
    /// It covers the assembly, not an image **classification**: the redaction
    /// path retains [`CLASSIFY_BODY_COPIES`] body-sized buffers at its peak
    /// (7x measured without secrets, 12x with), and the provider degrades such
    /// a reply (`content_error: memory`) when its bound cannot cover that
    /// (R-10 rounds 16-18).
    pub fn required_live_bytes(&self) -> u64 {
        reserved_bytes(self, self.total)
    }

    /// Provider-wide bound that also covers an image classification.
    ///
    /// The classification peak is [`CLASSIFY_BODY_COPIES`] body lengths while
    /// the image is resident; the completion reservation already counts two of
    /// them, so this adds the rest to [`BulkPlan::required_live_bytes`]
    /// (R-10 round 17, F4; round 18, F1).
    pub fn required_classification_bytes(&self) -> u64 {
        self.required_live_bytes().saturating_add(
            CLASSIFY_BODY_COPIES
                .saturating_sub(2)
                .saturating_mul(self.total),
        )
    }

    /// Number of chunks.
    pub fn chunk_count(&self) -> u32 {
        self.chunks
    }

    /// Root hash over the plan.
    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    /// Hex root, for logs and manifests.
    pub fn root_hex(&self) -> String {
        hex(&self.root)
    }

    /// Refuse a plan whose root is not the pinned one.
    ///
    /// This is the check that binds a plan to the transfer the caller
    /// authorized; see the module note on what the root does not prove.
    pub fn require_root(&self, expected: [u8; 32]) -> Result<()> {
        if self.root != expected {
            return Err(Error::Bulk("plan root does not match the expected root"));
        }
        Ok(())
    }

    /// Hash of one chunk, when the index exists.
    pub fn chunk_hash_at(&self, index: u32) -> Option<[u8; 32]> {
        self.hashes.get(index as usize).copied()
    }

    /// Encoded plan bytes. The transfer context is not written.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 4 + 8 + 4 + 32 + self.hashes.len() * 32);
        out.extend_from_slice(&PLAN_MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&(self.chunk as u32).to_le_bytes());
        out.extend_from_slice(&self.total.to_le_bytes());
        out.extend_from_slice(&self.chunks.to_le_bytes());
        out.extend_from_slice(&self.root);
        for hash in &self.hashes {
            out.extend_from_slice(hash);
        }
        out
    }

    /// Decode and verify a plan under the default ceiling.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::decode_for(bytes, MAX_TOTAL, &[])
    }

    /// Decode and verify a plan that is bound to a transfer context.
    pub fn decode_with_context(bytes: &[u8], context: &[u8]) -> Result<Self> {
        Self::decode_for(bytes, MAX_TOTAL, context)
    }

    /// Decode and verify a plan, refusing a body above `max_total`.
    ///
    /// The total and the chunk count are checked before the hash vector is
    /// allocated: a small frame must not be able to declare a body the receiver
    /// would never admit.
    pub fn decode_with_ceiling(bytes: &[u8], max_total: u64) -> Result<Self> {
        Self::decode_for(bytes, max_total, &[])
    }

    /// Decode with both a ceiling and a transfer context.
    pub fn decode_for(bytes: &[u8], max_total: u64, context: &[u8]) -> Result<Self> {
        const HEADER: usize = 4 + 1 + 4 + 8 + 4 + 32;
        if bytes.len() < HEADER {
            return Err(Error::Bulk("plan is shorter than its header"));
        }
        if bytes[0..4] != PLAN_MAGIC {
            return Err(Error::Bulk("plan magic mismatch"));
        }
        if bytes[4] != VERSION {
            return Err(Error::Bulk("unsupported bulk plan version"));
        }
        let chunk = u32::from_le_bytes(bytes[5..9].try_into().expect("4 bytes")) as usize;
        check_chunk_size(chunk)?;
        let total = u64::from_le_bytes(bytes[9..17].try_into().expect("8 bytes"));
        if total > max_total {
            return Err(Error::Bulk("body exceeds the receiver ceiling"));
        }
        if total > MAX_TOTAL {
            return Err(Error::Bulk("body exceeds the protocol ceiling"));
        }
        let chunks = u32::from_le_bytes(bytes[17..21].try_into().expect("4 bytes"));
        if chunks > MAX_CHUNKS {
            return Err(Error::Bulk("plan declares too many chunks"));
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(&bytes[21..53]);
        let count = chunks as usize;
        let expected_len = HEADER
            .checked_add(
                count
                    .checked_mul(32)
                    .ok_or(Error::Bulk("plan is too large"))?,
            )
            .ok_or(Error::Bulk("plan is too large"))?;
        if bytes.len() != expected_len {
            return Err(Error::Bulk("plan length does not match its chunk count"));
        }
        if chunks != expected_chunks(total, chunk)? {
            return Err(Error::Bulk("plan chunk count does not match the total"));
        }
        let mut hashes = Vec::with_capacity(count);
        for index in 0..count {
            let start = HEADER + index * 32;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&bytes[start..start + 32]);
            hashes.push(hash);
        }
        let recomputed = root_hash(chunk, total, &hashes, context);
        if recomputed != root {
            return Err(Error::Bulk("plan root does not match its chunk hashes"));
        }
        Ok(Self {
            chunk,
            total,
            chunks,
            hashes,
            root,
            context: context.to_vec(),
        })
    }

    /// Verify a whole body against the plan, inside `deadline`.
    ///
    /// The pass re-hashes the whole body, so it is charged to the wall grant
    /// like the assembly is: the deadline is checked before the first chunk,
    /// between chunks and after the last one. A single check before the pass
    /// left a caller with an expired grant paying one full body hash with no
    /// bound at all (R-10 round 15, #1).
    pub fn verify_within(&self, bytes: &[u8], deadline: Option<std::time::Instant>) -> Result<()> {
        if bytes.len() as u64 != self.total {
            return Err(Error::Bulk("body length does not match the plan"));
        }
        if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            return Err(Error::BudgetExceeded("wall"));
        }
        for (index, part) in bytes.chunks(self.chunk).enumerate() {
            if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
                return Err(Error::BudgetExceeded("wall"));
            }
            // A body of the planned length always has this many hashes; the
            // lookup is fallible so a plan built by hand cannot panic here.
            let Some(expected) = self.hashes.get(index) else {
                return Err(Error::Bulk("chunk hash mismatch"));
            };
            if chunk_hash(part) != *expected {
                return Err(Error::Bulk("chunk hash mismatch"));
            }
        }
        if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            return Err(Error::BudgetExceeded("wall"));
        }
        Ok(())
    }

    /// Verify a whole body against the plan, unbounded.
    pub fn verify(&self, bytes: &[u8]) -> Result<()> {
        self.verify_within(bytes, None)
    }
}

/// One self-verifying chunk frame.
#[derive(Clone, PartialEq, Eq)]
pub struct BulkChunk {
    index: u32,
    offset: u64,
    hash: [u8; 32],
    data: Vec<u8>,
}

impl std::fmt::Debug for BulkChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The body may be anything, including a secret: print its shape only.
        f.debug_struct("BulkChunk")
            .field("index", &self.index)
            .field("offset", &self.offset)
            .field("len", &self.data.len())
            .finish()
    }
}

impl BulkChunk {
    /// Build the chunk at `index` from a body.
    ///
    /// `data` is trusted to be at most [`MAX_CHUNK`]; use [`BulkChunk::try_new`]
    /// when it comes from anywhere else.
    pub fn new(index: u32, chunk_size: usize, data: &[u8]) -> Self {
        Self {
            index,
            // A pair whose product is past `u64` names no plan position, so it
            // becomes `u64::MAX`, which `validate_chunk` refuses. Panicking in
            // a infallible constructor was the alternative (round 6, L3).
            offset: (index as u64).saturating_mul(chunk_size as u64),
            hash: chunk_hash(data),
            data: data.to_vec(),
        }
    }

    /// Build a chunk whose hash is already known (the sender's plan holds it).
    ///
    /// The receiver still validates the hash against the plan, so a wrong value
    /// here is refused at the other end rather than trusted.
    fn with_hash(index: u32, chunk_size: usize, data: &[u8], hash: [u8; 32]) -> Self {
        Self {
            index,
            offset: (index as u64).saturating_mul(chunk_size as u64),
            hash,
            data: data.to_vec(),
        }
    }

    /// Build a chunk, refusing data the frame format cannot carry.
    pub fn try_new(index: u32, chunk_size: usize, data: &[u8]) -> Result<Self> {
        if data.len() > MAX_CHUNK {
            return Err(Error::Bulk("chunk exceeds the ceiling"));
        }
        // The same range `new` relies on: a chunk past `MAX_CHUNK` names no
        // wire-legal plan (round 12, L-5).
        check_chunk_size(chunk_size)?;
        // The refusing constructor must not panic on a pair whose product is
        // past `u64` (round 5, F6).
        let offset = (index as u64)
            .checked_mul(chunk_size as u64)
            .ok_or(Error::Bulk("chunk offset overflows"))?;
        Ok(Self {
            index,
            offset,
            hash: chunk_hash(data),
            data: data.to_vec(),
        })
    }

    /// Chunk index.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// Byte offset in the body.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Chunk bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Hash of the chunk bytes, computed once.
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }

    /// Encoded frame.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 4 + 8 + 4 + 32 + self.data.len());
        out.extend_from_slice(&CHUNK_MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.index.to_le_bytes());
        out.extend_from_slice(&self.offset.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode a frame and verify its hash and internal consistency.
    pub fn decode(frame: &[u8]) -> Result<Self> {
        const HEADER: usize = 4 + 1 + 4 + 8 + 4 + 32;
        if frame.len() < HEADER {
            return Err(Error::Bulk("chunk frame is shorter than its header"));
        }
        if frame[0..4] != CHUNK_MAGIC {
            return Err(Error::Bulk("chunk magic mismatch"));
        }
        if frame[4] != VERSION {
            return Err(Error::Bulk("unsupported bulk chunk version"));
        }
        let index = u32::from_le_bytes(frame[5..9].try_into().expect("4 bytes"));
        let offset = u64::from_le_bytes(frame[9..17].try_into().expect("8 bytes"));
        let len = u32::from_le_bytes(frame[17..21].try_into().expect("4 bytes")) as usize;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&frame[21..53]);
        let end = HEADER
            .checked_add(len)
            .ok_or(Error::Bulk("chunk length overflows"))?;
        if frame.len() != end {
            return Err(Error::Bulk("chunk length does not match the frame"));
        }
        if len > MAX_CHUNK {
            return Err(Error::Bulk("chunk exceeds the ceiling"));
        }
        let data = frame[HEADER..].to_vec();
        if chunk_hash(&data) != hash {
            return Err(Error::Bulk("chunk hash mismatch"));
        }
        Ok(Self {
            index,
            offset,
            hash,
            data,
        })
    }
}

/// A resume request: the chunk indexes a receiver still wants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkRequest {
    missing: Vec<u32>,
}

impl BulkRequest {
    /// Build a request from a missing list. Duplicates are removed.
    ///
    /// The list is not bounded here: the provider refuses an index outside its
    /// plan, and a caller building a hand-made resume keeps the list within
    /// [`MAX_CHUNKS`] (the count is a `u32` on the wire). Use
    /// [`BulkSender::frames_for`], which checks the plan
    /// (R-10 round 16, L13; round 17, F7).
    pub fn new(missing: &[u32]) -> Self {
        let mut unique: BTreeSet<u32> = BTreeSet::new();
        unique.extend(missing.iter().copied());
        Self {
            missing: unique.into_iter().collect(),
        }
    }

    /// The indexes asked for, ascending and unique.
    pub fn missing(&self) -> &[u32] {
        &self.missing
    }

    /// Encoded request.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 4 + self.missing.len() * 4);
        out.extend_from_slice(&REQUEST_MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&(self.missing.len() as u32).to_le_bytes());
        for index in &self.missing {
            out.extend_from_slice(&index.to_le_bytes());
        }
        out
    }

    /// Decode a request, refusing one that asks for more chunks than exist.
    pub fn decode(bytes: &[u8], plan: &BulkPlan) -> Result<Self> {
        const HEADER: usize = 4 + 1 + 4;
        if bytes.len() < HEADER {
            return Err(Error::Bulk("request is shorter than its header"));
        }
        if bytes[0..4] != REQUEST_MAGIC {
            return Err(Error::Bulk("request magic mismatch"));
        }
        if bytes[4] != VERSION {
            return Err(Error::Bulk("unsupported bulk request version"));
        }
        let count = u32::from_le_bytes(bytes[5..9].try_into().expect("4 bytes")) as usize;
        let expected = HEADER
            .checked_add(
                count
                    .checked_mul(4)
                    .ok_or(Error::Bulk("request is too large"))?,
            )
            .ok_or(Error::Bulk("request is too large"))?;
        if bytes.len() != expected {
            return Err(Error::Bulk("request length does not match its count"));
        }
        // The bound is on distinct indexes: a duplicate-heavy request is legal,
        // and `new` deduplicates. The frame length bounds the allocation.
        let mut missing = Vec::with_capacity(count);
        for slot in 0..count {
            let start = HEADER + slot * 4;
            let index = u32::from_le_bytes(bytes[start..start + 4].try_into().expect("4 bytes"));
            if index >= plan.chunk_count() {
                return Err(Error::Bulk("requested chunk is outside the plan"));
            }
            missing.push(index);
        }
        Ok(Self::new(&missing))
    }
}

/// The finish marker: which transfer the sender believes it completed.
#[derive(Clone, PartialEq, Eq)]
pub struct BulkFinish {
    root: [u8; 32],
    total: u64,
}

impl std::fmt::Debug for BulkFinish {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The root commits the body, so a log line must not carry it whole
        // (R-10 round 16, L1).
        f.debug_struct("BulkFinish")
            .field("root_prefix", &hex8(&self.root[..8]))
            .field("total", &self.total)
            .finish()
    }
}

impl BulkFinish {
    /// Build the marker for a plan.
    pub fn new(plan: &BulkPlan) -> Self {
        Self {
            root: plan.root(),
            total: plan.total(),
        }
    }

    /// The root the sender claims.
    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    /// The body length the sender claims.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Encoded marker.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 8 + 32);
        out.extend_from_slice(&FINISH_MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.total.to_le_bytes());
        out.extend_from_slice(&self.root);
        out
    }

    /// Decode a marker and check it against a root and total, without a plan.
    ///
    /// The provider keeps the digest reply of a finished transfer as an O(1)
    /// record, so it must be able to validate a retried marker without holding
    /// the plan (round 5, F1).
    pub fn decode_for(bytes: &[u8], expected_total: u64, expected_root: [u8; 32]) -> Result<Self> {
        const LEN: usize = 4 + 1 + 8 + 32;
        if bytes.len() != LEN {
            return Err(Error::Bulk("finish marker has the wrong length"));
        }
        if bytes[0..4] != FINISH_MAGIC {
            return Err(Error::Bulk("finish magic mismatch"));
        }
        if bytes[4] != VERSION {
            return Err(Error::Bulk("unsupported bulk finish version"));
        }
        let total = u64::from_le_bytes(bytes[5..13].try_into().expect("8 bytes"));
        let mut root = [0u8; 32];
        root.copy_from_slice(&bytes[13..45]);
        if total != expected_total || root != expected_root {
            return Err(Error::Bulk("finish marker does not match the plan"));
        }
        Ok(Self { root, total })
    }

    /// Decode a marker and check it against the plan being received.
    pub fn decode(bytes: &[u8], plan: &BulkPlan) -> Result<Self> {
        Self::decode_for(bytes, plan.total(), plan.root())
    }
}

/// Splits a body into frames and supports resuming from any index.
#[derive(Clone)]
pub struct BulkSender {
    plan: BulkPlan,
    bytes: Vec<u8>,
    /// Frames built through [`BulkSender::frame_at`], for the test that pins
    /// the resume batch to the streaming builder (R-10 round 15, L5).
    #[cfg(test)]
    frame_builds: std::cell::Cell<usize>,
}

impl std::fmt::Debug for BulkSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The body itself is never printed.
        f.debug_struct("BulkSender")
            .field("plan", &self.plan)
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl BulkSender {
    /// Plan and retain a body for sending.
    pub fn new(bytes: Vec<u8>, chunk: usize) -> Result<Self> {
        Self::new_with_context(bytes, chunk, &[])
    }

    /// Plan and retain a body bound to `context`.
    ///
    /// A provider built with [`BulkProvider::with_context`] refuses a plan with
    /// any other context; this is the sender-side half of that binding
    /// (R-10 round 16, L10).
    pub fn new_with_context(bytes: Vec<u8>, chunk: usize, context: &[u8]) -> Result<Self> {
        let plan = BulkPlan::new_with_context(&bytes, chunk, context)?;
        Ok(Self {
            plan,
            bytes,
            #[cfg(test)]
            frame_builds: std::cell::Cell::new(0),
        })
    }

    /// The plan to send before any chunk.
    pub fn plan(&self) -> &BulkPlan {
        &self.plan
    }

    /// Every frame for every chunk, in order.
    ///
    /// Holds one copy of the body a second time; [`BulkSender::frame_at`] is the
    /// streaming path. A frame that cannot be built is an error, never a
    /// silently short batch (round 5, F7).
    pub fn frames(&self) -> Result<Vec<Vec<u8>>> {
        (0..self.plan.chunks)
            .map(|index| self.frame_at(index))
            .collect()
    }

    /// Frames for the chunks at or after `from`.
    ///
    /// Each frame carries the hash the plan already holds, so a resume batch
    /// does not re-hash the remaining body (R-10 round 15, F8).
    pub fn frames_from(&self, from: u32) -> Result<Vec<Vec<u8>>> {
        if from > self.plan.chunks {
            return Err(Error::Bulk("resume point is outside the plan"));
        }
        (from..self.plan.chunks)
            .map(|index| self.frame_at(index))
            .collect()
    }

    /// One frame, for a streaming sender.
    ///
    /// The frame carries the hash the plan already holds: a retransmission or a
    /// resume does not re-hash the body (round 7, L8).
    pub fn frame_at(&self, index: u32) -> Result<Vec<u8>> {
        if index >= self.plan.chunks {
            return Err(Error::Bulk("requested chunk is outside the plan"));
        }
        let start = index as usize * self.plan.chunk;
        let end = (start + self.plan.chunk).min(self.bytes.len());
        let planned = self.plan.hashes[index as usize];
        #[cfg(test)]
        self.frame_builds.set(self.frame_builds.get() + 1);
        Ok(BulkChunk::with_hash(index, self.plan.chunk, &self.bytes[start..end], planned).encode())
    }

    /// Frames built through the streaming path, for tests only.
    #[cfg(test)]
    fn frames_built(&self) -> usize {
        self.frame_builds.get()
    }

    /// Frames for exactly the indexes a receiver reports as missing.
    ///
    /// The list is deduplicated and bounded by the plan: it comes from the peer,
    /// and an unbounded list would let a small request ask for an unbounded
    /// allocation. An index outside the plan is an error rather than a silently
    /// dropped frame.
    pub fn frames_for(&self, missing: &[u32]) -> Result<Vec<Vec<u8>>> {
        let mut unique: BTreeSet<u32> = BTreeSet::new();
        for index in missing {
            if *index >= self.plan.chunks {
                return Err(Error::Bulk("requested chunk is outside the plan"));
            }
            unique.insert(*index);
        }
        // The bound is on the distinct indexes: a duplicate-heavy list is a
        // legal request (R-10 round 17, F8).
        if unique.len() > self.plan.chunks as usize {
            return Err(Error::Bulk("request asks for more chunks than the plan"));
        }
        unique
            .into_iter()
            .map(|index| self.frame_at(index))
            .collect()
    }
}

/// Receives chunks, tolerates retransmission, and verifies the root at the end.
#[derive(Clone)]
pub struct BulkReceiver {
    plan: BulkPlan,
    received: BTreeMap<u32, Vec<u8>>,
    /// Indexes still missing, so a page is O(page) instead of a scan over every
    /// chunk: an empty `missing` on a complete plan used to walk 32 700
    /// BTreeMap keys per call (R-10 round 16, M3).
    missing: BTreeSet<u32>,
    /// Bytes stored, maintained on insert so a status reply is O(1) rather
    /// than a sum over every chunk (round 3, F2).
    stored: u64,
    ceiling: u64,
    meter: Option<BudgetMeter>,
    expected_root: Option<[u8; 32]>,
}

impl std::fmt::Debug for BulkReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The chunk bodies are never printed.
        f.debug_struct("BulkReceiver")
            .field("plan", &self.plan)
            .field("received", &self.received.len())
            .field("bytes", &self.stored)
            .field("ceiling", &self.ceiling)
            .finish()
    }
}

impl BulkReceiver {
    /// A receiver for a plan with the default body ceiling.
    pub fn new(plan: BulkPlan) -> Result<Self> {
        Self::with_ceiling(plan, MAX_TOTAL)
    }

    /// A receiver that refuses a plan larger than `ceiling` bytes.
    pub fn with_ceiling(plan: BulkPlan, ceiling: u64) -> Result<Self> {
        let ceiling = ceiling.min(MAX_TOTAL);
        if plan.total > ceiling {
            return Err(Error::Bulk("body exceeds the receiver ceiling"));
        }
        let missing: BTreeSet<u32> = (0..plan.chunks).collect();
        Ok(Self {
            plan,
            received: BTreeMap::new(),
            missing,
            stored: 0,
            ceiling,
            meter: None,
            expected_root: None,
        })
    }

    /// A receiver that charges every chunk against `budget`.
    ///
    /// The charge is the frame's wire size and happens before the chunk is
    /// stored, so a refused chunk costs the receiver nothing but the read. The
    /// ceiling becomes the budget's `max_bytes`, so the plan itself is refused
    /// when it announces more than the grant allows. Size it with
    /// [`BulkPlan::required_grant`], not `total`: the frames carry
    /// [`CHUNK_OVERHEAD`] each (R-10 round 16, L7).
    pub fn with_budget(plan: BulkPlan, budget: Budget) -> Result<Self> {
        let ceiling = budget.max_bytes.min(MAX_TOTAL);
        let mut receiver = Self::with_ceiling(plan, ceiling)?;
        receiver.meter = Some(BudgetMeter::new(budget));
        Ok(receiver)
    }

    /// A receiver that refuses any plan but the one with `expected` as its root.
    ///
    /// This is the binding to the transfer the caller authorized: a substituted
    /// plan has a different root and is refused before a chunk is accepted.
    /// The root is **provider-wide**: one provider serves one body, so a host
    /// that needs several pinned bodies uses several providers
    /// (R-10 round 17, F13).
    pub fn with_expected_root(plan: BulkPlan, expected: [u8; 32]) -> Result<Self> {
        plan.require_root(expected)?;
        let mut receiver = Self::with_ceiling(plan, MAX_TOTAL)?;
        receiver.expected_root = Some(expected);
        Ok(receiver)
    }

    /// The plan being received.
    pub fn plan(&self) -> &BulkPlan {
        &self.plan
    }

    /// Bytes charged so far, when the receiver has a budget.
    pub fn charged_bytes(&self) -> u64 {
        self.meter.as_ref().map(BudgetMeter::bytes).unwrap_or(0)
    }

    /// Accept one chunk frame and return its index.
    ///
    /// A duplicate with identical bytes is accepted (idempotent retransmission);
    /// a duplicate with different bytes is refused. With a budget, the frame is
    /// charged **before** it is validated: decoding and hashing it is the work
    /// the charge pays for, so a wrong-hash frame is not free
    /// (round 7, L6; round 10, M-2).
    pub fn accept(&mut self, frame: &[u8]) -> Result<u32> {
        self.accept_metered(frame, |_| Ok(()))
    }

    /// Accept one chunk, calling `reserve` with its stored size after the
    /// frame validates and before it is stored.
    ///
    /// Validation comes first, so a malformed or wrong-hash frame pays for the
    /// work its meter already charged but cannot learn the provider's occupancy
    /// from the reservation (R-10 round 15, F3). A duplicate is stored once, so
    /// `reserve` is not called for it and the provider-wide ceiling is not
    /// charged twice (F2). A refused reservation leaves the receiver unchanged.
    fn accept_metered<F>(&mut self, frame: &[u8], reserve: F) -> Result<u32>
    where
        F: FnOnce(u64) -> Result<()>,
    {
        self.accept_inner(frame, true, reserve)
    }

    /// Validate, reserve and store one chunk.
    ///
    /// `charge_internal` is false only for [`BulkReceiver::accept_charged`]:
    /// the caller's callback already paid for the frame, and charging the
    /// receiver's own meter as well made the same frame cost twice
    /// (R-10 round 15, L1).
    fn accept_inner<F>(&mut self, frame: &[u8], charge_internal: bool, reserve: F) -> Result<u32>
    where
        F: FnOnce(u64) -> Result<()>,
    {
        if charge_internal {
            if let Some(meter) = self.meter.as_mut() {
                meter.charge_bytes(frame.len() as u64)?;
            }
        }
        let (index, data, duplicate) = validate_chunk(&self.plan, &self.received, frame)?;
        if duplicate {
            return Ok(index);
        }
        reserve(data.len() as u64)?;
        self.stored = self.stored.saturating_add(data.len() as u64);
        self.missing.remove(&index);
        self.received.insert(index, data);
        Ok(index)
    }

    /// Accept one chunk frame, charging it through `charge` before the work.
    ///
    /// The callback is the integration point for a caller that meters bytes
    /// somewhere else (a kernel lane, a capability). It runs before validation,
    /// because decoding and hashing the frame is the work it pays for; a
    /// refused charge still leaves no state (round 10, M-2). The receiver's own
    /// meter is **not** charged on this path: the callback is the meter.
    pub fn accept_charged(
        &mut self,
        frame: &[u8],
        charge: &mut dyn FnMut(u64) -> Result<()>,
    ) -> Result<u32> {
        charge(frame.len() as u64)?;
        self.accept_inner(frame, false, |_| Ok(()))
    }

    /// Indexes not yet received, in order.
    ///
    /// The whole list; a status reply on the provider path uses the bounded
    /// [`BulkReceiver::missing_page`] instead.
    pub fn missing(&self) -> Vec<u32> {
        self.missing.iter().copied().collect()
    }

    /// At most `page` indexes not yet received, lowest first.
    ///
    /// A resumed transfer of a plan with tens of thousands of chunks needs more
    /// than one reply, and `Budget::strict()` allows 1 024 elements
    /// (round 3, F8). The walk is over the missing set, so a nearly complete
    /// plan costs O(page), not O(chunks) (R-10 round 16, M3).
    pub fn missing_page(&self, page: usize) -> Vec<u32> {
        self.missing.iter().take(page).copied().collect()
    }

    /// Whether `index` is still missing.
    pub fn missing_contains(&self, index: u32) -> bool {
        self.missing.contains(&index)
    }

    /// How many chunks are still missing. O(1).
    pub fn missing_count(&self) -> u64 {
        self.missing.len() as u64
    }

    /// Bytes accepted so far. O(1): maintained on insert (round 3, F2).
    pub fn bytes_received(&self) -> u64 {
        self.stored
    }

    /// True when every chunk is present.
    ///
    /// Both views must agree: a receiver that just finished has an empty stored
    /// map, and reading only the missing set reported a finished receiver as
    /// complete with nothing to resume (R-10 round 17, F2).
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty() && self.received.len() as u32 == self.plan.chunks
    }

    /// Assemble and verify the body.
    ///
    /// Every refusal leaves the stored chunks intact: a finish that cannot
    /// succeed must not destroy bytes the caller already paid for
    /// (round 3, F6). A successful finish releases them, and peak memory is the
    /// assembled body plus the stored chunks.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        Ok(self.finish_within(None)?.0)
    }

    /// Assemble and verify under an optional deadline, returning the body and
    /// its raw Blake3 digest.
    ///
    /// The digest is fed while the body is assembled, so the provider does not
    /// re-hash a gigabyte after verification. A deadline that has already
    /// passed is `rpc/budget-exceeded("wall")` before any work, and the deadline
    /// is re-checked between chunks and inside the verification pass, chunk by
    /// chunk (round 5, F4; round 6, L6; R-10 round 15). The assembly allocation
    /// is fallible: a body
    /// the process cannot hold is a refusal, not an abort. The content address
    /// of a valid image allocates a second body-sized projection inside
    /// `finish_method`, which is optional and skippable when the grant is spent.
    ///
    /// This is the one place a bulk provider reads the wall clock. Every other
    /// lifetime is measured from `Call::now_ms`, but the grant is a *duration*
    /// (`max_wall_ms`) that a timestamp cannot express, so the deadline is
    /// derived from `Instant::now()`; a replay with the same timestamps can
    /// therefore refuse on a loaded machine where it succeeded on an idle one
    /// (round 6, L9).
    pub fn finish_within(
        &mut self,
        deadline: Option<std::time::Instant>,
    ) -> Result<(Vec<u8>, [u8; 32])> {
        if let Some(expected) = self.expected_root {
            self.plan.require_root(expected)?;
        }
        if self.received.len() as u32 != self.plan.chunks {
            return Err(Error::Bulk("body is incomplete"));
        }
        if self.plan.total > self.ceiling {
            return Err(Error::Bulk("body exceeds the receiver ceiling"));
        }
        if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            return Err(Error::BudgetExceeded("wall"));
        }
        let mut out = Vec::new();
        out.try_reserve_exact(self.plan.total as usize)
            .map_err(|_| Error::Bulk("the body cannot be allocated"))?;
        let mut hasher = blake3::Hasher::new();
        for index in 0..self.plan.chunks {
            if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
                return Err(Error::BudgetExceeded("wall"));
            }
            let data = self
                .received
                .get(&index)
                .ok_or(Error::Bulk("body is incomplete"))?;
            out.extend_from_slice(data);
            hasher.update(data);
        }
        if out.len() as u64 != self.plan.total {
            return Err(Error::Bulk("body length does not match the plan"));
        }
        // The verification pass re-hashes the whole body, so it is inside the
        // deadline too, chunk by chunk (round 6, L6; R-10 round 15, #1).
        self.plan.verify_within(&out, deadline)?;
        self.received.clear();
        self.stored = 0;
        // A reusable receiver resumes from the start; an empty `missing` set
        // over an empty map reported a finished transfer as complete
        // (R-10 round 17, F2).
        self.missing = (0..self.plan.chunks).collect();
        Ok((out, *hasher.finalize().as_bytes()))
    }
}

/// Validate a chunk frame against a plan and what is already stored.
///
/// Returns `(index, data, duplicate)`. Validation happens before any charge or
/// store, so a malformed frame cannot cost the receiver budget or memory.
fn validate_chunk(
    plan: &BulkPlan,
    received: &BTreeMap<u32, Vec<u8>>,
    frame: &[u8],
) -> Result<(u32, Vec<u8>, bool)> {
    let chunk = BulkChunk::decode(frame)?;
    let index = chunk.index;
    if index >= plan.chunks {
        return Err(Error::Bulk("chunk index is outside the plan"));
    }
    let expected_offset = index as u64 * plan.chunk as u64;
    if chunk.offset != expected_offset {
        return Err(Error::Bulk("chunk offset does not match its index"));
    }
    let start = index as u64 * plan.chunk as u64;
    // A plan constructor makes `start < total`, but this is the one arithmetic
    // check behind a caller-side invariant: a subtraction that panics is not a
    // refusal (round 7, L5).
    let expected_len = plan.total.saturating_sub(start).min(plan.chunk as u64);
    if chunk.data.len() as u64 != expected_len {
        return Err(Error::Bulk("chunk length does not match the plan"));
    }
    let planned = plan.hashes[index as usize];
    if chunk.hash != planned {
        return Err(Error::Bulk("chunk does not match the planned hash"));
    }
    if let Some(existing) = received.get(&index) {
        if existing == &chunk.data {
            return Ok((index, chunk.data, true));
        }
        return Err(Error::Bulk("conflicting duplicate chunk"));
    }
    Ok((index, chunk.data, false))
}

/// A completed bulk body and the digests computed for it.
///
/// `body_hash` is the raw Blake3 digest of the bytes: a transfer-integrity
/// value, never a content address. For a body that is a canonical Active
/// Infinity image, [`BulkBody::content_hash`] is the redacted content address
/// the domain provider serves, so a relay that republishes a location does not
/// re-create the offline-guessing oracle a raw digest is (round 3, F4).
pub struct BulkBody {
    body: Vec<u8>,
    body_hash: [u8; 32],
    content: Option<[u8; 32]>,
    /// Why the canonical address is missing, when it could have been computed.
    ///
    /// `"wall"` when the finish deadline (grant or proportional cap) expired;
    /// `"wall-final"` when the one recompute was spent and the address
    /// is still missing, so later replays will not compute it; `"memory"`
    /// when the provider bound cannot cover the classification; `"parser"`
    /// for a body that claims to be an image but cannot be redacted.
    /// `None` alongside an absent `content` means the body is not an image
    /// (round 10, M-4; R2-R10-02 review, F3).
    ///
    /// No value here proves image status: `"wall"` and `"memory"` are
    /// assigned *before* classification when the grant is spent or the bound
    /// is tight, so a non-image body gets them too, and `"parser"` is emitted
    /// for a body that merely claims to be an image (magic prefix) without
    /// decoding (R2-R10-02 rework 2, F5).
    content_error: Option<&'static str>,
}

impl std::fmt::Debug for BulkBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The raw digest is the value a redacting capability withholds: it is
        // an offline equality oracle over the un-redacted bytes, so a host that
        // logged a taken body with `{:?}` would republish it (round 15, #4).
        // The reply carries it where the contract allows it.
        f.debug_struct("BulkBody")
            .field("len", &self.body.len())
            .field("content", &self.content.as_ref().map(hex))
            .field("content_error", &self.content_error)
            .finish()
    }
}

impl BulkBody {
    /// The assembled bytes.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Take the assembled bytes.
    pub fn into_body(self) -> Vec<u8> {
        self.body
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.body.len()
    }

    /// Whether the body is empty.
    pub fn is_empty(&self) -> bool {
        self.body.is_empty()
    }

    /// Raw Blake3 digest of the bytes. Never a content address.
    pub fn body_hash(&self) -> [u8; 32] {
        self.body_hash
    }

    /// The canonical, redacted content address, when the body is an Active
    /// Infinity image.
    pub fn content_hash(&self) -> Option<[u8; 32]> {
        self.content
    }

    /// Why [`BulkBody::content_hash`] is absent for an image that should have
    /// one: `"wall"` (the finish deadline -- grant or proportional cap --
    /// expired), `"wall-final"` (the one recompute was spent and the
    /// address is still missing -- terminal), `"memory"` (the provider bound
    /// cannot cover the classification) or `"parser"` (the body claims to be
    /// an image but cannot be redacted). `None` with no address means the
    /// body is not an image (round 10, M-4; R2-R10-02 review, F3). No value
    /// proves image status: `"wall"` and `"memory"` are assigned before
    /// classification, so a non-image gets them too (R2-R10-02 rework 2, F5).
    pub fn content_error(&self) -> Option<&'static str> {
        self.content_error
    }
}

/// A transfer in progress for one object.
struct ActiveTransfer {
    plan: BulkPlan,
    receiver: BulkReceiver,
    last_ms: u64,
    /// When the transfer opened: the idle window can be refreshed, this bound
    /// cannot (round 5, F2).
    created_ms: u64,
    /// Finishes refused by the wall grant. Each one re-assembles the body, so a
    /// caller cannot buy CPU with a 45-byte frame (round 9, M4).
    wall_refusals: u8,
    /// Funded assemblies already run: a grant at the estimate is a
    /// spent-once allowance, not a licence to loop (R-10 round 14, F1).
    funded_runs: u8,
    /// Assemblies this transfer has run, funded or not: the hard cap that keeps
    /// one transfer from renewing cheap attempts after a funded reset
    /// (R-10 round 16, M1).
    attempts: u8,
}

/// A body that finished and has not been taken by the host yet.
///
/// The plan is not retained: a marker check needs the root and the total, and a
/// maximal plan would outweigh the body it describes (round 6, L2).
struct CompletedTransfer {
    body: BulkBody,
    root: [u8; 32],
    total: u64,
    at_ms: u64,
    /// Whether the one recomputation has already been attempted. A replay
    /// may pay for one recomputation, never for a loop of them, and an
    /// attempt that degrades to `wall` spends it too (R-10 round 16, #5;
    /// R2-R10-02 review, F1).
    recomputed: bool,
    /// Whether the finish reply for this body omits `body_hash`, decided at
    /// insert from the body bytes and recorded here so a completed replay
    /// answers in O(1): the old code re-ran the full structural secret scan
    /// (`suppress_body_hash`) on every replay, so a 45-byte `finish` frame
    /// bought a full decode of a resident body (R2-R10-02 rework 2, F4).
    /// Updated only when the one-shot recompute changes `content_error`.
    suppress_body_hash: bool,
}

/// The digest reply for a finished body, kept after the host takes the bytes so
/// a retransmitted finish marker is still answered (round 4, L-4).
///
/// O(1): the root and total are all a marker check needs, so the record never
/// retains a plan's chunk hashes (round 5, F1).
struct FinishedTransfer {
    root: [u8; 32],
    total: u64,
    length: u64,
    body_hash: [u8; 32],
    content: Option<[u8; 32]>,
    content_error: Option<&'static str>,
    /// Whether the finish reply for this body omits `body_hash`: the body is —
    /// or may be — a secret-bearing image (R2-BND-02). Recorded at finish time
    /// because the bytes are gone when a retransmitted marker is answered, and
    /// re-synced by the `completed` replay when it recomputes the address.
    suppress_body_hash: bool,
    /// When the reply was recorded: the record is released with the same window
    /// as an untaken body (round 6, L7).
    at_ms: u64,
}

/// Wall milliseconds a finish or recompute may run: the caller's grant,
/// bounded proportionally to the model.
///
/// The old rule clamped the grant to `MAX_TRANSFER_LIFETIME_MS` (1 h), so a
/// funded grant for a body whose model exceeds 1 h -- a 1 GiB plan prices at
/// 67,116,982 ms (~18.6 h) -- was silently cut to 1 h and the classification
/// degraded to `wall` after the host had spent up to the model's CPU
/// (R2-R10-02 rework 2, F1). The 1 h bound is the transfer *slot* lifetime,
/// enforced at finish entry by `expire_for_finish`; it is not a bound on the
/// finish's own wall.
///
/// The rework-2 correction then honored every grant in full, so a grant
/// above the model bought its own unbounded slack: a 10^12 ms grant on a
/// 1 GiB plan bought a 10^12 ms deadline, and one finish could park the
/// single-threaded provider for that whole wall (CAND-R10-02-R2-F1). The
/// deadline is now `min(grant, model + max(model / 2, 1_000))`: a grant
/// above the model still buys caller-funded slack for a slow host or
/// model error -- cutting a grant to the model was the first rework-2
/// shape and the docker-default leg proved it wrong (a 60 s grant cut to
/// the model of the day, ~4.9 s, walled the classification-bound test
/// while the pass took ~5.2 s under load) -- but the slack is bounded to
/// half the model
/// (at least 1,000 ms), never the whole grant. A grant below the model is
/// the deadline too: the caller is under-funded and the reply degrades
/// to `wall`. An unbounded `u64::MAX` grant buys the same proportional
/// bound as any grant above the model: it is the "no bound" sentinel, so
/// it buys the provider's maximum, and the deadline is monotone
/// non-decreasing in the grant -- an attenuated child never buys more
/// wall than its parent (CAND-R10-02-R2-F1 rework 1, F1). The old shape
/// clamped the sentinel to the model itself, so a finite grant just
/// under it bought up to half a model more; that inversion is pinned by
/// `finish_deadline_is_monotone_in_the_grant` and
/// `an_attenuated_child_never_buys_more_wall_than_its_parent`.
fn deadline_ms_for(grant_ms: u64, model_ms: u64) -> u64 {
    let bound = model_ms.saturating_add((model_ms / 2).max(1_000));
    if grant_ms == u64::MAX {
        bound
    } else {
        grant_ms.min(bound)
    }
}

/// The wall a finish may run for `plan` under `grant_ms`: the caller's grant
/// bounded to the model's proportional bound (an unbounded `u64::MAX` grant
/// is the sentinel and buys the same proportional bound, see [`deadline_ms_for`]).
fn finish_deadline_for(plan: &BulkPlan, grant_ms: u64) -> u64 {
    deadline_ms_for(grant_ms, plan.assembly_wall_ms())
}

/// An instant `deadline_ms` after `entered`, falling back to the model when
/// the grant overflows the clock (a grant just under `u64::MAX`): the model
/// is a few hours at most, so the fallback cannot overflow, and the
/// already-passed instant is only the last resort (round 11, L-5).
fn deadline_instant(
    entered: std::time::Instant,
    deadline_ms: u64,
    model_ms: u64,
) -> std::time::Instant {
    entered
        .checked_add(std::time::Duration::from_millis(deadline_ms))
        .or_else(|| entered.checked_add(std::time::Duration::from_millis(model_ms)))
        .unwrap_or_else(std::time::Instant::now)
}

/// Which `content_error` a finish records before classification, if any.
///
/// Pure so the assignment is testable without a clock seam: a spent grant
/// says `wall` and a provider bound that cannot cover the classification
/// says `memory`, and both are assigned *before* classification -- so a
/// non-image body gets them too, and no value here proves image status
/// (R2-R10-02 rework 2, F5). `None` means classification runs.
fn pre_classification_error(spent: bool, classify_room: bool) -> Option<&'static str> {
    if spent {
        Some("wall")
    } else if !classify_room {
        Some("memory")
    } else {
        None
    }
}

// Test-only classifier override (R2-R10-02 rework 2, F3): when set,
// `classify_body` calls this instead of the real redaction, so a test can
// force a `wall` outcome without running a multi-second pass -- and can
// prove the one-shot recompute is spent on it. Thread-local, so tests
// running on other threads never see it; cleared by dropping the guard
// installed by the test that sets it.
/// A classifier stand-in for tests: the same signature as `classify_body`.
#[cfg(test)]
type TestClassifier =
    fn(&[u8], Option<std::time::Instant>) -> (Option<[u8; 32]>, Option<&'static str>);

#[cfg(test)]
thread_local! {
    static TEST_CLASSIFIER: std::cell::Cell<Option<TestClassifier>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn test_classifier() -> Option<TestClassifier> {
    TEST_CLASSIFIER.with(|cell| cell.get())
}

#[cfg(test)]
fn set_test_classifier(classify: Option<TestClassifier>) {
    TEST_CLASSIFIER.with(|cell| cell.set(classify));
}

/// The content address of a body, if the body has one.
///
/// `(None, Some("wall"))` means the finish deadline (grant or proportional
/// cap) expired: the grant was spent before the classification started,
/// expired while it ran, or the cap expired with the grant untouched.
/// `(None, None)` means the body is not an image; `(None, Some("parser"))`
/// means it is an image the redaction
/// refuses. A panic in the Infinity parser must not leave the object without
/// a digest reply: the content address is optional, the record is not
/// (round 8, L2). The probe runs inside `catch_unwind` because the caller
/// releases the chunks, so an unwind would leave a transfer that can never
/// finish (round 11, L-3).
///
/// The deadline is checked between the phases -- after the redaction, before
/// the address hash -- and inside the redaction itself (see
/// `security::redact_module_within`): the Infinity calls cannot be
/// interrupted mid-phase, so the overrun is bounded to a single phase, not
/// to zero (R2-R10-02). A `None` deadline classifies exactly as before.
fn classify_body(
    body: &[u8],
    deadline: Option<std::time::Instant>,
) -> (Option<[u8; 32]>, Option<&'static str>) {
    // Test seam (R2-R10-02 rework 2, F3): a forced outcome, no real pass.
    #[cfg(test)]
    if let Some(classify) = test_classifier() {
        return classify(body, deadline);
    }
    let classified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match crate::security::redact_module_within(body, deadline) {
            Ok(redacted) => {
                if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
                    Err(Some("wall"))
                } else {
                    match active_infinity::content_hash(&redacted) {
                        Ok(address) => Ok(Some(address)),
                        // The image redacted but its address failed: a parser fault
                        // unless it does not even claim to be an image (R-16 round 6, #4).
                        Err(_) => {
                            Err(crate::security::claims_infinity_image(body).then_some("parser"))
                        }
                    }
                }
            }
            // The deadline expired inside the redaction: the address was not
            // computed, and the reply says so (R2-R10-02).
            Err(crate::error::Error::BudgetExceeded(_)) => Err(Some("wall")),
            // Any other failure is a parser fault unless the body does not
            // even claim to be an image (R-16 round 6, #4).
            Err(_) => Err(crate::security::claims_infinity_image(body).then_some("parser")),
        }
    }));
    match classified {
        Ok(Ok(Some(address))) => (Some(address), None),
        Ok(Ok(None)) => (None, None),
        Ok(Err(error)) => (None, error),
        Err(_) => (None, Some("parser")),
    }
}

// Test-only count of `suppress_body_hash` calls on this thread (R2-R10-02
// rework 2, F4): a completed replay must not rescan the body, so the count
// must not move across replays. Thread-local, so tests running in parallel
// on other threads never interfere.
#[cfg(test)]
thread_local! {
    static SUPPRESS_BODY_HASH_CALLS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Calls to `suppress_body_hash` on this thread since the last reset.
#[cfg(test)]
fn suppress_body_hash_calls() -> usize {
    SUPPRESS_BODY_HASH_CALLS.with(|cell| cell.get())
}

/// Reset this thread's `suppress_body_hash` call count.
#[cfg(test)]
fn reset_suppress_body_hash_calls() {
    SUPPRESS_BODY_HASH_CALLS.with(|cell| cell.set(0));
}

/// Whether a finish reply must omit `body_hash` for this body.
///
/// The raw Blake3 digest is an offline equality oracle over the un-redacted
/// bytes, so it is withheld whenever the body is — or may be — a
/// secret-bearing image: a body that holds a structural secret, or a body
/// that claims to be an image but cannot be classified (`"parser"`). The
/// decision is keyed on the BODY's secrecy, never on the caller's `redact`
/// flag (R2-BND-02). A non-image body and a secret-free image keep
/// `body_hash`: it is their transfer-integrity value.
///
/// The secret check runs one structural decode over the resident bytes. A
/// decode panic fails closed: a body that cannot be read cannot be proven
/// secret-free.
fn suppress_body_hash(body: &[u8], content_error: Option<&'static str>) -> bool {
    #[cfg(test)]
    SUPPRESS_BODY_HASH_CALLS.with(|cell| cell.set(cell.get().saturating_add(1)));
    if matches!(content_error, Some("parser")) {
        return true;
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::security::module_carries_a_secret(body)
    }))
    .unwrap_or(true)
}

/// A provider that receives a bulk body through ordinary calls.
///
/// The plan, each chunk, the resume request and the finish marker travel as the
/// **payload** of an ARP1 call (`plan`, `put`, `missing`, `finish`). That is
/// what binds a transfer to authority and to the byte budget: the kernel charges
/// an envelope payload on ingress and the capability grants the methods, so a
/// chunk costs the caller its grant and a peer without `put` cannot push one.
///
/// State is keyed by the capability's **object**, which is what
/// `Provider::invoke` carries, and the kernel's drop notification releases it:
/// revoking the last capability cannot leave a gigabyte of chunks resident
/// (round 3, F1). Attenuation preserves the object, so two capabilities derived
/// from the same grant share one slot: the object is expected to have one
/// principal. An incomplete transfer is released after [`TRANSFER_IDLE_MS`] of
/// inactivity and a finished, untaken body after [`COMPLETED_IDLE_MS`], both
/// measured against the kernel's `Call::now_ms`.
///
/// The receiver here is deliberately unmetered: the bytes were charged when the
/// envelope arrived, and charging again would double-count. A caller that feeds
/// [`BulkReceiver`] directly uses [`BulkReceiver::with_budget`] or
/// [`BulkReceiver::accept_charged`] instead.
pub struct BulkProvider {
    expected_root: Option<[u8; 32]>,
    context: Vec<u8>,
    ceiling: u64,
    /// Provider-wide ceiling on the bytes held across every object; `0` means
    /// no aggregate bound beyond the cap count (round 8, L5).
    max_live_bytes: u64,
    transfers: BTreeMap<u64, ActiveTransfer>,
    completed: BTreeMap<u64, CompletedTransfer>,
    last_finished: BTreeMap<u64, FinishedTransfer>,
    calls: u64,
}

impl std::fmt::Debug for BulkProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BulkProvider")
            .field("pinned_root", &self.expected_root.is_some())
            .field("context_bytes", &self.context.len())
            .field("ceiling", &self.ceiling)
            .field("active", &self.transfers.keys().collect::<Vec<_>>())
            .field("completed", &self.completed.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Default for BulkProvider {
    fn default() -> Self {
        Self::new()
    }
}

/// The `plan` reply for a transfer.
fn plan_reply(plan: &BulkPlan, missing: u64) -> Response {
    Response::Value(Value::map([
        ("total", Value::Int(plan.total() as i64)),
        ("chunk", Value::Int(plan.chunk_size() as i64)),
        ("chunks", Value::Int(plan.chunk_count() as i64)),
        ("root", Value::text(plan.root_hex())),
        ("missing", Value::Int(missing as i64)),
    ]))
}

/// The `finish` reply, and the same reply for a repeated marker.
fn finished_reply(
    length: u64,
    body_hash: [u8; 32],
    content: Option<[u8; 32]>,
    content_error: Option<&'static str>,
    redact: bool,
    suppress_body_hash: bool,
) -> Response {
    let mut entries = BTreeMap::new();
    entries.insert("length".to_string(), Value::Int(length as i64));
    // `body_hash` is the raw Blake3 of the bytes: an offline equality oracle
    // over a secret-bearing body. It is withheld when the caller asked for
    // redaction, and whenever the body is — or may be — a secret-bearing
    // image, whether or not the caller asked (R2-BND-02).
    if !redact && !suppress_body_hash {
        entries.insert("body_hash".to_string(), Value::text(hex(&body_hash)));
    }
    // A client that keys on `content` must be able to tell "not an image" from
    // "the address could not be computed now", because the reply is recorded
    // and replayed: a spent grant would otherwise degrade it silently and
    // permanently (round 10, M-4).
    entries.insert("canonical".to_string(), Value::Bool(content.is_some()));
    if let Some(content) = content {
        entries.insert("content".to_string(), Value::text(hex(&content)));
    }
    if let Some(error) = content_error {
        entries.insert("content_error".to_string(), Value::text(error));
    }
    Response::Value(Value::Map(entries))
}

impl BulkProvider {
    /// A provider that accepts any internally consistent plan.
    ///
    /// Without a context or a pinned root a transfer is checked against
    /// corruption only: any peer that can reach `plan` chooses the body. Pin a
    /// root with [`BulkProvider::with_expected_root`] or bind the plan to the
    /// opening exchange with [`BulkProvider::with_context`].
    ///
    /// The default has **no provider-wide live bound** (`max_live_bytes == 0`),
    /// so the image-classification gate is inactive. A host that accepts images
    /// should call [`BulkProvider::with_max_live_bytes`] with the plan's
    /// [`BulkPlan::required_classification_bytes`]: the classification peak is
    /// up to [`CLASSIFY_BODY_COPIES`] body lengths (R-10 round 19, F5).
    pub fn new() -> Self {
        Self {
            expected_root: None,
            context: Vec::new(),
            ceiling: MAX_TOTAL,
            max_live_bytes: 0,
            transfers: BTreeMap::new(),
            completed: BTreeMap::new(),
            last_finished: BTreeMap::new(),
            calls: 0,
        }
    }

    /// A provider that only admits the transfer whose root is `root`.
    pub fn with_expected_root(root: [u8; 32]) -> Self {
        let mut provider = Self::new();
        provider.expected_root = Some(root);
        provider
    }

    /// Bind every plan to `context` (for example the request id and capability
    /// id of the exchange that opened the transfer).
    ///
    /// The context is never transmitted: both sides derive it, so a plan cannot
    /// float free of the envelope that authorized it. This is the provider-side
    /// half of [`BulkPlan::new_with_context`], which the capability kernel cannot
    /// supply on its own because `Provider::invoke` carries no request id
    /// (round 3, F5).
    ///
    /// One context per provider instance: a provider that serves several objects
    /// binds them all to the same context, so an exchange that needs its own
    /// context uses its own provider (round 4, L-3).
    pub fn with_context(mut self, context: Vec<u8>) -> Self {
        self.context = context;
        self
    }

    /// Cap the body this provider assembles.
    pub fn with_ceiling(mut self, ceiling: u64) -> Self {
        self.ceiling = ceiling.min(MAX_TOTAL);
        self
    }

    /// Bound the bytes held across every object (`0` keeps no aggregate bound).
    ///
    /// N objects each hold up to the protocol ceiling; a host that mints per
    /// upload wants a provider-wide limit rather than one per object
    /// (round 8, L5). The check runs when a transfer opens and on every `put`,
    /// so a plan that fits can still run out of room as chunks are stored;
    /// `BulkPlan::required_live_bytes` is the footprint a complete body needs.
    ///
    /// The bound is a **global** sum over every object: a refusal therefore
    /// reveals one bit about other objects' committed bytes. The cost of the
    /// probe scales with the threshold, so it is a cost-proportional disclosure
    /// rather than an amplification; a host that cannot accept it gives each
    /// tenant its own provider (R-10 round 17, F12).
    pub fn with_max_live_bytes(mut self, limit: u64) -> Self {
        self.max_live_bytes = limit;
        self
    }

    /// Bytes the provider is committed to hold: twice the bytes each open
    /// transfer has stored, its plan vector, and every completed body.
    ///
    /// An open transfer does **not** reserve its announced total; it reserves
    /// what it holds plus the assembly buffer a `finish` needs (round 9, M5;
    /// round 18, #1; R-10 round 13, F5). The plan's hash vector is counted
    /// twice per transfer (the transfer holds its plan and the receiver holds
    /// its own copy), which is why a complete body needs
    /// `2 x body + plan vector` of the provider-wide bound
    /// (R-10 round 15, F4).
    ///
    /// It is a committed-state estimate, not an allocator-exact bound: the
    /// per-chunk map node and its `Vec` header (tens of bytes per stored chunk),
    /// the receiver's missing-index set (charged as part of the per-chunk term
    /// only for the plan vector), and the payload the caller paid for dominate
    /// the gap for any realistic chunk size (R-10 round 15, L6; round 16, L6).
    /// The sum is over every open object, so a host with thousands of objects
    /// pays O(objects) per `put` (R-10 round 16, L15).
    pub fn live_bytes(&self) -> u64 {
        // An open transfer reserves the bytes it has stored, the assembly
        // buffer a `finish` allocates and the plan's own hash vector
        // (round 9, M5; round 10, M-1; round 18, #1).
        let pending: u64 = self
            .transfers
            .values()
            .map(|active| reserved_bytes(&active.plan, active.receiver.bytes_received()))
            .sum();
        let done: u64 = self
            .completed
            .values()
            .map(|done| done.body.len() as u64)
            .sum();
        pending.saturating_add(done)
    }

    /// Take the completed body for `object`, if the host has not taken it.
    pub fn take_body(&mut self, object: u64) -> Option<BulkBody> {
        self.completed.remove(&object).map(|done| done.body)
    }

    /// Whether a completed body is waiting for the host.
    pub fn has_body(&self, object: u64) -> bool {
        self.completed.contains_key(&object)
    }

    /// The transfer in progress for `object`, if any.
    pub fn active_root(&self, object: u64) -> Option<[u8; 32]> {
        self.transfers.get(&object).map(|active| active.plan.root())
    }

    /// Calls admitted by this provider, for observability.
    pub fn calls(&self) -> u64 {
        self.calls
    }

    /// Release what has passed its window before a `finish`, without applying
    /// the idle rule to the transfer being finished.
    ///
    /// A `finish` may legitimately run longer than [`TRANSFER_IDLE_MS`] (its
    /// grant can be up to an hour), and its `Call::now_ms` is stamped at the
    /// start. Applying the idle rule here let a slow finish destroy the chunks
    /// the caller had paid for and made the documented retry impossible
    /// (R-10 round 16, M2). Only the absolute lifetime and the completed/digest
    /// windows apply.
    fn expire_for_finish(&mut self, object: u64, now_ms: u64) {
        let stale = |stamp: u64, window: u64| now_ms.saturating_sub(stamp) > window;
        if let Some(active) = self.transfers.get(&object) {
            if stale(active.created_ms, MAX_TRANSFER_LIFETIME_MS) {
                self.transfers.remove(&object);
            }
        }
        self.expire_completed(object, now_ms);
    }

    /// Release a completed body (and its digest reply) past the window.
    ///
    /// `missing` and `finish` apply this while they deliberately do not apply
    /// the active idle rule, so a completed window is still respected on every
    /// call for the object (R-10 round 16, L14).
    fn expire_completed(&mut self, object: u64, now_ms: u64) {
        let stale = |stamp: u64, window: u64| now_ms.saturating_sub(stamp) > window;
        if let Some(done) = self.completed.get(&object) {
            if stale(done.at_ms, COMPLETED_IDLE_MS) {
                self.completed.remove(&object);
            }
        }
        if let Some(done) = self.last_finished.get(&object) {
            if stale(done.at_ms, COMPLETED_IDLE_MS) {
                self.last_finished.remove(&object);
            }
        }
    }

    /// Release an incomplete transfer, or a finished body, that has been idle
    /// past its window.
    ///
    /// A released body keeps its digest reply in `last_finished`, so a retried
    /// finish marker is answered even after the bytes are gone. The idle window
    /// is refreshable; [`MAX_TRANSFER_LIFETIME_MS`] is anchored at the opening
    /// call and cannot be (round 5, F2).
    fn expire(&mut self, object: u64, now_ms: u64) {
        let stale = |stamp: u64, window: u64| now_ms.saturating_sub(stamp) > window;
        if let Some(active) = self.transfers.get(&object) {
            if stale(active.last_ms, TRANSFER_IDLE_MS)
                || stale(active.created_ms, MAX_TRANSFER_LIFETIME_MS)
            {
                self.transfers.remove(&object);
            }
        }
        if let Some(done) = self.completed.get(&object) {
            if stale(done.at_ms, COMPLETED_IDLE_MS) {
                self.completed.remove(&object);
            }
        }
        if let Some(done) = self.last_finished.get(&object) {
            if stale(done.at_ms, COMPLETED_IDLE_MS) {
                self.last_finished.remove(&object);
            }
        }
    }

    /// Release every object whose state has been idle past its window.
    ///
    /// `expire` is per object, so without a sweep an abandoned transfer stays
    /// resident until its own object is called again. A host with its own clock
    /// calls this; `plan` calls it too, so a new transfer sweeps the provider
    /// (round 5, F2).
    pub fn expire_idle(&mut self, now_ms: u64) {
        let objects: Vec<u64> = self
            .transfers
            .keys()
            .chain(self.completed.keys())
            .chain(self.last_finished.keys())
            .copied()
            .collect();
        for object in objects {
            self.expire(object, now_ms);
        }
    }

    /// Refuse a new plan while a finished body waits to be taken.
    ///
    /// Replacing it would silently drop bytes the caller paid to transfer
    /// (round 3, F3).
    fn require_taken(&self, object: u64) -> Result<()> {
        if self.completed.contains_key(&object) {
            return Err(Error::Bulk("the completed body has not been taken"));
        }
        Ok(())
    }

    fn plan_method(&mut self, object: u64, call: &Call) -> Result<Response> {
        let plan = BulkPlan::decode_for(&call.payload, self.ceiling, &self.context)?;
        if let Some(expected) = self.expected_root {
            plan.require_root(expected)?;
        }
        // The state refusals come before the byte ceiling: the same plan must
        // not answer "not taken" or "another transfer" as a budget fault just
        // because other objects hold bytes (round 10, L-1). This object's own
        // stale state is released first (O(1)); the provider-wide sweep below
        // only runs when a new transfer is actually created.
        self.expire(object, call.now_ms);
        if let Some(active) = self.transfers.get_mut(&object) {
            // A second plan mid-transfer is either a retry of the same transfer
            // or a substitution, which is refused. A retry must not reset the
            // chunks already received: the caller paid for them, and a
            // retransmitted plan frame is ordinary on a flaky link.
            if active.plan.root() != plan.root() {
                return Err(Error::Bulk("a different transfer is already active"));
            }
            // The attempt budget is kept: the same chunks are still stored, so
            // this is the same transfer (round 12, M-1). An exhausted transfer
            // is *not* released here: the freeze stays and the chunks survive,
            // which is what `abort` is for (ADR-0013).
            active.last_ms = call.now_ms;
            return Ok(plan_reply(&active.plan, active.receiver.missing_count()));
        }
        // A new transfer is the moment to sweep every object: an abandoned
        // transfer on another object would otherwise wait for its own call.
        // A same-root retry returned above, so a cheap retry does not pay for
        // a provider-wide scan (R-10 round 18, F7).
        self.expire_idle(call.now_ms);
        // Expiry runs before the "not taken" refusal, or a body past its window
        // would block the object for ever (R-10 round 4; the sweep moved here
        // in round 18 and must stay above this check).
        self.require_taken(object)?;
        if self.max_live_bytes != 0 {
            let held = self.live_bytes();
            // A new transfer has stored nothing yet, so it reserves its plan
            // vector; the chunks it receives reserve more as they arrive
            // (R-10 round 18, #1).
            if held.saturating_add(reserved_bytes(&plan, 0)) > self.max_live_bytes {
                // A budget class, like every other ceiling (round 9, L3).
                return Err(Error::BudgetExceeded("byte"));
            }
        }
        let receiver = BulkReceiver::with_ceiling(plan.clone(), self.ceiling)?;
        let missing = receiver.missing_count();
        self.transfers.insert(
            object,
            ActiveTransfer {
                plan,
                receiver,
                last_ms: call.now_ms,
                created_ms: call.now_ms,
                wall_refusals: 0,
                funded_runs: 0,
                attempts: 0,
            },
        );
        // A new transfer is a new exchange: the previous body's digest reply is
        // no longer this object's answer.
        self.last_finished.remove(&object);
        let plan = &self.transfers[&object].plan;
        Ok(plan_reply(plan, missing))
    }

    /// Abandon whatever this object holds.
    ///
    /// A refusal must never destroy a body the caller paid to transfer, so the
    /// caller needs its own way out: without one, a transfer whose finish cannot
    /// be granted holds the object's slot, its reserved bytes in the provider's
    /// live ceiling and its chunks until the idle or absolute window expires
    /// (R-10 round 15, #2). An explicit `abort` is that party saying so, and it
    /// is idempotent: an object with nothing to drop answers the same constant
    /// shape as one that dropped a body (`aborted: true`), so a capability that
    /// grants only `abort` learns nothing about another principal's state
    /// (R-10 rounds 17-18).
    ///
    /// It drops a completed body the host has not taken as well: the caller paid
    /// for the transfer and the reply for it, and asking to abandon it is a
    /// decision the provider cannot overrule.
    fn abort_method(&mut self, object: u64, call: &Call) -> Result<Response> {
        self.expire(object, call.now_ms);
        self.transfers.remove(&object);
        self.completed.remove(&object);
        self.last_finished.remove(&object);
        // The reply is one constant shape. `dropped: true/false` told a
        // capability that grants only `abort` whether another principal held a
        // transfer or an untaken body on the object — a one-bit view of somebody
        // else's state, the same family as RPC-11 (R-10 round 17).
        Ok(Response::Value(Value::map([(
            "aborted",
            Value::Bool(true),
        )])))
    }

    fn put_method(&mut self, object: u64, call: &Call) -> Result<Response> {
        self.expire(object, call.now_ms);
        // The state check comes first: a `put` with no transfer is an `rpc/bulk`
        // state refusal whatever the provider's occupancy, and a put-only
        // capability must not learn another object's live bytes from the code
        // (R-10 round 13, F2; the same order `plan` takes, round 10 #5).
        if !self.transfers.contains_key(&object) {
            return Err(Error::Bulk("no transfer is active"));
        }
        // The live-byte reservation is settled after the frame validates and
        // only for a chunk that is actually stored: charging the announced
        // length first was a one-byte occupancy oracle over every object, and
        // charging an idempotent duplicate again refused every retransmission
        // at the documented minimal bound (R-10 round 15, F2 and F3). The
        // receiver's own meter still pays for the decode and hash before
        // validation, so a refused frame is not free.
        let limit = self.max_live_bytes;
        let held = if limit == 0 { 0 } else { self.live_bytes() };
        let active = self
            .transfers
            .get_mut(&object)
            .ok_or(Error::Bulk("no transfer is active"))?;
        let index = active.receiver.accept_metered(&call.payload, |stored| {
            if limit != 0 {
                let growth = stored.saturating_mul(2);
                if held.saturating_add(growth) > limit {
                    return Err(Error::BudgetExceeded("byte"));
                }
            }
            Ok(())
        })?;
        active.last_ms = call.now_ms;
        let received = active.receiver.bytes_received();
        let missing = active.receiver.missing_count();
        Ok(Response::Value(Value::map([
            ("index", Value::Int(index as i64)),
            ("received", Value::Int(received as i64)),
            ("missing", Value::Int(missing as i64)),
        ])))
    }

    fn missing_method(&mut self, object: u64, call: &Call) -> Result<Response> {
        // A live resume poll keeps the idle window alive, and a read-only caller
        // cannot destroy another capability's chunks by idleness (round 4,
        // L-1). The absolute lifetime is different: polling must not hold a
        // transfer past `MAX_TRANSFER_LIFETIME_MS` (round 6, M1).
        let expired = self.transfers.get(&object).is_some_and(|active| {
            call.now_ms.saturating_sub(active.created_ms) > MAX_TRANSFER_LIFETIME_MS
        });
        if expired {
            self.transfers.remove(&object);
        }
        // The read-only rule covers the *active* idle window; the completed
        // one still releases the bytes it promised to release
        // (R-10 round 16, L14).
        self.expire_completed(object, call.now_ms);
        let active = self
            .transfers
            .get_mut(&object)
            .ok_or(Error::Bulk("no transfer is active"))?;
        // A resume request names the gaps the sender wants; the reply is that
        // set (page-capped), or the authoritative window when the frame is
        // empty. An index outside the plan is refused (round 8, L1;
        // round 9, M3). The page is also capped by the caller's array budget:
        // a narrowed capability must be able to use the advertised resume door
        // (R-10 round 15, L2).
        let requested = if call.payload.is_empty() {
            None
        } else {
            let request = BulkRequest::decode(&call.payload, &active.plan)?;
            // A zero-count request is the natural "nothing missing" frame; it
            // must return the authoritative window, not an empty page that
            // reports `more` for ever (R-10 round 17, F6).
            if request.missing().is_empty() {
                None
            } else {
                Some(request)
            }
        };
        active.last_ms = call.now_ms;
        let page_limit = MISSING_PAGE
            .min(usize::try_from(call.budget.max_array_len).unwrap_or(usize::MAX))
            .max(1);
        let page: Vec<u32> = match requested {
            Some(request) => request
                .missing()
                .iter()
                .copied()
                .take(page_limit)
                .filter(|index| active.receiver.missing_contains(*index))
                .collect(),
            None => active.receiver.missing_page(page_limit),
        };
        let more = active.receiver.missing_count() > page.len() as u64;
        let missing: Vec<Value> = page
            .into_iter()
            .map(|index| Value::Int(index as i64))
            .collect();
        Ok(Response::Value(Value::map([
            ("total", Value::Int(active.plan.total() as i64)),
            ("missing", Value::list(missing)),
            ("more", Value::Bool(more)),
            (
                "remaining",
                Value::Int(active.receiver.missing_count() as i64),
            ),
        ])))
    }

    fn finish_method(&mut self, object: u64, call: &Call) -> Result<Response> {
        // Expiry runs before the idempotent fast paths: a peer that retried the
        // marker every window kept an untaken body resident forever and, with
        // `require_taken`, wedged the object (round 7, M1). The idle rule is
        // exempt: a long finish must not destroy the chunks it was paid for
        // (R-10 round 16, M2).
        self.expire_for_finish(object, call.now_ms);
        // A repeated marker answers with the same reply: the effect landed, the
        // caller cannot tell a lost answer from a lost request, and a retry must
        // not be receipted as a refusal (round 3, F3). The digest summary
        // outlives the bytes, so the answer survives `take_body` and the
        // completed window (round 4, L-4, L-5).
        let limit = self.max_live_bytes;
        let live = if limit == 0 { 0 } else { self.live_bytes() };
        if let Some(done) = self.completed.get_mut(&object) {
            BulkFinish::decode_for(&call.payload, done.total, done.root)?;
            // A reply degraded by a spent grant is recomputed at most once
            // while the body is still resident: the first replay that can
            // pay runs the pass, and the record then says it did -- whether
            // the pass finished or degraded to `wall` (R-10 round 16, #5;
            // R2-R10-02 review, F1).
            // The recompute is a body-sized classification, so a grant that
            // cannot pay for one must not start it: `> 0` let a 45-byte replay
            // with a 1 ms cap run an unbounded redaction pass
            // (R-10 round 13, F4). The reply stays recomputable for a later
            // grant that can pay.
            let needed_ms = (done.body.body().len() as u64)
                .div_ceil(FINISH_BYTES_PER_MS)
                .saturating_add(BulkPlan::classification_wall_ms_for(
                    done.body.body().len() as u64
                ))
                .max(1);
            // The recompute is a body-sized classification, so it runs under
            // the replay's own grant: the old clamp to the absolute lifetime
            // cut a funded grant to 1 h while the model prices up to ~18.6 h
            // (R2-R10-02 rework 2, F1), and cutting a grant to the model was
            // itself wrong -- a grant above `needed_ms` is caller-funded
            // slack for a slow host. A grant above the model is now bounded
            // to the model's proportional bound instead of honored in full
            // (CAND-R10-02-R2-F1); an unbounded grant buys the same
            // proportional bound (rework 1, F1). The `needed_ms` gate stays
            // as the admission floor; the deadline is what bounds the pass
            // it admits, and it is never clamped below `needed_ms` for an
            // admitted replay.
            let recompute_deadline_ms = deadline_ms_for(call.budget.max_wall_ms, needed_ms);
            let recompute_deadline =
                deadline_instant(std::time::Instant::now(), recompute_deadline_ms, needed_ms);
            if !done.recomputed
                && done.body.content_hash().is_none()
                && matches!(done.body.content_error(), Some("wall") | Some("memory"))
                && call.budget.max_wall_ms >= needed_ms
            {
                // The replay allocates the same body-sized projections as the
                // first classification, and the completed body is resident: a
                // bound that cannot cover them degrades to `memory` without
                // spending the one-shot recompute, so a later replay whose
                // provider has room (another object released) can still
                // compute it (R-10 rounds 17-18).
                let extra = (done.body.body().len() as u64)
                    .saturating_mul(CLASSIFY_BODY_COPIES.saturating_sub(1));
                if limit != 0 && live.saturating_add(extra) > limit {
                    done.body.content_error = Some("memory");
                    if let Some(last) = self.last_finished.get_mut(&object) {
                        last.content_error = Some("memory");
                    }
                } else if recompute_deadline_ms < needed_ms {
                    // The deadline was clamped below what the pass needs: the
                    // attempt never had a fair chance, so it spends neither
                    // CPU nor the one shot (R2-R10-02 rework 2, F2).
                    // Unreachable while the F1 deadline rule holds -- the gate
                    // admits only grants at or above `needed_ms` and the
                    // deadline is the grant bounded by the model's
                    // proportional bound, which is never below the model --
                    // but this is the enforcement point if that rule ever
                    // changes.
                } else {
                    let (content, content_error) =
                        classify_body(done.body.body(), Some(recompute_deadline));
                    // A fairly-funded attempt consumes the one shot, including
                    // one that degrades to `wall`: the gate admits only a
                    // lower-bound estimate, so a wall outcome proves nothing
                    // about what a later grant could do, and leaving the shot
                    // unspent lets a replay loop buy a full redaction pass per
                    // 45-byte frame (R2-R10-02 review, F1). A wall the shot
                    // was spent on is terminal, so the wire says
                    // `"wall-final"`: later replays -- even with a much larger
                    // grant -- will not compute the address (rework 2, F2).
                    done.recomputed = true;
                    let content_error = match content_error {
                        Some("wall") => Some("wall-final"),
                        other => other,
                    };
                    done.body.content = content;
                    done.body.content_error = content_error;
                    // The recompute can move the error (to `"parser"` or
                    // `"wall-final"`), so the recorded omission moves with it
                    // (R2-BND-02); the completed record keeps its own copy so
                    // replays answer in O(1) (rework 2, F4).
                    let suppress = suppress_body_hash(done.body.body(), done.body.content_error());
                    done.suppress_body_hash = suppress;
                    if let Some(last) = self.last_finished.get_mut(&object) {
                        last.content = content;
                        last.content_error = content_error;
                        last.suppress_body_hash = suppress;
                    }
                }
            }
            // The omission was decided at insert (and re-decided only by the
            // one-shot recompute) and is stored on the record, so a replay
            // answers in O(1) without re-running the structural secret scan
            // over the resident body (R2-R10-02 rework 2, F4). The
            // `last_finished` path below reads its own stored copy, where
            // the bytes are gone.
            let reply = finished_reply(
                done.body.len() as u64,
                done.body.body_hash(),
                done.body.content_hash(),
                done.body.content_error(),
                call.redact,
                done.suppress_body_hash,
            );
            return Ok(reply);
        }
        if let Some(done) = self.last_finished.get(&object) {
            BulkFinish::decode_for(&call.payload, done.total, done.root)?;
            return Ok(finished_reply(
                done.length,
                done.body_hash,
                done.content,
                done.content_error,
                call.redact,
                done.suppress_body_hash,
            ));
        }
        // Validate before taking: a marker for another transfer, or a finish
        // that arrives before the last chunk, must not destroy the chunks the
        // caller has already paid for.
        let (root, total, deadline_ms, model_ms) = {
            let active = self
                .transfers
                .get(&object)
                .ok_or(Error::Bulk("no transfer is active"))?;
            // The marker names the root and length the sender believes it sent;
            // a marker for another transfer must not settle this one.
            BulkFinish::decode(&call.payload, &active.plan)?;
            if !active.receiver.is_complete() {
                return Err(Error::Bulk("body is incomplete"));
            }
            (
                active.plan.root(),
                active.plan.total(),
                finish_deadline_for(&active.plan, call.budget.max_wall_ms),
                active.plan.assembly_wall_ms(),
            )
        };
        // The transfer stays in the map until the reply is built: the chunks are
        // released by `finish_within` on success, but a panic in the parser
        // below must not leave the object with no record at all (round 7, L7).
        // The wall grant bounds the assembly, the verification and the
        // redaction: a grant that has run out refuses before the work, a
        // spent grant after assembly skips the content address, and a grant
        // that expires mid-classification degrades it to `wall` instead of
        // running an unbounded pass (round 5, F4; round 7, L3; R2-R10-02).
        // A wall grant that cannot be added (u64::MAX) must fail closed rather
        // than disable the check (round 9, L1). The instant is the same one the
        // attempt counter compares below, so "did this attempt have time to
        // work" is deterministic rather than a sub-millisecond race
        // (round 12, L-4).
        let entered = std::time::Instant::now();
        // The deadline is the caller's grant, not the 1 h transfer lifetime
        // (R2-R10-02 rework 2, F1): a grant at `required_wall_ms()` buys the
        // whole model, a grant above the model buys bounded slack -- the
        // model plus half the model, at least 1,000 ms -- never the whole
        // grant (CAND-R10-02-R2-F1), and an unbounded `u64::MAX` grant buys
        // the same proportional bound (rework 1, F1). The lifetime still
        // bounds the transfer slot
        // (see `expire_for_finish` above); it never bound the finish's own
        // wall. A grant that overflows the clock falls back to the model
        // instead of disabling the check: a `None` here used to mean "no
        // deadline at all", so an already-passed deadline fails closed
        // instead (round 11, L-5).
        let deadline = deadline_instant(entered, deadline_ms, model_ms);
        // A transfer that keeps running out of wall gets three sub-estimate
        // assemblies and then only refusals: a cheap frame must not buy
        // repeated CPU. Every sub-estimate failure counts, whatever its grant,
        // and only a funded attempt (a grant at the body's estimate) clears the
        // count — capped at `FUNDED_ASSEMBLY_LIMIT` runs, after which the
        // transfer freezes (R-10 rounds 13/14/15). The chunks are never
        // released by a refusal: a refusal must not destroy a body the caller
        // paid to transfer.
        let (refusals, estimate, funded_runs, attempts) =
            self.transfers.get(&object).map_or((0, 0, 0, 0), |active| {
                (
                    active.wall_refusals,
                    active.receiver.plan().assembly_wall_ms(),
                    active.funded_runs,
                    active.attempts,
                )
            });
        let funded = match throttle(
            call.budget.max_wall_ms,
            estimate,
            refusals,
            funded_runs,
            attempts,
        ) {
            // A state refusal, not a budget class: the transfer has spent its
            // assemblies, and the same frame is refused identically however it
            // is priced. `abort` is the way out.
            Throttle::Frozen => {
                return Err(Error::Bulk(
                    "finish is frozen: five assemblies used (attempt cap): abort",
                ))
            }
            Throttle::Run { funded } => funded,
        };
        // The attempt counters are updated once work is known to start, below.
        // The instant the assembly starts, not the instant the deadline was
        // built: `entered < deadline` held for every positive grant and turned
        // the documented "did no work" exemption into dead code
        // (R-10 round 16, #3).
        let started = std::time::Instant::now();
        // Attempts are counted only when work actually starts: a grant whose
        // deadline had already passed did no work and must not spend the
        // transfer's five-assembly allowance (R-10 round 11 M-2 preserved
        // under the round-16 cap). The sample is taken just before the call, so
        // a preemption in that gap can still count one attempt with no work
        // read; that direction is fail-closed and harms only the caller
        // (R-10 round 17, F11).
        if started < deadline {
            if let Some(active) = self.transfers.get_mut(&object) {
                active.attempts = active.attempts.saturating_add(1);
                if funded {
                    // A wider grant is a price the transfer has not refused, so
                    // three cheap failures must not make a body unfinishable
                    // once the host widens it (round 15, #3). The funded
                    // allowance is spent here, so repeating the same grant
                    // cannot loop.
                    active.wall_refusals = 0;
                    active.funded_runs = active.funded_runs.saturating_add(1);
                }
            }
        }
        let (body, body_hash) = {
            let active = self
                .transfers
                .get_mut(&object)
                .ok_or(Error::Bulk("no transfer is active"))?;
            match active.receiver.finish_within(Some(deadline)) {
                Ok(pair) => pair,
                Err(error) => {
                    // Every wall failure that did work counts, and the widest
                    // one is remembered. A refusal that never started (the
                    // deadline was already spent) did no work and is not
                    // evidence about the grant (round 11, M-2; round 16, #1).
                    if matches!(&error, Error::BudgetExceeded("wall")) && started < deadline {
                        active.wall_refusals = active.wall_refusals.saturating_add(1);
                    }
                    return Err(error);
                }
            }
        };
        let length = body.len() as u64;
        // The canonical content address is computed over the *redacted* image.
        // The raw hash covers the secret heap, so serving it would be the
        // offline equality oracle the domain provider refuses to publish
        // (round 4, H-1).
        // A body that is not an image has no address, and saying so is not a
        // degradation. A spent grant or a parser fault are, and the reply says
        // which (round 10, M-4).
        let spent = std::time::Instant::now() >= deadline;
        // The classification builds several body-sized projections and is not
        // fallible in the Infinity API, so a host bound that cannot cover them
        // must degrade the reply rather than allocate past its own bound
        // (R-10 round 16, M4). The assembled body is already resident and the
        // redaction path retains up to `CLASSIFY_BODY_COPIES` body-sized
        // buffers at its peak (measured), so the check uses that one number
        // (R-10 round 18, F1).
        let classify_room = self.max_live_bytes == 0
            || self
                .live_bytes()
                .saturating_add(CLASSIFY_BODY_COPIES.saturating_mul(length))
                <= self.max_live_bytes;
        // The pre-classification assignment is one pure decision
        // (`pre_classification_error`): a spent grant says `wall` and a
        // tight provider bound says `memory` before the body is ever
        // classified, so a non-image gets them too and no value here proves
        // image status (R2-R10-02 rework 2, F5).
        let (content, content_error) = match pre_classification_error(spent, classify_room) {
            Some(error) => (None, Some(error)),
            None => classify_body(&body, Some(deadline)),
        };
        self.transfers.remove(&object);
        // The window starts when the work ended, not when the call was stamped
        // before the assembly: a slow finish used to record a fresh body as
        // already old and release it on the next call (R-10 round 16, M2).
        // The kernel stamp is virtual while the work duration is real, so in
        // virtual mode the stamp is ahead of `now_ms`: the completed window
        // starts late (never early), which is the safe direction
        // (R-10 round 17, F3).
        let finished_ms = call
            .now_ms
            .saturating_add(entered.elapsed().as_millis() as u64);
        // A raw digest over a secret-bearing body is the value the domain
        // provider withholds from a redacting capability; `content` is the
        // redacted address and is enough (round 5 residual). The digest is
        // withheld whenever the BODY is — or may be — a secret-bearing image,
        // never merely because the caller asked for redaction (R2-BND-02):
        // the omission is computed from the body bytes here and recorded in
        // the digest reply, so a retransmitted marker re-serves the same
        // omission after the bytes are gone.
        let suppress = suppress_body_hash(&body, content_error);
        let reply = finished_reply(
            length,
            body_hash,
            content,
            content_error,
            call.redact,
            suppress,
        );
        self.last_finished.insert(
            object,
            FinishedTransfer {
                root,
                total,
                length,
                body_hash,
                content,
                content_error,
                suppress_body_hash: suppress,
                at_ms: finished_ms,
            },
        );
        self.completed.insert(
            object,
            CompletedTransfer {
                body: BulkBody {
                    body,
                    body_hash,
                    content,
                    content_error,
                },
                root,
                total,
                at_ms: finished_ms,
                // The reply this record is built from already ran the
                // classification inside its grant, so a replay recomputes it
                // at most once -- only while the address is still missing
                // and no recompute has been attempted, including one that
                // degraded to `wall` (recorded as `"wall-final"` once the
                // shot is spent; round 16, #5; R2-R10-02 review, F1/F3).
                recomputed: false,
                // The omission decision is stored with the record, so a
                // replay answers in O(1) without rescanning the resident
                // body (R2-R10-02 rework 2, F4).
                suppress_body_hash: suppress,
            },
        );
        Ok(reply)
    }
}

impl crate::kernel::Provider for BulkProvider {
    fn name(&self) -> &'static str {
        "bulk"
    }

    fn methods(&self) -> Vec<String> {
        ["plan", "put", "missing", "finish", "abort"]
            .iter()
            .map(|method| method.to_string())
            .collect()
    }

    fn has_method(&self, method: &str) -> bool {
        matches!(method, "plan" | "put" | "missing" | "finish" | "abort")
    }

    fn mutating(&self, method: &str) -> bool {
        // `missing` reads the receiver's state and refreshes the liveness stamp;
        // it never consumes a chunk or a body, so a read-only capability may call
        // it (round 4, L-1).
        method != "missing"
    }

    /// A revoked capability must not leave state behind: the chunks (up to the
    /// protocol ceiling), a completed body and the digest reply would stay
    /// resident for the life of the process (round 3, F1; round 5, F1).
    fn on_drop(&mut self, object: u64, _cap: crate::cap::CapId) {
        self.transfers.remove(&object);
        self.completed.remove(&object);
        self.last_finished.remove(&object);
    }

    fn invoke(&mut self, object: u64, call: &Call) -> Result<Response> {
        self.calls = self.calls.saturating_add(1);
        match call.method.as_str() {
            "plan" => self.plan_method(object, call),
            "put" => self.put_method(object, call),
            "missing" => self.missing_method(object, call),
            "finish" => self.finish_method(object, call),
            "abort" => self.abort_method(object, call),
            other => Err(Error::MethodNotGranted {
                method: other.to_string(),
            }),
        }
    }
}

/// A body split into frames, for a caller that drives the transfer itself.
pub struct BulkTransfer {
    sender: BulkSender,
}

impl BulkTransfer {
    /// Plan a body for sending.
    pub fn new(body: Vec<u8>, chunk: usize) -> Result<Self> {
        Self::new_with_context(body, chunk, &[])
    }

    /// Plan a body bound to `context` for sending.
    ///
    /// Matches [`BulkProvider::with_context`]; a provider bound to a context
    /// refuses a plan built without it (R-10 round 16, L10).
    pub fn new_with_context(body: Vec<u8>, chunk: usize, context: &[u8]) -> Result<Self> {
        Ok(Self {
            sender: BulkSender::new_with_context(body, chunk, context)?,
        })
    }

    /// The plan frame, which opens the transfer.
    pub fn plan_frame(&self) -> Vec<u8> {
        self.sender.plan().encode()
    }

    /// One chunk frame.
    pub fn chunk_frame(&self, index: u32) -> Result<Vec<u8>> {
        self.sender.frame_at(index)
    }

    /// The finish marker.
    pub fn finish_frame(&self) -> Vec<u8> {
        BulkFinish::new(self.sender.plan()).encode()
    }

    /// The plan.
    pub fn plan(&self) -> &BulkPlan {
        self.sender.plan()
    }
}

/// Bytes one open transfer reserves: the body, the assembly buffer and the
/// plan's hash vector.
///
/// The plan is retained for the whole transfer (32 bytes per chunk plus the
/// header), so a bound that counts only the body under-reports a maximal
/// one-byte-chunk plan by up to 66x (66 charged bytes per stored byte:
/// 2 x body + two 32-byte hash copies; round 10, M-1; R-10 rounds 17-18).
fn reserved_bytes(plan: &BulkPlan, received: u64) -> u64 {
    // The footprint is what is stored plus the assembly buffer a `finish`
    // allocates, and the assembly can only ever hold a complete body: reserving
    // `2 x received` is exact at the finish and never under-counts. Charging
    // `2 x total` from the plan instead let an announced-but-unpaid plan hold the
    // provider-wide bound for the whole idle window (R-10 round 18, #1).
    // Two copies of the per-chunk hash vector are retained per transfer
    // (`ActiveTransfer.plan` and the receiver's own `BulkPlan`), and the `plan`
    // call itself builds a third from the frame before either is stored.
    // Charging the per-chunk vector twice (and the shared 53-byte header once)
    // bounds the resident footprint of an open transfer instead of
    // under-counting it (R-10 round 13, F3; round 15, F4/L3), and the bound
    // context is retained by both copies, so it is charged twice as well
    // (R-10 round 16, L6). The receiver's missing-index `BTreeSet` is **not**
    // charged; it is part of the documented estimate (R-10 round 17, F9).
    received
        .saturating_mul(2)
        .saturating_add(PLAN_OVERHEAD)
        .saturating_add(64u64.saturating_mul(plan.chunk_count() as u64))
        .saturating_add(2u64.saturating_mul(plan.context.len() as u64))
}

fn check_chunk_size(chunk: usize) -> Result<()> {
    if chunk == 0 || chunk > MAX_CHUNK {
        return Err(Error::Bulk("chunk size is outside the supported range"));
    }
    Ok(())
}

fn expected_chunks(total: u64, chunk: usize) -> Result<u32> {
    // This is the division sink for every ceiling check: a zero chunk panicked
    // here, and the guard had been left to each caller (round 3, F10).
    check_chunk_size(chunk)?;
    if total == 0 {
        return Ok(0);
    }
    let chunk = chunk as u64;
    let count = total.div_ceil(chunk);
    if count > MAX_CHUNKS as u64 {
        return Err(Error::Bulk("plan declares too many chunks"));
    }
    Ok(count as u32)
}

fn hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn hex8(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(16);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod receiver_tests {
    use super::*;
    use std::time::Instant;

    /// A page over the missing set is O(page): a complete maximal plan used to
    /// walk every chunk per empty `missing` call (R-10 round 16, M3).
    #[test]
    fn a_page_over_a_complete_plan_does_not_scan_every_chunk() {
        let chunks = MAX_CHUNKS as usize;
        let plan = BulkPlan::new(&vec![0u8; chunks], 1).expect("plan");
        let mut receiver = BulkReceiver::new(plan).expect("receiver");
        for index in 0..chunks as u32 {
            receiver.received.insert(index, vec![0u8; 1]);
        }
        receiver.missing.clear();
        let started = Instant::now();
        for _ in 0..1_000 {
            assert!(receiver.missing_page(MISSING_PAGE).is_empty());
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "1 000 pages over a complete plan took {elapsed:?}"
        );
    }
}

#[cfg(test)]
mod throttle_tests {
    use super::{
        finish_deadline_for, pre_classification_error, reset_suppress_body_hash_calls,
        set_test_classifier, suppress_body_hash, suppress_body_hash_calls, throttle, BulkBody,
        BulkFinish, BulkPlan, BulkProvider, BulkReceiver, BulkTransfer, CompletedTransfer,
        TestClassifier, Throttle, FUNDED_ASSEMBLY_LIMIT, MAX_TRANSFER_LIFETIME_MS,
        WALL_REFUSAL_LIMIT,
    };
    use crate::kernel::Provider;
    use crate::value::{Call, Response, Value};

    /// A grant at the body's estimate runs up to a spent-once allowance; every
    /// grant below it is counted, and escalating one millisecond at a time
    /// reaches the freeze instead of buying another full assembly each step
    /// (R-10 round 13, F1; the allowance is round 14, F1).
    #[test]
    fn the_wall_throttle_funds_the_estimate_and_counts_everything_below_it() {
        // A grant that can pay the estimate runs, however many failures came
        // before it, and at equality too.
        assert_eq!(
            throttle(8_000, 132, 0, 0, 0),
            Throttle::Run { funded: true }
        );
        assert_eq!(throttle(132, 132, 0, 0, 0), Throttle::Run { funded: true });
        assert_eq!(
            throttle(132, 132, WALL_REFUSAL_LIMIT, 0, 0),
            Throttle::Run { funded: true }
        );
        // The funded allowance is spent: no grant buys an assembly, not even a
        // smaller one (R-10 round 16, M1). The freeze is monotone.
        assert_eq!(
            throttle(132, 132, 0, FUNDED_ASSEMBLY_LIMIT, 0),
            Throttle::Frozen
        );
        assert_eq!(
            throttle(8_000, 132, 0, FUNDED_ASSEMBLY_LIMIT, 0),
            Throttle::Frozen
        );
        assert_eq!(
            throttle(131, 132, 0, FUNDED_ASSEMBLY_LIMIT, 0),
            Throttle::Frozen
        );
        // The total attempt cap prevents a funded reset from renewing cheap
        // attempts: five assemblies per transfer, then only `abort`.
        let cap = WALL_REFUSAL_LIMIT.saturating_add(FUNDED_ASSEMBLY_LIMIT);
        assert_eq!(throttle(131, 132, 0, 1, cap), Throttle::Frozen);
        assert_eq!(throttle(132, 132, 0, 1, cap), Throttle::Frozen);
        // One millisecond below the estimate is not a price: it runs, is
        // counted, and clears nothing.
        assert_eq!(throttle(131, 132, 0, 0, 0), Throttle::Run { funded: false });
        assert_eq!(throttle(1, 132, 0, 0, 0), Throttle::Run { funded: false });
        assert_eq!(throttle(2, 132, 1, 0, 0), Throttle::Run { funded: false });
        assert_eq!(throttle(3, 132, 2, 0, 0), Throttle::Run { funded: false });
        // The escalation freezes at the third counted failure.
        assert_eq!(throttle(3, 132, WALL_REFUSAL_LIMIT, 0, 0), Throttle::Frozen);
        assert_eq!(
            throttle(131, 132, WALL_REFUSAL_LIMIT, 0, 0),
            Throttle::Frozen
        );
        // No transfer at all reads as an estimate of zero, so the attempt runs
        // and the state check answers `rpc/bulk`.
        assert_eq!(throttle(0, 0, 0, 0, 0), Throttle::Run { funded: true });
    }

    /// A finish whose `now_ms` is past the idle window still finds its paid
    /// chunks: a long assembly must not be destroyed by the window it was
    /// running through (R-10 round 16, M2).
    #[test]
    fn a_long_finish_does_not_destroy_the_chunks_it_paid_for() {
        use crate::bulk::{BulkTransfer, TRANSFER_IDLE_MS};
        let transfer = BulkTransfer::new(vec![7u8; 10], 1_024).expect("transfer");
        let mut provider = BulkProvider::new();
        provider
            .invoke(
                0,
                &Call::new("plan", Vec::new()).with_payload(transfer.plan_frame()),
            )
            .expect("plan");
        provider
            .invoke(
                0,
                &Call::new("put", Vec::new()).with_payload(transfer.chunk_frame(0).expect("chunk")),
            )
            .expect("chunk");
        provider.transfers.get_mut(&0).expect("transfer").last_ms = 0;
        let mut finish = Call::new("finish", Vec::new()).with_payload(transfer.finish_frame());
        finish.now_ms = TRANSFER_IDLE_MS + 1;
        provider
            .invoke(0, &finish)
            .expect("the idle rule does not apply to finish");
    }

    /// A spent funded allowance freezes every grant, including a cheaper one:
    /// the old fallback let `estimate - 1` run after an estimate grant was
    /// refused (R-10 round 16, M1). The provider keeps the paid chunks.
    #[test]
    fn a_spent_funded_allowance_refuses_a_cheaper_grant_too() {
        use crate::bulk::{BulkTransfer, FUNDED_ASSEMBLY_LIMIT};
        let transfer = BulkTransfer::new(vec![1u8], 1_024).expect("transfer");
        let mut provider = BulkProvider::new();
        provider
            .invoke(
                0,
                &Call::new("plan", Vec::new()).with_payload(transfer.plan_frame()),
            )
            .expect("plan");
        provider
            .invoke(
                0,
                &Call::new("put", Vec::new()).with_payload(transfer.chunk_frame(0).expect("chunk")),
            )
            .expect("chunk");
        provider
            .transfers
            .get_mut(&0)
            .expect("transfer")
            .funded_runs = FUNDED_ASSEMBLY_LIMIT;
        let mut finish = Call::new("finish", Vec::new()).with_payload(transfer.finish_frame());
        finish.budget.max_wall_ms = 1;
        let error = provider
            .invoke(0, &finish)
            .expect_err("the spent allowance freezes the transfer");
        assert_eq!(error.code(), "rpc/bulk", "{error}");
        assert!(
            provider.transfers.contains_key(&0),
            "a freeze keeps the body the caller paid for"
        );
    }

    /// The two views must agree: an empty missing set over an empty map is
    /// not a complete transfer (R-10 round 18, F3).
    #[test]
    fn is_complete_requires_both_the_missing_set_and_the_map() {
        let plan = BulkPlan::new(&[0u8; 16], 4).expect("plan");
        let mut receiver = BulkReceiver::new(plan).expect("receiver");
        receiver.missing.clear();
        assert!(
            !receiver.is_complete(),
            "an empty missing set over an empty map is not complete"
        );
    }

    /// A `memory`-degraded reply is not terminal: once the provider has room
    /// again (another object released), a replay recomputes the address
    /// (R-10 round 18, F2).
    #[test]
    fn a_memory_reply_recovers_when_the_provider_has_room() {
        use crate::bulk::{BulkTransfer, CLASSIFY_BODY_COPIES, COMPLETED_IDLE_MS};
        let y = vec![0u8; 200_000];
        let x = vec![0u8; 10_000];
        let transfer = BulkTransfer::new(y.clone(), 1 << 20).expect("transfer");
        let plan = transfer.plan();
        let needed_ms = plan
            .total()
            .div_ceil(crate::bulk::FINISH_BYTES_PER_MS)
            .saturating_add(plan.classification_wall_ms())
            .max(1);
        let bound = CLASSIFY_BODY_COPIES
            .saturating_mul(plan.total())
            .saturating_add(x.len() as u64)
            .saturating_sub(1);
        let mut provider = BulkProvider::new().with_max_live_bytes(bound);
        for (object, body) in [(0u64, y.clone()), (1u64, x.clone())] {
            // The stored omission is what a real finish would have recorded
            // for this body and error (R2-R10-02 rework 2, F4).
            let suppress = suppress_body_hash(&body, Some("wall"));
            provider.completed.insert(
                object,
                CompletedTransfer {
                    body: BulkBody {
                        body_hash: *blake3::hash(&body).as_bytes(),
                        body,
                        content: None,
                        content_error: Some("wall"),
                    },
                    root: plan.root(),
                    total: if object == 0 {
                        plan.total()
                    } else {
                        x.len() as u64
                    },
                    at_ms: COMPLETED_IDLE_MS,
                    recomputed: false,
                    suppress_body_hash: suppress,
                },
            );
        }
        let mut request = Call::new("finish", Vec::new()).with_payload(transfer.finish_frame());
        request.now_ms = COMPLETED_IDLE_MS;
        request.budget.max_wall_ms = needed_ms;
        provider.invoke(0, &request).expect("the replay answers");
        assert!(
            !provider.completed.get(&0).expect("record").recomputed,
            "the first replay has no room"
        );
        // Another object releases its body: the provider now has room.
        provider.take_body(1).expect("the other body is taken");
        provider
            .invoke(0, &request)
            .expect("the second replay answers");
        assert!(
            provider.completed.get(&0).expect("record").recomputed,
            "a replay with room recomputes after a memory degradation"
        );
    }

    /// A `wall`-degraded reply is recomputed only when the provider bound can
    /// cover the replay's extra projections: the replay must not allocate past
    /// the operator's bound, and must not spend the one-shot recompute
    /// (R-10 round 17, M1).
    #[test]
    fn a_wall_replay_respects_the_provider_bound() {
        use crate::bulk::{BulkTransfer, COMPLETED_IDLE_MS, FINISH_BYTES_PER_MS};
        let body = vec![0u8; 200_000];
        let transfer = BulkTransfer::new(body.clone(), 1 << 20).expect("transfer");
        let plan = transfer.plan();
        let needed_ms = plan
            .total()
            .div_ceil(FINISH_BYTES_PER_MS)
            .saturating_add(plan.classification_wall_ms())
            .max(1);
        let seed = |provider: &mut BulkProvider| {
            provider.completed.insert(
                0,
                CompletedTransfer {
                    body: BulkBody {
                        body_hash: *blake3::hash(&body).as_bytes(),
                        body: body.clone(),
                        content: None,
                        content_error: Some("wall"),
                    },
                    root: plan.root(),
                    total: plan.total(),
                    at_ms: COMPLETED_IDLE_MS,
                    recomputed: false,
                    // What a real finish would have recorded for this body
                    // and error (R2-R10-02 rework 2, F4).
                    suppress_body_hash: suppress_body_hash(&body, Some("wall")),
                },
            );
        };
        // The completion bound cannot cover the replay's two extra copies.
        let mut tight = BulkProvider::new().with_max_live_bytes(plan.required_live_bytes());
        seed(&mut tight);
        let mut request = Call::new("finish", Vec::new()).with_payload(transfer.finish_frame());
        request.now_ms = COMPLETED_IDLE_MS;
        request.budget.max_wall_ms = needed_ms;
        let reply = tight.invoke(0, &request).expect("the replay answers");
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert_eq!(
            entries.get("content_error"),
            Some(&Value::text("memory")),
            "the replay respected the bound: {entries:?}"
        );
        assert!(
            !tight.completed.get(&0).expect("record").recomputed,
            "a bounded replay does not spend the one-shot recompute"
        );

        // A bound that covers the classification runs it.
        let mut roomy =
            BulkProvider::new().with_max_live_bytes(plan.required_classification_bytes());
        seed(&mut roomy);
        roomy.invoke(0, &request).expect("the replay answers");
        assert!(
            roomy.completed.get(&0).expect("record").recomputed,
            "a replay with room recomputes"
        );
    }

    /// The completed window starts at the end of the work, so a finish whose
    /// assembly took real time is not recorded as already old
    /// (R-10 round 17, F14).
    #[test]
    fn a_completed_body_is_stamped_after_the_work() {
        use crate::bulk::BulkTransfer;
        let transfer = BulkTransfer::new(vec![0u8; 16 << 20], 1 << 20).expect("transfer");
        let mut provider = BulkProvider::new();
        provider
            .invoke(
                0,
                &Call::new("plan", Vec::new()).with_payload(transfer.plan_frame()),
            )
            .expect("plan");
        for index in 0..transfer.plan().chunk_count() {
            provider
                .invoke(
                    0,
                    &Call::new("put", Vec::new())
                        .with_payload(transfer.chunk_frame(index).expect("chunk")),
                )
                .expect("chunk");
        }
        let mut finish = Call::new("finish", Vec::new()).with_payload(transfer.finish_frame());
        finish.now_ms = 0;
        finish.budget.max_wall_ms = 60_000;
        provider.invoke(0, &finish).expect("finish");
        let at_ms = provider.completed.get(&0).expect("record").at_ms;
        assert!(
            at_ms > 0,
            "the stamp includes the real assembly duration, got {at_ms}"
        );
    }

    /// The five-assembly cap is enforced at the call site, not only in the
    /// throttle function (R-10 round 17, F15).
    #[test]
    fn a_seeded_attempt_cap_freezes_a_funded_grant() {
        use crate::bulk::{BulkTransfer, FUNDED_ASSEMBLY_LIMIT, WALL_REFUSAL_LIMIT};
        let transfer = BulkTransfer::new(vec![1u8], 1_024).expect("transfer");
        let mut provider = BulkProvider::new();
        provider
            .invoke(
                0,
                &Call::new("plan", Vec::new()).with_payload(transfer.plan_frame()),
            )
            .expect("plan");
        provider
            .invoke(
                0,
                &Call::new("put", Vec::new()).with_payload(transfer.chunk_frame(0).expect("chunk")),
            )
            .expect("chunk");
        provider.transfers.get_mut(&0).expect("transfer").attempts =
            WALL_REFUSAL_LIMIT.saturating_add(FUNDED_ASSEMBLY_LIMIT);
        let mut finish = Call::new("finish", Vec::new()).with_payload(transfer.finish_frame());
        finish.budget.max_wall_ms = 60_000;
        let error = provider
            .invoke(0, &finish)
            .expect_err("the attempt cap freezes a funded grant too");
        assert_eq!(error.code(), "rpc/bulk", "{error}");
        assert!(
            error.to_string().contains("attempt cap"),
            "the refusal names the attempt cap: {error}"
        );
    }

    /// A `wall`-degraded reply is not final while the body is resident: one
    /// replay that can pay recomputes the address, and the record then refuses
    /// to run the pass again, so a replay loop cannot buy repeated redactions
    /// (R-10 round 16, #5). The fixture is the recorded state a spent grant
    /// leaves behind; the entry point is the real `finish` method.
    #[test]
    fn a_wall_degraded_reply_is_recomputed_once() {
        let module =
            crate::domain::module_from_source("[app]\nname = \"bulk-r16\"\n", "bulk-r16.active")
                .expect("module");
        let image = active_infinity::encode(&module).expect("encode");
        let plan = BulkPlan::new(&image, 4_096).expect("plan");
        let mut provider = BulkProvider::new();
        // The stored omission is what a real finish would have recorded for
        // this body and error (R2-R10-02 rework 2, F4).
        let suppress = suppress_body_hash(&image, Some("wall"));
        provider.completed.insert(
            0,
            CompletedTransfer {
                body: BulkBody {
                    body_hash: *blake3::hash(&image).as_bytes(),
                    body: image,
                    // The state a spent grant records: the address was never
                    // computed, and the reply says why.
                    content: None,
                    content_error: Some("wall"),
                },
                root: plan.root(),
                total: plan.total(),
                at_ms: 0,
                recomputed: false,
                suppress_body_hash: suppress,
            },
        );
        let marker = BulkFinish::new(&plan).encode();
        let mut request = Call::new("finish", Vec::new()).with_payload(marker.clone());
        request.now_ms = 1;

        let reply = provider.invoke(0, &request).expect("the replay answers");
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert!(
            entries.contains_key("content"),
            "the replay that can pay recomputes the address: {entries:?}"
        );
        assert!(
            !entries.contains_key("content_error"),
            "a recomputed address has no error: {entries:?}"
        );
        let recomputed = provider
            .completed
            .get(&0)
            .expect("the record survives the replay")
            .body
            .content;
        assert!(recomputed.is_some(), "the address is recorded");

        // Break the body and mark the reply degraded again without clearing the
        // one-shot flag: the shipped fast path must not run the pass again.
        // The degraded value is the terminal one a spent recompute records
        // (R2-R10-02 rework 2, F2); the stored omission stays the one the
        // real image recorded, even though the broken bytes would scan clean
        // (rework 2, F4).
        {
            let done = provider.completed.get_mut(&0).expect("record");
            done.body.body = vec![0u8; 8];
            done.body.content = None;
            done.body.content_error = Some("wall-final");
        }
        let reply = provider.invoke(0, &request).expect("the second replay");
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert_eq!(
            entries.get("content_error"),
            Some(&Value::text("wall-final")),
            "one recomputation per transfer, not one per replay: the spent address is terminal"
        );
    }

    /// The recompute gate must refuse a replay that cannot pay for the
    /// body-sized classification: a 45-byte frame with a 1 ms grant used to
    /// start an unbounded pass (R-10 round 15, F6).
    #[test]
    fn a_replay_that_cannot_pay_does_not_start_the_classification() {
        let image = vec![0u8; 200_000];
        let suppress = suppress_body_hash(&image, Some("wall"));
        let plan = BulkPlan::new(&image, 4_096).expect("plan");
        assert!(
            plan.total()
                .div_ceil(crate::bulk::FINISH_BYTES_PER_MS)
                .max(1)
                > 1,
            "the fixture needs more than one millisecond"
        );
        let needed_ms = plan
            .total()
            .div_ceil(crate::bulk::FINISH_BYTES_PER_MS)
            .saturating_add(plan.classification_wall_ms())
            .max(1);
        let mut provider = BulkProvider::new();
        provider.completed.insert(
            0,
            CompletedTransfer {
                body: BulkBody {
                    body_hash: *blake3::hash(&image).as_bytes(),
                    body: image,
                    content: None,
                    content_error: Some("wall"),
                },
                root: plan.root(),
                total: plan.total(),
                at_ms: 0,
                recomputed: false,
                // What a real finish would have recorded for this body and
                // error (R2-R10-02 rework 2, F4).
                suppress_body_hash: suppress,
            },
        );
        let marker = BulkFinish::new(&plan).encode();
        let mut tight = Call::new("finish", Vec::new()).with_payload(marker.clone());
        tight.now_ms = 1;
        tight.budget.max_wall_ms = 1;

        let reply = provider.invoke(0, &tight).expect("the replay answers");
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert_eq!(
            entries.get("content_error"),
            Some(&Value::text("wall")),
            "a grant that cannot pay leaves the reply degraded: {entries:?}"
        );
        assert!(
            !provider.completed.get(&0).expect("record").recomputed,
            "the classification did not start"
        );

        // A grant that can pay runs the pass once and records it.
        let mut paid = Call::new("finish", Vec::new()).with_payload(marker);
        paid.now_ms = 1;
        paid.budget.max_wall_ms = needed_ms;
        provider.invoke(0, &paid).expect("the paying replay");
        assert!(
            provider.completed.get(&0).expect("record").recomputed,
            "the paying replay recomputes"
        );
    }

    /// A dense image of 2,000 one-byte secret nodes (R2-R10-02 probe fixture).
    ///
    /// The redaction is node-bound, not byte-bound: `redact_image` over this
    /// image takes ~2.3 s (probe `f1-r2r1002-probe2-native.log`: 2.64 s for a
    /// 132 ms grant, 20x, under the old 12 us/node model). The corrected
    /// model grants ~3.7 s for it (R2-R10-02 review, F2).
    fn dense_secret_image(count: usize) -> Vec<u8> {
        use active_infinity::{encode, InfinityModule, Inode};
        let mut module = InfinityModule::new();
        let mut fields = Vec::new();
        for index in 0..count {
            let secret = module.push(Inode::Secret(format!("s{index}").as_str().into()));
            fields.push((format!("f{index}"), secret));
        }
        let root = module.push(Inode::Table { fields });
        module.set_root(Some(root));
        encode(&module).expect("encode")
    }

    /// Drive a whole transfer through `provider` and time the finish.
    fn drive_finish_with(
        image: &[u8],
        wall_ms: u64,
        mut provider: BulkProvider,
    ) -> (std::time::Duration, Response, BulkProvider) {
        let transfer = BulkTransfer::new(image.to_vec(), 256 * 1024).expect("transfer");
        provider
            .invoke(
                0,
                &Call::new("plan", Vec::new()).with_payload(transfer.plan_frame()),
            )
            .expect("plan");
        for index in 0..transfer.plan().chunk_count() {
            provider
                .invoke(
                    0,
                    &Call::new("put", Vec::new())
                        .with_payload(transfer.chunk_frame(index).expect("chunk")),
                )
                .expect("chunk");
        }
        let mut finish = Call::new("finish", Vec::new()).with_payload(transfer.finish_frame());
        finish.now_ms = 1;
        finish.budget.max_wall_ms = wall_ms;
        let started = std::time::Instant::now();
        let reply = provider.invoke(0, &finish).expect("finish");
        (started.elapsed(), reply, provider)
    }

    /// Drive a whole transfer through the provider and time the finish.
    fn drive_finish(image: &[u8], wall_ms: u64) -> (std::time::Duration, Response, BulkProvider) {
        drive_finish_with(image, wall_ms, BulkProvider::new())
    }

    /// Classification runs with no deadline: a finish granted a 100 ms wall
    /// over a dense image must degrade to `wall`, not run the whole ~2.3 s
    /// redaction past its grant (R2-R10-02).
    ///
    /// Pre-fix this fails: the reply carries the content address after ~2.6 s,
    /// 26x the grant. The elapsed bound is deliberately loose (one redaction
    /// phase): the deadline is observed between phases, so the overrun is
    /// bounded to a single phase, not to zero.
    #[test]
    fn a_classification_past_its_deadline_degrades_to_wall() {
        let image = dense_secret_image(2_000);
        let plan = BulkPlan::new(&image, 256 * 1024).expect("plan");
        let estimate = plan.assembly_wall_ms();
        let (elapsed, reply, provider) = drive_finish(&image, 100);
        println!(
            "R2-R10-02 initial finish: bytes={} estimate={estimate}ms grant=100ms elapsed={elapsed:?}",
            image.len()
        );
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert_eq!(
            entries.get("content_error"),
            Some(&Value::text("wall")),
            "a finish whose grant expires mid-classification degrades: {entries:?}"
        );
        assert!(
            !entries.contains_key("content"),
            "no address when the classification did not finish: {entries:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "the deadline bounds classification to one phase, not the whole pass: {elapsed:?}"
        );
        let done = provider.completed.get(&0).expect("record");
        assert_eq!(
            done.body.content_error(),
            Some("wall"),
            "the record says the reply degraded"
        );
        assert!(
            !done.recomputed,
            "a wall-degraded reply stays recomputable for a later grant"
        );
    }

    /// The completed-branch recompute is one shot, and a wall-degraded
    /// attempt spends it (R2-R10-02 review, F1): the first replay that can
    /// pay runs the pass once, and later replays -- identical or wider --
    /// must not run it again. The 2,000-secret fixture is the slowest shape
    /// the estimator prices, so the first replay's elapsed time proves the
    /// pass ran and the later replays' elapsed times prove they did not; a
    /// wall outcome needs a shape the estimator under-prices, and the
    /// corrected model covers every reachable one on this host (see the
    /// record), so the loop closure -- not a wall outcome -- is what this
    /// test pins.
    #[test]
    fn a_recompute_runs_once_and_later_replays_do_not_run_the_pass() {
        let image = dense_secret_image(2_000);
        // The stored omission is what a real finish would have recorded for
        // this body and error (R2-R10-02 rework 2, F4).
        let suppress = suppress_body_hash(&image, Some("wall"));
        let plan = BulkPlan::new(&image, 256 * 1024).expect("plan");
        let needed_ms = plan
            .total()
            .div_ceil(crate::bulk::FINISH_BYTES_PER_MS)
            .saturating_add(plan.classification_wall_ms())
            .max(1);
        let mut provider = BulkProvider::new();
        provider.completed.insert(
            0,
            CompletedTransfer {
                body: BulkBody {
                    body_hash: *blake3::hash(&image).as_bytes(),
                    body: image,
                    content: None,
                    content_error: Some("wall"),
                },
                root: plan.root(),
                total: plan.total(),
                at_ms: 0,
                recomputed: false,
                suppress_body_hash: suppress,
            },
        );
        let marker = BulkFinish::new(&plan).encode();

        // The first replay that can pay runs the pass once and records it.
        let mut paid = Call::new("finish", Vec::new()).with_payload(marker.clone());
        paid.now_ms = 1;
        paid.budget.max_wall_ms = needed_ms;
        let started = std::time::Instant::now();
        let reply = provider.invoke(0, &paid).expect("the paying replay");
        let elapsed = started.elapsed();
        println!("R2-R10-02 rework 1 recompute: needed_ms={needed_ms} elapsed={elapsed:?}");
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert!(
            entries.contains_key("content"),
            "the paying replay recomputes the address: {entries:?}"
        );
        assert!(
            provider.completed.get(&0).expect("record").recomputed,
            "the paying replay records the recompute"
        );
        assert!(
            elapsed > std::time::Duration::from_secs(1),
            "the first replay ran the pass: {elapsed:?}"
        );

        // An identical replay must not run the pass again.
        let mut again = Call::new("finish", Vec::new()).with_payload(marker.clone());
        again.now_ms = 1;
        again.budget.max_wall_ms = needed_ms;
        let started = std::time::Instant::now();
        let reply = provider.invoke(0, &again).expect("the identical replay");
        let elapsed = started.elapsed();
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert!(
            entries.contains_key("content"),
            "the identical replay still answers the address: {entries:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "the identical replay did not re-run the pass: {elapsed:?}"
        );

        // A slowly widened sequence must not run it either: widening the
        // grant by 1 ms, then 10 ms, then to 60 s buys no second pass.
        for grant in [needed_ms + 1, needed_ms + 10, 60_000] {
            let mut wider = Call::new("finish", Vec::new()).with_payload(marker.clone());
            wider.now_ms = 1;
            wider.budget.max_wall_ms = grant;
            let started = std::time::Instant::now();
            let reply = provider.invoke(0, &wider).expect("the widened replay");
            let elapsed = started.elapsed();
            let Response::Value(Value::Map(entries)) = reply else {
                panic!("a map reply");
            };
            assert!(
                entries.contains_key("content"),
                "the widened replay still answers the address: {entries:?}"
            );
            assert!(
                elapsed < std::time::Duration::from_millis(500),
                "a widened replay (grant={grant}ms) did not re-run the pass: {elapsed:?}"
            );
        }
        assert!(
            provider.completed.get(&0).expect("record").recomputed,
            "the one shot stays spent"
        );
    }

    /// A caller that pays the documented funded estimate must finish
    /// (R2-R10-02 review, F2): the 2,000-secret fixture finished with
    /// exactly `assembly_wall_ms()` returns `wall` before the model fix
    /// (the old estimate was ~132 ms against a ~2.3 s redaction) and the
    /// content address after it.
    #[test]
    fn a_dense_secret_image_finishes_at_its_funded_estimate() {
        let image = dense_secret_image(2_000);
        let plan = BulkPlan::new(&image, 256 * 1024).expect("plan");
        let estimate = plan.assembly_wall_ms();
        let (elapsed, reply, _) = drive_finish(&image, estimate);
        println!(
            "R2-R10-02 rework 1 funded estimate: bytes={} estimate={estimate}ms elapsed={elapsed:?}",
            image.len()
        );
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert!(
            entries.contains_key("content"),
            "a grant at the funded estimate finishes: {entries:?}"
        );
        assert!(
            !entries.contains_key("content_error"),
            "no degradation at the funded estimate: {entries:?}"
        );
    }

    /// The recommended sizing must finish too (R2-R10-02 review, F2):
    /// the same fixture at `required_wall_ms()` carries the address.
    #[test]
    fn a_dense_secret_image_finishes_at_required_wall_ms() {
        let image = dense_secret_image(2_000);
        let plan = BulkPlan::new(&image, 256 * 1024).expect("plan");
        let required = plan.required_wall_ms();
        let (elapsed, reply, _) = drive_finish(&image, required);
        println!(
            "R2-R10-02 rework 1 required wall: bytes={} required={required}ms elapsed={elapsed:?}",
            image.len()
        );
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert!(
            entries.contains_key("content"),
            "a grant at the recommended sizing finishes: {entries:?}"
        );
        assert!(
            !entries.contains_key("content_error"),
            "no degradation at the recommended sizing: {entries:?}"
        );
    }

    /// `content_error` semantics are wire-visible (docs/spec/wire.md): a
    /// wall-degraded reply says `wall`, which is distinguishable from a
    /// body that is not an image (`content_error` absent). A peer must never
    /// read a `wall` reply as "not an image" (R2-R10-02 review, F3).
    #[test]
    fn a_wall_reply_is_distinguishable_from_a_non_image() {
        // Wall: the dense-secret fixture finished with a 100 ms grant.
        let image = dense_secret_image(2_000);
        let (_, reply, _) = drive_finish(&image, 100);
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert_eq!(
            entries.get("content_error"),
            Some(&Value::text("wall")),
            "a wall reply names the reason: {entries:?}"
        );
        assert!(
            !entries.contains_key("content"),
            "no address when the classification did not finish: {entries:?}"
        );
        // Non-image: zero bytes finish with no error and no address.
        let plain = vec![0u8; 10_000];
        let (_, reply, _) = drive_finish(&plain, 60_000);
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert!(
            !entries.contains_key("content_error"),
            "a non-image carries no error: {entries:?}"
        );
        assert!(
            !entries.contains_key("content"),
            "a non-image carries no address: {entries:?}"
        );
    }

    /// The audit's fixture (r10_probes.rs `measure_classify_wall_vs_grants`):
    /// 20,000 plain string entries, 1,727,152 bytes, 7 chunks.
    fn audit_plain_image() -> Vec<u8> {
        let mut source = String::from("[app]\nname = \"bulk-r10-measure\"\n[data]\n");
        for index in 0..20_000 {
            source.push_str(&format!("k{index} = \"v{index} value {index}\"\n"));
        }
        let module =
            crate::domain::module_from_source(&source, "bulk-r10-measure.active").expect("module");
        active_infinity::encode(&module).expect("encode")
    }

    /// The audit's own fixture exercises the secret-free branch of the
    /// redaction: decode, the own-address hash and the canonical proof,
    /// with no `redact_image`. A grant sized from one verification pass
    /// must still degrade to `wall` rather than run the full pass to
    /// completion past the deadline (R2-R10-02; probe
    /// `f1-r2r1002-probe3-native.log`: 521 ms, 5.2x against a 100 ms grant).
    /// The finish assembly and verification cost a few verification passes,
    /// while the classification costs far more for this 20,000-entry image,
    /// so sizing the grant from the measured pass keeps the deadline inside
    /// the classification window on a loaded runner too: a fixed 50 ms grant
    /// once expired during assembly on macOS and turned the call into a
    /// budget error before classification started.
    #[test]
    fn a_plain_dense_image_past_its_deadline_degrades_to_wall() {
        let image = audit_plain_image();
        let plan = BulkPlan::new(&image, 256 * 1024).expect("plan");
        let estimate = plan.assembly_wall_ms();
        let verify_started = std::time::Instant::now();
        plan.verify(&image).expect("the image matches the plan");
        let verify_ms = u64::try_from(verify_started.elapsed().as_millis()).unwrap_or(50);
        // Ten verification passes give the assembly and verification several
        // times the grant they need; the 150 ms floor absorbs a scheduling
        // hiccup on a fast host without reaching the classification pass
        // (521 ms on the reference host for this fixture).
        let grant = verify_ms.saturating_mul(10).max(150);
        let (elapsed, reply, provider) = drive_finish(&image, grant);
        println!(
            "R2-R10-02 plain finish: bytes={} estimate={estimate}ms grant={grant}ms (verify={verify_ms}ms) elapsed={elapsed:?}",
            image.len()
        );
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert_eq!(
            entries.get("content_error"),
            Some(&Value::text("wall")),
            "a finish whose grant expires mid-classification degrades: {entries:?}"
        );
        assert!(
            !entries.contains_key("content"),
            "no address when the classification did not finish: {entries:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "the deadline bounds classification to one phase, not the whole pass: {elapsed:?}"
        );
        let done = provider.completed.get(&0).expect("record");
        assert_eq!(
            done.body.content_error(),
            Some("wall"),
            "the record says the reply degraded"
        );
        assert!(
            !done.recomputed,
            "a wall-degraded reply stays recomputable for a later grant"
        );
    }

    /// The finish deadline is the caller's grant, not the 1 h transfer
    /// lifetime (R2-R10-02 rework 2, F1): the 1 GiB plan prices at
    /// 67,116,982 ms (~18.6 h), which the old clamp cut to 3,600,000 ms. A
    /// grant above the model is bounded to the model's proportional bound,
    /// not honored in full (CAND-R10-02-R2-F1). No 18 h run: the helper is
    /// pure.
    #[test]
    fn a_funded_grant_is_not_clamped_to_the_transfer_lifetime() {
        let mut hashes = vec![[0u8; 32]; (1usize << 30) / (256 * 1024)];
        hashes[0] = [1u8; 32];
        let large = BulkPlan::from_hashes(256 * 1024, 1 << 30, hashes).expect("1 GiB plan");
        assert_eq!(large.assembly_wall_ms(), 67_116_982);
        assert_eq!(large.required_wall_ms(), 67_116_982);
        // The model itself exceeds the old 1 h clamp.
        assert!(
            large.required_wall_ms() > MAX_TRANSFER_LIFETIME_MS,
            "the 1 GiB model exceeds the 1 h lifetime"
        );
        // A u64::MAX grant buys the plan's proportional bound, not the
        // lifetime (rework 1, F1): the sentinel used to clamp to the model.
        assert_eq!(finish_deadline_for(&large, u64::MAX), 100_675_473);
        // A grant at the advertised estimate buys the whole model.
        assert_eq!(
            finish_deadline_for(&large, large.required_wall_ms()),
            67_116_982
        );
        // A grant below the model is the deadline: under-funded, degrades.
        assert_eq!(finish_deadline_for(&large, 100), 100);
        assert_eq!(finish_deadline_for(&large, 0), 0);
        // A grant above the model is bounded, not honored in full: the extra
        // is caller-funded slack for a slow host or model error, capped at
        // half the model (at least 1,000 ms). The first rework-2 shape cut
        // it to the model, and the docker-default leg proved that wrong (a
        // 60 s grant cut to the model of the day, ~4.9 s, walled the
        // classification-bound test while the pass took ~5.2 s under load);
        // the rework-2 correction then honored the whole grant, and that
        // pinned the bug this test used to assert
        // (`finish_deadline_for(&small, 60_000) == 60_000`): a 10^12 ms
        // grant bought a 10^12 ms deadline (CAND-R10-02-R2-F1). The bound
        // keeps the rework-2 lesson (half a model of slack) while capping
        // the head-of-line blocking at 1.5x the model.
        let small =
            BulkPlan::from_hashes(256 * 1024, 256 * 1024, vec![[0u8; 32]]).expect("small plan");
        assert!(
            small.assembly_wall_ms() < 60_000,
            "the small model is under a minute"
        );
        let small_model = small.assembly_wall_ms();
        assert_eq!(small_model, 16_487);
        let small_bound = small_model + (small_model / 2).max(1_000);
        assert_eq!(small_bound, 24_730);
        assert_eq!(finish_deadline_for(&small, 60_000), small_bound);
        // The sentinel buys the small plan's bound, not its model
        // (rework 1, F1).
        assert_eq!(finish_deadline_for(&small, u64::MAX), small_bound);
    }

    /// A grant above the model is bounded proportionally to the model
    /// (CAND-R10-02-R2-F1): the finish deadline is
    /// `min(grant, model + max(model / 2, 1_000))`, so no caller-funded
    /// grant can park the single-threaded provider for an arbitrary
    /// wall. A 1 GiB plan with a 10^12 ms grant gets at most 1.5x its
    /// model, not 10^12 ms. The rework-2 test pinned the opposite shape
    /// (`finish_deadline_for(&small, 60_000) == 60_000`); that assertion
    /// pinned the bug, not the contract, and is replaced in the test
    /// above.
    #[test]
    fn a_grant_above_the_model_is_bounded() {
        let mut hashes = vec![[0u8; 32]; (1usize << 30) / (256 * 1024)];
        hashes[0] = [1u8; 32];
        let large = BulkPlan::from_hashes(256 * 1024, 1 << 30, hashes).expect("1 GiB plan");
        let model = large.assembly_wall_ms();
        assert_eq!(model, 67_116_982);
        let bound = model + (model / 2).max(1_000);
        assert_eq!(bound, 100_675_473);
        // The filed missing test: a u64::MAX grant and a 10^12 ms grant
        // both stay inside [model, 2 * model].
        for grant in [u64::MAX, 10u64.pow(12)] {
            let deadline = finish_deadline_for(&large, grant);
            assert!(
                deadline >= model && deadline <= 2 * model,
                "a {grant} ms grant on a 1 GiB plan must be bounded to [model, 2*model], got {deadline} ms (model {model} ms)"
            );
        }
        // The sentinel buys the cap, not the model (rework 1, F1): the
        // old shape clamped `u64::MAX` to the model while `u64::MAX - 1`
        // bought the bound.
        assert_eq!(finish_deadline_for(&large, u64::MAX), bound);
        assert_eq!(finish_deadline_for(&large, u64::MAX - 1), bound);
        // The proportional shape, exactly: above the bound clamps to it,
        // below it the grant is honored in full.
        assert_eq!(finish_deadline_for(&large, bound + 1), bound);
        assert_eq!(finish_deadline_for(&large, 60_000_000), 60_000_000);
        assert_eq!(finish_deadline_for(&large, model), model);
    }

    /// The finish deadline is monotone non-decreasing in the grant
    /// (CAND-R10-02-R2-F1 rework 1, F1): the `u64::MAX` sentinel used to
    /// buy the model itself while a finite grant just under it bought up
    /// to half a model more, so a numerically narrower capability got a
    /// longer per-call wall than its parent. The sentinel now buys the
    /// same proportional bound as every grant above the model, so the
    /// deadline never shrinks as the grant grows.
    #[test]
    fn finish_deadline_is_monotone_in_the_grant() {
        let mut hashes = vec![[0u8; 32]; (1usize << 30) / (256 * 1024)];
        hashes[0] = [1u8; 32];
        let large = BulkPlan::from_hashes(256 * 1024, 1 << 30, hashes).expect("1 GiB plan");
        let model = large.assembly_wall_ms();
        assert_eq!(model, 67_116_982);
        let bound = model + (model / 2).max(1_000);
        assert_eq!(bound, 100_675_473);
        let mut previous = 0u64;
        for grant in [
            0,
            100,
            model,
            model + 1,
            bound - 1,
            bound,
            bound + 1,
            10u64.pow(12),
            u64::MAX - 1,
            u64::MAX,
        ] {
            let deadline = finish_deadline_for(&large, grant);
            assert!(
                deadline >= previous,
                "the deadline must not shrink as the grant grows: grant {grant} buys {deadline} ms after {previous} ms"
            );
            previous = deadline;
        }
        // The boundary, exactly: a grant just above the model is honored
        // in full (it is below the cap), and the sentinel and the grant
        // just under it both buy the cap.
        assert_eq!(finish_deadline_for(&large, model + 1), model + 1);
        assert_eq!(finish_deadline_for(&large, u64::MAX - 1), bound);
        assert_eq!(finish_deadline_for(&large, u64::MAX), bound);
    }

    /// Attenuation never widens the wall (CAND-R10-02-R2-F1 rework 1,
    /// F1): a child attenuated from the `u64::MAX` sentinel to
    /// `u64::MAX - 1` used to buy up to half a model MORE wall than its
    /// parent, because the parent clamped to the model while the child
    /// bought the proportional bound. Both now buy the cap.
    #[test]
    fn an_attenuated_child_never_buys_more_wall_than_its_parent() {
        let mut hashes = vec![[0u8; 32]; (1usize << 30) / (256 * 1024)];
        hashes[0] = [1u8; 32];
        let large = BulkPlan::from_hashes(256 * 1024, 1 << 30, hashes).expect("1 GiB plan");
        let model = large.assembly_wall_ms();
        let bound = model + (model / 2).max(1_000);
        let parent = finish_deadline_for(&large, u64::MAX);
        let child = finish_deadline_for(&large, u64::MAX - 1);
        assert!(
            child <= parent,
            "attenuating u64::MAX to u64::MAX-1 must not widen the deadline: parent {parent} ms, child {child} ms (model {model} ms)"
        );
        assert_eq!(parent, bound, "the sentinel buys the cap");
        assert_eq!(child, bound, "the attenuated child buys the cap");
    }

    /// A forced-`wall` replay at `u64::MAX` hands the classifier a
    /// deadline at or above the plan model (CAND-R10-02-R2-F1 rework 1,
    /// F1): the replay path used to pass `needed_ms` for the sentinel,
    /// up to 231 ms short of the model, so a `u64::MAX` finish could
    /// wall, burn the one shot, and permanently lose the canonical
    /// address via `wall-final` while a 60 s grant recovered. The
    /// sentinel now buys the proportional bound, which is at least
    /// 1,000 ms past the model, so the deadline the classifier sees
    /// covers the model. The classifier seam records the deadline it
    /// receives, so this is measured, not inferred from the helper.
    #[test]
    fn a_forced_wall_replay_at_u64_max_hands_the_classifier_the_model() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        static RECORDED_DEADLINE: std::sync::Mutex<Option<std::time::Instant>> =
            std::sync::Mutex::new(None);
        fn recording_wall(
            _body: &[u8],
            deadline: Option<std::time::Instant>,
        ) -> (Option<[u8; 32]>, Option<&'static str>) {
            CALLS.fetch_add(1, Ordering::SeqCst);
            *RECORDED_DEADLINE.lock().expect("deadline slot") = deadline;
            (None, Some("wall"))
        }
        struct ClassifierGuard;
        impl ClassifierGuard {
            fn install(classify: TestClassifier) -> Self {
                set_test_classifier(Some(classify));
                ClassifierGuard
            }
        }
        impl Drop for ClassifierGuard {
            fn drop(&mut self) {
                set_test_classifier(None);
            }
        }

        let image = dense_secret_image(2_000);
        let suppress = suppress_body_hash(&image, Some("wall"));
        let plan = BulkPlan::new(&image, 256 * 1024).expect("plan");
        let model = plan.assembly_wall_ms();
        let needed_ms = plan
            .total()
            .div_ceil(crate::bulk::FINISH_BYTES_PER_MS)
            .saturating_add(plan.classification_wall_ms())
            .max(1);
        assert!(
            needed_ms < model,
            "the fixture must price the replay below the plan model, or the probe cannot see the shortfall: needed {needed_ms} ms, model {model} ms"
        );
        let mut provider = BulkProvider::new();
        provider.completed.insert(
            0,
            CompletedTransfer {
                body: BulkBody {
                    body_hash: *blake3::hash(&image).as_bytes(),
                    body: image,
                    content: None,
                    content_error: Some("wall"),
                },
                root: plan.root(),
                total: plan.total(),
                at_ms: 0,
                recomputed: false,
                suppress_body_hash: suppress,
            },
        );
        let marker = BulkFinish::new(&plan).encode();
        CALLS.store(0, Ordering::SeqCst);
        *RECORDED_DEADLINE.lock().expect("deadline slot") = None;
        let _guard = ClassifierGuard::install(recording_wall);

        let mut replay = Call::new("finish", Vec::new()).with_payload(marker.clone());
        replay.now_ms = 1;
        replay.budget.max_wall_ms = u64::MAX;
        let started = std::time::Instant::now();
        let reply = provider.invoke(0, &replay).expect("the u64::MAX replay");
        assert_eq!(
            CALLS.load(Ordering::SeqCst),
            1,
            "the classifier ran exactly once"
        );
        let deadline = RECORDED_DEADLINE
            .lock()
            .expect("deadline slot")
            .expect("the classifier received a deadline");
        let handed_ms = deadline.duration_since(started).as_millis();
        println!(
            "u64::MAX replay: model={model} ms needed={needed_ms} ms deadline handed to the classifier={handed_ms} ms"
        );
        assert!(
            handed_ms >= u128::from(model),
            "the deadline handed to the classifier must cover the plan model: {handed_ms} ms handed, model {model} ms (needed {needed_ms} ms)"
        );
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert_eq!(
            entries.get("content_error"),
            Some(&Value::text("wall-final")),
            "the forced wall spends the one shot: {entries:?}"
        );
    }

    /// A `wall` can be emitted with the caller's grant untouched
    /// (CAND-R10-02-R2-F1 rework 1, F3): the finish deadline is
    /// `min(grant, model + max(model / 2, 1_000))`, so when the grant is
    /// above the model the proportional cap expires first. The
    /// classifier seam records the deadline it receives: it is the cap,
    /// not the grant, and the forced wall still spends the one shot, so
    /// the reply is terminal `wall-final`. Raising the grant past the cap
    /// buys no more wall (docs/spec/wire.md).
    #[test]
    fn a_cap_expiry_walls_with_the_grant_untouched() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        static RECORDED_DEADLINE: std::sync::Mutex<Option<std::time::Instant>> =
            std::sync::Mutex::new(None);
        fn recording_wall(
            _body: &[u8],
            deadline: Option<std::time::Instant>,
        ) -> (Option<[u8; 32]>, Option<&'static str>) {
            CALLS.fetch_add(1, Ordering::SeqCst);
            *RECORDED_DEADLINE.lock().expect("deadline slot") = deadline;
            (None, Some("wall"))
        }
        struct ClassifierGuard;
        impl ClassifierGuard {
            fn install(classify: TestClassifier) -> Self {
                set_test_classifier(Some(classify));
                ClassifierGuard
            }
        }
        impl Drop for ClassifierGuard {
            fn drop(&mut self) {
                set_test_classifier(None);
            }
        }

        let image = dense_secret_image(2_000);
        let suppress = suppress_body_hash(&image, Some("wall"));
        let plan = BulkPlan::new(&image, 256 * 1024).expect("plan");
        let needed_ms = plan
            .total()
            .div_ceil(crate::bulk::FINISH_BYTES_PER_MS)
            .saturating_add(plan.classification_wall_ms())
            .max(1);
        let cap_ms = needed_ms + (needed_ms / 2).max(1_000);
        let grant_ms = 60_000u64;
        assert!(
            grant_ms > cap_ms,
            "the grant must be above the cap, or the cap cannot bind: grant {grant_ms} ms, cap {cap_ms} ms"
        );
        let mut provider = BulkProvider::new();
        provider.completed.insert(
            0,
            CompletedTransfer {
                body: BulkBody {
                    body_hash: *blake3::hash(&image).as_bytes(),
                    body: image,
                    content: None,
                    content_error: Some("wall"),
                },
                root: plan.root(),
                total: plan.total(),
                at_ms: 0,
                recomputed: false,
                suppress_body_hash: suppress,
            },
        );
        let marker = BulkFinish::new(&plan).encode();
        CALLS.store(0, Ordering::SeqCst);
        *RECORDED_DEADLINE.lock().expect("deadline slot") = None;
        let _guard = ClassifierGuard::install(recording_wall);

        let mut replay = Call::new("finish", Vec::new()).with_payload(marker.clone());
        replay.now_ms = 1;
        replay.budget.max_wall_ms = grant_ms;
        let started = std::time::Instant::now();
        let reply = provider.invoke(0, &replay).expect("the capped replay");
        assert_eq!(
            CALLS.load(Ordering::SeqCst),
            1,
            "the classifier ran exactly once"
        );
        let deadline = RECORDED_DEADLINE
            .lock()
            .expect("deadline slot")
            .expect("the classifier received a deadline");
        let handed_ms = deadline.duration_since(started).as_millis();
        println!(
            "cap expiry: grant={grant_ms} ms cap={cap_ms} ms deadline handed to the classifier={handed_ms} ms"
        );
        assert!(
            handed_ms >= u128::from(cap_ms),
            "the deadline handed to the classifier must be at least the cap: {handed_ms} ms handed, cap {cap_ms} ms"
        );
        assert!(
            handed_ms < u128::from(grant_ms),
            "the cap expired, not the grant: {handed_ms} ms handed against a {grant_ms} ms grant"
        );
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert_eq!(
            entries.get("content_error"),
            Some(&Value::text("wall-final")),
            "the capped wall spends the one shot: {entries:?}"
        );
    }

    /// A forced `wall` recompute spends the one shot, and the wire says the
    /// address is terminal (R2-R10-02 rework 2, F2/F3): the first replay
    /// runs the classifier once and records `wall-final`, and a second replay
    /// -- even with a much larger grant -- does not call it again. The
    /// classifier seam makes the wall outcome deterministic: the real
    /// redaction of this fixture would succeed, so without the seam this
    /// test could not force the wall path at all.
    ///
    /// Failing-first: on the pre-647e891 code the spend was conditional on
    /// the outcome not being `wall`
    /// (`if !matches!(content_error, Some("wall")) { done.recomputed = true; }`),
    /// so the forced wall left `recomputed` false and the second replay
    /// called the classifier again -- this test fails there (negctl
    /// `f1-r2r10-02-rework2-negctl.log`).
    #[test]
    fn a_forced_wall_recompute_spends_the_one_shot() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static FORCED_WALL_CALLS: AtomicUsize = AtomicUsize::new(0);
        fn forced_wall(
            _body: &[u8],
            _deadline: Option<std::time::Instant>,
        ) -> (Option<[u8; 32]>, Option<&'static str>) {
            FORCED_WALL_CALLS.fetch_add(1, Ordering::SeqCst);
            (None, Some("wall"))
        }
        // Installs the classifier override; dropping it clears it.
        struct ClassifierGuard;
        impl ClassifierGuard {
            fn install(classify: TestClassifier) -> Self {
                set_test_classifier(Some(classify));
                ClassifierGuard
            }
        }
        impl Drop for ClassifierGuard {
            fn drop(&mut self) {
                set_test_classifier(None);
            }
        }

        let image = dense_secret_image(2_000);
        let suppress = suppress_body_hash(&image, Some("wall"));
        let plan = BulkPlan::new(&image, 256 * 1024).expect("plan");
        let needed_ms = plan
            .total()
            .div_ceil(crate::bulk::FINISH_BYTES_PER_MS)
            .saturating_add(plan.classification_wall_ms())
            .max(1);
        let mut provider = BulkProvider::new();
        provider.completed.insert(
            0,
            CompletedTransfer {
                body: BulkBody {
                    body_hash: *blake3::hash(&image).as_bytes(),
                    body: image,
                    content: None,
                    content_error: Some("wall"),
                },
                root: plan.root(),
                total: plan.total(),
                at_ms: 0,
                recomputed: false,
                suppress_body_hash: suppress,
            },
        );
        let marker = BulkFinish::new(&plan).encode();
        FORCED_WALL_CALLS.store(0, Ordering::SeqCst);
        let _guard = ClassifierGuard::install(forced_wall);

        // The first replay that can pay runs the forced wall once.
        let mut paid = Call::new("finish", Vec::new()).with_payload(marker.clone());
        paid.now_ms = 1;
        paid.budget.max_wall_ms = needed_ms;
        let reply = provider.invoke(0, &paid).expect("the paying replay");
        // The one shot is spent first: on the pre-fix code this is false.
        assert!(
            provider.completed.get(&0).expect("record").recomputed,
            "a forced wall recompute spends the one shot"
        );
        assert_eq!(
            FORCED_WALL_CALLS.load(Ordering::SeqCst),
            1,
            "the classifier ran exactly once"
        );
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert_eq!(
            entries.get("content_error"),
            Some(&Value::text("wall-final")),
            "a spent wall is terminal on the wire: {entries:?}"
        );
        assert!(
            !entries.contains_key("content"),
            "no address when the recompute degraded: {entries:?}"
        );

        // A second replay with a much larger grant does not call the
        // classifier again and still says terminal.
        let mut wider = Call::new("finish", Vec::new()).with_payload(marker);
        wider.now_ms = 1;
        wider.budget.max_wall_ms = 60_000;
        let reply = provider.invoke(0, &wider).expect("the wider replay");
        assert_eq!(
            FORCED_WALL_CALLS.load(Ordering::SeqCst),
            1,
            "the second replay did not call the classifier again"
        );
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert_eq!(
            entries.get("content_error"),
            Some(&Value::text("wall-final")),
            "the terminal value survives a wider grant: {entries:?}"
        );
    }

    /// A completed replay answers in O(1) (R2-R10-02 rework 2, F4): after
    /// the one recompute has run, five more replays make no
    /// `suppress_body_hash` call at all -- the stored omission is used, and
    /// the body is never rescanned. The counter is thread-local, so parallel
    /// tests never move it.
    #[test]
    fn completed_replays_do_not_rescan_the_body_for_secrets() {
        let image = dense_secret_image(2_000);
        let suppress = suppress_body_hash(&image, Some("wall"));
        let plan = BulkPlan::new(&image, 256 * 1024).expect("plan");
        let needed_ms = plan
            .total()
            .div_ceil(crate::bulk::FINISH_BYTES_PER_MS)
            .saturating_add(plan.classification_wall_ms())
            .max(1);
        let mut provider = BulkProvider::new();
        provider.completed.insert(
            0,
            CompletedTransfer {
                body: BulkBody {
                    body_hash: *blake3::hash(&image).as_bytes(),
                    body: image,
                    content: None,
                    content_error: Some("wall"),
                },
                root: plan.root(),
                total: plan.total(),
                at_ms: 0,
                recomputed: false,
                suppress_body_hash: suppress,
            },
        );
        let marker = BulkFinish::new(&plan).encode();
        // The first replay runs the one real recompute (and its one
        // suppression decision); the counter is reset after it, so the
        // replays below are measured on their own. It is funded wide on
        // purpose: the funding boundary is the recompute-once test's job,
        // this test is about the rescan counter, and funding it at the model
        // walled it in the docker-default leg when the pass took 6.1 s
        // against the model of the day (4.8 s) under load.
        let mut paid = Call::new("finish", Vec::new()).with_payload(marker.clone());
        paid.now_ms = 1;
        paid.budget.max_wall_ms = 60_000;
        let reply = provider.invoke(0, &paid).expect("the paying replay");
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert!(
            entries.contains_key("content"),
            "the paying replay recomputes the address: {entries:?}"
        );
        reset_suppress_body_hash_calls();
        for grant in [needed_ms, needed_ms + 10, 60_000, 60_000, needed_ms] {
            let mut replay = Call::new("finish", Vec::new()).with_payload(marker.clone());
            replay.now_ms = 1;
            replay.budget.max_wall_ms = grant;
            let reply = provider.invoke(0, &replay).expect("the replay answers");
            let Response::Value(Value::Map(entries)) = reply else {
                panic!("a map reply");
            };
            assert!(
                entries.contains_key("content"),
                "the replay still answers the address: {entries:?}"
            );
            assert!(
                !entries.contains_key("body_hash"),
                "the stored omission still withholds the raw digest: {entries:?}"
            );
        }
        assert_eq!(
            suppress_body_hash_calls(),
            0,
            "five completed replays ran no secret scan"
        );
    }

    /// A non-image with a tight provider bound reports `memory`, not an
    /// address and not a wall (R2-R10-02 rework 2, F5): the bound covers
    /// the assembly (`required_live_bytes`) but not the classification's
    /// extra projections, so the reply degrades before classification --
    /// which is exactly why `content_error` never proves image status.
    #[test]
    fn a_non_image_with_a_tight_live_bound_reports_memory() {
        let plain = vec![0u8; 10_000];
        let plan = BulkPlan::new(&plain, 256 * 1024).expect("plan");
        let required = plan.required_wall_ms();
        let provider = BulkProvider::new().with_max_live_bytes(plan.required_live_bytes());
        let (_, reply, provider) = drive_finish_with(&plain, required, provider);
        let Response::Value(Value::Map(entries)) = reply else {
            panic!("a map reply");
        };
        assert_eq!(
            entries.get("content_error"),
            Some(&Value::text("memory")),
            "a tight bound degrades a non-image to memory: {entries:?}"
        );
        assert!(
            !entries.contains_key("content"),
            "no address when the classification did not run: {entries:?}"
        );
        let done = provider.completed.get(&0).expect("record");
        assert_eq!(
            done.body.content_error(),
            Some("memory"),
            "the record says the reply degraded"
        );
    }

    /// The pre-classification assignment never proves image status
    /// (R2-R10-02 rework 2, F5): a spent grant says `wall` and a tight
    /// bound says `memory` before the body is ever classified, so a
    /// non-image gets them too; only a run classification can say anything
    /// about the body. A spent grant on a non-image cannot be driven
    /// deterministically end to end -- the deadline is a wall clock, and a
    /// grant that expires mid-assembly errors the call instead of replying
    /// -- so the assignment itself is what this pins; the `wall` reply
    /// wiring is proven by the image tests.
    #[test]
    fn pre_classification_error_never_proves_image_status() {
        // Spent grant: wall, whatever the bound.
        assert_eq!(pre_classification_error(true, true), Some("wall"));
        assert_eq!(pre_classification_error(true, false), Some("wall"));
        // Tight bound: memory, when the grant is not spent.
        assert_eq!(pre_classification_error(false, false), Some("memory"));
        // Room and time: classification runs, no error assigned.
        assert_eq!(pre_classification_error(false, true), None);
    }
}

#[cfg(test)]
mod sender_tests {
    use super::*;

    /// A resume batch must go through `frame_at`, which carries the plan's
    /// hash. The old implementation re-hashed each chunk and produced the same
    /// bytes, so output equality could not see the regression; the build
    /// counter can (R-10 round 15, L5).
    #[test]
    fn frames_from_reuses_the_streaming_builder() {
        let sender =
            BulkSender::new((0..200u8).cycle().take(2_000).collect(), 700).expect("sender");
        let before = sender.frames_built();
        let batch = sender.frames_from(1).expect("resume batch");
        assert_eq!(
            batch.len() as u32,
            sender.plan().chunk_count() - 1,
            "the batch covers the remaining chunks"
        );
        assert_eq!(
            sender.frames_built() - before,
            batch.len(),
            "every batch frame came from the streaming builder"
        );
    }
}
