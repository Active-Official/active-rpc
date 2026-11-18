# ADR-0010 - Durable versus ephemeral capabilities

**Status:** accepted (2026-10-30). Accepted under AIM-PROP-2026-10 C-5.5.

## Decision

A capability carries a local `CapPersistence` policy:

- `Ephemeral` (default): the capability dies with the process.
- `Durable`: eligible for a deployment-provided secure restore path.

Durable minting is refused unless the agent explicitly enables it with
`Agent::set_durable_capabilities(true)`. The policy is local authority metadata;
it is not a wire descriptor field and never travels in `CapDescriptor`.

Attenuation never promotes persistence: a durable child of an ephemeral parent
is refused with `rpc/attenuation-escalation`, while a durable parent may produce
durable children. The kernel does not write raw capability ids to disk. A durable store
must be supplied by the deployment, must protect the bearer token like a private
key, and must re-import through the normal registry/attenuation checks.

## Why

Durable capabilities are bearer credentials at rest. Silently persisting them
would turn a process-local authority bug into a long-lived credential leak.
Explicit opt-in plus a local-only policy keeps the default fail-closed.

## Consequences

- Restoring a durable capability is a deployment feature, not an automatic
  kernel behavior.
- A durable cap is still revocable and still attenuates monotonically.
- The wire format is unchanged; a remote peer cannot request durability.

## Addendum (2026-10-31) — minimal restore profile

The original decision left restore entirely to the deployment. This addendum
defines the smallest profile the kernel itself supports, so a deployment does
not have to invent a format.

### Record

`CapabilityRecord` (`active-rpc/capability-record/1`) is the authority metadata
of a durable capability: provider name, object, methods, budget, read-only,
redaction, path scope, topics, tool policy, binding and absolute deadline. It
carries no capability id and no secret; ids derive from the kernel secret and
mean nothing elsewhere. `Agent::export_capability` exports only a live `Durable`
capability, only through the handle that owns it, and refuses an ephemeral one.

Two fields make the record a credential rather than a suggestion:

- `record_id` is a secret-derived identity for the capability. It survives an
  export/restore round trip inside one authority domain and is what a
  revocation tombstones: `revoke` inserts the record id of every capability in
  the doomed subtree, and `restore_capability_with` (and the single-process
  `restore_capability_in_process_only`) refuse a tombstoned id with
  `rpc/revoked`. A record exported before the revocation therefore cannot
  revive the authority.
- `seal` is a keyed Blake3 MAC over every other field, keyed by the deployment
  key set with `Agent::set_record_seal_key`. Without a key the kernel exports
  and restores nothing (`rpc/persistence`). With one, an edited, fabricated or
  foreign record fails the check before any field is read, and the comparison
  is constant-time. The key must be deployment-provided: a per-process kernel
  secret cannot verify a record written by another process.

- **Seal-key rotation (R2-PERSIST-05).** Rotation is per-`Agent`, not
  per-deployment: each kernel rotates its own seal key with
  `Agent::rotate_record_seal_key`, which keeps the old key as an accepted
  verifier until the operator retires it with
  `Agent::retire_previous_record_seal_key`, and every kernel in the fleet
  must rotate — a kernel that did not keeps sealing new exports under the
  old key, so retiring on one kernel strands records the fleet exports
  afterwards (rework 2, F5). Records sealed under either key restore
  while the window is open; a restore under the old key emits
  `Event::CapRestoredUnderPreviousSealKey`, so the operator watches that
  event drain before retiring. New exports always seal under the current
  key of the kernel that exports them, and a deployment that holds its
  records centrally re-seals them with
  `Agent::reseal_capability_record` instead of waiting for a restore. The
  window is bounded by the explicit retire call, not by a clock — the
  kernel stays deterministic — and `Agent::set_record_seal_key` still
  replaces immediately with no window, which is the emergency answer to a
  compromised key. The window is one-deep (rework 2026-11-15): a second
  rotation while a window is open is refused, so the replaced key is never
  silently discarded with its population still outstanding. Re-sealing is
  a witnessed operation: it re-signs only a record this kernel exported
  and still holds a pin for, whose sealed fields are exactly the ones the
  pin recorded (the pin carries a Blake3 digest of the seal material, so
  a forged budget, binding or ancestor list is refused), refuses a
  tombstoned id (its own or a sealed ancestor's), and requires durable
  capabilities to be enabled — so a forged previous-key record for a
  pinned id cannot be carried past the retire under the current key.
  The forged payload the witness exists for IS one signed by the previous key,
  and the witness refuses it because the pin's Blake3 digest binds the sealed
  fields the export recorded: a payload that differs is refused, and the expiry
  branches consult the pin's own sealed deadline before releasing it, so a
  forged expired record cannot release the pin first (rework 4, #1). That
  guarantee is the pin
  witness: it binds only records this kernel exported. A forged record
  with a fresh id, or on a kernel that never exported it, has no pin,
  and restores while the window is open (residual R1); a compromised key
  is answered with `set_record_seal_key` plus tombstoning the affected
  ids, never with rotation. The original and the
  re-sealed artifact are one credential: restoring either spends the
  record id, so a multi-kernel migration requires the shared store — the
  second claim is refused (rework 2, F7). The witness and the window are
  per-kernel and in-memory: a restart forgets both, so the central-store
  migration cannot run after a restart — the only recovery is restore on
  a kernel configured with the old key, then re-export a new grant
  (rework 2, F5), assuming the old key is uncompromised; a compromised
  key is answered with `set_record_seal_key` plus tombstoning, never
  with a restore under the old key. Rotating (when it replaces a key)
  and retiring emit
  `Event::RecordSealKeyRotated` and `Event::RecordSealKeyRetired`, and
  replacing the key with `Agent::set_record_seal_key` while a window is
  open emits the retire event too — unless the new key is the previous
  key, which emits `RecordSealKeyReinstated` instead, because those bytes
  stay accepted — and replacing the current key with no window open
  emits the retire event as well (rework 3, #5), so the window's open
  and close are on the tape whichever path closes it; rotating before any
  key is set only
  sets the new key and emits nothing. Rotating to the current key's bytes
  is a no-op and emits nothing, and retiring a previous key that is the
  current key's bytes emits nothing either — those bytes stay accepted
  (rework 4, #2). Retired key bytes are dropped, not
  zeroized (the crate carries no zeroize dependency); a holder of the
  `Agent` is trusted code, so this is a documented residual.

### Restore

`Agent::restore_capability_with(record, admitted_peer, &mut store)` is
a **re-mint**, never a resurrection:

- the id is new (and differs even in the same kernel);
- the authority is exactly the record's, with the record's absolute deadline as
  the remaining TTL, so a restored capability cannot outlive the original;
- the capability is bound to the admitted peer. A record bound to another peer
  is refused with `rpc/identity`. Export itself refuses a capability that names
  no peer: a credential that restores for anybody is not a credential, and an
  earlier unbound export would escape a later `introduce_to`;
- two restores of the same record are refused (`rpc/persistence`): one while
  a copy is live, because revocation walks ids and could not reach an
  independent copy; and one after the copy is dropped, because the record is
  spent. A kernel remembers the ids it restored, so dropping the handle does
  not make the credential restorable again **in that process**. The three refusals share one order (restored -> live -> stranded) at every check site — before the claim, after the claim, and at the final check before minting — so a record that is both restored here and still live is refused as already restored at each site, never as already live at one and already restored at another (rework 9, F3). A restart
  starts with an empty set, which is why the kill list has to be replayed — and
  why the "already restored" set has to be durable too: the seal key is
  deployment-wide, so a second kernel (or a restart) would otherwise restore the
  same record again and mint a fresh grant for the full recorded budget.

  An exported record **pins its object**: the provider does not see `on_drop`
  while the record is restorable, so dropping the last handle does not reclaim
  the state the record names (round 32, #3). Restoring releases the pin, and
  the restored capability then holds the object in the usual way; a record that
  is never restored keeps the object alive for the kernel's lifetime, which is
  bounded by `MAX_RECORD_IDS`. That acceptance is about records that are
  still restorable. A record whose sealing key was retired or replaced is
  stranded, not restorable: its pin is kept (a rotate-back can make it
  restorable again) and the drop reports `cap.record-stranded` instead of
  `cap.record-orphaned` (rework 2, F6). Restorable is one shared predicate
  (rework 3, #3/#4) for the count: a record whose sealing key is accepted
  but whose deadline passed, or whose sealed ancestor is tombstoned, is
  not restorable. The drop does not reuse that predicate wholesale
  (rework 4, #4): it reports neither event only for a dead pin — its
  sealed deadline passed, its own id is tombstoned, or a sealed ancestor
  is tombstoned — and it reports `cap.record-orphaned` for a pin that is
  merely unrestorable right now (durable capabilities disabled, or a
  bounded pin in the other clock domain), because the pin is kept and the
  record becomes restorable again when durable is re-enabled or the clock
  switches back. The count is a local
  pin/key/deadline view: a record restored on another kernel still counts
  until the exporter reaps it from the shared store (residual R2). An
  *expired* record is provably unrestorable on this
  kernel from its own sealed fields (deadline + lease), so its pin is dead
  state, not live authority (R2-PERSIST-02): the pin carries the record's
  sealed deadline, and the kernel releases it when the deadline has passed
  in this kernel's clock domain, lazily when a restore of the record is
  refused — gated on the PIN's own sealed deadline, never the presented
  record's (rework 4, #1) — or when the operator calls
  `Agent::release_expired_pins`. The
  chain reservation is returned only with a witness: expiry proves the
  record can never be spent in the future, not that it was never spent in
  the past — another kernel may have restored it before the deadline and
  still hold its grant, so returning the reservation then would mint a
  second copy of the grant (R2-PERSIST-02 review #1). The reservation
  returns only when the shared store reports the record was never restored
  (`RecordStore::is_restored`) (rework 5, #3).
  The reaper agrees with the lazy path.
  The reservation returns on the store witness alone. Once the pin's own
  deadline has passed, the presented payload can no longer restore.
  The witness is keyed by record id, not by payload, so the digest gate
  only let a forged payload strand the reservation; with no store to ask,
  the pin is released and the reservation stays. A record restored on another kernel releases
  its pin when the exporter reaps it from the shared store
  (`Agent::release_restored_pins`); the reservation stays, because it now
  backs the restored grant.
  A tombstone releases the pin and every descendant pin (rework 5, #2),
  but never the reservation — and a revocation releases the pin but never
  the reservation either: this kernel cannot know whether another kernel
  already restored the record.

  `Agent::restore_capability_with(record, peer, &mut store)` takes a
  [`crate::persistence::RecordStore`]: the deployment keeps the restored ids next
  to its kill list, and a record is single-use across processes. The record is
  claimed **before** the mint: `claim` is the atomic check-and-mark, so a failed
  mint leaves the claim spent (fail-closed: a retry is refused and the operator
  reconciles) rather than allowing two processes to mint from one record.
  The claim must also be **durable** before the mint (R2-PERSIST-04):
  `claim` must not return `Ok` until the claim survives a process crash
  (flushed + fsynced, or committed in a transactional store), or the claim
  must be made durable by the `sync` call the kernel makes immediately
  after `claim` and before the mint — a store that only buffers in `claim`
  and never flushes in `sync` loses the claim on crash and the record
  restores twice. A failed `sync` refuses the restore with no grant minted.
  `Agent::restore_capability` refuses a restore with no store at all
  (`rpc/persistence`, RPC-04): without a shared store the "already restored"
  set is in-process only, so a second kernel — or a restart — would restore
  the same record again and mint a second live grant for the full recorded
  budget. A deployment whose restore path is genuinely single-process uses
  the explicit `Agent::restore_capability_in_process_only`, where the record
  is a single-use token **per process** — and accepts that limitation by
  naming it. Mixing the two paths is a deployment error the kernel does not police: a record restored with `restore_capability_in_process_only` is invisible to a `RecordStore`, so an exporter that reaps via the store can return the reservation while the in-process copy is still live; a deployment that reaps through a store restores through the same store (rework 13, residual).

Restore is refused (`rpc/persistence`) unless the agent enabled durable
capabilities, a seal key is configured and the seal verifies, and the provider
is registered. A tombstoned record id is `rpc/revoked`.

### Consumption and reservation

Export is a transfer, not a copy, and the kernel treats it as one:

- a record is consumed by its export. Exporting the same capability twice is
  `rpc/persistence`, and the id stays consumed after the capability is dropped,
  so one credential cannot produce two records;
- the record carries the minimum remaining budget of the capability *and* every
  ancestor, and that grant is reserved on the same chain
  (`BudgetMeter::check_reserve`/`reserve`). The local subtree can no longer spend
  what the record now holds, so restoring a child cannot outspend the parent it
  was derived from;
- the reservation is returned only when the record can never be spent AND
  was never spent: when its sealed deadline has passed (R2-PERSIST-02),
  lazily on a refused restore or by `Agent::release_expired_pins`, AND the
  shared store witnesses that no kernel restored it (`RecordStore::is_restored`
  answers `false`). Expiry alone is not the witness: another kernel may have
  restored the record before the deadline, and its grant is still live, so
  returning the reservation then would hand out a second copy (review #1).
  With no store to ask, the pin is released and the reservation stays. A
  restore — same-kernel or cross-kernel — keeps it, because the restored
  grant is the continuation of that budget; a tombstone or a revocation
  keeps it too, because this kernel cannot know whether another kernel
  already restored the record, and returning it there would hand out a
  second copy of a grant that is live elsewhere. In virtual-clock mode the
  deadline is this kernel's virtual domain only, so a multi-kernel
  deployment reaps only once every peer's clock has passed the deadline (or
  runs its kernels in wall-clock mode, where the deadline is
  deployment-global) — and rotates before it reaps, so a reaped record
  cannot escape the peer rotation's tombstones (review #4);
- a refusal that happens before a record is handed out (an empty path scope, no
  seal key, an unbound capability) costs nothing: the grant is not reserved and
  the id is not consumed;
- a record whose budget disables a ceiling is refused as `rpc/persistence`, not
  as a caller argument error;
- both id sets are bounded (`MAX_RECORD_IDS`, 65 536). Past the ceiling a new
  export or restore is refused with `rpc/budget-exceeded` rather than growing
  the set without bound. The check is re-run after the provider and store callouts, at the last point before the reserve (export) or the mint (restore): a callback during the callouts can consume or restore ids itself, and only the re-check sees the set as the callout left it (rework 9, F1). The durable-tombstone ceiling is re-checked the same way at the final restore check (rework 8, #4). A refusal at that final re-check spends the store claim, as any re-validation failure after the claim does: the record cannot be restored again from that store — a retry against the same store, after raising the ceiling, refuses at the claim, while the same retry with no store mints, proving the loss is the claim, not the ceiling (rework 10, L4). The same holds for the `MAX_CAPS` re-check inside `mint_restored`: a provider/store callback between the pre-claim check and the mint can fill the capability set, and the refusal spends the claim.

A tombstone is a kill switch, not only a restore filter: `tombstone_record`
revokes every live capability carrying that record id (and its subtree), so a
restore that ran before the kill list was replayed cannot outlive the replay.

A revocation cannot refuse, so it does not consult the tombstone ceiling: it
adds one tombstone per durable capability it kills,
plus one per orphaned export pin it reaches and their descendant pins. The invariant that keeps the set
bounded lives on the other side — a durable mint, and a restore (which is a
mint), is refused when `revoked + live durable` would pass `MAX_TOMBSTONES`, and
a revoked capability leaves the live term as its tombstone enters the set, so a
revoke moves one entry from one side to the other for the capabilities it kills;
an orphaned pin it reaches has no live term to leave, so the pins it reaches add
tombstones without removing any.

### Startup order

The kill list is replayed with `tombstone_record`. A zero id is not a record id: `tombstone_record` refuses `[0; 32]` with `rpc/invalid-argument` and adds nothing, so a corrupt or truncated kill list cannot consume one of `MAX_TOMBSTONES`; the replay treats the refusal as fatal, as it does any `tombstone_record` refusal, and refuses to restore anything it could not replay (rework 8, #5; rework 9, F4). The code is `rpc/invalid-argument`, not `rpc/persistence`: the kill-list API validates a caller-supplied argument, while the record parser reports the same condition on a persisted artifact as `rpc/persistence` — same message, different fault domain. `restore_capability_with` reports it the same way for a caller-built in-process record (rework 10, L5): the value never crossed the wire, but the fault is the record's, not the caller's argument. The same fault domain covers every parser refusal on a record (rework 11, F2; rework 12, #1/#2/#8): a record the parser refuses — no methods, a malformed method/topic/tool/path scope, a lease without a deadline, a deadline without a lease, a zero lease, too many methods/topics/tools, a zero/duplicate ancestor id, an ancestor list past the lineage ceiling, an ancestor list that names the record's own id, or a binding that names an anonymous or loopback identity — is `rpc/persistence`, even when the restore path used to report the same shape as `rpc/invalid-argument` or `rpc/identity` before the re-parse (rework 10, L1) moved the refusal earlier. A record bound to a different *bindable* peer still refuses as `rpc/identity`. The mint-side size ceiling is the one record-shape refusal that stays `rpc/invalid-argument`: a durable mint (or attenuation) whose sealed record would exceed `MAX_RECORD_BYTES` (64 KiB) is refused as `rpc/invalid-argument`, because the fault is the caller's grant - its method, topic and tool lengths - not a persisted artifact; the same condition on a persisted record, at the export or restore re-parse, stays `rpc/persistence`. A deployment that also
restores records at startup must replay first; the kernel makes the later
tombstone reach a live copy, but an unrestored credential is the only one where
the order is invisible.

### Object identity (residual)

`object` is the provider's local object id, not a name. A restore re-mints the
recorded authority against whatever the registered provider calls that id, so a
provider must keep object ids stable across restarts of the same deployment; a
registration order that changes maps a restored credential onto a different
object. A name-based object identity would be a record format change.


Tombstones live in memory, so a process restart would otherwise resurrect every
record exported before the kill switch. A deployment replays its persistent kill
list with `Agent::tombstone_record` at startup and can read the set back with
`record_is_tombstoned` and `record_tombstone_count`. Only a durable record is tombstoned (an ephemeral one can never be restored)
and the set has a ceiling: a new durable mint is refused rather than evicting a
tombstone, because eviction is fail-open. The bound is `MAX_TOMBSTONES` **plus the live durable capabilities and the outstanding export pins a revocation may add**: `revoke` cannot refuse, so it does not consult the gate, and a kernel at the tombstone ceiling can still exceed the set by revoking. `tombstone_record`
does consult the gate, and it previews every tombstone the call would add — the
id, its descendant pins, and the revoke walk's own additions — refusing with
`rpc/budget-exceeded` when the preview would pass the ceiling; `reintroduce_to`
gates the same way for every record it retires. A deployment replaying a kill list must treat a
`rpc/budget-exceeded` from `tombstone_record` as fatal for the replay and refuse
to restore anything it could not replay (R-12 round 15, L3). A record whose
deadline has passed is refused, and so is one whose clock mode differs from the
restoring kernel's (ADR-0015).

A peer rotation (`reintroduce_to`) retires the **unrestored** records exported from
the rotated subtree by tombstoning their ids in memory; the ids are discoverable
with `record_is_tombstoned`. A record already restored has no pin, carries the
same id and survives the rotation as a minted capability; it can only be
retired through the deployment's restore ledger or `RecordStore`
(ADR-0017), which the rotation does not rewrite. Because an `Event` cannot carry
a record id, a deployment that keeps a persistent kill list must re-check its
stored records against `record_is_tombstoned` after a successful rotation (or
replay the rotation's ids from its own copy) before it restores anything:
otherwise a restart forgets a kill that the rotation only recorded in memory
(R-12 round 15, L2). Contrast with seal-key rotation (above): a peer rotation
tombstones unrestored records, while a seal-key rotation keeps them restorable
under the replaced key until the operator retires it — the two "rotations"
move in opposite directions, and the names must not be interchanged.

Restores have the same cross-process limit. In one process a tombstone reaches a
record exported through a restored copy by walking the retained record-id index
and the export pins; both are memory-resident. A deployment that restarts, or a
second kernel sharing only the seal key, must therefore persist and replay
**every exported record id**, not only the ancestor it intends to kill
(R-12 round 14).

### Why this is safe

A record alone is not authority: using it requires a deployment that opted into
durable capabilities, holds the seal key, and admitted the peer the restore
names. The record is metadata, so it can be stored in a configuration system; it
must still be protected like an ACL file, because it describes exactly what an
admitted peer may do.

### Evidence

`tests/capability_record_tests.rs`: round trip, ephemeral refusal, policy
refusal, passed deadline, cross-peer refusal, unknown provider, malformed and
oversized records, and deadline preservation across restore.

`tests/persistence_r2_persist_05_tests.rs`: the seal-key rotation window,
post-callout re-validation of the export and the restore (seal key, durable
policy, clock domain, peer binding, deadline, tombstones; the restore also
re-validates the content hash — the export computes the hash in that
callout and has no earlier hash to re-validate), the tombstone preview
gate and its descendant-pin charge, and the rotation/re-binding gaps. Rework 10 adds the restore re-parse tests: five cross-kernel refusals (lease without a deadline, deadline without a lease, zero ancestor id, duplicate ancestor id, ancestor list past the lineage ceiling), the pre-claim deadline precedence test, the claim-spend test, and the deterministic virtual-clock export test. Rework 11 adds the parser fault-domain tests (no methods, anonymous binding, both `rpc/persistence`), the claim-unspent tests (malformed and expired records against a store), and the at-ceiling ancestor-list attenuation refusal. Rework 12 adds the zero-lease, count-ceiling (65 methods/topics/tools) and self-ancestor parser refusals (all `rpc/persistence`, claim unspent), the mint-side durable-envelope bound (a durable grant whose sealed record would pass `MAX_RECORD_BYTES` is refused at mint, so the mint/attenuate size bound no longer makes a grant unexportable on its own; the export's own refusals — a restored grant, an ambiguous provider name, a module provider with no module at the object, and the record-id ceiling — still apply (rework 14, #1), and an unbound grant, and a grant whose deadline already passed, can never export), and every attenuation re-checks the same bound with the child's ancestor list (rework 13, #1), and the `rpc/attenuation-escalation` depth case (an attenuation that would push the sealed ancestor chain past `MAX_LINEAGE_DEPTH`).
