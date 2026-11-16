# ADR-0014 - An observability schema that carries no authority

**Status:** accepted (2026-10-30).
**Date:** 2026-10-30
**Context:** Maturity Program C-6.4 (PROPOSAL §5.9)

## Problem

Operators need to answer "which capability refused which call on which lane" in
a mesh of agents. The obvious implementation — log the event, including the
capability id — turns every log sink, dashboard, error tracker and support
bundle into a credential store. In Active RPC the id *is* the authority, so a log
line that contains one is a capability handout, and `Debug` for `CapId` already
prints a correlation id for exactly this reason.

## Decision

1. **Two versioned documents.** `active-rpc/observability/1` is one JSON object
   per kernel event; `active-rpc/metrics/1` is a counter and gauge snapshot. Both
   are emitted by the kernel (`Agent::trace_json`, `Agent::metrics_json`) and by
   the `observability` module directly.
2. **Correlation only.** Every capability reference is
   `CapId::correlation_id()`, a domain-separated truncated hash. Two records for
   the same capability correlate; neither can be replayed. The raw id never
   appears.
3. **No values.** Events carry ids, counts, stable codes and a short value-free
   `detail`. Argument values, module bytes and secret material have no field.
4. **A closed name set.** `EVENT_NAMES` lists every event the schema can emit.
   The projection covers all of them, and a test fails if the documentation does
   not name each one. Adding an event is a code + doc + test change in one commit.
5. **Monotonic sequences across eviction.** The kernel's event tape is bounded
   (16 384). `sequence` counts every event ever appended, so a collector pages
   with `last_sequence + 1` and observes each record once across a wrap.
6. **Plain JSON, no tracing dependency.** An exporter maps the record to a span or
   a metric; the library does not take an OpenTelemetry dependency, and a
   Prometheus deployment reads the counters map directly.

## Addendum (2026-11-02): export and restore are events

A durable capability moves authority across processes, so the tape has to say
where it went and where it came from. `cap.exported` (the sealed record left) and
`cap.restored` (a live capability was minted from a sealed record, emitted beside
`cap.minted`) close the gap the R-06 audit found: an export that spent a grant
left no trace of its own, and a restore read as a plain mint. Both carry only the
correlation id, like every other capability event.

## Addendum (2026-11-10): the caller prefix on `call.queued`

The observability schema moves to `active-rpc/observability/3` (RPC-56).
`call.queued` carries the `identity` field -- already in the schema for
`cap.introduced` and `cap.rebound` -- with the first 128 bits of the caller's
fingerprint (32 lowercase hex characters) when the call arrived from an
authenticated peer, and omits it for a local or anonymous call. No field was
renamed or removed; the version moves because a consumer that asserts exact
field sets for `call.queued` must be updated with the shape, the same rule
that moved v2 for the `method` label.

## Addendum (2026-11-15): a restore under the previous seal key is an event

`cap.restored-under-previous-seal-key` (R2-PERSIST-05) is emitted beside
`cap.restored` when a record verifies under the key a rotation replaced,
so the operator can see the migration draining before retiring that key.
It carries only the correlation id, like every other capability event.
The name is additive: no field was renamed or removed, so the schema
version does not move.

## Addendum (2026-11-15): the closed set is variant-exhaustive (rework)

The migration event above was projected and emitted but listed in none of
`EVENT_NAMES`, the spec table, or the test fixture — and the guard compared
two hand-maintained lists of equal size (33/33), so it passed while the
closed set was wrong. `receipts.disabled` and `receipts.enabled` were
already missing the same way. The set now lists every name `project`
emits, including those three and the two seal-key transition events
(`cap.record-seal-key-rotated`, `cap.record-seal-key-retired`), and the
test enumerates from `Event::all_variants` beside the enum and asserts
full set equality against `EVENT_NAMES` and the spec table. The schema
version still does not move: the names are additive, and the set is now
actually closed, which is what the "version does not move" claim above
assumed.

## Addendum (2026-11-15): the guard is an enum scan, not a size (rework 2)

The rework above still enumerated from `Event::all_variants`, which is
hand-maintained beside the enum: adding `Event::NewThing` to the enum
and to `project` alone left the guard passing (38==38, sets equal) while
the projection emitted an undocumented name — the same 33/33 failure in
a new shape. The doc check was a substring search on top of it, so
`cap.restored` matched inside `cap.restored-under-previous-seal-key`.
The guard is now an enum scan: a test extracts the variant identifiers
of `pub enum Event` from `src/kernel.rs` and asserts set equality with
the `Event::<Variant>` constructors in `all_variants`, and the doc check
parses the spec table into whole names and asserts set equality with
the projected names. The length comparison in the guard test is a fast
pre-check only, never the guard. The schema version still does not move.

## Addendum (2026-11-15): a stranded record is an event (rework 2)

`cap.record-stranded` (R2-PERSIST-05 rework 2, F6) is emitted instead of
`cap.record-orphaned` when the last handle of an exported durable
capability drops after the key that sealed its record stopped being
accepted: the orphan event's "still restorable" claim would be false
for it. It carries only the correlation id, like every other capability
event. The name is additive: no field was renamed or removed, so the
schema version does not move.

## Addendum (2026-11-16): a reinstated seal key is its own event, and the
control plane projects every variant (rework 3)

`cap.record-seal-key-reinstated` (R2-PERSIST-05 rework 3, #5) is emitted
when `set_record_seal_key` is given the previous key's bytes while a
window is open: the window closes and the old current key stops being
accepted, but the "retired" bytes do not — they become the current key.
Calling that a retirement would lie on the tape, so it is its own
transition event, carrying no capability id, key material or fingerprint,
like the other two seal-key transitions. Replacing the current key with
no window open also emits `cap.record-seal-key-retired` now: the
emergency compromised-key path used to be invisible. The name is
additive: no field was renamed or removed, so the schema version does
not move.

The control plane's projector has a wildcard for kernel versions it does
not know, so a variant added everywhere except the control plane would
silently become "unrecognised kernel event" (residual R3). A test in the
control plane now enumerates `Event::all_variants` through the
projector and fails the moment one of them falls through to the
wildcard.

## Consequences

- A support bundle, a CI log and a dashboard are safe to share by default. That
  is the same posture as the redaction rules in Active Infinity.
- The schema is additive: new fields and counters do not break a reader. Renaming
  a name is a schema version bump, which is why the tests pin the set.
- Correlation ids are stable for the lifetime of an id and differ between
  kernels, so two agents' logs cannot be joined on a capability id — they can be
  joined on a lane, a promise or an application-level id. That is the intended
  trade: cross-agent correlation is an application concern, not a capability
  leak.
- `Metrics` gained `identity_refusals` in the same phase; the observability test
  compares every counter in JSON against the live struct, so a new counter that is
  not exported fails the test.
