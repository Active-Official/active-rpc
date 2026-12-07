# Live config (L-P59)

`active_rpc::live_config` implements transactional hot reload for one
running service: an immutable current generation, fully validated
candidates, a single durable receipt chain, and generation-minting
rollback. Single-service, single-writer v1 (relay 8 §14).

This page records the receipt codes and the boundaries that code readers
and operators see. The Rust API documentation is normative for shapes.

## Operations and grants

| Operation | Grant (`CapAttrs.methods`) | `read_only` | Payload |
|---|---|---|---|
| `config_status` | `["config_status"]` | `true` | empty |
| `config_propose` | `["config_propose"]` | `false` | canonical `DocumentEnvelope` bytes |
| `config_rollback` | `["config_rollback"]` | `false` | empty |

Status is separated from both mutations by `read_only`; propose and
rollback are separate methods that a host may grant together, but neither
implies the other and the code never requires a combined grant.
Attenuation narrows only. A proposal
envelope declares exactly `capabilities = ["evaluate"]`, and the
evaluator holds exactly that authority for candidate evaluation. A
candidate that reads a secret or the environment (`secret(...)`,
`secret.env(...)`, `env.X`) is refused with `E049` before any value is
produced. Redacted snapshots, receipts, and journal records therefore
never carry secret material from an accepted candidate; a candidate that
would require `read-secrets` is refused rather than granted it.

## Transaction order

A candidate is evaluated **strictly**: a schema, blob-bound,
closed-table, or cross-field `check` violation is a receipted rejection,
never a diagnostic on an applied value. The evaluator's depth and value
budgets are clamped to the document bridge's representable ceiling, so a
candidate cannot evaluate into a value the journal codec cannot decode.
Validate → journal the receipt and fsync → publish the pointer → return
the receipt. A journal append/fsync error is ambiguous and fail-stop:
nothing publishes, the service enters degraded state, and no further
append is attempted until recovery verifies the chain. A deterministic
byte-ceiling or record-ceiling refusal (`live/journal-full`,
`live/record-too-large`) writes nothing and does not degrade the service.

A degraded service refuses every mutation before parsing or evaluating.

Idempotency is consulted after evaluation: a replay must be evaluable under
the present grant. Replaying a validated request under a narrower grant
that cannot evaluate it returns `live/idempotency-misuse`, not the
original receipt; retry with the original grant or a new key. A replay
under a grant that can evaluate the same content returns the stored
receipt.

## Wire shapes

All operations take exactly one argument, a map with exactly the listed
keys (unknown or missing keys are `rpc/provider` with `live/shape`), and
answer exactly one map in `args` with an empty payload.

`config_status` requires an empty argument map and an empty payload. Its
response has exactly `generation`, `result_hash`, `schema_version`,
`schema_hash`, `tainted`, `chain_head_hash`, `receipt_count`, and
`degraded`.

`config_propose` takes `expected_generation`, `expected_result_hash`,
`idempotency_key`, `at_ms`, `reason`, and `force`; its payload is the
canonical `DocumentEnvelope` bytes. `config_rollback` takes
`expected_generation`, `expected_result_hash`, `target_generation`,
`idempotency_key`, `at_ms`, and `reason`, and requires an empty payload.

Both mutations answer the receipt map: `sequence`, `prev_receipt_hash`,
`receipt_hash`, `outcome`, `operation`, `generation_before`,
`generation_after`, `result_hash_before`, `result_hash_after`,
`candidate_hash`, `target_generation`, `codes`, `actor`, `correlation`,
`sender_claim`, `idempotency_key`, `request_hash`, `at_ms`, and `reason`.

Provider refusals travel as the transport class `rpc/provider`; the
inner code is available as `Error::provider_code()` and on the wire error
envelope. The live-config codes are `live/shape`, `live/object`,
`live/read-only`, `live/redact`, `live/path-scope`, `live/no-actor`,
`live/degraded`, `live/journal`, `live/journal-full`,
`live/record-too-large`, and `live/idempotency-misuse`.
`live/chain-broken` is a host-open error from `LiveConfig::open`, not a
provider code: a broken chain opens degraded and mutations answer
`live/degraded`. The provider error mapping keeps the code as a defensive
arm, unreachable after a successful open.

The client helpers `config_status`, `propose_config`, and
`rollback_config` mint a descriptor narrowed to their own method, set
`read_only` correctly, carry the envelope bytes as the propose payload,
and decode the exact response map. They accept a lane for API symmetry;
the request is a prebuilt envelope, so lane budget accounting remains the
host's responsibility.

A receipt's `sender_claim` is the envelope `sender.id` verbatim, capped at
256 bytes; a longer claim is a provider shape refusal before any receipt.
It is never an identity.

## Provider

`LiveConfigProvider` registers name `live-config`, object id `1`, and
methods `config_status`, `config_propose`, and `config_rollback`.
`mutating` is a pure function of the method (status false, the others
true), as the kernel requires at registration.

The kernel derives `Call.actor`: a **verified** peer fingerprint becomes a
domain-separated hash (stable across re-mint and attenuation), and the
capability id becomes a domain-separated correlation token (never the raw
id). Local/in-process calls carry the reserved local marker, which the
provider maps to its configured local actor id. A remote call with no
verified identity — including a loopback or an unverified certificate
claim — has no stable actor: status may still be served under its grant,
and every mutation is refused with `live/no-actor` before a receipt.

## Journal

`FileJournal` is the durable journal: one append-only file, one framed
record per receipt.

- Frame: `ARLC` magic, format version (u16), record length (u32), an
  8-byte header integrity hash, the record bytes, and a 32-byte BLAKE3
  frame integrity hash over the domain, header, and record. The header
  hash distinguishes a damaged length field (corruption) from a short
  append (torn tail). A record is checked against the 96 MiB ceiling
  before the write; the whole journal defaults to a 128 MiB ceiling
  (`with_max_bytes`), and an append that would cross it returns
  `live/journal-full` without writing.
- Every append seeks to the end, writes one frame, fsyncs the file, and
  asks the platform to flush the parent directory. The service holds the
  exclusive single-writer lock for its lifetime; a second opener refuses
  (`File::try_lock`).
- Open refuses a symlink or reparse point, a non-regular file, a unix file
  with group/other permission bits, and a unix parent directory that is
  world-writable. New unix files are created with mode 0600. The file
  identity is pinned at open and rechecked before every append, so a
  swapped path is detected rather than written through.
- Recovery walks frames from the start, verifies every header and frame
  integrity hash and the receipt chain, and truncates only a **short**
  final frame (header, body, or hash not fully present): that record was
  never published. A complete final frame whose integrity hash mismatches,
  a damaged header (including a corrupted length), an invalid magic or
  version, or an undecodable record is chain corruption and is never
  deleted; mutations are refused. Torn-tail repair reports the truncated
  byte count through a host-facing accessor.
- A chain that fails verification opens the service in the fail-stop
  degraded state rather than aborting the start: status reports
  `degraded = true`, generation 0, and the genesis head, while
  `broken_at()` names the first break and every mutation returns
  `live/degraded`. The unverified prefix is not republished.
- The journal carries redacted snapshot payloads only: the canonical
  redacted value plus the schema-only extraction. Source text, comments,
  and secret literals never reach the file; schema contract text (names,
  patterns, descriptions, versions, check sources) is retained by design
  and swept for material. A refused secret-bearing candidate leaves only
  its code receipt.
- There is no automatic rotation or pruning in v1. When the byte ceiling
  is reached, an operator archives the file and starts a new chain; the
  archive keeps the old audit trail and the new service reports genesis.
  Recovery is O(journal) and retains a receipt per key for the life of the
  chain.

`MemoryJournal` is a test journal. Its constructor name says `Memory`: it
loses the chain on restart. Use `FileJournal` for a durable service.

### Pinning the head

The chain is unkeyed. A host that must detect a wipe, a valid-prefix
truncation, a transplant from another journal, or a forged append pins the
head it last observed (from `chain_head()`) outside the journal and opens
with `LiveConfig::open_with_head`. Re-pin after every mutation; a stale
pin rejects later legitimate generations, and a host that never pins gets
accidental-corruption detection only. A privileged operator who can write
the journal and choose a new chain is outside the v1 threat model
(relay §11.1).

## Receipt chain

`verify_chain` recomputes every receipt hash and link, checks generation
monotonicity and before/after continuity, binds each retained snapshot
payload hash into its receipt hash, requires the payload's own result hash,
the receipt's `result_hash_after`, and `candidate_hash` to agree, requires
a schema hash to be the hash of the retained schema form (and a
schema-less payload to carry no form), requires a minted rollback to name
an earlier minted generation, and rejects a second receipt for one
`(stable actor, idempotency key)` pair. The genesis link is the all-zero
digest.

A receipt never contains a config value, source text, diagnostic message,
invariant data, secret material, tainted blob identity or payload, sender
key or signature, capability id, or free text. `at_ms` is a caller claim;
ordering authority is sequence and generation.

## Receipt codes

Stable codes are sorted and deduplicated before hashing. Evaluation,
budget, and compatibility codes keep their existing meanings (`E0xx`,
`X00x`, `C04x`).

| Code | Severity | Meaning |
|---|---|---|
| `live/expectation-conflict` | rejection | The expected generation or pinned result hash no longer matches at commit time. Two racing proposals with one expectation leave exactly one applied and one conflict. |
| `live/pruned-target` | rejection | A rollback named a generation older than the retained window. |
| `live/unknown-target` | rejection | A rollback named a generation that never existed, or no previous distinct generation exists. |
| `live/policy-denied` | rejection | Host policy refused the candidate without supplying a more specific code. |
| `live/journal-full` | provider error | The append would cross the journal byte ceiling (default 128 MiB). Nothing was written and the service is not degraded. |
| `C048` | info | A schema block appeared where the previous generation declared none. Never blocks. |
| `C049` | error | A schema block was removed. Breaking; refused unless policy allows breaking changes. |

Idempotency misuse (same actor and key, different request identity) is a
provider error and is never receipted: the original receipt remains the
only live record for that key, so the chain keeps its one-receipt-per-key
invariant. A refusal that happens before evaluation (authority excess,
parse, gate, evaluation, budget) has no redacted candidate identity; its
request hash covers the request metadata and an explicit `unvalidated`
marker, never the source or envelope bytes (a hash of low-entropy material
would be an oracle). Two different malformed candidates under one key
therefore replay the same refusal, and the key is burned: a later valid
candidate must use a new key.

`LivePolicy` returns stable identifiers from a host namespace, never
data. Codes are validated to a bounded ASCII charset and are sorted and
deduplicated before hashing; a host that derives a code from a value is a
host defect outside the service's trust boundary.

## Rollback re-validation

Compatibility compares the current schema to the target, the direction
consumers experience. Breaking rollback needs the policy's
`allow_breaking`; a target that violates host invariants needs the distinct
`allow_emergency_rollback`. Neither allowance bypasses expectation,
idempotency, journaling, or grant checks. History is never rewound: a
rollback mints a new generation and names its source.
