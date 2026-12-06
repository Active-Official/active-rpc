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

The three grants are disjoint; attenuation narrows only. A proposal
envelope declares exactly `capabilities = ["evaluate"]`, and the
evaluator holds exactly that authority for candidate evaluation. A
candidate that reads a secret or the environment (`secret(...)`,
`secret.env(...)`, `env.X`) is refused with `E049` before any value is
produced. Redacted snapshots, receipts, and journal records therefore
never carry secret material from an accepted candidate; a candidate that
would require `read-secrets` is refused rather than granted it.

## Transaction order

Validate → journal the receipt and fsync → publish the pointer → return
the receipt. A journal append/fsync error is ambiguous and fail-stop:
nothing publishes, the service enters degraded state, and no further
append is attempted until recovery verifies the chain.

## Journal

`FileJournal` is the durable journal: one append-only file, one framed
record per receipt.

- Frame: `ARLC` magic, format version (u16), record length (u32), record
  bytes, and a 32-byte BLAKE3 integrity hash over the domain, header, and
  record. A record is capped at 96 MiB before allocation or write.
- Every append seeks to the end, writes one frame, fsyncs the file, and
  asks the platform to flush the parent directory. The service holds the
  exclusive single-writer lock for its lifetime; a second opener refuses
  (`File::try_lock`).
- Open refuses a symlink or reparse point, a non-regular file, a unix file
  with group/other permission bits, and a unix parent directory that is
  world-writable. New unix files are created with mode 0600. The file
  identity is pinned at open and rechecked before every append, so a
  swapped path is detected rather than written through.
- Recovery walks frames from the start, verifies every integrity hash and
  the receipt chain, and truncates only a partial final record (the record
  was never published). A complete final record is kept. A frame
  integrity failure with bytes after it, an invalid header, or an
  undecodable record is chain corruption; mutations are refused. Torn-tail
  repair reports the truncated byte count.
- The journal carries redacted snapshot payloads only: the canonical
  redacted value plus the schema-only extraction. Source text, comments,
  and secret literals never reach the file. A refused secret-bearing
  candidate leaves only its code receipt.

`MemoryJournal` remains for tests and for explicitly non-durable use; its
constructor name carries that truth.

## Receipt chain

`verify_chain` recomputes every receipt hash and link, checks generation
monotonicity and before/after continuity, binds each retained snapshot
payload hash into its receipt hash, and rejects a second receipt for one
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
| `C048` | info | A schema block appeared where the previous generation declared none. Never blocks. |
| `C049` | error | A schema block was removed. Breaking; refused unless policy allows breaking changes. |

Idempotency misuse (same actor and key, different request identity) is a
provider error and is never receipted: the original receipt remains the
only live record for that key, so the chain keeps its one-receipt-per-key
invariant.

## Rollback re-validation

Compatibility compares the current schema to the target, the direction
consumers experience. Breaking rollback needs the policy's
`allow_breaking`; a target that violates host invariants needs the distinct
`allow_emergency_rollback`. Neither allowance bypasses expectation,
idempotency, journaling, or grant checks. History is never rewound: a
rollback mints a new generation and names its source.
