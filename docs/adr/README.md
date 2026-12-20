# Architecture Decision Records — Active RPC

| ADR | Title |
|-----|-------|
| [0001](0001-purpose.md) | Purpose of Active RPC |
| [0002](0002-deterministic-kernel.md) | A deterministic kernel with transports as adapters |
| [0003](0003-transports.md) | Transport choices: shared memory, QUIC and the Connect bridge |
| [0004](0004-capability-ids.md) | Capability identity, attenuation and lifetime |
| [0005](0005-promises.md) | Promises, batching and what "pipelined" measures |
| [0006](0006-versioning.md) | Versioning and publishing |
| [0007](0007-msrv.md) | Minimum supported Rust version 1.88 |
| [0008](0008-bakeoff-methodology.md) | Public bakeoff methodology and CI regression policy |
| [0009](0009-capability-table-deltas.md) | Negotiated capability-table deltas |
| [0010](0010-durable-capabilities.md) | Durable versus ephemeral capabilities |
| [0011](0011-transport-identity.md) | Transport identity and capability binding |
| [0012](0012-http2-transport.md) | A native HTTP/2 transport for ARP1 |
| [0013](0013-bulk-transfer.md) | Bulk (carousel) transfer with per-chunk hashes |
| [0014](0014-observability-schema.md) | An observability schema that carries no authority |
| [0015](0015-time-bounded-capabilities.md) | Time-bounded capabilities |
| [0016](0016-capability-receipts.md) | Capability receipts |
| [0017](0017-introduction-modules.md) | Peer introduction modules in Active Infinity |
| [0018](0018-replay-packages.md) | Deterministic replay packages |
| [0019](0019-wasm-guest-tools.md) | Fuel-metered WebAssembly guest tools |
| [0020](0020-capability-filtered-topics.md) | Capability-filtered pub/sub topics |
| [0021](0021-durable-receipt-log.md) | Durable receipt log (`ARRL`) |
| [0022](0022-clock-policy.md) | Clock policy: virtual default, wall clock on request |
| [0023](0023-no-io-uring-backend.md) | No io_uring backend for TCP and QUIC I/O |
| [0024](0024-subscriptions-are-not-authority.md) | Subscriptions are not authority |
| [0025](0025-fail-closed-idempotency-ceiling.md) | Fail-closed idempotency ceiling |
| [0026](0026-one-method-ceiling.md) | One method ceiling, 64, in every layer |
| [0027](0027-charge-envelope-descriptor-bytes.md) | Charge envelope descriptor bytes to the call budget |
| [0028](0028-windows-receipt-log-reparse-point-refusal.md) | Refuse reparse points at the receipt-log open on Windows |
| [0029](0029-receipt-lock-liveness-on-windows-and-macos.md) | Receipt-lock pid liveness on Windows and macOS |
| [0030](0030-windows-receipt-lock-file-identity.md) | Receipt-lock file identity on Windows |
| [0031](0031-windows-receipt-key-file-acl.md) | Receipt-key file ACL check on Windows |
| [0032](0032-receipt-log-handle-refuses-a-replaced-file.md) | Open receipt-log handle refuses a replaced log file |
| [0033](0033-receipt-log-path-validation.md) | Receipt-log paths are validated at creation, uniformly on all platforms |
| [0034](0034-directory-sync-and-signalled-child-on-windows.md) | Parent-directory sync and the signalled-child guard on Windows |
| [0035](0035-bare-star-argument-rule-opt-in.md) | A bare `*` argument rule needs an explicit opt-in |
| [0036](0036-mint-attaches-the-provider-tool-policy.md) | Mint attaches the provider's tool policy by default |
| [0037](0037-control-plane-mcp-response-ceiling-and-degraded.md) | Control-plane MCP: plane responses are capped and embedded-plane answers are marked degraded |
| [0038](0038-process-pin-is-content-and-the-unix-group-kill-is-a-guarded-killpg.md) | Process pinning is content, not just path; the Unix group kill is a guarded `killpg` |
| [0039](0039-wire-grammar-by-kind-and-descriptor-method-validity.md) | Wire grammar by kind and descriptor method validity |
| [0040](0040-yank-rule-retrospective.md) | Retrospective: yank of active-infinity 2.0.0; the yank rule |
| [0041](0041-msrv-1.89.md) | Minimum supported Rust version 1.89 |

## Reading order and supersessions

- **Transports:** 0003 is the original story (shared memory, QUIC, and the
  Connect bridge that carried HTTP/2 framing). 0012 is the **native** HTTP/2
  transport and supersedes the bridge as the way to speak HTTP/2; the bridge
  remains as the Connect/gRPC-compatible adapter. Read 0012 for the current
  design, 0003 for why the transports were chosen, and 0023 for the io_uring
  decision.
- **MSRV:** 0041 is the source of truth and supersedes 0007. A change
  to the minimum supported Rust version is a change to 0041.
- **Yank rule:** 0006 states the original versioning rules; 0040 amends point 5
  (the yank rule) and is the retrospective record for the active-infinity
  2.0.0 yank. A change to the yank rule is a change to 0040.
- **Receipts:** 0016 defines the in-memory receipt and the decision it records;
  0021 defines the durable log that carries those receipts off the process.
- Every ADR states one `**Status:**` line naming the date it was accepted. An ADR
  is never rewritten to change a decision: a later ADR supersedes it and says
  so in its status line.
