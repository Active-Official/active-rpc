//! R2-FACADE-02: the kernel facade must be closed under its documented
//! flows. A program using ONLY `active-rpc-kernel` can call through a
//! provider, open a channel and read its messages, run the durable
//! capability export/restore flow through a record store, implement a
//! provider, and read receipts and replay packages. Every type named here
//! is a re-export in `src/lib.rs`: deleting any one of them must fail this
//! file's build (see also R2-FACADE-08, which asks for one such flow test
//! per facade; this file is the kernel facade's).
//!
//! Honest boundary (recorded, not hidden): a *successful* restore needs a
//! bindable (verified-certificate) peer, and no public facade-only
//! constructor can produce one — `PeerIdentity::from_certificate` is
//! unverified by design (RPC-55) and `from_certificate_for_test` sits
//! behind the `test-utils` feature, which must never be enabled in a
//! shipped build. The boundary bites even earlier: `export_capability`
//! itself refuses an unbound durable cap, so no facade-only program can
//! obtain a record to restore at all. The restore test therefore proves
//! that refusal with the kernel's own error, then runs the restore entry
//! points against a hand-built record sealed with the test's own key and
//! proves they reach their deterministic `rpc/identity` refusal with the
//! exact code. Every restore type resolves and is usable throughout. The
//! full success path is covered by the kernel's own in-crate tests instead.

use active_rpc_kernel::{
    AdmittedIdentity, Agent, Arg, Budget, Call, CapAttrs, CapHandle, CapId, CapabilityRecord,
    Channel, ChannelId, Direction, Error, IdentityPolicy, LaneId, MemoryRecordStore, Message,
    Metrics, Op, PeerIdentity, PromiseHandle, PromiseId, PromiseState, Provider, ProviderId,
    Receipt, ReceiptLog, RecordStore, ReplayPackage, Response, Result, Trace, Value,
};

/// A provider that echoes its first value argument back.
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

    fn invoke(&mut self, _object: u64, call: &Call) -> Result<Response> {
        if call.method != "echo" {
            return Err(Error::InvalidArgument("unknown method"));
        }
        let value = match call.args.first() {
            Some(Arg::Value(value)) => value.clone(),
            _ => Value::Int(7),
        };
        Ok(Response::Value(value))
    }
}

#[test]
fn r2_facade_02_kernel_facade_calls_through_a_provider() -> Result<()> {
    let agent = Agent::new();
    let provider_id: ProviderId = agent.register(Box::new(Echo))?;
    let cap: CapHandle = agent.mint(provider_id, 1, CapAttrs::new(&["echo"]))?;
    let lane: LaneId = agent.create_lane("main", Budget::default())?;
    let promise: PromiseHandle = agent.call(lane, &cap, "echo", vec![Arg::value(Value::Int(7))])?;
    let id: PromiseId = promise.id();
    assert!(
        format!("{id}").starts_with('p'),
        "promise ids print as p<N>"
    );
    assert_eq!(agent.promise_count(), 1);
    assert!(matches!(promise.value()?, Value::Int(7)));
    // The promise lifecycle type is nameable and its settled rule holds,
    // even though no facade path observes a live PromiseState (the kernel
    // free function `promise_state` is not re-exported at the crate root).
    assert!(!PromiseState::Pending.is_settled());
    assert!(PromiseState::Resolved(Value::Int(1)).is_settled());
    assert!(PromiseState::Cancelled.is_settled());
    // Metrics is usable without naming it; the call refused nothing.
    let metrics: Metrics = agent.metrics();
    assert_eq!(metrics.calls_refused, 0);
    let cap_id: CapId = cap.id();
    assert_eq!(cap_id.correlation_id().len(), 16);
    Ok(())
}

#[test]
fn r2_facade_02_kernel_facade_provider_impl_uses_call_and_response() -> Result<()> {
    let mut echo = Echo;
    let call = Call::new("echo", vec![Arg::value(Value::Int(3))]);
    assert!(matches!(call.first(), Some(Arg::Value(Value::Int(3)))));
    let response = echo.invoke(1, &call)?;
    assert!(matches!(response, Response::Value(Value::Int(3))));
    let err = echo
        .invoke(1, &Call::new("nope", vec![]))
        .expect_err("an unknown method must be refused");
    assert!(matches!(err, Error::InvalidArgument(_)));
    Ok(())
}

#[test]
fn r2_facade_02_kernel_facade_creates_channels_and_reads_messages() -> Result<()> {
    let agent = Agent::new();
    let lane: LaneId = agent.create_lane("main", Budget::default())?;
    let channel: ChannelId = agent.create_channel("events", Direction::Both)?;
    assert!(Direction::Both.can_send());
    assert!(Direction::Both.can_receive());
    agent.subscribe(lane, channel)?;
    let first = agent.send(lane, channel, Value::Int(1), &[])?;
    let second = agent.send(lane, channel, Value::Int(2), &[])?;
    assert!(second > first, "channel sends carry increasing sequences");
    // The read half: the agent's channel view, then the queued message.
    assert_eq!(agent.channel(channel)?.queued, 2);
    let message: Option<Message> = agent.recv(lane, channel)?;
    let message = message.expect("a sent message must be receivable");
    assert!(matches!(message.payload, Value::Int(1)));
    assert_eq!(message.sequence, first);
    assert_eq!(message.topic, None);
    assert_eq!(agent.channel(channel)?.queued, 1);
    // The Channel type itself is directly usable, not only nameable.
    // `can_receive` means "has a message for a receiver", not "may receive":
    // it is false on an empty channel and true once a send lands.
    let mut direct = Channel::new(channel, "direct", Direction::Both);
    assert!(direct.can_send());
    assert!(!direct.can_receive());
    let queued = direct.send(lane, Value::Int(9), vec![])?;
    assert!(direct.can_receive());
    let back = direct.recv()?.expect("direct channel recv");
    assert_eq!(back.sequence, queued.sequence);
    assert!(matches!(back.payload, Value::Int(9)));
    Ok(())
}

#[test]
fn r2_facade_02_kernel_facade_restores_through_a_record_store() -> Result<()> {
    let agent = Agent::new();
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key([0x42; 32]);
    let provider: ProviderId = agent.register(Box::new(Echo))?;
    let root = agent.mint(provider, 0, CapAttrs::new(&["echo"]).durable())?;
    let child = agent.attenuate(&root, CapAttrs::new(&["echo"]).durable())?;
    // The boundary, proven by the kernel's own error: an export names the
    // peer the capability was bound to, and no facade-only identity can hold
    // a binding (loopback and anonymous peers cannot bind; a certificate
    // peer needs a transport-verified chain). So an unbound durable cap
    // cannot be exported at all — the full export/restore round trip is
    // unreachable from the facade alone, and the kernel's in-crate tests
    // cover it instead.
    let err = agent
        .export_capability(&child)
        .expect_err("an unbound durable cap must not export");
    assert_eq!(err.code(), "rpc/identity");
    assert!(matches!(err, Error::Identity(_)));
    // A record built and sealed by hand still runs the restore entry points:
    // the seal key is the one this test configured, so the seal verifies and
    // the restore reaches its deterministic identity refusal.
    let mut record = CapabilityRecord {
        provider: "echo".to_string(),
        object: 1,
        content_hash: None,
        methods: ["echo".to_string()].into_iter().collect(),
        budget: Budget::default(),
        read_only: false,
        redact: false,
        path_scope: None,
        topics: None,
        publish: false,
        tool_policy: None,
        bound_to: None,
        expires_at: None,
        wall_clock: false,
        lease_ms: None,
        record_id: [0x42; 32],
        ancestor_record_ids: vec![],
        seal: None,
    };
    record.seal_with(&[0x42; 32]);
    assert!(record.seal_is_valid(&[0x42; 32]));
    assert!(!record.seal_is_valid(&[0x43; 32]));
    let json = record.to_json();
    let reparsed = CapabilityRecord::from_json(&json)?;
    assert_eq!(reparsed, record);
    // The store is usable through the trait alone.
    let mut store = MemoryRecordStore::new();
    assert!(store.is_empty());
    assert!(!store.is_restored(&record.record_id));
    store.claim(&[0u8; 32])?;
    assert!(store.is_restored(&[0u8; 32]));
    assert_eq!(store.len(), 1);
    store.sync()?;
    // Admission through the facade alone: loopback is admitted but cannot
    // hold a binding, which is exactly the boundary the restore flow hits.
    let peer: AdmittedIdentity =
        IdentityPolicy::local().admit(Some(&PeerIdentity::loopback()), true)?;
    assert!(!peer.can_bind());
    assert_eq!(peer.fingerprint(), PeerIdentity::loopback().fingerprint());
    // The no-store entry point refuses without a store.
    let err = agent
        .restore_capability(&record, &peer)
        .expect_err("restore without a store must refuse");
    assert_eq!(err.code(), "rpc/persistence");
    // With a store the flow reaches its deterministic identity refusal:
    // the record names no peer, so nobody can restore it.
    let err = agent
        .restore_capability_with(&record, &peer, Some(&mut store))
        .expect_err("an unbound record must not restore");
    assert_eq!(err.code(), "rpc/identity");
    assert!(matches!(err, Error::Identity(_)));
    let err = agent
        .restore_capability_in_process_only(&record, &peer)
        .expect_err("the single-process restore refuses the same way");
    assert_eq!(err.code(), "rpc/identity");
    Ok(())
}

#[test]
fn r2_facade_02_kernel_facade_names_receipts_and_replay() -> Result<()> {
    let agent = Agent::new();
    agent.enable_receipts(true);
    let provider: ProviderId = agent.register(Box::new(Echo))?;
    let cap: CapHandle = agent.mint(provider, 1, CapAttrs::new(&["echo"]))?;
    let lane: LaneId = agent.create_lane("main", Budget::default())?;
    let promise = agent.call(lane, &cap, "echo", vec![Arg::value(Value::Int(7))])?;
    assert!(matches!(promise.value()?, Value::Int(7)));
    // Receipts: the call sealed one, and it verifies against the key.
    let receipts: Vec<Receipt> = agent.receipts();
    assert!(!receipts.is_empty(), "a decided call must seal a receipt");
    let receipt = receipts
        .iter()
        .find(|receipt| receipt.method == "echo")
        .expect("the echo call must have a receipt");
    assert!(receipt.sequence >= 1);
    assert!(receipt.verify(&agent.receipt_key()));
    // ReceiptLog: the receipt round-trips through a file log.
    let path =
        std::env::temp_dir().join(format!("r2-facade-02-receipt-log-{}", std::process::id()));
    let log = ReceiptLog::create(path.clone())?;
    log.append(receipt)?;
    assert_eq!(log.len()?, 1);
    log.verify_chain()?;
    let back = log.records()?;
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].method, "echo");
    assert_eq!(log.snapshot()?.len(), 1);
    std::fs::remove_file(&path).ok();
    // Replay: a package built from the facade alone round-trips exactly.
    let package = ReplayPackage {
        latency_ms: 1,
        ops: vec![
            Op::SetLatency(1),
            Op::Mint {
                methods: vec!["echo".to_string()],
                ttl_ms: None,
            },
            Op::Attenuate {
                parent: 0,
                methods: vec!["echo".to_string()],
                ttl_ms: None,
            },
            Op::Call {
                cap: 0,
                method: "echo".to_string(),
                arg_bytes: 4,
            },
            Op::Revoke { cap: 0 },
        ],
        trace: vec![Trace {
            event: "cap.minted".to_string(),
            cap: Some(0),
        }],
    };
    let bytes = package.encode()?;
    let decoded = ReplayPackage::decode(&bytes)?;
    assert_eq!(decoded, package);
    Ok(())
}
