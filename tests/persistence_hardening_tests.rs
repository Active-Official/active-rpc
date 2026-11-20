//! Hardening of the durable-capability record and the security helpers (R-16):
//! a record is single-use across kernels, an unparsable record is never exported,
//! the security helpers inspect module bytes, and the parser speaks the durable
//! error vocabulary.

#[cfg(feature = "test-utils")]
use active_rpc::cap::{CapAttrs, CapPersistence};
#[cfg(feature = "test-utils")]
use active_rpc::identity::IdentityPolicy;
#[cfg(feature = "test-utils")]
use active_rpc::kernel::Provider;
use active_rpc::persistence::CapabilityRecord;
#[cfg(feature = "test-utils")]
use active_rpc::persistence::{MemoryRecordStore, RecordStore};
use active_rpc::security::{assert_no_secret_material, redact_module, redact_value, SECRET_MARKER};
use active_rpc::value::Value;
#[cfg(feature = "test-utils")]
use active_rpc::value::{Call, Response};
#[cfg(feature = "test-utils")]
use active_rpc::{Agent, Error, PeerIdentity};
#[cfg(feature = "test-utils")]
use active_rpc::{Budget, CapHandle, CapId, ProviderId};
#[cfg(feature = "test-utils")]
use std::cell::RefCell;
#[cfg(feature = "test-utils")]
use std::collections::BTreeSet;
#[cfg(feature = "test-utils")]
use std::fs::File;
#[cfg(feature = "test-utils")]
use std::io::{BufWriter, Write};
#[cfg(feature = "test-utils")]
use std::path::{Path, PathBuf};
#[cfg(feature = "test-utils")]
use std::rc::Rc;
#[cfg(feature = "test-utils")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "test-utils")]
use std::sync::Arc;

#[cfg(feature = "test-utils")]
fn admitted(name: &[u8]) -> active_rpc::AdmittedIdentity {
    active_rpc::IdentityPolicy::default()
        .admit(Some(&PeerIdentity::from_certificate_for_test(name)), false)
        .expect("admitted")
}

#[cfg(feature = "test-utils")]
fn durable_agent() -> (Agent, active_rpc::ProviderId) {
    let agent = Agent::with_secret([0x61; 32]);
    agent.set_record_seal_key([0x62; 32]);
    agent.set_durable_capabilities(true);
    // A record names a real object: restore refuses one whose object the
    // provider no longer holds (round 32, #3). The module is installed first,
    // so it takes object id 0.
    let mut provider = active_rpc::domain::ModuleProvider::new();
    let mut module = active_infinity::InfinityModule::new();
    let root = module.push(active_infinity::Inode::Str("app".to_string()));
    module.set_root(Some(root));
    provider.install(module).expect("install");
    let provider = agent
        .register(Box::new(provider))
        .expect("register provider");
    (agent, provider)
}

#[cfg(feature = "test-utils")]
fn durable_cap(agent: &Agent, provider: active_rpc::ProviderId) -> active_rpc::CapHandle {
    let mut attrs = CapAttrs::new(&["metadata"]);
    attrs.persistence = CapPersistence::Durable;
    attrs.budget.max_calls = 4;
    agent
        .mint_bound(&admitted(b"owner"), provider, 0, attrs)
        .expect("durable cap")
}

// ---------------------------------------------------------------------------
// A2: one record, one restore, even across kernels
// ---------------------------------------------------------------------------

#[cfg(feature = "test-utils")]
#[test]
fn a_record_restores_once_across_kernels_sharing_a_store() {
    let (first, provider) = durable_agent();
    let cap = durable_cap(&first, provider);
    let record = first.export_capability(&cap).expect("export");
    drop(cap);

    let mut store = MemoryRecordStore::new();
    let restored = first
        .restore_capability_with(&record, &admitted(b"owner"), &mut store)
        .expect("the first restore");
    assert_eq!(store.len(), 1);
    drop(restored);

    // A second kernel with the same seal key would otherwise mint a second full
    // grant from the same record. The store is what stops it.
    let (second, _provider) = durable_agent();
    let error = second
        .restore_capability_with(&record, &admitted(b"owner"), &mut store)
        .expect_err("a record is single-use across kernels");
    assert_eq!(error.code(), "rpc/persistence");
    assert_eq!(store.len(), 1);
}

#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_cannot_remember_refuses_and_revokes_the_grant() {
    struct Broken;
    impl RecordStore for Broken {
        fn is_restored(&self, _id: &[u8; 32]) -> bool {
            false
        }
        fn mark_restored(&mut self, _id: &[u8; 32]) -> active_rpc::Result<()> {
            Err(Error::persistence("the store is read-only"))
        }
        fn claim(&mut self, id: &[u8; 32]) -> active_rpc::Result<()> {
            self.mark_restored(id)
        }
    }

    let (agent, provider) = durable_agent();
    let cap = durable_cap(&agent, provider);
    let record = agent.export_capability(&cap).expect("export");
    drop(cap);
    let error = agent
        .restore_capability_with(&record, &admitted(b"owner"), &mut Broken)
        .expect_err("a store that cannot remember refuses the restore");
    assert_eq!(error.code(), "rpc/persistence");
    // The claim happens *before* the mint, so a store that cannot claim leaves
    // no grant behind at all (the old order minted one and then revoked it).
    assert_eq!(
        agent.metrics().promises_pending,
        0,
        "a refused claim leaves nothing to run"
    );
    // The record was not consumed: a working deployment can still restore it.
    let mut store = MemoryRecordStore::new();
    let restored = agent
        .restore_capability_with(&record, &admitted(b"owner"), &mut store)
        .expect("the record is intact after a failed claim");
    drop(restored);
    assert_eq!(store.len(), 1);
}

/// A store that detects the conflict (rather than a write error) also leaves
/// exactly one grant.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_detects_a_conflict_leaves_one_grant() {
    struct Conflict(bool);
    impl RecordStore for Conflict {
        fn is_restored(&self, _id: &[u8; 32]) -> bool {
            false
        }
        fn mark_restored(&mut self, _id: &[u8; 32]) -> active_rpc::Result<()> {
            if self.0 {
                return Err(Error::persistence("duplicate"));
            }
            self.0 = true;
            Ok(())
        }
        fn claim(&mut self, _id: &[u8; 32]) -> active_rpc::Result<()> {
            self.mark_restored(_id)
        }
    }

    let (first, provider) = durable_agent();
    let cap = durable_cap(&first, provider);
    let record = first.export_capability(&cap).expect("export");
    drop(cap);
    let mut store = Conflict(false);
    let restored = first
        .restore_capability_with(&record, &admitted(b"owner"), &mut store)
        .expect("the first restore claims the record");
    drop(restored);

    let (second, _provider) = durable_agent();
    let error = second
        .restore_capability_with(&record, &admitted(b"owner"), &mut store)
        .expect_err("the second restore is a conflict");
    assert_eq!(error.code(), "rpc/persistence");
}

// ---------------------------------------------------------------------------
// A1: the parser does not authenticate, and restore is the only bridge
// ---------------------------------------------------------------------------

#[cfg(feature = "test-utils")]
#[test]
fn an_unsealed_record_parses_but_never_restores() {
    let (agent, provider) = durable_agent();
    let cap = durable_cap(&agent, provider);
    let mut record = agent.export_capability(&cap).expect("export");
    drop(cap);
    record.seal = None;
    // The parser is a parser: it accepts the shape.
    let parsed = CapabilityRecord::from_json(&record.to_json()).expect("parse");
    assert!(parsed.seal.is_none());
    // The authority comes only from the audited path, which checks the seal.
    let error = agent
        .restore_capability_in_process_only(&parsed, &admitted(b"owner"))
        .expect_err("an unsealed record is not authority");
    assert_eq!(error.code(), "rpc/persistence");
}

// ---------------------------------------------------------------------------
// A4: an unparsable record is never exported
// ---------------------------------------------------------------------------

#[cfg(feature = "test-utils")]
#[test]
fn an_unreadable_path_scope_is_refused_at_mint() {
    let (agent, provider) = durable_agent();
    // The parser refuses a path scope over 1024 bytes. Since R-03 round 4 the
    // mint applies the same rule, so a capability that could never be exported
    // or restored is never created. (Before that round the mint accepted it and
    // the export refused, leaving an unusable capability behind.)
    let mut attrs = CapAttrs::new(&["metadata"]);
    attrs.persistence = CapPersistence::Durable;
    attrs.path_scope = Some("p".repeat(2_000));
    let error = agent
        .mint_bound(&admitted(b"owner"), provider, 0, attrs)
        .expect_err("an unreadable path scope is refused at the mint");
    assert_eq!(error.code(), "rpc/invalid-argument");

    // A control character in the scope is refused the same way.
    let mut attrs = CapAttrs::new(&["metadata"]);
    attrs.path_scope = Some("a\u{2028}b".to_string());
    let error = agent
        .mint(provider, 0, attrs)
        .expect_err("a scope with a reordering character is refused");
    assert_eq!(error.code(), "rpc/invalid-argument");
}

// ---------------------------------------------------------------------------
// H6: the parser speaks the durable vocabulary
// ---------------------------------------------------------------------------

#[test]
fn a_record_with_a_zero_ceiling_is_a_persistence_refusal() {
    let text = r#"{"format":"active-rpc/capability-record/1","provider":"echo","object":0,
      "methods":["echo"],
      "budget":{"calls":0,"bytes":1,"wall_ms":1,"nodes":1,"depth":1,"array_len":1,"value_size":1},
      "read_only":false,"redact":false,"path_scope":null,"topics":null,"tool_policy":null,
      "bound_to":null,"expires_at":null}"#;
    let error = CapabilityRecord::from_json(text).expect_err("a zero ceiling is refused");
    assert_eq!(error.code(), "rpc/persistence", "{error}");
}

// ---------------------------------------------------------------------------
// A3: the security helpers inspect module bytes
// ---------------------------------------------------------------------------

/// A module with a secret node, encoded.
fn module_with_a_secret() -> Vec<u8> {
    use active_infinity::{encode, InfinityModule, Inode};
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(active_infinity::SecretBytes::new(b"canary")));
    let key = module.push(Inode::Str("password".to_string()));
    // A module needs a root: without one the encoder emits an empty arena.
    let root = module.push(Inode::Table {
        fields: vec![("k".to_string(), key), ("v".to_string(), secret)],
    });
    module.set_root(Some(root));
    encode(&module).expect("encode")
}

#[test]
fn a_module_that_carries_a_secret_is_refused_and_redacts() {
    let bytes = module_with_a_secret();
    // The value model has no secret variant for module bytes, so the helper has
    // to decode them: this is the case it used to pass through.
    let error = assert_no_secret_material(&Value::Module(bytes.clone()))
        .expect_err("a module with a secret node is secret material");
    assert_eq!(error.code(), "rpc/provider", "{error}");

    // Redaction rewrites the node rather than handing back the bytes.
    match redact_value(Value::Module(bytes.clone())) {
        Value::Module(redacted) => {
            assert_ne!(redacted, bytes, "the redacted module must differ");
            assert_eq!(assert_no_secret_material(&Value::Module(redacted)), Ok(()));
        }
        other => panic!("a decodable module stays a module: {other:?}"),
    }
    // And the shared redactor agrees with the value-level one.
    let redacted = redact_module(&bytes).expect("redact");
    assert_eq!(assert_no_secret_material(&Value::Module(redacted)), Ok(()));
}

#[test]
fn a_module_without_secrets_passes_and_is_untouched() {
    use active_infinity::{encode, InfinityModule, Inode};
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str("plain".to_string()));
    module.set_root(Some(root));
    let bytes = encode(&module).expect("encode");
    assert_no_secret_material(&Value::Module(bytes.clone())).expect("no secret");
    match redact_value(Value::Module(bytes.clone())) {
        Value::Module(same) => assert_eq!(same, bytes),
        other => panic!("expected a module, got {other:?}"),
    }
    assert!(SECRET_MARKER.contains("SECRET"));
}

// ---------------------------------------------------------------------------
// R2-PERSIST-04: a `RecordStore::claim` is single-use only if it is durable
// ---------------------------------------------------------------------------
//
// The audit probe (`probe_persistence_r2.rs`,
// `r2_persist_04_buffered_claim_lost_on_crash_double_restores`) shows a
// natural file-backed store — append the id through a `BufWriter`, return
// `Ok` as soon as the bytes are buffered — losing every recent claim to a
// crash, so the next kernel restores the same record again. The trait
// never asked for durability; now it does (`RecordStore::claim`, and the
// `sync` hook the kernel calls after `claim` and before the mint).
//
// The port below keeps the probe's shape (same secrets, same seal, same
// Echo provider, same crash model: `mem::forget` the store with the claim
// still buffered) and adapts only what HEAD forces:
// - `register` returns `Result` now (RPC-51): `.expect("register provider")`.
// - `admit` refuses an unverified certificate identity (RPC-55): the test
//   peer is built with `from_certificate_for_test` (same bytes, same
//   fingerprint). `call_as` skips `admit`, so `persist04_peer` keeps the
//   audited constructor.
// - File names carry a per-test counter as well as the pid: the probe ran
//   one test per process, but this suite runs its tests in parallel threads
//   of one process, so a pid alone no longer disambiguates.
// - A `Persist04ClaimFileGuard` removes the claim file on drop, so a test
//   that panics mid-way (an `expect` before the cleanup) cannot leak a Temp
//   file.

#[cfg(feature = "test-utils")]
struct Persist04Echo;

#[cfg(feature = "test-utils")]
impl Provider for Persist04Echo {
    fn name(&self) -> &'static str {
        "echo"
    }
    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }
    fn mutating(&self, _method: &str) -> bool {
        false
    }
    fn invoke(&mut self, _object: u64, call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(
            call.args
                .iter()
                .find_map(|arg| match arg {
                    active_rpc::value::Arg::Value(value) => Some(value.clone()),
                    _ => None,
                })
                .unwrap_or(Value::Text("ok".into())),
        ))
    }
}

#[cfg(feature = "test-utils")]
fn persist04_admitted(certificate: &[u8]) -> active_rpc::AdmittedIdentity {
    // RPC-55: admit refuses an unverified certificate identity, so the test
    // peer is built with the verified test constructor (same bytes, same
    // fingerprint). The loopback flag is irrelevant for a verified identity.
    let peer = PeerIdentity::from_certificate_for_test(certificate);
    IdentityPolicy::default()
        .admit(Some(&peer), true)
        .expect("admit")
}

#[cfg(feature = "test-utils")]
fn persist04_peer(certificate: &[u8]) -> PeerIdentity {
    PeerIdentity::from_certificate(certificate)
}

#[cfg(feature = "test-utils")]
static PERSIST04_LANE_SEQ: AtomicUsize = AtomicUsize::new(0);

/// True when `cap` answers one `echo` call on `agent` as `peer_cert`.
#[cfg(feature = "test-utils")]
fn persist04_call_ok(agent: &Agent, cap: &CapHandle, peer_cert: &[u8]) -> bool {
    let n = PERSIST04_LANE_SEQ.fetch_add(1, Ordering::SeqCst);
    let lane = agent
        .create_lane(format!("probe-{n}"), Budget::default())
        .expect("lane");
    let promise = match agent.call_as(
        Some(&persist04_peer(peer_cert)),
        lane,
        cap,
        "echo",
        Vec::new(),
    ) {
        Ok(promise) => promise,
        Err(error) => {
            println!("call refused: {} ({})", error, error.code());
            return false;
        }
    };
    agent.run();
    match promise.value() {
        Ok(value) => {
            println!("call answered: {value:?}");
            true
        }
        Err(error) => {
            println!("call failed: {} ({})", error, error.code());
            false
        }
    }
}

#[cfg(feature = "test-utils")]
fn persist04_durable_attrs() -> CapAttrs {
    let mut attrs = CapAttrs::new(&["echo"]);
    attrs.persistence = CapPersistence::Durable;
    attrs
}

/// Agent pair sharing one kernel secret and one seal key (one deployment,
/// two kernels), each with its own Echo provider.
#[cfg(feature = "test-utils")]
fn persist04_two_kernels(
    secret: [u8; 32],
    seal: [u8; 32],
) -> (Agent, ProviderId, Agent, ProviderId) {
    let a = Agent::with_secret(secret);
    a.set_durable_capabilities(true);
    a.set_record_seal_key(seal);
    let pa = a
        .register(Box::new(Persist04Echo))
        .expect("register provider");
    let b = Agent::with_secret(secret);
    b.set_durable_capabilities(true);
    b.set_record_seal_key(seal);
    let pb = b
        .register(Box::new(Persist04Echo))
        .expect("register provider");
    (a, pa, b, pb)
}

/// One claim file per test: the pid plus a per-test counter, so tests in
/// parallel threads of one process never share a path.
#[cfg(feature = "test-utils")]
static PERSIST04_FILE_SEQ: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "test-utils")]
fn persist04_claim_file_path(tag: &str) -> PathBuf {
    let n = PERSIST04_FILE_SEQ.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("r2-persist-04-{}-{n}-{tag}", std::process::id()))
}

/// Removes the claim file when dropped, so a test that panics before its
/// cleanup still leaves no Temp file behind.
#[cfg(feature = "test-utils")]
struct Persist04ClaimFileGuard {
    path: PathBuf,
}

#[cfg(feature = "test-utils")]
impl Drop for Persist04ClaimFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A natural file-backed [`RecordStore`], ported from the audit probe, now
/// written against the durable contract: claims are appended through a
/// `BufWriter` and `claim` returns `Ok` as soon as the bytes are buffered —
/// but `sync` flushes + fsyncs, and the kernel calls it after `claim` and
/// before the mint, so a claim is durable before the grant exists.
/// `is_restored` answers from the synced set only: a buffered-but-unsynced
/// claim is not durable state, and a crash could still lose it.
#[cfg(feature = "test-utils")]
struct Persist04BufferedFileStore {
    writer: BufWriter<File>,
    seen: BTreeSet<[u8; 32]>,
    durable: BTreeSet<[u8; 32]>,
}

#[cfg(feature = "test-utils")]
impl Persist04BufferedFileStore {
    fn create(path: &Path) -> Self {
        Self {
            writer: BufWriter::new(File::create(path).expect("create claim file")),
            seen: BTreeSet::new(),
            durable: BTreeSet::new(),
        }
    }

    fn open(path: &Path) -> Self {
        let mut seen = BTreeSet::new();
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines() {
                if line.len() == 64 {
                    let mut id = [0u8; 32];
                    for (i, slot) in id.iter_mut().enumerate() {
                        *slot = u8::from_str_radix(&line[i * 2..i * 2 + 2], 16).expect("hex");
                    }
                    seen.insert(id);
                }
            }
        }
        // Everything the file holds survived a crash by construction: the
        // reopened store's durable set is the file's set.
        let durable = seen.clone();
        Self {
            writer: BufWriter::new(
                File::options()
                    .append(true)
                    .open(path)
                    .expect("open claim file"),
            ),
            seen,
            durable,
        }
    }
}

#[cfg(feature = "test-utils")]
fn persist04_hex_id(id: &[u8; 32]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(feature = "test-utils")]
impl RecordStore for Persist04BufferedFileStore {
    fn is_restored(&self, record_id: &[u8; 32]) -> bool {
        // Durable state only: `seen` holds claims the buffer may still owe
        // the disk, and answering from it would call a losable claim restored.
        self.durable.contains(record_id)
    }

    fn mark_restored(&mut self, record_id: &[u8; 32]) -> active_rpc::Result<()> {
        // The advisory path commits like the kernel path: claim, then sync.
        self.claim(record_id)?;
        self.sync()
    }

    fn claim(&mut self, record_id: &[u8; 32]) -> active_rpc::Result<()> {
        if !self.seen.insert(*record_id) {
            return Err(Error::persistence("the record was already restored"));
        }
        writeln!(self.writer, "{}", persist04_hex_id(record_id))
            .map_err(|_| Error::persistence("claim write failed"))?;
        // Deliberately no flush() / sync_all() here: the kernel's `sync`
        // is what makes the claim durable, before the mint.
        Ok(())
    }

    fn sync(&mut self) -> active_rpc::Result<()> {
        self.writer
            .flush()
            .and_then(|()| self.writer.get_ref().sync_all())
            .map_err(|_| Error::persistence("claim sync failed"))?;
        // Every claim accepted so far is now durable.
        self.durable = self.seen.clone();
        Ok(())
    }
}

/// R2-PERSIST-04: a buffered file-backed claim survives a crash, so the
/// record restores once. Ported from the audit probe
/// (`r2_persist_04_buffered_claim_lost_on_crash_double_restores`): the
/// probe's store never flushed, and the trait never asked it to. The
/// store here is the same shape, written against the new contract —
/// `claim` buffers, `sync` flushes + fsyncs — and the kernel calls `sync`
/// after `claim` and before the mint, so the claim is on disk before the
/// grant exists and `mem::forget` (the crash analogue) loses nothing.
#[cfg(feature = "test-utils")]
#[test]
fn a_buffered_claim_survives_a_crash_once_the_kernel_syncs_it() {
    let secret = [0x77; 32];
    let seal = [0x97; 32];
    let (a, pa, b, _pb) = persist04_two_kernels(secret, seal);
    let owner = persist04_admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, persist04_durable_attrs())
        .expect("durable cap");
    let record = a.export_capability(&cap).expect("export");
    drop(cap);

    let path = persist04_claim_file_path("main");
    let _guard = Persist04ClaimFileGuard { path: path.clone() };
    let _ = std::fs::remove_file(&path);
    let mut store1 = Persist04BufferedFileStore::create(&path);
    let restored_b = b
        .restore_capability_with(&record, &owner, &mut store1)
        .expect("first restore");
    assert!(
        persist04_call_ok(&b, &restored_b, b"durable-owner"),
        "first restored grant calls"
    );
    // Simulated crash: the process dies with the claim still in the
    // BufWriter. `mem::forget` models exactly that -- but the kernel's
    // `sync` already flushed + fsynced the claim before the mint, so
    // there is nothing left in the buffer to lose.
    std::mem::forget(store1);
    drop(restored_b);
    drop(b);
    let persisted = std::fs::read_to_string(&path).expect("read claim file");

    let mut store2 = Persist04BufferedFileStore::open(&path);
    assert!(
        store2.is_restored(&record.record_id),
        "the reopened store answers from durable state: the claim survived the crash"
    );
    let c = Agent::with_secret(secret);
    c.set_durable_capabilities(true);
    c.set_record_seal_key(seal);
    c.register(Box::new(Persist04Echo))
        .expect("register provider");
    match c.restore_capability_with(&record, &owner, &mut store2) {
        Ok(restored_c) => {
            let callable = persist04_call_ok(&c, &restored_c, b"durable-owner");
            panic!(
                "REPRODUCED R2-PERSIST-04: after a crash lost the buffered \
                 claim, a second kernel restored the same record and its \
                 grant calls: callable={callable} -- one credential, two live \
                 grants, budgets doubled (claim file after the crash: {persisted:?})"
            );
        }
        Err(error) => {
            assert_eq!(error.code(), "rpc/persistence");
            assert!(
                !persisted.is_empty(),
                "the claim reached disk before the crash: the file holds it"
            );
            println!("OK: second restore refused: {}", error.code());
        }
    }
}

/// The audit probe's store verbatim: `claim` buffers, `sync` is the
/// default no-op, `is_restored` answers from the in-memory set. It
/// violates the durable contract on purpose — the control.
#[cfg(feature = "test-utils")]
struct Persist04NeverSyncStore {
    writer: BufWriter<File>,
    seen: BTreeSet<[u8; 32]>,
}

#[cfg(feature = "test-utils")]
impl Persist04NeverSyncStore {
    fn create(path: &Path) -> Self {
        Self {
            writer: BufWriter::new(File::create(path).expect("create claim file")),
            seen: BTreeSet::new(),
        }
    }

    fn open(path: &Path) -> Self {
        let mut seen = BTreeSet::new();
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines() {
                if line.len() == 64 {
                    let mut id = [0u8; 32];
                    for (i, slot) in id.iter_mut().enumerate() {
                        *slot = u8::from_str_radix(&line[i * 2..i * 2 + 2], 16).expect("hex");
                    }
                    seen.insert(id);
                }
            }
        }
        Self {
            writer: BufWriter::new(
                File::options()
                    .append(true)
                    .open(path)
                    .expect("open claim file"),
            ),
            seen,
        }
    }
}

#[cfg(feature = "test-utils")]
impl RecordStore for Persist04NeverSyncStore {
    fn is_restored(&self, record_id: &[u8; 32]) -> bool {
        self.seen.contains(record_id)
    }

    fn mark_restored(&mut self, record_id: &[u8; 32]) -> active_rpc::Result<()> {
        self.claim(record_id)
    }

    fn claim(&mut self, record_id: &[u8; 32]) -> active_rpc::Result<()> {
        if !self.seen.insert(*record_id) {
            return Err(Error::persistence("the record was already restored"));
        }
        writeln!(self.writer, "{}", persist04_hex_id(record_id))
            .map_err(|_| Error::persistence("claim write failed"))?;
        // Deliberately no flush() / sync_all(): the trait never asked for
        // it — this is the store the finding is about. No `sync` override,
        // so the kernel's `sync` call is the default no-op.
        Ok(())
    }
}

/// R2-PERSIST-04 (control): a store that buffers in `claim` and never
/// makes the claim durable still loses it on crash — the kernel cannot
/// conjure durability for a store that violates the `RecordStore`
/// contract. The second restore succeeds and its grant calls, which is
/// the harm, and which also proves the main test above is non-vacuous:
/// it fails exactly when durability is absent.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_never_makes_its_claim_durable_still_double_restores() {
    let secret = [0x77; 32];
    let seal = [0x97; 32];
    let (a, pa, b, _pb) = persist04_two_kernels(secret, seal);
    let owner = persist04_admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, persist04_durable_attrs())
        .expect("durable cap");
    let record = a.export_capability(&cap).expect("export");
    drop(cap);

    let path = persist04_claim_file_path("control");
    let _guard = Persist04ClaimFileGuard { path: path.clone() };
    let _ = std::fs::remove_file(&path);
    let mut store1 = Persist04NeverSyncStore::create(&path);
    let restored_b = b
        .restore_capability_with(&record, &owner, &mut store1)
        .expect("first restore");
    assert!(
        persist04_call_ok(&b, &restored_b, b"durable-owner"),
        "first restored grant calls"
    );
    // Simulated crash, as in the main test — but nothing ever flushed the
    // claim, so the buffer dies with the store.
    std::mem::forget(store1);
    drop(restored_b);
    drop(b);
    let persisted = std::fs::read_to_string(&path).expect("read claim file");
    assert!(
        persisted.is_empty(),
        "control setup: the buffered claim must not have reached disk, got {persisted:?}"
    );

    let mut store2 = Persist04NeverSyncStore::open(&path);
    assert!(
        !store2.is_restored(&record.record_id),
        "control setup: the reopened store sees the record as fresh"
    );
    let c = Agent::with_secret(secret);
    c.set_durable_capabilities(true);
    c.set_record_seal_key(seal);
    c.register(Box::new(Persist04Echo))
        .expect("register provider");
    let restored_c = c
        .restore_capability_with(&record, &owner, &mut store2)
        .expect("the non-conforming store restores twice: the kernel cannot save it");
    assert!(
        persist04_call_ok(&c, &restored_c, b"durable-owner"),
        "the second grant calls: one credential, two live grants"
    );
}

/// R2-PERSIST-04: a `sync` failure refuses the restore with no grant
/// minted. The `sync` error is propagated with `?`, never swallowed: a
/// store whose disk is gone must not mint a grant its claim cannot outlive.
#[cfg(feature = "test-utils")]
#[test]
fn a_failed_sync_refuses_the_restore_and_spends_the_record_in_that_store() {
    /// A store that records the claim in memory but can never make it
    /// durable: `sync` always fails. Deliberately non-durable in every
    /// method — it exists to pin the kernel's behaviour when `sync`
    /// fails, not as a contract example.
    struct FailingSyncStore {
        seen: BTreeSet<[u8; 32]>,
    }

    impl RecordStore for FailingSyncStore {
        fn is_restored(&self, record_id: &[u8; 32]) -> bool {
            self.seen.contains(record_id)
        }

        fn mark_restored(&mut self, record_id: &[u8; 32]) -> active_rpc::Result<()> {
            self.claim(record_id)
        }

        fn claim(&mut self, record_id: &[u8; 32]) -> active_rpc::Result<()> {
            if self.seen.insert(*record_id) {
                Ok(())
            } else {
                Err(Error::persistence("the record was already restored"))
            }
        }

        fn sync(&mut self) -> active_rpc::Result<()> {
            Err(Error::persistence("the claim could not be made durable"))
        }
    }

    let secret = [0x77; 32];
    let seal = [0x97; 32];
    let (a, pa, b, _pb) = persist04_two_kernels(secret, seal);
    let owner = persist04_admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, persist04_durable_attrs())
        .expect("durable cap");
    let record = a.export_capability(&cap).expect("export");
    drop(cap);

    let mut store = FailingSyncStore {
        seen: BTreeSet::new(),
    };
    let error = b
        .restore_capability_with(&record, &owner, &mut store)
        .expect_err("a sync failure refuses the restore");
    assert_eq!(error.code(), "rpc/persistence");
    // The claim happens *before* the mint, and the sync happens before the
    // mint too, so a failed sync leaves no grant behind at all.
    assert_eq!(
        b.metrics().promises_pending,
        0,
        "a refused sync leaves nothing to run"
    );
    // The claim itself landed in this store: a retry against the same store
    // is a conflict, fail-closed — the record is spent here, and the
    // operator reconciles (ADR-0010).
    let error = b
        .restore_capability_with(&record, &owner, &mut store)
        .expect_err("the failed sync spent the record in this store");
    assert_eq!(error.code(), "rpc/persistence");
    // The failed attempt minted nothing and burned nothing outside the
    // failing store: a working store still restores the record once.
    let mut working = MemoryRecordStore::new();
    let restored = b
        .restore_capability_with(&record, &owner, &mut working)
        .expect("the record is intact after a failed sync");
    drop(restored);
    assert_eq!(working.len(), 1);
}

// ---------------------------------------------------------------------------
// R2-PERSIST-02: export state has no expiry and no cross-kernel release
// ---------------------------------------------------------------------------

/// Echo provider that records every `on_drop` delivery, so pin behaviour is
/// observable: a pinned object never sees `on_drop`.
/// The alias keeps the drop log's type below clippy's type-complexity bar.
#[cfg(feature = "test-utils")]
type Persist02Drops = Rc<RefCell<Vec<(u64, CapId)>>>;

#[cfg(feature = "test-utils")]
struct Persist02Echo {
    drops: Persist02Drops,
}

#[cfg(feature = "test-utils")]
impl Persist02Echo {
    fn new() -> (Self, Persist02Drops) {
        let drops = Rc::new(RefCell::new(Vec::new()));
        (
            Self {
                drops: Rc::clone(&drops),
            },
            drops,
        )
    }
}

#[cfg(feature = "test-utils")]
impl Provider for Persist02Echo {
    fn name(&self) -> &'static str {
        "echo"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(
            call.args
                .iter()
                .find_map(|arg| match arg {
                    active_rpc::value::Arg::Value(value) => Some(value.clone()),
                    _ => None,
                })
                .unwrap_or(Value::Text("ok".into())),
        ))
    }

    fn on_drop(&mut self, object: u64, cap: CapId) {
        self.drops.borrow_mut().push((object, cap));
    }

    fn take_drop_notifications(&mut self) -> Vec<(u64, CapId)> {
        std::mem::take(&mut *self.drops.borrow_mut())
    }
}

/// R2-R08B-09 review rework 4, F1: a provider that answers every call with
/// a fixed-size text value, however small the arguments are -- so a test can
/// stick a byte-budgeted ancestor through a sibling without the queue charge
/// (which counts the arguments) refusing first. The reply's wire size is
/// `5 + reply_bytes` (`Value::shape`: a `Text` costs 5 plus its length).
/// It also answers `echo`, so `persist02_advance_clock` can run on it.
#[cfg(feature = "test-utils")]
struct PersistBigReply {
    calls: Arc<AtomicUsize>,
    reply_bytes: usize,
}

#[cfg(feature = "test-utils")]
impl PersistBigReply {
    fn new(calls: Arc<AtomicUsize>, reply_bytes: usize) -> Self {
        Self { calls, reply_bytes }
    }
}

#[cfg(feature = "test-utils")]
impl Provider for PersistBigReply {
    fn name(&self) -> &'static str {
        "big-reply"
    }

    fn methods(&self) -> Vec<String> {
        vec!["big".to_string(), "echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Response::Value(Value::Text("x".repeat(self.reply_bytes))))
    }
}

/// R2-R08B-09 review rework 5, HIGH: a provider that answers every
/// `big` call with a fixed-size text value PLUS a fixed dropped-byte
/// count (`Response::Counted`), so a test can stick a byte-budgeted
/// ancestor with a dropped charge -- the dropped charge is billed
/// before the value, so the value is never charged when the dropped
/// charge fails. It also answers `echo` with a plain value, so
/// `persist02_advance_clock` can run on it; the counter counts only
/// `big` calls, so it measures exactly the provider runs of the
/// method under test.
#[cfg(feature = "test-utils")]
struct PersistCountedReply {
    calls: Arc<AtomicUsize>,
    reply_bytes: usize,
    dropped_bytes: u64,
}

#[cfg(feature = "test-utils")]
impl PersistCountedReply {
    fn new(calls: Arc<AtomicUsize>, reply_bytes: usize, dropped_bytes: u64) -> Self {
        Self {
            calls,
            reply_bytes,
            dropped_bytes,
        }
    }
}

#[cfg(feature = "test-utils")]
impl Provider for PersistCountedReply {
    fn name(&self) -> &'static str {
        "counted-reply"
    }

    fn methods(&self) -> Vec<String> {
        vec!["big".to_string(), "echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, call: &Call) -> active_rpc::Result<Response> {
        if call.method == "big" {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Response::Counted {
                value: Value::Text("x".repeat(self.reply_bytes)),
                dropped_bytes: self.dropped_bytes,
            })
        } else {
            Ok(Response::Value(Value::Text("ok".into())))
        }
    }
}

/// Agent pair sharing one kernel secret and one seal key (one deployment,
/// two kernels), each with its own drop-tracking Echo provider.
#[cfg(feature = "test-utils")]
fn persist02_two_kernels(
    secret: [u8; 32],
    seal: [u8; 32],
) -> (Agent, ProviderId, Agent, ProviderId) {
    let a = Agent::with_secret(secret);
    a.set_durable_capabilities(true);
    a.set_record_seal_key(seal);
    let (echo_a, _) = Persist02Echo::new();
    let pa = a.register(Box::new(echo_a)).expect("register provider");
    let b = Agent::with_secret(secret);
    b.set_durable_capabilities(true);
    b.set_record_seal_key(seal);
    let (echo_b, _) = Persist02Echo::new();
    let pb = b.register(Box::new(echo_b)).expect("register provider");
    (a, pa, b, pb)
}

/// Advance the virtual clock by one `latency_ms` round trip on object 1, then
/// drop the clock handle (and its promise) so nothing but pins hold objects.
#[cfg(feature = "test-utils")]
fn persist02_advance_clock(agent: &Agent, provider: ProviderId) {
    let clock = agent
        .mint(provider, 1, CapAttrs::new(&["echo"]))
        .expect("clock cap");
    let lane = agent.create_lane("clock", Budget::default()).expect("lane");
    let promise = agent.call(lane, &clock, "echo", Vec::new()).expect("call");
    agent.run();
    let _ = promise.value();
    drop(promise);
    drop(clock);
    agent.run();
}

/// R2-PERSIST-02 (cross-kernel pin): a record restored on another kernel
/// releases the exporter's pin once the exporter reaps it from the shared
/// store — the object is reclaimed on the exporter too.
#[cfg(feature = "test-utils")]
#[test]
fn a_cross_kernel_restore_releases_the_exporter_pin() {
    // Control first: same-kernel restore releases the exporter's pin, and
    // dropping the restored handle delivers on_drop.
    let secret = [0x73; 32];
    let seal = [0x93; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    let (echo, _) = Persist02Echo::new();
    let provider = agent.register(Box::new(echo)).expect("register provider");
    let owner = persist04_admitted(b"durable-owner");
    let cap = agent
        .mint_bound(&owner, provider, 0, persist04_durable_attrs())
        .expect("durable cap");
    let record = agent.export_capability(&cap).expect("export");
    drop(cap);
    agent.run();
    assert!(
        agent.take_drops(provider).is_empty(),
        "control setup: exported record pins its object"
    );
    let restored = agent
        .restore_capability_in_process_only(&record, &owner)
        .expect("same-kernel restore");
    drop(restored);
    agent.run();
    assert!(
        !agent.take_drops(provider).is_empty(),
        "control: same-kernel restore releases the pin"
    );

    // Cross-kernel: A exports, B restores (shared store) and drops its copy.
    // B reclaims its object; A's pin is released when A reaps the pins the
    // store reports as restored.
    let (a, pa, b, pb) = persist02_two_kernels(secret, seal);
    let cap = a
        .mint_bound(&owner, pa, 0, persist04_durable_attrs())
        .expect("durable cap on A");
    let record = a.export_capability(&cap).expect("export on A");
    drop(cap);
    a.run();
    assert!(
        a.take_drops(pa).is_empty(),
        "A's object is pinned by the export"
    );
    let mut store = MemoryRecordStore::new();
    let restored = b
        .restore_capability_with(&record, &owner, &mut store)
        .expect("restore on B");
    drop(restored);
    b.run();
    assert!(
        !b.take_drops(pb).is_empty(),
        "B reclaims its object after dropping the restored handle"
    );
    assert_eq!(
        a.release_restored_pins(&mut store),
        1,
        "the store reports the record restored, so A reaps one pin"
    );
    assert_eq!(a.export_pin_count(), 0, "A holds no pin afterwards");
    assert_eq!(
        a.release_restored_pins(&mut store),
        0,
        "the reaper is idempotent (review #10)"
    );
    a.run();
    assert!(
        !a.take_drops(pa).is_empty(),
        "A reclaims its object once the cross-kernel restore is reaped"
    );
}

/// R2-PERSIST-02 (expired pin): a record whose lease has passed can never be
/// restored, so the refused restore releases its pin — the object is
/// reclaimed once every handle is dropped.
#[cfg(feature = "test-utils")]
#[test]
fn an_expired_record_pin_is_released_when_its_restore_is_refused() {
    let secret = [0x74; 32];
    let seal = [0x94; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    agent.set_latency(100);
    let (echo, _) = Persist02Echo::new();
    let provider = agent.register(Box::new(echo)).expect("register provider");
    let mut attrs = CapAttrs::new(&["echo"]).with_ttl_ms(100);
    attrs.persistence = CapPersistence::Durable;
    let owner = persist04_admitted(b"durable-owner");
    let cap = agent
        .mint_bound(&owner, provider, 0, attrs)
        .expect("durable cap");
    let record = agent.export_capability(&cap).expect("export");
    persist02_advance_clock(&agent, provider);
    let _ = agent.take_drops(provider);
    let error = agent
        .restore_capability_in_process_only(&record, &owner)
        .expect_err("an expired record must not restore");
    assert_eq!(error.code(), "rpc/persistence");
    assert_eq!(
        agent.export_pin_count(),
        0,
        "the refused restore released the expired pin"
    );
    drop(cap);
    agent.run();
    let drops = agent.take_drops(provider);
    assert!(
        drops.iter().any(|(object, _)| *object == 0),
        "the expired record's object was reclaimed; drops={drops:?}"
    );
}

/// R2-PERSIST-02 (expired budget reservation): when the exported record
/// expires unrestored, the refused restore returns the reservation to the
/// live ancestor — the root is whole again. The restore goes through the
/// shared store, which witnesses that no kernel restored the record: the
/// reservation returns only on that witness (review #1). With no store,
/// or for a record the store reports restored, the pin is released and
/// the reservation stays — see the two tests after the reaper test.
#[cfg(feature = "test-utils")]
#[test]
fn an_expired_record_returns_its_ancestor_budget() {
    let secret = [0x7a; 32];
    let seal = [0x9b; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    agent.set_latency(100);
    let (echo, _) = Persist02Echo::new();
    let provider = agent.register(Box::new(echo)).expect("register provider");
    let owner = persist04_admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    assert_eq!(agent.remaining_calls(&root).expect("remaining"), 10);
    let mut child_attrs = CapAttrs::new(&["echo"])
        .with_budget(Budget::calls(4))
        .with_ttl_ms(100);
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent.attenuate(&root, child_attrs).expect("child");
    let record = agent.export_capability(&child).expect("export");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        6,
        "setup: the export must reserve 4 of the root's 10 calls"
    );
    drop(child);
    agent.run();

    persist02_advance_clock(&agent, provider);
    assert_eq!(
        agent.now_ms(),
        100,
        "the clock must have advanced past the ttl"
    );
    let mut store = MemoryRecordStore::new();
    let error = agent
        .restore_capability_with(&record, &owner, &mut store)
        .expect_err("an expired record must not restore");
    assert_eq!(error.code(), "rpc/persistence");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "the expired record's reservation came back to the root"
    );
    assert_eq!(agent.export_pin_count(), 0, "the expired pin is gone too");
}

/// R2-PERSIST-02 CONTROL (from the audit): tombstoning the expired record
/// frees its object — the pin, not the harness, held it in the expiry test.
/// No restore is ever attempted here, so the pin is still live when the
/// tombstone lands: this isolates the tombstone's own release (review #10).
/// (The intermediate check sees no drop before any `run` delivers the
/// queued one: `take_drops` drains what the provider already recorded and
/// only then delivers what is queued.)
#[cfg(feature = "test-utils")]
#[test]
fn tombstoning_an_expired_record_still_frees_its_object() {
    let secret = [0x7b; 32];
    let seal = [0x9c; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    agent.set_latency(100);
    let (echo, _) = Persist02Echo::new();
    let provider = agent.register(Box::new(echo)).expect("register provider");
    let mut attrs = CapAttrs::new(&["echo"]).with_ttl_ms(100);
    attrs.persistence = CapPersistence::Durable;
    let owner = persist04_admitted(b"durable-owner");
    let cap = agent
        .mint_bound(&owner, provider, 0, attrs)
        .expect("durable cap");
    let record = agent.export_capability(&cap).expect("export");
    drop(cap);
    agent.run();
    assert!(
        agent.take_drops(provider).is_empty(),
        "setup: the live record pins its object"
    );
    persist02_advance_clock(&agent, provider);
    assert_eq!(agent.export_pin_count(), 1, "the pin is still live");
    // The clock cap lives on object 1, so its own on_drop is in the vec too:
    // only object 0's absence proves the pin.
    let drops = agent.take_drops(provider);
    assert!(
        !drops.iter().any(|(object, _)| *object == 0),
        "the expired record still pins its object; drops={drops:?}"
    );
    agent.tombstone_record(record.record_id).expect("tombstone");
    agent.run();
    let drops = agent.take_drops(provider);
    assert!(
        drops.iter().any(|(object, _)| *object == 0),
        "CONTROL FAILED: even a tombstone did not free object 0; drops={drops:?}"
    );
}

/// R2-PERSIST-02 (cross-kernel budget): reaping a pin the store reports as
/// restored releases the PIN only — the reservation stays, because it now
/// backs the restored grant on the other kernel. Returning it would mint a
/// second copy of the grant (the root back to 10 while B holds 4).
#[cfg(feature = "test-utils")]
#[test]
fn a_cross_kernel_restore_keeps_the_export_reservation() {
    let secret = [0x7d; 32];
    let seal = [0x9d; 32];
    let (a, pa, b, _pb) = persist02_two_kernels(secret, seal);
    let owner = persist04_admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = a.mint_bound(&owner, pa, 0, root_attrs).expect("root");
    assert_eq!(a.remaining_calls(&root).expect("remaining"), 10);
    let mut child_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(4));
    child_attrs.persistence = CapPersistence::Durable;
    let child = a.attenuate(&root, child_attrs).expect("child");
    let record = a.export_capability(&child).expect("export");
    assert_eq!(
        a.remaining_calls(&root).expect("remaining"),
        6,
        "setup: the export must reserve 4 of the root's 10 calls"
    );
    drop(child);
    a.run();

    let mut store = MemoryRecordStore::new();
    let restored = b
        .restore_capability_with(&record, &owner, &mut store)
        .expect("restore on B");
    assert!(
        persist04_call_ok(&b, &restored, b"durable-owner"),
        "the restored grant calls before the reap"
    );
    assert_eq!(
        a.release_restored_pins(&mut store),
        1,
        "A reaps the one pin the store reports restored"
    );
    assert_eq!(a.export_pin_count(), 0, "A holds no pin afterwards");
    assert_eq!(
        a.remaining_calls(&root).expect("remaining"),
        6,
        "the reservation stays: it now backs B's restored grant"
    );
    assert!(
        persist04_call_ok(&b, &restored, b"durable-owner"),
        "B's restored grant still calls after A's reap"
    );
    assert_eq!(
        b.remaining_calls(&restored).expect("remaining"),
        2,
        "B's grant kept exactly its budget: 4 minus the two calls above"
    );
}

/// R2-PERSIST-02 (periodic reaper): a record nobody ever tries to restore
/// again is still reaped — `release_expired_pins` frees its pin and returns
/// its ancestor's budget, and a second call finds nothing left. The shared
/// store witnesses that no kernel restored the record, so the reservation
/// may come back (review #1).
#[cfg(feature = "test-utils")]
#[test]
fn release_expired_pins_reaps_without_a_restore_attempt() {
    let secret = [0x7e; 32];
    let seal = [0x9e; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    agent.set_latency(100);
    let (echo, _) = Persist02Echo::new();
    let provider = agent.register(Box::new(echo)).expect("register provider");
    let owner = persist04_admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    let mut child_attrs = CapAttrs::new(&["echo"])
        .with_budget(Budget::calls(4))
        .with_ttl_ms(100);
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent.attenuate(&root, child_attrs).expect("child");
    let record = agent.export_capability(&child).expect("export");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        6,
        "setup: the export must reserve 4 of the root's 10 calls"
    );
    drop(child);
    agent.run();
    persist02_advance_clock(&agent, provider);
    assert_eq!(
        agent.now_ms(),
        100,
        "the clock must have advanced past the ttl"
    );
    // No restore is ever attempted: the reaper is the only release. The
    // shared store witnesses that no kernel restored the record.
    let mut store = MemoryRecordStore::new();
    assert_eq!(
        agent.release_expired_pins(Some(&mut store)),
        1,
        "one expired pin reaped"
    );
    assert_eq!(agent.export_pin_count(), 0, "no pin left");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "the reaper returned the reservation to the root"
    );
    assert_eq!(
        agent.release_expired_pins(Some(&mut store)),
        0,
        "the reaper is idempotent"
    );
    // The record is still unrestorable after the reap: the reaper returned
    // resources, not authority.
    let error = agent
        .restore_capability_in_process_only(&record, &owner)
        .expect_err("an expired record must not restore after the reap");
    assert_eq!(error.code(), "rpc/persistence");

    // Rework 4, F1: the sticky meter survives the export-reservation return
    // and permanently kills a live grant -- unless the return re-arms it.
    // A second agent with a byte-budgeted root/child and a fixed-big-reply
    // provider: the root grants 1,000 bytes, the child export reserves 900
    // of them (100 left), a sibling call returns a 705-byte reply
    // (5 + 700) that fits the grant's whole ceiling but not what is left,
    // so the egress charge fails cumulatively and sticks the root; the
    // reaper then returns the reservation, and the root must run again.
    let big_calls = Arc::new(AtomicUsize::new(0));
    let big = PersistBigReply::new(Arc::clone(&big_calls), 700);
    let agent2 = Agent::with_secret([0x7e; 32]);
    agent2.set_durable_capabilities(true);
    agent2.set_record_seal_key([0x9e; 32]);
    agent2.set_latency(100);
    let provider2 = agent2.register(Box::new(big)).expect("register provider");
    let owner2 = persist04_admitted(b"durable-owner");
    let root_budget = Budget {
        max_bytes: 1_000,
        ..Budget::calls(10)
    };
    let mut root2_attrs = CapAttrs::new(&["big"]).with_budget(root_budget);
    root2_attrs.persistence = CapPersistence::Durable;
    let root2 = agent2
        .mint_bound(&owner2, provider2, 0, root2_attrs)
        .expect("root2");
    // The sibling is attenuated BEFORE the export, while the root's whole
    // grant is still unreserved; it shares the root's provider, so its
    // calls charge the root's meter through the lineage.
    let sibling = agent2
        .attenuate(
            &root2,
            CapAttrs::new(&["big"]).with_budget(Budget {
                max_bytes: 1_000,
                ..Budget::calls(10)
            }),
        )
        .expect("sibling");
    let mut child2_attrs = CapAttrs::new(&["big"])
        .with_budget(Budget {
            max_bytes: 900,
            ..Budget::calls(4)
        })
        .with_ttl_ms(100);
    child2_attrs.persistence = CapPersistence::Durable;
    let child2 = agent2.attenuate(&root2, child2_attrs).expect("child2");
    let _record2 = agent2.export_capability(&child2).expect("export child2");
    assert_eq!(
        agent2.remaining_bytes(&root2).expect("remaining"),
        100,
        "setup: the export must reserve 900 of the root's 1,000 bytes"
    );
    assert_eq!(
        agent2.remaining_calls(&root2).expect("remaining"),
        6,
        "setup: the export must reserve 4 of the root's 10 calls"
    );
    drop(child2);
    agent2.run();
    // Stick the root through the sibling while the reservation is held: a
    // no-arg call charges nothing at queue time, and the 705-byte reply
    // fails the egress charge on the root (900 reserved + 705 > 1,000;
    // 705 <= 1,000, so it sticks).
    let lane2 = agent2
        .create_lane("stick", Budget::default())
        .expect("lane");
    let stick = agent2
        .call_as(
            Some(&persist04_peer(b"durable-owner")),
            lane2,
            &sibling,
            "big",
            Vec::new(),
        )
        .expect("queue stick call");
    agent2.run();
    let err = stick
        .value()
        .expect_err("the oversize reply must be refused at egress");
    // A bare budget refusal, not `provider/reply-withheld`: the withheld
    // conversion applies only to a mutating method (or a provider that
    // answers withheld itself), and `big` is read-only -- the MCP `echo`
    // tool is mutating, so the rework-3 tests see the withheld code here.
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        1,
        "the stick call must reach the provider once"
    );
    // The root is stuck now: refused in prepare, before invoke.
    let probe = agent2
        .call_as(
            Some(&persist04_peer(b"durable-owner")),
            lane2,
            &root2,
            "big",
            Vec::new(),
        )
        .expect("queue root probe");
    agent2.run();
    let err = probe
        .value()
        .expect_err("the stuck root must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        1,
        "the stuck root must not reach the provider"
    );
    // Reap with the store witness: the reservation returns, and the
    // return re-arms the meter -- the root runs again.
    persist02_advance_clock(&agent2, provider2);
    // The virtual clock advances one latency per round trip, so the stick
    // and probe runs already moved it: only "past the ttl" matters here,
    // and the reap count below proves the pin expired.
    assert!(
        agent2.now_ms() >= 100,
        "the clock must have advanced past the ttl"
    );
    let mut store2 = MemoryRecordStore::new();
    assert_eq!(
        agent2.release_expired_pins(Some(&mut store2)),
        1,
        "one expired pin reaped"
    );
    assert_eq!(agent2.export_pin_count(), 0, "no pin left");
    assert_eq!(
        agent2.remaining_bytes(&root2).expect("remaining"),
        1_000,
        "the reaper returned the 900-byte reservation to the root"
    );
    assert_eq!(
        agent2.remaining_calls(&root2).expect("remaining"),
        8,
        "the reaper returned the 4 reserved calls less the 2 queue charges"
    );
    let after = agent2
        .call_as(
            Some(&persist04_peer(b"durable-owner")),
            lane2,
            &root2,
            "big",
            Vec::new(),
        )
        .expect("queue root call after reap");
    agent2.run();
    let value = after
        .value()
        .expect("the root must run again after the reap");
    assert_eq!(
        value,
        Value::Text("x".repeat(700)),
        "the root's reply after the reap is the full 705-byte value"
    );
    // Three runs, not two: the clock-advance call between the probe and
    // the reap also went through this provider.
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        3,
        "the root call after the reap must reach the provider"
    );
    assert_eq!(
        agent2.remaining_bytes(&root2).expect("remaining"),
        295,
        "the root's reply after the reap charges its 705 bytes"
    );
}

/// R2-R08B-09 review rework 5, HIGH: a returned export reservation
/// clears a DROPPED-charge stick, re-opening the original F2 HIGH.
/// A durable child is exported from root R (900 of R's 1,000 bytes
/// reserved); an endpoint returns a reply whose dropped bytes exceed
/// R's remaining room, so the dropped charge fails and sticks R; the
/// child's TTL expires and the reaper returns the reservation -- the
/// full 900 bytes, so R's remaining is back to 1,000 -- but the stick
/// is dropped-kind and permanent, so the next R call must still be
/// refused in prepare with the provider counter unchanged. On the
/// pre-fix tree the provider runs once per export/reap cycle.
#[cfg(feature = "test-utils")]
#[test]
fn export_reservation_return_does_not_rearm_a_dropped_charge_stick() {
    let secret = [0x6e; 32];
    let seal = [0x8e; 32];
    let big_calls = Arc::new(AtomicUsize::new(0));
    let big = PersistCountedReply::new(Arc::clone(&big_calls), 700, 2_000);
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    agent.set_latency(100);
    let provider = agent.register(Box::new(big)).expect("register provider");
    let owner = persist04_admitted(b"durable-owner");
    let root_budget = Budget {
        max_bytes: 1_000,
        ..Budget::calls(10)
    };
    let mut root_attrs = CapAttrs::new(&["big"]).with_budget(root_budget);
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    // The sibling is attenuated BEFORE the export, while the root's whole
    // grant is still unreserved; it shares the root's provider, so its
    // calls charge the root's meter through the lineage.
    let sibling = agent
        .attenuate(
            &root,
            CapAttrs::new(&["big"]).with_budget(Budget {
                max_bytes: 1_000,
                ..Budget::calls(10)
            }),
        )
        .expect("sibling");
    let mut child_attrs = CapAttrs::new(&["big"])
        .with_budget(Budget {
            max_bytes: 900,
            ..Budget::calls(4)
        })
        .with_ttl_ms(100);
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent.attenuate(&root, child_attrs).expect("child");
    let _record = agent.export_capability(&child).expect("export child");
    assert_eq!(
        agent.remaining_bytes(&root).expect("remaining"),
        100,
        "setup: the export must reserve 900 of the root's 1,000 bytes"
    );
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        6,
        "setup: the export must reserve 4 of the root's 10 calls"
    );
    drop(child);
    agent.run();
    // Stick the root through the sibling while the reservation is held: a
    // no-arg call charges nothing at queue time, and the 2,000 dropped
    // bytes fail the egress charge on the root (100 remaining, 2,000 >
    // 1,000 -- a dropped charge always sticks). The 705-byte value is
    // never charged: the failed dropped charge already refused the
    // outcome.
    let lane = agent.create_lane("stick", Budget::default()).expect("lane");
    let stick = agent
        .call_as(
            Some(&persist04_peer(b"durable-owner")),
            lane,
            &sibling,
            "big",
            Vec::new(),
        )
        .expect("queue stick call");
    agent.run();
    let err = stick
        .value()
        .expect_err("the oversize dropped charge must be refused at egress");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        1,
        "the stick call must reach the provider once"
    );
    // The root is stuck now: refused in prepare, before invoke.
    let probe = agent
        .call_as(
            Some(&persist04_peer(b"durable-owner")),
            lane,
            &root,
            "big",
            Vec::new(),
        )
        .expect("queue root probe");
    agent.run();
    let err = probe
        .value()
        .expect_err("the stuck root must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        1,
        "the stuck root must not reach the provider"
    );
    // Reap with the store witness: the reservation returns in full --
    // remaining bytes back to 1,000 -- but a dropped-charge stick is
    // permanent, so the root must STILL be refused in prepare.
    persist02_advance_clock(&agent, provider);
    assert!(
        agent.now_ms() >= 100,
        "the clock must have advanced past the ttl"
    );
    let mut store = MemoryRecordStore::new();
    assert_eq!(
        agent.release_expired_pins(Some(&mut store)),
        1,
        "one expired pin reaped"
    );
    assert_eq!(agent.export_pin_count(), 0, "no pin left");
    assert_eq!(
        agent.remaining_bytes(&root).expect("remaining"),
        1_000,
        "the reaper returned the 900-byte reservation to the root"
    );
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        8,
        "the reaper returned the 4 reserved calls less the 2 queue charges"
    );
    let after = agent
        .call_as(
            Some(&persist04_peer(b"durable-owner")),
            lane,
            &root,
            "big",
            Vec::new(),
        )
        .expect("queue root call after reap");
    agent.run();
    let err = after
        .value()
        .expect_err("the dropped-stuck root must still be refused after the reap");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        1,
        "the dropped-stuck root must not reach the provider after the reap"
    );
    // The descendant is refused too: its chain includes the stuck root.
    let after_sibling = agent
        .call_as(
            Some(&persist04_peer(b"durable-owner")),
            lane,
            &sibling,
            "big",
            Vec::new(),
        )
        .expect("queue sibling call after reap");
    agent.run();
    let err = after_sibling
        .value()
        .expect_err("the descendant of the dropped-stuck root must still be refused");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        1,
        "the descendant must not reach the provider after the reap"
    );
}

/// R2-R08B-09 review rework 5, MEDIUM: `release` re-arms on an
/// UNDERSIZED return, contradicting its own documented rule. Root
/// grants 1,000 bytes, fully reserved by two exports (900 no TTL,
/// 100 TTL); a 705-byte reply fails cumulatively and sticks the root
/// with the failed charge size; the reaper returns only the 100-byte
/// reservation, so remaining is 100, still below the failed 705 --
/// the next call must still be refused in prepare before invoke,
/// with the provider counter unchanged.
#[cfg(feature = "test-utils")]
#[test]
fn undersized_reservation_return_does_not_rearm_a_value_stuck_meter() {
    let secret = [0x6f; 32];
    let seal = [0x8f; 32];
    let big_calls = Arc::new(AtomicUsize::new(0));
    let big = PersistBigReply::new(Arc::clone(&big_calls), 700);
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    agent.set_latency(100);
    let provider = agent.register(Box::new(big)).expect("register provider");
    let owner = persist04_admitted(b"durable-owner");
    let root_budget = Budget {
        max_bytes: 1_000,
        ..Budget::calls(10)
    };
    let mut root_attrs = CapAttrs::new(&["big"]).with_budget(root_budget);
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    // The sibling is attenuated BEFORE the exports, while the root's
    // whole grant is still unreserved; it shares the root's provider,
    // so its calls charge the root's meter through the lineage.
    let sibling = agent
        .attenuate(
            &root,
            CapAttrs::new(&["big"]).with_budget(Budget {
                max_bytes: 1_000,
                ..Budget::calls(10)
            }),
        )
        .expect("sibling");
    // First export: 900 bytes, no TTL -- its pin never expires, so
    // the reaper below returns only the second export's 100 bytes.
    let mut child_a_attrs = CapAttrs::new(&["big"]).with_budget(Budget {
        max_bytes: 900,
        ..Budget::calls(4)
    });
    child_a_attrs.persistence = CapPersistence::Durable;
    let child_a = agent.attenuate(&root, child_a_attrs).expect("child A");
    let _record_a = agent.export_capability(&child_a).expect("export child A");
    // Second export: 100 bytes, TTL 100 ms -- the only pin the
    // reaper can return.
    let mut child_b_attrs = CapAttrs::new(&["big"])
        .with_budget(Budget {
            max_bytes: 100,
            ..Budget::calls(4)
        })
        .with_ttl_ms(100);
    child_b_attrs.persistence = CapPersistence::Durable;
    let child_b = agent.attenuate(&root, child_b_attrs).expect("child B");
    let _record_b = agent.export_capability(&child_b).expect("export child B");
    assert_eq!(
        agent.remaining_bytes(&root).expect("remaining"),
        0,
        "setup: the two exports must reserve all 1,000 of the root's bytes"
    );
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        2,
        "setup: the two exports must reserve 8 of the root's 10 calls"
    );
    drop(child_a);
    drop(child_b);
    agent.run();
    // Stick the root through the sibling while both reservations are
    // held: a no-arg call charges nothing at queue time, and the
    // 705-byte reply fails the egress charge on the root (0 remaining;
    // 705 <= 1,000, so it sticks with the failed charge size).
    let lane = agent.create_lane("stick", Budget::default()).expect("lane");
    let stick = agent
        .call_as(
            Some(&persist04_peer(b"durable-owner")),
            lane,
            &sibling,
            "big",
            Vec::new(),
        )
        .expect("queue stick call");
    agent.run();
    let err = stick
        .value()
        .expect_err("the oversize reply must be refused at egress");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        1,
        "the stick call must reach the provider once"
    );
    // The root is stuck now: refused in prepare, before invoke.
    let probe = agent
        .call_as(
            Some(&persist04_peer(b"durable-owner")),
            lane,
            &root,
            "big",
            Vec::new(),
        )
        .expect("queue root probe");
    agent.run();
    let err = probe
        .value()
        .expect_err("the stuck root must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        1,
        "the stuck root must not reach the provider"
    );
    // Reap with the store witness: only the TTL pin expired, so only
    // its 100 bytes return -- remaining is 100, still below the
    // failed 705, so the meter must stay stuck.
    persist02_advance_clock(&agent, provider);
    assert!(
        agent.now_ms() >= 100,
        "the clock must have advanced past the ttl"
    );
    let mut store = MemoryRecordStore::new();
    assert_eq!(
        agent.release_expired_pins(Some(&mut store)),
        1,
        "one expired pin reaped -- the no-TTL pin stays"
    );
    assert_eq!(agent.export_pin_count(), 1, "the no-TTL pin stays");
    assert_eq!(
        agent.remaining_bytes(&root).expect("remaining"),
        100,
        "the reaper returned only the 100-byte reservation"
    );
    // The 705-byte call must still be refused before invoke. Two
    // runs, not one: the clock-advance call between the probe and the
    // reap also went through this provider (it answers `echo` with
    // the same big reply), so the counter is 2 from here on.
    let after = agent
        .call_as(
            Some(&persist04_peer(b"durable-owner")),
            lane,
            &root,
            "big",
            Vec::new(),
        )
        .expect("queue root call after reap");
    agent.run();
    let err = after
        .value()
        .expect_err("the value-stuck root must still be refused after the undersized return");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        2,
        "the value-stuck root must not reach the provider after the reap"
    );
    let after_sibling = agent
        .call_as(
            Some(&persist04_peer(b"durable-owner")),
            lane,
            &sibling,
            "big",
            Vec::new(),
        )
        .expect("queue sibling call after reap");
    agent.run();
    let err = after_sibling
        .value()
        .expect_err("the descendant of the value-stuck root must still be refused");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        big_calls.load(Ordering::SeqCst),
        2,
        "the descendant must not reach the provider after the reap"
    );
}

/// R2-PERSIST-02 (guard): the reaper leaves live records alone — their pins
/// stay, their reservations stay, and their objects stay pinned.
#[cfg(feature = "test-utils")]
#[test]
fn release_expired_pins_leaves_live_pins_alone() {
    let secret = [0x7f; 32];
    let seal = [0x9f; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    let (echo, _) = Persist02Echo::new();
    let provider = agent.register(Box::new(echo)).expect("register provider");
    let owner = persist04_admitted(b"durable-owner");
    // A never-expiring record on its own object: nothing but its pin holds
    // object 0.
    let cap = agent
        .mint_bound(&owner, provider, 0, persist04_durable_attrs())
        .expect("durable cap");
    let _record = agent.export_capability(&cap).expect("export");
    drop(cap);
    agent.run();
    // And a never-expiring child export holding budget on a live root.
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 1, root_attrs)
        .expect("root");
    let mut child_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(4));
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent.attenuate(&root, child_attrs).expect("child");
    let _child_record = agent.export_capability(&child).expect("export child");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        6,
        "setup: the export must reserve 4 of the root's 10 calls"
    );
    drop(child);
    agent.run();

    assert_eq!(agent.release_expired_pins(None), 0, "no pin is expired");
    assert_eq!(agent.export_pin_count(), 2, "both live pins stay");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        6,
        "the live record's reservation stays"
    );
    assert!(
        agent.take_drops(provider).is_empty(),
        "both live records' objects stay pinned"
    );
    // Both drops above were live exports, so both are reported as orphans.
    let orphans = agent
        .events()
        .iter()
        .filter(|event| matches!(event, active_rpc::Event::CapRecordOrphaned(_)))
        .count();
    assert_eq!(orphans, 2, "the live orphans are still reported");
}

/// R2-PERSIST-02 (orphan consequence): a record the reaper released is no
/// orphan — dropping its handle after the reap reports nothing restorable.
#[cfg(feature = "test-utils")]
#[test]
fn a_reaped_record_is_no_orphan() {
    let secret = [0x80; 32];
    let seal = [0xa0; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    agent.set_latency(100);
    let (echo, _) = Persist02Echo::new();
    let provider = agent.register(Box::new(echo)).expect("register provider");
    let mut attrs = CapAttrs::new(&["echo"]).with_ttl_ms(100);
    attrs.persistence = CapPersistence::Durable;
    let owner = persist04_admitted(b"durable-owner");
    let cap = agent
        .mint_bound(&owner, provider, 0, attrs)
        .expect("durable cap");
    let _record = agent.export_capability(&cap).expect("export");
    persist02_advance_clock(&agent, provider);
    assert_eq!(
        agent.release_expired_pins(None),
        1,
        "one expired pin reaped"
    );
    drop(cap);
    agent.run();
    let drops = agent.take_drops(provider);
    assert!(
        drops.iter().any(|(object, _)| *object == 0),
        "the reaped record's object was reclaimed; drops={drops:?}"
    );
    let orphans = agent
        .events()
        .iter()
        .filter(|event| matches!(event, active_rpc::Event::CapRecordOrphaned(_)))
        .count();
    assert_eq!(orphans, 0, "a reaped record is no orphan");
}

/// R2-PERSIST-02 (guard): `release_restored_pins` with a store that has
/// seen no restore releases nothing — the live pin stays.
#[cfg(feature = "test-utils")]
#[test]
fn release_restored_pins_ignores_unrestored_pins() {
    let secret = [0x81; 32];
    let seal = [0xa1; 32];
    let (a, pa, _b, _pb) = persist02_two_kernels(secret, seal);
    let owner = persist04_admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, persist04_durable_attrs())
        .expect("durable cap");
    let _record = a.export_capability(&cap).expect("export");
    drop(cap);
    a.run();
    let mut store = MemoryRecordStore::new();
    assert_eq!(
        a.release_restored_pins(&mut store),
        0,
        "nothing was restored anywhere, so nothing is reaped"
    );
    assert_eq!(a.export_pin_count(), 1, "the live pin stays");
    assert!(
        a.take_drops(pa).is_empty(),
        "the live record's object stays pinned"
    );
}

/// R2-PERSIST-02 (clock-domain guard): a pin whose deadline belongs to the
/// other clock domain is NOT reaped — a mode switch is reversible, and the
/// deadline cannot be read in this domain (ADR-0015's amendment).
#[cfg(feature = "test-utils")]
#[test]
fn release_expired_pins_leaves_a_record_from_another_clock_domain_alone() {
    let secret = [0x82; 32];
    let seal = [0xa2; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    agent.set_latency(100);
    let (echo, _) = Persist02Echo::new();
    let provider = agent.register(Box::new(echo)).expect("register provider");
    let mut attrs = CapAttrs::new(&["echo"]).with_ttl_ms(100);
    attrs.persistence = CapPersistence::Durable;
    let owner = persist04_admitted(b"durable-owner");
    let cap = agent
        .mint_bound(&owner, provider, 0, attrs)
        .expect("durable cap");
    let _record = agent.export_capability(&cap).expect("export");
    drop(cap);
    agent.run();
    // Switching to the wall clock jumps `now_ms` far past the virtual
    // deadline — without the domain check the pin would reap here.
    agent.use_wall_clock(true);
    assert_eq!(
        agent.release_expired_pins(None),
        0,
        "the virtual-domain pin survives the switch to wall time"
    );
    assert_eq!(agent.export_pin_count(), 1, "the pin stays");
    assert!(
        agent.take_drops(provider).is_empty(),
        "the object stays pinned across the domain switch"
    );
}

/// R2-PERSIST-02 review #1 (reaper variant): A exports a TTL'd child, B
/// restores it before the deadline, and A reaps after its own clock passes
/// the deadline. The store witnesses that B restored it, so the pin goes
/// but the reservation stays — returning it would mint a second copy of
/// the grant (A's root back to 10 while B holds 4).
#[cfg(feature = "test-utils")]
#[test]
fn an_expired_record_restored_elsewhere_keeps_its_reservation_on_reap() {
    let secret = [0x81; 32];
    let seal = [0xa1; 32];
    let (a, pa, b, pb) = persist02_two_kernels(secret, seal);
    a.set_latency(100);
    let owner = persist04_admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = a.mint_bound(&owner, pa, 0, root_attrs).expect("root");
    let mut child_attrs = CapAttrs::new(&["echo"])
        .with_budget(Budget::calls(4))
        .with_ttl_ms(100);
    child_attrs.persistence = CapPersistence::Durable;
    let child = a.attenuate(&root, child_attrs).expect("child");
    let record = a.export_capability(&child).expect("export");
    assert_eq!(
        a.remaining_calls(&root).expect("remaining"),
        6,
        "setup: the export must reserve 4 of the root's 10 calls"
    );
    drop(child);
    a.run();
    let mut store = MemoryRecordStore::new();
    let restored = b
        .restore_capability_with(&record, &owner, &mut store)
        .expect("restore on B before the deadline");
    assert!(
        persist04_call_ok(&b, &restored, b"durable-owner"),
        "B's grant calls before A's clock passes the deadline"
    );
    persist02_advance_clock(&a, pa);
    assert_eq!(a.now_ms(), 100, "A's clock must have advanced past the ttl");
    assert_eq!(
        a.release_expired_pins(Some(&mut store)),
        1,
        "one expired pin reaped"
    );
    assert_eq!(a.export_pin_count(), 0, "no pin left");
    assert_eq!(
        a.remaining_calls(&root).expect("remaining"),
        6,
        "the reservation stays: it backs B's live grant"
    );
    assert!(
        persist04_call_ok(&b, &restored, b"durable-owner"),
        "B's grant still calls after A's reap"
    );
    drop(restored);
    b.run();
    assert!(
        !b.take_drops(pb).is_empty(),
        "B reclaims its object after dropping the restored handle"
    );
}

/// R2-PERSIST-02 review #1 (lazy variant): the same shape, but the release
/// happens on A's own refused restore attempt instead of the reaper — the
/// pin goes, the reservation stays, because the store reports the record
/// restored elsewhere.
#[cfg(feature = "test-utils")]
#[test]
fn an_expired_record_restored_elsewhere_keeps_its_reservation_on_refused_restore() {
    let secret = [0x83; 32];
    let seal = [0xa3; 32];
    let (a, pa, b, _pb) = persist02_two_kernels(secret, seal);
    a.set_latency(100);
    let owner = persist04_admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = a.mint_bound(&owner, pa, 0, root_attrs).expect("root");
    let mut child_attrs = CapAttrs::new(&["echo"])
        .with_budget(Budget::calls(4))
        .with_ttl_ms(100);
    child_attrs.persistence = CapPersistence::Durable;
    let child = a.attenuate(&root, child_attrs).expect("child");
    let record = a.export_capability(&child).expect("export");
    drop(child);
    a.run();
    let mut store = MemoryRecordStore::new();
    let restored = b
        .restore_capability_with(&record, &owner, &mut store)
        .expect("restore on B before the deadline");
    persist02_advance_clock(&a, pa);
    let error = a
        .restore_capability_with(&record, &owner, &mut store)
        .expect_err("an expired record must not restore");
    assert_eq!(error.code(), "rpc/persistence");
    assert_eq!(
        a.export_pin_count(),
        0,
        "the refused restore released the pin"
    );
    assert_eq!(
        a.remaining_calls(&root).expect("remaining"),
        6,
        "the reservation stays: it backs B's live grant"
    );
    assert!(
        persist04_call_ok(&b, &restored, b"durable-owner"),
        "B's grant still calls after A's refused restore"
    );
}

/// R2-PERSIST-02 review #1 (no-store rule): with no store to ask, the
/// reaper releases the pin but never the reservation — the pin is this
/// kernel's own dead state, but only a store witness can prove no other
/// kernel holds the grant.
#[cfg(feature = "test-utils")]
#[test]
fn release_expired_pins_without_a_store_keeps_the_reservation() {
    let secret = [0x84; 32];
    let seal = [0xa4; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    agent.set_latency(100);
    let (echo, _) = Persist02Echo::new();
    let provider = agent.register(Box::new(echo)).expect("register provider");
    let owner = persist04_admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    let mut child_attrs = CapAttrs::new(&["echo"])
        .with_budget(Budget::calls(4))
        .with_ttl_ms(100);
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent.attenuate(&root, child_attrs).expect("child");
    let record = agent.export_capability(&child).expect("export");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        6,
        "setup: the export must reserve 4 of the root's 10 calls"
    );
    drop(child);
    agent.run();
    persist02_advance_clock(&agent, provider);
    assert_eq!(
        agent.release_expired_pins(None),
        1,
        "one expired pin reaped"
    );
    assert_eq!(agent.export_pin_count(), 0, "no pin left");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        6,
        "the reservation stays: no store witnessed never-restored"
    );
    // The root still holds object 0, so nothing is reclaimable yet: drop
    // it too, and the pin release shows — the object is reclaimed once the
    // last live capability naming it is gone.
    drop(root);
    agent.run();
    let drops = agent.take_drops(provider);
    assert!(
        drops.iter().any(|(object, _)| *object == 0),
        "the pin release freed the object for reclamation; drops={drops:?}"
    );
    // The record is still unrestorable after the reap: the reaper returned
    // the pin, not authority.
    let error = agent
        .restore_capability_in_process_only(&record, &owner)
        .expect_err("an expired record must not restore after the reap");
    assert_eq!(error.code(), "rpc/persistence");
}

/// R2-PERSIST-02 review #3: a store that implements only the required
/// `claim` cannot prove any record was restored, so `release_restored_pins`
/// releases nothing for it — releasing on the `is_restored` default
/// (`true`) would reclaim objects whose records are still restorable.
#[cfg(feature = "test-utils")]
#[test]
fn release_restored_pins_ignores_a_claim_only_store() {
    /// A store that implements only the required `claim`: it tracks claims
    /// in memory but leaves every advisory method at its default — in
    /// particular `is_restored_for_reap` stays `false`.
    struct ClaimOnly {
        claimed: std::collections::HashSet<[u8; 32]>,
    }
    impl RecordStore for ClaimOnly {
        fn claim(&mut self, record_id: &[u8; 32]) -> active_rpc::Result<()> {
            if self.claimed.insert(*record_id) {
                Ok(())
            } else {
                Err(Error::persistence("the record was already restored"))
            }
        }
    }

    let secret = [0x85; 32];
    let seal = [0xa5; 32];
    let (a, pa, b, _pb) = persist02_two_kernels(secret, seal);
    let owner = persist04_admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, persist04_durable_attrs())
        .expect("durable cap on A");
    let record = a.export_capability(&cap).expect("export on A");
    drop(cap);
    a.run();
    let mut store = ClaimOnly {
        claimed: std::collections::HashSet::new(),
    };
    let restored = b
        .restore_capability_with(&record, &owner, &mut store)
        .expect("restore on B");
    assert!(
        persist04_call_ok(&b, &restored, b"durable-owner"),
        "B's grant calls: the claim-only store accepted the restore"
    );
    assert_eq!(
        a.release_restored_pins(&mut store),
        0,
        "a claim-only store proves nothing, so no pin is released"
    );
    assert_eq!(a.export_pin_count(), 1, "A's pin stays");
    assert!(
        a.take_drops(pa).is_empty(),
        "A's object stays pinned while the record is unrestored-as-far-as-A-knows"
    );
}

/// R2-PERSIST-02 review #7: the reaper must not call the store while it
/// holds the kernel borrow — a store that calls back into the `Agent`
/// (`Agent::metrics` borrows the kernel cell) would panic with "already
/// borrowed" if the borrow were held across the callout.
#[cfg(feature = "test-utils")]
#[test]
fn release_restored_pins_does_not_call_the_store_under_a_borrow() {
    /// A store that calls back into the `Agent` from both predicates it
    /// answers. Both are overridden so the callout happens under either
    /// implementation of the reaper, old or new.
    struct CallbackStore<'a> {
        agent: &'a Agent,
    }
    impl RecordStore for CallbackStore<'_> {
        fn claim(&mut self, _record_id: &[u8; 32]) -> active_rpc::Result<()> {
            Ok(())
        }
        fn is_restored(&self, _record_id: &[u8; 32]) -> bool {
            let _ = self.agent.metrics();
            true
        }
        fn is_restored_for_reap(&self, _record_id: &[u8; 32]) -> bool {
            let _ = self.agent.metrics();
            true
        }
    }

    let secret = [0x86; 32];
    let seal = [0xa6; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(seal);
    let (echo, _) = Persist02Echo::new();
    let provider = agent.register(Box::new(echo)).expect("register provider");
    let owner = persist04_admitted(b"durable-owner");
    let cap = agent
        .mint_bound(&owner, provider, 0, persist04_durable_attrs())
        .expect("durable cap");
    let _record = agent.export_capability(&cap).expect("export");
    drop(cap);
    agent.run();
    let mut store = CallbackStore { agent: &agent };
    assert_eq!(
        agent.release_restored_pins(&mut store),
        1,
        "the pin is reaped without a borrow panic"
    );
    assert_eq!(agent.export_pin_count(), 0, "no pin left");
}
