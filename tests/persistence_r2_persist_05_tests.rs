//! Regression tests for R2-PERSIST-05: the seal key cannot be rotated.
//!
//! Before the fix, `set_record_seal_key` replaced the one seal key wholesale,
//! so rotating it orphaned every outstanding sealed record, with no window,
//! no event, and no kernel-level re-seal path. The fix adds a rotation window
//! (`rotate_record_seal_key` keeps the replaced key as an accepted verifier
//! until `retire_previous_record_seal_key`), an event when a record verifies
//! under the previous key (`Event::CapRestoredUnderPreviousSealKey`), and an
//! Agent-level re-seal for centrally stored records
//! (`reseal_capability_record`).

#[cfg(feature = "test-utils")]
use std::cell::RefCell;
#[cfg(feature = "test-utils")]
use std::rc::Rc;
#[cfg(feature = "test-utils")]
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(feature = "test-utils")]
use active_rpc::cap::{CapAttrs, CapPersistence, ToolPolicy};
#[cfg(feature = "test-utils")]
use active_rpc::identity::{IdentityPolicy, PeerIdentity};
#[cfg(feature = "test-utils")]
use active_rpc::kernel::{ModuleIdentity, Provider, MAX_TOMBSTONES};
#[cfg(feature = "test-utils")]
use active_rpc::persistence::{MemoryRecordStore, RecordStore};
#[cfg(feature = "test-utils")]
use active_rpc::value::{Call, Response, Value};
#[cfg(feature = "test-utils")]
use active_rpc::{Agent, Budget, CapHandle, CapId, Event, ProviderId};

/// Drops the Echo provider recorded, shared with the test.
#[cfg(feature = "test-utils")]
type EchoDrops = Rc<RefCell<Vec<(u64, CapId)>>>;

/// Echo provider (same shape as the audit probe).
#[cfg(feature = "test-utils")]
struct Echo {
    drops: EchoDrops,
}

#[cfg(feature = "test-utils")]
impl Echo {
    fn new() -> (Self, EchoDrops) {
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

#[cfg(feature = "test-utils")]
fn admitted(certificate: &[u8]) -> active_rpc::AdmittedIdentity {
    let peer = PeerIdentity::from_certificate_for_test(certificate);
    IdentityPolicy::default()
        .admit(Some(&peer), true)
        .expect("admit")
}

#[cfg(feature = "test-utils")]
fn peer(certificate: &[u8]) -> PeerIdentity {
    PeerIdentity::from_certificate(certificate)
}

#[cfg(feature = "test-utils")]
static LANE_SEQ: AtomicUsize = AtomicUsize::new(0);

/// True when `cap` answers one `echo` call on `agent` as `peer_cert`.
#[cfg(feature = "test-utils")]
fn call_ok(agent: &Agent, cap: &CapHandle, peer_cert: &[u8]) -> bool {
    let n = LANE_SEQ.fetch_add(1, Ordering::SeqCst);
    let lane = agent
        .create_lane(format!("persist05-{n}"), Budget::default())
        .expect("lane");
    let promise = match agent.call_as(Some(&peer(peer_cert)), lane, cap, "echo", Vec::new()) {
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
fn durable_attrs() -> CapAttrs {
    let mut attrs = CapAttrs::new(&["echo"]);
    attrs.persistence = CapPersistence::Durable;
    attrs
}

/// An agent with durable capabilities enabled, one Echo provider, and `key`
/// as its record seal key.
#[cfg(feature = "test-utils")]
fn keyed_agent(secret: [u8; 32], key: [u8; 32]) -> (Agent, ProviderId) {
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key);
    let (echo, _) = Echo::new();
    let provider = agent.register(Box::new(echo)).expect("register provider");
    (agent, provider)
}

/// An agent whose seal key was rotated from `old` to `new`: the window is open.
#[cfg(feature = "test-utils")]
fn rotated_agent(secret: [u8; 32], old: [u8; 32], new: [u8; 32]) -> (Agent, ProviderId) {
    let (agent, provider) = keyed_agent(secret, old);
    agent
        .rotate_record_seal_key(new)
        .expect("the first rotation opens the window");
    (agent, provider)
}

/// Export one durable record from `agent` for the owner peer.
#[cfg(feature = "test-utils")]
fn export_one(agent: &Agent, provider: ProviderId) -> active_rpc::CapabilityRecord {
    let owner = admitted(b"durable-owner");
    let cap = agent
        .mint_bound(&owner, provider, 0, durable_attrs())
        .expect("durable cap");
    let record = agent.export_capability(&cap).expect("export");
    drop(cap);
    record
}

/// Durable attributes with a TTL, for the deadline tests.
#[cfg(feature = "test-utils")]
fn durable_ttl_attrs(ttl_ms: u64) -> CapAttrs {
    let mut attrs = durable_attrs();
    attrs.ttl_ms = Some(ttl_ms);
    attrs
}

/// Advance the virtual clock by one simulated round trip: mint a clock
/// capability on object 1 and call it once (rework 4, #1). With
/// `set_latency(100)` the clock lands exactly 100 ms ahead.
#[cfg(feature = "test-utils")]
fn advance_clock_once(agent: &Agent, provider: ProviderId) {
    let clock = agent
        .mint(provider, 1, CapAttrs::new(&["echo"]))
        .expect("clock cap");
    let n = LANE_SEQ.fetch_add(1, Ordering::SeqCst);
    let lane = agent
        .create_lane(format!("persist05-clock-{n}"), Budget::default())
        .expect("lane");
    let promise = agent.call(lane, &clock, "echo", Vec::new()).expect("call");
    agent.run();
    let _ = promise.value();
    drop(promise);
    drop(clock);
    agent.run();
}

/// A grandchild exported from a restored grant, whose sealed ancestor list
/// names a parent record id that is then tombstoned by replay (rework 3,
/// #3/#4): mint a durable parent, attenuate a child, export the child,
/// drop both handles, restore the child on the same kernel, attenuate the
/// restored grant, export the grandchild, and tombstone the parent id.
/// The tombstone is a replay — the parent capability is gone — and it
/// reaches through to the grandchild: the live restored grant and the
/// grandchild are revoked by it (rework 5, #1), the grandchild's own
/// record id is tombstoned with the revocation, and the grandchild's pin
/// is released with it (rework 5, #2). Returns the agent, the provider,
/// the restored grant (kept alive by the caller), the grandchild, the
/// grandchild's record, and the tombstoned parent record id.
#[cfg(feature = "test-utils")]
fn grandchild_under_a_tombstoned_ancestor() -> (
    Agent,
    ProviderId,
    CapHandle,
    CapHandle,
    active_rpc::CapabilityRecord,
    [u8; 32],
) {
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let parent = a
        .mint_bound(&owner, pa, 0, durable_attrs())
        .expect("durable parent");
    let child = a
        .attenuate(&parent, durable_attrs())
        .expect("attenuate a child");
    let child_record = a.export_capability(&child).expect("export the child");
    assert_eq!(
        child_record.ancestor_record_ids.len(),
        1,
        "the child seals exactly one ancestor"
    );
    let ancestor = child_record.ancestor_record_ids[0];
    drop(child);
    drop(parent);
    a.run();
    assert_eq!(
        a.export_pin_count(),
        1,
        "the child's pin is present before the restore"
    );
    let restored = a
        .restore_capability_in_process_only(&child_record, &owner)
        .expect("the child record restores before any tombstone");
    assert!(call_ok(&a, &restored, b"durable-owner"));
    let grandchild = a
        .attenuate(&restored, durable_attrs())
        .expect("attenuate the restored grant");
    let grandchild_record = a
        .export_capability(&grandchild)
        .expect("export the grandchild");
    assert!(
        grandchild_record.ancestor_record_ids.contains(&ancestor),
        "the grandchild seals the parent id as an ancestor"
    );
    a.tombstone_record(ancestor)
        .expect("tombstone the parent record id");
    assert!(
        a.record_is_tombstoned(&grandchild_record.record_id),
        "the tombstone reaches the grandchild's id through the revocation (rework 5, #1)"
    );
    assert_eq!(
        a.export_pin_count(),
        0,
        "the replayed tombstone releases the grandchild's pin (rework 5, #2)"
    );
    (a, pa, restored, grandchild, grandchild_record, ancestor)
}

#[cfg(feature = "test-utils")]
#[test]
fn rotation_window_restores_a_record_sealed_under_the_previous_key() {
    // The finding, fixed: a record sealed under the replaced key restores
    // while the window is open — on the production path (a shared store),
    // and the restore is visible on the tape as a migration in progress.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let (b, _pb) = rotated_agent(secret, key_old, key_new);
    assert!(
        b.has_previous_record_seal_key(),
        "the rotation opens the window"
    );
    let owner = admitted(b"durable-owner");
    let mut store = MemoryRecordStore::new();
    let restored = b
        .restore_capability_with(&record, &owner, &mut store)
        .expect("a record sealed under the previous key restores while the window is open");
    assert!(
        call_ok(&b, &restored, b"durable-owner"),
        "the restored grant calls"
    );
    // The restore is on the tape twice: as a restore, and as a restore
    // under the previous key — the event the operator watches drain.
    let events = b.events();
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::CapRestored(id) if *id == restored.id())),
        "CapRestored is on the tape: {events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::CapRestoredUnderPreviousSealKey(id) if *id == restored.id()
        )),
        "the migration event is on the tape: {events:?}"
    );
    assert_eq!(
        b.restored_record_count(),
        1,
        "the restore is counted exactly once"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn retiring_the_previous_key_refuses_the_old_record() {
    // The window closes on the operator's call, not on a timer: after the
    // retire, an old-key record is refused — and a new-key record still
    // restores, so the retire kills only the retired population.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let (b, pb) = rotated_agent(secret, key_old, key_new);
    b.retire_previous_record_seal_key();
    assert!(
        !b.has_previous_record_seal_key(),
        "the retire closes the window"
    );
    let owner = admitted(b"durable-owner");
    let refused = b.restore_capability_in_process_only(&record, &owner);
    assert!(refused.is_err(), "the old record is refused after retire");
    assert_eq!(
        refused
            .expect_err("the old record is refused after retire")
            .code(),
        "rpc/persistence",
        "the refusal is the persistence refusal, not another class"
    );
    // Control: a record sealed under the new key restores on the same agent.
    let fresh = export_one(&b, pb);
    assert!(
        fresh.seal_is_valid(&key_new),
        "a fresh export seals under the new key"
    );
    let restored = b
        .restore_capability_in_process_only(&fresh, &owner)
        .expect("a new-key record restores after the retire");
    assert!(call_ok(&b, &restored, b"durable-owner"));
}

#[cfg(feature = "test-utils")]
#[test]
fn set_record_seal_key_replaces_immediately_with_no_window() {
    // The emergency path is unchanged: `set_record_seal_key` replaces the
    // key with no window, and it clears a window a rotation opened — so a
    // deployment answering a compromised key does not silently keep the old
    // key accepted.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let key_emergency = [0x9a; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let (b, _pb) = rotated_agent(secret, key_old, key_new);
    assert!(
        b.has_previous_record_seal_key(),
        "the rotation opens the window"
    );
    b.set_record_seal_key(key_emergency);
    assert!(
        !b.has_previous_record_seal_key(),
        "the immediate replacement clears the window"
    );
    // The close is on the tape (rework 2, F3): replacing the key while a
    // window was open emits exactly one `RecordSealKeyRetired`.
    assert_eq!(
        b.events()
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRetired))
            .count(),
        1,
        "closing the window with set_ emits one retire event"
    );
    // And with no window open, replacing the key retires the old current
    // key — and that IS on the tape now (rework 3, #5): the emergency
    // compromised-key path used to be invisible.
    let (d, _pd) = keyed_agent(secret, key_old);
    d.set_record_seal_key(key_emergency);
    assert_eq!(
        d.events()
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRetired))
            .count(),
        1,
        "replacing the key with no window open retires the old current key on the tape"
    );
    let owner = admitted(b"durable-owner");
    let refused = b.restore_capability_in_process_only(&record, &owner);
    assert!(refused.is_err(), "the old record is refused at once");
    assert_eq!(
        refused
            .expect_err("the old record is refused at once")
            .code(),
        "rpc/persistence"
    );
    // A record sealed under the emergency key restores: the replacement
    // itself works, it only carries no window.
    let (c, pc) = keyed_agent(secret, key_emergency);
    let fresh = export_one(&c, pc);
    let restored = b
        .restore_capability_in_process_only(&fresh, &owner)
        .expect("an emergency-key record restores");
    assert!(call_ok(&b, &restored, b"durable-owner"));
}

#[cfg(feature = "test-utils")]
#[test]
fn reseal_re_signs_a_centrally_stored_record_under_the_current_key() {
    // The Agent-level re-seal for centrally stored records: the deployment
    // migrates its stored records without waiting for a restore, and the
    // re-sealed record restores after the previous key is retired. The
    // migration runs on the kernel that exported the record: the re-seal
    // witness is that kernel's outstanding pin for the id (R2-PERSIST-05
    // rework) — a kernel that never exported the record holds no pin for
    // it, so the same record is refused there.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let key_foreign = [0x9b; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    a.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    let resealed = a
        .reseal_capability_record(&record)
        .expect("a deployment-sealed record re-seals");
    assert!(
        resealed.seal_is_valid(&key_new),
        "the re-sealed record verifies under the new key"
    );
    assert!(
        !resealed.seal_is_valid(&key_old),
        "the re-sealed record no longer verifies under the old key alone"
    );
    assert_eq!(
        resealed.record_id, record.record_id,
        "re-sealing re-signs the same record, it does not mint a new one"
    );
    assert_eq!(resealed.provider, record.provider);
    assert_eq!(resealed.methods, record.methods);
    assert_ne!(resealed.seal, record.seal, "the seal itself changed");
    // A kernel that never exported the record holds no pin for it, so the
    // same record is refused there — the witness, from the other side.
    let (b, _pb) = rotated_agent(secret, key_old, key_new);
    let refused = b.reseal_capability_record(&record);
    assert!(refused.is_err(), "a non-exporting kernel must not re-seal");
    assert_eq!(
        refused
            .expect_err("a non-exporting kernel must not re-seal")
            .code(),
        "rpc/persistence"
    );
    // The re-sealed record restores on an agent that never held the old key.
    a.retire_previous_record_seal_key();
    let (c, _pc) = keyed_agent(secret, key_new);
    let owner = admitted(b"durable-owner");
    let restored = c
        .restore_capability_in_process_only(&resealed, &owner)
        .expect("the re-sealed record restores after the retire");
    assert!(call_ok(&c, &restored, b"durable-owner"));
    // A record sealed under any other key is refused, and so is a record
    // with no seal at all.
    let mut forged = record.clone();
    forged.seal_with(&key_foreign);
    let refused = a.reseal_capability_record(&forged);
    assert!(refused.is_err(), "a foreign-sealed record is refused");
    assert_eq!(
        refused
            .expect_err("a foreign-sealed record is refused")
            .code(),
        "rpc/persistence"
    );
    let mut unsealed = record.clone();
    unsealed.seal = None;
    let refused = a.reseal_capability_record(&unsealed);
    assert!(refused.is_err(), "an unsealed record is refused");
    // No key configured, no re-seal.
    let naked = Agent::with_secret(secret);
    naked.set_durable_capabilities(true);
    let refused = naked.reseal_capability_record(&record);
    assert!(refused.is_err(), "re-seal with no key is refused");
}

#[cfg(feature = "test-utils")]
#[test]
fn a_restored_grant_cannot_be_re_exported_but_the_resealed_record_restores_after_retire() {
    // The audit's "re-seal on restore" branch is the Agent-level re-seal,
    // not a restore-then-re-export: a restored grant cannot be re-exported
    // (round 42, F5 — sealing it again would mint a second artifact under
    // one credential id), and this fix does not change that rule.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    // The migration runs on the kernel that exported the record (see the
    // re-seal test above): the witness is that kernel's outstanding pin.
    a.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    // The centrally stored record migrates first, and restores after retire.
    let resealed = a
        .reseal_capability_record(&record)
        .expect("the stored record re-seals");
    a.retire_previous_record_seal_key();
    // The original and the re-sealed artifact are one credential (rework 2,
    // F7): restoring either spends the record id, so the migration runs
    // through one shared store and the second claim is refused — restoring
    // the same id on two independent agents with no store is the RPC-04
    // double spend, and the old shape of this test blessed it.
    let mut store = MemoryRecordStore::new();
    let (c, _pc) = keyed_agent(secret, key_new);
    let owner = admitted(b"durable-owner");
    let migrated = c
        .restore_capability_with(&resealed, &owner, &mut store)
        .expect("the re-sealed record restores after the retire");
    assert!(call_ok(&c, &migrated, b"durable-owner"));
    // The outstanding record itself would still restore on the rotated
    // agent while the window is open — on a fresh window, since this agent
    // retired — but the shared store has already spent this credential.
    let (d, _pd) = rotated_agent(secret, key_old, key_new);
    let refused = d.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the original record must not restore once the re-sealed copy did"
    );
    assert_eq!(
        refused
            .expect_err("the original record must not restore once the re-sealed copy did")
            .code(),
        "rpc/persistence"
    );
    // And the migrated grant itself cannot be re-exported.
    let refused = c.export_capability(&migrated);
    assert!(refused.is_err(), "a restored grant cannot be re-exported");
    assert_eq!(
        refused
            .expect_err("a restored grant cannot be re-exported")
            .code(),
        "rpc/persistence"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn rotation_keeps_new_exports_under_the_new_key() {
    // New exports after a rotation seal under the new key only, so the
    // population migrates without a flag day: nothing new is ever sealed
    // under the key being retired.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (b, pb) = rotated_agent(secret, key_old, key_new);
    let record = export_one(&b, pb);
    assert!(
        record.seal_is_valid(&key_new),
        "a post-rotation export seals under the new key"
    );
    assert!(
        !record.seal_is_valid(&key_old),
        "a post-rotation export never seals under the old key"
    );
    b.retire_previous_record_seal_key();
    let (c, _pc) = keyed_agent(secret, key_new);
    let owner = admitted(b"durable-owner");
    let restored = c
        .restore_capability_in_process_only(&record, &owner)
        .expect("a post-rotation export restores after the retire");
    assert!(call_ok(&c, &restored, b"durable-owner"));
    // And the tape shows no migration event for it: it never verified under
    // the previous key.
    assert!(
        !c.events()
            .iter()
            .any(|event| matches!(event, Event::CapRestoredUnderPreviousSealKey(_))),
        "a current-key restore emits no migration event"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn the_window_is_visible_and_the_outstanding_population_is_enumerable() {
    // The finding also named the operator's blindness: no way to see the
    // window, and no way to enumerate what is outstanding. The window is
    // visible through `has_previous_record_seal_key`, and the outstanding
    // population through `export_pin_count` (R-12) — one pin per outstanding
    // record — beside the consumed/restored counts the finding contrasts it
    // with.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    assert!(
        !a.has_previous_record_seal_key(),
        "no window is open before a rotation"
    );
    assert_eq!(a.export_pin_count(), 0, "no pins before an export");
    let record = export_one(&a, pa);
    assert_eq!(
        a.export_pin_count(),
        1,
        "one pin names the one outstanding record"
    );
    assert_eq!(
        a.consumed_record_count(),
        1,
        "one record id is consumed by the export"
    );
    let (b, _pb) = rotated_agent(secret, key_old, key_new);
    assert!(
        b.has_previous_record_seal_key(),
        "the rotation opens the window"
    );
    let owner = admitted(b"durable-owner");
    let restored = b
        .restore_capability_in_process_only(&record, &owner)
        .expect("the outstanding record restores under the previous key");
    assert!(call_ok(&b, &restored, b"durable-owner"));
    assert_eq!(
        b.restored_record_count(),
        1,
        "one record id is restored by the restore"
    );
    b.retire_previous_record_seal_key();
    assert!(
        !b.has_previous_record_seal_key(),
        "the retire closes the window"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn reseal_refuses_a_tombstoned_record_and_a_record_this_kernel_never_issued() {
    // #1 HIGH (rework): the re-seal is a witnessed operation now. A seal
    // under the previous key is not enough: the id must be an outstanding
    // export of this kernel, and it must not be tombstoned.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    // (a) A tombstoned id is refused with rpc/revoked. The seal verifies
    // under the previous key, and tombstoning released the pin, so the
    // tombstone check must come before the witness to report the right code.
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    a.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    a.tombstone_record(record.record_id)
        .expect("tombstone the genuine id");
    assert!(a.record_is_tombstoned(&record.record_id));
    let refused = a.reseal_capability_record(&record);
    assert!(refused.is_err(), "a tombstoned record must not re-seal");
    assert_eq!(
        refused
            .expect_err("a tombstoned record must not re-seal")
            .code(),
        "rpc/revoked",
        "the refusal is the revocation refusal, not another class"
    );
    // (b) A tombstoned ANCESTOR is refused the same way: the laundering
    // hole is identical for a record whose subtree was killed. The pin is
    // still held here, so only the ancestor check can refuse it.
    let (c, pc) = keyed_agent(secret, key_old);
    let record_c = export_one(&c, pc);
    c.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    let ancestor = [0x77; 32];
    let mut descendant = record_c.clone();
    descendant.ancestor_record_ids = vec![ancestor];
    descendant.seal_with(&key_old);
    assert!(
        descendant.seal_is_valid(&key_old),
        "the forged ancestry seals under the old key"
    );
    c.tombstone_record(ancestor)
        .expect("tombstone the ancestor id");
    let refused = c.reseal_capability_record(&descendant);
    assert!(
        refused.is_err(),
        "a record under a tombstoned ancestor must not re-seal"
    );
    assert_eq!(
        refused
            .expect_err("a record under a tombstoned ancestor must not re-seal")
            .code(),
        "rpc/revoked"
    );
    // (c) An id this deployment never issued is refused — even though its
    // seal verifies under the previous key. This is the reviewer's forgery:
    // fields of the attacker's choosing, sealed with the replaced key.
    let (e, pe) = keyed_agent(secret, key_old);
    let genuine_e = export_one(&e, pe);
    let (f, _pf) = rotated_agent(secret, key_old, key_new);
    let mut forged = genuine_e.clone();
    forged.record_id = [0x42; 32];
    forged.seal_with(&key_old);
    assert!(
        forged.seal_is_valid(&key_old),
        "the forgery seals under the old key"
    );
    let refused = f.reseal_capability_record(&forged);
    assert!(refused.is_err(), "a never-issued id must not re-seal");
    assert_eq!(
        refused
            .expect_err("a never-issued id must not re-seal")
            .code(),
        "rpc/persistence"
    );
    // (d) And the forgery never becomes a current-key credential: on a
    // kernel that only ever knew the new key, after the retire, it is
    // refused. That is the K1-only half of the story — the laundered
    // restore is refused at restore on the EXPORTING kernel while the
    // window is open (rework 3, #1: the pin witness), so the chain dies
    // before it can mint a current-key child; a fresh-id forgery with no
    // pin still restores during the window (residual R1, pinned by
    // `a_forged_fresh_id_record_restores_during_the_window_residual_r1`).
    f.retire_previous_record_seal_key();
    let (g, _pg) = keyed_agent(secret, key_new);
    let owner = admitted(b"durable-owner");
    let refused = g.restore_capability_in_process_only(&forged, &owner);
    assert!(
        refused.is_err(),
        "the forgery is refused on a K1-only kernel"
    );
    assert_eq!(
        refused
            .expect_err("the forgery is refused on a K1-only kernel")
            .code(),
        "rpc/persistence"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn reseal_refuses_when_durable_capabilities_are_disabled() {
    // #1(c) (rework): the durable gate, for symmetry with export/restore.
    // The control re-seals first — the pin witness passes — so the only
    // change when the gate goes off is the gate itself.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    a.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    a.reseal_capability_record(&record)
        .expect("the genuine record re-seals with the gate on");
    a.set_durable_capabilities(false);
    let refused = a.reseal_capability_record(&record);
    assert!(
        refused.is_err(),
        "re-seal with durable capabilities disabled is refused"
    );
    assert_eq!(
        refused
            .expect_err("re-seal with durable capabilities disabled is refused")
            .code(),
        "rpc/persistence"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn a_second_rotation_is_refused_and_the_first_window_survives() {
    // #2 MEDIUM (rework): the window is one-deep. A second rotation while
    // a window is open is refused — it must not silently discard the
    // un-retired previous key and strand its population.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let key_third = [0x9a; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let (b, _pb) = rotated_agent(secret, key_old, key_new);
    let refused = b.rotate_record_seal_key(key_third);
    assert!(
        refused.is_err(),
        "a second rotation while a window is open is refused"
    );
    assert_eq!(
        refused
            .expect_err("a second rotation while a window is open is refused")
            .code(),
        "rpc/persistence"
    );
    // The first window survives the refused rotation: the flag still names
    // a window, and the K0 record still restores under it.
    assert!(
        b.has_previous_record_seal_key(),
        "the refused rotation leaves the window open"
    );
    let owner = admitted(b"durable-owner");
    let restored = b
        .restore_capability_in_process_only(&record, &owner)
        .expect("the K0 record still restores after the refused second rotation");
    assert!(call_ok(&b, &restored, b"durable-owner"));
    // And the window still closes the normal way: retire, then rotate.
    b.retire_previous_record_seal_key();
    assert!(
        !b.has_previous_record_seal_key(),
        "the retire closes the window"
    );
    b.rotate_record_seal_key(key_third)
        .expect("rotating after the retire opens a new window");
    assert!(
        b.has_previous_record_seal_key(),
        "the new rotation opens a new window"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn rotating_before_any_key_is_set_opens_no_window() {
    // #2 (rework), documented but unpinned: rotating before any key is set
    // only sets the new key; the previous key stays unset.
    let secret = [0x78; 32];
    let key_new = [0x99; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent
        .rotate_record_seal_key(key_new)
        .expect("the first rotation sets the key");
    assert!(
        !agent.has_previous_record_seal_key(),
        "no window opens before any key is set"
    );
    // Setting the first key emits nothing (rework 2, F4): there is no
    // replaced key and no window, so there is no rotation to report.
    assert_eq!(
        agent
            .events()
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRotated))
            .count(),
        0,
        "setting the first key emits no rotation event"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn the_rotation_window_transitions_are_on_the_tape() {
    // #4 LOW (rework): rotate and retire are transitions, and the tape
    // shows them — a transition carries no key material and no key
    // fingerprint.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (agent, _provider) = keyed_agent(secret, key_old);
    agent
        .rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    assert_eq!(
        agent
            .events()
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRotated))
            .count(),
        1,
        "one rotation is one transition on the tape"
    );
    agent.retire_previous_record_seal_key();
    assert_eq!(
        agent
            .events()
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRetired))
            .count(),
        1,
        "one retire is one transition on the tape"
    );
    // Retiring with no window open is a no-op — and a no-op emits nothing.
    agent.retire_previous_record_seal_key();
    assert_eq!(
        agent
            .events()
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRetired))
            .count(),
        1,
        "a no-op retire emits no second transition"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn a_tombstoned_previous_key_record_is_refused_as_revoked_with_no_migration_event() {
    // Regression (review, Suspicions #4): a tombstoned record sealed under
    // the previous key is refused with rpc/revoked, and the refusal emits
    // NO migration event — the operator's retirement criterion assumes the
    // event means "restored".
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let (b, _pb) = rotated_agent(secret, key_old, key_new);
    b.tombstone_record(record.record_id)
        .expect("tombstone the id");
    let owner = admitted(b"durable-owner");
    let refused = b.restore_capability_in_process_only(&record, &owner);
    assert!(refused.is_err(), "a tombstoned record is refused");
    assert_eq!(
        refused.expect_err("a tombstoned record is refused").code(),
        "rpc/revoked"
    );
    let events = b.events();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::CapRestoredUnderPreviousSealKey(_))),
        "a refused restore emits no migration event: {events:?}"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn a_previous_key_record_bound_to_another_peer_is_refused_as_identity() {
    // Regression (review, Suspicions #4): the window must not weaken the
    // binding check — a previous-key record bound to a different peer is
    // refused with rpc/identity, and emits no migration event.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let (b, _pb) = rotated_agent(secret, key_old, key_new);
    let other = admitted(b"another-peer");
    let refused = b.restore_capability_in_process_only(&record, &other);
    assert!(
        refused.is_err(),
        "a record bound to another peer is refused"
    );
    assert_eq!(
        refused
            .expect_err("a record bound to another peer is refused")
            .code(),
        "rpc/identity"
    );
    let events = b.events();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::CapRestoredUnderPreviousSealKey(_))),
        "a refused restore emits no migration event: {events:?}"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn a_current_key_restore_while_a_window_is_open_emits_no_migration_event() {
    // Regression (review, Suspicions #4): a restore under the CURRENT key
    // while a window is open emits no migration event. The existing test
    // pins this on a kernel with NO window; this pins the
    // `!sealed_under_current` short-circuit with the window open.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (b, pb) = rotated_agent(secret, key_old, key_new);
    assert!(
        b.has_previous_record_seal_key(),
        "the window is open for this restore"
    );
    let record = export_one(&b, pb);
    assert!(
        record.seal_is_valid(&key_new),
        "a post-rotation export seals under the new key"
    );
    let owner = admitted(b"durable-owner");
    let restored = b
        .restore_capability_in_process_only(&record, &owner)
        .expect("a current-key record restores while a window is open");
    assert!(call_ok(&b, &restored, b"durable-owner"));
    let events = b.events();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::CapRestoredUnderPreviousSealKey(_))),
        "a current-key restore emits no migration event even while a window is open: {events:?}"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn reseal_refuses_a_forged_payload_for_a_pinned_id() {
    // #1 HIGH (rework 2, F1): the pin binds the sealed payload, not just
    // the id. A record sealed under the previous key with attacker-chosen
    // fields must not re-seal, even though its id is pinned and its seal
    // verifies — the previous key is the key being retired, and it signed
    // the forged fields.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    a.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    // (a) The budget, inflated by one call.
    let mut inflated = record.clone();
    inflated.budget.max_calls = record.budget.max_calls + 1;
    inflated.seal_with(&key_old);
    assert!(
        inflated.seal_is_valid(&key_old),
        "the inflated budget seals under the old key"
    );
    let refused = a.reseal_capability_record(&inflated);
    assert!(
        refused.is_err(),
        "a budget inflated by one call must not re-seal"
    );
    assert_eq!(
        refused
            .expect_err("a budget inflated by one call must not re-seal")
            .code(),
        "rpc/persistence"
    );
    // The same forgery must not restore either (rework 3, #1): restore is
    // the path that mints authority, and the window is still open.
    let owner = admitted(b"durable-owner");
    let refused = a.restore_capability_in_process_only(&inflated, &owner);
    assert!(
        refused.is_err(),
        "a budget inflated by one call must not restore"
    );
    assert_eq!(
        refused
            .expect_err("a budget inflated by one call must not restore")
            .code(),
        "rpc/persistence"
    );
    // (b) The binding, rebound to another peer. The rebound peer is a real
    // admitted peer, so the restore below reaches the pin witness instead
    // of stopping at the binding check: the binding check fires first by
    // design (a wrong peer learns nothing about tombstones), and the pin
    // check is what must refuse a record that IS bound to its caller.
    let attacker = admitted(b"attacker-peer");
    let mut rebound = record.clone();
    rebound.bound_to = Some(attacker.fingerprint());
    rebound.seal_with(&key_old);
    assert!(
        rebound.seal_is_valid(&key_old),
        "the rebound binding seals under the old key"
    );
    let refused = a.reseal_capability_record(&rebound);
    assert!(refused.is_err(), "a rebound record must not re-seal");
    assert_eq!(
        refused
            .expect_err("a rebound record must not re-seal")
            .code(),
        "rpc/persistence"
    );
    let refused = a.restore_capability_in_process_only(&rebound, &attacker);
    assert!(refused.is_err(), "a rebound record must not restore");
    assert_eq!(
        refused
            .expect_err("a rebound record must not restore")
            .code(),
        "rpc/persistence"
    );
    // (c) The ancestor list, stripped while the ancestor is tombstoned by
    // replay. The own id is not tombstoned, so the refusal cannot come
    // from the own id — it must come from the tombstoned ancestor. The
    // exported record must really
    // carry the ancestor — a child attenuated from a durable parent seals
    // ancestor_record_ids = [parent record id] — because the pin binds the
    // exported payload: stripping a list the export never had changes
    // nothing, and the rework-1 T8 test proves a forge passes the witness
    // and is refused only because its ancestor happens to be tombstoned.
    // Export only the child: an export reserves the whole remaining grant
    // on every meter in the chain, so exporting the parent first would
    // spend the grant the child needs. The parent's record id is readable
    // off the child record itself, so no parent export is needed. Both
    // handles must drop first (child, then the parent whose descendants
    // counter then reaches zero): the kill switch reaches live descendants,
    // so tombstoning the parent while the child cap is live revokes the
    // child too, tombstones its own id and releases its pin, and the reseal
    // is refused with rpc/revoked before the payload check runs. After the
    // drops the ancestor names no live cap, the tombstone is a replay, and
    // the child's id survives it — but its pin does not (rework 5, #2:
    // the tombstone releases descendant pins), and the release is
    // recorded, so the reseal still refuses with rpc/revoked (rework 5,
    // #7) even though the pin is gone.
    let (c, pc) = keyed_agent(secret, key_old);
    let owner_c = admitted(b"durable-owner");
    let parent = c
        .mint_bound(&owner_c, pc, 0, durable_attrs())
        .expect("durable parent");
    let child = c
        .attenuate(&parent, durable_attrs())
        .expect("attenuate a child");
    let child_record = c.export_capability(&child).expect("export the child");
    assert_eq!(
        child_record.ancestor_record_ids.len(),
        1,
        "the child seals exactly one ancestor"
    );
    let ancestor = child_record.ancestor_record_ids[0];
    drop(child);
    drop(parent);
    c.run();
    assert!(
        !c.record_is_tombstoned(&child_record.record_id),
        "the child's own id is not tombstoned before the replay"
    );
    assert_eq!(
        c.export_pin_count(),
        1,
        "the child's pin is present before the replay"
    );
    c.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    c.tombstone_record(ancestor)
        .expect("tombstone the parent record id");
    assert!(
        !c.record_is_tombstoned(&child_record.record_id),
        "the replayed tombstone did not reach the child's id"
    );
    assert_eq!(
        c.export_pin_count(),
        0,
        "the replayed tombstone releases the child's pin (rework 5, #2)"
    );
    let mut stripped = child_record.clone();
    stripped.ancestor_record_ids = Vec::new();
    stripped.seal_with(&key_old);
    assert!(
        stripped.seal_is_valid(&key_old),
        "the stripped record seals under the old key"
    );
    let refused = c.reseal_capability_record(&stripped);
    assert!(
        refused.is_err(),
        "a record whose ancestor list was stripped must not re-seal"
    );
    assert_eq!(
        refused
            .expect_err("a record whose ancestor list was stripped must not re-seal")
            .code(),
        "rpc/revoked"
    );
    // The same stripped record must not restore either (rework 3, #1):
    // its own list passes the tombstone check, but the pin still names
    // the tombstoned ancestor, so the refusal is rpc/revoked, not the
    // payload code.
    let refused = c.restore_capability_in_process_only(&stripped, &owner_c);
    assert!(
        refused.is_err(),
        "a record whose ancestor list was stripped must not restore"
    );
    assert_eq!(
        refused
            .expect_err("a record whose ancestor list was stripped must not restore")
            .code(),
        "rpc/revoked"
    );
    // (d) Negative control: the genuine record still re-seals.
    let resealed = a
        .reseal_capability_record(&record)
        .expect("the genuine record re-seals");
    assert!(
        resealed.seal_is_valid(&key_new),
        "the re-sealed record verifies under the new key"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn reseal_refuses_after_a_restart_with_the_same_secret_and_keys() {
    // #5 LOW (rework 2, F5): the re-seal witness and the rotation window
    // are per-kernel and in-memory. A restart forgets both, so a fresh
    // kernel that replays the same secret and the same key history — set
    // K0, rotate to K1 — has the window open and still must not re-seal
    // the earlier process's record: it holds no pin for it. The existing
    // "not outstanding" case is a kernel that never exported, not a
    // same-secret restart; this one is.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    a.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    // A restart: a fresh agent replays the same secret and the same key
    // history, so its window is open.
    let (b, _pb) = rotated_agent(secret, key_old, key_new);
    assert!(
        b.has_previous_record_seal_key(),
        "the restarted kernel's window is open"
    );
    let refused = b.reseal_capability_record(&record);
    assert!(
        refused.is_err(),
        "a restarted kernel must not re-seal a record it never exported"
    );
    assert_eq!(
        refused
            .expect_err("a restarted kernel must not re-seal a record it never exported")
            .code(),
        "rpc/persistence"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn a_retired_record_is_stranded_not_orphaned_when_its_handle_drops() {
    // #6 LOW (rework 2, F6): after the retire an old-key record can never
    // restore on this kernel, so calling it "still restorable" would lie.
    // The pin is kept — a rotate-back or `set` of the old key can make it
    // restorable again — and the drop reports `cap.record-stranded`
    // instead of `cap.record-orphaned`. The handle must stay alive through
    // the rotate and the retire: dropping it earlier would report the
    // record while the key was still accepted.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, durable_attrs())
        .expect("durable cap");
    let id = cap.id();
    let _record = a.export_capability(&cap).expect("export the record");
    a.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    a.retire_previous_record_seal_key();
    assert_eq!(a.export_pin_count(), 1, "the pin is kept after the retire");
    assert_eq!(
        a.restorable_export_pin_count(),
        0,
        "no pin is restorable after the retire"
    );
    drop(cap);
    a.run();
    let events = a.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::CapRecordOrphaned(found) if *found == id))
            .count(),
        0,
        "a retired record is not reported orphaned"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::CapRecordStranded(found) if *found == id))
            .count(),
        1,
        "a retired record is reported stranded once"
    );
    // Control: without the retire the same drop is an orphan, not a
    // stranding — the key that sealed it is still accepted.
    let (b, pb) = rotated_agent(secret, key_old, key_new);
    let cap_b = b
        .mint_bound(&owner, pb, 0, durable_attrs())
        .expect("durable cap");
    let id_b = cap_b.id();
    let _record_b = b.export_capability(&cap_b).expect("export the record");
    assert_eq!(
        b.restorable_export_pin_count(),
        1,
        "the pin is restorable while the window is open"
    );
    drop(cap_b);
    b.run();
    let events_b = b.events();
    assert_eq!(
        events_b
            .iter()
            .filter(|event| matches!(event, Event::CapRecordOrphaned(found) if *found == id_b))
            .count(),
        1,
        "an unretired record is reported orphaned once"
    );
    assert_eq!(
        events_b
            .iter()
            .filter(|event| matches!(event, Event::CapRecordStranded(found) if *found == id_b))
            .count(),
        0,
        "an unretired record is not reported stranded"
    );
}

#[cfg(feature = "test-utils")]
#[test]
fn reseal_refuses_an_old_key_record_after_retire() {
    // Regression (review, Suspicions #4): `reseal_capability_record`
    // refuses an old-key record AFTER `retire` — only the foreign-key and
    // unsealed cases were tested before.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    a.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    a.retire_previous_record_seal_key();
    assert!(
        !a.has_previous_record_seal_key(),
        "the retire closes the window"
    );
    let refused = a.reseal_capability_record(&record);
    assert!(refused.is_err(), "re-seal after the retire is refused");
    assert_eq!(
        refused
            .expect_err("re-seal after the retire is refused")
            .code(),
        "rpc/persistence"
    );
}

/// Rework 3, #1. The full laundering chain, refused at its first step:
/// a pinned-id forgery cannot restore on the exporting kernel while the
/// window is open (the pin witness), so it never mints a current-key
/// child — and the genuine chain, run as the positive control, survives
/// the retire and calls on a K1-only kernel.
#[cfg(feature = "test-utils")]
#[test]
fn a_forged_restore_cannot_be_laundered_past_the_retire() {
    let secret = [0x7c; 32];
    let key_old = [0x9c; 32];
    let key_new = [0x9d; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    a.rotate_record_seal_key(key_new).expect("rotate");
    // The forged restore is refused at step 1 (rpc/persistence).
    let record = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let mut forged = record.clone();
    forged.budget.max_calls += 1;
    forged.budget.max_bytes += 1;
    forged.bound_to = Some(owner.fingerprint());
    forged.seal_with(&key_old);
    let refused = a.restore_capability_in_process_only(&forged, &owner);
    assert!(refused.is_err(), "the forged restore must be refused");
    assert_eq!(
        refused
            .expect_err("the forged restore must be refused")
            .code(),
        "rpc/persistence"
    );
    // Positive control: the genuine chain is restored, attenuated,
    // exported under the new key, and restores after the old key is
    // retired — and the restored child calls.
    let restored = a
        .restore_capability_in_process_only(&record, &owner)
        .expect("the genuine record restores");
    let child = a
        .attenuate(&restored, durable_attrs())
        .expect("attenuate a child");
    let child_record = a.export_capability(&child).expect("export the child");
    a.retire_previous_record_seal_key();
    let (g, _pg) = keyed_agent(secret, key_new);
    let restored_child = g
        .restore_capability_in_process_only(&child_record, &owner)
        .expect("the current-key child restores after the retire");
    assert!(call_ok(&g, &restored_child, b"durable-owner"));
}

/// Residual R1. A forged record with a fresh id has no pin on the
/// exporting kernel, so the pin witness cannot bind it: it restores
/// while the window is open. This test pins the residual — it asserts
/// the behaviour the rework deliberately does NOT change — so a later
/// change to it fails loudly instead of silently.
#[cfg(feature = "test-utils")]
#[test]
fn a_forged_fresh_id_record_restores_during_the_window_residual_r1() {
    let secret = [0x7d; 32];
    let key_old = [0x9e; 32];
    let key_new = [0x9f; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    a.rotate_record_seal_key(key_new).expect("rotate");
    let genuine = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let mut forged = genuine.clone();
    forged.record_id = [0x42; 32];
    forged.budget.max_calls += 1;
    forged.budget.max_bytes += 1;
    forged.seal_with(&key_old);
    assert!(
        forged.seal_is_valid(&key_old),
        "the forged fresh-id record seals under the old key"
    );
    let (b, _pb) = keyed_agent(secret, key_old);
    b.rotate_record_seal_key(key_new).expect("rotate b");
    let restored = b
        .restore_capability_in_process_only(&forged, &owner)
        .expect("RESIDUAL R1: a forged fresh-id record restores during the window");
    assert!(call_ok(&b, &restored, b"durable-owner"));
}

/// Rework 3, #2. The normal export-K0 → rotate-K1 → reseal-K1 →
/// retire-K0 flow keeps the pin restorable (count 1, drop reports
/// cap.record-orphaned, not cap.record-stranded) in all four
/// window/rotate edges.
#[cfg(feature = "test-utils")]
#[test]
fn reseal_keeps_the_pin_restorable_after_the_retire() {
    let secret = [0x7e; 32];
    let key_old = [0xa0; 32];
    let key_new = [0xa1; 32];
    let key_third = [0xa2; 32];
    // (a) The plain flow: reseal under the new key, then retire the old.
    // The exporting handle is kept alive here (export_one drops it), so
    // its drop exercises the orphan/stranded split directly.
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, durable_attrs())
        .expect("durable cap");
    let record = a.export_capability(&cap).expect("export");
    a.rotate_record_seal_key(key_new).expect("rotate a");
    let resealed = a
        .reseal_capability_record(&record)
        .expect("re-seal under the new key");
    assert!(
        resealed.seal_is_valid(&key_new),
        "the re-sealed record verifies under the new key"
    );
    a.retire_previous_record_seal_key();
    assert_eq!(
        a.restorable_export_pin_count(),
        1,
        "the re-sealed pin stays restorable after the retire"
    );
    assert_eq!(
        a.export_pin_count(),
        1,
        "the pin is still present after the retire"
    );
    let id = cap.id();
    drop(cap);
    a.run();
    assert_eq!(
        a.events()
            .iter()
            .filter(|event| matches!(event, Event::CapRecordOrphaned(found) if *found == id))
            .count(),
        1,
        "the re-sealed record's drop reports cap.record-orphaned"
    );
    assert_eq!(
        a.events()
            .iter()
            .filter(|event| matches!(event, Event::CapRecordStranded(found) if *found == id))
            .count(),
        0,
        "the re-sealed record's drop reports no false cap.record-stranded"
    );
    // (b) Same flow, but the window is closed with set instead of retire.
    let (b, pb) = keyed_agent(secret, key_old);
    let cap_b = b
        .mint_bound(&owner, pb, 0, durable_attrs())
        .expect("durable cap");
    let record_b = b.export_capability(&cap_b).expect("export");
    b.rotate_record_seal_key(key_new).expect("rotate b");
    b.reseal_capability_record(&record_b)
        .expect("re-seal under the new key");
    b.set_record_seal_key(key_new);
    assert_eq!(
        b.restorable_export_pin_count(),
        1,
        "the re-sealed pin stays restorable when set closes the window"
    );
    let id_b = cap_b.id();
    drop(cap_b);
    b.run();
    assert_eq!(
        b.events()
            .iter()
            .filter(|event| matches!(event, Event::CapRecordOrphaned(found) if *found == id_b))
            .count(),
        1,
        "the re-sealed record's drop reports cap.record-orphaned after set"
    );
    assert_eq!(
        b.events()
            .iter()
            .filter(|event| matches!(event, Event::CapRecordStranded(found) if *found == id_b))
            .count(),
        0,
        "the re-sealed record's drop reports no false cap.record-stranded after set"
    );
    // (c) Rotate again after the retire: the previous key is now the
    // new key, whose fingerprint the reseal recorded.
    let (c, pc) = keyed_agent(secret, key_old);
    let record_c = export_one(&c, pc);
    c.rotate_record_seal_key(key_new).expect("rotate c");
    c.reseal_capability_record(&record_c)
        .expect("re-seal under the new key");
    c.retire_previous_record_seal_key();
    c.rotate_record_seal_key(key_third)
        .expect("rotate to a third key");
    assert_eq!(
        c.restorable_export_pin_count(),
        1,
        "the re-sealed pin stays restorable after the next rotation"
    );
    // (d) Rotate back: reinstating the original key keeps the pin
    // restorable, and the original record restores again.
    let (d, pd) = keyed_agent(secret, key_old);
    let record_d = export_one(&d, pd);
    d.rotate_record_seal_key(key_new).expect("rotate d");
    d.reseal_capability_record(&record_d)
        .expect("re-seal under the new key");
    d.retire_previous_record_seal_key();
    d.set_record_seal_key(key_old);
    assert_eq!(
        d.restorable_export_pin_count(),
        1,
        "the re-sealed pin stays restorable after the rotate-back"
    );
    let restored = d
        .restore_capability_in_process_only(&record_d, &owner)
        .expect("the original record restores after the rotate-back");
    assert!(call_ok(&d, &restored, b"durable-owner"));
}

/// Rework 3, #3. A pin past its wall-clock deadline is not restorable,
/// with no dispatch in between: the count refreshes the clock itself.
#[cfg(feature = "test-utils")]
#[test]
fn the_restorable_count_ignores_a_stale_wall_clock_deadline() {
    let secret = [0x7f; 32];
    let key_old = [0xa3; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    a.use_wall_clock(true);
    let owner = admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, durable_ttl_attrs(30))
        .expect("durable cap with a 30 ms lease");
    let _record = a.export_capability(&cap).expect("export");
    assert_eq!(
        a.restorable_export_pin_count(),
        1,
        "the pin is restorable before the deadline"
    );
    std::thread::sleep(std::time::Duration::from_millis(80));
    assert_eq!(
        a.restorable_export_pin_count(),
        0,
        "a pin past its wall-clock deadline is not restorable, with no dispatch in between"
    );
}

/// Rework 3, #3. A bounded pin sealed in the virtual domain is not
/// restorable once the kernel moves to the wall domain, and the restore
/// is refused with the clock-mode code.
#[cfg(feature = "test-utils")]
#[test]
fn the_restorable_count_ignores_a_pin_in_the_other_clock_domain() {
    let secret = [0x80; 32];
    let key_old = [0xa4; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, durable_ttl_attrs(30_000))
        .expect("durable cap with a 30 s lease");
    let record = a.export_capability(&cap).expect("export");
    assert_eq!(
        a.restorable_export_pin_count(),
        1,
        "the pin is restorable in its own domain"
    );
    a.use_wall_clock(true);
    assert_eq!(
        a.restorable_export_pin_count(),
        0,
        "a pin in the other clock domain is not restorable here"
    );
    let refused = a.restore_capability_in_process_only(&record, &owner);
    assert!(
        refused.is_err(),
        "a record in the other clock domain must not restore"
    );
    assert_eq!(
        refused
            .expect_err("a record in the other clock domain must not restore")
            .code(),
        "rpc/persistence"
    );
}

/// Rework 3, #3. The count is zero while durable capabilities are
/// disabled — the pin is only ever restorable when they are on.
#[cfg(feature = "test-utils")]
#[test]
fn the_restorable_count_is_zero_while_durable_capabilities_are_disabled() {
    let secret = [0x81; 32];
    let key_old = [0xa5; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let _record = export_one(&a, pa);
    assert_eq!(
        a.restorable_export_pin_count(),
        1,
        "the pin is restorable while durable capabilities are enabled"
    );
    a.set_durable_capabilities(false);
    assert_eq!(
        a.restorable_export_pin_count(),
        0,
        "the count is zero while durable capabilities are disabled"
    );
    a.set_durable_capabilities(true);
    assert_eq!(
        a.restorable_export_pin_count(),
        1,
        "the count returns when durable capabilities are re-enabled"
    );
}

/// Rework 3, #3. A pin under a tombstoned sealed ancestor is not
/// restorable — and the genuine record is refused with rpc/revoked.
#[cfg(feature = "test-utils")]
#[test]
fn the_restorable_count_ignores_a_record_under_a_tombstoned_sealed_ancestor() {
    let (a, _pa, _restored, _grandchild, grandchild_record, _ancestor) =
        grandchild_under_a_tombstoned_ancestor();
    assert_eq!(
        a.restorable_export_pin_count(),
        0,
        "a pin under a tombstoned sealed ancestor is not restorable"
    );
    let owner = admitted(b"durable-owner");
    let refused = a.restore_capability_in_process_only(&grandchild_record, &owner);
    assert!(
        refused.is_err(),
        "a record under a tombstoned sealed ancestor must not restore"
    );
    assert_eq!(
        refused
            .expect_err("a record under a tombstoned sealed ancestor must not restore")
            .code(),
        "rpc/revoked"
    );
}

/// Rework 5, #1. A sealed-ancestor tombstone revokes the live restored
/// grant and its descendant: after the tombstone neither calls, and
/// attenuating or exporting either is refused with rpc/revoked. The
/// tombstone was only a restore gate before; the grants stayed callable.
#[cfg(feature = "test-utils")]
#[test]
fn a_live_restored_grant_under_a_tombstoned_sealed_ancestor_is_revoked() {
    let (a, _pa, restored, grandchild, _grandchild_record, _ancestor) =
        grandchild_under_a_tombstoned_ancestor();
    assert!(
        !call_ok(&a, &restored, b"durable-owner"),
        "the restored grant stops calling once its sealed ancestor is tombstoned"
    );
    assert!(
        !call_ok(&a, &grandchild, b"durable-owner"),
        "the grandchild stops calling once its sealed ancestor is tombstoned"
    );
    let attenuated = a.attenuate(&restored, durable_attrs());
    assert!(
        attenuated.is_err(),
        "attenuating a revoked restored grant is refused"
    );
    assert_eq!(
        attenuated
            .expect_err("attenuating a revoked restored grant is refused")
            .code(),
        "rpc/revoked"
    );
    let exported = a.export_capability(&grandchild);
    assert!(
        exported.is_err(),
        "exporting a revoked grandchild is refused"
    );
    assert_eq!(
        exported
            .expect_err("exporting a revoked grandchild is refused")
            .code(),
        "rpc/revoked"
    );
}

/// Rework 5, #2. A tombstone releases the descendant pins under it: the
/// leaf's pin is gone, nothing restorable remains, the reservation on the
/// root's meter is untouched — another kernel may still have restored the
/// leaf — and the leaf's provider object is reclaimed once the root drops.
#[cfg(feature = "test-utils")]
#[test]
fn a_tombstoned_sealed_ancestor_releases_descendant_pins() {
    let secret = [0x85; 32];
    let key_old = [0xab; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = a.mint_bound(&owner, pa, 0, root_attrs).expect("root");
    let mut mid_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(8));
    mid_attrs.persistence = CapPersistence::Durable;
    let mid = a.attenuate(&root, mid_attrs).expect("mid");
    let mut leaf_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(4));
    leaf_attrs.persistence = CapPersistence::Durable;
    let leaf = a.attenuate(&mid, leaf_attrs).expect("leaf");
    let leaf_record = a.export_capability(&leaf).expect("export the leaf");
    assert_eq!(
        leaf_record.ancestor_record_ids.len(),
        2,
        "the leaf seals the root and the mid as ancestors"
    );
    assert_eq!(
        a.remaining_calls(&root).expect("remaining"),
        6,
        "setup: the export reserves 4 of the root's 10 calls"
    );
    assert_eq!(
        a.export_pin_count(),
        1,
        "setup: the leaf's pin is present before the tombstone"
    );
    drop(leaf);
    drop(mid);
    a.run();
    let mid_record_id = leaf_record.ancestor_record_ids[1];
    a.tombstone_record(mid_record_id)
        .expect("tombstone the mid record id");
    assert_eq!(
        a.export_pin_count(),
        0,
        "the tombstone releases the descendant pin"
    );
    assert_eq!(
        a.restorable_export_pin_count(),
        0,
        "nothing restorable remains under the tombstoned ancestor"
    );
    assert_eq!(
        a.remaining_calls(&root).expect("remaining"),
        6,
        "the tombstone keeps the reservation: another kernel may have restored the leaf"
    );
    drop(root);
    a.run();
    let drops = a.take_drops(pa);
    assert!(
        drops.iter().any(|(object, _)| *object == 0),
        "the leaf's provider object is reclaimed once the root drops: {drops:?}"
    );
}

/// Rework 3, #3 / residual R2. The store-taking count knows a record
/// restored on another kernel; the base count is a local pin/key/
/// deadline view and still counts it.
#[cfg(feature = "test-utils")]
#[test]
fn the_store_taking_count_knows_a_record_restored_elsewhere() {
    let secret = [0x82; 32];
    let key_old = [0xa6; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let mut store = MemoryRecordStore::new();
    let (b, _pb) = keyed_agent(secret, key_old);
    let restored = b
        .restore_capability_with(&record, &owner, &mut store)
        .expect("the record restores on the second kernel");
    assert!(call_ok(&b, &restored, b"durable-owner"));
    assert_eq!(
        a.restorable_export_pin_count(),
        1,
        "the base count is a local view: it still counts a record restored elsewhere (residual R2)"
    );
    assert_eq!(
        a.restorable_export_pin_count_with(&store),
        0,
        "the store-taking count knows the record was restored elsewhere"
    );
    assert_eq!(
        a.release_restored_pins(&mut store),
        1,
        "reaping the store-restored pin releases one"
    );
    assert_eq!(
        a.restorable_export_pin_count(),
        0,
        "the base count is zero after the store-restored pin is reaped"
    );
}

/// Rework 3, #4. An expired record drops without an orphan event — the
/// count is already 0 and restore refuses, so the orphan claim would be
/// false. `cap.dropped` still fires.
#[cfg(feature = "test-utils")]
#[test]
fn an_expired_record_drops_without_an_orphan_event() {
    let secret = [0x83; 32];
    let key_old = [0xa7; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    a.use_wall_clock(true);
    let owner = admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, durable_ttl_attrs(30))
        .expect("durable cap with a 30 ms lease");
    let _record = a.export_capability(&cap).expect("export");
    let id = cap.id();
    std::thread::sleep(std::time::Duration::from_millis(80));
    assert_eq!(
        a.restorable_export_pin_count(),
        0,
        "the count is zero before the drop"
    );
    drop(cap);
    a.run();
    let events = a.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::CapRecordOrphaned(found) if *found == id))
            .count(),
        0,
        "an expired record is not reported orphaned"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::CapRecordStranded(found) if *found == id))
            .count(),
        0,
        "an expired record is not reported stranded either"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::CapDropped(found) if *found == id))
            .count(),
        1,
        "cap.dropped still fires for the expired record"
    );
}

/// Rework 3, #4. A record under a tombstoned sealed ancestor drops
/// without an orphan event.
#[cfg(feature = "test-utils")]
#[test]
fn a_record_under_a_tombstoned_sealed_ancestor_drops_without_an_orphan_event() {
    let (a, _pa, _restored, grandchild, _grandchild_record, _ancestor) =
        grandchild_under_a_tombstoned_ancestor();
    let id = grandchild.id();
    assert_eq!(
        a.restorable_export_pin_count(),
        0,
        "the count is zero before the drop"
    );
    drop(grandchild);
    a.run();
    let events = a.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::CapRecordOrphaned(found) if *found == id))
            .count(),
        0,
        "a record under a tombstoned sealed ancestor is not reported orphaned"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::CapRecordStranded(found) if *found == id))
            .count(),
        0,
        "a record under a tombstoned sealed ancestor is not reported stranded either"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::CapDropped(found) if *found == id))
            .count(),
        1,
        "cap.dropped still fires for the tombstoned-ancestor record"
    );
}

/// Rework 3, #5. Reinstating the previous key with a window open emits
/// no false retirement: one `RecordSealKeyReinstated`, zero
/// `RecordSealKeyRetired`, and the old record still restores. The other
/// legs pin the rest of the tape: an initial set is silent, and
/// replacing both keys with a window open retires exactly one event.
#[cfg(feature = "test-utils")]
#[test]
fn set_record_seal_key_reinstating_the_previous_key_emits_no_false_retirement() {
    let secret = [0x84; 32];
    let key_old = [0xa8; 32];
    let key_new = [0xa9; 32];
    let key_third = [0xaa; 32];
    // (a) Window open, set the previous key: no false retirement.
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    a.rotate_record_seal_key(key_new).expect("rotate a");
    a.set_record_seal_key(key_old);
    let events = a.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRetired))
            .count(),
        0,
        "reinstating the previous key emits no false retirement"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyReinstated))
            .count(),
        1,
        "reinstating the previous key emits exactly one reinstated event"
    );
    assert_eq!(
        a.restorable_export_pin_count(),
        1,
        "the pin stays restorable after the reinstatement"
    );
    let owner = admitted(b"durable-owner");
    let restored = a
        .restore_capability_in_process_only(&record, &owner)
        .expect("the old record restores after the reinstatement");
    assert!(call_ok(&a, &restored, b"durable-owner"));
    // (b) An initial set emits nothing: an agent that never had a key.
    // (A keyed_agent already has one, so a set on it is a no-window
    // replacement, not an initial set.)
    let b = Agent::with_secret(secret);
    b.set_durable_capabilities(true);
    b.set_record_seal_key(key_new);
    let events = b.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRetired))
            .count(),
        0,
        "an initial set emits no retirement"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyReinstated))
            .count(),
        0,
        "an initial set emits no reinstatement"
    );
    // (c) Window open, set a third key: exactly one retirement, covering
    // both displaced keys, and no reinstatement.
    let (c, _pc) = keyed_agent(secret, key_old);
    c.rotate_record_seal_key(key_new).expect("rotate c");
    c.set_record_seal_key(key_third);
    let events = c.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRetired))
            .count(),
        1,
        "replacing both keys with a window open emits exactly one retirement"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyReinstated))
            .count(),
        0,
        "replacing both keys with a window open emits no reinstatement"
    );
}

/// Rework 4, #1. The pin witness is bypassed by a caller-supplied expired
/// deadline — fixed: both expiry branches gate the release on the pin's
/// own sealed deadline, and the reservation returns on the store witness
/// alone. A forged expired same-id
/// record sealed under the old key releases nothing: the pin stays, the
/// ancestor meter stays reserved, the widened same-id record is refused
/// with "sealed fields differ", and the genuine record still restores
/// exactly once — then the genuine chain launders no further: attenuated
/// and re-exported under the new key, it restores after the retire and
/// calls on a K1-only kernel.
#[cfg(feature = "test-utils")]
#[test]
fn a_forged_expired_restore_cannot_release_the_pin_or_be_laundered() {
    let secret = [0x7c; 32];
    let key_old = [0x9c; 32];
    let key_new = [0x9d; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    a.set_latency(100);
    let owner = admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = a.mint_bound(&owner, pa, 0, root_attrs).expect("root");
    assert_eq!(a.remaining_calls(&root).expect("remaining"), 10);
    let mut child_attrs = CapAttrs::new(&["echo"])
        .with_budget(Budget::calls(4))
        .with_ttl_ms(30_000);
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
    a.rotate_record_seal_key(key_new).expect("rotate");
    // The virtual clock is 0 until a dispatch: one round trip puts it at
    // 100, past the forged deadline of 1 but far short of the pin's own
    // deadline (30_000), so only the presented deadline claims expiry.
    advance_clock_once(&a, pa);
    assert_eq!(a.now_ms(), 100, "setup: the clock must read 100");
    let mut store = MemoryRecordStore::new();
    // Step 1: the forged expired copy, sealed under the old key. In the
    // pre-fix code this released the pin AND the reservation (the store
    // witnesses "never restored") and returned rpc/persistence.
    let mut forged_expired = record.clone();
    forged_expired.expires_at = Some(1);
    forged_expired.bound_to = Some(owner.fingerprint());
    forged_expired.seal_with(&key_old);
    assert!(
        forged_expired.seal_is_valid(&key_old),
        "the forged expired record seals under the old key"
    );
    let refused = a.restore_capability_with(&forged_expired, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the forged expired restore must be refused"
    );
    let error = refused.expect_err("the forged expired restore must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert_eq!(
        a.export_pin_count(),
        1,
        "the forged expired record must not release the pin"
    );
    assert_eq!(
        a.restorable_export_pin_count(),
        1,
        "the pin stays restorable after the forged expired attempt"
    );
    assert_eq!(
        a.remaining_calls(&root).expect("remaining"),
        6,
        "the forged expired record must not return the reservation"
    );
    // Step 2: the widened same-id record — future deadline, inflated
    // budget, empty ancestor list — sealed under the old key. With the
    // pin still held, the witness refuses it.
    let mut widened = record.clone();
    widened.budget.max_calls += 1;
    widened.budget.max_bytes += 1;
    widened.ancestor_record_ids = Vec::new();
    widened.bound_to = Some(owner.fingerprint());
    widened.seal_with(&key_old);
    let refused = a.restore_capability_with(&widened, &owner, &mut store);
    assert!(refused.is_err(), "the widened restore must be refused");
    let error = refused.expect_err("the widened restore must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("sealed fields differ"),
        "the widened restore is refused by the pin witness: {error}"
    );
    assert_eq!(
        a.export_pin_count(),
        1,
        "the widened record releases no pin"
    );
    assert_eq!(
        a.remaining_calls(&root).expect("remaining"),
        6,
        "the widened record returns no reservation"
    );
    // Step 3: the genuine record still restores exactly once.
    let restored = a
        .restore_capability_with(&record, &owner, &mut store)
        .expect("the genuine record restores after the forgeries");
    assert!(call_ok(&a, &restored, b"durable-owner"));
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(refused.is_err(), "the genuine record restores exactly once");
    assert_eq!(
        refused
            .expect_err("the genuine record restores exactly once")
            .code(),
        "rpc/persistence"
    );
    // Step 4: the laundering tail — the genuine chain, attenuated and
    // re-exported under the new key, restores after the retire and calls
    // on a K1-only kernel. The forgeries above never minted a
    // current-key child, so there is nothing to launder.
    // The restored grant holds 4 calls and a ~30 s lease: the child must
    // narrow both, or the attenuation refuses the widening.
    let mut child2_attrs = CapAttrs::new(&["echo"])
        .with_budget(Budget::calls(2))
        .with_ttl_ms(1000);
    child2_attrs.persistence = CapPersistence::Durable;
    let child2 = a
        .attenuate(&restored, child2_attrs)
        .expect("attenuate a child");
    let child_record = a.export_capability(&child2).expect("export the child");
    a.retire_previous_record_seal_key();
    let (g, _pg) = keyed_agent(secret, key_new);
    let restored_child = g
        .restore_capability_in_process_only(&child_record, &owner)
        .expect("the current-key child restores after the retire");
    assert!(call_ok(&g, &restored_child, b"durable-owner"));
}

/// Rework 5, #3. A forged payload for a genuinely expired pin does not
/// strand the reservation: the pin releases — its own deadline passed —
/// and the reservation returns on the store's "never restored" witness
/// alone, because the presented payload can no longer restore and the
/// witness is keyed by record id, not by payload. The genuine expired
/// record, presented after the forgery, finds the pin already gone and
/// the reservation already returned. The control (the genuine expired
/// record, same setup, no forgery first) returns pin AND reservation too,
/// so the forgery changes nothing.
#[cfg(feature = "test-utils")]
#[test]
fn a_forged_expired_payload_does_not_strand_the_reservation() {
    let secret = [0x7c; 32];
    let key_old = [0x9c; 32];
    // Forged case: the payload differs from the pin's, so the reservation
    // stays even though the pin itself is genuinely expired.
    let (a, pa) = keyed_agent(secret, key_old);
    a.set_latency(100);
    let owner = admitted(b"durable-owner");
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
    advance_clock_once(&a, pa);
    assert_eq!(a.now_ms(), 100, "setup: the clock must read 100");
    assert_eq!(
        a.restorable_export_pin_count(),
        0,
        "setup: the pin is genuinely expired"
    );
    let mut forged = record.clone();
    forged.budget.max_calls += 1;
    forged.bound_to = Some(owner.fingerprint());
    forged.seal_with(&key_old);
    let mut store = MemoryRecordStore::new();
    let refused = a.restore_capability_with(&forged, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the forged expired restore must be refused"
    );
    assert_eq!(
        refused
            .expect_err("the forged expired restore must be refused")
            .code(),
        "rpc/persistence"
    );
    assert_eq!(
        a.export_pin_count(),
        0,
        "the genuinely expired pin is released"
    );
    assert_eq!(
        a.remaining_calls(&root).expect("remaining"),
        10,
        "the forged payload must not strand the reservation: the store witness returns it"
    );
    // The genuine expired record, presented after the forgery, finds the
    // pin already gone and the reservation already returned.
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the genuine expired restore must still be refused"
    );
    assert_eq!(
        refused
            .expect_err("the genuine expired restore must still be refused")
            .code(),
        "rpc/persistence"
    );
    assert_eq!(
        a.export_pin_count(),
        0,
        "the pin stays released after the genuine attempt"
    );
    assert_eq!(
        a.remaining_calls(&root).expect("remaining"),
        10,
        "the genuine attempt after the forgery leaves the reservation returned"
    );
    // Control: the genuine expired record, same setup, returns pin AND
    // reservation — only the payload differs from the forged case.
    let (b, pb) = keyed_agent(secret, key_old);
    b.set_latency(100);
    let root_b = b
        .mint_bound(&owner, pb, 0, {
            let mut attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
            attrs.persistence = CapPersistence::Durable;
            attrs
        })
        .expect("root");
    let child_b = b
        .attenuate(&root_b, {
            let mut attrs = CapAttrs::new(&["echo"])
                .with_budget(Budget::calls(4))
                .with_ttl_ms(100);
            attrs.persistence = CapPersistence::Durable;
            attrs
        })
        .expect("child");
    let record_b = b.export_capability(&child_b).expect("export");
    drop(child_b);
    b.run();
    advance_clock_once(&b, pb);
    let mut store_b = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&record_b, &owner, &mut store_b);
    assert!(
        refused.is_err(),
        "the genuine expired restore must be refused"
    );
    assert_eq!(
        refused
            .expect_err("the genuine expired restore must be refused")
            .code(),
        "rpc/persistence"
    );
    assert_eq!(
        b.export_pin_count(),
        0,
        "the genuine expired pin is released"
    );
    assert_eq!(
        b.remaining_calls(&root_b).expect("remaining"),
        10,
        "control: the genuine payload returns the reservation"
    );
}

/// Rework 4, #1 (defence in depth). An id this kernel exported and
/// consumed, never restored here, with no pin left, is no longer
/// outstanding: after a cross-kernel restore and a reap of the pin, a
/// restore on the exporting kernel is refused as "no longer
/// outstanding" — before the store claim, not by the claim failing.
#[cfg(feature = "test-utils")]
#[test]
fn a_consumed_record_with_no_pin_left_is_no_longer_outstanding() {
    let secret = [0x7c; 32];
    let key = [0x9c; 32];
    let (a, pa) = keyed_agent(secret, key);
    let (b, _pb) = keyed_agent(secret, key);
    let owner = admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, durable_attrs())
        .expect("durable cap");
    let record = a.export_capability(&cap).expect("export");
    drop(cap);
    a.run();
    let mut store = MemoryRecordStore::new();
    let restored = b
        .restore_capability_with(&record, &owner, &mut store)
        .expect("restore on B");
    assert!(call_ok(&b, &restored, b"durable-owner"));
    assert_eq!(
        a.release_restored_pins(&mut store),
        1,
        "A reaps the restored pin"
    );
    assert_eq!(a.export_pin_count(), 0, "A holds no pin afterwards");
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(refused.is_err(), "the reaped record must not restore on A");
    let error = refused.expect_err("the reaped record must not restore on A");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("no longer outstanding"),
        "the refusal names the spent id: {error}"
    );
}

/// Rework 4, #2. Rotating to the current key's bytes replaces nothing:
/// no `RecordSealKeyRotated`, no window, and closing it afterwards
/// emits no `RecordSealKeyRetired` — nor does setting the same bytes.
/// A real rotation still emits exactly one rotation event.
#[cfg(feature = "test-utils")]
#[test]
fn rotating_to_the_current_key_emits_no_transition_events() {
    let secret = [0x84; 32];
    let key = [0xa8; 32];
    let (a, _pa) = keyed_agent(secret, key);
    a.rotate_record_seal_key(key)
        .expect("rotating to the current bytes is a no-op");
    assert!(
        !a.has_previous_record_seal_key(),
        "rotating to the current bytes opens no window"
    );
    assert_eq!(
        a.events()
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRotated))
            .count(),
        0,
        "rotating to the current bytes emits no rotation event"
    );
    a.retire_previous_record_seal_key();
    assert!(
        !a.has_previous_record_seal_key(),
        "the retire leaves no window"
    );
    assert_eq!(
        a.events()
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRetired))
            .count(),
        0,
        "retiring an identical-bytes window emits no retirement"
    );
    a.set_record_seal_key(key);
    let events = a.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRetired))
            .count(),
        0,
        "setting the current bytes emits no retirement"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyReinstated))
            .count(),
        0,
        "setting the current bytes emits no reinstatement"
    );
    // Control: a real rotation still emits exactly one rotation event,
    // and the window is genuinely open.
    let key_new = [0xa9; 32];
    a.rotate_record_seal_key(key_new)
        .expect("a real rotation opens the window");
    assert!(
        a.has_previous_record_seal_key(),
        "the real rotation opens a window"
    );
    assert_eq!(
        a.events()
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRotated))
            .count(),
        1,
        "a real rotation emits exactly one rotation event"
    );
}

/// Rework 4, #3. A query must not panic on a shared borrow: holding a
/// read borrow on the public `Agent::cell()` and asking the restorable
/// count still returns the count — the clock refresh is skipped while
/// the cell is busy.
#[cfg(feature = "test-utils")]
#[test]
fn the_restorable_count_does_not_panic_on_a_shared_borrow() {
    let secret = [0x85; 32];
    let key = [0xab; 32];
    let (a, pa) = keyed_agent(secret, key);
    let _record = export_one(&a, pa);
    let borrow = a.cell().borrow();
    let count = a.restorable_export_pin_count();
    assert_eq!(
        count, 1,
        "the count returns under a shared borrow (refresh skipped)"
    );
    drop(borrow);
    assert_eq!(
        a.restorable_export_pin_count(),
        1,
        "the count is still 1 after the borrow is released"
    );
}

/// Rework 4, #4 (option b). The drop's silent set is only the genuinely
/// dead pins: dropping an exported handle with durable capabilities
/// disabled, or with a bounded pin in the other clock domain, still
/// reports `cap.record-orphaned` — the pin is kept and the record
/// becomes restorable again — while a dead pin reports neither event
/// (pinned by the rework-3 tests).
#[cfg(feature = "test-utils")]
#[test]
fn a_live_pin_drops_orphaned_when_durable_is_disabled_or_the_domain_differs() {
    // (a) Durable capabilities disabled: the count is 0, but the drop
    // still reports the orphan — the pin is kept.
    let secret = [0x86; 32];
    let key = [0xac; 32];
    let (a, pa) = keyed_agent(secret, key);
    let owner = admitted(b"durable-owner");
    let cap = a
        .mint_bound(&owner, pa, 0, durable_attrs())
        .expect("durable cap");
    let _record = a.export_capability(&cap).expect("export");
    let id = cap.id();
    a.set_durable_capabilities(false);
    assert_eq!(
        a.restorable_export_pin_count(),
        0,
        "setup: the count is zero while durable is disabled"
    );
    drop(cap);
    a.run();
    let events = a.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::CapRecordOrphaned(found) if *found == id))
            .count(),
        1,
        "a durable-disabled drop still reports cap.record-orphaned"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::CapRecordStranded(found) if *found == id))
            .count(),
        0,
        "a durable-disabled drop reports no stranding"
    );
    // (b) Bounded pin in the other clock domain: the count is 0, but the
    // drop still reports the orphan — a switch back restores it.
    let (b, pb) = keyed_agent(secret, key);
    let cap_b = b
        .mint_bound(&owner, pb, 0, durable_ttl_attrs(30_000))
        .expect("durable cap with a 30 s lease");
    let _record_b = b.export_capability(&cap_b).expect("export");
    let id_b = cap_b.id();
    b.use_wall_clock(true);
    assert_eq!(
        b.restorable_export_pin_count(),
        0,
        "setup: the count is zero in the other clock domain"
    );
    drop(cap_b);
    b.run();
    let events_b = b.events();
    assert_eq!(
        events_b
            .iter()
            .filter(|event| matches!(event, Event::CapRecordOrphaned(found) if *found == id_b))
            .count(),
        1,
        "an other-domain drop still reports cap.record-orphaned"
    );
    assert_eq!(
        events_b
            .iter()
            .filter(|event| matches!(event, Event::CapRecordStranded(found) if *found == id_b))
            .count(),
        0,
        "an other-domain drop reports no stranding"
    );
}

/// Rework 4, #5. The spec and the ADR state precisely what the pin
/// witness covers: a pinned id whose payload differs and whose pin is
/// still held — the forged payload IS one signed by the previous key —
/// and the expiry branches consult the pin's own sealed deadline. The
/// vacuous "assuming the previous key is uncompromised" claim must not
/// come back: under that assumption the witness guards nothing.
///
/// Rework 5, #6. The caveat covers a kernel that never exported the
/// record, the orphan event says "outstanding" rather than promising
/// restorability unconditionally, and the ADR states the reservation
/// rule once for both the reaper path and the lazy payload path — the
/// store witness alone — plus the tombstone releasing every descendant
/// pin.
///
/// Rework 12, #5/#6. The two restore entry points are both named
/// (`SECURITY.md` no longer calls `restore_capability_with` the only
/// path), and `wire.md` + ADR-0010 name the lineage-depth case of
/// `rpc/attenuation-escalation`.
///
/// Rework 13, #5/#6. `wire.md` + ADR-0010 name the mint-side size ceiling
/// as `rpc/invalid-argument` (not `rpc/persistence`); the exportability
/// claim is qualified, not universal; and the Durable-capabilities row in
/// `security.md` cites the `r2_persist_05` tests.
#[cfg(feature = "test-utils")]
#[test]
fn the_spec_and_adr_state_precisely_what_the_pin_witness_covers() {
    let security = std::fs::read_to_string("docs/spec/security.md")
        .expect("docs/spec/security.md is readable from the crate root");
    let adr = std::fs::read_to_string("docs/adr/0010-durable-capabilities.md")
        .expect("docs/adr/0010-durable-capabilities.md is readable from the crate root");
    let observability = std::fs::read_to_string("docs/spec/observability.md")
        .expect("docs/spec/observability.md is readable from the crate root");
    // Rework 12, #5/#6: the two restore entry points and the depth case
    // are pinned in the same place as the witness sentences.
    let security_root = std::fs::read_to_string("SECURITY.md")
        .expect("SECURITY.md is readable from the crate root");
    let wire = std::fs::read_to_string("docs/spec/wire.md")
        .expect("docs/spec/wire.md is readable from the crate root");
    for (name, text) in [
        ("security.md", security.as_str()),
        ("ADR-0010", adr.as_str()),
        ("observability.md", observability.as_str()),
    ] {
        assert!(
            !text.contains("assuming the previous key is uncompromised"),
            "{name} must not retreat to the vacuous previous-key assumption"
        );
    }
    assert!(
        security.contains("the pin's own sealed deadline"),
        "security.md must name the pin-deadline gate"
    );
    assert!(
        adr.contains("the pin's own sealed deadline"),
        "ADR-0010 must name the pin-deadline gate"
    );
    assert!(
        security.contains(
            "the forged payload the witness exists for IS one signed by the previous key"
        ),
        "security.md must state that the witness distrusts the previous key's payload"
    );
    assert!(
        adr.contains("The forged payload the witness exists for IS one signed by the previous key"),
        "ADR-0010 must state that the witness distrusts the previous key's payload"
    );
    assert!(
        security.contains("or on a kernel that never exported it"),
        "security.md must carry the non-exporting-kernel caveat on the fresh-id forgery"
    );
    assert!(
        observability.contains("the record is still outstanding — its pin is kept, so the record becomes restorable again when the key that sealed it is accepted"),
        "observability.md must say outstanding with its pin kept, not unconditionally restorable"
    );
    assert!(
        observability.contains("tombstoned (by a revoke, a kill switch, a tombstone of a sealed ancestor, or a rotation away from the bound peer)"),
        "observability.md must name the ancestor tombstone in the orphaned reach"
    );
    assert!(
        !observability.contains("restorable while the key that sealed it is accepted, durable capabilities are enabled, and its deadline is in this kernel's clock domain"),
        "observability.md must not present durable-enabled and same-domain as conditions of the orphan report"
    );
    assert!(
        adr.contains("The reaper agrees with the lazy path"),
        "ADR-0010 must state the reaper and lazy reservation paths agree"
    );
    assert!(
        adr.contains("The reservation returns on the store witness alone"),
        "ADR-0010 must state the reservation returns on the store witness alone"
    );
    assert!(
        adr.contains("The witness is keyed by record id, not by payload"),
        "ADR-0010 must state the witness is keyed by record id, not by payload"
    );
    assert!(
        adr.contains("A tombstone releases the pin and every descendant pin"),
        "ADR-0010 must state a tombstone releases every descendant pin"
    );
    assert!(
        adr.contains("plus one per orphaned export pin it reaches and their descendant pins"),
        "ADR-0010 must state a revocation adds one tombstone per orphaned pin it reaches"
    );
    assert!(
        adr.contains("an orphaned pin it reaches has no live term to leave"),
        "ADR-0010 must state an orphaned pin has no live term to leave"
    );
    assert!(
        adr.contains("plus the live durable capabilities and the outstanding export pins a revocation may add"),
        "ADR-0010 must state the true ceiling bound"
    );
    assert!(
        adr.contains("it previews every tombstone the call would add"),
        "ADR-0010 must state tombstone_record previews the call"
    );
    let kernel = std::fs::read_to_string("src/kernel.rs")
        .expect("src/kernel.rs is readable from the crate root");
    assert!(
        kernel.contains("A replay tombstone records here, and so does a peer rotation"),
        "kernel.rs must say a peer rotation records in ancestor_tombstoned_pins too"
    );
    assert!(
        !kernel.contains("Only a replay tombstone records here"),
        "kernel.rs must not claim only a replay tombstone records"
    );
    assert!(
        security.contains("restore_capability_in_process_only"),
        "security.md must name the single-process-only restore path beside restore_capability_with"
    );
    assert!(
        security_root.contains("restore_capability_in_process_only"),
        "SECURITY.md must name the single-process-only restore path beside restore_capability_with"
    );
    assert!(
        !security_root.contains("is the only path that turns a record into authority"),
        "SECURITY.md must not claim restore_capability_with is the only path that turns a record into authority"
    );
    assert!(
        wire.contains("or would push the sealed ancestor chain past"),
        "wire.md must name the lineage-depth case of rpc/attenuation-escalation"
    );
    assert!(
        adr.contains("would push the sealed ancestor chain past"),
        "ADR-0010 must name the lineage-depth case of rpc/attenuation-escalation"
    );
    // Rework 13, #5: the mint-side size ceiling is `rpc/invalid-argument`,
    // not `rpc/persistence` — and both the wire table and ADR-0010 say so.
    assert!(
        wire.contains("whose sealed record would exceed"),
        "wire.md must name the mint-side size ceiling in the rpc/invalid-argument row"
    );
    assert!(
        adr.contains("The mint-side size ceiling is the one record-shape refusal that stays `rpc/invalid-argument`"),
        "ADR-0010 must state the mint-side size ceiling stays rpc/invalid-argument"
    );
    // Rework 13, #6 / rework 14, #1: the exportability claim is the
    // restated one -- the size bound no longer makes a grant unexportable
    // on its own, and the export's own refusals still apply -- never a
    // universal promise, and the Durable-capabilities row cites the
    // r2_persist_05 tests.
    assert!(
        adr.contains(
            "the mint/attenuate size bound no longer makes a grant unexportable on its own"
        ),
        "ADR-0010 must state the restated exportability claim"
    );
    assert!(
        !adr.contains("so every durable grant is exportable"),
        "ADR-0010 must not claim every durable grant is exportable without qualification"
    );
    assert!(
        kernel.contains(
            "the mint/attenuate size bound no longer makes a grant unexportable on its own"
        ),
        "kernel.rs must state the restated exportability claim"
    );
    // Rework 14, #1: the ADR must not claim universal exportability for
    // every live grant -- the export's own refusals still apply.
    assert!(
        !adr.contains("every live durable grant is exportable")
            && !adr.contains("every live grant is exportable"),
        "ADR-0010 must not claim universal exportability for every live grant"
    );
    assert!(
        security.contains("tests/persistence_r2_persist_05_tests.rs"),
        "security.md must cite the r2_persist_05 tests in the Durable-capabilities row"
    );
}

/// A store that runs a hook inside `claim` (rework 5, #4): the claim is
/// the restore's store callout, and the hook may advance the clock,
/// tombstone the record, or restore it first — the restore must
/// re-validate after the callout instead of trusting the pre-callout
/// checks. Delegates every other method to an in-memory store.
/// The claim hook: what a [`HookedStore`] runs inside `claim`, given the
/// record id being claimed.
#[cfg(feature = "test-utils")]
type ClaimHook<'a> = Box<dyn FnMut(&[u8; 32]) + 'a>;

#[cfg(feature = "test-utils")]
struct HookedStore<'a> {
    inner: MemoryRecordStore,
    hook: ClaimHook<'a>,
}

#[cfg(feature = "test-utils")]
impl RecordStore for HookedStore<'_> {
    fn is_restored(&self, record_id: &[u8; 32]) -> bool {
        self.inner.is_restored(record_id)
    }

    fn is_restored_for_reap(&self, record_id: &[u8; 32]) -> bool {
        self.inner.is_restored_for_reap(record_id)
    }

    fn mark_restored(&mut self, record_id: &[u8; 32]) -> active_rpc::Result<()> {
        self.inner.mark_restored(record_id)
    }

    fn claim(&mut self, record_id: &[u8; 32]) -> active_rpc::Result<()> {
        (self.hook)(record_id);
        self.inner.claim(record_id)
    }
}

/// A provider that revokes a held capability when the kernel asks for its
/// module identity (rework 5, #4 (d)): the export's provider callout must
/// not let the revocation slip through. The trait doc says a provider
/// must not call back into the agent; this one deliberately does, to
/// prove the kernel re-validates after the callout — the kernel checks
/// the provider out before asking, so the callback cannot panic on a
/// re-entrant borrow (see `Agent::module_identity`).
#[cfg(feature = "test-utils")]
struct RevokingProvider {
    agent: Agent,
    target: Rc<RefCell<Option<CapHandle>>>,
}

#[cfg(feature = "test-utils")]
impl Provider for RevokingProvider {
    fn name(&self) -> &'static str {
        "revoking"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        if let Some(target) = self.target.borrow().as_ref() {
            let _ = self.agent.revoke(target);
        }
        Ok(ModuleIdentity::NotAModuleProvider)
    }
}

/// A provider whose module content hash the test can swap (rework 6, #4):
/// the export seals the hash the provider reports at export time, and the
/// store hook swaps it inside `claim` — the restore must re-verify the
/// hash after the store callout instead of trusting the pre-callout
/// check. The trait doc says a provider must not call back into the
/// agent; this one deliberately does not — the swap is shared state the
/// hook mutates, and the provider only reads it.
#[cfg(feature = "test-utils")]
struct SwappableModuleProvider {
    current: Rc<RefCell<[u8; 32]>>,
}

#[cfg(feature = "test-utils")]
impl Provider for SwappableModuleProvider {
    fn name(&self) -> &'static str {
        "swappable"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        Ok(ModuleIdentity::Hash(*self.current.borrow()))
    }
}

/// A module provider with no module at any object (rework 14, #1): the
/// export must refuse a durable grant over it with `rpc/persistence` --
/// the size bound is not what makes the grant unexportable; the export's
/// own refusal is. The mint still succeeds: minting never asks the
/// provider for its module identity, only the export does.
#[cfg(feature = "test-utils")]
struct NoModuleProvider;

#[cfg(feature = "test-utils")]
impl Provider for NoModuleProvider {
    fn name(&self) -> &'static str {
        "no-module"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        Ok(ModuleIdentity::NoSuchObject)
    }
}

/// A provider that rotates the seal key when the kernel asks for its
/// module identity (rework 6, #6): the export's provider callout must
/// not let the rotation slip through — the export must re-read the key
/// after the callout instead of sealing under the pre-callout key.
/// Same shape as `RevokingProvider`: the trait doc says a provider must
/// not call back into the agent; this one deliberately does, to prove
/// the kernel re-validates after the callout.
#[cfg(feature = "test-utils")]
struct RotatingProvider {
    agent: Agent,
    new_key: [u8; 32],
}

#[cfg(feature = "test-utils")]
impl Provider for RotatingProvider {
    fn name(&self) -> &'static str {
        "rotating"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        let _ = self.agent.rotate_record_seal_key(self.new_key);
        Ok(ModuleIdentity::NotAModuleProvider)
    }
}

/// A provider that flips the clock domain the first time the kernel asks
/// for its module identity after the test arms it (rework 6, #1/#4): the
/// arm is set by the store hook inside `claim`, so the flip lands in the
/// content-hash re-verification callout — after the post-claim checks ran
/// — and only a domain check placed after that callout can catch it. The
/// hash it reports never changes, so the content check itself passes and
/// only the domain check can refuse. Same shape as `RotatingProvider`:
/// the trait doc says a provider must not call back into the agent; this
/// one deliberately does, to prove the kernel re-validates after the
/// callout.
#[cfg(feature = "test-utils")]
struct ArmedFlippingProvider {
    agent: Agent,
    armed: Rc<RefCell<bool>>,
    hash: [u8; 32],
}

#[cfg(feature = "test-utils")]
impl Provider for ArmedFlippingProvider {
    fn name(&self) -> &'static str {
        "armed-flipping"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        if *self.armed.borrow() {
            self.agent.use_wall_clock(false);
        }
        Ok(ModuleIdentity::Hash(self.hash))
    }
}

/// A provider that rotates the seal key the first time the kernel asks
/// for its module identity after the test arms it (rework 6, #2/#4): the
/// arm is set by the store hook inside `claim`, so the rotation lands in
/// the content-hash re-verification callout — after the post-claim checks
/// ran — and only a key re-read placed after that callout can catch it.
/// The hash it reports never changes, so the content check itself passes
/// and only the key check can refuse.
#[cfg(feature = "test-utils")]
struct ArmedRotatingProvider {
    agent: Agent,
    armed: Rc<RefCell<bool>>,
    new_key: [u8; 32],
    hash: [u8; 32],
}

#[cfg(feature = "test-utils")]
impl Provider for ArmedRotatingProvider {
    fn name(&self) -> &'static str {
        "armed-rotating"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        if *self.armed.borrow() {
            let _ = self.agent.rotate_record_seal_key(self.new_key);
        }
        Ok(ModuleIdentity::Hash(self.hash))
    }
}

/// A provider that rebinds a held capability when the kernel asks for its
/// module identity (rework 7, F1): the export's provider callout must not
/// let the rebind slip through — the export must re-check the peer
/// binding after the callout instead of sealing the pre-callout clone.
/// Same shape as `RevokingProvider`: the trait doc says a provider must
/// not call back into the agent; this one deliberately does, to prove
/// the kernel re-validates after the callout.
#[cfg(feature = "test-utils")]
struct RebindingProvider {
    agent: Agent,
    target: Rc<RefCell<Option<CapHandle>>>,
}

#[cfg(feature = "test-utils")]
impl Provider for RebindingProvider {
    fn name(&self) -> &'static str {
        "rebinding"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        if let Some(target) = self.target.borrow().as_ref() {
            let _ = self.agent.reintroduce_to(
                target,
                &peer(b"durable-owner"),
                &admitted(b"durable-successor"),
            );
        }
        Ok(ModuleIdentity::NotAModuleProvider)
    }
}

/// A provider that disables durable capabilities the first time the
/// kernel asks for its module identity (rework 7, F2): the export's
/// provider callout must not let the policy change slip through — the
/// export must re-check the durable policy after the callout, mirroring
/// the restore. Same shape as `RevokingProvider`.
#[cfg(feature = "test-utils")]
struct DisablingProvider {
    agent: Agent,
    done: Rc<RefCell<bool>>,
}

#[cfg(feature = "test-utils")]
impl Provider for DisablingProvider {
    fn name(&self) -> &'static str {
        "disabling"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        if !*self.done.borrow() {
            *self.done.borrow_mut() = true;
            self.agent.set_durable_capabilities(false);
        }
        Ok(ModuleIdentity::NotAModuleProvider)
    }
}

/// A provider that dispatches the first time the kernel asks for its
/// module identity after the test arms it (rework 7, F3 expiry): the
/// arm is set by the store hook inside `claim`, so the dispatches land
/// in the content-hash re-verification callout — after the post-claim
/// checks ran — and only a final expiry check placed after that callout
/// can catch them. The hash it reports never changes, so the content
/// check itself passes. Same shape as `ArmedFlippingProvider`.
#[cfg(feature = "test-utils")]
struct ArmedDispatchingProvider {
    agent: Agent,
    armed: Rc<RefCell<bool>>,
    clock_provider: ProviderId,
    hash: [u8; 32],
}

#[cfg(feature = "test-utils")]
impl Provider for ArmedDispatchingProvider {
    fn name(&self) -> &'static str {
        "armed-dispatching"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        if *self.armed.borrow() {
            // Two dispatches at the test latency of 30 ms move the virtual
            // clock 60 ms: past the 50 ms deadline the record seals.
            advance_clock_once(&self.agent, self.clock_provider);
            advance_clock_once(&self.agent, self.clock_provider);
        }
        Ok(ModuleIdentity::Hash(self.hash))
    }
}

/// A provider that tombstones a held record id the first time the
/// kernel asks for its module identity after the test arms it (rework 7,
/// F3 tombstone): the arm is set by the store hook inside `claim`, so the
/// tombstone lands in the content-hash re-verification callout — after
/// the post-claim checks ran — and only a final tombstone check placed
/// after that callout can catch it. The hash it reports never changes, so
/// the content check itself passes. Same shape as
/// `ArmedRotatingProvider`. The id is tombstoned directly, rather than by
/// revoking a live handle: revoking a live exporter is already caught by
/// `mint_restored`'s live-ancestor check (R-12 round 8, F7), so it cannot
/// isolate the final check — the dropped exporter's id is the case only
/// the final check sees.
#[cfg(feature = "test-utils")]
struct ArmedTombstoningProvider {
    agent: Agent,
    armed: Rc<RefCell<bool>>,
    record_id: Rc<RefCell<Option<[u8; 32]>>>,
    hash: [u8; 32],
}

#[cfg(feature = "test-utils")]
impl Provider for ArmedTombstoningProvider {
    fn name(&self) -> &'static str {
        "armed-tombstoning"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        if *self.armed.borrow() {
            if let Some(id) = *self.record_id.borrow() {
                let _ = self.agent.tombstone_record(id);
            }
        }
        Ok(ModuleIdentity::Hash(self.hash))
    }
}

/// Rework 5, #4 (a). A clock-advancing store cannot extend the restored
/// deadline: the absolute deadline is fixed before the store callout, so
/// a claim that moves the clock to 30 leaves the grant expiring at 50,
/// and a call at 60 is refused.
#[cfg(feature = "test-utils")]
#[test]
fn a_clock_advancing_store_cannot_extend_the_deadline() {
    let secret = [0x88; 32];
    let key_old = [0xaf; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    a.set_latency(30);
    let owner = admitted(b"durable-owner");
    let record = {
        let cap = a
            .mint_bound(&owner, pa, 0, durable_ttl_attrs(50))
            .expect("durable cap with a 50 ms lease");
        a.export_capability(&cap).expect("export")
    };
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| advance_clock_once(&a, pa)),
    };
    let restored = a
        .restore_capability_with(&record, &owner, &mut store)
        .expect("the record restores");
    assert_eq!(a.now_ms(), 30, "setup: the claim advanced the clock to 30");
    a.set_latency(10);
    advance_clock_once(&a, pa);
    advance_clock_once(&a, pa);
    assert_eq!(a.now_ms(), 50, "setup: the clock reads 50");
    assert!(
        !call_ok(&a, &restored, b"durable-owner"),
        "a call at 60 must be refused: the sealed deadline is 50, not 80"
    );
}

/// Rework 5, #4 (b). A store that tombstones the record during `claim`
/// mints nothing: the restore re-validates after the store callout and
/// refuses with rpc/revoked, with no grant recorded.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_tombstones_during_claim_mints_nothing() {
    let secret = [0x89; 32];
    let key_old = [0xb0; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let record = export_one(&a, pa);
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|id| {
            a.tombstone_record(*id).expect("tombstone during claim");
        }),
    };
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(refused.is_err(), "the restore must be refused");
    assert_eq!(
        refused.expect_err("the restore must be refused").code(),
        "rpc/revoked"
    );
    assert_eq!(
        a.restored_record_count(),
        0,
        "the tombstoned restore minted no grant"
    );
}

/// Rework 5, #4 (c). A store that restores the record during `claim`
/// cannot mint a second grant: the outer restore re-validates after the
/// store callout, finds the record already restored, and refuses with
/// rpc/persistence — the inner grant is the only grant, and it calls.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_restores_during_claim_cannot_mint_a_second_grant() {
    let secret = [0x8a; 32];
    let key_old = [0xb1; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let record = export_one(&a, pa);
    let inner: Rc<RefCell<Option<CapHandle>>> = Rc::new(RefCell::new(None));
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| {
            let grant = a
                .restore_capability_in_process_only(&record, &admitted(b"durable-owner"))
                .expect("the inner restore mints the grant");
            *inner.borrow_mut() = Some(grant);
        }),
    };
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(refused.is_err(), "the outer restore must be refused");
    assert_eq!(
        refused
            .expect_err("the outer restore must be refused")
            .code(),
        "rpc/persistence"
    );
    assert_eq!(
        a.restored_record_count(),
        1,
        "exactly one grant was minted: the inner one"
    );
    let grant = inner.borrow().clone().expect("the inner grant was stashed");
    assert!(
        call_ok(&a, &grant, b"durable-owner"),
        "the inner grant calls"
    );
}

/// Rework 5, #4 (d). A provider that revokes the capability during
/// `module_identity` fails the export: the export re-validates after the
/// provider callout instead of trusting the pre-callout checks, and the
/// refusal burns nothing — the root's grant is unchanged.
#[cfg(feature = "test-utils")]
#[test]
fn a_provider_that_revokes_during_module_identity_fails_the_export() {
    let secret = [0x86; 32];
    let key_old = [0xac; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    let target: Rc<RefCell<Option<CapHandle>>> = Rc::new(RefCell::new(None));
    let provider = agent
        .register(Box::new(RevokingProvider {
            agent: agent.clone(),
            target: Rc::clone(&target),
        }))
        .expect("register the revoking provider");
    let owner = admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "setup: the root holds 10 calls"
    );
    let mut child_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(4));
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent.attenuate(&root, child_attrs).expect("child");
    *target.borrow_mut() = Some(child.clone());
    let exported = agent.export_capability(&child);
    assert!(exported.is_err(), "the export must fail after the revoke");
    assert_eq!(
        exported
            .expect_err("the export must fail after the revoke")
            .code(),
        "rpc/revoked"
    );
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "the refused export burns nothing"
    );
}

/// Rework 5, #5. Setting the current key while a window is open is not a
/// no-op: the set always clears the previous key, so the window closes
/// and exactly one `RecordSealKeyRetired` is emitted.
#[cfg(feature = "test-utils")]
#[test]
fn setting_the_current_key_with_a_window_open_closes_the_window_and_emits_retired() {
    let secret = [0x87; 32];
    let key_old = [0xad; 32];
    let key_new = [0xae; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let _record = export_one(&a, pa);
    a.rotate_record_seal_key(key_new).expect("rotate");
    assert!(
        a.has_previous_record_seal_key(),
        "setup: the rotation opens the window"
    );
    a.set_record_seal_key(key_new);
    assert!(
        !a.has_previous_record_seal_key(),
        "setting the current key with a window open closes the window"
    );
    let events = a.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyRetired))
            .count(),
        1,
        "the set emits exactly one retirement"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::RecordSealKeyReinstated))
            .count(),
        0,
        "no reinstatement: the bytes set were the current key's, not the previous key's"
    );
}

/// Rework 5, #7 (receipt path). A re-seal of a record whose sealed
/// ancestor was tombstoned is refused with rpc/revoked — the same code
/// restore returns — even though the tombstone already released the pin:
/// the release is recorded, so the refusal survives the pin being gone.
#[cfg(feature = "test-utils")]
#[test]
fn reseal_refuses_a_stripped_ancestor_with_rpc_revoked_when_the_pin_ancestor_is_tombstoned() {
    let secret = [0x8b; 32];
    let key_old = [0xb2; 32];
    let key_new = [0xb3; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let parent = a
        .mint_bound(&owner, pa, 0, durable_attrs())
        .expect("durable parent");
    let child = a
        .attenuate(&parent, durable_attrs())
        .expect("attenuate a child");
    let child_record = a.export_capability(&child).expect("export the child");
    assert_eq!(
        child_record.ancestor_record_ids.len(),
        1,
        "the child seals exactly one ancestor"
    );
    let ancestor = child_record.ancestor_record_ids[0];
    drop(child);
    drop(parent);
    a.run();
    a.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    a.tombstone_record(ancestor)
        .expect("tombstone the parent record id");
    assert_eq!(
        a.export_pin_count(),
        0,
        "setup: the tombstone released the child's pin"
    );
    let mut stripped = child_record.clone();
    stripped.ancestor_record_ids = Vec::new();
    stripped.seal_with(&key_old);
    assert!(
        stripped.seal_is_valid(&key_old),
        "the stripped record seals under the old key"
    );
    let refused = a.reseal_capability_record(&stripped);
    assert!(
        refused.is_err(),
        "a record whose ancestor list was stripped must not re-seal"
    );
    assert_eq!(
        refused
            .expect_err("a record whose ancestor list was stripped must not re-seal")
            .code(),
        "rpc/revoked"
    );
}

/// Rework 5, #7 (surviving-pin path). When the pin survives — the
/// ancestor was tombstoned by revoking a restored copy, whose doomed loop
/// tombstones the shared record id without releasing descendant pins —
/// the re-seal still refuses with rpc/revoked: the pin's own ancestor
/// list is checked against the tombstones before the digest.
#[cfg(feature = "test-utils")]
#[test]
fn reseal_refuses_a_stripped_ancestor_with_rpc_revoked_when_the_pin_survives() {
    let secret = [0x8c; 32];
    let key_old = [0xb4; 32];
    let key_new = [0xb5; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    // R carries twice C's byte budget: an export reserves the whole
    // remaining byte grant on every meter in the chain, so C's export
    // would leave R with zero bytes and R's own export would fail.
    let mut root_budget = Budget::calls(10);
    root_budget.max_bytes = 128 << 20;
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(root_budget);
    root_attrs.persistence = CapPersistence::Durable;
    let parent = a
        .mint_bound(&owner, pa, 0, root_attrs)
        .expect("durable parent");
    let mut child_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(4));
    child_attrs.persistence = CapPersistence::Durable;
    let child_c = a
        .attenuate(&parent, child_attrs)
        .expect("attenuate C from R");
    let child_record = a.export_capability(&child_c).expect("export C");
    // Export C first: an export reserves the whole remaining grant on
    // every meter in the chain, so exporting R first would spend the
    // grant C needs.
    let record_r = a.export_capability(&parent).expect("export R");
    assert_eq!(
        child_record.ancestor_record_ids.len(),
        1,
        "C seals exactly one ancestor: R's record id"
    );
    // Both handles must drop before R restores: the already-live check
    // counts any non-revoked cap sharing the record id, and C keeps R's
    // record alive through the descendants counter until C itself drops.
    drop(child_c);
    a.run();
    drop(parent);
    a.run();
    let restored_r = a
        .restore_capability_in_process_only(&record_r, &owner)
        .expect("R restores");
    a.rotate_record_seal_key(key_new)
        .expect("the rotation opens the window");
    a.revoke(&restored_r).expect("revoke R'");
    assert_eq!(
        a.export_pin_count(),
        1,
        "setup: revoking R' leaves C's pin in place"
    );
    let mut stripped = child_record.clone();
    stripped.ancestor_record_ids = Vec::new();
    stripped.seal_with(&key_old);
    assert!(
        stripped.seal_is_valid(&key_old),
        "the stripped record seals under the old key"
    );
    let refused = a.reseal_capability_record(&stripped);
    assert!(
        refused.is_err(),
        "a record whose ancestor list was stripped must not re-seal"
    );
    assert_eq!(
        refused
            .expect_err("a record whose ancestor list was stripped must not re-seal")
            .code(),
        "rpc/revoked"
    );
}

/// Rework 6, #1 (wall to virtual). A store that flips the clock domain
/// inside `claim` must make restore refuse: the sealed deadline is a wall
/// instant, and minting after the flip would stamp it in the virtual
/// domain, where the wall lease never elapses the same way.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_flips_the_clock_to_virtual_during_claim_mints_nothing() {
    let secret = [0x90; 32];
    let key_old = [0xc0; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    a.use_wall_clock(true);
    let owner = admitted(b"durable-owner");
    let record = {
        let cap = a
            .mint_bound(&owner, pa, 0, durable_ttl_attrs(50))
            .expect("durable cap with a 50 ms lease");
        a.export_capability(&cap).expect("export")
    };
    assert!(record.wall_clock, "setup: the record seals a wall deadline");
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| a.use_wall_clock(false)),
    };
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after a domain flip"
    );
    assert_eq!(
        refused
            .expect_err("the restore must be refused after a domain flip")
            .code(),
        "rpc/persistence"
    );
    assert_eq!(
        a.restored_record_count(),
        0,
        "the flipped restore minted no grant"
    );
}

/// Rework 6, #1 (virtual to wall). The other direction: a store that
/// flips the clock domain to wall-clock inside `claim` must make restore
/// refuse too — the sealed deadline is a virtual instant, and minting
/// after the flip would stamp it in the wall domain, where it is already
/// long past.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_flips_the_clock_to_wall_during_claim_mints_nothing() {
    let secret = [0x91; 32];
    let key_old = [0xc1; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let record = {
        let cap = a
            .mint_bound(&owner, pa, 0, durable_ttl_attrs(50))
            .expect("durable cap with a 50 ms lease");
        a.export_capability(&cap).expect("export")
    };
    assert!(
        !record.wall_clock,
        "setup: the record seals a virtual deadline"
    );
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| a.use_wall_clock(true)),
    };
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after a domain flip"
    );
    assert_eq!(
        refused
            .expect_err("the restore must be refused after a domain flip")
            .code(),
        "rpc/persistence"
    );
    assert_eq!(
        a.restored_record_count(),
        0,
        "the flipped restore minted no grant"
    );
}

/// Rework 6, #1/#4 (reorder). A provider that flips the clock domain
/// inside the content-hash re-verification callout must make restore
/// refuse: the re-verification is itself a provider callout, so the
/// domain check must sit after it — a check placed before it would mint
/// in the wrong domain. The store hook arms the flip inside `claim`,
/// after the pre-callout module check already ran, so the flip lands
/// exactly in the re-verification callout; the hash never changes, so
/// the content check passes and only the domain check can refuse.
#[cfg(feature = "test-utils")]
#[test]
fn a_provider_that_flips_the_clock_during_module_identity_mints_nothing() {
    let secret = [0x9a; 32];
    let key_old = [0xcd; 32];
    let hash = [0x44; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    agent.use_wall_clock(true);
    let armed = Rc::new(RefCell::new(false));
    let provider = agent
        .register(Box::new(ArmedFlippingProvider {
            agent: agent.clone(),
            armed: Rc::clone(&armed),
            hash,
        }))
        .expect("register the flipping provider");
    let owner = admitted(b"durable-owner");
    let record = {
        let cap = agent
            .mint_bound(&owner, provider, 0, durable_ttl_attrs(50))
            .expect("durable cap with a 50 ms lease");
        agent.export_capability(&cap).expect("export")
    };
    assert!(record.wall_clock, "setup: the record seals a wall deadline");
    assert_eq!(
        record.content_hash,
        Some(hash),
        "setup: the record seals the module hash"
    );
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| {
            *armed.borrow_mut() = true;
        }),
    };
    let refused = agent.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after a domain flip in the re-verification callout"
    );
    let error = refused.expect_err(
        "the restore must be refused after a domain flip in the re-verification callout",
    );
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("clock mode differs"),
        "the refusal names the clock-domain mismatch: {error}"
    );
    assert_eq!(
        agent.restored_record_count(),
        0,
        "the flipped restore minted no grant"
    );
}

/// Rework 6, #2 (retire). A store that retires the previous seal key
/// inside `claim` must make restore refuse: the record verified under
/// the retired key, so minting after the retire would mint under trust
/// inputs that no longer hold.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_retires_the_seal_key_during_claim_mints_nothing() {
    let secret = [0x92; 32];
    let key_old = [0xc2; 32];
    let key_new = [0xc3; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let (b, _pb) = rotated_agent(secret, key_old, key_new);
    assert!(
        b.has_previous_record_seal_key(),
        "setup: the rotation opens the window"
    );
    let owner = admitted(b"durable-owner");
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| b.retire_previous_record_seal_key()),
    };
    let refused = b.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after the retire"
    );
    assert_eq!(
        refused
            .expect_err("the restore must be refused after the retire")
            .code(),
        "rpc/persistence"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the retired restore minted no grant"
    );
}

/// Rework 6, #2 (set). A store that sets a new seal key inside `claim`
/// must make restore refuse: the record verified under the replaced key.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_sets_a_new_seal_key_during_claim_mints_nothing() {
    let secret = [0x93; 32];
    let key_old = [0xc4; 32];
    let key_new = [0xc5; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let record = export_one(&a, pa);
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| a.set_record_seal_key(key_new)),
    };
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after the set"
    );
    assert_eq!(
        refused
            .expect_err("the restore must be refused after the set")
            .code(),
        "rpc/persistence"
    );
    assert_eq!(
        a.restored_record_count(),
        0,
        "the re-keyed restore minted no grant"
    );
}

/// Rework 6, #2 (durable policy). A store that disables durable
/// capabilities inside `claim` must make restore refuse: the mint would
/// otherwise run under a policy the operator just turned off.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_disables_durable_capabilities_during_claim_mints_nothing() {
    let secret = [0x94; 32];
    let key_old = [0xc6; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let record = export_one(&a, pa);
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| a.set_durable_capabilities(false)),
    };
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after durable is disabled"
    );
    assert_eq!(
        refused
            .expect_err("the restore must be refused after durable is disabled")
            .code(),
        "rpc/persistence"
    );
    assert_eq!(
        a.restored_record_count(),
        0,
        "the disabled restore minted no grant"
    );
}

/// Rework 6, #2 (rotate, broad reading). A store that rotates the seal
/// key inside `claim` must make restore refuse too: the current key
/// changed under the restore, so the verification no longer matches the
/// key the mint would run under. The review names retire/set; the fix
/// refuses on any current-key change, and the record carries the call
/// for the next review to relax if it disagrees.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_rotates_the_seal_key_during_claim_mints_nothing() {
    let secret = [0x95; 32];
    let key_old = [0xc7; 32];
    let key_new = [0xc8; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let record = export_one(&a, pa);
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| {
            let _ = a.rotate_record_seal_key(key_new);
        }),
    };
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after the rotation"
    );
    assert_eq!(
        refused
            .expect_err("the restore must be refused after the rotation")
            .code(),
        "rpc/persistence"
    );
    assert_eq!(
        a.restored_record_count(),
        0,
        "the rotated restore minted no grant"
    );
}

/// Rework 6, #2/#4 (reorder). A provider that rotates the seal key
/// inside the content-hash re-verification callout must make restore
/// refuse: the re-verification is itself a provider callout, so the key
/// re-read must sit after it — a check placed before it would mint under
/// the replaced key. The store hook arms the rotation inside `claim`,
/// after the pre-callout module check already ran, so the rotation lands
/// exactly in the re-verification callout; the hash never changes, so
/// the content check passes and only the key check can refuse.
#[cfg(feature = "test-utils")]
#[test]
fn a_provider_that_rotates_the_seal_key_during_module_identity_mints_nothing() {
    let secret = [0x9b; 32];
    let key_old = [0xce; 32];
    let key_new = [0xcf; 32];
    let hash = [0x55; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    let armed = Rc::new(RefCell::new(false));
    let provider = agent
        .register(Box::new(ArmedRotatingProvider {
            agent: agent.clone(),
            armed: Rc::clone(&armed),
            new_key: key_new,
            hash,
        }))
        .expect("register the rotating provider");
    let owner = admitted(b"a-durable-owner");
    let record = {
        let cap = agent
            .mint_bound(&owner, provider, 0, durable_attrs())
            .expect("durable cap");
        agent.export_capability(&cap).expect("export")
    };
    assert_eq!(
        record.content_hash,
        Some(hash),
        "setup: the record seals the module hash"
    );
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| {
            *armed.borrow_mut() = true;
        }),
    };
    let refused = agent.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after a rotation in the re-verification callout"
    );
    let error = refused
        .expect_err("the restore must be refused after a rotation in the re-verification callout");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("seal key changed"),
        "the refusal names the seal-key change: {error}"
    );
    assert_eq!(
        agent.restored_record_count(),
        0,
        "the rotated restore minted no grant"
    );
}

/// Rework 6, #3. A durable chain with explicit byte headroom, so the
/// leaf and the mid exports both succeed: the leaf reserves 64 MiB, the
/// mid keeps 32 MiB of its 96 MiB. The alias keeps the eight-element
/// return under clippy's type-complexity ceiling: the agent, the provider,
/// the three handles (kept alive by the caller, so the chain stays live),
/// and the root, mid, and leaf record ids.
#[cfg(feature = "test-utils")]
type CeilingChain = (
    Agent,
    ProviderId,
    CapHandle,
    CapHandle,
    CapHandle,
    [u8; 32],
    [u8; 32],
    [u8; 32],
);

#[cfg(feature = "test-utils")]
fn tombstone_ceiling_chain() -> CeilingChain {
    let secret = [0x96; 32];
    let key_old = [0xc9; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let mut root_budget = Budget::calls(10);
    root_budget.max_bytes = 128 << 20;
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(root_budget);
    root_attrs.persistence = CapPersistence::Durable;
    let root = a
        .mint_bound(&owner, pa, 0, root_attrs)
        .expect("durable root");
    let mut mid_budget = Budget::calls(8);
    mid_budget.max_bytes = 96 << 20;
    let mut mid_attrs = CapAttrs::new(&["echo"]).with_budget(mid_budget);
    mid_attrs.persistence = CapPersistence::Durable;
    let mid = a.attenuate(&root, mid_attrs).expect("durable mid");
    let mut leaf_budget = Budget::calls(4);
    leaf_budget.max_bytes = 64 << 20;
    let mut leaf_attrs = CapAttrs::new(&["echo"]).with_budget(leaf_budget);
    leaf_attrs.persistence = CapPersistence::Durable;
    let leaf = a.attenuate(&mid, leaf_attrs).expect("durable leaf");
    let leaf_record = a.export_capability(&leaf).expect("export the leaf");
    let mid_record = a.export_capability(&mid).expect("export the mid");
    assert_eq!(
        mid_record.ancestor_record_ids.len(),
        1,
        "the mid seals exactly one ancestor: the root"
    );
    let root_id = mid_record.ancestor_record_ids[0];
    (
        a,
        pa,
        root,
        mid,
        leaf,
        root_id,
        mid_record.record_id,
        leaf_record.record_id,
    )
}

/// Rework 6, #3. Tombstoning a chain whose descendant tombstones would
/// pass the ceiling must refuse, fail-closed: the gate charges the
/// descendant tombstones, so a set two short of `MAX_TOMBSTONES` refuses
/// a three-entry tombstone and adds nothing — the chain stays live.
#[cfg(feature = "test-utils")]
#[test]
fn a_tombstone_whose_descendants_would_pass_the_ceiling_is_refused() {
    let (a, _pa, root, _mid, _leaf, root_id, mid_id, leaf_id) = tombstone_ceiling_chain();
    // The fill skips the zero id: [0; 32] is not a record id (rework 8, #5).
    for i in 1..(MAX_TOMBSTONES - 1) {
        let mut id = [0u8; 32];
        id[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        a.tombstone_record(id).expect("fill the tombstone set");
    }
    assert_eq!(
        a.record_tombstone_count(),
        MAX_TOMBSTONES - 2,
        "setup: the set is two short of the ceiling"
    );
    let refused = a.tombstone_record(root_id);
    assert!(
        refused.is_err(),
        "the tombstone must be refused: it would add three entries to a set two short of the ceiling"
    );
    assert_eq!(
        refused.expect_err("the tombstone must be refused").code(),
        "rpc/budget-exceeded"
    );
    assert_eq!(
        a.record_tombstone_count(),
        MAX_TOMBSTONES - 2,
        "the refused tombstone adds nothing"
    );
    assert!(
        !a.record_is_tombstoned(&root_id),
        "the refused tombstone leaves the root untombstoned"
    );
    assert!(
        !a.record_is_tombstoned(&mid_id),
        "the refused tombstone leaves the mid untombstoned"
    );
    assert!(
        !a.record_is_tombstoned(&leaf_id),
        "the refused tombstone leaves the leaf untombstoned"
    );
    assert!(
        call_ok(&a, &root, b"durable-owner"),
        "the refused tombstone leaves the root callable"
    );
}

/// Rework 6, #3 (control). The same chain tombstones cleanly when the
/// ceiling allows it: the root, the mid, and the leaf ids are all
/// tombstoned, and the root no longer calls. This proves the refusal
/// above is the gate, not the setup.
#[cfg(feature = "test-utils")]
#[test]
fn a_tombstone_of_a_live_chain_tombstones_the_descendants_when_the_ceiling_allows() {
    let (a, _pa, root, _mid, _leaf, root_id, mid_id, leaf_id) = tombstone_ceiling_chain();
    a.tombstone_record(root_id)
        .expect("the tombstone fits under the ceiling");
    assert!(
        a.record_is_tombstoned(&root_id),
        "the tombstone reaches the root id"
    );
    assert!(
        a.record_is_tombstoned(&mid_id),
        "the tombstone reaches the mid id"
    );
    assert!(
        a.record_is_tombstoned(&leaf_id),
        "the tombstone reaches the leaf id"
    );
    assert!(
        !call_ok(&a, &root, b"durable-owner"),
        "the tombstoned root no longer calls"
    );
}

/// Rework 6, #4. A store that swaps the module inside `claim` must make
/// restore refuse: the content hash is re-verified after the store
/// callout, so a record can no longer mint authority over a module that
/// was swapped in under it.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_that_swaps_the_module_during_claim_mints_nothing() {
    let secret = [0x97; 32];
    let key_old = [0xca; 32];
    let hash_before = [0x11; 32];
    let hash_after = [0x22; 32];
    let current = Rc::new(RefCell::new(hash_before));
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    let provider = agent
        .register(Box::new(SwappableModuleProvider {
            current: Rc::clone(&current),
        }))
        .expect("register the swappable provider");
    let owner = admitted(b"durable-owner");
    let record = {
        let cap = agent
            .mint_bound(&owner, provider, 0, durable_attrs())
            .expect("durable cap");
        agent.export_capability(&cap).expect("export")
    };
    assert_eq!(
        record.content_hash,
        Some(hash_before),
        "setup: the record seals the module hash at export time"
    );
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| {
            *current.borrow_mut() = hash_after;
        }),
    };
    let refused = agent.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after the module swap"
    );
    let error = refused.expect_err("the restore must be refused after the module swap");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("does not match"),
        "the refusal names the module mismatch: {error}"
    );
    assert_eq!(
        agent.restored_record_count(),
        0,
        "the swapped restore minted no grant"
    );
}

/// Rework 6, #5. A replayed id with only revoked index entries must NOT
/// be treated as a live chain: the tombstone is a replay, so the
/// descendant pin is released with a receipt — the descendant id
/// survives — instead of being tombstoned with the live chain.
///
/// The construction: an ephemeral anchor is the first mint on the agent,
/// so its record id is `CapId::derive_record(secret, 0, None)` — the
/// kernel restarts serials at 0 and the first mint takes serial 0. The
/// descendant record is built by cloning an exported record, naming the
/// anchor id in its ancestor list, giving it a fresh id, and re-sealing
/// it under the test key (a durable child cannot be attenuated from an
/// ephemeral parent, so the anchor's id is never carried by attenuation).
/// Restoring that record on the same kernel starts a new tree with no
/// pin, so the descendant exported under the restored copy has a lineage
/// that never names the anchor — only its sealed ancestor list does.
/// Dropping both handles and revoking the anchor (an ephemeral revoke
/// tombstones nothing) leaves the anchor itself as the only index entry
/// naming its id, and it is revoked.
#[cfg(feature = "test-utils")]
#[test]
fn a_replayed_id_with_only_revoked_entries_is_not_a_live_chain() {
    let secret = [0x98; 32];
    let key = [0xcb; 32];
    let owner = admitted(b"durable-owner");
    let (b, pb) = keyed_agent(secret, key);
    let anchor_id = CapId::derive_record(&secret, 0, None);
    let anchor = b
        .mint(pb, 0, CapAttrs::new(&["echo"]))
        .expect("ephemeral anchor, first mint");
    let base = {
        let root = b
            .mint_bound(&owner, pb, 0, durable_attrs())
            .expect("durable root");
        let record = b.export_capability(&root).expect("export the base record");
        drop(root);
        record
    };
    b.run();
    let mut forged = base.clone();
    forged.record_id = [0x77; 32];
    forged.ancestor_record_ids = vec![anchor_id];
    forged.seal_with(&key);
    assert!(
        forged.seal_is_valid(&key),
        "setup: the forged record seals under the test key"
    );
    let restored = b
        .restore_capability_in_process_only(&forged, &owner)
        .expect("restore the forged record");
    let desc = b
        .attenuate(&restored, durable_attrs())
        .expect("descendant under the restored copy");
    let desc_record = b.export_capability(&desc).expect("export the descendant");
    assert!(
        desc_record.ancestor_record_ids.contains(&anchor_id),
        "setup: the descendant seals the anchor id"
    );
    drop(desc);
    drop(restored);
    b.run();
    b.revoke(&anchor).expect("revoke the ephemeral anchor");
    assert!(
        !b.record_is_tombstoned(&anchor_id),
        "setup: revoking the ephemeral anchor tombstones nothing"
    );
    b.tombstone_record(anchor_id)
        .expect("tombstone the replayed id");
    assert!(
        !b.record_is_tombstoned(&desc_record.record_id),
        "a replayed id must not tombstone the descendant id"
    );
    // The receipt still refuses a stripped descendant record with
    // rpc/revoked — without it, the pin-less record would come back as
    // "no longer outstanding" (rpc/persistence) instead.
    let mut stripped = desc_record.clone();
    stripped.ancestor_record_ids = Vec::new();
    stripped.seal_with(&key);
    let refused = b.restore_capability_in_process_only(&stripped, &owner);
    assert!(
        refused.is_err(),
        "a stripped descendant record must not restore"
    );
    assert_eq!(
        refused
            .expect_err("a stripped descendant record must not restore")
            .code(),
        "rpc/revoked"
    );
}

/// Rework 6, #6. A provider that rotates the seal key during
/// `module_identity` must make export refuse: the export re-reads the
/// key after the provider callout, so it cannot seal a new record under
/// the replaced key. The refusal burns nothing — the grant is intact.
#[cfg(feature = "test-utils")]
#[test]
fn a_provider_that_rotates_the_seal_key_during_export_fails_the_export() {
    let secret = [0x99; 32];
    let key_old = [0xcc; 32];
    let key_new = [0xcd; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    let provider = agent
        .register(Box::new(RotatingProvider {
            agent: agent.clone(),
            new_key: key_new,
        }))
        .expect("register the rotating provider");
    let owner = admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "setup: the root holds 10 calls"
    );
    let mut child_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(4));
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent.attenuate(&root, child_attrs).expect("child");
    let exported = agent.export_capability(&child);
    assert!(exported.is_err(), "the export must fail after the rotation");
    assert_eq!(
        exported
            .expect_err("the export must fail after the rotation")
            .code(),
        "rpc/persistence"
    );
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "the refused export burns nothing"
    );
    assert_eq!(
        agent.export_pin_count(),
        0,
        "the refused export leaves no pin"
    );
    assert!(
        call_ok(&agent, &root, b"durable-owner"),
        "the root still calls after the refused export"
    );
}

/// Rework 7, F1. A provider that rebinds the capability during
/// `module_identity` must make export refuse: the export re-checks the
/// peer binding after the provider callout, so it cannot seal a record
/// bound to the retired peer — and the pin created afterwards would
/// escape the rotation's sweep, which selects only existing pins. The
/// refusal burns nothing — the grant is intact, no pin, no consumed id —
/// and the capability itself is bound to the successor afterwards.
#[cfg(feature = "test-utils")]
#[test]
fn a_provider_that_rebinds_the_export_during_module_identity_fails_the_export() {
    let secret = [0xb6; 32];
    let key_old = [0xd0; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    let target: Rc<RefCell<Option<CapHandle>>> = Rc::new(RefCell::new(None));
    let provider = agent
        .register(Box::new(RebindingProvider {
            agent: agent.clone(),
            target: Rc::clone(&target),
        }))
        .expect("register the rebinding provider");
    let owner = admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "setup: the root holds 10 calls"
    );
    let mut child_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(4));
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent.attenuate(&root, child_attrs).expect("child");
    *target.borrow_mut() = Some(child.clone());
    let exported = agent.export_capability(&child);
    assert!(exported.is_err(), "the export must fail after the rebind");
    let error = exported.expect_err("the export must fail after the rebind");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("binding changed"),
        "the refusal names the changed binding: {error}"
    );
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "the refused export burns nothing"
    );
    assert_eq!(
        agent.export_pin_count(),
        0,
        "the refused export leaves no pin"
    );
    assert_eq!(
        agent.consumed_record_count(),
        0,
        "the refused export consumes no record id"
    );
    assert!(
        call_ok(&agent, &child, b"durable-successor"),
        "the rebind landed: the child calls as the successor"
    );
    assert!(
        !call_ok(&agent, &child, b"durable-owner"),
        "the rebind landed: the child no longer calls as the retired owner"
    );
}

/// Rework 7, F2. A provider that disables durable capabilities during
/// `module_identity` must make export refuse: the export re-checks the
/// durable policy after the provider callout, mirroring the restore, so
/// an operator tightening the policy mid-flight is not bypassed and no
/// record is sealed, no grant reserved, no id consumed. The refusal
/// burns nothing: re-enabling durable lets the same capability export.
#[cfg(feature = "test-utils")]
#[test]
fn a_provider_that_disables_durable_during_module_identity_fails_the_export() {
    let secret = [0xb7; 32];
    let key_old = [0xd1; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    let done = Rc::new(RefCell::new(false));
    let provider = agent
        .register(Box::new(DisablingProvider {
            agent: agent.clone(),
            done: Rc::clone(&done),
        }))
        .expect("register the disabling provider");
    let owner = admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "setup: the root holds 10 calls"
    );
    let mut child_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(4));
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent.attenuate(&root, child_attrs).expect("child");
    let exported = agent.export_capability(&child);
    assert!(
        exported.is_err(),
        "the export must fail after durable is disabled"
    );
    let error = exported.expect_err("the export must fail after durable is disabled");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("durable capabilities are not enabled"),
        "the refusal names the disabled policy: {error}"
    );
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "the refused export burns nothing"
    );
    assert_eq!(
        agent.export_pin_count(),
        0,
        "the refused export leaves no pin"
    );
    assert_eq!(
        agent.consumed_record_count(),
        0,
        "the refused export consumes no record id"
    );
    agent.set_durable_capabilities(true);
    let _record = agent
        .export_capability(&child)
        .expect("the re-export succeeds: the refused export consumed nothing");
    assert_eq!(
        agent.export_pin_count(),
        1,
        "the re-export seals exactly one pin"
    );
}

/// Rework 7, F3 (expiry). A provider that dispatches inside the second
/// `module_identity` callout — the content-hash re-verification — must
/// make restore refuse: the dispatch advances the virtual clock past
/// the sealed deadline, and minting after it would mint an
/// already-expired grant and burn the claim. The store hook arms the
/// dispatch inside `claim`, after the pre-callout module check already
/// ran, so the dispatch lands exactly in the re-verification callout;
/// the hash never changes, so the content check passes and only the
/// final expiry check can refuse.
#[cfg(feature = "test-utils")]
#[test]
fn a_provider_that_dispatches_past_the_deadline_during_module_identity_mints_nothing() {
    let secret = [0xb8; 32];
    let key_old = [0xd2; 32];
    let hash = [0x66; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    agent.set_latency(30);
    let (echo, _) = Echo::new();
    let clock_provider = agent.register(Box::new(echo)).expect("register echo");
    let armed = Rc::new(RefCell::new(false));
    let provider = agent
        .register(Box::new(ArmedDispatchingProvider {
            agent: agent.clone(),
            armed: Rc::clone(&armed),
            clock_provider,
            hash,
        }))
        .expect("register the dispatching provider");
    let owner = admitted(b"durable-owner");
    let record = {
        let cap = agent
            .mint_bound(&owner, provider, 0, durable_ttl_attrs(50))
            .expect("durable cap with a 50 ms lease");
        agent.export_capability(&cap).expect("export")
    };
    let deadline = record.expires_at.expect("the record seals a deadline");
    assert_eq!(
        record.content_hash,
        Some(hash),
        "setup: the record seals the module hash"
    );
    assert!(
        agent.now_ms() < deadline,
        "setup: the deadline is still ahead before the restore"
    );
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| {
            *armed.borrow_mut() = true;
        }),
    };
    let refused = agent.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after the deadline passes in the re-verification callout"
    );
    let error = refused.expect_err(
        "the restore must be refused after the deadline passes in the re-verification callout",
    );
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("deadline has passed"),
        "the refusal names the passed deadline: {error}"
    );
    assert!(
        agent.now_ms() >= deadline,
        "setup: the dispatches moved the clock past the deadline: now={} deadline={}",
        agent.now_ms(),
        deadline
    );
    assert_eq!(
        agent.restored_record_count(),
        0,
        "the expired restore minted no grant"
    );
}

/// Rework 7, F3 (tombstone). A provider that tombstones the record id
/// inside the second `module_identity` callout — the content-hash
/// re-verification — must make restore refuse: the tombstone lands after
/// the post-claim block ran its last tombstone checks, and minting after
/// it would mint a grant dispatch refuses (the minted cap carries the
/// tombstoned id after the rewrite) and emit a `CapRestored` for a
/// tombstoned id, with the claim already spent. The store hook arms the
/// tombstone inside `claim`, after the pre-callout module check already
/// ran, so the tombstone lands exactly in the re-verification callout;
/// the hash never changes, so the content check passes and only the
/// final tombstone check can refuse. The id is tombstoned directly,
/// rather than by revoking a live handle: the exporter handle is dropped
/// before the restore, so no live revoked cap stands in the mint's
/// lineage — `mint_restored`'s live-ancestor check (R-12 round 8, F7)
/// cannot see a replay tombstone, and a live-exporter revoke variant of
/// this test passes pre-fix through F7 alone (probe1).
#[cfg(feature = "test-utils")]
#[test]
fn a_provider_that_tombstones_the_record_during_module_identity_mints_nothing() {
    let secret = [0xb9; 32];
    let key_old = [0xd3; 32];
    let hash = [0x77; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    let armed = Rc::new(RefCell::new(false));
    let record_id: Rc<RefCell<Option<[u8; 32]>>> = Rc::new(RefCell::new(None));
    let provider = agent
        .register(Box::new(ArmedTombstoningProvider {
            agent: agent.clone(),
            armed: Rc::clone(&armed),
            record_id: Rc::clone(&record_id),
            hash,
        }))
        .expect("register the tombstoning provider");
    let owner = admitted(b"durable-owner");
    // The parent keeps byte headroom over the child: the child's export
    // reserves the child's remaining bytes on every meter in the chain,
    // so identical byte budgets would leave the parent with nothing to
    // call with (same shape as `tombstone_ceiling_chain`).
    let mut parent_budget = Budget::calls(10);
    parent_budget.max_bytes = 128 << 20;
    let mut parent_attrs = CapAttrs::new(&["echo"]).with_budget(parent_budget);
    parent_attrs.persistence = CapPersistence::Durable;
    let parent = agent
        .mint_bound(&owner, provider, 0, parent_attrs)
        .expect("durable parent");
    let mut child_budget = Budget::calls(4);
    child_budget.max_bytes = 64 << 20;
    let mut child_attrs = CapAttrs::new(&["echo"]).with_budget(child_budget);
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent
        .attenuate(&parent, child_attrs)
        .expect("attenuate a child");
    let record = agent.export_capability(&child).expect("export the child");
    *record_id.borrow_mut() = Some(record.record_id);
    assert_eq!(
        record.ancestor_record_ids.len(),
        1,
        "the child seals exactly one ancestor: the parent"
    );
    let ancestor = record.ancestor_record_ids[0];
    assert_eq!(
        record.content_hash,
        Some(hash),
        "setup: the record seals the module hash"
    );
    drop(child);
    agent.run();
    assert_eq!(
        agent.export_pin_count(),
        1,
        "setup: the child's pin is present before the restore"
    );
    assert!(
        !agent.record_is_tombstoned(&record.record_id),
        "setup: the record id is not tombstoned before the restore"
    );
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(|_| {
            *armed.borrow_mut() = true;
        }),
    };
    let refused = agent.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after the tombstone in the re-verification callout"
    );
    let error = refused.expect_err(
        "the restore must be refused after the tombstone in the re-verification callout",
    );
    assert_eq!(error.code(), "rpc/revoked");
    assert!(
        agent.record_is_tombstoned(&record.record_id),
        "the tombstone landed on the record id"
    );
    assert!(
        !agent.record_is_tombstoned(&ancestor),
        "the replay tombstone does not reach the sealed ancestor"
    );
    assert_eq!(
        agent.restored_record_count(),
        0,
        "the tombstoned restore minted no grant"
    );
    assert!(
        !agent
            .events()
            .iter()
            .any(|event| matches!(event, Event::CapRestored(_))),
        "no CapRestored is emitted for a tombstoned id"
    );
    assert!(
        call_ok(&agent, &parent, b"durable-owner"),
        "the replay tombstone leaves the live parent callable"
    );
}

/// Rework 7, F4. A chain whose descendant-pin charge only the preview's
/// `pin_ancestor_index` loop can see: root C exports (record X), child B
/// exports (its pin seals X as an ancestor), both handles drop, and X is
/// restored as C' — a new tree whose only live seed for X is C' itself.
/// The dropped B's pin still names X in `pin_ancestor_index`, but B's cap
/// stands in the old tree, unreachable from C', and no doomed cap is a pin
/// root, so the preview's orphan scan cannot see it: only the
/// `pin_ancestor_index[record_id]` loop charges B's id. The review's
/// proposed dropped-chain test does not isolate the loop (probe `f4probe`:
/// with the loop deleted the old ceiling test and the dropped-chain test
/// both still pass — the orphan scan charges the same ids through pin
/// lineage, since the live root is in both pins' lineages). Returns the
/// agent, the provider, the restored grant (kept alive by the caller),
/// the root record id X, and B's record id.
#[cfg(feature = "test-utils")]
fn tombstone_preview_chain() -> (Agent, ProviderId, CapHandle, [u8; 32], [u8; 32]) {
    let secret = [0xbb; 32];
    let key_old = [0xd4; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let mut root_budget = Budget::calls(10);
    root_budget.max_bytes = 128 << 20;
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(root_budget);
    root_attrs.persistence = CapPersistence::Durable;
    let root = a
        .mint_bound(&owner, pa, 0, root_attrs)
        .expect("durable root");
    let mut leaf_budget = Budget::calls(4);
    leaf_budget.max_bytes = 64 << 20;
    let mut leaf_attrs = CapAttrs::new(&["echo"]).with_budget(leaf_budget);
    leaf_attrs.persistence = CapPersistence::Durable;
    let leaf = a.attenuate(&root, leaf_attrs).expect("durable leaf");
    let leaf_record = a.export_capability(&leaf).expect("export the leaf");
    let root_record = a.export_capability(&root).expect("export the root");
    let root_id = root_record.record_id;
    let leaf_id = leaf_record.record_id;
    assert_eq!(
        leaf_record.ancestor_record_ids,
        vec![root_id],
        "the leaf seals exactly one ancestor: the root"
    );
    drop(leaf);
    a.run();
    drop(root);
    a.run();
    assert_eq!(
        a.export_pin_count(),
        2,
        "setup: both pins survive the drops"
    );
    let restored = a
        .restore_capability_in_process_only(&root_record, &owner)
        .expect("the root record restores");
    assert_eq!(
        a.export_pin_count(),
        1,
        "setup: the restore releases the root pin; only the leaf pin survives"
    );
    (a, pa, restored, root_id, leaf_id)
}

/// Rework 7, F4. Tombstoning a record whose descendant pin only the
/// preview's `pin_ancestor_index` loop charges must refuse when the
/// ceiling leaves no headroom for it: the gate charges the root id and
/// the dropped leaf's id, so a set one short of `MAX_TOMBSTONES` refuses
/// a two-entry tombstone and adds nothing — the restored grant stays
/// live. Deleting the loop makes this test fail while the old ceiling
/// test still passes (probe `f4probe2`).
#[cfg(feature = "test-utils")]
#[test]
fn a_tombstone_preview_charges_a_pin_only_the_ancestor_index_sees() {
    let (a, _pa, restored, root_id, leaf_id) = tombstone_preview_chain();
    // The fill skips the zero id: [0; 32] is not a record id (rework 8, #5).
    for i in 1..MAX_TOMBSTONES {
        let mut id = [0u8; 32];
        id[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        a.tombstone_record(id).expect("fill the tombstone set");
    }
    assert_eq!(
        a.record_tombstone_count(),
        MAX_TOMBSTONES - 1,
        "setup: the set is one short of the ceiling"
    );
    let refused = a.tombstone_record(root_id);
    assert!(
        refused.is_err(),
        "the tombstone must be refused: the preview charges the dropped leaf pin, so it would add two entries to a set one short of the ceiling"
    );
    assert_eq!(
        refused.expect_err("the tombstone must be refused").code(),
        "rpc/budget-exceeded"
    );
    assert_eq!(
        a.record_tombstone_count(),
        MAX_TOMBSTONES - 1,
        "the refused tombstone adds nothing"
    );
    assert!(
        !a.record_is_tombstoned(&root_id),
        "the refused tombstone leaves the root untombstoned"
    );
    assert!(
        !a.record_is_tombstoned(&leaf_id),
        "the refused tombstone leaves the leaf untombstoned"
    );
    assert!(
        call_ok(&a, &restored, b"durable-owner"),
        "the refused tombstone leaves the restored grant callable"
    );
}

/// Rework 7, F4 (control). The same restored chain tombstones cleanly
/// when the ceiling allows it: the root and the leaf ids are both
/// tombstoned, and the restored grant no longer calls. This proves the
/// refusal above is the gate, not the setup.
#[cfg(feature = "test-utils")]
#[test]
fn a_tombstone_of_a_restored_chain_tombstones_the_dropped_leaf_when_the_ceiling_allows() {
    let (a, _pa, restored, root_id, leaf_id) = tombstone_preview_chain();
    // The fill skips the zero id: [0; 32] is not a record id (rework 8, #5).
    for i in 1..(MAX_TOMBSTONES - 1) {
        let mut id = [0u8; 32];
        id[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        a.tombstone_record(id).expect("fill the tombstone set");
    }
    assert_eq!(
        a.record_tombstone_count(),
        MAX_TOMBSTONES - 2,
        "setup: the set is two short of the ceiling"
    );
    a.tombstone_record(root_id)
        .expect("the tombstone fits under the ceiling");
    assert!(
        a.record_is_tombstoned(&root_id),
        "the tombstone reaches the root id"
    );
    assert!(
        a.record_is_tombstoned(&leaf_id),
        "the tombstone reaches the leaf id through its pin"
    );
    assert_eq!(
        a.record_tombstone_count(),
        MAX_TOMBSTONES,
        "the tombstone adds exactly the two chain ids"
    );
    assert!(
        !call_ok(&a, &restored, b"durable-owner"),
        "the tombstoned restored grant no longer calls"
    );
}

/// A provider that registers a second provider under its own name the first
/// time the kernel asks for its module identity (rework 8, #1): the export's
/// provider callout must not let the duplicate registration slip through —
/// the export must re-count the provider-name facts after the callout,
/// because `Agent::register` performs no name-uniqueness check and is
/// callable from `module_content_hash` (the provider is checked out, so no
/// borrow conflict). Same shape as `DisablingProvider`.
#[cfg(feature = "test-utils")]
struct DuplicatingNameProvider {
    agent: Agent,
    done: Rc<RefCell<bool>>,
}

#[cfg(feature = "test-utils")]
impl Provider for DuplicatingNameProvider {
    fn name(&self) -> &'static str {
        "duplicating-name"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        if !*self.done.borrow() {
            *self.done.borrow_mut() = true;
            let _ = self.agent.register(Box::new(DuplicatingNameProvider {
                agent: self.agent.clone(),
                done: Rc::new(RefCell::new(true)),
            }));
        }
        Ok(ModuleIdentity::NotAModuleProvider)
    }
}

/// A provider that exports a held capability on a second provider the first
/// time the kernel asks for its module identity (rework 9, F1): the export's
/// provider callout must not let the nested export slip through — the export
/// must re-check the record-id ceiling after the callout, because the nested
/// export consumes a record id while the outer export already passed its
/// pre-callout ceiling check. Same shape as `DuplicatingNameProvider`.
#[cfg(feature = "test-utils")]
struct NestedExportProvider {
    agent: Agent,
    target: Rc<RefCell<Option<CapHandle>>>,
    done: Rc<RefCell<bool>>,
}

#[cfg(feature = "test-utils")]
impl Provider for NestedExportProvider {
    fn name(&self) -> &'static str {
        "nested-export"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        if !*self.done.borrow() {
            *self.done.borrow_mut() = true;
            if let Some(target) = self.target.borrow().as_ref() {
                let _ = self.agent.export_capability(target);
            }
        }
        Ok(ModuleIdentity::NotAModuleProvider)
    }
}

/// Shared gate between the wall-clock export test and its provider
/// (rework 11, F4): the provider records that the kernel entered
/// `module_content_hash` and then waits until the test releases it.
#[cfg(feature = "test-utils")]
struct ExpiryGate {
    entered: bool,
    release: bool,
}

/// A provider that blocks inside `module_content_hash` until the test
/// releases it (rework 11, F4): the wall-clock lease can only expire while
/// the provider is inside the callout, so the export's refusal is provably
/// post-callout. The gate is an `Arc` shared with a releaser thread that
/// never touches the agent (the agent is not `Send`, so the test cannot run
/// the export on another thread): the thread waits for entry, sleeps past
/// the lease, and releases the gate. Same shape as `DisablingProvider`,
/// except the wait is a handshake, not a fixed sleep.
#[cfg(feature = "test-utils")]
struct GatedExpiryProvider {
    gate: std::sync::Arc<(std::sync::Mutex<ExpiryGate>, std::sync::Condvar)>,
}

#[cfg(feature = "test-utils")]
impl Provider for GatedExpiryProvider {
    fn name(&self) -> &'static str {
        "gated-expiry"
    }

    fn methods(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    fn mutating(&self, _method: &str) -> bool {
        false
    }

    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        Ok(Response::Value(Value::Text("ok".into())))
    }

    fn module_content_hash(&mut self, _object: u64) -> active_rpc::Result<ModuleIdentity> {
        let (lock, cvar) = &*self.gate;
        let mut gate = lock.lock().expect("gate lock");
        if !gate.entered {
            gate.entered = true;
            cvar.notify_all();
            // Wait until the test releases the gate. The 30 s backstop only
            // guards against a dead releaser thread: a timeout proceeds
            // instead of hanging the suite, and the test still fails loudly
            // at its assertions if the release never came.
            let start = std::time::Instant::now();
            while !gate.release {
                let (next, result) = cvar
                    .wait_timeout(gate, std::time::Duration::from_secs(30))
                    .expect("gate wait");
                gate = next;
                if result.timed_out() || start.elapsed() >= std::time::Duration::from_secs(30) {
                    break;
                }
            }
        }
        Ok(ModuleIdentity::NotAModuleProvider)
    }
}

/// Rework 8, #1. A provider that registers a second provider under the same
/// name during `module_identity` must make export refuse: the export
/// re-counts the provider-name facts after the provider callout, so the
/// sealed record cannot name an ambiguous provider — a record sealed
/// under a duplicated name would be permanently unrestorable (restore
/// refuses "the record's provider name is ambiguous") while the whole
/// remaining grant is reserved, the record id consumed, and a pin holds
/// the object for the kernel's lifetime. The refusal burns nothing.
#[cfg(feature = "test-utils")]
#[test]
fn a_provider_that_registers_a_duplicate_name_during_module_identity_fails_the_export() {
    let secret = [0xba; 32];
    let key_old = [0xda; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    let done = Rc::new(RefCell::new(false));
    let provider = agent
        .register(Box::new(DuplicatingNameProvider {
            agent: agent.clone(),
            done: Rc::clone(&done),
        }))
        .expect("register the duplicating provider");
    let owner = admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "setup: the root holds 10 calls"
    );
    let mut child_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(4));
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent.attenuate(&root, child_attrs).expect("child");
    let exported = agent.export_capability(&child);
    assert!(
        exported.is_err(),
        "the export must fail after the duplicate registration"
    );
    let error = exported.expect_err("the export must fail after the duplicate registration");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("ambiguous"),
        "the refusal names the ambiguous provider name: {error}"
    );
    assert!(
        *done.borrow(),
        "setup: the duplicate registration ran inside the callout"
    );
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "the refused export burns nothing"
    );
    assert_eq!(
        agent.export_pin_count(),
        0,
        "the refused export leaves no pin"
    );
    assert_eq!(
        agent.consumed_record_count(),
        0,
        "the refused export consumes no record id"
    );
}

/// Rework 8, #2, reworked in rework 11, F4. In wall-clock mode a provider
/// callout that outlives the capability's remaining lease must make export
/// refuse: the post-callout expiry check reads the clock as it stands now
/// (the block refreshes it first), so the export seals nothing, reserves
/// nothing, and consumes no record id — the sealed record would otherwise
/// carry an `expires_at` in the past with an overstated `lease_ms`, and the
/// grant would be reserved for a record restore refuses. The provider blocks
/// inside `module_content_hash` until a releaser thread lets it out, and the
/// releaser only lets it out 3000 ms after entry — the lease is 2000 ms from
/// the attenuate, so the release lands strictly past the deadline however
/// late the entry was — which makes the refusal provably post-callout:
/// `entered` is set at entry, and the pre-callout expiry check runs before
/// `module_content_hash` is called, so a refusal before the callout could
/// never have set it. The 2000 ms lease also gives the attenuate-to-entry
/// path a 2 s stall budget: the old 500 ms lease plus 1500 ms sleep flaked
/// on a pre-callout stall, and the rework-10 fix — dropping the `*done`
/// claim — left the test unable to pin the post-callout behaviour at all.
/// (Rework 9, F5) The ~1000 ms margin over the lease tolerates a backward
/// wall-clock step (NTP, VM resume) during the wait. The deterministic
/// virtual-clock variant below pins the same behaviour without any
/// wall-clock dependence.
#[cfg(feature = "test-utils")]
#[test]
fn a_wall_clock_lease_that_expires_during_module_identity_fails_the_export() {
    let secret = [0xbb; 32];
    let key_old = [0xdb; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    agent.use_wall_clock(true);
    let gate = std::sync::Arc::new((
        std::sync::Mutex::new(ExpiryGate {
            entered: false,
            release: false,
        }),
        std::sync::Condvar::new(),
    ));
    let provider = agent
        .register(Box::new(GatedExpiryProvider {
            gate: std::sync::Arc::clone(&gate),
        }))
        .expect("register the gated provider");
    let owner = admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "setup: the root holds 10 calls"
    );
    // The releaser thread never touches the agent (it is not `Send`): it
    // waits for the provider to enter `module_content_hash`, sleeps 3000 ms
    // past that entry — the lease is 2000 ms from the attenuate below, so
    // the release lands strictly past the deadline however late the entry
    // was — and releases the gate. If entry never happens within 10 s, it
    // releases anyway so the test fails at the `entered` assertion instead
    // of hanging.
    let releaser_gate = std::sync::Arc::clone(&gate);
    let releaser = std::thread::spawn(move || {
        let (lock, cvar) = &*releaser_gate;
        let start = std::time::Instant::now();
        let entered = loop {
            let gate = lock.lock().expect("gate lock");
            if gate.entered {
                break true;
            }
            if start.elapsed() >= std::time::Duration::from_secs(10) {
                break false;
            }
            drop(gate);
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        if entered {
            std::thread::sleep(std::time::Duration::from_millis(3000));
        }
        let mut gate = lock.lock().expect("gate lock");
        gate.release = true;
        cvar.notify_all();
    });
    let started = agent.now_ms();
    let mut child_attrs = durable_ttl_attrs(2000);
    child_attrs.budget = Budget::calls(4);
    let child = agent.attenuate(&root, child_attrs).expect("child");
    let exported = agent.export_capability(&child);
    let _ = releaser.join();
    // Entry proves the pre-callout expiry check passed: it runs before
    // `module_content_hash` is called, so a refusal before the callout
    // could never have set `entered`.
    assert!(
        gate.0.lock().expect("gate lock").entered,
        "the export entered module_content_hash before refusing"
    );
    assert!(
        exported.is_err(),
        "the export must fail after the lease expires in the callout"
    );
    let error = exported.expect_err("the export must fail after the lease expires in the callout");
    assert_eq!(error.code(), "rpc/revoked");
    assert!(
        agent.now_ms() >= started + 2000,
        "the wall clock is past the 2000 ms lease after the refusal"
    );
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "the refused export burns nothing"
    );
    assert_eq!(
        agent.export_pin_count(),
        0,
        "the refused export leaves no pin"
    );
    assert_eq!(
        agent.consumed_record_count(),
        0,
        "the refused export consumes no record id"
    );
}

/// Rework 8, #4. A store whose `claim` revokes a durable chain must make
/// restore refuse: the revoke pushes revoked + live durable to
/// `MAX_TOMBSTONES`, and the restore — which is a mint — must not mint one
/// more live durable cap past the ceiling. The ceiling is re-checked at
/// the last point before minting (F3), not just before the claim: the set
/// is one short of the ceiling before the claim (65,534 fill entries plus
/// the one live durable root), and the claim's revoke of that root adds
/// two entries (the root's id and the dropped child's pin id it releases),
/// so only the final check can refuse. The record under restore is from
/// a separate chain, so no tombstone check fires for it.
#[cfg(feature = "test-utils")]
#[test]
fn a_store_whose_claim_revokes_to_the_ceiling_mints_nothing() {
    let secret = [0xbc; 32];
    let key_old = [0xdc; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let root_s = a
        .mint_bound(&owner, pa, 0, durable_attrs())
        .expect("durable sacrificial root");
    let child_t = a
        .attenuate(&root_s, durable_attrs())
        .expect("durable sacrificial child");
    let _record_t = a.export_capability(&child_t).expect("export the child");
    drop(child_t);
    a.run();
    let root_u = a
        .mint_bound(&owner, pa, 0, durable_attrs())
        .expect("durable restore-chain root");
    let child_v = a
        .attenuate(&root_u, durable_attrs())
        .expect("durable restore-chain child");
    let record_v = a.export_capability(&child_v).expect("export the child");
    drop(child_v);
    a.run();
    drop(root_u);
    a.run();
    // The fill skips the zero id: [0; 32] is not a record id (rework 8, #5).
    for i in 1..(MAX_TOMBSTONES - 1) {
        let mut id = [0u8; 32];
        id[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        a.tombstone_record(id).expect("fill the tombstone set");
    }
    assert_eq!(
        a.record_tombstone_count(),
        MAX_TOMBSTONES - 2,
        "setup: the set is two short of the ceiling"
    );
    let hook_agent = a.clone();
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(move |_| {
            let _ = hook_agent.revoke(&root_s);
        }),
    };
    let refused = a.restore_capability_with(&record_v, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after the claim revokes to the ceiling"
    );
    let error =
        refused.expect_err("the restore must be refused after the claim revokes to the ceiling");
    assert_eq!(error.code(), "rpc/budget-exceeded");
    assert_eq!(
        a.restored_record_count(),
        0,
        "the refused restore minted no grant"
    );
    assert_eq!(
        a.record_tombstone_count(),
        MAX_TOMBSTONES,
        "the revoke added exactly two entries"
    );
}

/// Rework 8, #5. `tombstone_record` refuses a non-record id: `[0; 32]` is
/// not a record id (`CapabilityRecord::from_json` refuses it), so the
/// kill-list API must too — a deployment replaying a corrupt/truncated
/// kill list must not consume one of `MAX_TOMBSTONES` on the zero id.
/// The refusal adds nothing.
#[cfg(feature = "test-utils")]
#[test]
fn tombstone_record_refuses_the_zero_record_id() {
    let secret = [0xbd; 32];
    let agent = Agent::with_secret(secret);
    let refused = agent.tombstone_record([0u8; 32]);
    assert!(refused.is_err(), "the zero id is not a record id");
    let error = refused.expect_err("the zero id is not a record id");
    assert_eq!(error.code(), "rpc/invalid-argument");
    assert!(
        format!("{error}").contains("not a record id"),
        "the refusal names the non-record id: {error}"
    );
    assert_eq!(
        agent.record_tombstone_count(),
        0,
        "the refused tombstone adds nothing"
    );
}

/// Rework 9, F1 (export). A provider that exports to the ceiling during
/// `module_content_hash` must make the outer export refuse
/// `rpc/budget-exceeded` ("records"): the record-id ceiling is re-checked
/// after the provider callout, so the outer export cannot consume one more
/// id past the ceiling the nested export just filled. The refusal burns
/// nothing: the outer grant stays intact, no pin is left for it, and the
/// consumed count is exactly the setup export plus the nested export.
#[cfg(feature = "test-utils")]
#[test]
fn a_provider_that_exports_to_the_ceiling_during_module_identity_fails_the_outer_export() {
    let secret = [0xbe; 32];
    let key_old = [0xde; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    let owner = admitted(b"durable-owner");
    let (echo, _) = Echo::new();
    let echo_provider = agent.register(Box::new(echo)).expect("register echo");
    let _first = export_one(&agent, echo_provider);
    assert_eq!(
        agent.consumed_record_count(),
        1,
        "setup: the first export consumes one record id"
    );
    let target = agent
        .mint_bound(&owner, echo_provider, 0, durable_attrs())
        .expect("nested-export target");
    let done = Rc::new(RefCell::new(false));
    let target_cell = Rc::new(RefCell::new(Some(target)));
    let provider = agent
        .register(Box::new(NestedExportProvider {
            agent: agent.clone(),
            target: Rc::clone(&target_cell),
            done: Rc::clone(&done),
        }))
        .expect("register the nested-export provider");
    agent.set_record_id_ceiling(2).expect("ceiling 2");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    let mut child_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(4));
    child_attrs.persistence = CapPersistence::Durable;
    let child = agent.attenuate(&root, child_attrs).expect("child");
    let exported = agent.export_capability(&child);
    assert!(
        exported.is_err(),
        "the outer export must be refused after the nested export fills the ceiling"
    );
    let error = exported
        .expect_err("the outer export must be refused after the nested export fills the ceiling");
    assert_eq!(error.code(), "rpc/budget-exceeded");
    assert!(
        format!("{error}").contains("records"),
        "the refusal names the record-id ceiling: {error}"
    );
    assert!(
        *done.borrow(),
        "setup: the nested export ran inside the callout"
    );
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "the refused export burns nothing"
    );
    assert_eq!(
        agent.export_pin_count(),
        2,
        "the refused export leaves no pin: the setup export and the nested export each hold one"
    );
    assert_eq!(
        agent.consumed_record_count(),
        2,
        "the refused export consumes no record id of its own"
    );
}

/// Rework 9, F1 (restore). A store whose `claim` restores to the ceiling
/// must make the outer restore refuse `rpc/budget-exceeded` ("records"):
/// the record-id ceiling is re-checked at the last point before minting,
/// so a callback that filled the restored set during the claim cannot push
/// the outer restore one past the ceiling. The refusal mints nothing, and
/// the outer claim is spent (fail-closed).
#[cfg(feature = "test-utils")]
#[test]
fn a_store_whose_claim_restores_to_the_ceiling_mints_nothing() {
    let secret = [0xbf; 32];
    let key_old = [0xdf; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let first = export_one(&a, pa);
    let second = export_one(&a, pa);
    let outer = export_one(&a, pa);
    a.set_record_id_ceiling(2).expect("ceiling 2");
    let hook_agent = a.clone();
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(move |_| {
            let peer = admitted(b"durable-owner");
            let _ = hook_agent.restore_capability_in_process_only(&first, &peer);
            let _ = hook_agent.restore_capability_in_process_only(&second, &peer);
        }),
    };
    let refused = a.restore_capability_with(&outer, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after the claim restores to the ceiling"
    );
    let error =
        refused.expect_err("the restore must be refused after the claim restores to the ceiling");
    assert_eq!(error.code(), "rpc/budget-exceeded");
    assert!(
        format!("{error}").contains("records"),
        "the refusal names the record-id ceiling: {error}"
    );
    assert_eq!(
        a.restored_record_count(),
        2,
        "the refused restore minted no grant"
    );
    assert!(
        store.is_restored(&outer.record_id),
        "the outer claim is spent"
    );
}

/// Rework 9, F2. `restore_capability_with` refuses a hand-built, correctly
/// sealed zero-id record: `[0; 32]` is not a record id
/// (`CapabilityRecord::from_json` refuses it, and `tombstone_record`
/// refuses it), so the restore path must too — a zero-id grant would share
/// `record_index[0]` with every other zero-id grant, and a later revoke
/// would consume a tombstone slot on an id the set already holds. The
/// refusal runs after the seal verifies, so an unsealed record cannot steer
/// it, and it mints nothing.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_zero_record_id() {
    let secret = [0xc0; 32];
    let key_old = [0xe0; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let mut zero = record.clone();
    zero.record_id = [0u8; 32];
    zero.seal_with(&key_old);
    assert!(
        zero.seal_is_valid(&key_old),
        "setup: the zero-id record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = a.restore_capability_with(&zero, &owner, &mut store);
    assert!(refused.is_err(), "a sealed zero-id record must be refused");
    let error = refused.expect_err("a sealed zero-id record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("not a record id"),
        "the refusal names the non-record id: {error}"
    );
    assert_eq!(
        a.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert_eq!(
        a.export_pin_count(),
        1,
        "the refused restore releases no pin"
    );
    assert!(
        !store.is_restored(&zero.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 9, F3 (pre-claim). A record that is both restored here and still
/// live is refused "already restored" before the claim: the pre-claim
/// checks share one order with the post-claim and final re-checks
/// (restored -> live -> stranded), so the same state answers identically
/// at every site instead of "already live" before the claim and "already
/// restored" after it.
#[cfg(feature = "test-utils")]
#[test]
fn a_record_that_is_both_restored_and_live_is_refused_already_restored_before_the_claim() {
    let secret = [0xc1; 32];
    let key_old = [0xe1; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let restored = a
        .restore_capability_in_process_only(&record, &owner)
        .expect("the first restore mints");
    assert!(
        call_ok(&a, &restored, b"durable-owner"),
        "setup: the restored grant calls, so a live copy exists"
    );
    let refused = a.restore_capability_in_process_only(&record, &owner);
    assert!(refused.is_err(), "the second restore must be refused");
    let error = refused.expect_err("the second restore must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("already restored"),
        "the refusal names the already-restored record: {error}"
    );
    assert_eq!(
        a.restored_record_count(),
        1,
        "the refused restore minted no second grant"
    );
}

/// Rework 9, F3 (post-claim). The same both-restored-and-live state answers
/// identically after the claim: a store whose `claim` restores the record
/// under restore makes the outer restore refuse "already restored" at the
/// post-claim re-check — the same message the pre-claim check gives for the
/// same state.
#[cfg(feature = "test-utils")]
#[test]
fn a_record_restored_by_the_claim_hook_is_refused_already_restored_after_the_claim() {
    let secret = [0xc2; 32];
    let key_old = [0xe2; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let hook_agent = a.clone();
    let hook_record = record.clone();
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(move |_| {
            let peer = admitted(b"durable-owner");
            let _ = hook_agent.restore_capability_in_process_only(&hook_record, &peer);
        }),
    };
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after the claim restores the record"
    );
    let error =
        refused.expect_err("the restore must be refused after the claim restores the record");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("already restored"),
        "the refusal names the already-restored record: {error}"
    );
    assert_eq!(
        a.restored_record_count(),
        1,
        "only the claim's nested restore minted"
    );
    assert!(
        store.is_restored(&record.record_id),
        "the outer claim is spent"
    );
}

/// Rework 10, L1. `restore_capability_with` refuses a hand-built, correctly
/// sealed record that carries a lease without a deadline: the parser refuses
/// it (`CapabilityRecord::from_json`), and the restore path must too — before
/// rework 10 the record restored with `ttl_ms = None`, silently dropping the
/// sealed lease and minting a grant with no deadline. The restore runs on a
/// second kernel with the same seal key but a different secret, which exports only its own control record and holds no pin for the record under test: the exporting kernel's pin witness would catch
/// the tampering, so the cross-kernel restore is the case only the parser
/// re-validation closes. The refusal runs after the seal verifies, so an
/// unsealed record cannot steer it, and it mints nothing.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_lease_without_a_deadline() {
    let secret = [0xc3; 32];
    let key_old = [0xe3; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    // Rework 13, #4: a different secret from `a`, so the control
    // record's id is genuinely unrelated to the record under test.
    let (b, pb) = keyed_agent([0x43; 32], key_old);
    let record = export_one(&a, pa);
    // Rework 12, #3: the restorer exports its own record first, so its
    // pin count is a live control (1), not a vacuous zero: the refused
    // restore must leave that pin untouched.
    // Rework 13, #4: `b` uses a different secret, so the control record's
    // id is genuinely unrelated to `a`'s record under test.
    let _control_record = export_one(&b, pb);
    assert_ne!(
        _control_record.record_id, record.record_id,
        "setup: the control record id is genuinely unrelated to the record under test"
    );
    let owner = admitted(b"durable-owner");
    let mut leased = record.clone();
    leased.lease_ms = Some(60_000);
    leased.expires_at = None;
    leased.seal_with(&key_old);
    assert!(
        leased.seal_is_valid(&key_old),
        "setup: the lease-without-deadline record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&leased, &owner, &mut store);
    assert!(
        refused.is_err(),
        "a sealed lease-without-deadline record must be refused"
    );
    let error = refused.expect_err("a sealed lease-without-deadline record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("a record carries a lease without a deadline"),
        "the refusal names the lease without a deadline: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert_eq!(
        b.export_pin_count(),
        1,
        "the refused restore leaves the restorer's control pin untouched"
    );
    assert!(
        !store.is_restored(&leased.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 10, L1. `restore_capability_with` refuses a hand-built, correctly
/// sealed record that carries a deadline without a lease: the parser refuses
/// it with the same message the restore's deadline arm already used, so the
/// re-validation only moves the refusal before the claim — the record still
/// cannot restore. (This shape already refused pre-fix, at the deadline arm;
/// the test pins the message as observed through the re-validation.) The
/// restore runs on a second kernel with the same seal key but a different secret, which exports only its own control record and holds no pin for the record under test.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_deadline_without_a_lease() {
    let secret = [0xc4; 32];
    let key_old = [0xe4; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    // Rework 13, #4: a different secret from `a`, so the control
    // record's id is genuinely unrelated to the record under test.
    let (b, pb) = keyed_agent([0x44; 32], key_old);
    let record = export_one(&a, pa);
    // Rework 12, #3: the restorer exports its own record first, so its
    // pin count is a live control (1), not a vacuous zero: the refused
    // restore must leave that pin untouched.
    // Rework 13, #4: `b` uses a different secret, so the control record's
    // id is genuinely unrelated to `a`'s record under test.
    let _control_record = export_one(&b, pb);
    assert_ne!(
        _control_record.record_id, record.record_id,
        "setup: the control record id is genuinely unrelated to the record under test"
    );
    let owner = admitted(b"durable-owner");
    let mut bounded = record.clone();
    bounded.expires_at = Some(a.now_ms() + 60_000);
    bounded.lease_ms = None;
    bounded.seal_with(&key_old);
    assert!(
        bounded.seal_is_valid(&key_old),
        "setup: the deadline-without-lease record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&bounded, &owner, &mut store);
    assert!(
        refused.is_err(),
        "a sealed deadline-without-lease record must be refused"
    );
    let error = refused.expect_err("a sealed deadline-without-lease record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("a bounded record carries no lease"),
        "the refusal names the deadline without a lease: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert_eq!(
        b.export_pin_count(),
        1,
        "the refused restore leaves the restorer's control pin untouched"
    );
    assert!(
        !store.is_restored(&bounded.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 10, L1. `restore_capability_with` refuses a hand-built, correctly
/// sealed record with a zero ancestor id: the parser refuses it, and the
/// restore path must too — before rework 10 the record minted and wrote an
/// unreachable `ancestor_index[0]` entry, because `tombstone_record`
/// refuses 0. The restore runs on a second kernel with the same seal key but a different secret, which exports only its own control record and holds no pin for the record under test: the exporting
/// kernel's pin witness would catch the tampering, so the cross-kernel
/// restore is the case only the parser re-validation closes. The refusal
/// runs after the seal verifies, and it mints nothing.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_zero_ancestor_id() {
    let secret = [0xc5; 32];
    let key_old = [0xe5; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    // Rework 13, #4: a different secret from `a`, so the control
    // record's id is genuinely unrelated to the record under test.
    let (b, pb) = keyed_agent([0x45; 32], key_old);
    let record = export_one(&a, pa);
    // Rework 12, #3: the restorer exports its own record first, so its
    // pin count is a live control (1), not a vacuous zero: the refused
    // restore must leave that pin untouched.
    // Rework 13, #4: `b` uses a different secret, so the control record's
    // id is genuinely unrelated to `a`'s record under test.
    let _control_record = export_one(&b, pb);
    assert_ne!(
        _control_record.record_id, record.record_id,
        "setup: the control record id is genuinely unrelated to the record under test"
    );
    let owner = admitted(b"durable-owner");
    let mut forged = record.clone();
    forged.ancestor_record_ids = vec![[0u8; 32]];
    forged.seal_with(&key_old);
    assert!(
        forged.seal_is_valid(&key_old),
        "setup: the zero-ancestor record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&forged, &owner, &mut store);
    assert!(
        refused.is_err(),
        "a sealed zero-ancestor record must be refused"
    );
    let error = refused.expect_err("a sealed zero-ancestor record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("ancestor record id is not a record id"),
        "the refusal names the zero ancestor id: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert_eq!(
        b.export_pin_count(),
        1,
        "the refused restore leaves the restorer's control pin untouched"
    );
    assert!(
        !store.is_restored(&forged.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 10, L1. `restore_capability_with` refuses a hand-built, correctly
/// sealed record whose ancestor list repeats an id: the parser refuses it,
/// and the restore path must too — a duplicate names one ancestor twice.
/// The restore runs on a second kernel with the same seal key but a different secret, which exports only its own control record and holds no pin for the record under test: the exporting kernel's pin
/// witness would catch the tampering, so the cross-kernel restore is the
/// case only the parser re-validation closes. The refusal runs after the
/// seal verifies, and it mints nothing.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_duplicate_ancestor_id() {
    let secret = [0xc6; 32];
    let key_old = [0xe6; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    // Rework 13, #4: a different secret from `a`, so the control
    // record's id is genuinely unrelated to the record under test.
    let (b, pb) = keyed_agent([0x46; 32], key_old);
    let record = export_one(&a, pa);
    // Rework 12, #3: the restorer exports its own record first, so its
    // pin count is a live control (1), not a vacuous zero: the refused
    // restore must leave that pin untouched.
    // Rework 13, #4: `b` uses a different secret, so the control record's
    // id is genuinely unrelated to `a`'s record under test.
    let _control_record = export_one(&b, pb);
    assert_ne!(
        _control_record.record_id, record.record_id,
        "setup: the control record id is genuinely unrelated to the record under test"
    );
    let owner = admitted(b"durable-owner");
    let mut forged = record.clone();
    forged.ancestor_record_ids = vec![[0x77; 32], [0x77; 32]];
    forged.seal_with(&key_old);
    assert!(
        forged.seal_is_valid(&key_old),
        "setup: the duplicate-ancestor record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&forged, &owner, &mut store);
    assert!(
        refused.is_err(),
        "a sealed duplicate-ancestor record must be refused"
    );
    let error = refused.expect_err("a sealed duplicate-ancestor record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("ancestor record list repeats an id"),
        "the refusal names the repeated ancestor id: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert_eq!(
        b.export_pin_count(),
        1,
        "the refused restore leaves the restorer's control pin untouched"
    );
    assert!(
        !store.is_restored(&forged.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 10, L1. `restore_capability_with` refuses a hand-built, correctly
/// sealed record whose ancestor list is longer than `MAX_LINEAGE_DEPTH`
/// (64): the parser refuses it, and the restore path must too — before
/// rework 10 the list was accepted into `ancestor_index`, and every later
/// export of that grant failed `Escalation`. The restore runs on a second
/// kernel with the same seal key but a different secret, which exports only its own control record and holds no pin for the record under test: the exporting kernel's pin witness would catch the
/// tampering, so the cross-kernel restore is the case only the parser
/// re-validation closes. The refusal runs after the seal verifies, and it
/// mints nothing.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_ancestor_list_past_the_lineage_ceiling() {
    let secret = [0xc7; 32];
    let key_old = [0xe7; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    // Rework 13, #4: a different secret from `a`, so the control
    // record's id is genuinely unrelated to the record under test.
    let (b, pb) = keyed_agent([0x47; 32], key_old);
    let record = export_one(&a, pa);
    // Rework 12, #3: the restorer exports its own record first, so its
    // pin count is a live control (1), not a vacuous zero: the refused
    // restore must leave that pin untouched.
    // Rework 13, #4: `b` uses a different secret, so the control record's
    // id is genuinely unrelated to `a`'s record under test.
    let _control_record = export_one(&b, pb);
    assert_ne!(
        _control_record.record_id, record.record_id,
        "setup: the control record id is genuinely unrelated to the record under test"
    );
    let owner = admitted(b"durable-owner");
    let mut forged = record.clone();
    forged.ancestor_record_ids = (1..=65u8)
        .map(|i| {
            let mut id = [0u8; 32];
            id[0] = i;
            id
        })
        .collect();
    forged.seal_with(&key_old);
    assert!(
        forged.seal_is_valid(&key_old),
        "setup: the over-long ancestor list is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&forged, &owner, &mut store);
    assert!(
        refused.is_err(),
        "a sealed over-long ancestor list must be refused"
    );
    let error = refused.expect_err("a sealed over-long ancestor list must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("ancestor record list exceeds the lineage ceiling"),
        "the refusal names the lineage ceiling: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert_eq!(
        b.export_pin_count(),
        1,
        "the refused restore leaves the restorer's control pin untouched"
    );
    assert!(
        !store.is_restored(&forged.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}
/// Rework 10, L3. An exported, expired, dropped-cap record whose pin was
/// already released answers with the deadline, not "no longer outstanding":
/// the pre-claim helper ran before the deadline arm, while the post-claim
/// and final sites run expiry first — and the pin release for an expired
/// record drops the pin the helper's stranded arm reads, so the old order
/// answered "no longer outstanding" for a record whose deadline had passed.
/// ADR-0010 says a passed deadline is the refusal. The pin is released here
/// by the reaper before the restore, so the test pins the precedence itself,
/// not the restore path's own release.
#[cfg(feature = "test-utils")]
#[test]
fn an_expired_dropped_record_with_its_pin_released_is_refused_for_its_deadline() {
    let secret = [0xc8; 32];
    let key_old = [0xe8; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    a.set_latency(30);
    let owner = admitted(b"durable-owner");
    let record = {
        let cap = a
            .mint_bound(&owner, pa, 0, durable_ttl_attrs(50))
            .expect("durable cap with a 50 ms lease");
        a.export_capability(&cap).expect("export")
    };
    let deadline = record.expires_at.expect("the record seals a deadline");
    assert!(
        a.now_ms() < deadline,
        "setup: the deadline is still ahead before the restore"
    );
    advance_clock_once(&a, pa);
    advance_clock_once(&a, pa);
    assert!(a.now_ms() >= deadline, "setup: the deadline has passed");
    assert_eq!(
        a.release_expired_pins(None),
        1,
        "setup: the reaper releases the expired pin"
    );
    assert_eq!(
        a.export_pin_count(),
        0,
        "setup: no pin is left for the helper's stranded arm to read"
    );
    let refused = a.restore_capability_in_process_only(&record, &owner);
    assert!(refused.is_err(), "an expired record must be refused");
    let error = refused.expect_err("an expired record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("deadline has passed"),
        "the refusal names the passed deadline, not the spent id: {error}"
    );
    assert_eq!(
        a.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert_eq!(
        a.export_pin_count(),
        0,
        "the refused restore releases no further pin"
    );
}

/// Rework 10, L4. A refusal at the final record-id ceiling re-check spends
/// the store claim: the outer restore is refused after the claim restores to
/// the ceiling (rework 9, F1), and raising the ceiling and retrying against
/// the SAME store still refuses — at the claim, not the ceiling — with no
/// grant; the same retry with no store mints, proving the loss is the claim,
/// not the ceiling. ADR-0010's ceiling paragraph states the rule.
#[cfg(feature = "test-utils")]
#[test]
fn a_final_ceiling_refusal_spends_the_claim_a_retry_with_the_store_refuses_and_without_it_mints() {
    let secret = [0xc9; 32];
    let key_old = [0xe9; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let first = export_one(&a, pa);
    let second = export_one(&a, pa);
    let outer = export_one(&a, pa);
    a.set_record_id_ceiling(2).expect("ceiling 2");
    let hook_agent = a.clone();
    let mut store = HookedStore {
        inner: MemoryRecordStore::new(),
        hook: Box::new(move |_| {
            let peer = admitted(b"durable-owner");
            let _ = hook_agent.restore_capability_in_process_only(&first, &peer);
            let _ = hook_agent.restore_capability_in_process_only(&second, &peer);
        }),
    };
    let refused = a.restore_capability_with(&outer, &owner, &mut store);
    assert!(
        refused.is_err(),
        "the restore must be refused after the claim restores to the ceiling"
    );
    let error =
        refused.expect_err("the restore must be refused after the claim restores to the ceiling");
    assert_eq!(error.code(), "rpc/budget-exceeded");
    assert!(
        format!("{error}").contains("records"),
        "the refusal names the record-id ceiling: {error}"
    );
    assert_eq!(
        a.restored_record_count(),
        2,
        "the refused restore minted no grant"
    );
    assert!(
        store.is_restored(&outer.record_id),
        "the outer claim is spent"
    );
    // Raise the ceiling past the set the claim filled, and retry against
    // the SAME store: the ceiling no longer refuses, so only the spent
    // claim can.
    a.set_record_id_ceiling(3).expect("ceiling 3");
    let retry = a.restore_capability_with(&outer, &owner, &mut store);
    assert!(
        retry.is_err(),
        "the retry against the same store must be refused at the claim"
    );
    let error = retry.expect_err("the retry against the same store must be refused at the claim");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("already restored by this deployment"),
        "the retry refusal names the spent claim: {error}"
    );
    assert_eq!(
        a.restored_record_count(),
        2,
        "the refused retry minted no grant"
    );
    // The same retry with no store mints: the loss is the claim, not the
    // ceiling — the ceiling is 3 and the set holds 2.
    let minted = a
        .restore_capability_in_process_only(&outer, &owner)
        .expect("the retry with no store mints once the ceiling is raised");
    assert!(
        call_ok(&a, &minted, b"durable-owner"),
        "the retried grant calls"
    );
    assert_eq!(
        a.restored_record_count(),
        3,
        "the no-store retry minted the grant"
    );
}

/// Rework 10, L6. The deterministic virtual-clock version of the wall-clock
/// test above: a provider that dispatches inside `module_content_hash` — two
/// dispatches at the 30 ms test latency move the virtual clock 60 ms, past
/// the 50 ms lease — must make export refuse at the post-callout expiry
/// check. In virtual-clock mode nothing outside the callout can advance the
/// clock, so a stall between `attenuate` and `export_capability` cannot make
/// the pre-callout check fire first: the refusal here is provably
/// post-callout, and `now_ms` past the lease after the refusal proves the
/// dispatches ran inside the callout. The refusal seals nothing, reserves
/// nothing, and consumes no record id.
#[cfg(feature = "test-utils")]
#[test]
fn a_virtual_clock_lease_that_expires_during_module_identity_fails_the_export() {
    let secret = [0xca; 32];
    let key_old = [0xea; 32];
    let hash = [0x66; 32];
    let agent = Agent::with_secret(secret);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key(key_old);
    agent.set_latency(30);
    let (echo, _) = Echo::new();
    let clock_provider = agent.register(Box::new(echo)).expect("register echo");
    let armed = Rc::new(RefCell::new(true));
    let provider = agent
        .register(Box::new(ArmedDispatchingProvider {
            agent: agent.clone(),
            armed: Rc::clone(&armed),
            clock_provider,
            hash,
        }))
        .expect("register the dispatching provider");
    let owner = admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let root = agent
        .mint_bound(&owner, provider, 0, root_attrs)
        .expect("root");
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "setup: the root holds 10 calls"
    );
    let mut child_attrs = durable_ttl_attrs(50);
    child_attrs.budget = Budget::calls(4);
    let child = agent.attenuate(&root, child_attrs).expect("child");
    assert!(
        agent.now_ms() < 50,
        "setup: the 50 ms lease is still ahead before the export"
    );
    let exported = agent.export_capability(&child);
    assert!(
        exported.is_err(),
        "the export must fail after the lease expires in the callout"
    );
    let error = exported.expect_err("the export must fail after the lease expires in the callout");
    assert_eq!(error.code(), "rpc/revoked");
    assert!(
        agent.now_ms() >= 50,
        "the dispatches inside the callout moved the virtual clock past the lease"
    );
    assert_eq!(
        agent.remaining_calls(&root).expect("remaining"),
        10,
        "the refused export burns nothing"
    );
    assert_eq!(
        agent.export_pin_count(),
        0,
        "the refused export leaves no pin"
    );
    assert_eq!(
        agent.consumed_record_count(),
        0,
        "the refused export consumes no record id"
    );
}

/// Rework 11, F2. `restore_capability_with` refuses a hand-built, correctly
/// sealed record that grants no methods with `rpc/persistence`, not
/// `rpc/invalid-argument`: the re-parse (rework 10, L1) runs before the
/// attrs validation, so the parser's refusal is the one the restore reports.
/// Before rework 10 the same record refused as `rpc/invalid-argument`
/// ("capability grants no methods") at the attrs check; the code moved
/// silently when the re-parse landed, and ADR-0010 + `wire.md` now record
/// that any parser refusal on a record is `rpc/persistence`. The restore
/// runs on a second kernel with the same seal key but a different secret, which exports only its own control record and holds no pin for the record under test.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_record_with_no_methods_as_persistence() {
    let secret = [0xcb; 32];
    let key_old = [0xeb; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    // Rework 13, #4: a different secret from `a`, so the control
    // record's id is genuinely unrelated to the record under test.
    let (b, pb) = keyed_agent([0x4b; 32], key_old);
    let record = export_one(&a, pa);
    // Rework 12, #3: the restorer exports its own record first, so its
    // pin count is a live control (1), not a vacuous zero: the refused
    // restore must leave that pin untouched.
    // Rework 13, #4: `b` uses a different secret, so the control record's
    // id is genuinely unrelated to `a`'s record under test.
    let _control_record = export_one(&b, pb);
    assert_ne!(
        _control_record.record_id, record.record_id,
        "setup: the control record id is genuinely unrelated to the record under test"
    );
    let owner = admitted(b"durable-owner");
    let mut empty = record.clone();
    empty.methods = std::collections::BTreeSet::new();
    empty.seal_with(&key_old);
    assert!(
        empty.seal_is_valid(&key_old),
        "setup: the no-methods record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&empty, &owner, &mut store);
    assert!(
        refused.is_err(),
        "a sealed record with no methods must be refused"
    );
    let error = refused.expect_err("a sealed record with no methods must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("a record grants no methods"),
        "the refusal names the empty method set: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert_eq!(
        b.export_pin_count(),
        1,
        "the refused restore leaves the restorer's control pin untouched"
    );
    assert!(
        !store.is_restored(&empty.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 11, F2. `restore_capability_with` refuses a hand-built, correctly
/// sealed record whose binding names the anonymous identity with
/// `rpc/persistence`, not `rpc/identity`: the re-parse (rework 10, L1) runs
/// before the binding check, so the parser's refusal is the one the restore
/// reports. Before rework 10 the same record refused as `rpc/identity`
/// ("bound to a different peer") at the binding check; the code moved
/// silently when the re-parse landed, and ADR-0010 + `wire.md` now record
/// that any parser refusal on a record is `rpc/persistence`. A record bound
/// to a different *bindable* peer still refuses as `rpc/identity` — only
/// the unbindable binding moved. The restore runs on a second kernel with the same seal key but a different secret, which exports only its own control record and holds no pin for the record under test.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_anonymous_binding_as_persistence() {
    let secret = [0xcc; 32];
    let key_old = [0xec; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    // Rework 13, #4: a different secret from `a`, so the control
    // record's id is genuinely unrelated to the record under test.
    let (b, pb) = keyed_agent([0x4c; 32], key_old);
    let record = export_one(&a, pa);
    // Rework 12, #3: the restorer exports its own record first, so its
    // pin count is a live control (1), not a vacuous zero: the refused
    // restore must leave that pin untouched.
    // Rework 13, #4: `b` uses a different secret, so the control record's
    // id is genuinely unrelated to `a`'s record under test.
    let _control_record = export_one(&b, pb);
    assert_ne!(
        _control_record.record_id, record.record_id,
        "setup: the control record id is genuinely unrelated to the record under test"
    );
    let owner = admitted(b"durable-owner");
    let mut anonymous = record.clone();
    anonymous.bound_to = Some([0u8; 32]);
    anonymous.seal_with(&key_old);
    assert!(
        anonymous.seal_is_valid(&key_old),
        "setup: the anonymous-binding record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&anonymous, &owner, &mut store);
    assert!(
        refused.is_err(),
        "a sealed record with an anonymous binding must be refused"
    );
    let error = refused.expect_err("a sealed record with an anonymous binding must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("binding names an anonymous or loopback identity"),
        "the refusal names the anonymous binding: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert_eq!(
        b.export_pin_count(),
        1,
        "the refused restore leaves the restorer's control pin untouched"
    );
    assert!(
        !store.is_restored(&anonymous.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 11, F3. A malformed sealed record refused before the claim leaves
/// the claim unspent: the parser's refusal (rework 10, L1) runs before
/// `store.claim`, so the store never sees the record id. The restore runs on
/// a second kernel with the same secret and key, which never exported the
/// record and holds no pin, against a `MemoryRecordStore`: the refusal is
/// `rpc/persistence` and the store still answers "not restored" for the id.
/// (Moving the parse below the claim would burn the credential on every
/// malformed presentation, and this test would fail at the `is_restored`
/// assertion.)
#[cfg(feature = "test-utils")]
#[test]
fn a_malformed_record_refused_before_the_claim_leaves_the_claim_unspent() {
    let secret = [0xcd; 32];
    let key_old = [0xed; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let (b, _pb) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let mut leased = record.clone();
    leased.lease_ms = Some(60_000);
    leased.expires_at = None;
    leased.seal_with(&key_old);
    assert!(
        leased.seal_is_valid(&key_old),
        "setup: the lease-without-deadline record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&leased, &owner, &mut store);
    assert!(
        refused.is_err(),
        "a sealed lease-without-deadline record must be refused"
    );
    let error = refused.expect_err("a sealed lease-without-deadline record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("a record carries a lease without a deadline"),
        "the refusal names the lease without a deadline: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert!(
        !store.is_restored(&leased.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 11, F3. An expired record refused before the claim leaves the
/// claim unspent: the pre-claim deadline return (rework 10, L3) runs before
/// `store.claim`, so the store never sees the record id. Setup mirrors the
/// rework-10 L3 test — an exported, expired, dropped-cap record whose pin
/// the reaper already released — but the restore runs against a
/// `MemoryRecordStore`: the refusal is `rpc/persistence` ("deadline has
/// passed") and the store still answers "not restored" for the id.
#[cfg(feature = "test-utils")]
#[test]
fn an_expired_record_refused_before_the_claim_leaves_the_claim_unspent() {
    let secret = [0xce; 32];
    let key_old = [0xee; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    a.set_latency(30);
    let owner = admitted(b"durable-owner");
    let record = {
        let cap = a
            .mint_bound(&owner, pa, 0, durable_ttl_attrs(50))
            .expect("durable cap with a 50 ms lease");
        a.export_capability(&cap).expect("export")
    };
    let deadline = record.expires_at.expect("the record seals a deadline");
    assert!(
        a.now_ms() < deadline,
        "setup: the deadline is still ahead before the restore"
    );
    advance_clock_once(&a, pa);
    advance_clock_once(&a, pa);
    assert!(a.now_ms() >= deadline, "setup: the deadline has passed");
    assert_eq!(
        a.release_expired_pins(None),
        1,
        "setup: the reaper releases the expired pin"
    );
    assert_eq!(
        a.export_pin_count(),
        0,
        "setup: no pin is left for the helper's stranded arm to read"
    );
    let mut store = MemoryRecordStore::new();
    let refused = a.restore_capability_with(&record, &owner, &mut store);
    assert!(refused.is_err(), "an expired record must be refused");
    let error = refused.expect_err("an expired record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("deadline has passed"),
        "the refusal names the passed deadline, not the spent id: {error}"
    );
    assert_eq!(
        a.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert!(
        !store.is_restored(&record.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 11, F5. Attenuating a restored grant whose sealed ancestor list
/// is already at `MAX_LINEAGE_DEPTH` (64) is refused with
/// `rpc/attenuation-escalation`: the parser caps the sealed list at the
/// ceiling, but `mint_restored` never sets `record.lineage`, so the old
/// attenuate check — `record.lineage.len() >= MAX_LINEAGE_DEPTH` — never
/// saw the sealed list, and each attenuation pushed one more ancestor id
/// onto a live grant the parser and the export path both refuse. The record
/// is hand-built (64 distinct ancestor ids, correctly sealed) and restored
/// on a second kernel with the same secret and key, which never exported it
/// and holds no pin; the restore itself succeeds, and only the attenuation
/// refuses.
#[cfg(feature = "test-utils")]
#[test]
fn attenuating_a_restored_grant_whose_sealed_ancestor_list_is_at_the_ceiling_is_refused() {
    let secret = [0xcf; 32];
    let key_old = [0xef; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let (b, _pb) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let mut root_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(10));
    root_attrs.persistence = CapPersistence::Durable;
    let cap = a
        .mint_bound(&owner, pa, 0, root_attrs)
        .expect("durable cap with a 10-call budget");
    let record = a.export_capability(&cap).expect("export");
    drop(cap);
    let mut forged = record.clone();
    forged.ancestor_record_ids = (1..=64u8)
        .map(|i| {
            let mut id = [0u8; 32];
            id[0] = i;
            id
        })
        .collect();
    forged.seal_with(&key_old);
    assert!(
        forged.seal_is_valid(&key_old),
        "setup: the at-ceiling ancestor list is sealed under the key"
    );
    let restored = b
        .restore_capability_in_process_only(&forged, &owner)
        .expect("the restore of an at-ceiling list mints");
    assert!(
        call_ok(&b, &restored, b"durable-owner"),
        "setup: the restored grant calls, so a live copy exists"
    );
    let mut child_attrs = CapAttrs::new(&["echo"]).with_budget(Budget::calls(4));
    child_attrs.persistence = CapPersistence::Durable;
    let refused = b.attenuate(&restored, child_attrs);
    assert!(
        refused.is_err(),
        "attenuating a grant whose ancestor list is at the ceiling must be refused"
    );
    let error = refused
        .expect_err("attenuating a grant whose ancestor list is at the ceiling must be refused");
    assert_eq!(error.code(), "rpc/attenuation-escalation");
    assert!(
        format!("{error}").contains("too deep"),
        "the refusal names the chain depth: {error}"
    );
}

/// Rework 12, #1 (MEDIUM). `restore_capability_with` refuses a hand-built,
/// correctly sealed record that carries a zero lease with a future deadline:
/// the parser refuses `lease_ms: Some(0)` before the claim, so the store
/// never sees the record id — before the fix the restore computed
/// `ttl_ms = Some(0)`, claimed the record, and only refused at the final
/// block ("the record's deadline has passed"), spending the claim on a
/// credential whose sealed deadline never passed. The restore runs on a
/// second kernel with the same secret and key, which never exported the
/// record and holds no pin for it, against a `MemoryRecordStore`.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_zero_lease_record_without_spending_the_claim() {
    let secret = [0xd5; 32];
    let key_old = [0xf5; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let (b, _pb) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let mut forged = record.clone();
    forged.expires_at = Some(u64::MAX / 2);
    forged.lease_ms = Some(0);
    forged.seal_with(&key_old);
    assert!(
        forged.seal_is_valid(&key_old),
        "setup: the zero-lease record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&forged, &owner, &mut store);
    assert!(
        refused.is_err(),
        "a sealed zero-lease record must be refused"
    );
    let error = refused.expect_err("a sealed zero-lease record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("a record carries a zero lease"),
        "the refusal names the zero lease: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert!(
        !store.is_restored(&forged.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 12, #2. `restore_capability_with` refuses a hand-built, correctly
/// sealed record that grants 65 methods with `rpc/persistence`, not
/// `rpc/invalid-argument`: the count ceiling (`MAX_METHODS_PER_GRANT`, 64)
/// is a record-shape invariant, so the parser refuses it before the claim
/// — before the fix the restore reported the mint's `check_method_names`
/// refusal. The restore runs on a second kernel with the same secret and
/// key, which never exported the record and holds no pin for it, against a
/// `MemoryRecordStore`.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_record_with_too_many_methods_as_persistence() {
    let secret = [0xd6; 32];
    let key_old = [0xf6; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let (b, _pb) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let mut forged = record.clone();
    forged.methods = (0..65)
        .map(|i| format!("m{i:02}"))
        .collect::<std::collections::BTreeSet<String>>();
    forged.seal_with(&key_old);
    assert!(
        forged.seal_is_valid(&key_old),
        "setup: the 65-method record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&forged, &owner, &mut store);
    assert!(
        refused.is_err(),
        "a sealed 65-method record must be refused"
    );
    let error = refused.expect_err("a sealed 65-method record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("a record grants too many methods"),
        "the refusal names the method count: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert!(
        !store.is_restored(&forged.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 12, #2. The same fault-domain rule for topics: a sealed record
/// that names 65 topics refuses as `rpc/persistence` before the claim.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_record_with_too_many_topics_as_persistence() {
    let secret = [0xd7; 32];
    let key_old = [0xf7; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let (b, _pb) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let mut forged = record.clone();
    forged.topics = Some(
        (0..65)
            .map(|i| format!("t{i:02}"))
            .collect::<std::collections::BTreeSet<String>>(),
    );
    forged.seal_with(&key_old);
    assert!(
        forged.seal_is_valid(&key_old),
        "setup: the 65-topic record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&forged, &owner, &mut store);
    assert!(refused.is_err(), "a sealed 65-topic record must be refused");
    let error = refused.expect_err("a sealed 65-topic record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("a record grants too many topics"),
        "the refusal names the topic count: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert!(
        !store.is_restored(&forged.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 12, #2. The same fault-domain rule for tool names: a sealed record
/// whose tool policy allows 65 tools refuses as `rpc/persistence` before the
/// claim.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_record_with_too_many_tools_as_persistence() {
    let secret = [0xd8; 32];
    let key_old = [0xf8; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let (b, _pb) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let mut forged = record.clone();
    let tool_names: Vec<String> = (0..65).map(|i| format!("tool{i:02}")).collect();
    let tool_refs: Vec<&str> = tool_names.iter().map(String::as_str).collect();
    forged.tool_policy = Some(ToolPolicy::allow(&tool_refs));
    forged.seal_with(&key_old);
    assert!(
        forged.seal_is_valid(&key_old),
        "setup: the 65-tool record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&forged, &owner, &mut store);
    assert!(refused.is_err(), "a sealed 65-tool record must be refused");
    let error = refused.expect_err("a sealed 65-tool record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("a record grants too many tools"),
        "the refusal names the tool count: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert!(
        !store.is_restored(&forged.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 12, #8. `restore_capability_with` refuses a hand-built, correctly
/// sealed record that names its own record id as an ancestor: the parser
/// refuses it before the claim — before the fix the record restored, its
/// attenuated child minted, and the child could never be exported
/// ("ancestor record list repeats an id"). The restore runs on a second
/// kernel with the same secret and key, which never exported the record and
/// holds no pin for it, against a `MemoryRecordStore`.
#[cfg(feature = "test-utils")]
#[test]
fn restore_capability_with_refuses_a_sealed_self_ancestor_record_without_spending_the_claim() {
    let secret = [0xd9; 32];
    let key_old = [0xf9; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let (b, _pb) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let owner = admitted(b"durable-owner");
    let mut forged = record.clone();
    forged.ancestor_record_ids = vec![record.record_id];
    forged.seal_with(&key_old);
    assert!(
        forged.seal_is_valid(&key_old),
        "setup: the self-ancestor record is sealed under the key"
    );
    let mut store = MemoryRecordStore::new();
    let refused = b.restore_capability_with(&forged, &owner, &mut store);
    assert!(
        refused.is_err(),
        "a sealed self-ancestor record must be refused"
    );
    let error = refused.expect_err("a sealed self-ancestor record must be refused");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("names its own record id"),
        "the refusal names the self-ancestor id: {error}"
    );
    assert_eq!(
        b.restored_record_count(),
        0,
        "the refused restore minted nothing"
    );
    assert!(
        !store.is_restored(&forged.record_id),
        "the refused restore spent no claim: the store still answers not-restored"
    );
}

/// Rework 12, #7. A durable mint whose sealed record would pass
/// `MAX_RECORD_BYTES` (64 KiB) is refused at mint with
/// `rpc/invalid-argument`, not at export with `rpc/persistence`: a bound
/// durable cap with 64 near-1024-byte methods mints fine under the
/// `MAX_METHODS_PER_GRANT` count ceiling, but its record is ~66 KiB, so the
/// export re-parse refused it — the grant was intact but could never be
/// exported. The refusal is before any state is consumed (no serial, no
/// meter, no cap), so a follow-up mint still works and exports.
///
/// Rework 13, #3. The no-burn assertion is the event tape, not
/// `consumed_record_count()`: that counts `consumed_records`, which only
/// `export_capability` inserts into, so it is 0 for any refused mint. The
/// mint pushes `CapMinted` only after the serial, the meter and the cap
/// are in place, so no `CapMinted` on the tape means none of them was
/// consumed.
#[cfg(feature = "test-utils")]
#[test]
fn a_durable_mint_whose_record_would_exceed_the_size_ceiling_is_refused() {
    let secret = [0xdc; 32];
    let key_old = [0xfc; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let names: Vec<String> = (0..64)
        .map(|i| format!("m{i:03}{}", "x".repeat(1020)))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut attrs = CapAttrs::new(&refs);
    attrs.persistence = CapPersistence::Durable;
    let refused = a.mint_bound(&owner, pa, 0, attrs);
    assert!(
        refused.is_err(),
        "a durable mint of 64 near-1024-byte methods must be refused"
    );
    let error = refused.expect_err("a durable mint of 64 near-1024-byte methods must be refused");
    assert_eq!(error.code(), "rpc/invalid-argument");
    assert!(
        format!("{error}").contains("would exceed its size ceiling"),
        "the refusal names the record size ceiling: {error}"
    );
    // Rework 13, #3: the live no-burn assertion is the event tape (see the
    // doc comment above) — `consumed_record_count()` cannot fail here.
    assert!(
        !a.events()
            .iter()
            .any(|event| matches!(event, Event::CapMinted { .. })),
        "the refused mint minted nothing: the event tape carries no CapMinted"
    );
    // No burn: the kernel still mints and exports a durable grant.
    let cap = a
        .mint_bound(&owner, pa, 0, durable_attrs())
        .expect("a small durable mint still works after the refusal");
    a.export_capability(&cap)
        .expect("the follow-up grant exports");
}

/// Rework 12, #7 (positive control). A durable mint with 64 short methods
/// still mints and exports: the envelope bound refuses only grants whose
/// sealed record would pass `MAX_RECORD_BYTES`, not every 64-method grant.
#[cfg(feature = "test-utils")]
#[test]
fn a_durable_mint_with_sixty_four_short_methods_mints_and_exports() {
    let secret = [0xdd; 32];
    let key_old = [0xfd; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let names: Vec<String> = (0..64).map(|i| format!("m{i:02}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut attrs = CapAttrs::new(&refs);
    attrs.persistence = CapPersistence::Durable;
    let cap = a
        .mint_bound(&owner, pa, 0, attrs)
        .expect("a durable mint of 64 short methods mints");
    a.export_capability(&cap)
        .expect("the 64-short-method grant exports");
}

/// Rework 13, #1 (MEDIUM). A durable grant near the size ceiling refuses
/// the attenuation that would push its sealed record past `MAX_RECORD_BYTES`
/// (64 KiB): the mint bound (rework 12, #7) is re-checked at every
/// attenuation with the child's ancestor list, so a grant that minted can
/// never be attenuated into one that can never be exported again. Setup
/// mirrors the reviewer's exploit sketch: 63 methods of 1024 bytes; each
/// attenuation appends one 64-hex ancestor id (~67 B, ~89 B for the first,
/// which also adds the list field itself). Two agents share the setup: a
/// twin agent `c` mints the identical grant and exports it, measuring the
/// mint-time record length (same secret, key, and serial 0, so the record
/// text is identical); agent `a`'s parent is deliberately never exported,
/// because exporting spends the grant — `export_capability` reserves the
/// chain's whole remaining budget, and a spent chain refuses any later
/// export as "the capability's grant is spent" (`src/kernel.rs:2325`)
/// before the size re-parse is even reached, so the export-first step of
/// the sketch would mask the size failure it means to demonstrate. On the
/// unexported chain the attenuated child is exportable, so the loop pins
/// the boundary rather than a hard-coded generation count: at least one
/// attenuation succeeds (the bound does not over-refuse), the crossing one
/// refuses as `rpc/invalid-argument` with the mint's message, the refused
/// attenuation mints nothing (the `CapMinted` count is unchanged), and the
/// last successful child still exports — its record within 200 B of the
/// ceiling, the probe's assumed-present content hash accounting for the
/// slack. A child attenuated past the ceiling would otherwise export-fail
/// at the re-parse with the grant intact and permanently unpersistable.
#[cfg(feature = "test-utils")]
#[test]
fn a_durable_grant_near_the_size_ceiling_refuses_the_attenuation_that_would_cross_it() {
    let secret = [0xde; 32];
    let key_old = [0xfe; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let names: Vec<String> = (0..63)
        .map(|i| format!("m{i:03}{}", "x".repeat(1020)))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut attrs = CapAttrs::new(&refs);
    attrs.persistence = CapPersistence::Durable;
    let cap = a
        .mint_bound(&owner, pa, 0, attrs.clone())
        .expect("a durable mint of 63 near-1024-byte methods mints");
    // The twin measures the mint-time record length: same secret, key,
    // and serial 0, so its record text is identical to `a`'s parent.
    let (c, pc) = keyed_agent(secret, key_old);
    let twin = c
        .mint_bound(&owner, pc, 0, attrs)
        .expect("the twin mint of 63 near-1024-byte methods mints");
    let record = c
        .export_capability(&twin)
        .expect("the near-ceiling grant exports");
    let first_len = record.to_json().len();
    assert!(
        first_len <= active_rpc::persistence::MAX_RECORD_BYTES,
        "setup: the near-ceiling record is within the ceiling (record is {first_len} bytes)"
    );
    assert!(
        first_len > active_rpc::persistence::MAX_RECORD_BYTES - 1000,
        "setup: the grant is near the ceiling (record is {first_len} bytes)"
    );
    let minted_before = a
        .events()
        .iter()
        .filter(|event| matches!(event, Event::CapMinted { .. }))
        .count();
    let mut current = cap;
    let mut successes = 0usize;
    let mut refused = false;
    for _ in 0..6 {
        let mut child_attrs = CapAttrs::new(&refs);
        child_attrs.persistence = CapPersistence::Durable;
        match a.attenuate(&current, child_attrs) {
            Ok(child) => {
                successes += 1;
                current = child;
            }
            Err(error) => {
                assert_eq!(error.code(), "rpc/invalid-argument");
                assert!(
                    format!("{error}").contains("would exceed its size ceiling"),
                    "the refusal names the record size ceiling: {error}"
                );
                refused = true;
                break;
            }
        }
    }
    assert!(
        refused,
        "an attenuation must eventually refuse past the ceiling (successes: {successes})"
    );
    assert!(
        successes >= 1,
        "at least one attenuation must succeed: the bound must not over-refuse"
    );
    assert_eq!(
        a.events()
            .iter()
            .filter(|event| matches!(event, Event::CapMinted { .. }))
            .count(),
        minted_before + successes,
        "the refused attenuation minted nothing"
    );
    let last = a
        .export_capability(&current)
        .expect("the last successful child still exports");
    let last_len = last.to_json().len();
    assert!(
        last_len <= active_rpc::persistence::MAX_RECORD_BYTES,
        "the last successful child exports within the ceiling (record is {last_len} bytes)"
    );
    assert!(
        last_len > active_rpc::persistence::MAX_RECORD_BYTES - 200,
        "the last successful child sits within one ancestor step of the ceiling (record is {last_len} bytes)"
    );
    println!(
        "near-ceiling attenuation: first_len={first_len} successes={successes} last_len={last_len}"
    );
}

/// Rework 13, #1 (MEDIUM, cross-kernel). The same ceiling reached from a
/// restored grant: a near-ceiling record exported by `a` restores on `b`,
/// and the attenuation that would push its sealed record past
/// `MAX_RECORD_BYTES` refuses the same way — `mint_restored` carries the
/// sealed ancestor list, and `attenuate` re-checks the bound on the child.
/// The loop shape mirrors the mint-path test above; the refusal code,
/// message, no-burn tape assertion and last-child export are the same.
#[cfg(feature = "test-utils")]
#[test]
fn a_restored_grant_near_the_size_ceiling_refuses_the_attenuation_that_would_cross_it() {
    let secret = [0xdf; 32];
    let key_old = [0xff; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let (b, _pb) = keyed_agent(secret, key_old);
    let owner = admitted(b"durable-owner");
    let names: Vec<String> = (0..63)
        .map(|i| format!("m{i:03}{}", "x".repeat(1020)))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut attrs = CapAttrs::new(&refs);
    attrs.persistence = CapPersistence::Durable;
    let cap = a
        .mint_bound(&owner, pa, 0, attrs)
        .expect("a durable mint of 63 near-1024-byte methods mints");
    let record = a
        .export_capability(&cap)
        .expect("the near-ceiling grant exports");
    drop(cap);
    let restored = b
        .restore_capability_in_process_only(&record, &owner)
        .expect("the near-ceiling record restores");
    let minted_before = b
        .events()
        .iter()
        .filter(|event| matches!(event, Event::CapMinted { .. }))
        .count();
    let mut current = restored;
    let mut successes = 0usize;
    let mut refused = false;
    for _ in 0..6 {
        let mut child_attrs = CapAttrs::new(&refs);
        child_attrs.persistence = CapPersistence::Durable;
        match b.attenuate(&current, child_attrs) {
            Ok(child) => {
                successes += 1;
                current = child;
            }
            Err(error) => {
                assert_eq!(error.code(), "rpc/invalid-argument");
                assert!(
                    format!("{error}").contains("would exceed its size ceiling"),
                    "the refusal names the record size ceiling: {error}"
                );
                refused = true;
                break;
            }
        }
    }
    assert!(
        refused,
        "an attenuation must eventually refuse past the ceiling (successes: {successes})"
    );
    assert!(
        successes >= 1,
        "at least one attenuation must succeed: the bound must not over-refuse"
    );
    assert_eq!(
        b.events()
            .iter()
            .filter(|event| matches!(event, Event::CapMinted { .. }))
            .count(),
        minted_before + successes,
        "the refused attenuation minted nothing"
    );
    let last = b
        .export_capability(&current)
        .expect("the last successful child still exports");
    let last_len = last.to_json().len();
    assert!(
        last_len <= active_rpc::persistence::MAX_RECORD_BYTES,
        "the last successful child exports within the ceiling (record is {last_len} bytes)"
    );
    println!("near-ceiling restored attenuation: successes={successes} last_len={last_len}");
}

/// Rework 14, #1. A durable grant over a module provider whose object
/// has no module mints fine -- the mint/attenuate size bound is not what
/// makes it unexportable -- but the export refuses `rpc/persistence`:
/// the export's own refusal still applies, so the restated claim is the
/// real contract, not universal exportability. The grant stays live
/// after the refusal: the export burns nothing before the callout.
#[cfg(feature = "test-utils")]
#[test]
fn a_durable_grant_over_a_module_provider_with_no_module_cannot_export() {
    let agent = Agent::with_secret([0x5a; 32]);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key([0xa5; 32]);
    let provider = agent
        .register(Box::new(NoModuleProvider))
        .expect("register the no-module provider");
    let owner = admitted(b"durable-owner");
    let cap = agent
        .mint_bound(&owner, provider, 0, durable_attrs())
        .expect("a durable mint over a module provider with no module still mints");
    let refused = agent.export_capability(&cap);
    assert!(
        refused.is_err(),
        "the export must refuse a grant whose module is not installed"
    );
    let error = refused.expect_err("the export must refuse a grant whose module is not installed");
    assert_eq!(error.code(), "rpc/persistence");
    assert!(
        format!("{error}").contains("is not installed on its provider"),
        "the refusal names the missing module: {error}"
    );
    assert!(
        call_ok(&agent, &cap, b"durable-owner"),
        "the refused grant is still live: the export burned nothing"
    );
}
