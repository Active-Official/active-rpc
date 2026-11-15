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
use active_rpc::cap::{CapAttrs, CapPersistence};
#[cfg(feature = "test-utils")]
use active_rpc::identity::{IdentityPolicy, PeerIdentity};
#[cfg(feature = "test-utils")]
use active_rpc::kernel::Provider;
#[cfg(feature = "test-utils")]
use active_rpc::persistence::MemoryRecordStore;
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
    agent.rotate_record_seal_key(new);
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
        .restore_capability_with(&record, &owner, Some(&mut store))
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
    // re-sealed record restores after the previous key is retired.
    let secret = [0x78; 32];
    let key_old = [0x98; 32];
    let key_new = [0x99; 32];
    let key_foreign = [0x9b; 32];
    let (a, pa) = keyed_agent(secret, key_old);
    let record = export_one(&a, pa);
    let (b, _pb) = rotated_agent(secret, key_old, key_new);
    let resealed = b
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
    // The re-sealed record restores on an agent that never held the old key.
    b.retire_previous_record_seal_key();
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
    let refused = b.reseal_capability_record(&forged);
    assert!(refused.is_err(), "a foreign-sealed record is refused");
    assert_eq!(
        refused
            .expect_err("a foreign-sealed record is refused")
            .code(),
        "rpc/persistence"
    );
    let mut unsealed = record.clone();
    unsealed.seal = None;
    let refused = b.reseal_capability_record(&unsealed);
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
    let (b, _pb) = rotated_agent(secret, key_old, key_new);
    // The centrally stored record migrates first, and restores after retire.
    let resealed = b
        .reseal_capability_record(&record)
        .expect("the stored record re-seals");
    b.retire_previous_record_seal_key();
    let (c, _pc) = keyed_agent(secret, key_new);
    let owner = admitted(b"durable-owner");
    let migrated = c
        .restore_capability_in_process_only(&resealed, &owner)
        .expect("the re-sealed record restores after the retire");
    assert!(call_ok(&c, &migrated, b"durable-owner"));
    // The outstanding record itself still restores on the rotated agent
    // while the window is open — on a fresh window, since this agent retired.
    let (d, _pd) = rotated_agent(secret, key_old, key_new);
    let restored = d
        .restore_capability_in_process_only(&record, &owner)
        .expect("the outstanding record restores under the previous key");
    assert!(call_ok(&d, &restored, b"durable-owner"));
    let re_export = d.export_capability(&restored);
    assert!(re_export.is_err(), "a restored grant cannot be re-exported");
    assert_eq!(
        re_export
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
