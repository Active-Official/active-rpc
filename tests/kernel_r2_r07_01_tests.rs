//! R2-R07-01: a stale provider drop queued by a tombstone deletes a live
//! module re-minted for the same object.
//!
//! Reproduction probes, written fresh against HEAD cbc63d5. The exact path
//! (audit round 2, R-07 providers):
//!
//! 1. Mint a durable cap on object 0, export it (the export pins the
//!    object), drop the handle. The record is pinned, so no drop is queued
//!    yet (`drop_record` sees the pin).
//! 2. `tombstone_record` releases the pin and queues
//!    `(provider, 0, cap)` in `deferred_drops` — tombstoning does not flush.
//! 3. Mint a fresh cap for the same object. It succeeds: the object is
//!    still alive in the provider.
//! 4. Queue a `stats` call on the fresh cap, then `run()`. `run()` calls
//!    `flush_drops()` before dispatching the batch, `deliver_pending_drops`
//!    calls `ModuleProvider::on_drop(0, …)` unconditionally, the module is
//!    removed, and the fresh call fails `provider/object`.
//!
//! The drop's meaning is "the last capability on this object is gone". A
//! re-mint (test 1) or a fresh export pin (test 2) after the drop was queued
//! makes that false again, so the queued entry is stale and delivery must
//! skip it. The fix belongs in `deliver_pending_drops`, the one choke point
//! every provider shares — including `BulkProvider::on_drop`, which deletes
//! the object's transfers, completed bodies and digest replies on a stale
//! drop the same way.
//!
//! A plain handle drop is NOT a second reproduction shape: `enqueue_or_apply`
//! delivers a queued drop synchronously when the kernel borrow is free, so
//! the module is legitimately gone before any re-mint can interleave. Test 4
//! pins that behaviour instead.

use active_infinity::{InfinityModule, Inode};
use active_rpc::cap::CapAttrs;
use active_rpc::domain::ModuleProvider;
#[cfg(feature = "test-utils")]
use active_rpc::identity::{IdentityPolicy, PeerIdentity};
#[cfg(feature = "test-utils")]
use active_rpc::value::Value;
use active_rpc::Agent;
#[cfg(feature = "test-utils")]
use active_rpc::{Budget, CapHandle, CapPersistence, LaneId};

#[cfg(feature = "test-utils")]
fn admitted(certificate: &[u8]) -> active_rpc::AdmittedIdentity {
    let peer = PeerIdentity::from_certificate_for_test(certificate);
    IdentityPolicy::default()
        .admit(Some(&peer), true)
        .expect("admit")
}

fn module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str("app".to_string()));
    module.set_root(Some(root));
    module
}

/// Agent + registered module provider, durable caps enabled.
#[cfg(feature = "test-utils")]
fn durable_agent() -> (Agent, active_rpc::ProviderId, u64) {
    let mut provider = ModuleProvider::new();
    let object = provider.install(module()).expect("install");
    let agent = Agent::with_secret([0x71; 32]);
    agent.set_durable_capabilities(true);
    agent.set_record_seal_key([0x96; 32]);
    let id = agent
        .register(Box::new(provider))
        .expect("register provider");
    (agent, id, object)
}

fn plain_agent() -> (Agent, active_rpc::ProviderId, u64) {
    let mut provider = ModuleProvider::new();
    let object = provider.install(module()).expect("install");
    let agent = Agent::with_secret([0x71; 32]);
    let id = agent
        .register(Box::new(provider))
        .expect("register provider");
    (agent, id, object)
}

#[cfg(feature = "test-utils")]
fn stats(agent: &Agent, cap: &CapHandle, lane: LaneId) -> Result<Value, active_rpc::Error> {
    let promise = agent.call(lane, cap, "stats", Vec::new()).expect("queued");
    agent.run();
    promise.value()
}

/// REPRO (R2-R07-01, the finding's exact path): mint a durable cap, export
/// it, drop the handle, tombstone the record, re-mint the same object, and
/// call `stats` on the fresh cap. Pre-fix the queued drop deletes the live
/// module and the fresh call fails `provider/object`.
#[cfg(feature = "test-utils")]
#[test]
fn stale_drop_after_tombstone_does_not_kill_live_remint() {
    let (agent, id, object) = durable_agent();
    let owner = admitted(b"r2r0701-owner");
    let mut attrs = CapAttrs::new(&["stats"]);
    attrs.persistence = CapPersistence::Durable;
    let cap = agent
        .mint_bound(&owner, id, object, attrs)
        .expect("durable cap");
    let record = agent.export_capability(&cap).expect("export");
    let old = cap.id();
    drop(cap);
    // Pinned: no drop queued yet, and none delivered.
    assert!(
        agent.take_drops(id).is_empty(),
        "the pinned object was reclaimed"
    );
    // Tombstoning queues the drop but does not flush it.
    agent.tombstone_record(record.record_id).expect("tombstone");
    // The object is alive in the provider, so the re-mint succeeds.
    let mut attrs = CapAttrs::new(&["stats"]);
    attrs.persistence = CapPersistence::Durable;
    let fresh = agent
        .mint_bound(&owner, id, object, attrs)
        .expect("re-mint after tombstone");
    let lane = agent
        .create_lane("r2r0701", Budget::default())
        .expect("lane");
    let promise = agent
        .call_as(Some(owner.identity()), lane, &fresh, "stats", Vec::new())
        .expect("queued");
    // `run()` flushes drops before dispatching the batch: the stale entry
    // must be skipped here, not delivered.
    agent.run();
    let drops = agent.take_drops(id);
    assert!(
        drops.is_empty(),
        "stale drop deleted the live module: {drops:?} (old cap {old:?})"
    );
    match promise.value() {
        Ok(Value::Map(_)) => {}
        other => panic!("fresh call after re-mint must answer stats, got {other:?}"),
    }
}

/// REPRO (R2-R07-01, pin-only shape): after the tombstone queues the drop,
/// a fresh export re-pins the object and its handle is dropped before any
/// `run()`. At delivery time no live record names the object, but the pin
/// does — the drop is stale either way and must be skipped. (The release
/// path flushes synchronously on the handle drop, so delivery happens there,
/// not at the later `run()`; the check in `deliver_pending_drops` covers
/// both triggers.)
#[cfg(feature = "test-utils")]
#[test]
fn stale_drop_after_tombstone_does_not_kill_pinned_reexport() {
    let (agent, id, object) = durable_agent();
    let owner = admitted(b"r2r0701-owner");
    let mut attrs = CapAttrs::new(&["stats"]);
    attrs.persistence = CapPersistence::Durable;
    let cap = agent
        .mint_bound(&owner, id, object, attrs)
        .expect("durable cap");
    let record = agent.export_capability(&cap).expect("export");
    let old = cap.id();
    drop(cap);
    assert!(
        agent.take_drops(id).is_empty(),
        "the pinned object was reclaimed"
    );
    agent.tombstone_record(record.record_id).expect("tombstone");
    // Re-mint, re-export (fresh pin), drop the handle: no new drop is
    // queued (pinned), and the stale entry from the tombstone must not
    // fire while the pin holds.
    let mut attrs = CapAttrs::new(&["stats"]);
    attrs.persistence = CapPersistence::Durable;
    let second = agent
        .mint_bound(&owner, id, object, attrs)
        .expect("re-mint after tombstone");
    let _second_record = agent.export_capability(&second).expect("export second");
    drop(second);
    agent.run();
    let drops = agent.take_drops(id);
    assert!(
        drops.is_empty(),
        "stale drop deleted the pinned module: {drops:?} (old cap {old:?})"
    );
    // The module is still there: a fresh mint after the run answers stats.
    let fresh = agent
        .mint(id, object, CapAttrs::new(&["stats"]))
        .expect("mint after skipped drop");
    let lane = agent
        .create_lane("r2r0701", Budget::default())
        .expect("lane");
    match stats(&agent, &fresh, lane) {
        Ok(Value::Map(_)) => {}
        other => panic!("call after skipped drop must answer stats, got {other:?}"),
    }
}

/// Guard: tombstoning with no re-mint still delivers the drop — the fix must
/// skip stale entries, not stop delivering live ones. (Mirrors
/// `a_tombstone_after_the_handle_is_dropped_releases_the_pin` in
/// `capability_record_tests.rs`.)
#[cfg(feature = "test-utils")]
#[test]
fn tombstone_without_remint_still_delivers_drop() {
    let (agent, id, object) = durable_agent();
    let owner = admitted(b"r2r0701-owner");
    let mut attrs = CapAttrs::new(&["stats"]);
    attrs.persistence = CapPersistence::Durable;
    let cap = agent
        .mint_bound(&owner, id, object, attrs)
        .expect("durable cap");
    let record = agent.export_capability(&cap).expect("export");
    let old = cap.id();
    drop(cap);
    let _ = agent.take_drops(id);
    agent.tombstone_record(record.record_id).expect("tombstone");
    agent.run();
    let drops = agent.take_drops(id);
    assert!(
        drops
            .iter()
            .any(|(dropped, cap)| *dropped == object && *cap == old),
        "a tombstoned record kept its object pinned: {drops:?}"
    );
}

/// Guard: dropping the last plain capability still delivers the drop. A
/// release flushes synchronously when the kernel borrow is free, so the
/// module is legitimately gone before any later re-mint — this pins that
/// behaviour, it is not a stale-drop shape.
#[test]
fn plain_handle_drop_without_remint_still_delivers_drop() {
    let (agent, id, object) = plain_agent();
    let cap = agent
        .mint(id, object, CapAttrs::new(&["stats"]))
        .expect("cap");
    let old = cap.id();
    drop(cap);
    agent.run();
    let drops = agent.take_drops(id);
    assert!(
        drops
            .iter()
            .any(|(dropped, cap)| *dropped == object && *cap == old),
        "dropping the last capability lost the provider drop: {drops:?}"
    );
}
