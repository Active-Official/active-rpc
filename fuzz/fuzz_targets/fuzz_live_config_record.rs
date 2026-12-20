#![no_main]

//! Live-config journal records: a hostile record body must decode or be
//! refused, never panic, and a decoded record must verify only when its
//! chain hashes and fields agree.
//!
//! Invariants under test:
//!
//! 1. `journal_record_from_bytes` is total over arbitrary bytes: it returns a
//!    record or a `live/*` refusal, never a panic or an allocation blow-up.
//! 2. The receipt and snapshot hash views are total over a decoded record.
//! 3. A one-record chain verifies only when the stored receipt hash, the
//!    genesis link and the minted-generation snapshot all agree; a decoded
//!    record that fails the chain is refused, never a panic.

use libfuzzer_sys::fuzz_target;

use active_rpc::live_config::{
    journal_record_from_bytes, verify_chain, JournalRecord, LiveOutcome,
};

/// The fixed first record: a real applied generation with its snapshot.
const CONTROL: &[u8] = include_bytes!("../corpus/fuzz_live_config_record/applied-gen1.bin");

fn control() -> JournalRecord {
    journal_record_from_bytes(CONTROL).expect("the fixed record decodes")
}

fuzz_target!(|data: &[u8]| {
    // Fixed positive control: the decoder accepts a real applied record and
    // the one-record chain verifies. Without it a decoder that refused every
    // input would leave every branch below dead.
    let fixed = control();
    assert_eq!(fixed.receipt.sequence, 1);
    assert_eq!(fixed.receipt.outcome, LiveOutcome::Applied);
    assert!(
        fixed.snapshot.is_some(),
        "an applied record keeps its snapshot"
    );
    verify_chain(std::slice::from_ref(&fixed)).expect("the fixed record verifies");

    if data.is_empty() {
        return;
    }
    let Ok(record) = journal_record_from_bytes(data) else {
        return;
    };
    // The hash views are total over a decoded record.
    let payload_hash = record
        .snapshot
        .as_ref()
        .map(|payload| payload.computed_hash());
    let _ = record.receipt.computed_hash();
    let _ = record.receipt.computed_hash_with_snapshot_hash(
        payload_hash.as_ref().and_then(|hash| hash.as_deref().ok()),
    );
    // A one-record chain either verifies or is refused; it never panics.
    if verify_chain(std::slice::from_ref(&record)).is_ok() {
        // A verified one-record chain is the first record: the genesis link,
        // and the stored hash matches the fields and the snapshot
        // (verify_chain checked the last). A first record may be an applied
        // mint (with its snapshot) or a NoOp/Rejected decision (without one);
        // a RolledBack record needs a prior minted generation and cannot
        // verify alone.
        assert_eq!(record.receipt.sequence, 1);
        assert_eq!(
            record.receipt.prev_receipt_hash,
            active_rpc::live_config::GENESIS_RECEIPT_HASH
        );
        match record.receipt.outcome {
            LiveOutcome::Applied => assert!(record.snapshot.is_some()),
            LiveOutcome::NoOp | LiveOutcome::Rejected => {
                assert!(record.snapshot.is_none());
                assert_eq!(
                    record.receipt.generation_after,
                    record.receipt.generation_before
                );
                assert_eq!(
                    record.receipt.result_hash_after,
                    record.receipt.result_hash_before
                );
            }
            LiveOutcome::RolledBack => {
                panic!("a one-record chain cannot verify a rollback")
            }
        }
    }
});
