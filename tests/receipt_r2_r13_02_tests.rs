//! R2-R13-02: a path swap between the append's validation and its write must
//! never land an acknowledged batch in the wrong file.
//!
//! The append validates the log by path, then encodes the batch (hundreds of
//! milliseconds for a large batch), then used to open the log for writing by
//! path again — so a local user with directory write who swapped the log path
//! for an empty decoy mid-encode made the whole batch land in the decoy while
//! the append returned `Ok` and claimed the batch landed. The append now
//! writes through one handle opened after the encode and verified against the
//! validated state, so a swap before the open is refused and a swap after it
//! cannot redirect the write.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use active_rpc::receipts::Decision;
use active_rpc::{Receipt, ReceiptLog};

fn sandbox(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "active-rpc-r2-r13-02-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|e| e.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("sandbox");
    dir
}

fn receipt(sequence: u64, at_ms: u64) -> Receipt {
    Receipt {
        sequence,
        cap: "0123456789abcdef".to_string(),
        method: "echo".to_string(),
        at_ms,
        decision: Decision::Admitted,
        mac: [0u8; 32],
        caller: None,
    }
}

fn batch(start_seq: u64, start_ms: u64, n: u64) -> Vec<Receipt> {
    (0..n)
        .map(|i| receipt(start_seq + i, start_ms + i))
        .collect()
}

fn build_log(path: &std::path::Path, n: u64) -> ReceiptLog {
    let log = ReceiptLog::create(path).expect("create");
    let mut seq = 1u64;
    while seq <= n {
        let take = (n - seq + 1).min(2000);
        log.append_all(&batch(seq, seq, take))
            .expect("batch append");
        seq += take;
    }
    log
}

fn lock_path_of(log: &std::path::Path) -> PathBuf {
    let name = log
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "receipts".to_string());
    log.with_file_name(format!("{name}.lock"))
}

/// A path swap during a large append either lands the batch in the validated
/// file or is refused — never an `Ok` with the batch nowhere (R2-R13-02).
///
/// The swapper swaps once, 1 ms after the writer's lock appears: the lock is
/// created at the start of the append and the 50,000-receipt encode runs for
/// tens of milliseconds, so the swap lands inside the append on any host. A
/// longer delay could outlast a fast runner's encode and swap only after the
/// append had already returned, which made the test pass vacuously. The
/// swapper reports the swap through a channel before holding the empty decoy
/// at the path until the append returns, so the write's open deterministically
/// meets the decoy. Three rounds: the property must hold in every round, and
/// at least one round must have swapped in-window, so the test cannot pass
/// vacuously by the swapper never running during the append.
#[test]
fn a_path_swap_during_append_is_never_silently_lost() {
    let mut swapped_rounds = 0;
    for round in 0..3 {
        let dir = sandbox(&format!("r{round}"));
        let path = dir.join("log.arrl");
        let log = build_log(&path, 200);
        assert_eq!(log.records().expect("records").len(), 200);
        let saved = dir.join("saved.arrl");
        let stop = Arc::new(AtomicBool::new(false));
        let lock_path = lock_path_of(&path);
        let (swap_tx, swap_rx) = mpsc::channel::<()>();
        let st = Arc::clone(&stop);
        let (rp, sv) = (path.clone(), saved.clone());
        let swapper = std::thread::spawn(move || {
            // The lock exists only while the append is running: build_log
            // removes it when its last append finishes.
            for _ in 0..10_000 {
                if st.load(Ordering::SeqCst) || lock_path.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_micros(200));
            }
            std::thread::sleep(Duration::from_millis(1));
            let mut swapped = false;
            if !st.load(Ordering::SeqCst) && rp.exists() {
                let _ = std::fs::rename(&rp, &sv);
                let _ = std::fs::File::create(&rp);
                swapped = true;
                let _ = swap_tx.send(());
            }
            while !st.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            // Restore the real log over the decoy, but only if we swapped:
            // removing the path otherwise would delete the real log.
            if swapped {
                let _ = std::fs::remove_file(&rp);
                let _ = std::fs::rename(&sv, &rp);
            }
        });

        let result = log.append_all(&batch(201, 201, 50_000));
        // The swap is in-window only if it was reported before the append
        // returned; the swapper still holds the decoy at the path until it is
        // told to stop, so a decoy length read now is the file the batch would
        // have landed in — but only when the swap happened during the append;
        // otherwise the path still holds the real log.
        let did_swap = swap_rx.try_recv().is_ok();
        let decoy_len = if did_swap {
            std::fs::metadata(&path)
                .map(|m| m.len())
                .unwrap_or(u64::MAX)
        } else {
            0
        };
        stop.store(true, Ordering::SeqCst);
        swapper.join().expect("swapper joins");
        if did_swap {
            swapped_rounds += 1;
        }
        // The real log is back at the path: the batch is either all there
        // (the write went to the validated file) or all absent (refused
        // before anything was written) — never acknowledged and absent.
        let count = log.records().expect("records").len();
        match &result {
            Ok(()) => {
                assert_eq!(
                    decoy_len, 0,
                    "round {round}: the batch landed in the decoy at the path"
                );
                assert_eq!(
                    count, 50_200,
                    "round {round}: append returned Ok but the batch is not in the log"
                );
            }
            Err(err) => {
                assert_eq!(
                    count, 200,
                    "round {round}: a refused append left a partial batch: {err}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert!(
        swapped_rounds > 0,
        "the swapper never swapped; the test proved nothing"
    );
}
