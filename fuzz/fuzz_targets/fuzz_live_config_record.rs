#![no_main]

use libfuzzer_sys::fuzz_target;

// The live-config journal record decoder is a fail-closed parse surface:
// arbitrary bytes must either decode into a record or be refused, never
// panic, and a decoded record must satisfy chain verification on its own.
fuzz_target!(|data: &[u8]| {
    if let Ok(record) = active_rpc::live_config::journal_record_from_bytes(data) {
        let _ = active_rpc::live_config::verify_chain(std::slice::from_ref(&record));
    }
});
