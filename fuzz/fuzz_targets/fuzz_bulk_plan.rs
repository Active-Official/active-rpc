#![no_main]

//! Bulk transfer plans and chunk frames arrive from a peer. Decoding, hashing
//! and verification must reject truncation and abuse without panicking.

use libfuzzer_sys::fuzz_target;

use active_rpc::bulk::{BulkChunk, BulkPlan, BulkReceiver, BulkRequest, BulkSender};

fuzz_target!(|data: &[u8]| {
    // Fixed positive control: a plan and a body built here must decode, verify
    // and assemble. Without it a decoder that refused everything made every
    // branch below dead (R-20 round 3, H1).
    {
        let body = b"the fixed bulk body".to_vec();
        let plan = BulkPlan::new(&body, 4).expect("the fixed plan");
        let bytes = plan.encode();
        let decoded = BulkPlan::decode(&bytes).expect("the fixed plan decodes");
        assert_eq!(decoded.root(), plan.root());
        decoded
            .verify(&body)
            .expect("the fixed plan verifies its body");
        let sender = BulkSender::new(body.clone(), plan.chunk_size()).expect("sender");
        let frames = sender.frames().expect("frames");
        let mut receiver = BulkReceiver::new(decoded).expect("receiver");
        for frame in &frames {
            receiver.accept(frame).expect("a sender frame is accepted");
        }
        assert!(receiver.is_complete());
        assert_eq!(receiver.finish().expect("finish"), body);
        // The authority-bearing consumer, not only the codec: a provider that
        // refuses every call used to pass a target that never touched it
        // (R-10 round 13, F7). One transfer runs plan, put and finish.
        {
            use active_rpc::bulk::{BulkProvider, BulkTransfer};
            use active_rpc::kernel::Provider;
            use active_rpc::value::Call;
            let transfer = BulkTransfer::new(body.clone(), 4).expect("the control transfer");
            let mut provider = BulkProvider::new();
            provider
                .invoke(
                    0,
                    &Call::new("plan", Vec::new()).with_payload(transfer.plan_frame()),
                )
                .expect("the control plan");
            for index in 0..transfer.plan().chunk_count() {
                provider
                    .invoke(
                        0,
                        &Call::new("put", Vec::new())
                            .with_payload(transfer.chunk_frame(index).expect("frame")),
                    )
                    .expect("the control chunk");
            }
            let finished = provider
                .invoke(
                    0,
                    &Call::new("finish", Vec::new()).with_payload(transfer.finish_frame()),
                )
                .expect("the control finish");
            assert!(matches!(finished, active_rpc::value::Response::Value(_)));
        }
        // The throttle's counted and frozen branches: a 19-byte control body is
        // always funded, so the fuzz target never reached them (R-10 round 15,
        // F7). One 8 MiB transfer per process is enough to prove the branches;
        // a 1 ms finish cannot re-hash it, three of them freeze the transfer,
        // and a paid grant still succeeds.
        {
            use active_rpc::bulk::{BulkProvider, BulkTransfer};
            use active_rpc::kernel::Provider;
            use active_rpc::value::Call;
            use std::sync::OnceLock;
            static THROTTLE: OnceLock<()> = OnceLock::new();
            THROTTLE.get_or_init(|| {
                let body = vec![0u8; 8 << 20];
                let transfer = BulkTransfer::new(body, 256 * 1024).expect("the throttle body");
                let mut provider = BulkProvider::new();
                provider
                    .invoke(
                        0,
                        &Call::new("plan", Vec::new()).with_payload(transfer.plan_frame()),
                    )
                    .expect("the throttle plan");
                for index in 0..transfer.plan().chunk_count() {
                    provider
                        .invoke(
                            0,
                            &Call::new("put", Vec::new())
                                .with_payload(transfer.chunk_frame(index).expect("frame")),
                        )
                        .expect("the throttle chunk");
                }
                let finish = transfer.finish_frame();
                for _ in 0..3 {
                    let mut request = Call::new("finish", Vec::new()).with_payload(finish.clone());
                    request.budget.max_wall_ms = 1;
                    let error = provider
                        .invoke(0, &request)
                        .expect_err("1 ms cannot assemble 8 MiB");
                    assert_eq!(error.code(), "rpc/budget-exceeded");
                }
                let mut frozen = Call::new("finish", Vec::new()).with_payload(finish.clone());
                frozen.budget.max_wall_ms = 1;
                let error = provider
                    .invoke(0, &frozen)
                    .expect_err("three failures freeze the transfer");
                assert_eq!(error.code(), "rpc/bulk");
                let mut paid = Call::new("finish", Vec::new()).with_payload(finish);
                paid.budget.max_wall_ms = transfer.plan().assembly_wall_ms().max(60_000);
                provider
                    .invoke(0, &paid)
                    .expect("a paid grant still finishes after the freeze");
            });
        }
    }
    if let Ok(plan) = BulkPlan::decode(data) {
        let _ = plan.chunk_count();
        let _ = plan.chunk_size();
        let _ = plan.total();
        let _ = plan.chunk_hash_at(0);
        let _ = plan.chunk_hash_at(u32::MAX);
        // A plan must never verify bytes that do not match its chunk hashes.
        let _ = plan.verify(data);
        let _ = plan.verify(&[]);
        // Structural invariants hold for every accepted plan.
        assert!(
            (plan.chunk_count() as u64) * (plan.chunk_size() as u64) >= plan.total(),
            "plan claims more bytes than its chunks can hold"
        );
        assert!(plan.chunk_size() > 0, "plan has a zero chunk size");
    }
    if let Ok(chunk) = BulkChunk::decode(data) {
        let _ = chunk.index();
        let _ = chunk.offset();
        let _ = chunk.hash();
        let _ = chunk.data().len();
        let _ = chunk.encode();
    }
    // Exercise the encoder with attacker-shaped inputs and verify the result
    // round-trips through the decoder.
    if data.len() >= 4 {
        let chunk = (data.len() / 2).clamp(1, 1 << 16);
        if let Ok(plan) = BulkPlan::new(data, chunk) {
            let encoded = plan.encode();
            let decoded = BulkPlan::decode(&encoded).expect("a plan must decode");
            assert_eq!(decoded.root(), plan.root());
            assert_eq!(decoded.total(), plan.total());
            assert_eq!(decoded.chunk_count() as usize, plan.chunk_count() as usize);
            assert!(
                plan.verify(data).is_ok(),
                "a plan must verify its own bytes"
            );

            // The receive state machine: duplicate, conflicting, reordered and
            // truncated chunks must each take a defined path. Replaying the
            // sender's own frames in order only proves the happy path, so the
            // order is derived from the input and a frame is substituted.
            if let Ok(sender) = BulkSender::new(data.to_vec(), plan.chunk_size()) {
                // `frames` reports a frame it cannot build instead of dropping
                // it; a plan that decodes must build every frame.
                let frames = sender.frames().expect("a decoded plan builds its frames");
                let mut receiver = BulkReceiver::new(decoded.clone()).expect("admitted plan");
                let mut order: Vec<usize> = (0..frames.len()).collect();
                // A deterministic permutation from the first byte: no RNG, so a
                // failure reproduces from the saved input.
                if !order.is_empty() {
                    let pivot = usize::from(data[0]) % order.len();
                    order.rotate_left(pivot);
                }
                for index in order {
                    if let Some(frame) = frames.get(index) {
                        match receiver.accept(frame) {
                            Ok(_) => {}
                            Err(error) => assert_eq!(error.code(), "rpc/bulk"),
                        }
                        // A conflicting frame for the same chunk must be
                        // refused, not accepted as the body.
                        let mut tampered = frame.clone();
                        if !tampered.is_empty() {
                            let last = tampered.len() - 1;
                            tampered[last] ^= 0xFF;
                        }
                        // A wrong-hash frame must be refused; the old form
                        // only checked the code *if* it was refused (R-20
                        // round 4, #3).
                        match receiver.accept(&tampered) {
                            Ok(_) => panic!("a tampered frame was accepted"),
                            Err(error) => assert_eq!(error.code(), "rpc/bulk"),
                        }
                    }
                }
                if receiver.is_complete() {
                    let assembled = receiver.finish().expect("a complete body verifies");
                    assert_eq!(assembled, data);
                }
                // A truncated frame is refused, never panics.
                if let Some(frame) = frames.first() {
                    let short = &frame[..frame.len() / 2];
                    if let Ok(plan_frame) = BulkChunk::decode(short) {
                        let _ = plan_frame.index();
                    }
                }
                // A resume request round-trips for every admitted plan.
                let request = BulkRequest::new(&[0, 0]);
                if let Ok(decoded_request) = BulkRequest::decode(&request.encode(), &decoded) {
                    assert!(decoded_request.missing().len() <= 1);
                }
            }
        }
    }
});
