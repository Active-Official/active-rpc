//! Shared helpers for the `fuzz_tcp_framing` target.
//!
//! The retry helper lives here — not in the fuzz target binary — because a
//! `#![no_main]` fuzz binary cannot link a `#[cfg(test)]` test harness on
//! this toolchain (MSVC link `LNK1561: entry point must be defined`), so
//! the regression tests for the retry helper can only run from a library
//! target: `cargo +nightly test --manifest-path fuzz/Cargo.toml --lib`.

use std::time::Duration;

use active_rpc::transport::TcpTransport;

/// Connect the fixed control client, retrying a transient stall: a loopback
/// connect is instant on an idle machine, but a loaded CI runner can stall
/// one past its 2 s deadline, and a single stalled control connect used to
/// fail the whole campaign as a "crash" (nightly fuzz_tcp_framing: three
/// inputs, :73 and :80). A persistent failure still fails loudly.
pub fn control_connect(address: &str, what: &'static str) -> TcpTransport {
    control_connect_with(address, what, |address| {
        TcpTransport::connect_with_timeout(address, Duration::from_secs(2))
    })
}

/// The retry loop behind [`control_connect`], factored out so the retry
/// itself is unit-testable: the test below drives it with an attempt
/// closure that fails twice and then succeeds, which a real loopback
/// connect cannot be made to do deterministically.
pub fn control_connect_with<F>(address: &str, what: &'static str, mut attempt: F) -> TcpTransport
where
    F: FnMut(&str) -> Result<TcpTransport, active_rpc::Error>,
{
    let mut last = None;
    for _ in 0..3 {
        match attempt(address) {
            Ok(client) => return client,
            Err(error) => {
                last = Some(error);
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    panic!(
        "{what}: {}",
        last.map(|e| e.to_string()).unwrap_or_default()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use active_rpc::transport::{bind_loopback, read_frame, write_frame};
    use active_rpc::wire::{Envelope, WireLimits};
    use active_rpc::Value;

    /// Test-only server: accept two connections and answer each ping with
    /// pong. The production `serve_two` stays in the fuzz target binary
    /// (the TEST-06 guard greps the target source for it), so the retry
    /// tests drive their own minimal server here instead.
    fn serve_two_pong(listener: std::net::TcpListener) {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            let Ok(Some(body)) = read_frame(&mut stream, &WireLimits::default()) else {
                return;
            };
            let Ok(request) = Envelope::decode(&body) else {
                return;
            };
            let answer = Envelope::response(request.request_id, Value::text("pong"));
            let _ = write_frame(&mut stream, &answer.encode().expect("encode"));
        }
    }

    #[test]
    fn control_connect_retries_transient_failures_then_succeeds() {
        let (listener, address) = bind_loopback().expect("the test listener binds");
        let served = std::thread::spawn(move || serve_two_pong(listener));
        let mut attempts = 0;
        let mut client = control_connect_with(&address, "the test client connects", |address| {
            attempts += 1;
            if attempts < 3 {
                Err(active_rpc::Error::Transport(
                    "simulated transient stall".to_string(),
                ))
            } else {
                TcpTransport::connect_with_timeout(address, Duration::from_secs(2))
            }
        });
        let response = client
            .call(&Envelope::request(1, "ping", vec![]))
            .expect("the retried client answers");
        assert_eq!(response.first_value(), Some(&Value::text("pong")));
        assert_eq!(
            attempts, 3,
            "the first two attempts fail, the third succeeds"
        );
        drop(client);
        let mut second = control_connect(&address, "the test second client connects");
        let response = second
            .call(&Envelope::request(2, "ping", vec![]))
            .expect("the second client answers");
        assert_eq!(response.first_value(), Some(&Value::text("pong")));
        drop(second);
        served.join().expect("the test server thread");
    }

    #[test]
    #[should_panic(expected = "the test client connects")]
    fn control_connect_fails_loudly_after_three_attempts() {
        let (listener, address) = bind_loopback().expect("the test listener binds");
        drop(listener);
        control_connect(&address, "the test client connects");
    }
}
