//! R2-R08B-09: bytes the adapters drop are charged to the per-call grant
//! but never to the cumulative capability/lane meter.
//!
//! The kernel's cumulative meter saw only two numbers per call — the queued
//! argument bytes and the returned value's `wire_size()`. Everything the
//! adapter read and discarded was invisible to it: MCP notification frames
//! skipped while waiting for the answer (up to 16 frames x 1 MiB per call,
//! all counted against the per-call grant via `spent` but never reported
//! upward), and HTTP response headers + status line (up to 64 KiB per call,
//! subtracted from the per-call body cap via `header_bytes` but never
//! reported upward). A peer that maximised dropped bytes on every call
//! moved ~1 MiB per call through a lane whose meter advanced by tens of
//! bytes (audit: 10 calls, `lane.bytes=220` against a 1 MiB ceiling, ~9 MiB
//! of notifications on the wire; 20 calls, `lane.bytes=320`, ~1.2 MiB of
//! headers).
//!
//! The fix gives `Provider::invoke` a way to return the bytes it moved but
//! did not return: `Response::Counted { value, dropped_bytes }`. The MCP
//! adapter reports the skipped notification frames, the HTTP adapter
//! reports the response head, and dispatch charges `value.wire_size() +
//! dropped_bytes` to the meter in one egress charge.
//!
//! Rework 1 (review of the fix): the count was discarded on every refusal
//! path, so a peer that always refused moved bytes for free. Dispatch now
//! calls `Provider::invoke_measured`, which returns the dropped count
//! alongside the outcome, and charges it on every exit -- success,
//! refusal and shape refusal alike -- before the value gates. The MCP
//! answer line's bytes beyond the value are charged too (F2): the adapter
//! reports the line length and the caller adds `line_len -
//! value.wire_size()`. One hostile endpoint can still burn a shared
//! capability's whole cumulative budget in one call (F3): `Budget.max_bytes`
//! is both the per-call grant and the cumulative ceiling, so size it for
//! the endpoint's framing -- see `docs/spec/wire.md`.
//!
//! The two repro tests are the audit's probe shapes with the assertions
//! flipped: pre-fix every call succeeds and the meter stays near zero, so
//! they fail pre-fix; post-fix the lane refuses once the ceiling is
//! crossed. The direct-invoke tests cannot compile against the pre-fix
//! tree (they use the new `Response` variant), so their pre-fix column is
//! proven by the temporary probe file (same shapes, existing API, passing
//! pre-fix) and by the negative control below.
//!
//! Cross-platform: the MCP half uses an in-process fake transport and the
//! HTTP half uses a loopback TCP server; both run on Windows native and
//! Linux Docker.
//!
//! Rework 2 (review of `fc067c7`, NOT CLEAN — 2 HIGH / 1 MEDIUM): F1 —
//! the value's own bytes were uncharged on every kernel refusal after
//! the provider ran, so a shape-refused 2,000-item answer moved ~18 KiB
//! for a meter charge of 0; dispatch now charges `value.wire_size()`
//! before any shape, depth or redaction refusal, including a value the
//! invoke arm refused at the wall/depth ceilings. F2 — a failed dropped
//! charge was swallowed and non-sticky, so later calls kept moving
//! `max_bytes` each; the failure is now counted (`budget_exhaustions` /
//! `BudgetExhausted`) and sticks the lane (`Lane::byte_exhausted`),
//! refused in prepare before the provider runs. The stick is kinded:
//! a failed dropped charge always sticks, while a failed value charge
//! sticks only on cumulative exhaustion — a reply larger than the
//! grant's whole ceiling is a per-call refusal, not exhaustion (round
//! 31, F1: the first gate run failed that standing test, which this
//! refinement fixes). F3 — the handshake's
//! skipped frames were uncharged and unbounded (the accumulator was
//! reset by the second call and never read); `request_within` no longer
//! resets it, and the handshake refuses past 2 MiB of skipped frames.
//! The old second-call comments that said the peer "moved bytes for
//! free" were wrong — the transport moves the bytes on every call the
//! provider runs; only the meter stopped — and are corrected here, with
//! a third call in each flood test proving the sticky refusal. 18 tests
//! total (12 + 6 new: the two F1 shape tests, the F1 depth-stash test,
//! the F3 handshake test, and the two refined-F2 stick-rule tests).
//!
//! Rework 3 (review of `7b70868`, NOT CLEAN — 1 MEDIUM): F1 — a failed
//! egress charge against one capability's meter stuck the whole lane
//! (`Lane::byte_exhausted`), so one narrow capability's cumulative
//! exhaustion refused every later call on the lane, including unrelated
//! capabilities and local providers. The exhaustion now marks the meter
//! that refused (`BudgetMeter::byte_exhausted`), and prepare refuses
//! only calls whose capability chain contains a stuck meter; the lane
//! flag is reserved for a failure of the lane itself. Deliberate trade,
//! documented on the lane flag: a lane-level cumulative failure still
//! refuses affordable later replies — "a refused charge may refuse
//! later calls on the same lane". 20 tests total (18 + 2 new: the two
//! narrow-cap-still-runs tests below).

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use active_rpc::budget::Budget;
use active_rpc::cap::CapAttrs;
use active_rpc::kernel::{Agent, Provider};
use active_rpc::tool::{HttpTool, McpSession, McpTransport};
use active_rpc::value::{Arg, Call, Response, Value};
use serde_json::{json, Value as Json};

/// A fake MCP transport that answers initialize/tools/list from canned JSON
/// and, for tools/call, emits `notify_count` progress notifications of
/// `notify_bytes` each before the answer. Copied from the audit probe.
/// Rework 1: `error_code` answers with a JSON-RPC error instead of a
/// result, `result_items` answers with a wide `result.items` array, and
/// `answer_pad` adds an ignored top-level member of that many bytes to the
/// answer line.
/// Rework 2 (refined F2): `first_result_items` answers wide only on the
/// first tools/call, so a test can follow an oversize refusal with a
/// small call on the same lane.
struct FakeTransport {
    queue: VecDeque<String>,
    notify_count: usize,
    notify_bytes: usize,
    error_code: Option<i64>,
    result_items: Option<usize>,
    /// Wide `result.items` count for the FIRST tools/call answer only;
    /// later calls use `result_items` (or the small default). For the
    /// oversize-value test: the first answer is wide, the follow-up is
    /// small, on the same lane and capability.
    first_result_items: Option<usize>,
    /// tools/call frames served so far, counted from 1: the first call
    /// is the one `first_result_items` applies to.
    tools_calls: usize,
    answer_pad: usize,
    /// Notifications emitted before the `initialize` answer, for the
    /// handshake-flood test (rework 2, F3): a hostile server can push
    /// skipped frames before any capability exists.
    hs_notify_count: usize,
    hs_notify_bytes: usize,
    /// Counts `tools/call` frames the transport sent, so a test can prove
    /// a sticky refusal never reached the provider (rework 2, F2).
    call_counter: Option<Arc<AtomicUsize>>,
    /// Counts frames the transport handed out, so a test can prove a
    /// handshake flood was refused early rather than read whole (rework 2, F3).
    recv_counter: Option<Arc<AtomicUsize>>,
}

impl FakeTransport {
    fn new(notify_count: usize, notify_bytes: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            notify_count,
            notify_bytes,
            error_code: None,
            result_items: None,
            first_result_items: None,
            tools_calls: 0,
            answer_pad: 0,
            hs_notify_count: 0,
            hs_notify_bytes: 0,
            call_counter: None,
            recv_counter: None,
        }
    }

    fn with_error_code(mut self, code: i64) -> Self {
        self.error_code = Some(code);
        self
    }

    fn with_result_items(mut self, count: usize) -> Self {
        self.result_items = Some(count);
        self
    }

    fn with_first_call_items(mut self, count: usize) -> Self {
        self.first_result_items = Some(count);
        self
    }

    fn with_answer_pad(mut self, pad: usize) -> Self {
        self.answer_pad = pad;
        self
    }

    fn with_handshake_notifications(mut self, count: usize, bytes: usize) -> Self {
        self.hs_notify_count = count;
        self.hs_notify_bytes = bytes;
        self
    }

    fn with_call_counter(mut self, counter: Arc<AtomicUsize>) -> Self {
        self.call_counter = Some(counter);
        self
    }

    fn with_recv_counter(mut self, counter: Arc<AtomicUsize>) -> Self {
        self.recv_counter = Some(counter);
        self
    }
}

impl McpTransport for FakeTransport {
    fn send_line(&mut self, line: &str) -> active_rpc::Result<()> {
        use active_rpc::error::Error;
        let request: Json = serde_json::from_str(line).map_err(|_| Error::Provider {
            code: "mcp/bad-json".to_string(),
        })?;
        let Some(id) = request.get("id").cloned() else {
            return Ok(()); // notification: no answer
        };
        let method = request.get("method").and_then(Json::as_str).unwrap_or("");
        match method {
            "initialize" => {
                let pad = "x".repeat(self.hs_notify_bytes.saturating_sub(96));
                for _ in 0..self.hs_notify_count {
                    self.queue.push_back(
                        json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1,"pad":pad}})
                            .to_string(),
                    );
                }
                self.queue.push_back(
                    json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"fake"}}})
                        .to_string(),
                );
            }
            "tools/list" => self.queue.push_back(
                json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"echo","description":"fake echo"}]}})
                    .to_string(),
            ),
            "tools/call" => {
                self.tools_calls += 1;
                if let Some(counter) = &self.call_counter {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                let pad = "x".repeat(self.notify_bytes.saturating_sub(96));
                for _ in 0..self.notify_count {
                    self.queue.push_back(
                        json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1,"pad":pad}})
                            .to_string(),
                    );
                }
                if let Some(code) = self.error_code {
                    self.queue.push_back(
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":"fake error"}})
                            .to_string(),
                    );
                } else if let Some(count) = if self.tools_calls == 1 {
                    self.first_result_items.or(self.result_items)
                } else {
                    self.result_items
                } {
                    let items: Vec<Json> = (0..count).map(|n| json!(n)).collect();
                    self.queue.push_back(
                        json!({"jsonrpc":"2.0","id":id,"result":{"items":items}}).to_string(),
                    );
                } else {
                    let mut answer = json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}});
                    if self.answer_pad > 0 {
                        answer["pad"] = json!("x".repeat(self.answer_pad));
                    }
                    self.queue.push_back(answer.to_string());
                }
            }
            _ => self.queue.push_back(
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"method not found"}})
                    .to_string(),
            ),
        }
        Ok(())
    }

    fn recv_line(&mut self) -> active_rpc::Result<String> {
        use active_rpc::error::Error;
        if let Some(counter) = &self.recv_counter {
            counter.fetch_add(1, Ordering::SeqCst);
        }
        self.queue.pop_front().ok_or(Error::Provider {
            code: "mcp/no-response".to_string(),
        })
    }
}

/// The wire length of one notification frame the fake transport emits for
/// `notify_bytes`, computed the same way the transport builds it.
fn notification_line_len(notify_bytes: usize) -> usize {
    let pad = "x".repeat(notify_bytes.saturating_sub(96));
    json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1,"pad":pad}})
        .to_string()
        .len()
}

/// The wire length of the answer line the fake transport emits for
/// tools/call, computed the same way the transport builds it. The id is
/// single-digit in every test (handshake takes 1 and 2, the call takes 3),
/// so the oracle's id 1 has exactly the request's length.
fn answer_line_len(answer_pad: usize) -> usize {
    let mut answer = json!({"jsonrpc":"2.0","id":1,"result":{"ok":true}});
    if answer_pad > 0 {
        answer["pad"] = json!("x".repeat(answer_pad));
    }
    answer.to_string().len()
}

/// Loopback HTTP server whose 200 answers carry ~60 KiB of headers and a
/// 2-byte body, on every request. Copied from the audit probe.
fn spawn_header_flood_server() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let mut response =
                    String::from("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n");
                for n in 0..60 {
                    response.push_str(&format!("x-pad-{n}: {}\r\n", "y".repeat(1000)));
                }
                response.push_str("\r\nok");
                let _ = s.write_all(response.as_bytes());
            });
        }
    });
    addr
}

/// The head the flood server sends, byte for byte: status line, fields,
/// terminating empty line. The meter must charge exactly this per call.
fn header_flood_head_len() -> usize {
    let mut head = String::from("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n");
    for n in 0..60 {
        head.push_str(&format!("x-pad-{n}: {}\r\n", "y".repeat(1000)));
    }
    head.push_str("\r\n");
    head.len()
}

/// Loopback HTTP server whose 404 answers carry ~60 KiB of headers and a
/// 2-byte body, on every request. The head is the same shape as the 200
/// flood's, with the 404 status line. Rework 1 (F1): the refusal path.
/// The second element counts accepted connections, so a test can prove a
/// sticky refusal never reached the server (rework 2, F2).
fn spawn_404_flood_server_counted() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_in = Arc::clone(&accepted);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            accepted_in.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let mut response = String::from(
                    "HTTP/1.1 404 Not Found\r\ncontent-length: 2\r\nconnection: close\r\n",
                );
                for n in 0..60 {
                    response.push_str(&format!("x-pad-{n}: {}\r\n", "y".repeat(1000)));
                }
                response.push_str("\r\nok");
                let _ = s.write_all(response.as_bytes());
            });
        }
    });
    (addr, accepted)
}

/// The head the 404 flood server sends, byte for byte.
fn head_404_len() -> usize {
    let mut head =
        String::from("HTTP/1.1 404 Not Found\r\ncontent-length: 2\r\nconnection: close\r\n");
    for n in 0..60 {
        head.push_str(&format!("x-pad-{n}: {}\r\n", "y".repeat(1000)));
    }
    head.push_str("\r\n");
    head.len()
}

/// Loopback HTTP server with small headers: `/ok` -> 200 "ok".
fn spawn_http_server() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let read = s.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..read]);
                let path = text
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_string();
                let response = if path == "/ok" {
                    "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
                        .to_string()
                } else {
                    "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = s.write_all(response.as_bytes());
            });
        }
    });
    addr
}

/// Loopback HTTP server whose `/ok` 200 answers carry a 2,000-element JSON
/// array body (~9 KiB), on every request. Rework 2 (F1): the body trips
/// `max_array_len` at the kernel's shape gate, so the meter must hold the
/// body's wire size even though the value is refused.
fn spawn_http_shape_server() -> std::net::SocketAddr {
    let body = format!(
        "[{}]",
        (0..2000)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let body = body.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(response.as_bytes());
            });
        }
    });
    addr
}

fn lane_budget() -> Budget {
    Budget {
        max_bytes: 1 << 20,
        max_calls: 100,
        ..Budget::default()
    }
}

#[test]
fn mcp_skipped_notifications_are_charged_to_the_cumulative_meter() {
    // 15 notifications x ~60 KiB = ~900 KiB of wire per call, under the
    // 1 MiB per-call grant, with a tiny answer — the audit's shape.
    let calls = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new(15, 60_000).with_call_counter(Arc::clone(&calls));
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"]).with_tool_policy(policy),
        )
        .expect("mint");
    // The first call succeeds and charges its ~900 KiB of skipped frames.
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    p.value().expect("first call must succeed");
    let after_first = agent.lane(lane).expect("lane").bytes;
    println!("R2-R08B-09 MCP: lane.bytes after 1 call = {after_first}");
    assert!(
        after_first >= 850_000,
        "the first call must charge its skipped notifications, not just args+answer: {after_first}"
    );
    // The second call would take the lane past its 1 MiB ceiling. The
    // refusal happens after `invoke` succeeded, so the kernel reports it
    // as a withheld reply — the tool ran, and a retryable budget class
    // would invite a second, non-idempotent write (round 31, F1). The
    // provider still ran on this call and the peer still moved ~900 KiB
    // on the wire; only the meter stops moving, because the failed egress
    // charge records the exhaustion and sticks the lane (rework 2, F2).
    // The proof it is a budget refusal is the call failing at all plus
    // the meter holding the first call's charge below — and the third
    // call below, which never reaches the provider at all.
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p.value().expect_err("second call must be refused");
    println!(
        "R2-R08B-09 MCP: second call refused: provider_code={:?}",
        err.provider_code()
    );
    assert_eq!(err.provider_code(), Some("provider/reply-withheld"));
    // The refusal charged nothing at egress: the meter still holds the
    // first call's charge plus only the second call's small queue charge
    // (args), and never passed the ceiling.
    let lane_state = agent.lane(lane).expect("lane");
    assert!(
        lane_state.bytes - after_first < 100,
        "the refused call must charge no egress: {} vs {after_first}",
        lane_state.bytes
    );
    assert!(lane_state.bytes <= lane_state.budget.max_bytes);
    // Rework 2 (F2): the failed egress charge stuck the lane, so the
    // third call is refused in prepare, before the provider runs: the
    // transport sees no third `tools/call`, and the error is the budget
    // refusal itself, not a withheld reply.
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p
        .value()
        .expect_err("third call must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the sticky refusal must never reach the provider"
    );
}

#[test]
fn http_response_headers_are_charged_to_the_cumulative_meter() {
    let addr = spawn_header_flood_server();
    let tool = HttpTool::new(format!("http://{addr}"), &[("GET", "/ok")]);
    let policy = tool.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(tool)).expect("register");
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["get"]).with_tool_policy(policy),
        )
        .expect("mint");
    // ~60.7 KiB of headers per call: the first calls succeed, each charging
    // its head, until the cumulative meter crosses the 1 MiB ceiling — well
    // before the audit's 20 calls all succeed.
    let mut succeeded = 0usize;
    let mut refused_code = None;
    for n in 0..20 {
        let p = agent
            .call(
                lane,
                &cap,
                "get",
                vec![Arg::Value(Value::Path("/ok".into()))],
            )
            .expect("queue");
        agent.run();
        match p.value() {
            Ok(_) => succeeded += 1,
            Err(err) => {
                refused_code = Some(err.code().to_string());
                println!("R2-R08B-09 HTTP: call {n} refused: code={}", err.code());
                break;
            }
        }
    }
    let lane_state = agent.lane(lane).expect("lane");
    println!(
        "R2-R08B-09 HTTP: {succeeded} calls ok, lane.bytes={} (lane max_bytes={})",
        lane_state.bytes, lane_state.budget.max_bytes
    );
    assert!(succeeded >= 10, "the first calls must succeed: {succeeded}");
    assert!(
        succeeded < 20,
        "the lane must refuse before 20 header floods: {succeeded}"
    );
    assert_eq!(refused_code.as_deref(), Some("rpc/budget-exceeded"));
    assert!(
        lane_state.bytes > 1_000_000,
        "the meter must hold the charged headers, not just 2-byte bodies: {}",
        lane_state.bytes
    );
    assert!(lane_state.bytes <= lane_state.budget.max_bytes);
}

#[test]
fn plain_value_reports_zero_dropped_bytes() {
    assert_eq!(Response::Value(Value::Int(1)).dropped_bytes(), 0);
    assert_eq!(Response::Module(vec![1, 2, 3]).dropped_bytes(), 0);
    assert_eq!(Response::Labels(vec!["a".to_string()]).dropped_bytes(), 0);
    assert_eq!(
        Response::Counted {
            value: Value::Int(1),
            dropped_bytes: 7
        }
        .dropped_bytes(),
        7
    );
    assert_eq!(
        Response::Counted {
            value: Value::Int(1),
            dropped_bytes: 7
        }
        .into_value(),
        Value::Int(1)
    );
    assert_eq!(Response::Value(Value::Int(1)).into_value(), Value::Int(1));
}

#[test]
fn mcp_call_with_no_notifications_charges_no_dropped_bytes() {
    let transport = FakeTransport::new(0, 0);
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"]).with_tool_policy(policy),
        )
        .expect("mint");
    for n in 0..3 {
        let p = agent
            .call(
                lane,
                &cap,
                "echo",
                vec![Arg::Value(Value::Text("hi".into()))],
            )
            .expect("queue");
        agent.run();
        p.value()
            .unwrap_or_else(|e| panic!("call {n} must succeed: {e}"));
    }
    // Pre-fix this was 66 (22/call: the value alone). Rework 1 charges the
    // answer line's bytes beyond the value too (F2), so each call now
    // charges the line's full length rather than the value alone -- still
    // far under 1 KiB for 3 calls with no notifications to skip.
    let lane_state = agent.lane(lane).expect("lane");
    println!(
        "R2-R08B-09 MCP no-drop guard: lane.bytes={}",
        lane_state.bytes
    );
    assert!(
        lane_state.bytes < 1_000,
        "nothing dropped, nothing extra charged: {}",
        lane_state.bytes
    );
}

#[test]
fn http_call_with_small_headers_charges_only_the_head() {
    let addr = spawn_http_server();
    let tool = HttpTool::new(format!("http://{addr}"), &[("GET", "/ok")]);
    let policy = tool.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(tool)).expect("register");
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["get"]).with_tool_policy(policy),
        )
        .expect("mint");
    for n in 0..5 {
        let p = agent
            .call(
                lane,
                &cap,
                "get",
                vec![Arg::Value(Value::Path("/ok".into()))],
            )
            .expect("queue");
        agent.run();
        p.value()
            .unwrap_or_else(|e| panic!("call {n} must succeed: {e}"));
    }
    // Head is 57 bytes + 2-byte body per call: 5 calls stay well under 1 KiB.
    // The fix charges the head, so the meter must move a little — and must
    // not refuse an ordinary call.
    let lane_state = agent.lane(lane).expect("lane");
    println!(
        "R2-R08B-09 HTTP small-head guard: lane.bytes={}",
        lane_state.bytes
    );
    assert!(
        lane_state.bytes < 1_000,
        "small heads stay small: {}",
        lane_state.bytes
    );
    assert!(lane_state.bytes > 0, "the head is charged, not ignored");
}

#[test]
fn mcp_invoke_reports_skipped_notification_bytes() {
    // Direct invoke, no kernel: the adapter reports the frames it skipped
    // plus the answer line's bytes beyond the value (rework 1, F2) -- 2
    // notifications of the computed wire length each, and the line framing
    // around the `{"ok":true}` value.
    let transport = FakeTransport::new(2, 1_000);
    let mut session = McpSession::handshake(transport).expect("handshake");
    let call = Call::new("echo", vec![Arg::Value(Value::Text("hi".into()))]);
    let response = Provider::invoke(&mut session, 0, &call).expect("invoke");
    let value = Value::Map({
        let mut map = std::collections::BTreeMap::new();
        map.insert("ok".to_string(), Value::Bool(true));
        map
    });
    let expected =
        2 * notification_line_len(1_000) as u64 + (answer_line_len(0) as u64 - value.wire_size());
    println!(
        "R2-R08B-09 MCP direct: dropped_bytes={} expected={expected}",
        response.dropped_bytes()
    );
    assert_eq!(response.dropped_bytes(), expected);
    assert_eq!(response.into_value(), value);
}

#[test]
fn http_invoke_reports_response_header_bytes() {
    // Direct invoke, no kernel: the adapter reports exactly the head it read.
    let addr = spawn_header_flood_server();
    let mut tool = HttpTool::new(format!("http://{addr}"), &[("GET", "/ok")]);
    let call = Call::new("get", vec![Arg::Value(Value::Path("/ok".into()))]);
    let response = Provider::invoke(&mut tool, 0, &call).expect("invoke");
    let expected = header_flood_head_len() as u64;
    println!(
        "R2-R08B-09 HTTP direct: dropped_bytes={} expected={expected}",
        response.dropped_bytes()
    );
    assert_eq!(response.dropped_bytes(), expected);
    assert_eq!(response.into_value(), Value::Text("ok".to_string()));
}

#[test]
fn http_404_flood_head_is_charged_on_the_refusal_path() {
    // Rework 1 (F1): a 404 with a ~60 KiB head must charge the head -- the
    // head moved on every call, so the meter must hold it even though the
    // status refuses the call. Pre-fix all 20 calls returned `http/404`
    // with the meter near zero; post-fix the lane fills after ~17 calls.
    // The call whose head no longer fits still returns `http/404` (the
    // original error survives its failed charge), and every later call is
    // refused in prepare with `rpc/budget-exceeded`, before the server is
    // touched (rework 2, F2).
    let (addr, accepted) = spawn_404_flood_server_counted();
    let tool = HttpTool::new(format!("http://{addr}"), &[("GET", "/ok")]);
    let policy = tool.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(tool)).expect("register");
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["get"]).with_tool_policy(policy),
        )
        .expect("mint");
    // Rework 2 (F2): the first ~17 calls return `http/404` with their head
    // charged; the call whose head no longer fits still returns `http/404`
    // (the original error survives its failed charge); every later call is
    // refused in prepare with `rpc/budget-exceeded`, before the server is
    // touched. A call that returns the budget error must never be followed
    // by an `http/404` again: the lane stays stuck.
    let mut http_404s = 0usize;
    let mut sticky = false;
    for n in 0..20 {
        let p = agent
            .call(
                lane,
                &cap,
                "get",
                vec![Arg::Value(Value::Path("/ok".into()))],
            )
            .expect("queue");
        agent.run();
        let err = p.value().expect_err("every 404 flood call must be refused");
        if err.code() == "rpc/budget-exceeded" {
            sticky = true;
        } else {
            assert_eq!(
                err.provider_code(),
                Some("http/404"),
                "call {n} must keep its status: {err:?}"
            );
            assert!(
                !sticky,
                "call {n} returned http/404 after the lane stuck: {err:?}"
            );
            http_404s += 1;
        }
    }
    assert!(
        http_404s >= 17,
        "the first calls must run and charge their heads: {http_404s}"
    );
    assert!(sticky, "the lane must stick before the 20 calls run out");
    let accepted_after_twenty = accepted.load(Ordering::SeqCst);
    println!("R2-R08B-09 HTTP 404 flood: {http_404s} http/404s, accepted={accepted_after_twenty}");
    let after_twenty = agent.lane(lane).expect("lane").bytes;
    println!("R2-R08B-09 HTTP 404 flood: lane.bytes after 20 calls = {after_twenty}");
    assert!(
        after_twenty > 1_000_000,
        "the meter must hold the charged heads: {after_twenty}"
    );
    assert!(
        after_twenty > 16 * head_404_len() as u64,
        "the meter must hold at least 16 charged heads: {after_twenty} vs {}",
        head_404_len()
    );
    assert!(after_twenty <= lane_budget().max_bytes);
    // Rework 2 (F2): the 21st call is refused in prepare, before the
    // server is touched: the meter already holds the heads, only the
    // small queue charge lands, and the error is the budget refusal, not
    // the status the server would have answered.
    let p = agent
        .call(
            lane,
            &cap,
            "get",
            vec![Arg::Value(Value::Path("/ok".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p.value().expect_err("21st call must be refused");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        accepted_after_twenty,
        "the sticky refusal must never reach the server"
    );
    let lane_state = agent.lane(lane).expect("lane");
    assert!(
        lane_state.bytes - after_twenty < 100,
        "the refused call must charge no egress: {} vs {after_twenty}",
        lane_state.bytes
    );
}

#[test]
fn mcp_notification_flood_with_json_rpc_error_is_charged() {
    // Rework 1 (F1): a notification flood followed by a JSON-RPC error
    // must charge the flood -- the frames moved even though the answer
    // faults. Pre-fix 20 such calls moved ~18 MiB with `lane.bytes =
    // 160`; post-fix the first call charges its ~900 KiB. The second
    // still runs the provider and moves ~900 KiB on the wire, but its
    // failed charge records the exhaustion and sticks the lane (rework 2,
    // F2), so the meter does not move.
    let calls = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new(15, 60_000)
        .with_error_code(-32000)
        .with_call_counter(Arc::clone(&calls));
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"]).with_tool_policy(policy),
        )
        .expect("mint");
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p.value().expect_err("first call must be refused");
    assert_eq!(err.provider_code(), Some("mcp/-32000"));
    let after_first = agent.lane(lane).expect("lane").bytes;
    println!("R2-R08B-09 MCP error flood: lane.bytes after 1 call = {after_first}");
    assert!(
        after_first >= 850_000,
        "the first call must charge its skipped notifications: {after_first}"
    );
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p.value().expect_err("second call must be refused");
    assert_eq!(err.provider_code(), Some("mcp/-32000"));
    let lane_state = agent.lane(lane).expect("lane");
    assert!(
        lane_state.bytes - after_first < 100,
        "the refused call must charge no egress: {} vs {after_first}",
        lane_state.bytes
    );
    assert!(lane_state.bytes <= lane_state.budget.max_bytes);
    // Rework 2 (F2a): the failed dropped charge is counted, not swallowed:
    // exactly one exhaustion for the second call's failed charge (the
    // first call's charge succeeded, and the provider error itself counts
    // nothing).
    assert_eq!(
        agent.metrics().budget_exhaustions,
        1,
        "the failed dropped charge must be counted"
    );
    // Rework 2 (F2b): the lane is stuck, so the third call is refused in
    // prepare with the budget error, and the provider never runs.
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p
        .value()
        .expect_err("third call must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the sticky refusal must never reach the provider"
    );
}

#[test]
fn mcp_notification_flood_with_shape_refused_result_is_charged() {
    // Rework 1 (F1): a notification flood followed by a shape-refused
    // `result` must charge the flood -- the frames moved even though the
    // value is refused at the kernel's shape gate. Pre-fix 5 such calls
    // moved ~4.5 MiB with `lane.bytes = 40`; post-fix the first call
    // charges its ~900 KiB plus the refused value's bytes (rework 2, F1)
    // and the second returns the same withheld reply without moving the
    // meter -- but the provider still ran and moved ~900 KiB on the wire
    // for it; the failed charge is what sticks the lane (rework 2, F2).
    // The 2,000-wide `result.items`
    // needs a 1,024 array ceiling; it is set on the lane and the cap with
    // the generous wall of `lane_budget()` rather than `Budget::strict()`
    // (100 ms), so a loaded machine cannot time the call out instead.
    let calls = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new(15, 60_000)
        .with_result_items(2_000)
        .with_call_counter(Arc::clone(&calls));
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let tight = Budget {
        max_array_len: 1_024,
        ..lane_budget()
    };
    let lane = agent.create_lane("p", tight).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"])
                .with_tool_policy(policy)
                .with_budget(tight),
        )
        .expect("mint");
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p.value().expect_err("first call must be refused");
    assert_eq!(err.provider_code(), Some("provider/reply-withheld"));
    let after_first = agent.lane(lane).expect("lane").bytes;
    println!("R2-R08B-09 MCP shape-refused flood: lane.bytes after 1 call = {after_first}");
    assert!(
        after_first >= 850_000,
        "the first call must charge its skipped notifications: {after_first}"
    );
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p.value().expect_err("second call must be refused");
    assert_eq!(err.provider_code(), Some("provider/reply-withheld"));
    let lane_state = agent.lane(lane).expect("lane");
    assert!(
        lane_state.bytes - after_first < 100,
        "the refused call must charge no egress: {} vs {after_first}",
        lane_state.bytes
    );
    assert!(lane_state.bytes <= lane_state.budget.max_bytes);
    // Rework 2 (F2): the failed egress charge stuck the lane, so the
    // third call is refused in prepare, before the provider runs.
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p
        .value()
        .expect_err("third call must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the sticky refusal must never reach the provider"
    );
}

#[test]
fn mcp_answer_line_pad_is_charged_beyond_the_value() {
    // Rework 1 (F2): a 500 KiB ignored top-level member on the answer
    // line must be charged -- the line moved even though the value is a
    // 22-byte `{"ok":true}`. Pre-fix 3 such calls moved 1 MiB with
    // `lane.bytes = 66`; post-fix the first two calls charge ~500 KiB
    // each and the third is refused.
    let transport = FakeTransport::new(0, 0).with_answer_pad(500_000);
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"]).with_tool_policy(policy),
        )
        .expect("mint");
    let mut after = Vec::new();
    for n in 0..2 {
        let p = agent
            .call(
                lane,
                &cap,
                "echo",
                vec![Arg::Value(Value::Text("hi".into()))],
            )
            .expect("queue");
        agent.run();
        p.value()
            .unwrap_or_else(|e| panic!("call {n} must succeed: {e}"));
        let lane_state = agent.lane(lane).expect("lane");
        println!(
            "R2-R08B-09 MCP answer pad: lane.bytes after call {} = {}",
            n + 1,
            lane_state.bytes
        );
        after.push(lane_state.bytes);
    }
    assert!(
        (450_000..=550_000).contains(&after[0]),
        "the first call must charge its ~500 KiB answer line: {}",
        after[0]
    );
    assert!(
        (950_000..=1_048_576).contains(&after[1]),
        "the second call must bring the lane near its ceiling: {}",
        after[1]
    );
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p.value().expect_err("third call must be refused");
    assert_eq!(err.provider_code(), Some("provider/reply-withheld"));
}

#[test]
fn one_flood_call_burns_the_shared_capability_budget() {
    // Rework 1 (F3): one hostile endpoint can burn a shared capability's
    // whole cumulative budget in one call -- `Budget.max_bytes` is both
    // the per-call grant and the cumulative ceiling. The fix is
    // documentation (see `docs/spec/wire.md`): size `max_bytes` for the
    // endpoint's framing, and give an untrusted endpoint its own narrow
    // capability. This test proves the dependency the doc names: one
    // flood call leaves the shared capability nearly empty, and the next
    // identical call is refused. (A minimal next call would still fit in
    // the leftover headroom -- the refusal bites on the next call that
    // moves real bytes.)
    let calls = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new(15, 60_000).with_call_counter(Arc::clone(&calls));
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"])
                .with_tool_policy(policy)
                .with_budget(lane_budget()),
        )
        .expect("mint");
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    p.value().expect("first call must succeed");
    let remaining = agent.remaining_bytes(&cap).expect("remaining");
    println!("R2-R08B-09 F3: cap remaining after 1 flood call = {remaining}");
    assert!(
        (100_000..200_000).contains(&remaining),
        "one flood call must leave the shared capability nearly empty: {remaining}"
    );
    let after_first = agent.lane(lane).expect("lane").bytes;
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p.value().expect_err("second call must be refused");
    assert_eq!(err.provider_code(), Some("provider/reply-withheld"));
    let lane_state = agent.lane(lane).expect("lane");
    assert!(
        lane_state.bytes - after_first < 100,
        "the refused call must charge no egress: {} vs {after_first}",
        lane_state.bytes
    );
    // Rework 2 (F2): the failed egress charge stuck the lane, so the
    // third call is refused in prepare, before the provider runs.
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p
        .value()
        .expect_err("third call must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the sticky refusal must never reach the provider"
    );
}

#[test]
fn mcp_shape_refused_value_is_charged_without_notification_flood() {
    // Rework 2 (F1): the review's exploit shape, without the notification
    // flood — a 2,000-item answer under a 1,024 array ceiling. Pre-fix the
    // meter charged 0 for the refused value (the adapter reports
    // `line_extra = 0`: a JSON int is 2–5 bytes but `Value::Int` is 9, so
    // the canonical size exceeds the line and `saturating_sub` yields 0,
    // and the egress gate only charged values it delivered). Post-fix the
    // value's bytes are charged before the shape refusal, so the meter
    // holds the answer's wire size.
    let transport = FakeTransport::new(0, 0).with_result_items(2_000);
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let tight = Budget {
        max_array_len: 1_024,
        ..lane_budget()
    };
    let lane = agent.create_lane("p", tight).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"])
                .with_tool_policy(policy)
                .with_budget(tight),
        )
        .expect("mint");
    let p = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p.value().expect_err("the wide answer must be refused");
    assert_eq!(err.provider_code(), Some("provider/reply-withheld"));
    // The refused value is `{"items": [0..2000]}`: its wire size is what
    // the meter must hold (plus only the small queue charge for the args).
    let expected = Value::Map({
        let mut map = std::collections::BTreeMap::new();
        map.insert(
            "items".to_string(),
            Value::List((0..2000).map(Value::Int).collect()),
        );
        map
    })
    .wire_size();
    let lane_state = agent.lane(lane).expect("lane");
    println!(
        "R2-R08B-09 MCP shape-refused no-flood: lane.bytes={} expected>={expected}",
        lane_state.bytes
    );
    assert!(
        lane_state.bytes >= expected,
        "the refused value must be charged: {} vs {expected}",
        lane_state.bytes
    );
    assert!(
        lane_state.bytes < expected + 1_000,
        "nothing but the value and the small queue charge may land: {} vs {expected}",
        lane_state.bytes
    );
}

#[test]
fn http_200_body_refused_at_shape_is_charged() {
    // Rework 2 (F1): the HTTP half of the same hole — a 200 body that
    // trips `max_array_len` charged only the head pre-fix, so the body's
    // bytes moved for free. Post-fix the value's bytes are charged before
    // the shape refusal, so the meter holds the body's wire size.
    let addr = spawn_http_shape_server();
    let tool = HttpTool::new(format!("http://{addr}"), &[("GET", "/ok")]);
    let policy = tool.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(tool)).expect("register");
    let tight = Budget {
        max_array_len: 1_024,
        ..lane_budget()
    };
    let lane = agent.create_lane("p", tight).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["get"])
                .with_tool_policy(policy)
                .with_budget(tight),
        )
        .expect("mint");
    let p = agent
        .call(
            lane,
            &cap,
            "get",
            vec![Arg::Value(Value::Path("/ok".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p.value().expect_err("the wide body must be refused");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    // The refused value is the 2,000-element array itself: its wire size
    // is what the meter must hold (plus the small head and queue charge).
    let expected = Value::List((0..2000).map(Value::Int).collect()).wire_size();
    let lane_state = agent.lane(lane).expect("lane");
    println!(
        "R2-R08B-09 HTTP shape-refused body: lane.bytes={} expected>={expected}",
        lane_state.bytes
    );
    assert!(
        lane_state.bytes >= expected,
        "the refused body must be charged: {} vs {expected}",
        lane_state.bytes
    );
    assert!(
        lane_state.bytes < expected + 1_000,
        "nothing but the body and the small head/queue charges may land: {} vs {expected}",
        lane_state.bytes
    );
}

#[test]
fn mcp_handshake_notification_flood_is_refused() {
    // Rework 2 (F3): a hostile server pushes 16 × ~1 MiB notifications
    // during `initialize`, before any capability exists. Pre-fix the
    // handshake read them all (the accumulator was reset by the
    // `tools/list` call and never read, and there was no bound). Post-fix
    // the handshake refuses past 2 MiB of skipped frames, after reading
    // only the frames that crossed the bound — never the whole flood, and
    // never the `initialize` answer behind it.
    let read = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new(0, 0)
        .with_handshake_notifications(16, 1_000_000)
        .with_recv_counter(Arc::clone(&read));
    // One notification line must fit the static line ceiling, or the
    // refusal would be the line cap instead of the handshake bound.
    assert!(
        notification_line_len(1_000_000) <= 1 << 20,
        "the flood frames must be legal lines: {}",
        notification_line_len(1_000_000)
    );
    // `McpSession` is not `Debug`, so `expect_err` cannot be used here.
    let err = match McpSession::handshake(transport) {
        Ok(_) => panic!("the handshake flood must be refused"),
        Err(err) => err,
    };
    assert_eq!(err.code(), "rpc/budget-exceeded");
    let read = read.load(Ordering::SeqCst);
    println!("R2-R08B-09 MCP handshake flood: frames read={read}");
    assert!(
        read <= 4,
        "the handshake must refuse early, not read the flood: {read} frames"
    );
}

/// A provider that returns a value nested 65 deep (past `MAX_VALUE_DEPTH`
/// = 64), immediately and with no sleep. Rework 2 (F1): the invoke arm
/// refuses it at the depth ceiling, so the value never reaches the outer
/// gates — the stash is what charges it.
struct DeepValue;

impl Provider for DeepValue {
    fn name(&self) -> &'static str {
        "deep-value"
    }
    fn methods(&self) -> Vec<String> {
        vec!["deep".into()]
    }
    fn mutating(&self, _method: &str) -> bool {
        false
    }
    fn invoke(&mut self, _object: u64, _call: &Call) -> active_rpc::Result<Response> {
        let mut value = Value::Int(1);
        for _ in 0..65 {
            value = Value::List(vec![value]);
        }
        Ok(Response::Value(value))
    }
}

#[test]
fn depth_refused_value_is_charged() {
    // Rework 2 (F1): a value the invoke arm refuses at the depth ceiling
    // still moved — the provider returned it, so its bytes must be
    // charged even though no value is delivered and the outer gates never
    // see it. Pre-fix the meter charged only the small queue charge.
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(DeepValue)).expect("register");
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["deep"]).with_budget(lane_budget()),
        )
        .expect("mint");
    let p = agent
        .call(
            lane,
            &cap,
            "deep",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = p.value().expect_err("the deep value must be refused");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    let mut expected = Value::Int(1);
    for _ in 0..65 {
        expected = Value::List(vec![expected]);
    }
    let expected = expected.wire_size();
    let lane_state = agent.lane(lane).expect("lane");
    println!(
        "R2-R08B-09 depth-refused value: lane.bytes={} expected>={expected}",
        lane_state.bytes
    );
    assert!(
        lane_state.bytes >= expected,
        "the depth-refused value must be charged: {} vs {expected}",
        lane_state.bytes
    );
    assert!(
        lane_state.bytes < expected + 1_000,
        "nothing but the value and the small queue charge may land: {} vs {expected}",
        lane_state.bytes
    );
}

#[test]
fn mcp_oversize_value_refusal_does_not_stick_the_lane() {
    // Refined F2 (round 31, F1): the first gate run failed the standing
    // `a_mutating_patch_refused_on_egress_reports_the_write` test — a
    // failed value charge stuck the lane unconditionally, so the follow-up
    // `content_hash` was refused before invoke. A reply larger than the
    // grant's whole ceiling is a per-call refusal, not exhaustion: the
    // meter is not drained, so the lane must stay usable for small calls.
    // This is the MCP shape of that invariant: a 2,000-item answer whose
    // JSON line is 8,935 bytes but whose canonical wire size is 18,020,
    // under a 12,000-byte grant. The grant sits between the two on
    // purpose: below the line length the adapter itself refuses the
    // answer line (its `max_line` is the grant) and the kernel never
    // sees a value to charge; above the wire size the value charge
    // would succeed. At 12,000 the line passes the adapter and the
    // kernel's value charge fails -- and must not stick the lane, so
    // the small follow-up call on the same lane must succeed.
    let calls = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new(0, 0)
        .with_first_call_items(2_000)
        .with_call_counter(Arc::clone(&calls));
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let tiny = Budget {
        max_bytes: 12_000,
        max_array_len: 1_024,
        ..lane_budget()
    };
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"])
                .with_tool_policy(policy)
                .with_budget(tiny),
        )
        .expect("mint");
    let first = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = first.value().expect_err("the wide answer must be refused");
    assert_eq!(err.provider_code(), Some("provider/reply-withheld"));
    // The failed charge records nothing: only the small queue charge for
    // the args may have landed.
    let after_first = agent.lane(lane).expect("lane").bytes;
    assert!(
        after_first < 1_000,
        "the refused value must not move the meter: {after_first}"
    );
    // The follow-up small call must reach the provider and succeed: the
    // lane is not stuck.
    let second = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let value = second.value().expect("the small follow-up must succeed");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "both calls must reach the provider"
    );
    println!("R2-R08B-09 MCP oversize-value no-stick: follow-up value={value:?}");
}

#[test]
fn mcp_oversize_dropped_refusal_sticks_the_lane() {
    // Refined F2, the dropped half: a failed dropped charge always sticks,
    // even when the dropped bytes exceed the grant's whole ceiling. Wire
    // bytes already moved and the meter records nothing for them; without
    // the stick the next call would be admitted and move another flood for
    // free. Here one call's 15 x ~4 KiB of skipped notifications (~60 KiB)
    // dwarfs the 256-byte grant, so the second call must be refused before
    // the provider runs.
    let calls = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new(15, 4_000).with_call_counter(Arc::clone(&calls));
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let tiny = Budget {
        max_bytes: 256,
        ..lane_budget()
    };
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"])
                .with_tool_policy(policy)
                .with_budget(tiny),
        )
        .expect("mint");
    let first = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = first.value().expect_err("the flooded call must be refused");
    assert_eq!(err.provider_code(), Some("provider/reply-withheld"));
    // The second call must be refused in prepare, before invoke: the
    // transport is never touched again.
    let second = agent
        .call(
            lane,
            &cap,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = second
        .value()
        .expect_err("second call must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the provider must run exactly once"
    );
}

#[test]
fn mcp_narrow_cap_value_exhaustion_does_not_block_fresh_cap_on_same_lane() {
    // Rework 3, F1, the value half: a failed value charge against one
    // capability's meter used to stick the whole lane, so a hostile
    // endpoint returning one reply over a narrow cap's budget refused
    // every later call on the lane, permanently. The exhaustion now
    // marks the meter that refused, and prepare refuses only calls whose
    // chain contains a stuck meter. Numbers (probed): 66 items is a
    // 614-byte reply; the queue charge for the `hi` argument is 8 bytes.
    // Cap A (1,000 bytes) takes the 614-byte reply once (8 + 614 = 622),
    // and the second identical reply fails cumulatively (622 + 8 + 614 =
    // 1,244 > 1,000; 614 <= 1,000, so it sticks). A third call on A must
    // then be refused in prepare, before invoke -- the provider never
    // runs again, so no reply size could fit -- while a fresh cap B on
    // the same lane, with the default 64 MiB grant, still runs.
    let calls = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new(0, 0)
        .with_result_items(66)
        .with_call_counter(Arc::clone(&calls));
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let narrow = Budget {
        max_bytes: 1_000,
        ..lane_budget()
    };
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap_a = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"])
                .with_tool_policy(policy.clone())
                .with_budget(narrow),
        )
        .expect("mint A");
    let cap_b = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"]).with_tool_policy(policy),
        )
        .expect("mint B");
    let first = agent
        .call(
            lane,
            &cap_a,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let value = first.value().expect("the first reply must fit");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the first call must reach the provider"
    );
    println!("R2-R08B-09 narrow-cap value: first reply={value:?}");
    let second = agent
        .call(
            lane,
            &cap_a,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = second
        .value()
        .expect_err("the second reply must be refused cumulatively");
    assert_eq!(err.provider_code(), Some("provider/reply-withheld"));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the second call must reach the provider"
    );
    // A is stuck now: refused in prepare, before invoke.
    let third = agent
        .call(
            lane,
            &cap_a,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = third
        .value()
        .expect_err("the stuck cap must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the stuck cap must not reach the provider again"
    );
    // B is unrelated: the same reply on the same lane must succeed.
    let fourth = agent
        .call(
            lane,
            &cap_b,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let value = fourth.value().expect("the fresh cap must still run");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "the fresh cap must reach the provider"
    );
    println!("R2-R08B-09 narrow-cap value: fresh-cap reply={value:?}");
}

#[test]
fn mcp_narrow_cap_dropped_exhaustion_does_not_block_fresh_cap_on_same_lane() {
    // Rework 3, F1, the dropped half: the same lane-bricking, through a
    // failed dropped charge. Cap A's 500-byte grant meets a flooded
    // endpoint (15 x ~4 KiB notifications): the first ~4 KiB frame
    // already exceeds the grant, the adapter refuses it as a budget
    // failure, and the kernel's dropped charge of that frame fails --
    // which used to stick the lane. A must stay stuck (refused in
    // prepare, before invoke) while a fresh provider on the same lane
    // still runs. B deliberately uses a FRESH provider, not the flooded
    // session: a frame past the grant poisons the session by design
    // (`request_within`, round 42 H-1), so the flooded session itself
    // can serve nobody afterwards -- the kernel-level claim under test
    // is that the LANE is not stuck, proven by the fresh provider
    // running on it.
    let calls = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new(15, 4_000).with_call_counter(Arc::clone(&calls));
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let fresh_calls = Arc::new(AtomicUsize::new(0));
    let fresh_transport = FakeTransport::new(0, 0).with_call_counter(Arc::clone(&fresh_calls));
    let fresh_session = McpSession::handshake(fresh_transport).expect("handshake");
    let fresh_policy = fresh_session.policy();
    let fresh_provider = agent
        .register(Box::new(fresh_session))
        .expect("register fresh");
    let narrow = Budget {
        max_bytes: 500,
        ..lane_budget()
    };
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let cap_a = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"])
                .with_tool_policy(policy.clone())
                .with_budget(narrow),
        )
        .expect("mint A");
    let cap_b = agent
        .mint(
            fresh_provider,
            0,
            CapAttrs::new(&["echo"]).with_tool_policy(fresh_policy),
        )
        .expect("mint B");
    let first = agent
        .call(
            lane,
            &cap_a,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = first.value().expect_err("the flooded call must be refused");
    assert_eq!(err.provider_code(), Some("provider/reply-withheld"));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the flooded call must reach the provider once"
    );
    // A is stuck now: refused in prepare, before invoke.
    let second = agent
        .call(
            lane,
            &cap_a,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = second
        .value()
        .expect_err("the stuck cap must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the stuck cap must not reach the provider again"
    );
    // B is a fresh provider on the same lane: it must still run.
    let third = agent
        .call(
            lane,
            &cap_b,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let value = third.value().expect("the fresh cap must still run");
    assert_eq!(
        fresh_calls.load(Ordering::SeqCst),
        1,
        "the fresh provider must run exactly once"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the flooded provider must not run again"
    );
    println!("R2-R08B-09 narrow-cap dropped: fresh-cap reply={value:?}");
}

#[test]
fn mcp_stuck_parent_refuses_descendant_call_but_not_unrelated_cap() {
    // Rework 4, F2: the lineage arm of the prepare gate
    // (`src/kernel.rs:8651-8661`) is not exercised -- both rework-3 tests
    // mint root capabilities, so `record.lineage` is empty and only
    // `std::iter::once(&job.cap)` runs. A regression that checks only
    // `job.cap` (or breaks the chain walk) passes all 20 tests, while a
    // descendant of a stuck ancestor keeps invoking the provider. Mint
    // parent P, attenuate children C1/C2, stick P via C1, and prove a C2
    // call is refused in prepare (provider counter unchanged) while a
    // capability outside P still runs. Numbers (probed, same calibration
    // as the rework-3 value test): 66 items is a 614-byte reply; the
    // queue charge for the `hi` argument is 8 bytes. P grants 1,000
    // bytes; the first C1 reply fits (8 + 614 = 622), the second fails
    // cumulatively (622 + 8 + 614 = 1,244 > 1,000; 614 <= 1,000, so it
    // sticks P, not C1's own meter -- the chain walk checks P first).
    let calls = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new(0, 0)
        .with_result_items(66)
        .with_call_counter(Arc::clone(&calls));
    let session = McpSession::handshake(transport).expect("handshake");
    let policy = session.policy();
    let agent = Agent::with_secret([0x42; 32]);
    let provider = agent.register(Box::new(session)).expect("register");
    let narrow = Budget {
        max_bytes: 1_000,
        ..lane_budget()
    };
    let lane = agent.create_lane("p", lane_budget()).expect("lane");
    let parent = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"])
                .with_tool_policy(policy.clone())
                .with_budget(narrow),
        )
        .expect("mint P");
    let c1 = agent
        .attenuate(
            &parent,
            CapAttrs::new(&["echo"])
                .with_tool_policy(policy.clone())
                .with_budget(narrow),
        )
        .expect("attenuate C1");
    let c2 = agent
        .attenuate(
            &parent,
            CapAttrs::new(&["echo"])
                .with_tool_policy(policy.clone())
                .with_budget(narrow),
        )
        .expect("attenuate C2");
    let outside = agent
        .mint(
            provider,
            0,
            CapAttrs::new(&["echo"]).with_tool_policy(policy),
        )
        .expect("mint outside P");
    // Stick P via C1: two identical calls, the second refused at egress.
    let first = agent
        .call(
            lane,
            &c1,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let value = first.value().expect("the first reply must fit");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the first call must reach the provider"
    );
    println!("R2-R08B-09 stuck-parent: first reply={value:?}");
    let second = agent
        .call(
            lane,
            &c1,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = second
        .value()
        .expect_err("the second reply must be refused cumulatively");
    assert_eq!(err.provider_code(), Some("provider/reply-withheld"));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the second call must reach the provider"
    );
    // P itself is stuck now: refused in prepare, before invoke.
    let parent_probe = agent
        .call(
            lane,
            &parent,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = parent_probe
        .value()
        .expect_err("the stuck parent must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the stuck parent must not reach the provider again"
    );
    // C2 is a descendant of P, not the stuck call's own cap: the lineage
    // arm must refuse it in prepare too, before invoke.
    let third = agent
        .call(
            lane,
            &c2,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let err = third
        .value()
        .expect_err("the descendant of a stuck parent must be refused before invoke");
    assert_eq!(err.code(), "rpc/budget-exceeded");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the descendant must not reach the provider"
    );
    // A capability outside P has no stuck meter in its chain and still runs.
    let fourth = agent
        .call(
            lane,
            &outside,
            "echo",
            vec![Arg::Value(Value::Text("hi".into()))],
        )
        .expect("queue");
    agent.run();
    let value = fourth.value().expect("the outside cap must still run");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "the outside cap must reach the provider"
    );
    println!("R2-R08B-09 stuck-parent: outside reply={value:?}");
}
