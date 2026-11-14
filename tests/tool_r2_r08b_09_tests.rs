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

use std::collections::VecDeque;
use std::io::{Read, Write};

use active_rpc::budget::Budget;
use active_rpc::cap::CapAttrs;
use active_rpc::kernel::{Agent, Provider};
use active_rpc::tool::{HttpTool, McpSession, McpTransport};
use active_rpc::value::{Arg, Call, Response, Value};
use serde_json::{json, Value as Json};

/// A fake MCP transport that answers initialize/tools/list from canned JSON
/// and, for tools/call, emits `notify_count` progress notifications of
/// `notify_bytes` each before the answer. Copied from the audit probe.
struct FakeTransport {
    queue: VecDeque<String>,
    notify_count: usize,
    notify_bytes: usize,
}

impl FakeTransport {
    fn new(notify_count: usize, notify_bytes: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            notify_count,
            notify_bytes,
        }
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
            "initialize" => self.queue.push_back(
                json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"fake"}}})
                    .to_string(),
            ),
            "tools/list" => self.queue.push_back(
                json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"echo","description":"fake echo"}]}})
                    .to_string(),
            ),
            "tools/call" => {
                let pad = "x".repeat(self.notify_bytes.saturating_sub(96));
                for _ in 0..self.notify_count {
                    self.queue.push_back(
                        json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1,"pad":pad}})
                            .to_string(),
                    );
                }
                self.queue.push_back(
                    json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}}).to_string(),
                );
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
    let transport = FakeTransport::new(15, 60_000);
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
    // The second call would take the lane past its 1 MiB ceiling, so the
    // lane refuses it instead of moving another ~900 KiB for free. The
    // refusal happens after `invoke` succeeded, so the kernel reports it
    // as a withheld reply — the tool ran, and a retryable budget class
    // would invite a second, non-idempotent write (round 31, F1). The
    // proof it is a budget refusal is the call failing at all plus the
    // meter holding the first call's charge below.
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
    // Pre-fix this was 66 (22/call); the fix must not charge anything when
    // nothing was dropped.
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
    // Direct invoke, no kernel: the adapter reports exactly the frames it
    // skipped — 2 notifications of the computed wire length each.
    let transport = FakeTransport::new(2, 1_000);
    let mut session = McpSession::handshake(transport).expect("handshake");
    let call = Call::new("echo", vec![Arg::Value(Value::Text("hi".into()))]);
    let response = Provider::invoke(&mut session, 0, &call).expect("invoke");
    let expected = 2 * notification_line_len(1_000) as u64;
    println!(
        "R2-R08B-09 MCP direct: dropped_bytes={} expected={expected}",
        response.dropped_bytes()
    );
    assert_eq!(response.dropped_bytes(), expected);
    assert_eq!(
        response.into_value(),
        Value::Map({
            let mut map = std::collections::BTreeMap::new();
            map.insert("ok".to_string(), Value::Bool(true));
            map
        })
    );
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
