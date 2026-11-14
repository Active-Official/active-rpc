//! Regression guards for R2-FACADE-09: thin_peer's capability id was
//! computable from the published source.
//!
//! The peer minted its one capability under a fixed, published secret
//! (`Agent::with_secret([0x5a; 32])`) with serials starting at 0, and
//! `CapId::derive` is public and deterministic, so the first minted id was
//! derivable by anyone who read the example -- no need to observe the peer,
//! its stdout, or any network traffic. The fix mints under `Agent::new()`
//! (fresh OS randomness per run) and keeps the printed `cap <hex>` line as
//! the only distribution channel.
//!
//! These tests pin the fix two ways: the example source must contain no
//! fixed secret, and two fresh agents must mint different ids (so the
//! published-secret id is not what any run mints).

use std::fs;
use std::path::Path;

use active_rpc::cap::{CapAttrs, CapId};
use active_rpc::kernel::Provider;
use active_rpc::value::{Arg, Call, Response, Value};
use active_rpc::{Agent, Result};

fn repo_path(relative: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

struct Echo;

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

    fn invoke(&mut self, _object: u64, call: &Call) -> Result<Response> {
        let value = call
            .args
            .iter()
            .find_map(|arg| match arg {
                Arg::Value(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap_or(Value::text("ok"));
        Ok(Response::Value(value))
    }
}

fn mint_echo_cap_id(agent: &Agent) -> CapId {
    let provider = agent.register(Box::new(Echo)).expect("register provider");
    agent
        .mint(provider, 0, CapAttrs::new(&["echo"]))
        .expect("mint echo cap")
        .id()
}

#[test]
fn r2_facade_09_thin_peer_mints_under_a_random_secret() {
    let source =
        fs::read_to_string(repo_path("examples/thin_peer.rs")).expect("thin_peer example source");
    assert!(
        source.contains("let agent = Agent::new();"),
        "thin_peer must mint under Agent::new() (fresh OS randomness per run)"
    );
    // The docstring names `Agent::with_secret` to warn against it, so the
    // guard looks for a *call* (`with_secret(`), not the bare name.
    assert!(
        !source.contains("with_secret("),
        "thin_peer must not mint under a fixed secret: with_secret makes every cap id computable from the published source (R2-FACADE-09)"
    );
    assert!(
        !source.contains("[0x5a; 32]"),
        "thin_peer must not contain the published example secret"
    );
    assert!(
        source.contains("the only distribution channel"),
        "thin_peer must document that the printed cap line is the only distribution channel"
    );
}

#[test]
fn r2_facade_09_fresh_agents_mint_different_cap_ids() {
    let first = mint_echo_cap_id(&Agent::new());
    let second = mint_echo_cap_id(&Agent::new());
    assert_ne!(
        first, second,
        "two fresh agents must not mint the same cap id: a repeated id would mean the secret is not fresh per run (R2-FACADE-09)"
    );
    let published = CapId::derive(&[0x5a; 32], 0, None);
    assert_ne!(
        first, published,
        "a fresh agent must not mint the published-secret id"
    );
    assert_ne!(
        second, published,
        "a fresh agent must not mint the published-secret id"
    );
}
