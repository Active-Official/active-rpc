//! R2-FACADE-01: the client facade must be closed under its documented
//! flow. A program using ONLY `active-rpc-client` can register a provider,
//! mint a capability, open a lane, call through it, and open a channel.
//! Every type named here is a re-export in `src/lib.rs`: deleting any one
//! of them must fail this file's build (see also R2-FACADE-08, which asks
//! for one such flow test per facade; this file is the client facade's).

use active_rpc_client::{
    Agent, Arg, Budget, Call, CapAttrs, CapHandle, CapId, CapToken, ChannelId, Direction, Error,
    LaneId, PromiseHandle, Provider, ProviderId, Response, Result, Value,
};

/// A provider that echoes its first value argument back.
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
        if call.method != "echo" {
            return Err(Error::InvalidArgument("unknown method"));
        }
        let value = match call.args.first() {
            Some(Arg::Value(value)) => value.clone(),
            _ => Value::Int(7),
        };
        Ok(Response::Value(value))
    }
}

#[test]
fn r2_facade_01_client_facade_mints_lanes_and_calls() -> Result<()> {
    let agent = Agent::new();
    let provider_id: ProviderId = agent.register(Box::new(Echo))?;
    let cap: CapHandle = agent.mint(provider_id, 1, CapAttrs::new(&["echo"]))?;
    let lane: LaneId = agent.create_lane("main", Budget::default())?;
    let promise: PromiseHandle = agent.call(lane, &cap, "echo", vec![Arg::value(Value::Int(7))])?;
    assert!(matches!(promise.value()?, Value::Int(7)));
    let cap_id: CapId = cap.id();
    assert_eq!(cap_id.correlation_id().len(), 16);
    Ok(())
}

#[test]
fn r2_facade_01_client_facade_opens_a_channel_and_sends() -> Result<()> {
    let agent = Agent::new();
    let lane: LaneId = agent.create_lane("main", Budget::default())?;
    let channel: ChannelId = agent.create_channel("events", Direction::Both)?;
    assert!(Direction::Both.can_send());
    assert!(Direction::Both.can_receive());
    agent.subscribe(lane, channel)?;
    let first = agent.send(lane, channel, Value::Int(1), &[])?;
    let second = agent.send(lane, channel, Value::Int(2), &[])?;
    assert!(second > first, "channel sends carry increasing sequences");
    Ok(())
}

#[test]
fn r2_facade_01_revoked_capability_names_its_token_in_the_error() -> Result<()> {
    let agent = Agent::new();
    let provider_id: ProviderId = agent.register(Box::new(Echo))?;
    let cap: CapHandle = agent.mint(provider_id, 1, CapAttrs::new(&["echo"]))?;
    let lane: LaneId = agent.create_lane("main", Budget::default())?;
    agent.revoke(&cap)?;
    let err = agent
        .call(lane, &cap, "echo", vec![])
        .expect_err("a revoked capability must not call");
    let token: CapToken = match err {
        Error::UnknownCapability(token) | Error::Revoked(token) => token,
        other => panic!("expected an unknown-capability/revoked error, got {other}"),
    };
    assert_eq!(token.correlation_id().len(), 16);
    Ok(())
}
