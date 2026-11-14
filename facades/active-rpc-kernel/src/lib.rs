//! Kernel facade for `active-rpc`.
//!
//! Re-exports the capability kernel surface: [`Agent`], [`Event`], [`Metrics`],
//! [`PromiseHandle`] and [`Provider`], plus the budget, capability and error
//! types needed to drive them — the value, channel, persistence, identity,
//! promise, receipt and replay types the kernel flows name, so a program using
//! only this facade can call, open channels, restore durable capabilities,
//! implement a provider, and read receipts and replay packages.

pub use active_rpc::channel::{Channel, ChannelId, Direction, Message};
pub use active_rpc::identity::{AdmittedIdentity, IdentityPolicy, PeerIdentity};
pub use active_rpc::kernel::{Agent, Event, Metrics, PromiseHandle, Provider};
pub use active_rpc::persistence::{CapabilityRecord, MemoryRecordStore, RecordStore};
pub use active_rpc::promise::{PromiseId, PromiseState};
pub use active_rpc::receipts::{Receipt, ReceiptLog};
pub use active_rpc::replay::{Op, ReplayPackage, Trace};
pub use active_rpc::value::{Arg, Call, Response, Value};
pub use active_rpc::{
    Budget, CapAttrs, CapHandle, CapId, CapToken, Error, LaneId, ProviderId, Result, ToolPolicy,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_facade_exposes_a_real_agent() {
        let agent = Agent::new();
        assert_eq!(agent.metrics().calls_queued, 0);
        assert_eq!(agent.promise_count(), 0);
    }
}
