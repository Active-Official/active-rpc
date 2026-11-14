//! Client facade for `active-rpc`.
//!
//! The agent is the client: [`Agent`] mints capabilities, queues calls and
//! returns [`PromiseHandle`] values that settle in dependency order.

pub use active_rpc::kernel::{Agent, PromiseHandle, Provider};
pub use active_rpc::value::{Arg, Call, Response, Value};
pub use active_rpc::{
    Budget, CapAttrs, CapHandle, CapId, CapToken, ChannelId, Direction, Error, LaneId, ProviderId,
    Result,
};
