//! Lanes: independent concurrent execution contexts inside one agent.
//!
//! A lane is a **budget and lifecycle scope**, not an authority boundary: any
//! lane may call any live capability (authority lives on the capability), and a
//! lane cannot gate another lane's work. What a lane owns is its call and byte
//! ceiling, its pending/completed counters and its channel subscriptions (which
//! are advisory).
//!
//! Scheduling is per provider, not per lane: a batch holds the runnable jobs of
//! one provider in queue order, and two lanes interleave because their jobs are
//! queued in the order they were issued.

use std::collections::BTreeSet;

use crate::budget::Budget;
use crate::error::{Error, Result};

/// Identity of a lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LaneId(pub u64);

impl std::fmt::Display for LaneId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "lane{}", self.0)
    }
}

/// A lane's state.
#[derive(Debug, Clone)]
pub struct Lane {
    /// Kernel-assigned identifier.
    pub id: LaneId,
    /// The name the caller chose.
    pub name: String,
    /// The lane's own call and byte ceiling.
    pub budget: Budget,
    /// Calls issued by this lane that have not completed.
    pub pending: u32,
    /// Completed calls.
    pub completed: u64,
    /// Bytes moved through this lane (calls and publishes).
    pub bytes: u64,
    /// True once an egress charge failed against the lane itself: the
    /// lane's remaining grant cannot hold a response, so any further
    /// provider run would move a full grant for free. Set by
    /// `charge_egress_for` only on the lane arm -- a `BudgetExceeded`
    /// failure of the lane check, always for a dropped charge, only on
    /// cumulative exhaustion for a value charge (a reply larger than the
    /// grant's whole ceiling is a per-call refusal, not exhaustion, and
    /// does not stick: round 31, F1) -- and checked in dispatch prepare,
    /// before `invoke` (R2-R08B-09 review rework 2, F2). A failure
    /// against one capability's own meter instead marks that meter
    /// (`BudgetMeter::byte_exhausted`), not the lane, so an unrelated
    /// capability on the same lane still runs (R2-R08B-09 review
    /// rework 3, F1). Deliberate trade: a lane-level failure refuses
    /// every later call on the lane, even one whose reply would fit --
    /// a refused charge may refuse later calls on the same lane.
    /// Sticky: lane budgets only narrow (`attenuate` refuses widening),
    /// so a stuck lane never unsticks on its own.
    pub byte_exhausted: bool,
    /// Channels this lane is subscribed to.
    ///
    /// The kernel gates every receive on this set: `Agent::recv` and
    /// `recv_topic` refuse a lane that is not listed here with
    /// `rpc/unknown-channel`, the same answer as a channel that does not exist.
    pub channels: BTreeSet<u64>,
    /// True once the lane has been destroyed; further calls are refused.
    pub closed: bool,
}

impl Lane {
    /// Create an open lane with its own budget.
    pub fn new(id: LaneId, name: impl Into<String>, budget: Budget) -> Self {
        Self {
            id,
            name: name.into(),
            budget,
            pending: 0,
            completed: 0,
            bytes: 0,
            byte_exhausted: false,
            channels: BTreeSet::new(),
            closed: false,
        }
    }

    /// Attenuate a lane's budget; refuses widening.
    pub fn attenuate(&mut self, budget: Budget) -> Result<()> {
        if !budget.is_attenuation_of(&self.budget) {
            return Err(Error::Escalation("lane budget grows"));
        }
        self.budget = budget;
        Ok(())
    }

    /// Record a completed call against the lane.
    pub fn complete(&mut self) {
        self.completed = self.completed.saturating_add(1);
        self.pending = self.pending.saturating_sub(1);
    }

    /// Close the lane.
    pub fn destroy(&mut self) {
        self.closed = true;
        self.pending = 0;
    }

    /// Whether the lane may issue another call under its budget.
    ///
    /// Pending calls count: queueing a thousand calls before `run()` must not
    /// let a lane outspend its grant.
    pub fn has_capacity(&self) -> bool {
        !self.closed && self.completed.saturating_add(self.pending as u64) < self.budget.max_calls
    }
}
