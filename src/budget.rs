//! Hard resource budgets.
//!
//! Every capability carries a budget, and attenuation can only shrink it. The
//! kernel charges calls and bytes: the request when the call is queued, the
//! resolved arguments when a promise grows at dispatch, and the response before
//! it is delivered. `max_wall_ms` is enforced by the adapters that can measure
//! time (local process, HTTP, MCP, WASM fuel, and the domain evaluator
//! today), and by the kernel backstop in
//! dispatch -- but only under the ADR-0022 wall-clock opt-in
//! (`Agent::use_wall_clock`): a provider that returns after its wall grant
//! has expired has its result refused with `BudgetExceeded("wall")`
//! (R2-BUDGET-01). In the default deterministic mode the kernel does not
//! enforce the wall ceiling at all; a plain provider there is unbounded
//! unless it self-enforces. Domain operations translate the same budget into
//! the Active evaluator's limits, so a call cannot spend more than the caller
//! granted even inside the evaluator.

use crate::error::{Error, Result};

/// A capability's or lane's resource budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Maximum calls through this capability (and its children in total).
    pub max_calls: u64,
    /// Maximum payload bytes moved through this capability, in both
    /// directions: arguments, the method name, capability descriptors and
    /// table deltas, envelope payload and the response the provider
    /// returns. The descriptor half is charged at queue time from the
    /// envelope (RPC-52); without it a peer could move a descriptor table
    /// past a meter that only counted arguments.
    pub max_bytes: u64,
    /// Maximum wall-clock milliseconds for one call. Enforced by the
    /// adapters that can measure time (local process, HTTP, MCP, WASM
    /// fuel, and the domain evaluator), and by the kernel backstop under
    /// the wall-clock opt-in only; unenforced by the kernel in the
    /// default deterministic mode.
    pub max_wall_ms: u64,
    /// Maximum Active IR nodes an evaluation may visit.
    pub max_nodes: u64,
    /// Maximum value nesting depth.
    pub max_depth: u64,
    /// Maximum array length.
    pub max_array_len: u64,
    /// Maximum materialised value size.
    pub max_value_size: u64,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_calls: 10_000,
            max_bytes: 64 << 20,
            max_wall_ms: 5_000,
            max_nodes: 100_000,
            max_depth: 256,
            max_array_len: 100_000,
            max_value_size: 10_000_000,
        }
    }
}

impl Budget {
    /// A tight profile for adversarial tests.
    pub fn strict() -> Self {
        Self {
            max_calls: 64,
            max_bytes: 1 << 20,
            max_wall_ms: 100,
            max_nodes: 4_096,
            max_depth: 64,
            max_array_len: 1_024,
            max_value_size: 1 << 20,
        }
    }

    /// A small budget with a fixed call allowance, for attenuation tests.
    pub fn calls(limit: u64) -> Self {
        Self {
            max_calls: limit,
            ..Budget::default()
        }
    }

    /// Reject a budget that would disable a ceiling.
    pub fn check(&self) -> Result<()> {
        for (name, value) in [
            ("max_calls", self.max_calls),
            ("max_bytes", self.max_bytes),
            ("max_wall_ms", self.max_wall_ms),
            ("max_nodes", self.max_nodes),
            ("max_depth", self.max_depth),
            ("max_array_len", self.max_array_len),
            ("max_value_size", self.max_value_size),
        ] {
            if value == 0 {
                return Err(Error::InvalidArgument(match name {
                    "max_calls" => "max_calls must be non-zero",
                    "max_bytes" => "max_bytes must be non-zero",
                    "max_wall_ms" => "max_wall_ms must be non-zero",
                    "max_nodes" => "max_nodes must be non-zero",
                    "max_depth" => "max_depth must be non-zero",
                    "max_array_len" => "max_array_len must be non-zero",
                    _ => "max_value_size must be non-zero",
                }));
            }
        }
        Ok(())
    }

    /// True when every ceiling of `self` is at most `parent`'s.
    pub fn is_attenuation_of(&self, parent: &Budget) -> bool {
        self.max_calls <= parent.max_calls
            && self.max_bytes <= parent.max_bytes
            && self.max_wall_ms <= parent.max_wall_ms
            && self.max_nodes <= parent.max_nodes
            && self.max_depth <= parent.max_depth
            && self.max_array_len <= parent.max_array_len
            && self.max_value_size <= parent.max_value_size
    }

    /// Pointwise minimum: the strongest attenuation of two budgets.
    pub fn intersect(&self, other: &Budget) -> Budget {
        Budget {
            max_calls: self.max_calls.min(other.max_calls),
            max_bytes: self.max_bytes.min(other.max_bytes),
            max_wall_ms: self.max_wall_ms.min(other.max_wall_ms),
            max_nodes: self.max_nodes.min(other.max_nodes),
            max_depth: self.max_depth.min(other.max_depth),
            max_array_len: self.max_array_len.min(other.max_array_len),
            max_value_size: self.max_value_size.min(other.max_value_size),
        }
    }

    /// Map onto the Active evaluator's budget.
    ///
    /// The evaluator's ceilings never exceed the grant: a capability cannot be
    /// used to outspend the bytes it was given just because its per-value
    /// ceiling is larger. `max_keys` and `max_total_value_size` are derived
    /// from the grant and then clamped to it.
    pub fn to_active_budget(&self) -> active_core::Budget {
        active_core::Budget {
            max_nodes: self.max_nodes,
            max_depth: self.max_depth,
            max_array_len: self.max_array_len,
            max_keys: self.max_array_len.min(self.max_depth.saturating_mul(64)),
            max_wall_ms: self.max_wall_ms,
            max_value_size: self.max_value_size,
            max_total_value_size: self.max_value_size.min(self.max_bytes),
        }
    }
}

/// Why a meter stuck, once a failed egress charge stuck it.
///
/// The kind decides whether a returned reservation can ever re-arm
/// the meter (R2-R08B-09 review rework 5): a dropped charge moved
/// bytes the ledger can never record, so its stick is permanent; a
/// value charge failed only because the meter was cumulatively
/// exhausted, so its stick lasts only while the meter's remaining
/// bytes stay below the charge that failed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stuck {
    /// A dropped charge failed: the adapter/provider already moved
    /// these bytes, the meter records nothing for them, and no later
    /// reservation return can un-move them. Permanent.
    Dropped,
    /// A value charge failed cumulatively. Cleared by `release`
    /// only once the meter's remaining bytes cover it.
    Value {
        /// The charge that failed it, in bytes.
        bytes: u64,
    },
}

/// Mutable charge counter attached to one capability use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetMeter {
    budget: Budget,
    calls: u64,
    bytes: u64,
    /// Why this meter stuck, once a failed egress charge stuck it
    /// (R2-R08B-09 review rework 3, F1; made kind- and size-aware in
    /// review rework 5): a dropped charge always sticks, because the
    /// bytes already moved and the ledger can never record them -- a
    /// dropped stick is permanent and no reservation return ever
    /// clears it. A value charge sticks only on cumulative exhaustion
    /// (a reply larger than the grant's whole ceiling is a per-call
    /// refusal, not exhaustion), and records the charge that failed
    /// it: `release` clears it only when the meter's remaining bytes
    /// have grown to cover that charge. Set by `charge_egress_for`
    /// on the meter that refused, and checked in dispatch prepare,
    /// before `invoke`: the exhaustion belongs to the capability whose
    /// grant failed, not to the lane it happened to share -- an
    /// unrelated capability on the same lane must still run. A stuck
    /// meter never unsticks on its own; only a returned grant that
    /// covers the failed value charge re-arms it.
    byte_exhausted: Option<Stuck>,
}

impl BudgetMeter {
    /// Start a meter at zero usage against `budget`.
    pub fn new(budget: Budget) -> Self {
        Self {
            budget,
            calls: 0,
            bytes: 0,
            byte_exhausted: None,
        }
    }

    /// True once a failed egress charge stuck this meter.
    pub fn is_byte_exhausted(&self) -> bool {
        self.byte_exhausted.is_some()
    }

    /// Mark this meter byte-exhausted: no further provider run may be
    /// admitted on the capability this meter bounds.
    ///
    /// The mark is kind- and size-aware (R2-R08B-09 review rework 5):
    /// `Stuck::Dropped` is permanent -- a later mark never downgrades
    /// it to a value stick, because the dropped bytes already moved
    /// and the ledger can never record them. A value stick records
    /// the charge that failed it, and a later value mark keeps the
    /// larger of the two: the stick must cover the largest failed
    /// charge, or a return covering only the smaller one would clear
    /// a meter the larger charge still exhausts.
    pub fn mark_byte_exhausted(&mut self, stuck: Stuck) {
        match (self.byte_exhausted, stuck) {
            (Some(Stuck::Dropped), _) => {}
            (Some(Stuck::Value { bytes: old }), Stuck::Value { bytes: new }) => {
                self.byte_exhausted = Some(Stuck::Value {
                    bytes: old.max(new),
                });
            }
            (_, stuck) => self.byte_exhausted = Some(stuck),
        }
    }

    /// The ceiling this meter enforces.
    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Remaining byte allowance.
    pub fn remaining_bytes(&self) -> u64 {
        self.budget.max_bytes.saturating_sub(self.bytes)
    }

    /// Refuse unless `calls` and `bytes` more fit under both ceilings.
    ///
    /// Used by an export, which transfers a grant out of the meters that hold it
    /// rather than charging a call.
    pub fn check_reserve(&self, calls: u64, bytes: u64) -> Result<()> {
        let total_calls = self
            .calls
            .checked_add(calls)
            .ok_or(Error::BudgetExceeded("call"))?;
        if total_calls > self.budget.max_calls {
            return Err(Error::BudgetExceeded("call"));
        }
        let total_bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or(Error::BudgetExceeded("byte"))?;
        if total_bytes > self.budget.max_bytes {
            return Err(Error::BudgetExceeded("byte"));
        }
        Ok(())
    }

    /// Reserve `calls` and `bytes` without consuming the current call counter's
    /// meaning: the grant has moved out, it was not spent here.
    pub fn reserve(&mut self, calls: u64, bytes: u64) -> Result<()> {
        self.check_reserve(calls, bytes)?;
        self.calls = self.calls.saturating_add(calls);
        self.bytes = self.bytes.saturating_add(bytes);
        Ok(())
    }

    /// Return a previous `reserve`: the grant that moved out never came back
    /// as a live capability, so the meters that held it get it back
    /// (R2-PERSIST-02). Saturating: a meter whose capability was dropped
    /// since the reserve is gone, and a reservation is returned at most once
    /// (the pin that records it is removed first), so the subtraction can
    /// never run past what the reserve added. Returning bytes also
    /// re-arms a meter a failed VALUE egress charge stuck (R2-R08B-09
    /// review rework 4, F1, refined in review rework 5): the stick
    /// records the charge that failed it, and the return clears it
    /// only when the meter's remaining bytes now cover that charge --
    /// a return smaller than the failed charge leaves the meter stuck,
    /// and a reply that still does not fit fails at egress again and
    /// re-sticks it. A DROPPED-charge stick is never cleared: the
    /// bytes already moved and the ledger can never record them, so
    /// no return, however large, re-arms that meter. A return of zero
    /// bytes changes nothing and leaves the flag alone.
    pub fn release(&mut self, calls: u64, bytes: u64) {
        self.calls = self.calls.saturating_sub(calls);
        self.bytes = self.bytes.saturating_sub(bytes);
        if bytes > 0 {
            if let Some(Stuck::Value { bytes: failed }) = self.byte_exhausted {
                if self.remaining_bytes() >= failed {
                    self.byte_exhausted = None;
                }
            }
        }
    }

    /// Calls charged so far.
    pub fn calls(&self) -> u64 {
        self.calls
    }

    /// Payload bytes charged so far.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Remaining call allowance.
    pub fn remaining_calls(&self) -> u64 {
        self.budget.max_calls.saturating_sub(self.calls)
    }

    /// Refuse unless one more call of `bytes` fits under every ceiling.
    ///
    /// Kept separate from [`BudgetMeter::charge`] so a caller that charges a
    /// chain of meters (a capability and its ancestors) can check them all
    /// before charging any: a refused call must not consume part of a grant.
    /// Arithmetic is checked, so a hostile byte count cannot wrap the counter
    /// and quietly disable the ceiling.
    pub fn check(&self, bytes: u64) -> Result<()> {
        if self.calls >= self.budget.max_calls {
            return Err(Error::BudgetExceeded("call"));
        }
        let total = self
            .bytes
            .checked_add(bytes)
            .ok_or(Error::BudgetExceeded("byte"))?;
        if total > self.budget.max_bytes {
            return Err(Error::BudgetExceeded("byte"));
        }
        Ok(())
    }

    /// Refuse unless `bytes` more fit under the byte ceiling.
    ///
    /// Used when an already-charged call grows at dispatch: the extra bytes are
    /// checked against every meter in the chain before any of them is charged.
    pub fn check_bytes(&self, bytes: u64) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        let total = self
            .bytes
            .checked_add(bytes)
            .ok_or(Error::BudgetExceeded("byte"))?;
        if total > self.budget.max_bytes {
            return Err(Error::BudgetExceeded("byte"));
        }
        Ok(())
    }

    /// Charge bytes without consuming a call.
    ///
    /// Used when a queued argument grew at dispatch: a promise that resolved to
    /// a larger value than its placeholder still has to be paid for.
    pub fn charge_bytes(&mut self, bytes: u64) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        self.check_bytes(bytes)?;
        self.bytes = self.bytes.saturating_add(bytes);
        Ok(())
    }

    /// Charge one call and `bytes` of payload.
    pub fn charge(&mut self, bytes: u64) -> Result<()> {
        self.check(bytes)?;
        self.calls = self.calls.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes);
        Ok(())
    }
}
