//! Pure domain core: blocks, rules, schedules, locks and the change policy.
//!
//! This crate performs no I/O.
//! Time, boot id, randomness and proofs are always passed in by the caller.

pub mod block;
pub mod engine;
pub mod frozen;
pub mod lock;
pub mod policy;
pub mod rules;
pub mod schedule;

pub use block::{Block, BlockId, BlockSettings, Mode, ValidationError};
pub use engine::{EffectivePolicy, PolicySnapshot, evaluate};
pub use frozen::{FrozenError, FrozenMode, FrozenSession, ParseFrozenModeError};
pub use lock::{Context, Lock, LockError, Proof, Protection};
pub use policy::{PolicyError, Weakening, check_change};
pub use rules::{AppIdentity, AppRule, HostPattern, RuleError, WebRule};
pub use schedule::{Schedule, ScheduleError, TimeSlot, Weekday};
