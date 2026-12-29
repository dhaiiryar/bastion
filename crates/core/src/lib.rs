//! Pure domain core: blocks, rules, schedules, locks and the change policy.
//!
//! This crate performs no I/O.
//! Time, boot id, randomness and proofs are always passed in by the caller.

pub mod block;
pub mod engine;
pub mod export;
pub mod frozen;
pub mod lock;
pub mod policy;
pub mod rules;
pub mod schedule;
pub mod stats;
pub mod sync;

pub use block::{Block, BlockId, BlockSettings, Mode, ValidationError};
pub use engine::{EffectivePolicy, PolicySnapshot, RuntimeBlockState, evaluate};
pub use export::{
    DuplicateStrategy, EXPORT_FORMAT_ID, EXPORT_FORMAT_VERSION, ExportEnvelope, ExportError, ExportSource,
    ExportedBlock, ExportedLock, ImportActionKind, ImportItemAction, ImportItemSummary, ImportMode, ImportPlan,
    ImportPreview, export_blocks, parse_and_migrate_export, plan_import,
};
pub use frozen::{FrozenError, FrozenMode, FrozenSession, ParseFrozenModeError};
pub use lock::{Context, Lock, LockError, Proof, Protection};
pub use policy::{PolicyError, Weakening, check_change};
pub use rules::{AppIdentity, AppRule, HostPattern, RuleError, WebRule};
pub use schedule::{Schedule, ScheduleError, TimeSlot, Weekday};
pub use stats::{
    AllowanceStatus, BreakConfig, BreakPhase, BreakStatus, DailyAllowance, DailyReport, MAX_WEEKLY_SECS,
    ParseUsageKindError, RefillPeriod, StatsError, UsageEntry, UsageKind, evaluate_break, format_local_date,
    format_local_week_key, format_session_key, normalize_app_target, normalize_site_target, validate_date,
    validate_usage_duration,
};
pub use sync::{SyncMergeOutcome, build_sync_envelope, merge_blocks_strictest_lock_wins};
