//! Locks: what stands between the user and weakening a block.
//!
//! Locks are pure data.
//! Everything that needs the outside world (current time, boot id, random salts and
//! challenges) is supplied by the caller through [`Context`], [`Proof`] or arguments.

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

/// Shortest random text the daemon will accept for a random-text lock.
pub const MIN_RANDOM_TEXT_LEN: u16 = 8;
/// Longest random text; long enough to be unpleasant, short enough to fit a terminal.
pub const MAX_RANDOM_TEXT_LEN: u16 = 4096;
/// Minimum salt length accepted for password hashing.
pub const MIN_SALT_LEN: usize = 16;

/// Facts about "now" that lock and schedule decisions depend on.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub now: Timestamp,
    /// Local wall-clock time, used for schedules.
    pub local: jiff::civil::DateTime,
    /// Contents of `/proc/sys/kernel/random/boot_id`.
    pub boot_id: &'a str,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Lock {
    #[default]
    None,
    /// Timer locks are stored as their end instant (see [`Lock::timer`]).
    Until { end: Timestamp },
    /// Unlocked by typing back a daemon-generated random text of `length` characters.
    RandomText { length: u16 },
    /// Unlocked once the machine has booted again.
    Restart { boot_id: String },
    /// Argon2 PHC string; a friend keeps the password.
    Password { hash: String },
}

/// Evidence offered to satisfy an engaged lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    None,
    /// `expected` is the challenge the daemon issued; `typed` is what the user entered.
    RandomText {
        expected: String,
        typed: String,
    },
    Password(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum LockError {
    #[error("timer duration must be positive")]
    NonPositiveDuration,
    #[error("timer end is out of range")]
    OutOfRange,
    #[error("random text length must be between {MIN_RANDOM_TEXT_LEN} and {MAX_RANDOM_TEXT_LEN}")]
    RandomTextLength,
    #[error("password must not be empty")]
    EmptyPassword,
    #[error("salt must be at least {MIN_SALT_LEN} bytes")]
    ShortSalt,
    #[error("password hashing failed: {0}")]
    Hash(String),
    #[error("invalid password hash")]
    InvalidHash,
    #[error("restart lock boot id must not be empty")]
    EmptyBootId,
}

impl Lock {
    pub fn timer(now: Timestamp, duration: SignedDuration) -> Result<Self, LockError> {
        if !duration.is_positive() {
            return Err(LockError::NonPositiveDuration);
        }
        let end = now.checked_add(duration).map_err(|_| LockError::OutOfRange)?;
        Ok(Self::Until { end })
    }

    pub fn random_text(length: u16) -> Result<Self, LockError> {
        if !(MIN_RANDOM_TEXT_LEN..=MAX_RANDOM_TEXT_LEN).contains(&length) {
            return Err(LockError::RandomTextLength);
        }
        Ok(Self::RandomText { length })
    }

    pub fn restart(ctx: &Context<'_>) -> Self {
        Self::Restart { boot_id: ctx.boot_id.to_owned() }
    }

    /// Hashes `password` with Argon2id; `salt` must come from a CSPRNG.
    pub fn password(password: &str, salt: &[u8]) -> Result<Self, LockError> {
        if password.is_empty() {
            return Err(LockError::EmptyPassword);
        }
        if salt.len() < MIN_SALT_LEN {
            return Err(LockError::ShortSalt);
        }
        let hash = Argon2::default()
            .hash_password_with_salt(password.as_bytes(), salt)
            .map_err(|e| LockError::Hash(e.to_string()))?;
        Ok(Self::Password { hash: hash.to_string() })
    }

    /// Checks invariants that constructors enforce, for locks that arrived via deserialisation.
    pub fn validate(&self) -> Result<(), LockError> {
        match self {
            Self::RandomText { length } => Self::random_text(*length).map(drop),
            Self::Password { hash } => PasswordHash::new(hash).map(|_| ()).map_err(|_| LockError::InvalidHash),
            Self::Restart { boot_id } => {
                if boot_id.trim().is_empty() {
                    return Err(LockError::EmptyBootId);
                }
                Ok(())
            }
            Self::None | Self::Until { .. } => Ok(()),
        }
    }

    /// Whether the lock currently prevents weakening changes (absent a valid proof).
    pub fn is_engaged(&self, ctx: &Context<'_>) -> bool {
        match self {
            Self::None => false,
            Self::Until { end } => ctx.now < *end,
            Self::RandomText { .. } | Self::Password { .. } => true,
            Self::Restart { boot_id } => boot_id == ctx.boot_id,
        }
    }

    pub fn is_satisfied_by(&self, proof: &Proof) -> bool {
        match (self, proof) {
            (Self::RandomText { length }, Proof::RandomText { expected, typed }) => {
                expected.chars().count() >= usize::from(*length) && typed == expected
            }
            (Self::Password { hash }, Proof::Password(password)) => verify_password(hash, password),
            _ => false,
        }
    }

    /// Whether `self` restricts at least as much as `old`.
    /// Replacing an engaged lock with an incomparable kind counts as weaker.
    pub fn is_at_least(&self, old: &Self, ctx: &Context<'_>) -> bool {
        if !old.is_engaged(ctx) {
            return true;
        }
        match (old, self) {
            (Self::Until { end: old_end }, Self::Until { end }) => end >= old_end,
            (Self::RandomText { length: old_len }, Self::RandomText { length }) => length >= old_len,
            (Self::Restart { boot_id: old_id }, Self::Restart { boot_id }) => boot_id == old_id,
            (Self::Password { hash: old_hash }, Self::Password { hash }) => hash == old_hash,
            _ => false,
        }
    }

    /// The protection this lock offers right now, if engaged.
    pub fn protection(&self, ctx: &Context<'_>) -> Option<Protection> {
        if !self.is_engaged(ctx) {
            return None;
        }
        Some(match self {
            Self::None => unreachable!("never engaged"),
            Self::Until { end } => Protection::Until { end: *end },
            Self::RandomText { length } => Protection::RandomText { length: *length },
            Self::Restart { .. } => Protection::Restart,
            Self::Password { .. } => Protection::Password,
        })
    }
}

fn verify_password(hash: &str, password: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
}

/// Why a weakening change is blocked. Contains no secrets, so it is safe to show clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Protection {
    Until {
        end: Timestamp,
    },
    RandomText {
        length: u16,
    },
    Restart,
    Password,
    /// The block's schedule is active and the block is schedule-locked.
    ScheduleLock,
}

impl std::fmt::Display for Protection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Until { end } => write!(f, "the block is locked until {end}"),
            Self::RandomText { length } => {
                write!(f, "the block is locked; unlock it by typing a {length}-character random text")
            }
            Self::Restart => f.write_str("the block is locked until the computer restarts"),
            Self::Password => f.write_str("the block is password-locked"),
            Self::ScheduleLock => f.write_str("the block is schedule-locked and its schedule is active"),
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;

    use super::*;

    const SALT: &[u8] = b"0123456789abcdef";

    fn ctx(now: Timestamp) -> Context<'static> {
        Context { now, local: date(2026, 12, 14).at(12, 0, 0, 0), boot_id: "boot-a" }
    }

    fn t(secs: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + secs).unwrap()
    }

    #[test]
    fn timer_lock_engaged_until_end() {
        let lock = Lock::timer(t(0), SignedDuration::from_mins(30)).unwrap();
        assert_eq!(lock, Lock::Until { end: t(1800) });
        assert!(lock.is_engaged(&ctx(t(1799))));
        assert!(!lock.is_engaged(&ctx(t(1800))));
        assert_eq!(Lock::timer(t(0), SignedDuration::ZERO), Err(LockError::NonPositiveDuration));
        assert_eq!(Lock::timer(t(0), SignedDuration::from_secs(-5)), Err(LockError::NonPositiveDuration));
    }

    #[test]
    fn restart_lock_tracks_boot_id() {
        let lock = Lock::restart(&ctx(t(0)));
        assert!(lock.is_engaged(&ctx(t(0))));
        let rebooted = Context { boot_id: "boot-b", ..ctx(t(0)) };
        assert!(!lock.is_engaged(&rebooted));
    }

    #[test]
    fn random_text_proof() {
        assert_eq!(Lock::random_text(3), Err(LockError::RandomTextLength));
        let lock = Lock::random_text(10).unwrap();
        assert!(lock.is_engaged(&ctx(t(0))));
        let good = Proof::RandomText { expected: "abcdefghij".into(), typed: "abcdefghij".into() };
        let typo = Proof::RandomText { expected: "abcdefghij".into(), typed: "abcdefghiJ".into() };
        let short = Proof::RandomText { expected: "abc".into(), typed: "abc".into() };
        assert!(lock.is_satisfied_by(&good));
        assert!(!lock.is_satisfied_by(&typo));
        assert!(!lock.is_satisfied_by(&short), "challenge shorter than the lock requires");
        assert!(!lock.is_satisfied_by(&Proof::Password("abcdefghij".into())));
        assert!(!lock.is_satisfied_by(&Proof::None));
    }

    #[test]
    fn password_proof() {
        assert_eq!(Lock::password("", SALT), Err(LockError::EmptyPassword));
        assert_eq!(Lock::password("pw", b"short"), Err(LockError::ShortSalt));
        let lock = Lock::password("correct horse", SALT).unwrap();
        let Lock::Password { hash } = &lock else { panic!("expected password lock") };
        assert!(hash.starts_with("$argon2id$"));
        assert!(!hash.contains("correct horse"));
        assert!(lock.is_satisfied_by(&Proof::Password("correct horse".into())));
        assert!(!lock.is_satisfied_by(&Proof::Password("wrong".into())));
        assert!(!Lock::Password { hash: "garbage".into() }.is_satisfied_by(&Proof::Password("x".into())));
    }

    #[test]
    fn strength_ordering() {
        let c = ctx(t(0));
        let until = |s| Lock::Until { end: t(s) };
        assert!(until(200).is_at_least(&until(100), &c), "extending is stronger");
        assert!(!until(50).is_at_least(&until(100), &c), "shortening is weaker");
        assert!(Lock::None.is_at_least(&until(-1), &c), "expired lock imposes nothing");
        assert!(!Lock::None.is_at_least(&until(100), &c));
        assert!(until(100).is_at_least(&Lock::None, &c));
        let rt = |n| Lock::RandomText { length: n };
        assert!(rt(20).is_at_least(&rt(10), &c));
        assert!(!rt(9).is_at_least(&rt(10), &c));
        assert!(!rt(4000).is_at_least(&until(100), &c), "different kinds are incomparable");
        let pw = Lock::Password { hash: "a".into() };
        assert!(pw.is_at_least(&pw.clone(), &c));
        assert!(!Lock::Password { hash: "b".into() }.is_at_least(&pw, &c));
    }

    #[test]
    fn serde_shape() {
        let json = serde_json::to_string(&Lock::RandomText { length: 50 }).unwrap();
        assert_eq!(json, r#"{"kind":"random_text","length":50}"#);
        let none: Lock = serde_json::from_str(r#"{"kind":"none"}"#).unwrap();
        assert_eq!(none, Lock::None);
        let bad: Lock = serde_json::from_str(r#"{"kind":"random_text","length":1}"#).unwrap();
        assert!(bad.validate().is_err());
        let bad_pw: Lock = serde_json::from_str(r#"{"kind":"password","hash":"not-a-phc-hash"}"#).unwrap();
        assert_eq!(bad_pw.validate(), Err(LockError::InvalidHash));
        let bad_boot: Lock = serde_json::from_str(r#"{"kind":"restart","boot_id":"  "}"#).unwrap();
        assert_eq!(bad_boot.validate(), Err(LockError::EmptyBootId));
        let good_pw = Lock::password("secret", SALT).unwrap();
        assert_eq!(good_pw.validate(), Ok(()));
        let good_boot = Lock::Restart { boot_id: "boot-1".into() };
        assert_eq!(good_boot.validate(), Ok(()));
    }
}
