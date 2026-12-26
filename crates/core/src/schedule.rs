//! Weekly schedules.
//!
//! Time handling uses `jiff`: it models civil (wall-clock) date-times separately from
//! instants, has DST-correct time-zone conversion built in, and is actively maintained.
//! Schedules are evaluated against a *civil* local date-time, so the minute arithmetic here
//! never sees DST or offsets: the caller converts "now" to local wall-clock time once.
//! A wall-clock hour that is skipped by a DST jump is simply never observed, and a repeated
//! hour is evaluated twice, which is the behaviour users expect from a weekly grid.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

pub const MINUTES_PER_DAY: u16 = 24 * 60;
const MINUTES_PER_WEEK: usize = 7 * MINUTES_PER_DAY as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    pub const ALL: [Self; 7] = [Self::Mon, Self::Tue, Self::Wed, Self::Thu, Self::Fri, Self::Sat, Self::Sun];

    /// Zero-based index starting at Monday.
    pub fn index(self) -> usize {
        self as usize
    }

    fn name(self) -> &'static str {
        ["mon", "tue", "wed", "thu", "fri", "sat", "sun"][self.index()]
    }
}

impl From<jiff::civil::Weekday> for Weekday {
    fn from(day: jiff::civil::Weekday) -> Self {
        Self::ALL[usize::try_from(day.to_monday_zero_offset()).expect("offset is 0..7")]
    }
}

impl FromStr for Weekday {
    type Err = ScheduleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|d| lower == d.name() || lower == full_day_name(*d))
            .ok_or_else(|| ScheduleError::InvalidDay(s.to_owned()))
    }
}

fn full_day_name(day: Weekday) -> &'static str {
    ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"][day.index()]
}

impl fmt::Display for Weekday {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ScheduleError {
    #[error("invalid day `{0}`")]
    InvalidDay(String),
    #[error("invalid time `{0}`, expected HH:MM")]
    InvalidTime(String),
    #[error("start and end are equal; use the `always` schedule for all-day blocks")]
    EmptySlot,
    #[error("invalid slot `{0}`, expected e.g. `mon-fri 09:00-17:00`")]
    InvalidSlot(String),
}

/// One weekly time range.
///
/// `start` is a minute of the day in `0..1440`, `end` is in `1..=1440`.
/// If `end <= start` the slot crosses midnight and ends on the following day,
/// so `sun 22:00-06:00` covers Sunday night into Monday morning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawSlot")]
pub struct TimeSlot {
    day: Weekday,
    start: u16,
    end: u16,
}

#[derive(Deserialize)]
struct RawSlot {
    day: Weekday,
    start: u16,
    end: u16,
}

impl TryFrom<RawSlot> for TimeSlot {
    type Error = ScheduleError;

    fn try_from(raw: RawSlot) -> Result<Self, Self::Error> {
        Self::new(raw.day, raw.start, raw.end)
    }
}

impl TimeSlot {
    pub fn new(day: Weekday, start: u16, end: u16) -> Result<Self, ScheduleError> {
        if start >= MINUTES_PER_DAY {
            return Err(ScheduleError::InvalidTime(format_minute(start)));
        }
        if end == 0 || end > MINUTES_PER_DAY {
            return Err(ScheduleError::InvalidTime(format_minute(end)));
        }
        if start == end {
            return Err(ScheduleError::EmptySlot);
        }
        Ok(Self { day, start, end })
    }

    pub fn day(self) -> Weekday {
        self.day
    }

    pub fn start(self) -> u16 {
        self.start
    }

    pub fn end(self) -> u16 {
        self.end
    }

    pub fn crosses_midnight(self) -> bool {
        self.end <= self.start
    }

    fn len_minutes(self) -> usize {
        if self.crosses_midnight() {
            usize::from(MINUTES_PER_DAY - self.start + self.end)
        } else {
            usize::from(self.end - self.start)
        }
    }

    fn start_of_week_minute(self) -> usize {
        self.day.index() * usize::from(MINUTES_PER_DAY) + usize::from(self.start)
    }

    /// `minute_of_week` counts from Monday 00:00.
    /// The modulo makes a Sunday slot that crosses midnight wrap into Monday.
    fn covers(self, minute_of_week: usize) -> bool {
        (minute_of_week + MINUTES_PER_WEEK - self.start_of_week_minute()) % MINUTES_PER_WEEK < self.len_minutes()
    }
}

impl fmt::Display for TimeSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}-{}", self.day, format_minute(self.start), format_minute(self.end))
    }
}

/// When a block is active.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "slots", rename_all = "snake_case")]
pub enum Schedule {
    /// Active whenever the block is enabled.
    #[default]
    Always,
    Weekly(Vec<TimeSlot>),
}

impl Schedule {
    pub fn is_active(&self, at: DateTime) -> bool {
        match self {
            Self::Always => true,
            Self::Weekly(slots) => {
                let minute = minute_of_week(at);
                slots.iter().any(|slot| slot.covers(minute))
            }
        }
    }

    /// Returns the first instant in `(now, now + lead]` where this schedule becomes active.
    ///
    /// Only actual whole-minute boundaries are evaluated, using the local civil datetime in
    /// `tz` for [`Self::is_active`]. Scanning instants rather than civil minutes handles DST:
    /// a skipped local start fires at the first observed active boundary, while a start in a
    /// repeated hour becomes active again on the repeated occurrence. Adjacent and overlapping
    /// slots form one active interval, and `Always` never transitions.
    pub fn next_start_within(&self, now: Timestamp, tz: &TimeZone, lead: Duration) -> Option<Timestamp> {
        if matches!(self, Self::Always) {
            return None;
        }
        let end = now.checked_add(lead).ok()?;
        // Modern UTC offsets are whole minutes, so Unix minute boundaries are exactly the
        // civil minute boundaries a weekly schedule can change on.
        let floor_secs = now.as_second() - now.as_second().rem_euclid(60);
        let floor = Timestamp::from_second(floor_secs).ok()?;
        let mut boundary = floor.checked_add(Duration::from_secs(60)).ok()?;
        let mut prev_active = self.is_active(floor.to_zoned_datetime(tz.clone()).datetime());
        while boundary <= end {
            let active = self.is_active(boundary.to_zoned_datetime(tz.clone()).datetime());
            if !prev_active && active {
                return Some(boundary);
            }
            prev_active = active;
            boundary = boundary.checked_add(Duration::from_secs(60)).ok()?;
        }
        None
    }

    /// Whether every minute active under `other` is also active under `self`.
    pub fn covers(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Always, _) => true,
            (Self::Weekly(_), _) => {
                let mine = self.coverage();
                let theirs = other.coverage();
                mine.iter().zip(&theirs).all(|(m, t)| *m || !*t)
            }
        }
    }

    fn coverage(&self) -> Vec<bool> {
        match self {
            Self::Always => vec![true; MINUTES_PER_WEEK],
            Self::Weekly(slots) => {
                let mut minutes = vec![false; MINUTES_PER_WEEK];
                for slot in slots {
                    let start = slot.start_of_week_minute();
                    for offset in 0..slot.len_minutes() {
                        minutes[(start + offset) % MINUTES_PER_WEEK] = true;
                    }
                }
                minutes
            }
        }
    }
}

impl fmt::Display for Schedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Always => f.write_str("always"),
            Self::Weekly(slots) => {
                let parts: Vec<String> = slots.iter().map(ToString::to_string).collect();
                f.write_str(&parts.join(", "))
            }
        }
    }
}

fn minute_of_week(at: DateTime) -> usize {
    let day = Weekday::from(at.weekday()).index();
    let hour = usize::try_from(at.hour()).expect("hour is non-negative");
    let minute = usize::try_from(at.minute()).expect("minute is non-negative");
    day * usize::from(MINUTES_PER_DAY) + hour * 60 + minute
}

fn format_minute(minute: u16) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

fn parse_minute(s: &str) -> Result<u16, ScheduleError> {
    let invalid = || ScheduleError::InvalidTime(s.to_owned());
    let (h, m) = s.split_once(':').ok_or_else(invalid)?;
    let h: u16 = h.parse().map_err(|_| invalid())?;
    let m: u16 = m.parse().map_err(|_| invalid())?;
    if m >= 60 || h > 24 || (h == 24 && m != 0) {
        return Err(invalid());
    }
    Ok(h * 60 + m)
}

fn parse_days(spec: &str) -> Result<Vec<Weekday>, ScheduleError> {
    let mut days = Vec::new();
    for part in spec.split(',') {
        let part = part.trim().to_ascii_lowercase();
        match part.as_str() {
            "daily" | "everyday" | "all" => days.extend(Weekday::ALL),
            "weekdays" => days.extend(&Weekday::ALL[..5]),
            "weekends" => days.extend(&Weekday::ALL[5..]),
            _ => {
                if let Some((from, to)) = part.split_once('-') {
                    let (from, to): (Weekday, Weekday) = (from.parse()?, to.parse()?);
                    let mut day = from.index();
                    loop {
                        days.push(Weekday::ALL[day]);
                        if day == to.index() {
                            break;
                        }
                        day = (day + 1) % 7;
                    }
                } else {
                    days.push(part.parse()?);
                }
            }
        }
    }
    days.sort();
    days.dedup();
    Ok(days)
}

/// Parses a human slot spec such as `mon-fri 09:00-17:00`, `sat,sun 10:00-12:00`,
/// `weekdays 22:00-06:00` or `daily 00:00-24:00`. Day ranges may wrap (`fri-mon`).
pub fn parse_slots(spec: &str) -> Result<Vec<TimeSlot>, ScheduleError> {
    let invalid = || ScheduleError::InvalidSlot(spec.to_owned());
    let (days, times) = spec.trim().rsplit_once(char::is_whitespace).ok_or_else(invalid)?;
    let (start, end) = times.split_once('-').ok_or_else(invalid)?;
    let (start, end) = (parse_minute(start)?, parse_minute(end)?);
    if start == MINUTES_PER_DAY {
        return Err(ScheduleError::InvalidTime(format_minute(start)));
    }
    parse_days(days)?
        .into_iter()
        .map(|day| TimeSlot::new(day, start, if end == 0 { MINUTES_PER_DAY } else { end }))
        .collect()
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;

    use super::*;

    // 2026-12-14 is a Monday.
    fn at(day_offset: i8, hour: i8, minute: i8) -> DateTime {
        date(2026, 12, 14 + day_offset).at(hour, minute, 0, 0)
    }

    fn weekly(spec: &str) -> Schedule {
        Schedule::Weekly(parse_slots(spec).unwrap())
    }

    fn weekly_slots(specs: &[&str]) -> Schedule {
        Schedule::Weekly(specs.iter().flat_map(|spec| parse_slots(spec).unwrap()).collect())
    }

    #[test]
    fn weekday_conversion_and_parsing() {
        assert_eq!(Weekday::from(at(0, 0, 0).weekday()), Weekday::Mon);
        assert_eq!(Weekday::from(at(6, 0, 0).weekday()), Weekday::Sun);
        assert_eq!("Tuesday".parse::<Weekday>().unwrap(), Weekday::Tue);
        assert_eq!("thu".parse::<Weekday>().unwrap(), Weekday::Thu);
        assert!("tu".parse::<Weekday>().is_err());
        assert!("mondayx".parse::<Weekday>().is_err());
    }

    #[test]
    fn simple_slot_is_half_open() {
        let s = weekly("mon 09:00-17:00");
        assert!(!s.is_active(at(0, 8, 59)));
        assert!(s.is_active(at(0, 9, 0)));
        assert!(s.is_active(at(0, 16, 59)));
        assert!(!s.is_active(at(0, 17, 0)));
        assert!(!s.is_active(at(1, 10, 0)));
    }

    #[test]
    fn midnight_crossing_slot_spills_into_next_day() {
        let s = weekly("fri 22:00-06:00");
        assert!(!s.is_active(at(4, 21, 59)));
        assert!(s.is_active(at(4, 23, 30)));
        assert!(s.is_active(at(5, 0, 0)));
        assert!(s.is_active(at(5, 5, 59)));
        assert!(!s.is_active(at(5, 6, 0)));
        assert!(!s.is_active(at(5, 23, 0)), "Saturday night is not covered");
        assert!(!s.is_active(at(3, 1, 0)), "Friday early morning is not covered");
    }

    #[test]
    fn sunday_night_wraps_to_monday() {
        let s = weekly("sun 23:00-01:00");
        assert!(s.is_active(at(6, 23, 15)));
        assert!(s.is_active(at(7, 0, 30)), "next Monday");
        assert!(s.is_active(at(0, 0, 30)), "this Monday is the same weekday");
        assert!(!s.is_active(at(0, 1, 0)));
    }

    #[test]
    fn end_of_day_and_full_day() {
        let s = weekly("tue 20:00-24:00");
        assert!(s.is_active(at(1, 23, 59)));
        assert!(!s.is_active(at(2, 0, 0)));
        let full = weekly("wed 00:00-24:00");
        assert!(full.is_active(at(2, 0, 0)) && full.is_active(at(2, 23, 59)));
        assert!(!full.is_active(at(3, 0, 0)));
        assert_eq!(parse_slots("wed 00:00-00:00").unwrap(), parse_slots("wed 00:00-24:00").unwrap());
    }

    #[test]
    fn minute_math_ignores_dst() {
        // 2026-03-08 is the US spring-forward Sunday; civil minutes are compared directly.
        let s = weekly("sun 01:30-03:30");
        assert!(s.is_active(date(2026, 3, 8).at(3, 15, 0, 0)));
        assert!(!s.is_active(date(2026, 3, 8).at(3, 30, 0, 0)));
    }

    #[test]
    fn parse_day_specs() {
        assert_eq!(parse_slots("mon-fri 09:00-17:00").unwrap().len(), 5);
        assert_eq!(parse_slots("weekends 10:00-11:00").unwrap().len(), 2);
        assert_eq!(parse_slots("daily 10:00-11:00").unwrap().len(), 7);
        let wrap: Vec<Weekday> = parse_slots("fri-mon 10:00-11:00").unwrap().iter().map(|s| s.day()).collect();
        assert_eq!(wrap, vec![Weekday::Mon, Weekday::Fri, Weekday::Sat, Weekday::Sun]);
        assert_eq!(parse_slots("mon,mon,tue 10:00-11:00").unwrap().len(), 2);
    }

    #[test]
    fn parse_rejects_bad_input() {
        assert!(matches!(parse_slots("mon"), Err(ScheduleError::InvalidSlot(_))));
        assert!(matches!(parse_slots("mon 9-17"), Err(ScheduleError::InvalidTime(_))));
        assert!(matches!(parse_slots("mon 09:60-10:00"), Err(ScheduleError::InvalidTime(_))));
        assert!(matches!(parse_slots("mon 24:00-01:00"), Err(ScheduleError::InvalidTime(_))));
        assert!(matches!(parse_slots("mon 24:30-01:00"), Err(ScheduleError::InvalidTime(_))));
        assert!(matches!(parse_slots("xyz 09:00-10:00"), Err(ScheduleError::InvalidDay(_))));
        assert_eq!(parse_slots("mon 09:00-09:00"), Err(ScheduleError::EmptySlot));
    }

    #[test]
    fn slot_validation_on_deserialize() {
        assert!(serde_json::from_str::<TimeSlot>(r#"{"day":"mon","start":1440,"end":10}"#).is_err());
        assert!(serde_json::from_str::<TimeSlot>(r#"{"day":"mon","start":10,"end":10}"#).is_err());
        let ok: TimeSlot = serde_json::from_str(r#"{"day":"mon","start":1380,"end":60}"#).unwrap();
        assert!(ok.crosses_midnight());
    }

    #[test]
    fn coverage_comparison() {
        let work = weekly("mon-fri 09:00-17:00");
        let longer = weekly("mon-fri 08:00-18:00");
        assert!(longer.covers(&work));
        assert!(!work.covers(&longer));
        assert!(Schedule::Always.covers(&work));
        assert!(!work.covers(&Schedule::Always));
        assert!(weekly("daily 00:00-24:00").covers(&Schedule::Always));
        // Two slots that together cover a midnight-crossing one.
        let split = Schedule::Weekly(
            [parse_slots("fri 22:00-24:00").unwrap(), parse_slots("sat 00:00-06:00").unwrap()].concat(),
        );
        assert!(split.covers(&weekly("fri 22:00-06:00")));
        assert!(weekly("fri 22:00-06:00").covers(&split));
    }

    #[test]
    fn display() {
        assert_eq!(weekly("sat 22:00-02:30").to_string(), "sat 22:00-02:30");
        assert_eq!(Schedule::Always.to_string(), "always");
    }

    fn utc() -> TimeZone {
        TimeZone::fixed(jiff::tz::offset(0))
    }

    fn ts(date: jiff::civil::Date, hour: i8, minute: i8, second: i8) -> Timestamp {
        date.at(hour, minute, second, 0).to_zoned_datetime(utc()).unwrap().timestamp()
    }

    #[test]
    fn next_start_within_matches_exact_lead_boundary_and_rejects_one_second_outside() {
        let s = weekly("mon 09:00-10:00");
        let start = ts(date(2026, 12, 14), 9, 0, 0);

        // At exactly five minutes of lead the window endpoint includes the start.
        let now = ts(date(2026, 12, 14), 8, 55, 0);
        assert_eq!(s.next_start_within(now, &utc(), Duration::from_secs(300)), Some(start));

        // One second later, the same start lies one second past now + lead.
        let now = ts(date(2026, 12, 14), 8, 54, 59);
        assert_eq!(s.next_start_within(now, &utc(), Duration::from_secs(300)), None);

        // Zero lead never scans a boundary.
        assert_eq!(s.next_start_within(start, &utc(), Duration::ZERO), None);
        assert_eq!(Schedule::Always.next_start_within(now, &utc(), Duration::from_secs(3600)), None);
    }

    #[test]
    fn next_start_within_ignores_starts_at_or_before_now() {
        let s = weekly("mon 09:00-10:00");
        let start = ts(date(2026, 12, 14), 9, 0, 0);
        assert_eq!(s.next_start_within(start, &utc(), Duration::from_secs(300)), None);
        let inside = ts(date(2026, 12, 14), 9, 30, 0);
        assert_eq!(s.next_start_within(inside, &utc(), Duration::from_secs(300)), None);
        let next_week_start = ts(date(2026, 12, 21), 9, 0, 0);
        assert_eq!(s.next_start_within(inside, &utc(), Duration::from_secs(7 * 86_400)), Some(next_week_start));
    }

    #[test]
    fn next_start_within_merges_adjacent_and_overlapping_slots() {
        let adjacent = weekly_slots(&["mon 09:00-10:00", "mon 10:00-11:00"]);
        let nine = ts(date(2026, 12, 14), 9, 0, 0);
        let now = ts(date(2026, 12, 14), 8, 55, 0);
        assert_eq!(adjacent.next_start_within(now, &utc(), Duration::from_secs(300)), Some(nine));
        // Still active through the join, so no second transition at 10:00.
        let inside = ts(date(2026, 12, 14), 9, 55, 0);
        assert_eq!(adjacent.next_start_within(inside, &utc(), Duration::from_secs(3600)), None);

        let overlapping = weekly_slots(&["mon 09:00-10:00", "mon 09:30-11:00"]);
        assert_eq!(overlapping.next_start_within(now, &utc(), Duration::from_secs(300)), Some(nine));
        assert_eq!(overlapping.next_start_within(inside, &utc(), Duration::from_secs(3600)), None);

        // Adjacent slots meeting across midnight also form one interval.
        let midnight_join = weekly_slots(&["mon 22:00-24:00", "tue 00:00-02:00"]);
        let late = ts(date(2026, 12, 14), 23, 55, 0);
        assert_eq!(midnight_join.next_start_within(late, &utc(), Duration::from_secs(3600)), None);
        let evening = ts(date(2026, 12, 14), 21, 55, 0);
        assert_eq!(
            midnight_join.next_start_within(evening, &utc(), Duration::from_secs(300)),
            Some(ts(date(2026, 12, 14), 22, 0, 0))
        );
    }

    #[test]
    fn next_start_within_handles_overnight_multiple_slots_and_week_rollover() {
        let overnight = weekly("fri 22:00-06:00");
        let fri_evening = ts(date(2026, 12, 18), 21, 55, 0);
        assert_eq!(
            overnight.next_start_within(fri_evening, &utc(), Duration::from_secs(300)),
            Some(ts(date(2026, 12, 18), 22, 0, 0))
        );
        let sat_early = ts(date(2026, 12, 19), 5, 55, 0);
        assert_eq!(overnight.next_start_within(sat_early, &utc(), Duration::from_secs(600)), None);
        let sat_evening = ts(date(2026, 12, 19), 21, 55, 0);
        assert_eq!(overnight.next_start_within(sat_evening, &utc(), Duration::from_secs(300)), None);

        let multi = weekly_slots(&["mon 09:00-10:00", "mon 14:00-15:00"]);
        let morning = ts(date(2026, 12, 14), 8, 55, 0);
        assert_eq!(
            multi.next_start_within(morning, &utc(), Duration::from_secs(300)),
            Some(ts(date(2026, 12, 14), 9, 0, 0))
        );
        let after_morning = ts(date(2026, 12, 14), 9, 30, 0);
        assert_eq!(
            multi.next_start_within(after_morning, &utc(), Duration::from_secs(5 * 3600)),
            Some(ts(date(2026, 12, 14), 14, 0, 0))
        );

        // Sunday night rolls into Monday, and the next week's Monday start is reachable.
        let sunday_night = weekly("sun 23:00-01:00");
        let sun_evening = ts(date(2026, 12, 20), 22, 55, 0);
        assert_eq!(
            sunday_night.next_start_within(sun_evening, &utc(), Duration::from_secs(300)),
            Some(ts(date(2026, 12, 20), 23, 0, 0))
        );
        let monday_work = weekly("mon 09:00-17:00");
        let sunday_late = ts(date(2026, 12, 20), 23, 55, 0);
        assert_eq!(
            monday_work.next_start_within(sunday_late, &utc(), Duration::from_secs(9 * 3600 + 300)),
            Some(ts(date(2026, 12, 21), 9, 0, 0))
        );
        assert_eq!(monday_work.next_start_within(sunday_late, &utc(), Duration::from_secs(9 * 3600 + 299)), None);
    }

    #[test]
    fn next_start_within_handles_dst_skipped_hour() {
        // America/New_York spring-forward: 2026-03-08 02:00-02:59 local does not exist.
        let tz = TimeZone::posix("EST5EDT,M3.2.0,M11.1.0").unwrap();
        let s = weekly("sun 02:30-03:30");
        let before = date(2026, 3, 8).at(1, 55, 0, 0).to_zoned_datetime(tz.clone()).unwrap().timestamp();
        let got = s.next_start_within(before, &tz, Duration::from_secs(35 * 60)).expect("transition");
        let got_local = got.to_zoned_datetime(tz.clone());
        assert_eq!(got_local.datetime(), date(2026, 3, 8).at(3, 0, 0, 0));
        assert_eq!(got, date(2026, 3, 8).at(3, 0, 0, 0).to_zoned_datetime(tz).unwrap().timestamp());
    }

    #[test]
    fn next_start_within_handles_dst_repeated_hour() {
        // America/New_York fall-back: 2026-11-01 01:00-01:59 local occurs twice.
        // 05:30 UTC is the first 01:30 (EDT); 06:30 UTC is the repeated 01:30 (EST).
        let tz = TimeZone::posix("EST5EDT,M3.2.0,M11.1.0").unwrap();
        let s = weekly("sun 01:30-02:30");
        let first_start = Timestamp::from_second(1_793_511_000).unwrap(); // 2026-11-01T05:30:00Z
        let second_start = Timestamp::from_second(1_793_514_600).unwrap(); // 2026-11-01T06:30:00Z
        assert_eq!(first_start.to_zoned_datetime(tz.clone()).datetime(), date(2026, 11, 1).at(1, 30, 0, 0));
        assert_eq!(second_start.to_zoned_datetime(tz.clone()).datetime(), date(2026, 11, 1).at(1, 30, 0, 0));

        let before_first = Timestamp::from_second(1_793_510_400).unwrap(); // 05:20 UTC, 01:20 EDT
        assert_eq!(s.next_start_within(before_first, &tz, Duration::from_secs(20 * 60)), Some(first_start));

        let between = Timestamp::from_second(1_793_511_800).unwrap(); // 05:40 UTC, 01:40 EDT
        // At 06:00 UTC the repeated hour starts at 01:00 and the schedule is inactive, so
        // the next inactive-to-active transition is the repeated 01:30.
        assert_eq!(s.next_start_within(between, &tz, Duration::from_secs(20 * 60)), None);
        assert_eq!(s.next_start_within(between, &tz, Duration::from_secs(60 * 60)), Some(second_start));

        // A schedule that is only active in the first half of the repeated hour re-arms at 01:00 EST.
        let narrow = weekly("sun 01:00-01:30");
        let after_first_half = Timestamp::from_second(1_793_511_600).unwrap(); // 05:30 UTC, 01:30 EDT
        assert_eq!(
            narrow.next_start_within(after_first_half, &tz, Duration::from_secs(45 * 60)),
            Some(Timestamp::from_second(1_793_512_800).unwrap())
        );
    }
}
