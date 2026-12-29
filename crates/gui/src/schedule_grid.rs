//! Weekly 7x24 hour grid model and conversions for [`Schedule`].

use bastion_core::schedule::{Schedule, TimeSlot, Weekday, parse_slots};

/// Preset weekly schedules offered in the schedule editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulePreset {
    Workdays,
    Evenings,
    Weekends,
    AllDay,
    Clear,
}

/// Editable 7x24 hour grid plus any sub-hour [`TimeSlot`]s preserved verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScheduleGrid {
    pub cells: [[bool; 24]; 7],
    pub extra_slots: Vec<TimeSlot>,
}

impl ScheduleGrid {
    /// Builds a grid representing `schedule`.
    ///
    /// `Schedule::Always` expands to all 7x24 hours active so switching from
    /// "Always" to "Weekly" preserves full coverage. Non-hour-aligned slots are
    /// stored in `extra_slots`.
    pub fn from_schedule(schedule: &Schedule) -> Self {
        match schedule {
            Schedule::Always => Self { cells: [[true; 24]; 7], extra_slots: Vec::new() },
            Schedule::Weekly(slots) => {
                let mut grid = Self::default();
                for &slot in slots {
                    grid.apply_slot(slot);
                }
                grid
            }
        }
    }

    /// Converts the grid back into a [`Schedule::Weekly`] with contiguous hours coalesced.
    pub fn to_schedule(&self) -> Schedule {
        let mut slots = Vec::new();
        for (day_idx, hours) in self.cells.iter().enumerate() {
            let day = Weekday::ALL[day_idx];
            let mut hour: u16 = 0;
            while usize::from(hour) < 24 {
                if !hours[usize::from(hour)] {
                    hour += 1;
                    continue;
                }
                let start_hour = hour;
                while usize::from(hour) < 24 && hours[usize::from(hour)] {
                    hour += 1;
                }
                if let Ok(slot) = TimeSlot::new(day, start_hour * 60, hour * 60) {
                    slots.push(slot);
                }
            }
        }
        for &extra in &self.extra_slots {
            if !slots.contains(&extra) {
                slots.push(extra);
            }
        }
        Schedule::Weekly(slots)
    }

    /// Toggles a single `(day, hour)` cell if indices are in range (`0..7`, `0..24`).
    pub fn toggle_cell(&mut self, day: usize, hour: usize) {
        if let Some(cell) = self.cells.get_mut(day).and_then(|hours| hours.get_mut(hour)) {
            *cell = !*cell;
        }
    }

    /// Clears a day if all 24 hours are active; otherwise sets all 24 hours active.
    pub fn toggle_day(&mut self, day: usize) {
        if day >= 7 {
            return;
        }
        let target = !self.is_day_full(day);
        self.cells[day].fill(target);
    }

    /// Replaces the grid with the chosen preset, clearing `extra_slots`.
    pub fn apply_preset(&mut self, preset: SchedulePreset) {
        self.cells = [[false; 24]; 7];
        self.extra_slots.clear();
        match preset {
            SchedulePreset::Clear => {}
            SchedulePreset::AllDay => {
                self.cells = [[true; 24]; 7];
            }
            SchedulePreset::Workdays => {
                for day in &mut self.cells[..5] {
                    day[9..17].fill(true);
                }
            }
            SchedulePreset::Evenings => {
                for day in &mut self.cells {
                    day[18..23].fill(true);
                }
            }
            SchedulePreset::Weekends => {
                for day in &mut self.cells[5..] {
                    day.fill(true);
                }
            }
        }
    }

    /// Parses a human slot spec (e.g. `mon-fri 09:00-17:00` or `sat 10:30-12:15`) and merges it.
    pub fn add_slot_spec(&mut self, spec: &str) -> Result<(), String> {
        let slots = parse_slots(spec).map_err(|err| err.to_string())?;
        for slot in slots {
            self.apply_slot(slot);
        }
        Ok(())
    }

    /// Removes a sub-hour slot from `extra_slots` by index if present.
    pub fn remove_extra_slot(&mut self, index: usize) {
        if index < self.extra_slots.len() {
            self.extra_slots.remove(index);
        }
    }

    /// Total number of active hour cells in the 7x24 grid.
    pub fn active_hour_count(&self) -> usize {
        self.cells.iter().flatten().filter(|&&active| active).count()
    }

    /// Whether all 24 hour cells on `day` are active.
    pub fn is_day_full(&self, day: usize) -> bool {
        self.cells.get(day).is_some_and(|hours| hours.iter().all(|&active| active))
    }

    fn apply_slot(&mut self, slot: TimeSlot) {
        let start = slot.start();
        let end = slot.end();
        if start.is_multiple_of(60) && end.is_multiple_of(60) {
            let day = slot.day().index();
            let start_h = usize::from(start / 60);
            let end_h = usize::from(end / 60);
            if slot.crosses_midnight() {
                self.cells[day][start_h..24].fill(true);
                self.cells[(day + 1) % 7][0..end_h].fill(true);
            } else {
                self.cells[day][start_h..end_h].fill(true);
            }
        } else if !self.extra_slots.contains(&slot) {
            self.extra_slots.push(slot);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_empty() {
        let grid = ScheduleGrid::default();
        assert_eq!(grid.active_hour_count(), 0);
        assert_eq!(grid.extra_slots, []);
        assert_eq!(grid.to_schedule(), Schedule::Weekly(vec![]));
    }

    #[test]
    fn always_round_trip_covers_every_hour() {
        let grid = ScheduleGrid::from_schedule(&Schedule::Always);
        assert_eq!(grid.active_hour_count(), 7 * 24);
        for day in 0..7 {
            assert!(grid.is_day_full(day));
        }
        let schedule = grid.to_schedule();
        assert!(schedule.covers(&Schedule::Always));
        assert_eq!(
            schedule,
            Schedule::Weekly(Weekday::ALL.into_iter().map(|day| TimeSlot::new(day, 0, 24 * 60).unwrap()).collect())
        );
    }

    #[test]
    fn weekly_round_trip_and_coalescing() {
        let mut grid = ScheduleGrid::default();
        // Adjacent hours on Monday: 9..12 and 14..16 -> two slots
        for h in [9, 10, 11, 14, 15] {
            grid.toggle_cell(0, h);
        }
        let sched = grid.to_schedule();
        assert_eq!(
            sched,
            Schedule::Weekly(vec![
                TimeSlot::new(Weekday::Mon, 9 * 60, 12 * 60).unwrap(),
                TimeSlot::new(Weekday::Mon, 14 * 60, 16 * 60).unwrap(),
            ])
        );
        // Round-trip back to grid
        assert_eq!(ScheduleGrid::from_schedule(&sched), grid);
    }

    #[test]
    fn midnight_crossing_slot_splits_across_days() {
        let sun_night = TimeSlot::new(Weekday::Sun, 22 * 60, 6 * 60).unwrap();
        let orig = Schedule::Weekly(vec![sun_night]);
        let grid = ScheduleGrid::from_schedule(&orig);

        assert!(grid.cells[6][22]);
        assert!(grid.cells[6][23]);
        assert!(!grid.cells[6][21]);
        for (h, &active) in grid.cells[0].iter().take(6).enumerate() {
            assert!(active, "Monday hour {h} should be active");
        }
        assert!(!grid.cells[0][6]);

        let rebuilt = grid.to_schedule();
        assert!(rebuilt.covers(&orig));
        assert!(orig.covers(&rebuilt));
    }

    #[test]
    fn sub_hour_slots_preserved_in_extra_slots() {
        let sub_hour = TimeSlot::new(Weekday::Wed, 9 * 60 + 30, 10 * 60 + 15).unwrap();
        let aligned = TimeSlot::new(Weekday::Mon, 8 * 60, 9 * 60).unwrap();
        let sched = Schedule::Weekly(vec![aligned, sub_hour]);

        let mut grid = ScheduleGrid::from_schedule(&sched);
        assert!(grid.cells[0][8]);
        assert_eq!(grid.active_hour_count(), 1);
        assert_eq!(grid.extra_slots, vec![sub_hour]);

        let rebuilt = grid.to_schedule();
        assert_eq!(rebuilt, Schedule::Weekly(vec![aligned, sub_hour]));

        grid.remove_extra_slot(0);
        assert_eq!(grid.extra_slots, []);
        // Out-of-bounds removal is a safe no-op.
        grid.remove_extra_slot(5);
    }

    #[test]
    fn toggle_cell_and_toggle_day() {
        let mut grid = ScheduleGrid::default();
        grid.toggle_cell(2, 10);
        assert!(grid.cells[2][10]);
        assert!(!grid.is_day_full(2));

        // Partial day -> toggle_day fills all 24 hours.
        grid.toggle_day(2);
        assert!(grid.is_day_full(2));
        assert_eq!(grid.active_hour_count(), 24);

        // Full day -> toggle_day clears all 24 hours.
        grid.toggle_day(2);
        assert!(!grid.is_day_full(2));
        assert_eq!(grid.active_hour_count(), 0);

        // Out-of-bounds indices are no-ops.
        grid.toggle_cell(99, 0);
        grid.toggle_cell(0, 99);
        grid.toggle_day(99);
        assert_eq!(grid.active_hour_count(), 0);
    }

    #[test]
    fn presets_work_as_expected() {
        let mut grid = ScheduleGrid::default();
        grid.add_slot_spec("mon 09:30-10:30").unwrap();
        assert_eq!(grid.extra_slots.len(), 1);

        grid.apply_preset(SchedulePreset::Workdays);
        assert_eq!(grid.extra_slots, []);
        assert_eq!(grid.active_hour_count(), 5 * 8);
        assert!(grid.cells[0][9]);
        assert!(!grid.cells[0][17]);
        assert!(!grid.cells[5][9]);

        grid.apply_preset(SchedulePreset::Evenings);
        assert_eq!(grid.active_hour_count(), 7 * 5);
        assert!(grid.cells[6][18]);
        assert!(grid.cells[6][22]);
        assert!(!grid.cells[6][23]);

        grid.apply_preset(SchedulePreset::Weekends);
        assert_eq!(grid.active_hour_count(), 2 * 24);
        assert!(grid.is_day_full(5));
        assert!(grid.is_day_full(6));
        assert!(!grid.cells[0][12]);

        grid.apply_preset(SchedulePreset::AllDay);
        assert_eq!(grid.active_hour_count(), 7 * 24);

        grid.apply_preset(SchedulePreset::Clear);
        assert_eq!(grid.active_hour_count(), 0);
    }

    #[test]
    fn add_slot_spec_valid_and_invalid() {
        let mut grid = ScheduleGrid::default();
        grid.add_slot_spec("mon-tue 09:00-11:00").unwrap();
        assert_eq!(grid.active_hour_count(), 4);

        // Sub-hour spec goes to extra_slots without duplicates.
        grid.add_slot_spec("fri 13:15-14:45").unwrap();
        grid.add_slot_spec("fri 13:15-14:45").unwrap();
        assert_eq!(grid.extra_slots.len(), 1);

        assert!(grid.add_slot_spec("invalid").is_err());
        assert!(grid.add_slot_spec("mon 09:00-09:00").is_err());
    }
}
