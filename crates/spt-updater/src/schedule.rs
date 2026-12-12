//! Cron / interval scheduler.
//!
//! Evaluates the legacy SPT cron syntax in UTC and supports fixed intervals.
mod cron_compat;

use std::time::Duration;

use cron_compat::CronSchedule;
use jiff::Timestamp;
use tracing::warn;

use crate::config::{ScheduleKind, UpdaterConfig};

/// Polling scheduler. Tracks the next fire time and gates `should_fire_now`
/// from the main loop.
#[derive(Debug)]
pub struct Scheduler {
    inner: SchedulerInner,
    /// Last scheduled occurrence or interval check (UTC seconds since epoch).
    /// Used to suppress a duplicate poll for the same occurrence.
    last_fire_epoch: parking_lot::Mutex<Option<i64>>,
}

// 1.88 lint: large_enum_variant — `Cron(CronSchedule)` is far larger than the
// other arms. There is exactly one `SchedulerInner` per `Scheduler` (long-lived,
// not collection-stored), so the size disparity has no practical cost; boxing
// would only add an indirection on the hot tick path.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum SchedulerInner {
    Cron(CronSchedule),
    Interval(Duration),
    /// Fall-back for unparseable cron expressions — the loop just sleeps
    /// 1h between ticks and never fires. Surfaces a tracing-warn at
    /// construction time.
    Invalid,
}

impl Scheduler {
    /// Build from the runtime config.
    #[must_use]
    pub fn from_config(cfg: &UpdaterConfig) -> Self {
        let inner = match &cfg.schedule {
            ScheduleKind::Cron(expr) => match cron_compat::parse(expr) {
                Ok(s) => SchedulerInner::Cron(s),
                Err(e) => {
                    warn!(
                        target: "spt_updater::schedule",
                        expr = %expr,
                        error = %e,
                        "cron expression failed to parse; scheduler disabled"
                    );
                    SchedulerInner::Invalid
                }
            },
            ScheduleKind::Interval(d) => SchedulerInner::Interval(*d),
        };
        Self {
            inner,
            last_fire_epoch: parking_lot::Mutex::new(None),
        }
    }

    /// Compute how long the loop should sleep before checking again,
    /// capped to `max`. The main loop wakes on whichever happens first:
    /// this sleep elapsing or a control message arriving.
    #[must_use]
    pub fn next_tick_within(&self, max: Duration) -> Duration {
        let now = Timestamp::now();
        let raw = match &self.inner {
            SchedulerInner::Cron(s) => {
                s.next(now, false)
                    .map_or(Duration::from_secs(3600), |next| {
                        Duration::from_secs(
                            u64::try_from(
                                (next.as_nanosecond() - now.as_nanosecond()) / 1_000_000_000,
                            )
                            .unwrap_or(0),
                        )
                    })
            }
            SchedulerInner::Interval(d) => *d,
            SchedulerInner::Invalid => Duration::from_secs(3600),
        };
        raw.min(max)
    }

    /// Returns true when the main loop should run a check on this wake-up.
    /// The same occurrence can only fire once.
    #[must_use]
    pub fn should_fire_now(&self) -> bool {
        self.should_fire_at(Timestamp::now())
    }

    fn should_fire_at(&self, now: Timestamp) -> bool {
        let epoch = now.as_second();
        let mut last = self.last_fire_epoch.lock();
        match &self.inner {
            SchedulerInner::Cron(s) => {
                // Check the current second as well as a sub-second lead, since
                // the polling delay intentionally rounds down to whole seconds.
                // Track the scheduled instant, not our observation time, to
                // avoid double-firing on either side of the second boundary.
                let Some(next) = Timestamp::from_second(epoch)
                    .ok()
                    .and_then(|floor| s.next(floor, true))
                else {
                    return false;
                };
                if next.as_nanosecond() - now.as_nanosecond() < 1_000_000_000
                    && *last != Some(next.as_second())
                {
                    *last = Some(next.as_second());
                    true
                } else {
                    false
                }
            }
            SchedulerInner::Interval(d) => {
                let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
                if last.is_none_or(|previous| epoch - previous >= secs) {
                    *last = Some(epoch);
                    true
                } else {
                    false
                }
            }
            SchedulerInner::Invalid => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ScheduleKind, UpdateMode};

    fn cfg_with(kind: ScheduleKind) -> UpdaterConfig {
        UpdaterConfig {
            enabled: true,
            mode: UpdateMode::Check,
            schedule: kind,
            source: crate::config::SourceKind::GitHub {
                repo: "x/y".into(),
                channel: crate::config::ReleaseChannel::Stable,
            },
            verify: crate::config::VerifyConfig {
                require_minisign: false,
                minisign_pubkey: None,
                require_sha256sums: false,
                gpg_pubkey: None,
            },
            action: crate::config::ActionConfig {
                restart_supervisor: false,
                notify_audit: false,
                post_install_hook: None,
            },
            staging: crate::config::StagingConfig {
                dir: None,
                keep_last: 1,
            },
            window: None,
        }
    }

    #[test]
    fn cron_5_field_is_accepted() {
        let s = Scheduler::from_config(&cfg_with(ScheduleKind::Cron("0 6 * * *".into())));
        assert!(matches!(s.inner, SchedulerInner::Cron(_)));
    }

    #[test]
    fn legacy_cron_grammar_and_occurrences() {
        let start = "2026-12-12T12:00:00Z".parse().unwrap();
        for (expr, expected) in [
            ("0 6 * * *", "2026-12-13T06:00:00Z"),
            ("0 6 * * 1", "2026-12-13T06:00:00Z"),
            ("0 6 * * 7", "2026-12-19T06:00:00Z"),
            ("0 6 1 * MON", "2027-02-01T06:00:00Z"),
            ("17 0 6 * * 1", "2026-12-13T06:00:17Z"),
            ("0 0 6 ? DEC 1-7/3", "2026-12-13T06:00:00Z"),
            ("0 0 6 * December Tues-THURS/2", "2026-12-15T06:00:00Z"),
            ("0 0 6 * * 4/2", "2026-12-16T06:00:00Z"),
            ("0 0 6 * * 6 , 7", "2026-12-18T06:00:00Z"),
            ("0 0 6 15 DEC ? 2027,2029", "2027-12-15T06:00:00Z"),
            ("@yearly", "2027-01-01T00:00:00Z"),
            ("@monthly", "2027-01-01T00:00:00Z"),
            ("@weekly", "2026-12-13T00:00:00Z"),
            ("@daily", "2026-12-13T00:00:00Z"),
            ("@hourly", "2026-12-12T13:00:00Z"),
        ] {
            let schedule = cron_compat::parse(expr).unwrap_or_else(|err| panic!("{expr}: {err}"));
            assert_eq!(
                schedule.next(start, false),
                Some(expected.parse().unwrap()),
                "{expr}"
            );
        }
    }

    #[test]
    fn invalid_cron_does_not_accept_new_parser_extensions() {
        for expr in [
            "@annually",
            "@DAILY",
            "0 6 * * 0",
            "0 6 * * 8",
            "0 6 * * 7-1",
            "0 6 * * SAT-SUN",
            "0 6 * * MON/2",
            "0 6 * * MON-7",
            "0 6 * * MON#1",
            "0 6 * * FRI&",
            "0 6 * * L",
            "0 6 L * *",
            "0 ? 6 * * *",
            "0 6 * * */0",
            "0 0 6 * * * 1969",
            "0 0 6 * * * 2101",
        ] {
            assert!(cron_compat::parse(expr).is_err(), "{expr}");
        }
    }

    #[test]
    fn implicit_year_has_legacy_upper_bound() {
        let schedule = cron_compat::parse("0 6 * * *").unwrap();
        assert_eq!(
            schedule.next("2100-12-31T06:00:00Z".parse().unwrap(), false),
            None
        );
    }

    #[test]
    fn first_explicit_future_year_keeps_legacy_lower_bound() {
        let start = "2026-12-12T12:00:00Z".parse().unwrap();
        let january = "0 0 6 1 JAN *";
        let schedule = cron_compat::parse(&format!("{january} 2027")).unwrap();
        assert_eq!(schedule.next(start, false), None);
        let schedule = cron_compat::parse(&format!("{january} 2027,2028")).unwrap();
        assert_eq!(
            schedule.next(start, false),
            Some("2028-01-01T06:00:00Z".parse().unwrap())
        );
        let schedule = cron_compat::parse("0 0 6 15 DEC * 2027").unwrap();
        assert_eq!(
            schedule.next(start, false),
            Some("2027-12-15T06:00:00Z".parse().unwrap())
        );
    }

    #[test]
    fn cron_occurrence_fires_once_across_polling_boundary() {
        let cfg = cfg_with(ScheduleKind::Cron("0 6 * * *".into()));
        let scheduler = Scheduler::from_config(&cfg);
        let at = |s: &str| scheduler.should_fire_at(s.parse().unwrap());
        assert!(!at("2026-12-13T05:59:59Z"));
        assert!(at("2026-12-13T05:59:59.001Z"));
        assert!(!at("2026-12-13T05:59:59.999Z"));
        assert!(!at("2026-12-13T06:00:00Z"));
        assert!(!at("2026-12-13T06:00:00.001Z"));
        assert!(!at("2026-12-13T06:00:01Z"));
        assert!(at("2026-12-14T06:00:00Z"));
        assert!(!at("2026-12-14T06:00:00.999Z"));
    }

    #[test]
    fn invalid_cron_is_degraded_not_panicked() {
        let s = Scheduler::from_config(&cfg_with(ScheduleKind::Cron("not a cron".into())));
        assert!(matches!(s.inner, SchedulerInner::Invalid));
        // `next_tick_within` returns the cap (1h) even when invalid.
        assert_eq!(
            s.next_tick_within(Duration::from_secs(60)),
            Duration::from_secs(60)
        );
        assert!(!s.should_fire_now());
    }

    #[test]
    fn interval_fires_on_first_tick() {
        let s =
            Scheduler::from_config(&cfg_with(ScheduleKind::Interval(Duration::from_secs(3600))));
        // First call after construction fires unconditionally (last_fire == 0).
        assert!(s.should_fire_now());
        // Immediate re-check doesn't refire.
        assert!(!s.should_fire_now());
    }
}
