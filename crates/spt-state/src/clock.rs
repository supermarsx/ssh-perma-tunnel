//! Clock abstraction for testable time-driven components.
//!
//! Tasks that depend on wall-clock time (event-log rotation at midnight,
//! status-snapshot timestamps, ringed snapshot filenames) take a
//! [`Clock`] trait object so tests can inject a fake clock.

use std::sync::{Arc, Mutex};

use spt_core::timestamp::UtcTimestamp;

/// A source of UTC wall-clock time.
pub trait Clock: Send + Sync + 'static {
    /// Current UTC instant.
    fn now(&self) -> UtcTimestamp;
}

/// The real system clock — uses [`spt_core::timestamp::UtcTimestamp::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UtcTimestamp {
        UtcTimestamp::now()
    }
}

/// A controllable clock for tests.
#[derive(Debug, Clone)]
pub struct TestClock {
    inner: Arc<Mutex<UtcTimestamp>>,
}

impl TestClock {
    /// New test clock pinned at `start`.
    #[must_use]
    pub fn new(start: UtcTimestamp) -> Self {
        Self {
            inner: Arc::new(Mutex::new(start)),
        }
    }

    /// Set the current time.
    pub fn set(&self, t: UtcTimestamp) {
        *self.inner.lock().expect("test-clock mutex poisoned") = t;
    }

    /// Advance the clock by `delta`.
    pub fn advance(&self, delta: spt_core::timestamp::SignedDuration) {
        let mut g = self.inner.lock().expect("test-clock mutex poisoned");
        *g = *g + delta;
    }
}

impl Clock for TestClock {
    fn now(&self) -> UtcTimestamp {
        *self.inner.lock().expect("test-clock mutex poisoned")
    }
}
