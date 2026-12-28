use std::time::{Duration, Instant};

/// Backoff before each automatic restart; the length is the attempt budget.
pub const DELAYS: [Duration;3] = [Duration::from_secs(2), Duration::from_secs(10), Duration::from_secs(30)];
/// Consecutive successful status polls (at least one second apart) that count as a sustained healthy run.
/// Polls are counted instead of wall time so that system sleep never counts as healthy.
const HEALTHY_POLLS: u32 = 300;

#[derive(Debug,PartialEq,Eq)]
pub enum Next {
    /// Restart number `attempt` (1-based) becomes due after `delay`.
    Retry { attempt: usize, delay: Duration },
    /// Every attempt in the budget was used without a sustained healthy run in between.
    Exhausted,
    /// This failure must never be retried automatically.
    Refused,
}

impl Next {
    /// Every crash of a working engine and every final failure is worth a toast; a retry that did not succeed is not.
    pub fn notifies(&self, was_running: bool) -> bool { was_running || !matches!(self,Self::Retry {..}) }
}

/// Automatic restart policy for engines lost without a user request. Pure state, no I/O.
#[derive(Default)]
pub struct Restart { attempts: usize, healthy: u32, due: Option<Instant> }

impl Restart {
    /// Records a lost engine and schedules the next restart when one is allowed.
    pub fn lost(&mut self, retryable: bool, now: Instant) -> Next {
        self.cancel();
        if !retryable { return Next::Refused; }
        let Some(delay) = DELAYS.get(self.attempts).copied() else { return Next::Exhausted; };
        self.due = Some(now + delay);
        Next::Retry { attempt: self.attempts + 1, delay }
    }

    /// Consumes the pending restart, and one attempt, once its backoff has elapsed.
    pub fn take_due(&mut self, now: Instant) -> bool {
        if self.due.is_none_or(|due| now < due) { return false; }
        self.due = None;
        self.attempts += 1;
        true
    }

    /// Drops a pending restart and the healthy streak, but keeps the used attempts. True when one was pending.
    pub fn cancel(&mut self) -> bool {
        self.healthy = 0;
        self.due.take().is_some()
    }

    /// Forgets everything, including the used attempts. For starts the user asked for.
    pub fn reset(&mut self) { *self = Self::default(); }

    pub fn pending(&self) -> bool { self.due.is_some() }

    /// Records one status poll of the running engine. Only a full healthy streak restores the budget.
    pub fn observe(&mut self, healthy: bool) {
        self.healthy = if healthy { self.healthy.saturating_add(1) } else { 0 };
        if self.healthy >= HEALTHY_POLLS { self.attempts = 0; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Loses the engine and runs the scheduled restart.
    fn lose_and_restart(restart: &mut Restart, now: Instant) {
        let Next::Retry { delay, .. } = restart.lost(true,now) else { panic!("restart expected") };
        assert!(restart.take_due(now + delay));
    }

    #[test]
    fn retries_with_increasing_backoff_then_gives_up() {
        let (mut restart, now) = (Restart::default(), Instant::now());
        for (index, delay) in DELAYS.into_iter().enumerate() {
            assert_eq!(restart.lost(true,now), Next::Retry { attempt: index + 1, delay });
            assert!(!restart.take_due(now + delay - Duration::from_millis(1)));
            assert!(restart.take_due(now + delay));
            assert!(!restart.take_due(now + delay), "one schedule must start at most one engine");
        }
        assert!(DELAYS.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(restart.lost(true,now), Next::Exhausted);
        assert!(!restart.pending());
        assert!(!restart.take_due(now + Duration::from_secs(3600)));
    }

    #[test]
    fn refused_failure_schedules_nothing_and_drops_a_pending_restart() {
        let (mut restart, now) = (Restart::default(), Instant::now());
        restart.lost(true,now);
        assert_eq!(restart.lost(false,now), Next::Refused);
        assert!(!restart.pending());
        assert!(!restart.take_due(now + Duration::from_secs(3600)));
    }

    #[test]
    fn cancel_drops_the_pending_restart_without_using_or_restoring_attempts() {
        let (mut restart, now) = (Restart::default(), Instant::now());
        lose_and_restart(&mut restart,now);
        restart.lost(true,now);
        assert!(restart.cancel());
        assert!(!restart.cancel());
        assert!(!restart.take_due(now + Duration::from_secs(3600)));
        assert_eq!(restart.lost(true,now), Next::Retry { attempt: 2, delay: DELAYS[1] });
    }

    #[test]
    fn reset_restores_the_full_budget_and_drops_a_pending_restart() {
        let (mut restart, now) = (Restart::default(), Instant::now());
        for _ in DELAYS { lose_and_restart(&mut restart,now); }
        assert_eq!(restart.lost(true,now), Next::Exhausted);
        restart.reset();
        assert_eq!(restart.lost(true,now), Next::Retry { attempt: 1, delay: DELAYS[0] });
        restart.reset();
        assert!(!restart.pending());
    }

    #[test]
    fn each_crash_notifies_but_failed_retries_stay_quiet() {
        for attempt in 1..=DELAYS.len() {
            let retry = Next::Retry { attempt, delay: DELAYS[attempt - 1] };
            assert!(retry.notifies(true));
            assert!(!retry.notifies(false));
        }
        for last in [Next::Exhausted, Next::Refused] { assert!(last.notifies(true) && last.notifies(false)); }
    }

    #[test]
    fn only_an_uninterrupted_healthy_run_restores_the_budget() {
        let (mut restart, now) = (Restart::default(), Instant::now());
        for _ in DELAYS { lose_and_restart(&mut restart,now); }
        for _ in 1..HEALTHY_POLLS { restart.observe(true); }
        restart.observe(false);
        for _ in 1..HEALTHY_POLLS { restart.observe(true); }
        assert_eq!(restart.lost(true,now), Next::Exhausted);
        // The streak of the lost engine must not carry over to the next one.
        restart.observe(true);
        assert_eq!(restart.lost(true,now), Next::Exhausted);
        for _ in 0..HEALTHY_POLLS { restart.observe(true); }
        assert_eq!(restart.lost(true,now), Next::Retry { attempt: 1, delay: DELAYS[0] });
    }
}
