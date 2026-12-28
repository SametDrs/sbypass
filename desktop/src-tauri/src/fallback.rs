//! Decisions of the automatic strategy fallback. Pure state, no I/O.

use crate::probe::{Outcome, Target};
use serde_json::Value;
use std::{collections::VecDeque, time::{Duration, Instant}};

/// `split_mode` and `reverse_order` of the TCP strategy.
pub type Strategy = (&'static str,bool);

const PRESETS: [Strategy;3] = [("record_and_sni",true),("sni_middle",true),("first_byte",false)];

pub fn strategy(tcp: &Value) -> Strategy {
    let mode = match tcp["split_mode"].as_str() { Some("sni_middle")=>"sni_middle", Some("first_byte")=>"first_byte", _=>"record_and_sni" };
    (mode,tcp["reverse_order"] == true)
}

/// The names used in the settings window.
pub fn label((mode, reverse): Strategy) -> String {
    let mode = match mode { "sni_middle"=>"SNI orta", "first_byte"=>"İlk bayt", _=>"Akıllı" };
    format!("{mode}, ters sıra {}",if reverse {"açık"} else {"kapalı"})
}

/// Outcome of each tested profile with one strategy, always in the same order.
pub type Round = Vec<(Target,Outcome)>;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Verdict {
    /// The bypass opens every tested host.
    Healthy,
    /// The bypass was applied to a tested host and did not open it. The only reason to try another strategy.
    Blocked,
    Offline,
    /// Something failed that another strategy cannot change, or the test proved nothing.
    Inconclusive,
}

pub fn verdict(round: &[(Target,Outcome)]) -> Verdict {
    let any = |wanted| round.iter().any(|(_,outcome)| *outcome == wanted);
    if any(Outcome::Offline) { Verdict::Offline }
    else if any(Outcome::Tls) { Verdict::Blocked }
    else if !round.is_empty() && round.iter().all(|(_,outcome)| *outcome == Outcome::Ok) { Verdict::Healthy }
    else { Verdict::Inconclusive }
}

/// Two rounds of the same strategy: what either of them opened counts as working and must not be lost.
fn either(first: &[(Target,Outcome)], again: &[(Target,Outcome)]) -> Round {
    combine(first,again,|first,again| if first == Outcome::Ok { first } else { again })
}

/// Two rounds of the same strategy: only what both of them opened counts as working.
fn both(first: &[(Target,Outcome)], again: &[(Target,Outcome)]) -> Round {
    combine(first,again,|first,again| if first == Outcome::Ok { again } else { first })
}

fn combine(first: &[(Target,Outcome)], again: &[(Target,Outcome)], choose: impl Fn(Outcome,Outcome) -> Outcome) -> Round {
    first.iter().zip(again).map(|((target,first),(_,again))| (*target,choose(*first,*again))).collect()
}

/// What the strategy in use opens and leaves blocked, from two rounds. Another strategy has to improve on this.
/// `None` when the second round did not confirm the block.
pub fn confirmed_block(first: &[(Target,Outcome)], again: &[(Target,Outcome)]) -> Option<Round> {
    if verdict(again) != Verdict::Blocked { return None; }
    Some(either(first,again)).filter(|round| verdict(round) == Verdict::Blocked)
}

/// Opens a host that `old` left blocked without losing one that `old` opened.
fn improves(new: &[(Target,Outcome)], old: &[(Target,Outcome)]) -> bool {
    let pairs = || new.iter().zip(old).map(|((_,new),(_,old))| (*new,*old));
    pairs().any(|pair| pair == (Outcome::Ok,Outcome::Tls)) &&
        !pairs().any(|(new,old)| new != Outcome::Ok && old == Outcome::Ok || new == Outcome::Tls && old != Outcome::Tls)
}

/// Tries every other strategy at most once and remembers the best one.
pub struct Search {
    queue: VecDeque<Strategy>,
    first: Round,
    best: Option<(Strategy,Round)>,
}

impl Search {
    /// `first` is what `current` opened and left blocked. Nothing that it opened is ever given up.
    pub fn new(current: Strategy, configured: Strategy, first: Round) -> Self {
        let mut queue = VecDeque::new();
        // The strategy the user chose comes before the other presets, which may not include it.
        for strategy in [configured].into_iter().chain(PRESETS) {
            if strategy != current && !queue.contains(&strategy) { queue.push_back(strategy); }
        }
        Self { queue, first, best: None }
    }

    pub fn next(&mut self) -> Option<Strategy> {
        if self.complete() { None } else { self.queue.pop_front() }
    }

    /// False when the engine did not split a connection of `round` to a blocked host: that says nothing about the strategy.
    pub fn tested(&self, round: &[(Target,Outcome)]) -> bool {
        !round.iter().zip(&self.first).any(|((_,new),(_,old))| *new == Outcome::NotApplied && *old == Outcome::Tls)
    }

    /// Whether `round` is good enough to be worth a second, confirming round.
    pub fn promising(&self, round: &[(Target,Outcome)]) -> bool {
        // A best round never lost anything of `first`, so improving on it is enough.
        improves(round,self.best.as_ref().map_or(&self.first,|(_,best)| best))
    }

    /// Records two rounds of a promising strategy. A single success is no reason to switch.
    pub fn record(&mut self, strategy: Strategy, round: &[(Target,Outcome)], again: &[(Target,Outcome)]) {
        let round = both(round,again);
        if self.promising(&round) { self.best = Some((strategy,round)); }
    }

    /// The best strategy opens every tested host.
    pub fn complete(&self) -> bool { self.best.as_ref().is_some_and(|(_,round)| verdict(round) == Verdict::Healthy) }

    pub fn best(self) -> Option<(Strategy,Round)> { self.best }
}

/// ClientHellos needed before their ratio says anything.
const HELLOS_NEEDED: u64 = 10;

/// Whether noticeably many ClientHellos of this engine run (`stats` of its status) did not hold the host name in their first
/// segment. The engine then cannot split at the name, while the short ClientHello of a test always holds it.
pub fn names_often_missing(stats: &Value) -> bool {
    let count = |name: &str| stats[name].as_u64().unwrap_or(0);
    let missing = count("tls_client_hellos_sni_missing");
    missing >= HELLOS_NEEDED && missing.saturating_mul(5) >= count("tls_client_hellos_detected")
}

const FIRST: Duration = Duration::from_secs(5);
const CONFIRM: Duration = Duration::from_secs(10);
const SOON: Duration = Duration::from_secs(60);
const RARELY: Duration = Duration::from_secs(5 * 60);
const BACK_OFF: Duration = Duration::from_secs(30 * 60);
/// Consecutive blocked checks before other strategies are tried.
const NEEDED: u8 = 2;
/// Limits the delay after many switches to 4 hours.
const MOST_DELAYS: u32 = 8;

/// Decides when the running engine is checked. The default state schedules the first check.
#[derive(Default)]
pub struct Monitor {
    next: Option<Instant>,
    blocked: u8,
    /// The last round as it was. Combining more than two would keep successes from long ago, for example from before a `hold`.
    seen: Round,
    /// Switches that solved a block since the engine started or the user chose a strategy.
    switches: u32,
    /// No other strategies are tried before this. Keeps two strategies from replacing each other all the time.
    hold: Option<Instant>,
}

impl Monitor {
    pub fn due(&mut self, now: Instant) -> bool { now >= *self.next.get_or_insert(now + FIRST) }

    /// Records a check. When the other strategies must be tried now, returns what the current one opens and leaves blocked.
    pub fn check(&mut self, round: Round, now: Instant) -> Option<Round> {
        // What worked in the blocked check before this one still counts, or a search could trade it away.
        let combined = if self.blocked > 0 && verdict(&round) == Verdict::Blocked { either(&self.seen,&round) } else { round.clone() };
        self.seen = round;
        self.observe(verdict(&combined),now).then_some(combined)
    }

    /// Records the verdict of a check and schedules the next one. True when the other strategies must be tried now.
    pub fn observe(&mut self, verdict: Verdict, now: Instant) -> bool {
        if verdict != Verdict::Blocked { self.blocked = 0; }
        let mut delay = match verdict {
            Verdict::Healthy | Verdict::Inconclusive => RARELY,
            Verdict::Offline => SOON,
            Verdict::Blocked => { self.blocked = self.blocked.saturating_add(1); CONFIRM }
        };
        let mut search = self.blocked >= NEEDED;
        if search && let Some(wait) = self.hold.and_then(|hold| hold.checked_duration_since(now)).filter(|wait| !wait.is_zero()) {
            search = false;
            delay = wait.min(RARELY);
        }
        self.next = Some(now + delay);
        search
    }

    /// The other strategies were tried. `solved` means that every tested host is open now.
    /// Every further solving switch delays the next search by another `BACK_OFF`; the first one does not.
    pub fn tried(&mut self, solved: bool, now: Instant) {
        if solved {
            self.hold = Some(now + BACK_OFF * self.switches.min(MOST_DELAYS));
            self.switches = self.switches.saturating_add(1);
        }
        self.blocked = 0;
        self.next = Some(now + if solved { SOON } else { BACK_OFF });
    }

    /// Schedules a first check again, without forgetting the switches of this engine run.
    pub fn again(&mut self) { self.next = None; self.blocked = 0; }

    /// The check could not be completed.
    pub fn postpone(&mut self, now: Instant) { self.next = Some(now + SOON); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const A: Strategy = PRESETS[0];
    const B: Strategy = PRESETS[1];
    const C: Strategy = PRESETS[2];

    fn round(discord: Outcome, roblox: Outcome) -> Round { vec![(Target::Discord,discord),(Target::Roblox,roblox)] }
    fn roblox(outcome: Outcome) -> Round { vec![(Target::Roblox,outcome)] }

    /// Runs a whole search with a fixed answer per strategy; returns the tried strategies and the choice.
    fn search(current: Strategy, configured: Strategy, first: Round, answer: impl Fn(Strategy) -> Round) -> (Vec<Strategy>,Option<Strategy>) {
        let (mut search, mut tried) = (Search::new(current,configured,first),Vec::new());
        while let Some(strategy) = search.next() {
            tried.push(strategy);
            let round = answer(strategy);
            search.record(strategy,&round,&round);
        }
        (tried,search.best().map(|(strategy,_)| strategy))
    }

    #[test]
    fn verdict_blames_the_strategy_only_for_an_applied_and_cut_connection() {
        use Outcome::*;
        assert_eq!(verdict(&round(Ok,Ok)),Verdict::Healthy);
        assert_eq!(verdict(&round(Ok,Tls)),Verdict::Blocked);
        assert_eq!(verdict(&roblox(Tls)),Verdict::Blocked);
        assert_eq!(verdict(&round(Tls,Offline)),Verdict::Offline);
        for other in [NoResolver,Dns,Tcp,Certificate,NotApplied] {
            assert_eq!(verdict(&round(Ok,other)),Verdict::Inconclusive);
            assert_eq!(verdict(&round(Tls,other)),Verdict::Blocked);
        }
        assert_eq!(verdict(&[]),Verdict::Inconclusive);
    }

    #[test]
    fn search_stops_at_the_first_strategy_that_opens_everything() {
        let answer = |strategy| roblox(if strategy == B { Outcome::Ok } else { Outcome::Tls });
        assert_eq!(search(A,A,roblox(Outcome::Tls),answer),(vec![B],Some(B)));
        assert_eq!(search(C,A,roblox(Outcome::Tls),answer),(vec![A,B],Some(B)));
    }

    #[test]
    fn search_tries_each_strategy_once_and_can_find_nothing() {
        assert_eq!(search(A,A,roblox(Outcome::Tls),|_| roblox(Outcome::Tls)),(vec![B,C],None));
        // A strategy of the user that is not a preset is tried too, before the presets.
        let own = ("sni_middle",false);
        assert_eq!(search(B,own,roblox(Outcome::Tls),|_| roblox(Outcome::Tls)),(vec![own,A,C],None));
        assert_eq!(search(own,own,roblox(Outcome::Tls),|_| roblox(Outcome::Tls)),(vec![A,B,C],None));
    }

    #[test]
    fn search_prefers_a_full_solution_and_never_trades_one_host_for_another() {
        use Outcome::*;
        let partial_then_full = |strategy| if strategy == B { round(Ok,Tls) } else { round(Ok,Ok) };
        assert_eq!(search(A,A,round(Tls,Tls),partial_then_full),(vec![B,C],Some(C)));
        assert_eq!(search(A,A,round(Tls,Tls),|strategy| if strategy == B { round(Ok,Tls) } else { round(Tls,Tls) }).1,Some(B));
        assert_eq!(search(A,A,round(Ok,Tls),|_| round(Tls,Ok)).1,None);
        assert_eq!(search(A,A,round(Ok,Tls),|_| round(NotApplied,Ok)).1,None);
        // An unproven or unrelated change is no reason to switch.
        for other in [NotApplied,Tcp,Certificate,NoResolver] { assert_eq!(search(A,A,round(Ok,Tls),|_| round(Ok,other)).1,None); }
        assert_eq!(search(A,A,round(NotApplied,Tls),|_| round(Ok,Tls)).1,None);
    }

    #[test]
    fn a_strategy_must_succeed_twice() {
        use Outcome::*;
        for again in [Tls,Tcp,NotApplied,Certificate,NoResolver] {
            let mut search = Search::new(A,A,round(Ok,Tls));
            assert!(search.promising(&round(Ok,Ok)));
            search.record(B,&round(Ok,Ok),&round(Ok,again));
            search.record(C,&round(Ok,Ok),&round(again,Ok));
            assert!(search.best().is_none(),"{again:?}");
        }
        let mut search = Search::new(A,A,round(Tls,Tls));
        search.record(B,&round(Ok,Ok),&round(Ok,Tls));
        assert!(!search.complete());
        assert_eq!(search.best(),Some((B,round(Ok,Tls))),"the confirmed part still counts");
    }

    #[test]
    fn a_strategy_is_not_blamed_for_connections_the_engine_left_alone() {
        use Outcome::*;
        let search = Search::new(A,A,round(NotApplied,Tls));
        assert!(search.tested(&round(NotApplied,Tls)));
        assert!(search.tested(&round(Ok,Tcp)));
        assert!(!search.tested(&round(Ok,NotApplied)));
    }

    #[test]
    fn what_worked_once_with_the_current_strategy_is_never_given_up() {
        use Outcome::*;
        // Discord worked in the first round, and the second one proves nothing about it.
        let first = confirmed_block(&round(Ok,Tls),&round(NotApplied,Tls)).unwrap();
        assert_eq!(first,round(Ok,Tls));
        assert!(!Search::new(A,A,first).promising(&round(NotApplied,Ok)));
        for (shown, again) in [(round(Tls,Tls),round(Ok,Ok)),(round(Tls,Tls),round(Offline,Tls)),(round(Tls,Tls),round(Tcp,Tcp)),
            // Every host worked once: an unsteady connection, not a block.
            (round(Ok,Tls),round(Tls,Ok))] {
            assert_eq!(confirmed_block(&shown,&again),None);
        }

        let (mut monitor, now) = (Monitor::default(),Instant::now());
        assert_eq!(monitor.check(round(Ok,Tls),now),None);
        assert_eq!(monitor.check(round(NotApplied,Tls),now),Some(round(Ok,Tls)));
        let mut monitor = Monitor::default();
        assert_eq!(monitor.check(round(Ok,Tls),now),None);
        assert_eq!(monitor.check(round(Tls,Ok),now),None);
        assert_eq!(monitor.check(round(Tls,Tls),now),None,"the count starts again");
        assert_eq!(monitor.check(round(Tls,Tls),now),Some(round(Tls,Tls)),"and so does the memory");
        assert_eq!(monitor.check(round(Ok,Offline),now),None);
        assert!(!monitor.due(now + CONFIRM),"offline is not hidden by an earlier success");
    }

    #[test]
    fn a_success_from_before_a_long_hold_is_forgotten() {
        use Outcome::*;
        let (mut monitor, now) = (Monitor::default(),Instant::now());
        monitor.tried(true,now);
        monitor.tried(true,now);
        for blocked in [round(Ok,Tls),round(Tls,Tls),round(Tls,Tls)] { assert_eq!(monitor.check(blocked,now),None); }
        let first = monitor.check(round(Tls,Tls),now + BACK_OFF).unwrap();
        assert_eq!(first,round(Tls,Tls));
        assert!(Search::new(A,A,first).promising(&round(Tls,Ok)));
    }

    #[test]
    fn solving_switches_get_rarer() {
        let (mut monitor, now) = (Monitor::default(),Instant::now());
        monitor.tried(true,now);
        monitor.observe(Verdict::Blocked,now);
        assert!(monitor.observe(Verdict::Blocked,now),"the first switch may be corrected at once");
        monitor.tried(true,now);
        for _ in 0..3 { assert!(!monitor.observe(Verdict::Blocked,now)); }
        assert!(!monitor.due(now + RARELY - Duration::from_secs(1)),"and is checked rarely meanwhile");
        // Neither an unsolved search nor a new first check ends the delay.
        monitor.tried(false,now);
        monitor.again();
        for _ in 0..3 { assert!(!monitor.observe(Verdict::Blocked,now + BACK_OFF - Duration::from_secs(1))); }
        assert!(monitor.due(now + BACK_OFF));
        assert!(monitor.observe(Verdict::Blocked,now + BACK_OFF));
        monitor.tried(true,now);
        monitor.observe(Verdict::Blocked,now);
        assert!(!monitor.observe(Verdict::Blocked,now + BACK_OFF));
        assert!(monitor.observe(Verdict::Blocked,now + BACK_OFF * 2));
        for _ in 0..100 { monitor.tried(true,now); }
        assert!(!monitor.observe(Verdict::Blocked,now));
        assert!(monitor.observe(Verdict::Blocked,now + BACK_OFF * MOST_DELAYS),"the delay has a limit");
    }

    #[test]
    fn missing_names_are_reported_only_when_they_are_common() {
        let stats = |detected: u64, missing: u64| json!({"tls_client_hellos_detected":detected,"tls_client_hellos_sni_missing":missing});
        assert!(names_often_missing(&stats(50,10)));
        assert!(names_often_missing(&stats(12,12)));
        assert!(!names_often_missing(&stats(51,10)));
        assert!(!names_often_missing(&stats(9,9)),"too few to tell");
        for unknown in [json!({}),Value::Null,json!({"tls_client_hellos_detected":100})] { assert!(!names_often_missing(&unknown)); }
    }

    #[test]
    fn healthy_connections_are_checked_rarely() {
        let (mut monitor, now) = (Monitor::default(),Instant::now());
        assert!(!monitor.due(now));
        assert!(monitor.due(now + FIRST));
        assert!(!monitor.observe(Verdict::Healthy,now));
        assert!(!monitor.due(now + RARELY - Duration::from_secs(1)));
        assert!(monitor.due(now + RARELY));
    }

    #[test]
    fn strategies_are_tried_only_after_consecutive_blocks() {
        let (mut monitor, now) = (Monitor::default(),Instant::now());
        assert!(!monitor.observe(Verdict::Blocked,now));
        assert!(monitor.due(now + CONFIRM));
        for other in [Verdict::Healthy,Verdict::Offline,Verdict::Inconclusive] {
            assert!(!monitor.observe(other,now));
            assert!(!monitor.observe(Verdict::Blocked,now),"{other:?} must restart the count");
        }
        assert!(monitor.observe(Verdict::Blocked,now));
    }

    #[test]
    fn offline_never_tries_strategies() {
        let (mut monitor, now) = (Monitor::default(),Instant::now());
        for _ in 0..20 { assert!(!monitor.observe(Verdict::Offline,now)); }
        assert!(monitor.due(now + SOON));
    }

    #[test]
    fn an_unsolved_block_backs_off_for_long() {
        let (mut monitor, now) = (Monitor::default(),Instant::now());
        monitor.observe(Verdict::Blocked,now);
        assert!(monitor.observe(Verdict::Blocked,now));
        monitor.tried(false,now);
        assert!(!monitor.due(now + BACK_OFF - Duration::from_secs(1)));
        assert!(monitor.due(now + BACK_OFF));
        assert!(!monitor.observe(Verdict::Blocked,now),"the block must be confirmed again");
        monitor.tried(true,now);
        assert!(monitor.due(now + SOON));
    }

    #[test]
    fn strategies_are_read_from_settings() {
        assert_eq!(strategy(&json!({"split_mode":"sni_middle","reverse_order":false})),("sni_middle",false));
        assert_eq!(strategy(&json!({"split_mode":"first_byte","reverse_order":true})),("first_byte",true));
        assert_eq!(strategy(&json!({})),("record_and_sni",false));
        assert_eq!(label(("sni_middle",true)),"SNI orta, ters sıra açık");
    }
}
