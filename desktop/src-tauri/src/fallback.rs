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
    /// `first` is the round that failed with `current`.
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

    pub fn record(&mut self, strategy: Strategy, round: Round) {
        if improves(&round,self.best.as_ref().map_or(&self.first,|(_,best)| best)) { self.best = Some((strategy,round)); }
    }

    /// The best strategy opens every tested host.
    pub fn complete(&self) -> bool { self.best.as_ref().is_some_and(|(_,round)| verdict(round) == Verdict::Healthy) }

    pub fn best(self) -> Option<(Strategy,Round)> { self.best }
}

/// The strategy to use when no other one is better: the one that still opens something, else the user's own.
pub fn without_better(current: Strategy, configured: Strategy, round: &[(Target,Outcome)]) -> Strategy {
    if round.iter().any(|(_,outcome)| *outcome == Outcome::Ok) { current } else { configured }
}

const FIRST: Duration = Duration::from_secs(5);
const CONFIRM: Duration = Duration::from_secs(10);
const SOON: Duration = Duration::from_secs(60);
const RARELY: Duration = Duration::from_secs(5 * 60);
const BACK_OFF: Duration = Duration::from_secs(30 * 60);
/// Consecutive blocked checks before other strategies are tried.
const NEEDED: u8 = 2;

/// Decides when the running engine is checked. The default state schedules the first check.
#[derive(Default)]
pub struct Monitor { next: Option<Instant>, blocked: u8 }

impl Monitor {
    pub fn due(&mut self, now: Instant) -> bool { now >= *self.next.get_or_insert(now + FIRST) }

    /// Records a check and schedules the next one. True when the other strategies must be tried now.
    pub fn observe(&mut self, verdict: Verdict, now: Instant) -> bool {
        if verdict != Verdict::Blocked { self.blocked = 0; }
        let delay = match verdict {
            Verdict::Healthy | Verdict::Inconclusive => RARELY,
            Verdict::Offline => SOON,
            Verdict::Blocked => { self.blocked = self.blocked.saturating_add(1); CONFIRM }
        };
        self.next = Some(now + delay);
        self.blocked >= NEEDED
    }

    /// The other strategies were tried. `solved` means that every tested host is open now.
    pub fn tried(&mut self, solved: bool, now: Instant) {
        *self = Self { next: Some(now + if solved { SOON } else { BACK_OFF }), blocked: 0 };
    }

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
            search.record(strategy,answer(strategy));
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
    fn without_a_better_strategy_a_useless_override_is_dropped() {
        assert_eq!(without_better(B,A,&round(Outcome::Tls,Outcome::Tls)),A);
        assert_eq!(without_better(B,A,&round(Outcome::Ok,Outcome::Tls)),B);
        assert_eq!(without_better(A,A,&round(Outcome::Tls,Outcome::Tls)),A);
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
