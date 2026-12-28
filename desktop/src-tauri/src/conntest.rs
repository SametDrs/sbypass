//! Runs connection tests: on request of the user, and rarely in the background for the automatic strategy fallback.
//!
//! Every test holds `Shared::ops` from start to end. Tests therefore never overlap each other or a start, stop, save
//! or quit, and only a crash can change the engine under them. They give way instead: `preempted` ends a test
//! within moments, and whatever ended it, the engine gets a defined strategy back before `ops` is released.

use crate::{claim, engine::{self, Engine}, fallback::{self, Monitor, Round, Search, Strategy, Verdict}, ipc::Pipe,
    probe::{Outcome, Prober, Stop, Target}, Phase, Runtime, Shared};
use serde_json::{json, Value};
use std::{sync::{Arc, atomic::{AtomicBool, Ordering}}, time::{Duration, Instant}};
use tauri::{AppHandle, Manager};

/// Hard limit of a whole test, including the other strategies.
const LIMIT: Duration = Duration::from_secs(90);

const SWITCHED: &str = "Yedek bağlantı stratejisi devrede";
const NOTHING_WORKS: &str = "Hiçbir bağlantı stratejisi engeli aşamadı. Ayarlarınızdaki strateji kullanılıyor.";

/// True when a test must end: an operation of the user waits for `ops`, or the engine or an update needs it.
fn preempted(state: &Shared) -> bool {
    if state.quitting.load(Ordering::Acquire) || state.wanted.load(Ordering::Acquire) > 0 { return true; }
    let latest = state.latest.read().unwrap_or_else(|e| e.into_inner());
    // `update` takes `ops` itself once its download is complete.
    latest["engine_state"] != json!(Phase::Running) || matches!(latest["update"]["stage"].as_str(),Some("downloading"|"installing"))
}

fn targets(prefs: &Value) -> Vec<Target> {
    Target::ALL.into_iter().filter(|target| prefs["profiles"][target.profile()] == true).collect()
}

/// Why no test is possible, or `None`.
fn obstacle(running: bool, prefs: &Value) -> Option<&'static str> {
    if !running { return Some("Bağlantı testi için korumanın açık olması gerekir."); }
    if targets(prefs).is_empty() {
        return Some("Tarayıcı profilinin sabit bir test hedefi yok. Test için Discord veya Roblox hedefini açın.");
    }
    if prefs["engine"]["mode"] != "active" || prefs["tcp_strategy"]["enabled"] != true {
        return Some("Motor bağlantıları yalnızca izliyor. Bağlantı testi bu modda kullanılamaz.");
    }
    None
}

fn running(rt: &Runtime) -> bool { rt.phase == Phase::Running && rt.child.is_some() }

/// One test of the running engine. Its owner must hold `Shared::ops`.
struct Job {
    pipe: Arc<Pipe>,
    generation: u64,
    prefs: Value,
    targets: Vec<Target>,
    configured: Strategy,
    current: Strategy,
    prober: Prober,
}

/// How trying the other strategies ended. The engine still uses the last one tried.
enum Tried { Found(Strategy,Round), Nothing, Offline, Aborted }

impl Job {
    /// Caller must hold `Shared::ops`.
    async fn begin(state: &Shared) -> Result<Self,String> {
        let (pipe, generation, prefs, configured) = {
            let rt = state.runtime.lock().await;
            if let Some(message) = obstacle(running(&rt),&rt.prefs) { return Err(message.into()); }
            let pipe = rt.child.as_ref().map(Engine::pipe).ok_or("Motor çalışmıyor.")?;
            (pipe, rt.generation, rt.effective(), fallback::strategy(&rt.prefs["tcp_strategy"]))
        };
        let prober = Prober::new(pipe.clone()).map_err(|e| format!("Bağlantı testi hazırlanamadı: {e}"))?;
        Ok(Self { pipe, generation, targets: targets(&prefs), current: fallback::strategy(&prefs["tcp_strategy"]), configured, prefs, prober })
    }

    /// Checks all targets at the same time. `None` when stopped.
    async fn round(&self, full: bool, stop: Stop<'_>) -> Option<Round> {
        let one = async |target: Option<&Target>| match target {
            Some(target) if full => self.prober.diagnose(*target,stop).await.map(|outcome| Some((*target,outcome))),
            Some(target) => self.prober.check(*target,stop).await.map(|outcome| Some((*target,outcome))),
            None => Some(None),
        };
        const { assert!(Target::ALL.len() == 2); }
        let (first, second) = tokio::join!(one(self.targets.first()),one(self.targets.get(1)));
        Some([first?,second?].into_iter().flatten().collect())
    }

    async fn configure(&self, strategy: Strategy) -> Result<(),String> {
        let mut prefs = self.prefs.clone();
        prefs["tcp_strategy"]["split_mode"] = json!(strategy.0);
        prefs["tcp_strategy"]["reverse_order"] = json!(strategy.1);
        engine::configure(&self.pipe,&prefs).await
    }

    /// Tries the other strategies on the live engine. The caller must call `settle` afterwards, whatever this returns.
    async fn search(&self, state: &Shared, first: Round, stop: Stop<'_>) -> Tried {
        {
            let mut rt = state.runtime.lock().await;
            if rt.generation != self.generation { return Tried::Aborted; }
            rt.unsettled = true;
        }
        let mut search = Search::new(self.current,self.configured,first);
        while let Some(strategy) = search.next() {
            if stop() { return Tried::Aborted; }
            if let Err(e) = self.configure(strategy).await {
                self.log(state,"WARNING",&format!("Bağlantı stratejisi denenemedi ({}): {e}",fallback::label(strategy))).await;
                return Tried::Aborted;
            }
            let Some(round) = self.round(false,stop).await else { return Tried::Aborted; };
            self.report(state,strategy,&round).await;
            if fallback::verdict(&round) == Verdict::Offline { return Tried::Offline; }
            search.record(strategy,round);
        }
        search.best().map_or(Tried::Nothing,|(strategy,round)| Tried::Found(strategy,round))
    }

    /// Makes `strategy` the runtime strategy and applies it. If the engine does not confirm, `watch` applies it again.
    /// False when this engine is gone.
    async fn settle(&self, state: &Shared, strategy: Strategy) -> bool {
        let applied = self.configure(strategy).await;
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        if rt.generation != self.generation { return false; }
        rt.strategy = (strategy != self.configured).then_some(strategy);
        rt.unsettled = applied.is_err();
        if let Err(e) = applied { rt.files.log("WARNING",&format!("Bağlantı stratejisi geri yüklenemedi, yeniden denenecek: {e}"),&rt.prefs); }
        true
    }

    async fn log(&self, state: &Shared, level: &str, message: &str) {
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        rt.files.log(level,message,&rt.prefs);
    }

    async fn report(&self, state: &Shared, strategy: Strategy, round: &[(Target,Outcome)]) {
        for note in self.prober.notes() { self.log(state,"WARNING",&note).await; }
        let results: Vec<_> = round.iter().map(|(target,outcome)| format!("{}={}",target.host(),json!(outcome).as_str().unwrap_or_default())).collect();
        let level = if fallback::verdict(round) == Verdict::Healthy {"DEBUG"} else {"INFO"};
        self.log(state,level,&format!("Bağlantı testi ({}): {}",fallback::label(strategy),results.join(", "))).await;
    }
}

/// Sets or clears the warning of the fallback without touching a warning from elsewhere.
fn warn(rt: &mut Runtime, message: Option<String>) {
    match message {
        Some(message) => rt.warning = message,
        None if rt.warning.starts_with(SWITCHED) || rt.warning == NOTHING_WORKS => rt.warning.clear(),
        None => {}
    }
}

struct Running<'a>(&'a AtomicBool);
impl Drop for Running<'_> { fn drop(&mut self) { self.0.store(false,Ordering::Release); } }

/// The test the user asked for. Never leaves another strategy active, except that an override which stopped working
/// gives way to the user's own strategy when that works.
pub async fn run(app: &AppHandle) -> Result<Value,String> {
    let state = app.state::<Shared>();
    let state = state.inner();
    if state.testing.swap(true,Ordering::AcqRel) { return Err("Bağlantı testi zaten sürüyor.".into()); }
    let _running = Running(&state.testing);
    state.test_cancelled.store(false,Ordering::Release);
    // Also ends a background check.
    let _ops = claim(state).await;
    if state.quitting.load(Ordering::Acquire) { return Err("Uygulama kapanıyor.".into()); }
    if let Some("downloading"|"installing") = state.latest.read().unwrap_or_else(|e| e.into_inner())["update"]["stage"].as_str() {
        return Err("Güncelleme sürerken bağlantı testi yapılamaz.".into());
    }
    let job = Job::begin(state).await?;
    let started = Instant::now();
    let stop = || state.test_cancelled.load(Ordering::Acquire) || started.elapsed() > LIMIT || preempted(state);
    let stopped = || -> String {
        if state.test_cancelled.load(Ordering::Acquire) { "Bağlantı testi iptal edildi." }
        else if started.elapsed() > LIMIT { "Bağlantı testi zaman aşımına uğradı." }
        else { "Bağlantı testi başka bir işlem nedeniyle durduruldu." }.into()
    };

    let mut shown = job.round(true,&stop).await.ok_or_else(stopped)?;
    job.report(state,job.current,&shown).await;
    let mut suggestion = None;
    let mut fixed = Vec::new();
    if fallback::verdict(&shown) == Verdict::Blocked {
        // Once more, so that a single lost connection does not count as a block.
        let again = job.round(false,&stop).await.ok_or_else(stopped)?;
        job.report(state,job.current,&again).await;
        for (shown, again) in shown.iter_mut().zip(&again) { if shown.1 == Outcome::Tls { *shown = *again; } }
        if fallback::verdict(&again) == Verdict::Blocked {
            let tried = job.search(state,again,&stop).await;
            let own = matches!(&tried,Tried::Found(strategy,_) if *strategy == job.configured);
            let same_engine = job.settle(state,if own {job.configured} else {job.current}).await;
            {
                let mut rt = state.runtime.lock().await;
                if same_engine {
                    // The automatic fallback, if enabled, looks at the block itself soon.
                    rt.monitor = Monitor::default();
                    if own { warn(&mut rt,None); }
                    rt.publish(app);
                }
            }
            match tried {
                Tried::Found(_,round) if own => shown = round,
                Tried::Found(strategy,round) => {
                    fixed = round.iter().zip(&shown).filter(|(new,old)| new.1 == Outcome::Ok && old.1 == Outcome::Tls).map(|(new,_)| new.0).collect();
                    suggestion = Some((strategy,false));
                }
                Tried::Nothing => {}
                Tried::Offline => for (_, outcome) in &mut shown { *outcome = Outcome::Offline; },
                Tried::Aborted if stop() => return Err(stopped()),
                Tried::Aborted => return Err("Diğer bağlantı stratejileri denenemedi. Ayrıntılar log klasöründe.".into()),
            }
        }
    }
    // The override of the automatic fallback works, but would be gone after a restart.
    if suggestion.is_none() && job.current != job.configured && fallback::verdict(&shown) == Verdict::Healthy {
        let active = state.runtime.lock().await.strategy == Some(job.current);
        if active { suggestion = Some((job.current,true)); }
    }
    Ok(json!({
        "profiles": shown.iter().map(|(target,outcome)| json!({"id":target.profile(),"outcome":outcome,"fixed":fixed.contains(target)})).collect::<Vec<_>>(),
        "suggestion": suggestion.map(|(strategy,active)| json!({"split_mode":strategy.0,"reverse_order":strategy.1,
            "label":fallback::label(strategy),"active":active})),
    }))
}

/// Background loop of the automatic fallback.
pub async fn watch(app: AppHandle) {
    let state = app.state::<Shared>();
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        if state.finished.load(Ordering::Acquire) { return; }
        if !state.quitting.load(Ordering::Acquire) { tick(&app,state.inner()).await; }
    }
}

async fn tick(app: &AppHandle, state: &Shared) {
    let unsettled = {
        let mut rt = state.runtime.lock().await;
        if !running(&rt) { return; }
        let wanted = rt.prefs["general"]["auto_fallback"] == true && obstacle(true,&rt.prefs).is_none();
        if !rt.unsettled && !(wanted && rt.monitor.due(Instant::now())) { return; }
        rt.unsettled
    };
    // Skipped, and tried again on the next tick, while an operation is running.
    let Ok(_ops) = state.ops.try_lock() else { return; };
    if unsettled { restore(state).await; return; }
    if preempted(state) { return; }
    check(app,state).await;
}

/// Applies the wanted strategy after an earlier attempt was not confirmed. Caller must hold `Shared::ops`.
async fn restore(state: &Shared) {
    let (pipe, generation, wanted) = {
        let rt = state.runtime.lock().await;
        if !running(&rt) || !rt.unsettled { return; }
        let Some(pipe) = rt.child.as_ref().map(Engine::pipe) else { return; };
        (pipe, rt.generation, rt.effective())
    };
    let applied = engine::configure(&pipe,&wanted).await.is_ok();
    let mut rt = state.runtime.lock().await;
    if rt.generation == generation && applied { rt.unsettled = false; }
}

/// One background check, and the search for another strategy when a block is confirmed. Caller must hold `Shared::ops`.
async fn check(app: &AppHandle, state: &Shared) {
    let job = match Job::begin(state).await {
        Ok(job) => job,
        Err(e) => {
            let mut guard = state.runtime.lock().await;
            let rt = &mut *guard;
            rt.files.log("WARNING",&e,&rt.prefs);
            rt.monitor.postpone(Instant::now());
            return;
        }
    };
    let started = Instant::now();
    let stop = || started.elapsed() > LIMIT || preempted(state);
    let round = job.round(false,&stop).await;
    if let Some(round) = &round { job.report(state,job.current,round).await; }
    {
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        if rt.generation != job.generation { return; }
        let now = Instant::now();
        let Some(round) = &round else { rt.monitor.postpone(now); return; };
        let verdict = fallback::verdict(round);
        if verdict == Verdict::Healthy && rt.strategy.is_none() && !rt.warning.is_empty() {
            warn(rt,None);
            rt.publish(app);
        }
        if !rt.monitor.observe(verdict,now) { return; }
    }
    let first = round.unwrap_or_default();
    let tried = job.search(state,first.clone(),&stop).await;
    let next = match &tried {
        Tried::Found(strategy,_) => *strategy,
        Tried::Nothing => fallback::without_better(job.current,job.configured,&first),
        Tried::Offline | Tried::Aborted => job.current,
    };
    if !job.settle(state,next).await { return; }
    let mut guard = state.runtime.lock().await;
    let rt = &mut *guard;
    if rt.generation != job.generation { return; }
    let now = Instant::now();
    let warning = match tried {
        Tried::Found(_,round) => {
            rt.monitor.tried(fallback::verdict(&round) == Verdict::Healthy,now);
            (next != job.configured).then(|| format!("{SWITCHED} ({}).",fallback::label(next)))
        }
        Tried::Nothing => {
            rt.monitor.tried(false,now);
            // Something still works with the current strategy: nothing changed for the user.
            if first.iter().any(|(_,outcome)| *outcome == Outcome::Ok) { return; }
            Some(NOTHING_WORKS.into())
        }
        Tried::Offline => { rt.monitor.observe(Verdict::Offline,now); return; }
        Tried::Aborted => { rt.monitor.postpone(now); return; }
    };
    if let Some(message) = &warning { rt.files.log("INFO",message,&rt.prefs); }
    warn(rt,warning);
    rt.publish(app);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::defaults;

    #[test]
    fn a_test_needs_protection_and_a_fixed_target() {
        let mut prefs = defaults();
        assert!(obstacle(true,&prefs).is_none());
        assert!(obstacle(false,&prefs).unwrap().contains("açık olması"));
        prefs["profiles"] = json!({"discord":false,"roblox":true,"browsers":false});
        assert!(obstacle(true,&prefs).is_none(),"Roblox alone is enough");
        assert_eq!(targets(&prefs),[Target::Roblox]);
        prefs["profiles"] = json!({"discord":false,"roblox":false,"browsers":true});
        assert!(obstacle(true,&prefs).unwrap().contains("Tarayıcı"));
    }

    #[test]
    fn an_observing_engine_cannot_be_tested() {
        let mut prefs = defaults();
        prefs["engine"]["mode"] = json!("observe_sniff");
        assert!(obstacle(true,&prefs).is_some());
        prefs = defaults();
        prefs["tcp_strategy"]["enabled"] = json!(false);
        assert!(obstacle(true,&prefs).is_some());
    }
}
