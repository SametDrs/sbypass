//! Runs connection tests: on request of the user, and rarely in the background for the automatic strategy fallback.
//!
//! Every test holds `Shared::ops` from start to end. Tests therefore never overlap each other or a start, stop, save
//! or quit, and only a crash can change the engine under them. They give way instead: `preempted` ends a test
//! within moments. A test never changes the strategy of the engine: each of its connections is registered with the
//! strategy to try. The engine gets another strategy only once that one has proven itself.

use crate::{apps, claim, engine::{self, Engine}, fallback::{self, Round, Search, Strategy, Verdict}, ipc::Pipe,
    probe::{Outcome, Prober, Stop, Target}, Phase, Runtime, Shared};
use serde_json::{json, Value};
use std::{sync::{Arc, atomic::{AtomicBool, Ordering}}, time::{Duration, Instant}};
use tauri::{AppHandle, Manager};

/// Hard limit of a whole test, including the other strategies.
const LIMIT: Duration = Duration::from_secs(90);

const SWITCHED: &str = "Yedek bağlantı stratejisi devrede";
const NOTHING_WORKS: &str = "Hiçbir bağlantı stratejisiyle bağlantı kurulamadı. Engel aşılamıyor ya da hizmet geçici olarak çalışmıyor olabilir.";
/// See `fallback::names_often_missing`.
pub const NAMES_MISSING: &str = "Bazı uygulamalar site adını ilk pakete sığdıramıyor. Bağlantı testi başarılı olsa da bu bağlantılarda engel aşılamayabilir.";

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
        let own = apps::active(prefs).next().is_some();
        return Some(match (own,prefs["profiles"]["browsers"] == true) {
            (true,false) => "Kendi uygulamalarınız tek başına test edilemez. Test için Discord veya Roblox hedefini de açın.",
            (true,true) => "Tarayıcılar ve kendi uygulamalarınız tek başına test edilemez. Test için Discord veya Roblox hedefini de açın.",
            _ => "Tarayıcı profilinin sabit bir test hedefi yok. Test için Discord veya Roblox hedefini açın.",
        });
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
    targets: Vec<Target>,
    configured: Strategy,
    current: Strategy,
    prober: Prober,
}

/// How trying the other strategies ended.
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
        Ok(Self { pipe, generation, targets: targets(&prefs), current: fallback::strategy(&prefs["tcp_strategy"]), configured, prober })
    }

    /// Checks all targets at the same time, using `strategy` for these connections only. `None` when stopped.
    async fn round(&self, state: &Shared, strategy: Strategy, full: bool, stop: Stop<'_>) -> Option<Round> {
        let one = async |target: Option<&Target>| match target {
            Some(target) if full => self.prober.diagnose(*target,strategy,stop).await.map(|outcome| Some((*target,outcome))),
            Some(target) => self.prober.check(*target,strategy,stop).await.map(|outcome| Some((*target,outcome))),
            None => Some(None),
        };
        const { assert!(Target::ALL.len() == 2); }
        let (first, second) = tokio::join!(one(self.targets.first()),one(self.targets.get(1)));
        let round = [first?,second?].into_iter().flatten().collect::<Round>();
        self.report(state,strategy,&round).await;
        Some(round)
    }

    /// Tries the other strategies with test connections. What it finds opened its targets in two rounds and lost nothing
    /// of `first`.
    async fn search(&self, state: &Shared, first: Round, stop: Stop<'_>) -> Tried {
        let mut search = Search::new(self.current,self.configured,first);
        let mut tested = true;
        while let Some(strategy) = search.next() {
            let Some(round) = self.round(state,strategy,false,stop).await else { return Tried::Aborted; };
            if fallback::verdict(&round) == Verdict::Offline { return Tried::Offline; }
            tested &= search.tested(&round);
            if !search.promising(&round) { continue; }
            let Some(again) = self.round(state,strategy,false,stop).await else { return Tried::Aborted; };
            if fallback::verdict(&again) == Verdict::Offline { return Tried::Offline; }
            tested &= search.tested(&again);
            search.record(strategy,&round,&again);
        }
        // Nothing may be changed for a test that was stopped in the meantime.
        if stop.now() { return Tried::Aborted; }
        match search.best() {
            Some((strategy,round)) => Tried::Found(strategy,round),
            None if tested => Tried::Nothing,
            // "Nothing works" would be a guess: the engine did not take part in every test.
            None => Tried::Aborted,
        }
    }

    /// Makes a strategy found by `search` the runtime strategy and applies it to all traffic. If the engine does not
    /// confirm, `watch` applies it again. False when this engine is gone.
    async fn adopt(&self, app: &AppHandle, state: &Shared, strategy: Strategy) -> bool {
        let effective = {
            let mut rt = state.runtime.lock().await;
            if rt.generation != self.generation { return false; }
            rt.strategy = (strategy != self.configured).then_some(strategy);
            rt.unsettled = true;
            rt.effective()
        };
        let applied = self.pipe.request_once(engine::config_request(&effective)).await;
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        if rt.generation != self.generation { return false; }
        if applied.is_ok() { rt.settled(app); }
        if let Err(e) = applied { rt.files.log("WARNING",&format!("Bağlantı stratejisi uygulanamadı, yeniden denenecek: {e}"),&rt.prefs); }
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
pub fn warn(rt: &mut Runtime, message: Option<String>) {
    match message {
        Some(message) => rt.warning = message,
        None if rt.warning.starts_with(SWITCHED) || rt.warning == NOTHING_WORKS => rt.warning.clear(),
        None => {}
    }
}

fn switched(strategy: Strategy) -> String { format!("{SWITCHED} ({}).",fallback::label(strategy)) }

/// The warning after a healthy test: only an active override is still worth telling. `None` when `warning` can stay.
fn healthy_warning(warning: &str, strategy: Option<Strategy>) -> Option<String> {
    let outdated = warning == NOTHING_WORKS || strategy.is_none() && warning.starts_with(SWITCHED);
    outdated.then(|| strategy.map(switched).unwrap_or_default())
}

fn healthy(app: &AppHandle, rt: &mut Runtime) {
    if let Some(warning) = healthy_warning(&rt.warning,rt.strategy) {
        rt.warning = warning;
        rt.publish(app);
    }
}

struct Running<'a>(&'a AtomicBool);
impl Drop for Running<'_> { fn drop(&mut self) { self.0.store(false,Ordering::Release); } }

/// The test the user asked for. Another strategy is only suggested, except that an override which stopped working gives
/// way to the user's own strategy when that works.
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
    let wanted = || state.test_cancelled.load(Ordering::Acquire) || started.elapsed() > LIMIT || preempted(state);
    let stop = Stop { wanted: &wanted, quitting: &state.quitting };
    let stopped = || -> String {
        if state.test_cancelled.load(Ordering::Acquire) { "Bağlantı testi iptal edildi." }
        else if started.elapsed() > LIMIT { "Bağlantı testi zaman aşımına uğradı." }
        else { "Bağlantı testi başka bir işlem nedeniyle durduruldu." }.into()
    };

    let mut shown = job.round(state,job.current,true,stop).await.ok_or_else(stopped)?;
    let mut suggestion = None;
    let mut fixed = Vec::new();
    if fallback::verdict(&shown) == Verdict::Blocked {
        // Once more, so that a single lost connection does not count as a block.
        let again = job.round(state,job.current,false,stop).await.ok_or_else(stopped)?;
        let blocked = fallback::confirmed_block(&shown,&again);
        for (shown, again) in shown.iter_mut().zip(&again) { if shown.1 == Outcome::Tls { *shown = *again; } }
        if let Some(blocked) = blocked {
            let tried = job.search(state,blocked,stop).await;
            let own = matches!(&tried,Tried::Found(strategy,_) if *strategy == job.configured);
            if own && !job.adopt(app,state,job.configured).await { return Err(stopped()); }
            {
                let mut rt = state.runtime.lock().await;
                if rt.generation == job.generation {
                    // The automatic fallback, if enabled, looks at the block itself soon.
                    rt.monitor.again();
                    if own {
                        warn(&mut rt,None);
                        rt.publish(app);
                    }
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
                Tried::Aborted if stop.now() => return Err(stopped()),
                Tried::Aborted => return Err("Diğer bağlantı stratejileri denenemedi. Ayrıntılar log klasöründe.".into()),
            }
        }
    }
    let note = {
        let mut rt = state.runtime.lock().await;
        if rt.generation == job.generation && fallback::verdict(&shown) == Verdict::Healthy {
            healthy(app,&mut rt);
            // The override of the automatic fallback works, but would be gone after a restart.
            if job.current != job.configured && rt.strategy == Some(job.current) { suggestion = Some((job.current,true)); }
        }
        fallback::names_often_missing(&rt.status["stats"]).then_some(NAMES_MISSING)
    };
    Ok(json!({
        "note": note,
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
    if state.quitting.load(Ordering::Acquire) { return; }
    if unsettled { reapply(app,state).await; return; }
    if preempted(state) { return; }
    check(app,state).await;
}

/// Applies the settings and the runtime strategy again after an earlier attempt was not confirmed.
/// Caller must hold `Shared::ops`.
async fn reapply(app: &AppHandle, state: &Shared) {
    let (pipe, generation, wanted) = {
        let rt = state.runtime.lock().await;
        if !running(&rt) || !rt.unsettled { return; }
        let Some(pipe) = rt.child.as_ref().map(Engine::pipe) else { return; };
        (pipe, rt.generation, rt.effective())
    };
    let applied = pipe.request_once(engine::config_request(&wanted)).await.is_ok();
    let mut rt = state.runtime.lock().await;
    if rt.generation == generation && applied { rt.settled(app); }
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
    let wanted = || started.elapsed() > LIMIT || preempted(state);
    let stop = Stop { wanted: &wanted, quitting: &state.quitting };
    let round = job.round(state,job.current,false,stop).await;
    let first = {
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        if rt.generation != job.generation { return; }
        let now = Instant::now();
        let Some(round) = round else { rt.monitor.postpone(now); return; };
        if fallback::verdict(&round) == Verdict::Healthy { healthy(app,rt); }
        let Some(first) = rt.monitor.check(round,now) else { return; };
        first
    };
    let tried = job.search(state,first.clone(),stop).await;
    if let Tried::Found(strategy,_) = &tried && !job.adopt(app,state,*strategy).await { return; }
    let mut guard = state.runtime.lock().await;
    let rt = &mut *guard;
    if rt.generation != job.generation { return; }
    let now = Instant::now();
    let warning = match tried {
        Tried::Found(strategy,round) => {
            rt.monitor.tried(fallback::verdict(&round) == Verdict::Healthy,now);
            (strategy != job.configured).then(|| switched(strategy))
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
        prefs["profiles"] = json!({"discord":false,"roblox":false,"browsers":false,"custom":true});
        prefs["custom_apps"] = json!([{"path":r"C:\a.exe","signer":"A","sha256":null,"enabled":true}]);
        assert!(obstacle(true,&prefs).unwrap().starts_with("Kendi uygulamalarınız"));
        prefs["profiles"]["browsers"] = json!(true);
        assert!(obstacle(true,&prefs).unwrap().starts_with("Tarayıcılar ve kendi"));
    }

    #[test]
    fn a_healthy_test_ends_outdated_warnings() {
        let strategy = ("sni_middle",true);
        assert_eq!(healthy_warning(NOTHING_WORKS,None),Some(String::new()));
        assert_eq!(healthy_warning(NOTHING_WORKS,Some(strategy)),Some(switched(strategy)));
        assert_eq!(healthy_warning(&switched(strategy),None),Some(String::new()));
        assert_eq!(healthy_warning(&switched(strategy),Some(strategy)),None);
        for other in ["","Ayarlar kaydedildi."] {
            assert_eq!(healthy_warning(other,None),None);
            assert_eq!(healthy_warning(other,Some(strategy)),None);
        }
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
