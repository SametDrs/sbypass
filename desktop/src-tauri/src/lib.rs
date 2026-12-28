mod apps;
mod autostart;
mod child;
mod conntest;
mod discord;
mod engine;
mod fallback;
mod ipc;
mod ping;
mod probe;
mod redact;
mod report;
mod restart;
mod sdpi_check;
mod settings;
mod tray;
mod update;
mod zip;

use engine::{Engine, Exit, Failure};
use restart::{Next, Restart};
use serde::Serialize;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::{RwLock, atomic::{AtomicBool,AtomicUsize,Ordering}}, time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_opener::OpenerExt;
use tokio::sync::{Mutex, MutexGuard};

type Action = Result<(),String>;

/// Start of the warning about saved settings that the engine did not confirm.
const NOT_APPLIED: &str = "Ayarlar kaydedildi. Motor ayarları uygulayamadı";

/// Removes the `NOT_APPLIED` warning and no other. True when it was there.
fn clear_not_applied(warning: &mut String) -> bool {
    let found = warning.starts_with(NOT_APPLIED);
    if found { warning.clear(); }
    found
}

#[derive(Clone,Copy,PartialEq,Eq,Serialize)]
#[serde(rename_all="lowercase")]
pub enum Phase { Stopped, Starting, Running, Stopping, Error }

struct Runtime {
    files: settings::Files,
    resources: PathBuf,
    prefs: Value,
    phase: Phase,
    child: Option<Engine>,
    status: Value,
    error: String,
    warning: String,
    ping: Option<u64>,
    polls: u64,
    revision: u64,
    /// Bumped whenever the engine child or lifecycle phase changes; stale I/O results are discarded.
    generation: u64,
    /// Schedules the background checks of the automatic strategy fallback.
    monitor: fallback::Monitor,
    /// Active runtime-only fallback strategy. Never persisted to settings.
    strategy: Option<fallback::Strategy>,
    /// The engine may be using another strategy than `effective`, because it did not confirm the last change.
    unsettled: bool,
    /// The log already tells that many ClientHellos of this engine run hold no host name in their first segment.
    names_missing: bool,
    /// Automatic restarts after an unexpected engine exit. A restart is only pending while `child` is `None`.
    restart: Restart,
    updates: update::Updates,
}

struct Shared {
    /// Short-lived state lock. Never held across IPC, ping or blocking work.
    runtime: Mutex<Runtime>,
    /// Serializes user operations (start, stop, save, quit), connection tests, automatic restarts and installing an update.
    /// Operations of the user take it with `claim`.
    ops: Mutex<()>,
    /// User operations waiting for `ops`. A connection test gives way to them.
    wanted: AtomicUsize,
    /// A connection test requested by the user is waiting or running.
    testing: AtomicBool,
    test_cancelled: AtomicBool,
    /// The last connection test the user asked for, for the error report.
    last_test: std::sync::Mutex<Value>,
    /// The user is choosing an application, or the engine is reading its file.
    inspecting: AtomicBool,
    /// Applications whose file the engine has read in this session. Only these can be approved.
    inspected: std::sync::Mutex<Vec<Value>>,
    /// An error report is being written.
    reporting: AtomicBool,
    last_report: std::sync::Mutex<Option<PathBuf>>,
    latest: RwLock<Value>,
    loaded: AtomicBool,
    hide_notified: AtomicBool,
    quitting: AtomicBool,
    finished: AtomicBool,
}

impl Runtime {
    fn snapshot(&self) -> Value {
        let mut value = self.status.clone();
        if value.get("ok").is_none() {
            value["ok"] = json!(self.phase != Phase::Error);
            value["engine_version"] = json!(env!("CARGO_PKG_VERSION"));
            value["mode"] = self.prefs["engine"]["mode"].clone();
            value["ipv6"] = self.prefs["engine"]["ipv6"].clone();
            value["network_filter"] = json!("");
            value["last_error"] = json!("");
            value["last_warning"] = json!("");
            value["flows"] = json!([]);
            if value["processes"].is_null() { value["processes"] = json!([]); }
            value["config"] = json!({
                "dns_fix":self.prefs["engine"]["dns_fix"],
                "split_mode":self.prefs["tcp_strategy"]["split_mode"],
                "reverse_order":self.prefs["tcp_strategy"]["reverse_order"],
                "tcp_enabled":self.prefs["tcp_strategy"]["enabled"],
                "target_ports":self.prefs["tcp_strategy"]["target_ports"],
                "quic_strategy":self.prefs["quic_strategy"]["mode"],
            });
            for name in ["windivert_version_major","windivert_version_minor","uptime_ms","active_discord_processes",
                "active_discord_flows","active_discord_tcp_flows","active_discord_udp_flows","active_discord_ipv4_flows",
                "active_discord_ipv6_flows","active_non_discord_flows","socket_events_total","flow_events_total",
                "packets_seen_total","packets_discord_seen","packets_non_discord_passthrough","packets_unknown_passthrough",
                "packets_invalid_passthrough","packets_modified","packets_non_discord_modified","packets_modified_owner_unknown",
                "tls_client_hellos_detected",
                "tcp_packets_segmented","tcp_segments_injected","quic_packets_dropped_discord","bytes_discord_out",
                "bytes_discord_in","pending_enqueued","pending_hit_discord","pending_hit_non_discord","pending_timeout_passthrough",
                "pending_overflow_passthrough","dns_queries_seen","dns_queries_fixed","dns_doh_failures","dns_cache_hits",
                "dns_poison_replaced","tls_client_hellos_sni_missing"] {
                if value["stats"][name].is_null() { value["stats"][name] = json!(0); }
            }
        }
        if let Some(ms) = self.ping { value["stats"]["ping_ms"] = json!(ms); }
        value["engine_state"] = json!(self.phase);
        value["running"] = json!(self.phase == Phase::Running);
        value["ui_error"] = json!(self.error);
        value["ui_warning"] = json!(self.warning);
        value["ping_ms"] = json!(self.ping);
        value["settings"] = self.prefs.clone();
        value["restart_pending"] = json!(self.restart.pending());
        value["update"] = self.updates.view();
        value["app_version"] = json!(env!("CARGO_PKG_VERSION"));
        value["revision"] = json!(self.revision);
        value["timestamp_epoch"] = json!(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64());
        value
    }

    fn publish(&mut self, app: &AppHandle) {
        self.revision = self.revision.saturating_add(1);
        let snapshot = self.snapshot();
        *app.state::<Shared>().latest.write().unwrap_or_else(|e|e.into_inner()) = snapshot.clone();
        let _ = app.emit("status",snapshot);
    }

    fn transition(&mut self, app: &AppHandle, phase: Phase) {
        self.phase = phase;
        let message = match phase {
            Phase::Stopped=>"Motor kapalı.", Phase::Starting=>"Motor başlatılıyor.", Phase::Running=>"Motor hazır.",
            Phase::Stopping=>"Motor durduruluyor.", Phase::Error=>self.error.as_str(),
        };
        self.files.log(if phase == Phase::Error {"ERROR"} else {"INFO"},message,&self.prefs);
        self.publish(app);
        tray::update(app,phase,self.restart.pending());
    }

    fn bump(&mut self) { self.generation = self.generation.wrapping_add(1); }

    /// Enters the error phase after losing an engine without a user request and schedules the automatic
    /// restart when one is allowed. `was_running` tells a crash from a restart attempt that did not succeed.
    /// Returns the toast to show.
    fn engine_lost(&mut self, app: &AppHandle, failure: &Failure, was_running: bool) -> Option<&'static str> {
        let quitting = app.state::<Shared>().quitting.load(Ordering::Acquire);
        let message = failure.to_string();
        let reason = message.trim_end().trim_end_matches('.');
        let next = self.restart.lost(!quitting && !failure.mutex_held(),Instant::now());
        let notify = !quitting && next.notifies(was_running);
        let (error, toast) = match next {
            Next::Retry { attempt, delay } => (
                format!("{reason}. {} saniye içinde yeniden başlatılacak (deneme {attempt}/{}).",delay.as_secs(),restart::DELAYS.len()),
                "Motor beklenmedik şekilde kapandı. Yeniden başlatılıyor.",
            ),
            Next::Exhausted => (
                format!("{reason}. Otomatik yeniden başlatma denemeleri tükendi."),
                "Motor çalışır durumda tutulamadı. Koruma kapalı.",
            ),
            Next::Refused => (message, "Başka bir motor çalıştığı için koruma kapandı."),
        };
        self.error = error;
        self.transition(app,Phase::Error);
        notify.then_some(toast)
    }

    /// The engine confirmed `effective`.
    fn settled(&mut self, app: &AppHandle) {
        self.unsettled = false;
        if clear_not_applied(&mut self.warning) { self.publish(app); }
    }

    /// Persisted settings plus the runtime-only fallback strategy.
    fn effective(&self) -> Value {
        let mut value = self.prefs.clone();
        if let Some((mode,reverse)) = self.strategy {
            value["tcp_strategy"]["split_mode"] = json!(mode);
            value["tcp_strategy"]["reverse_order"] = json!(reverse);
        }
        value
    }
}

/// True until dropped.
struct Flag<'a>(&'a AtomicBool);
impl<'a> Flag<'a> {
    /// `None` when the flag is taken.
    fn take(flag: &'a AtomicBool) -> Option<Self> {
        // A guard must not exist before the flag is ours: dropping it would release the flag of its holder.
        if flag.swap(true,Ordering::AcqRel) { None } else { Some(Self(flag)) }
    }
}
impl Drop for Flag<'_> { fn drop(&mut self) { self.0.store(false,Ordering::Release); } }

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T,String> + Send + 'static) -> Result<T,String> {
    tauri::async_runtime::spawn_blocking(work).await.map_err(|e| e.to_string())?
}

/// Shows a toast without blocking the async runtime. Must not be called with the runtime lock held.
async fn toast(app: &AppHandle, message: impl Into<String>) {
    let message = message.into();
    if let Err(e) = blocking(move || tray::notify(&message).map_err(|e| e.to_string())).await {
        let mut rt = app.state::<Shared>().inner().runtime.lock().await;
        let prefs = rt.prefs.clone();
        rt.files.log("WARNING",&format!("Bildirim gösterilemedi: {e}"),&prefs);
    }
}

/// Takes `Shared::ops` for the user. A running connection test ends and releases it first.
async fn claim(state: &Shared) -> MutexGuard<'_,()> {
    struct Waiting<'a>(&'a AtomicUsize);
    impl Drop for Waiting<'_> { fn drop(&mut self) { self.0.fetch_sub(1,Ordering::AcqRel); } }
    state.wanted.fetch_add(1,Ordering::AcqRel);
    let _waiting = Waiting(&state.wanted);
    state.ops.lock().await
}

/// Completes once the user asked to quit.
async fn quit_requested(state: &Shared) {
    while !state.quitting.load(Ordering::Acquire) { tokio::time::sleep(Duration::from_millis(50)).await; }
}

/// Caller must hold `Shared::ops`. Cancels a pending automatic restart. Gives up when the user quits meanwhile.
async fn start_op(app: &AppHandle, launch_discord: bool) -> Result<(),Failure> {
    let state = app.state::<Shared>();
    let (resources, log_file, prefs) = {
        let mut rt = state.runtime.lock().await;
        rt.restart.cancel();
        if rt.child.is_some() { return Ok(()); }
        rt.error.clear();
        rt.warning.clear();
        rt.ping = None;
        rt.polls = 0;
        rt.status = json!({});
        rt.monitor = fallback::Monitor::default();
        rt.strategy = None;
        rt.unsettled = false;
        rt.names_missing = false;
        rt.bump();
        rt.transition(app,Phase::Starting);
        let log_file = rt.files.log_file("engine.log").map_err(|e| format!("Motor günlük dosyası kullanılamıyor: {e}"));
        (rt.resources.clone(), log_file, rt.prefs.clone())
    };
    let start = async {
        if sdpi_check::sdpi_engine_running() {
            return Err(Failure::Exited(Exit::SDPI_RUNNING));
        }
        settings::validate_profiles(&prefs)?;
        // On any error the engine is dropped here, closing its job handle (kills the process).
        let child = Engine::spawn(&resources,&log_file?,&prefs)?;
        child.ready().await?;
        child.configure(&prefs).await?;
        Ok::<Engine,Failure>(child)
    };
    // Dropping an unfinished start drops its engine, which kills the process.
    let result = tokio::select! {
        biased;
        () = quit_requested(state.inner()) => None,
        result = start => Some(result),
    };
    let generation = {
        let mut rt = state.runtime.lock().await;
        rt.bump();
        match result {
            Some(Ok(child)) => {
                rt.child = Some(child);
                rt.transition(app,Phase::Running);
            }
            Some(Err(e)) => {
                rt.error = e.to_string();
                rt.transition(app,Phase::Error);
                return Err(e);
            }
            None => {
                rt.transition(app,Phase::Stopped);
                return Err(Failure::Other("Uygulama kapanıyor.".into()));
            }
        }
        rt.generation
    };
    // Runs without `ops`, so it never delays another operation.
    tauri::async_runtime::spawn(after_start(app.clone(),generation,prefs,launch_discord));
    Ok(())
}

/// Best-effort work once the engine of `generation` runs. Stops early when that engine is gone or the user quits.
async fn after_start(app: AppHandle, generation: u64, prefs: Value, launch_discord: bool) {
    let state = app.state::<Shared>();
    if state.quitting.load(Ordering::Acquire) { return; }
    // Answers cached before the engine was ready may be poisoned.
    if let Err(e) = blocking(discord::flush_dns).await {
        state.runtime.lock().await.files.log("WARNING",&e,&prefs);
    }
    if !launch_discord || prefs["general"]["launch_discord_on_start"] != true { return; }
    if state.quitting.load(Ordering::Acquire) || state.runtime.lock().await.generation != generation { return; }
    let launched = blocking(move || discord::detect(&prefs).and_then(|list| if list.is_empty() { discord::launch() } else { Ok(()) })).await;
    if let Err(e) = launched {
        let mut rt = state.runtime.lock().await;
        if rt.generation != generation { return; }
        rt.warning = e;
        rt.publish(&app);
    }
}

/// Caller must hold `Shared::ops`. Starts the engine without a user request; a failed start enters the automatic
/// restart policy. Returns the toast to show, after releasing `ops`.
async fn recover_op(app: &AppHandle) -> Option<&'static str> {
    // An automatic start is not an app start: never re-run launch_discord_on_start.
    let failure = start_op(app,false).await.err()?;
    let state = app.state::<Shared>();
    if state.quitting.load(Ordering::Acquire) { return None; }
    state.runtime.lock().await.engine_lost(app,&failure,false)
}

/// Caller must hold `Shared::ops`. Cancels a pending automatic restart.
async fn stop_op(app: &AppHandle, apply_action: bool) -> Action {
    let state = app.state::<Shared>();
    let (child, policy, prefs) = {
        let mut rt = state.runtime.lock().await;
        let restart_pending = rt.restart.cancel();
        let Some(child) = rt.child.take() else {
            if restart_pending {
                rt.bump();
                rt.error.clear();
                rt.transition(app,Phase::Stopped);
            }
            return Ok(());
        };
        rt.bump();
        rt.transition(app,Phase::Stopping);
        let policy = rt.prefs["general"]["on_stop_discord_action"].as_str().unwrap_or("keep").to_owned();
        (child, policy, rt.prefs.clone())
    };
    // The engine is consumed: even when the graceful stop fails its job handle is closed, killing it.
    let result = child.stop(apply_action && policy == "reset_connections").await;
    let closed = if result.is_ok() && apply_action && policy == "close_discord" {
        blocking(move || discord::close(&prefs)).await.err()
    } else { None };
    let mut rt = state.runtime.lock().await;
    rt.bump();
    rt.status = json!({});
    rt.ping = None;
    rt.strategy = None;
    if let Err(e) = result {
        rt.error = format!("Motor düzgün durdurulamadı ve zorla kapatıldı: {e}");
        rt.transition(app,Phase::Error);
        return Err(rt.error.clone());
    }
    rt.error.clear();
    rt.warning = closed.unwrap_or_default();
    rt.transition(app,Phase::Stopped);
    Ok(())
}

/// Caller must hold `Shared::ops`.
async fn save_op(app: &AppHandle, next: Value) -> Action {
    settings::validate_profiles(&next)?;
    let state = app.state::<Shared>();
    let enabled = next["general"]["start_with_windows"] == true;
    let (previous, dir) = {
        let rt = state.runtime.lock().await;
        (rt.prefs["general"]["start_with_windows"] == true, rt.files.dir.clone())
    };
    let task_dir = dir.clone();
    blocking(move || autostart::configure(enabled,&task_dir)).await?;
    let saved = state.runtime.lock().await.files.save(&next);
    if let Err(e) = saved {
        if previous != enabled { blocking(move || autostart::configure(previous,&dir)).await?; }
        return Err(e.to_string());
    }
    let (restart, pipe, effective) = {
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        let restart = rt.child.as_ref().is_some_and(|child| child.requires_restart(&next));
        // An explicit strategy change or disabling auto-fallback drops the runtime-only override.
        let drop_override = rt.prefs["tcp_strategy"] != next["tcp_strategy"] || next["general"]["auto_fallback"] != true;
        if drop_override {
            rt.strategy = None;
            // What the fallback told about the old settings, with or without an override.
            conntest::warn(rt,None);
            rt.monitor = fallback::Monitor::default();
        } else { rt.monitor.again(); }
        rt.prefs = next;
        // The engine may still use a dropped override until it confirms the new configuration below.
        rt.unsettled = rt.child.is_some();
        rt.files.log("INFO","Ayarlar kaydedildi.",&rt.prefs);
        rt.publish(app);
        tray::sync(app,&rt.prefs);
        (restart, rt.child.as_ref().map(Engine::pipe), rt.effective())
    };
    if restart {
        stop_op(app,false).await?;
        // A settings restart is not an app start: never re-run launch_discord_on_start.
        if !state.quitting.load(Ordering::Acquire) { start_op(app,false).await?; }
    } else if let Some(pipe) = pipe {
        if let Err(e) = engine::configure(&pipe,&effective).await {
            let mut rt = state.runtime.lock().await;
            rt.warning = format!("{NOT_APPLIED}: {e}");
            rt.publish(app);
            return Err(rt.warning.clone());
        }
        state.runtime.lock().await.settled(app);
    }
    Ok(())
}

/// Runs a due automatic restart. Only called from the poll loop, so restarts never overlap.
/// Skipped (and retried on the next tick) while a user operation holds `ops`.
async fn auto_restart(app: &AppHandle) {
    let state = app.state::<Shared>();
    let Ok(ops) = state.ops.try_lock() else { return; };
    if state.quitting.load(Ordering::Acquire) { return; }
    {
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        if rt.child.is_some() || rt.phase != Phase::Error || !rt.restart.take_due(Instant::now()) { return; }
        rt.files.log("INFO","Motor otomatik olarak yeniden başlatılıyor.",&rt.prefs);
    }
    let message = recover_op(app).await;
    drop(ops);
    if let Some(message) = message { toast(app,message).await; }
}

/// Local Discord detection when no engine status is available.
async fn detect_local(app: &AppHandle) {
    let state = app.state::<Shared>();
    let (generation, prefs) = {
        let mut rt = state.runtime.lock().await;
        if matches!(rt.phase,Phase::Starting|Phase::Stopping) { return; }
        rt.status = json!({});
        rt.ping = None;
        if rt.prefs["general"]["auto_detect_discord"] != true { rt.publish(app); return; }
        (rt.generation, rt.prefs.clone())
    };
    let found = blocking(move || discord::detect(&prefs)).await;
    let mut rt = state.runtime.lock().await;
    if rt.generation != generation || matches!(rt.phase,Phase::Starting|Phase::Stopping) { return; }
    match found {
        Ok(local) => {
            rt.status["stats"] = json!({"active_discord_processes":local.len()});
            rt.status["processes"] = json!(local);
        }
        Err(e) => rt.warning = format!("Discord durumu okunamadı: {e}"),
    }
    rt.publish(app);
}

/// One status poll. The runtime lock is only held for snapshots and applying results.
async fn poll(app: &AppHandle) {
    let state = app.state::<Shared>();
    let mut lost = None;
    let probe = {
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        if matches!(rt.phase,Phase::Starting|Phase::Stopping) { return; }
        match rt.child.as_ref().map(Engine::exited) {
            Some(Ok(Some(exit))) => {
                rt.child = None;
                rt.bump();
                rt.status = json!({});
                rt.ping = None;
                rt.strategy = None;
                lost = rt.engine_lost(app,&Failure::Exited(exit),true);
                None
            }
            Some(Err(e)) => { rt.error = e; rt.publish(app); return; }
            Some(Ok(None)) if rt.phase == Phase::Running => {
                let measure = rt.ping.is_none() || rt.polls.wrapping_add(1) % 3 == 0;
                let target = if measure { ping::target(&rt.prefs) } else { None };
                rt.child.as_ref().map(|child| (rt.generation, child.pipe(), target))
            }
            _ => None,
        }
    };
    if let Some(message) = lost { toast(app,message).await; }
    if let Some((generation, pipe, target)) = probe {
        let live = pipe.request(json!({"cmd":"get_status"})).await;
        let measured = match target { Some(target) if live.is_ok() => Some(ping::measure(target).await), _ => None };
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        if rt.generation != generation || rt.phase != Phase::Running || rt.child.is_none() { return; }
        rt.restart.observe(live.is_ok());
        match live {
            Ok(live) => {
                rt.error.clear();
                rt.polls = rt.polls.wrapping_add(1);
                if let Some(ms) = measured { rt.ping = ms; }
                rt.status = live;
                if !rt.names_missing && fallback::names_often_missing(&rt.status["stats"]) {
                    rt.names_missing = true;
                    rt.files.log("WARNING",conntest::NAMES_MISSING,&rt.prefs);
                }
                rt.publish(app);
                return;
            }
            Err(e) => {
                let message = format!("Motor durumu alınamadı: {e}");
                if rt.error != message { rt.files.log("WARNING",&message,&rt.prefs); }
                rt.error = message;
            }
        }
    }
    detect_local(app).await;
}

#[tauri::command]
fn get_state(app: AppHandle) -> Value {
    app.state::<Shared>().latest.read().unwrap_or_else(|e|e.into_inner()).clone()
}

#[tauri::command]
fn ui_ready(app: AppHandle) {
    let shared = app.state::<Shared>();
    if shared.loaded.swap(true,Ordering::AcqRel) { return; }
    let minimized = std::env::args_os().any(|arg|arg == "--minimized") &&
        get_state(app.clone())["settings"]["general"]["start_minimized"] == true;
    if !minimized { tray::show(&app); }
}

/// What the main power control asks for: start, stop, or nothing when the state changed under the user.
/// `seen` is the phase shown when it was used, and `seen_pending` whether an automatic restart was announced with it.
fn toggle_target(seen: &Value, seen_pending: bool, phase: Phase, pending: bool, has_engine: bool) -> Option<bool> {
    // The control offered to cancel the restart. If that restart ran in the meantime, its engine is stopped.
    if seen_pending { return Some(false); }
    if *seen == json!(phase) { return Some(!has_engine); }
    // The engine was lost while the user was stopping it: honor the stop, do not restart.
    (*seen == json!(Phase::Running) && pending).then_some(false)
}

async fn lifecycle(app: AppHandle, start: Option<bool>) -> Action {
    let state = app.state::<Shared>();
    let previous = get_state(app.clone());
    if start.is_none() && matches!(previous["engine_state"].as_str(),Some("starting"|"stopping")) { return Ok(()); }
    let _ops = claim(state.inner()).await;
    if state.quitting.load(Ordering::Acquire) { return Ok(()); }
    let start = {
        let mut rt = state.runtime.lock().await;
        let start = start.or_else(|| toggle_target(&previous["engine_state"],previous["restart_pending"] == true,
            rt.phase,rt.restart.pending(),rt.child.is_some()));
        let Some(start) = start else { return Ok(()); };
        // A start the user asked for gets the full automatic restart budget again.
        if start && rt.child.is_none() { rt.restart.reset(); }
        start
    };
    if start { start_op(&app,true).await.map_err(String::from) } else { stop_op(&app,true).await }
}
#[tauri::command]
async fn start_engine(app: AppHandle) -> Action { lifecycle(app,Some(true)).await }
#[tauri::command]
async fn stop_engine(app: AppHandle) -> Action { lifecycle(app,Some(false)).await }
#[tauri::command]
async fn toggle(app: AppHandle) -> Action { lifecycle(app,None).await }

/// Turns protection back on after an update.
async fn resume(app: &AppHandle) {
    let state = app.state::<Shared>();
    let ops = state.ops.lock().await;
    if state.quitting.load(Ordering::Acquire) { return; }
    let message = recover_op(app).await;
    drop(ops);
    if let Some(message) = message { toast(app,message).await; }
}

/// True when an update is available.
#[tauri::command]
async fn check_update(app: AppHandle) -> Result<bool,String> { update::check(&app,true).await }
#[tauri::command]
async fn install_update(app: AppHandle) { update::install(&app).await }

/// Stores the fields in which `settings` differs from `base`, the settings that the window started from.
#[tauri::command]
async fn save_settings(app: AppHandle, base: Value, settings: Value) -> Action {
    let state = app.state::<Shared>();
    let _ops = claim(state.inner()).await;
    if state.quitting.load(Ordering::Acquire) { return Err("Uygulama kapanıyor.".into()); }
    if apps::read(&settings["custom_apps"]).1 != 0 { return Err("Kendi uygulamalarınızın listesi geçersiz olduğu için ayarlar kaydedilmedi.".into()); }
    let stored = state.runtime.lock().await.prefs.clone();
    let next = settings::merge(&stored,&settings::normalize(&base),&settings::normalize(&settings))
        .ok_or("Bu ayarlardan biri bu arada başka bir yerden değişti. Ayarları kapatıp yeniden açın.")?;
    if !apps::approved(&next,&stored,&state.inspected.lock().unwrap_or_else(|e|e.into_inner())) {
        return Err("Listedeki bir uygulama denetlenmediği için ayarlar kaydedilmedi. Uygulamayı kaldırıp yeniden ekleyin.".into());
    }
    save_op(&app,next).await
}

/// Switches one profile from the tray, like a change in the settings.
async fn set_profile(app: &AppHandle, profile: &str, on: bool) -> Action {
    let state = app.state::<Shared>();
    let _ops = claim(state.inner()).await;
    if state.quitting.load(Ordering::Acquire) { return Ok(()); }
    let mut next = state.runtime.lock().await.prefs.clone();
    if next["profiles"][profile] == on { return Ok(()); }
    next["profiles"][profile] = json!(on);
    if settings::validate_profiles(&next).is_err() {
        return Err("En az bir hedef açık kalmalı. Hiçbirini istemiyorsanız korumayı durdurun.".into());
    }
    save_op(app,next).await
}

/// Reads the file at `path` for an approval by the user. Changes no settings.
async fn inspect(app: &AppHandle, path: String) -> Result<Value,String> {
    let dir = engine::directory(&app.state::<Shared>().runtime.lock().await.resources);
    let handle = app.clone();
    let result = blocking(move || apps::inspect(&dir,&path,&handle.state::<Shared>().quitting)).await?;
    if result["app"].is_object() {
        let state = app.state::<Shared>();
        let mut inspected = state.inspected.lock().unwrap_or_else(|e|e.into_inner());
        if !inspected.contains(&result["app"]) { inspected.push(result["app"].clone()); }
    }
    Ok(result)
}
const INSPECTING: &str = "Başka bir uygulama denetleniyor.";

/// Lets the user choose an application and reads its file. `null` when the user cancelled.
#[tauri::command]
async fn choose_app(app: AppHandle, window: tauri::WebviewWindow) -> Result<Value,String> {
    let state = app.state::<Shared>();
    let _inspecting = Flag::take(&state.inspecting).ok_or(INSPECTING)?;
    let owner = window.hwnd().map_err(|e| e.to_string())?.0 as isize;
    match blocking(move || apps::pick(owner)).await? {
        Some(path) if !state.quitting.load(Ordering::Acquire) => inspect(&app,path).await,
        _ => Ok(Value::Null),
    }
}

/// Reads the file of an approved application again, because it changed.
#[tauri::command]
async fn inspect_app(app: AppHandle, path: String) -> Result<Value,String> {
    let state = app.state::<Shared>();
    let _inspecting = Flag::take(&state.inspecting).ok_or(INSPECTING)?;
    let known = state.runtime.lock().await.prefs["custom_apps"].as_array().into_iter().flatten().any(|app| app["path"] == path.as_str());
    if !known { return Err("Bu uygulama listede yok.".into()); }
    inspect(&app,path).await
}
#[tauri::command]
async fn reset_settings(app: AppHandle) -> Action {
    let state = app.state::<Shared>();
    let _ops = claim(state.inner()).await;
    if state.quitting.load(Ordering::Acquire) { return Err("Uygulama kapanıyor.".into()); }
    save_op(&app,settings::defaults()).await
}

/// Tests the connection of the enabled profiles. Changes no settings.
#[tauri::command]
async fn test_connection(app: AppHandle) -> Result<Value,String> {
    let result = conntest::run(&app).await;
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let state = app.state::<Shared>();
    let mut last = state.last_test.lock().unwrap_or_else(|e|e.into_inner());
    match &result {
        Ok(value) => {
            *last = json!({"result":value});
            last["result"]["time"] = json!(time);
        }
        Err(message) => last["error"] = json!({"time":time,"message":message}),
    }
    drop(last);
    result
}
#[tauri::command]
fn cancel_test(app: AppHandle) { app.state::<Shared>().test_cancelled.store(true,Ordering::Release); }

#[tauri::command]
async fn launch_discord(app: AppHandle) -> Action {
    let state = app.state::<Shared>();
    if state.quitting.load(Ordering::Acquire) { return Ok(()); }
    let prefs = state.runtime.lock().await.prefs.clone();
    // Update.exe --processStart also brings an already running Discord to the front,
    // so launch unconditionally instead of silently skipping a stuck instance.
    let _ = prefs;
    blocking(discord::launch).await
}
#[tauri::command]
async fn repair_discord(app: AppHandle) -> Action {
    let state = app.state::<Shared>();
    if state.quitting.load(Ordering::Acquire) { return Ok(()); }
    let prefs = state.runtime.lock().await.prefs.clone();
    blocking(move || discord::repair(&prefs)).await
}
#[tauri::command]
async fn open_logs_folder(app: AppHandle) -> Action {
    let logs = app.state::<Shared>().runtime.lock().await.files.logs.clone();
    app.opener().open_path(logs.to_string_lossy(),None::<&str>).map_err(|e|e.to_string())
}
/// Writes a redacted error report to the Desktop.
#[tauri::command]
async fn create_report(app: AppHandle) -> Result<Value,String> { report::create(&app).await }
#[tauri::command]
async fn open_report_folder(app: AppHandle) -> Action { report::reveal(&app).await }
#[tauri::command]
fn open_github(app: AppHandle) -> Action {
    app.opener().open_url("https://github.com/SametDrs/sbypass",None::<&str>).map_err(|e|e.to_string())
}

fn begin_quit(app: &AppHandle) {
    if app.state::<Shared>().quitting.swap(true,Ordering::AcqRel) { return; }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<Shared>();
        let ops = claim(state.inner()).await;
        if stop_op(&app,true).await.is_err() {
            state.quitting.store(false,Ordering::Release);
            drop(ops);
            tray::show(&app);
            return;
        }
        state.finished.store(true,Ordering::Release);
        drop(ops);
        app.exit(0);
    });
}
#[tauri::command]
fn quit_app(app: AppHandle) { begin_quit(&app); }

/// WebView2 lets variables such as `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` open a debugging port or replace the browser.
/// Programs without administrator rights can set them for the user, so they must not reach this elevated process.
fn webview_variable(name: &std::ffi::OsStr) -> bool {
    name.to_string_lossy().to_ascii_uppercase().starts_with("WEBVIEW2_")
}

pub fn run() {
    for (name, _) in std::env::vars_os().filter(|(name,_)| webview_variable(name)) {
        // SAFETY: nothing has started another thread yet.
        unsafe { std::env::remove_var(name); }
    }
    let application = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app,_,_|tray::show(app)))
        .plugin(tauri_plugin_opener::init())
        // Used from Rust only: no capability grants its commands to the webview.
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let mut files = settings::Files::new()?;
            let (prefs,warning) = files.load();
            let connect = prefs["general"]["auto_connect_on_start"] == true;
            files.log("INFO","sbypass başlatıldı.",&prefs);
            // Starting protection clears it from the window.
            if !warning.is_empty() { files.log("WARNING",&warning,&prefs); }
            let update_failed = update::relaunched_after_failure();
            let before_update = update::take_marker(&mut files,&prefs,&app.package_info().version.to_string(),update_failed);
            let updates = update::Updates::load(&files,update_failed);
            let initial = prefs.clone();
            let runtime = Runtime { files,resources:app.path().resource_dir()?,prefs,phase:Phase::Stopped,child:None,
                status:json!({}),error:String::new(),warning,ping:None,polls:0,revision:0,generation:0,
                monitor:fallback::Monitor::default(),strategy:None,unsettled:false,names_missing:false,restart:Restart::default(),updates };
            app.manage(Shared {latest:RwLock::new(runtime.snapshot()),runtime:Mutex::new(runtime),ops:Mutex::new(()),
                wanted:0.into(),testing:false.into(),test_cancelled:false.into(),
                last_test:Default::default(),inspecting:false.into(),inspected:Default::default(),reporting:false.into(),last_report:Default::default(),
                loaded:false.into(),hide_notified:false.into(),quitting:false.into(),finished:false.into()});
            tray::install(app.handle(),&initial)?;
            let app = app.handle().clone();
            tauri::async_runtime::spawn(update::watch(app.clone()));
            tauri::async_runtime::spawn(conntest::watch(app.clone()));
            tauri::async_runtime::spawn(async move {
                match before_update {
                    Some(true) => resume(&app).await,
                    // An update is not an app start: protection the user turned off stays off.
                    Some(false) => {}
                    None => if connect { let _ = start_engine(app.clone()).await; },
                }
                let mut timer = tokio::time::interval(Duration::from_secs(1));
                timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    timer.tick().await;
                    let state = app.state::<Shared>();
                    if state.finished.load(Ordering::Acquire) { break; }
                    if state.quitting.load(Ordering::Acquire) { continue; }
                    auto_restart(&app).await;
                    poll(&app).await;
                }
            });
            Ok(())
        })
        .on_window_event(|window,event| {
            if let tauri::WindowEvent::CloseRequested {api,..} = event {
                api.prevent_close();
                let app = window.app_handle();
                if get_state(app.clone())["settings"]["general"]["minimize_to_tray"] == true {
                    if window.hide().is_ok() && !app.state::<Shared>().hide_notified.swap(true, Ordering::AcqRel) {
                        let _ = tray::notify("sbypass sistem tepsisinde çalışmaya devam ediyor.");
                    }
                } else { begin_quit(app); }
            }
        })
        .invoke_handler(tauri::generate_handler![get_state,ui_ready,start_engine,stop_engine,toggle,save_settings,
            reset_settings,test_connection,cancel_test,launch_discord,repair_discord,open_logs_folder,create_report,open_report_folder,open_github,
            check_update,install_update,choose_app,inspect_app,quit_app])
        .build(tauri::generate_context!());
    match application {
        Ok(app) => app.run(|app,event| {
            if let tauri::RunEvent::ExitRequested {api,..} = event {
                if !app.state::<Shared>().finished.load(Ordering::Acquire) {
                    api.prevent_exit();
                    begin_quit(app);
                }
            }
        }),
        Err(e) => eprintln!("sbypass başlatılamadı: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_flag_stays_with_its_holder() {
        let flag = AtomicBool::new(false);
        let first = Flag::take(&flag);
        assert!(first.is_some());
        assert!(Flag::take(&flag).is_none());
        assert!(Flag::take(&flag).is_none(),"the refused attempt released the flag");
        drop(first);
        assert!(Flag::take(&flag).is_some());
    }

    #[test]
    fn variables_of_webview2_are_recognized() {
        for name in ["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS","webview2_browser_executable_folder","WEBVIEW2_USER_DATA_FOLDER"] { assert!(webview_variable(name.as_ref())); }
        for name in ["PATH","MY_WEBVIEW2_X","WEBVIEW"] { assert!(!webview_variable(name.as_ref())); }
    }

    #[test]
    fn a_confirmed_configuration_ends_only_its_own_warning() {
        let mut warning = format!("{NOT_APPLIED}: Motor yanıtı zaman aşımına uğradı.");
        assert!(clear_not_applied(&mut warning));
        assert!(warning.is_empty());
        for other in ["","Discord durumu okunamadı: x"] {
            let mut warning = other.to_owned();
            assert!(!clear_not_applied(&mut warning));
            assert_eq!(warning,other);
        }
    }

    #[test]
    fn power_control_cancels_an_announced_restart() {
        let error = json!(Phase::Error);
        assert_eq!(toggle_target(&error,true,Phase::Error,true,false),Some(false));
        // The restart ran, or was given up, before the click was handled.
        assert_eq!(toggle_target(&error,true,Phase::Running,false,true),Some(false));
        assert_eq!(toggle_target(&error,true,Phase::Error,false,false),Some(false));
        // Without an announced restart the same control retries.
        assert_eq!(toggle_target(&error,false,Phase::Error,false,false),Some(true));
    }

    #[test]
    fn power_control_toggles_the_state_the_user_saw() {
        let (running, stopped) = (json!(Phase::Running), json!(Phase::Stopped));
        assert_eq!(toggle_target(&running,false,Phase::Running,false,true),Some(false));
        assert_eq!(toggle_target(&stopped,false,Phase::Stopped,false,false),Some(true));
        assert_eq!(toggle_target(&running,false,Phase::Error,true,false),Some(false));
        assert_eq!(toggle_target(&running,false,Phase::Stopped,false,false),None);
        assert_eq!(toggle_target(&stopped,false,Phase::Running,false,true),None);
    }
}
