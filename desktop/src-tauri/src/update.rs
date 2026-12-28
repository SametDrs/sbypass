//! Signed application updates, installed only after the user asks for it.
//!
//! The order in [`run`] is what keeps protection safe: download and verify the signature, store the installer in
//! the admin-only data folder, then take `Shared::ops`, stop the engine and hand over to the installer.
//! Everything that can fail because of the network, the package or the disk fails before protection is touched.

use crate::{autostart, blocking, recover_op, settings, settings::Files, stop_op, toast, Phase, Runtime, Shared};
use serde::Serialize;
use serde_json::{json, Value};
use std::{io, path::Path, process::{Child,Command,Stdio}, sync::{Arc, atomic::{AtomicBool,AtomicU8,Ordering}}, time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
use tauri::{AppHandle, Manager};
use tauri_plugin_updater::{Error, Update, UpdaterExt};

/// Passed by the installer when it relaunches the app after a failed update (see `nsis/installer.nsi`).
const FAILED_ARG: &str = "--update-failed";
/// One-shot request to turn protection back on after an update. Lives in the admin-only data folder.
const MARKER: &str = "update-resume.json";
/// Last version announced with a toast.
const NOTIFIED: &str = "update-notified.json";
const MARKER_MAX_AGE: u64 = 30 * 60;

const FIRST_CHECK: Duration = Duration::from_secs(20);
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// After a failed background check, for example while Windows is still connecting to the network.
const RETRY_INTERVAL: Duration = Duration::from_secs(3600);
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// The longest silence allowed while downloading. The whole download has no limit of its own.
const STALL_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone,Copy,Default,PartialEq,Eq,Serialize)]
#[serde(rename_all="lowercase")]
enum Stage { #[default] Idle, Checking, Downloading, Installing }

/// Update state, guarded by the runtime lock. `stage` admits one check or installation at a time.
#[derive(Default)]
pub struct Updates {
    stage: Stage,
    found: Option<Update>,
    error: String,
    notified: Option<String>,
    percent: Arc<AtomicU8>,
}

impl Updates {
    pub fn load(files: &Files, failed: bool) -> Self {
        Self {
            notified: files.read_state(NOTIFIED).ok().and_then(|value| value["version"].as_str().map(str::to_owned)),
            error: if failed { "Kurulum tamamlanamadı.".into() } else { String::new() },
            ..Self::default()
        }
    }

    pub fn view(&self) -> Value {
        json!({"stage":self.stage, "version":self.found.as_ref().map(|update| &update.version),
            "percent":self.percent.load(Ordering::Relaxed), "error":self.error})
    }
}

/// True the first time `version` is announced.
fn first_notice(notified: &mut Option<String>, version: &str) -> bool {
    if notified.as_deref() == Some(version) { return false; }
    *notified = Some(version.to_owned());
    true
}

fn percent(received: u64, total: Option<u64>) -> u8 {
    match total {
        Some(total) if total > 0 => (received.saturating_mul(100) / total).min(100) as u8,
        _ => 0,
    }
}

/// `on`: protection was on, or about to be restarted, when the installer took over.
fn marker(from: &str, on: bool, now: u64) -> Value { json!({"from":from, "on":on, "created":now}) }

/// Markers of earlier versions have no "on" and were only written while protection was on.
fn was_on(marker: &Value) -> bool { marker["on"].as_bool().unwrap_or(true) }

/// A marker counts only while it is fresh, and only when the version changed or the installer itself reported failure.
/// The error is the reason for ignoring it.
fn accept(marker: &Value, current: &str, now: u64, failed: bool) -> Result<(),&'static str> {
    let (Some(from),Some(created)) = (marker["from"].as_str(),marker["created"].as_u64()) else { return Err("işaret okunamadı"); };
    if created.abs_diff(now) > MARKER_MAX_AGE { return Err("işaret eski"); }
    if from == current && !failed { return Err("sürüm değişmedi"); }
    Ok(())
}

/// Whether protection must be on after this launch. The error means an ordinary launch, with the reason when protection
/// was on before and the user must hear that it did not come back.
fn decide(marker: &Value, current: &str, now: u64, failed: bool) -> Result<bool,Option<&'static str>> {
    let on = was_on(marker);
    accept(marker,current,now,failed).map(|()| on).map_err(|reason| on.then_some(reason))
}

/// Set at startup when protection was on before an update but is not turned back on. Reported once by [`watch`].
static NOT_RESUMED: AtomicBool = AtomicBool::new(false);

fn epoch() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() }

pub fn relaunched_after_failure() -> bool { std::env::args_os().any(|arg| arg == FAILED_ARG) }

/// Consumes the resume marker. After an update, tells whether protection was on before it and must be again.
/// `None` when this launch is an ordinary one.
pub fn take_marker(files: &mut Files, prefs: &Value, current: &str, failed: bool) -> Option<bool> {
    let marker = match files.read_state(MARKER) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        marker => marker.unwrap_or_default(),
    };
    // Removed before it is acted on: a marker that cannot be removed would resume on every launch.
    if let Err(e) = files.remove_state(MARKER) {
        files.log("WARNING",&format!("Güncelleme işareti silinemedi: {e}"),prefs);
        if was_on(&marker) { discarded(files,prefs,"işaret silinemedi"); }
        return None;
    }
    match decide(&marker,current,epoch(),failed) {
        Ok(on) => Some(on),
        Err(reason) => {
            if let Some(reason) = reason { discarded(files,prefs,reason); }
            None
        }
    }
}

/// Reports a marker that asked for protection but is not followed.
fn discarded(files: &mut Files, prefs: &Value, reason: &str) {
    files.log("WARNING",&format!("Güncellemeden önce açık olan koruma geri açılmadı: {reason}."),prefs);
    // With this setting on, the launch itself starts protection and reports any failure.
    NOT_RESUMED.store(prefs["general"]["auto_connect_on_start"] != true,Ordering::Release);
}

/// Tells the user that protection stayed off after an update, unless it was started in the meantime.
async fn warn_not_resumed(app: &AppHandle) {
    if !NOT_RESUMED.swap(false,Ordering::AcqRel) { return; }
    {
        let mut rt = app.state::<Shared>().inner().runtime.lock().await;
        if rt.phase != Phase::Stopped { return; }
        // Keeps a warning from loading the settings.
        let earlier = std::mem::take(&mut rt.warning);
        rt.warning = format!("Koruma güncellemeden sonra yeniden açılmadı. Güç düğmesinden başlatın. {earlier}").trim_end().to_owned();
        rt.publish(app);
    }
    toast(app,"Koruma güncellemeden sonra yeniden açılmadı. Başlatmak için sbypass penceresini açın.").await;
}

fn describe(error: &Error) -> String {
    match error {
        Error::Minisign(_) | Error::Base64(_) | Error::SignatureUtf8(_) | Error::SignedVersionMismatch {..} | Error::MissingSignedVersion =>
            "Paketin imzası doğrulanamadı, güncelleme kurulmadı.".into(),
        Error::Reqwest(_) | Error::Network(_) => "Güncelleme sunucusuna ulaşılamadı. İnternet bağlantınızı denetleyin.".into(),
        Error::ReleaseNotFound => "Güncelleme bilgisi alınamadı. Daha sonra yeniden deneyin.".into(),
        other => format!("Güncelleme hatası: {other}"),
    }
}

async fn lookup(app: &AppHandle) -> Result<Option<Update>,Error> {
    app.updater_builder().timeout(CHECK_TIMEOUT)
        .configure_client(|client| client.connect_timeout(CONNECT_TIMEOUT).read_timeout(STALL_TIMEOUT))
        .build()?.check().await
}

/// Looks for an update; true when one exists. A failure is logged and returned, never shown from here.
pub async fn check(app: &AppHandle, manual: bool) -> Result<bool,String> {
    let state = app.state::<Shared>();
    {
        let mut rt = state.runtime.lock().await;
        if state.quitting.load(Ordering::Acquire) { return Err("Uygulama kapanıyor.".into()); }
        if rt.updates.stage != Stage::Idle { return Err("Bir güncelleme işlemi zaten sürüyor.".into()); }
        rt.updates.stage = Stage::Checking;
        if manual { rt.updates.error.clear(); }
        rt.publish(app);
    }
    let result = lookup(app).await;
    let mut announce = None;
    let outcome = {
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        rt.updates.stage = Stage::Idle;
        let outcome = match result {
            Ok(found) => {
                if let Some(version) = found.as_ref().map(|update| update.version.as_str()) {
                    if first_notice(&mut rt.updates.notified,version) {
                        rt.files.log("INFO",&format!("Yeni sürüm bulundu: {version}"),&rt.prefs);
                        if let Err(e) = rt.files.write_state(NOTIFIED,&json!({"version":version})) {
                            rt.files.log("WARNING",&format!("Güncelleme bildirimi kaydedilemedi: {e}"),&rt.prefs);
                        }
                        announce = Some(format!("Yeni sürüm hazır: {version}. Kurmak için sbypass penceresini açın."));
                    }
                }
                rt.updates.found = found;
                Ok(rt.updates.found.is_some())
            }
            // An update found earlier stays available.
            Err(e) => {
                rt.files.log("WARNING",&format!("Güncelleme denetimi başarısız: {e}"),&rt.prefs);
                Err(describe(&e))
            }
        };
        rt.publish(app);
        outcome
    };
    if let Some(message) = announce { toast(app,message).await; }
    outcome
}

/// Background checks. Failures are only logged.
pub async fn watch(app: AppHandle) {
    warn_not_resumed(&app).await;
    let state = app.state::<Shared>();
    let mut next = Instant::now();
    loop {
        tokio::time::sleep(FIRST_CHECK).await;
        if state.finished.load(Ordering::Acquire) { return; }
        {
            let rt = state.runtime.lock().await;
            // Installers are only stored outside `Idle`, so an idle stage under this lock means none is in use here.
            if rt.updates.stage == Stage::Idle { let _ = settings::clear_installers(&rt.files.dir); }
            if rt.prefs["general"]["auto_update_check"] != true || Instant::now() < next { continue; }
        }
        next = Instant::now() + if check(&app,false).await.is_ok() { CHECK_INTERVAL } else { RETRY_INTERVAL };
    }
}

/// Downloads and installs the update the user confirmed. Failures are shown through the update state.
pub async fn install(app: &AppHandle) {
    let state = app.state::<Shared>();
    let update = {
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        // A second click finds the stage already taken.
        if state.quitting.load(Ordering::Acquire) || rt.updates.stage != Stage::Idle { return; }
        let Some(update) = rt.updates.found.clone() else { return; };
        rt.updates.stage = Stage::Downloading;
        rt.updates.error.clear();
        rt.updates.percent.store(0,Ordering::Relaxed);
        rt.files.log("INFO",&format!("Güncelleme indiriliyor: {}",update.version),&rt.prefs);
        rt.publish(app);
        update
    };
    if let Err(message) = run(app,&update).await {
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        rt.updates.stage = Stage::Idle;
        rt.files.log("ERROR",&format!("Güncelleme kurulamadı: {message}"),&rt.prefs);
        rt.updates.error = message;
        rt.publish(app);
    }
}

async fn run(app: &AppHandle, update: &Update) -> Result<(),String> {
    let state = app.state::<Shared>();
    let (dir, shown) = {
        let rt = state.runtime.lock().await;
        (rt.files.dir.clone(), rt.updates.percent.clone())
    };
    let mut received = 0u64;
    // `download` returns the bytes only after their signature and signed version were verified.
    // The status poll publishes the progress once per second.
    let downloaded = update.download(move |chunk,total| {
        received = received.saturating_add(chunk as u64);
        shown.store(percent(received,total),Ordering::Relaxed);
    },||{}).await;
    let bytes = match downloaded {
        Ok(bytes) => bytes,
        Err(e) => {
            let mut guard = state.runtime.lock().await;
            let rt = &mut *guard;
            rt.files.log("WARNING",&format!("Güncelleme paketi alınamadı: {e}"),&rt.prefs);
            return Err(describe(&e));
        }
    };
    let version = update.version.clone();
    let installer = blocking(move || settings::store_installer(&dir,&version,&bytes)
        .map_err(|e| format!("Kurulum dosyası kaydedilemedi: {e}"))).await?;

    // Held until the app exits or protection is back, so no start, stop, save or quit can run in between.
    let _ops = state.ops.lock().await;
    if state.quitting.load(Ordering::Acquire) { return Err("Uygulama kapanıyor.".into()); }
    let protected = {
        let mut guard = state.runtime.lock().await;
        let rt: &mut Runtime = &mut guard;
        // A crashed engine waiting for its automatic restart is protection the user still wants.
        let protected = rt.child.is_some() || rt.restart.pending();
        // Also written while protection is off: the relaunched app must not turn it on because of `auto_connect_on_start`.
        rt.files.write_state(MARKER,&marker(&app.package_info().version.to_string(),protected,epoch()))
            .map_err(|e| format!("Koruma durumu kaydedilemedi: {e}"))?;
        rt.updates.stage = Stage::Installing;
        rt.publish(app);
        protected
    };
    let launched = async {
        // Also cancels a pending automatic restart. Like a settings restart, this leaves Discord alone.
        stop_op(app,false).await?;
        if state.quitting.load(Ordering::Acquire) { return Err("Uygulama kapanıyor.".to_owned()); }
        let child = blocking(move || launch(&installer).map_err(|e| format!("Kurulum başlatılamadı: {e}"))).await?;
        installer_ended(&state,child).await
    }.await;
    if let Err(message) = launched {
        {
            let mut guard = state.runtime.lock().await;
            let rt = &mut *guard;
            // Left behind, it would decide about protection at the next launch.
            if let Err(e) = rt.files.remove_state(MARKER) {
                rt.files.log("WARNING",&format!("Güncelleme işareti silinemedi: {e}"),&rt.prefs);
            }
        }
        if protected && let Some(notice) = recover_op(app).await { toast(app,notice).await; }
        return Err(message);
    }
    // Only reached when the user quit meanwhile: normally the installer has ended this process by now.
    // Set before `ops` is released: operations that were waiting for it must not start anything now.
    state.quitting.store(true,Ordering::Release);
    state.finished.store(true,Ordering::Release);
    app.exit(0);
    Ok(())
}

/// Waits next to the running installer, which ends this process before it replaces any file (`nsis/hooks.nsh`).
/// Still being here when it exits means it changed nothing, so that is always a failure.
/// Returns `Ok` when the user quits meanwhile; the installer carries on without this process.
async fn installer_ended(state: &Shared, mut installer: Child) -> Result<(),String> {
    loop {
        match installer.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => return Err(format!("Kurulum tamamlanmadan kapandı ({status}).")),
            Err(e) => return Err(format!("Kurulum izlenemedi: {e}")),
        }
        if state.quitting.load(Ordering::Acquire) { return Ok(()); }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Starts the verified installer with the arguments `Update::install` uses for NSIS in passive mode.
///
/// `Update::install` itself is not used: it runs elevated code from the user-writable temp folder, and it tears
/// down the tray before it knows whether the installer started, which would leave nothing to return to.
fn launch(installer: &Path) -> io::Result<Child> {
    Command::new(installer).args(["/P","/UPDATE","/R"]).current_dir(autostart::system_dir()?)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn marker_resumes_only_after_a_version_change() {
        let marker = marker("0.2.0",true,NOW);
        assert_eq!(accept(&marker,"0.3.0",NOW + 20,false),Ok(()));
        assert_eq!(accept(&marker,"0.2.0",NOW + 20,false),Err("sürüm değişmedi"));
    }

    #[test]
    fn marker_resumes_the_old_version_when_the_installer_reported_failure() {
        let marker = marker("0.2.0",true,NOW);
        assert_eq!(accept(&marker,"0.2.0",NOW + 20,true),Ok(()));
        assert_eq!(accept(&marker,"0.2.0",NOW + MARKER_MAX_AGE + 1,true),Err("işaret eski"));
    }

    #[test]
    fn stale_or_malformed_markers_are_ignored() {
        let fresh = marker("0.2.0",true,NOW);
        assert_eq!(accept(&fresh,"0.3.0",NOW + MARKER_MAX_AGE,false),Ok(()));
        assert_eq!(accept(&fresh,"0.3.0",NOW + MARKER_MAX_AGE + 1,false),Err("işaret eski"));
        assert_eq!(accept(&fresh,"0.3.0",NOW - MARKER_MAX_AGE - 1,false),Err("işaret eski"));
        for broken in [Value::Null,json!([]),json!({"from":"0.2.0"}),json!({"created":NOW}),json!({"from":2,"created":"x"})] {
            assert_eq!(accept(&broken,"0.3.0",NOW,true),Err("işaret okunamadı"));
        }
    }

    #[test]
    fn marker_tells_whether_protection_was_on() {
        assert!(was_on(&marker("0.2.0",true,NOW)));
        assert!(!was_on(&marker("0.2.0",false,NOW)));
        assert_eq!(accept(&marker("0.2.0",false,NOW),"0.3.0",NOW,false),Ok(()));
        // Written by 0.2.0 before "on" existed, or unreadable.
        for unknown in [json!({"from":"0.2.0","created":NOW}),json!({"on":"false"}),Value::Null] { assert!(was_on(&unknown)); }
    }

    #[test]
    fn the_marker_decides_about_protection_only_after_an_update() {
        let (on, off) = (marker("0.2.0",true,NOW),marker("0.2.0",false,NOW));
        assert_eq!(decide(&on,"0.3.0",NOW,false),Ok(true));
        assert_eq!(decide(&off,"0.3.0",NOW,false),Ok(false));
        assert_eq!(decide(&off,"0.2.0",NOW,true),Ok(false));
        assert_eq!(decide(&on,"0.2.0",NOW,false),Err(Some("sürüm değişmedi")));
        assert_eq!(decide(&Value::Null,"0.3.0",NOW,false),Err(Some("işaret okunamadı")));
        // Protection was off, so there is nothing to report.
        assert_eq!(decide(&off,"0.2.0",NOW,false),Err(None));
        assert_eq!(decide(&off,"0.3.0",NOW + MARKER_MAX_AGE + 1,false),Err(None));
    }

    #[test]
    fn each_version_is_announced_once() {
        let mut notified = None;
        assert!(first_notice(&mut notified,"0.3.0"));
        assert!(!first_notice(&mut notified,"0.3.0"));
        assert!(first_notice(&mut notified,"0.4.0"));
        // The state restored from disk on the next launch.
        assert!(!first_notice(&mut Some("0.4.0".into()),"0.4.0"));
    }

    #[test]
    fn progress_stays_within_bounds() {
        assert_eq!(percent(0,Some(200)),0);
        assert_eq!(percent(50,Some(200)),25);
        assert_eq!(percent(300,Some(200)),100);
        assert_eq!(percent(50,None),0);
        assert_eq!(percent(50,Some(0)),0);
    }

    #[test]
    fn signature_failures_are_reported_as_such() {
        let mismatch = Error::SignedVersionMismatch { signed:"0.1.0".into(), announced:"0.3.0".into() };
        for error in [mismatch,Error::MissingSignedVersion,Error::SignatureUtf8("x".into())] {
            assert!(describe(&error).contains("imzası doğrulanamadı"));
        }
        assert!(!describe(&Error::ReleaseNotFound).contains("imza"));
    }
}
