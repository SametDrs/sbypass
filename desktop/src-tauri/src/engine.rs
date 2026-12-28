use crate::{apps, autostart, child::Child, ipc::Pipe, sdpi_check::sdpi_engine_running, settings::enabled_profiles};
use serde_json::{json, Value};
use std::{fmt, path::{Path,PathBuf}, process::Command, sync::Arc, time::Duration};
use tokio::time::{sleep, timeout_at, Instant};

/// What the engine protects. It cannot change this while it runs.
fn target_args(settings: &Value) -> Vec<String> {
    let mut args = vec!["--profiles".into(), enabled_profiles(settings).join(",")];
    args.extend(apps::engine_args(settings));
    args
}

/// The folder of the engine files.
pub fn directory(resources: &Path) -> PathBuf {
    let dir = resources.join("engine");
    if cfg!(debug_assertions) && !dir.join("sbypass-engine.exe").is_file() {
        return Path::new(env!("CARGO_MANIFEST_DIR")).join("../../engine");
    }
    dir
}

pub fn engine_args(settings: &Value, pipe: &str, gui_pid: u32, log: &Path, sid: Option<&str>) -> Vec<String> {
    let mode = settings["engine"]["mode"].as_str().unwrap_or("active");
    let mode_flag = match mode {
        "observe_divert" => "--observe-divert",
        "observe_sniff" => "--observe-sniff",
        _ => "--active",
    };
    let mut args = vec![
        mode_flag.into(), "--ipc".into(), "--quiet".into(),
        "--pipe-name".into(), pipe.into(), "--gui-pid".into(), gui_pid.to_string(),
        "--log-file".into(), log.to_string_lossy().into_owned(),
    ];
    args.extend(target_args(settings));
    if let Some(sid) = sid { args.extend(["--client-sid".to_owned(), sid.to_owned()]); }
    if settings["engine"]["ipv6"] == false { args.push("--no-ipv6".into()); }
    if settings["engine"]["dns_fix"] == false { args.push("--no-dns-fix".into()); }
    if settings["engine"]["dns_learning"] == true { args.push("--dns-learning".into()); }
    if settings["general"]["on_stop_discord_action"] == "reset_connections" {
        args.push("--reset-discord-on-stop".into());
    }
    if mode == "active" {
        args.extend([
            "--split-mode", settings["tcp_strategy"]["split_mode"].as_str().unwrap_or("record_and_sni"),
            if settings["tcp_strategy"]["reverse_order"] == true { "--reverse-frag" } else { "--no-reverse-frag" },
            "--fake", settings["engine"]["fake_mode"].as_str().unwrap_or("off"),
            "--discord-quic", settings["quic_strategy"]["mode"].as_str().unwrap_or("observe"),
        ].map(str::to_owned));
    }
    args
}

pub fn engine_exit_message(code: i32, sdpi_running: bool) -> String {
    match code {
        3 if sdpi_running => "SDPI çalışıyor. sbypass'ı başlatmadan önce SDPI'yi kapatın.".into(),
        3 => "Bu bilgisayarda başka bir sbypass motoru çalışıyor.".into(),
        _ => format!("Motor kapandı ({code})."),
    }
}

/// The engine could not claim its single-instance mutex.
const EXIT_MUTEX_HELD: i32 = 3;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Exit { code: i32, sdpi_running: bool }

impl Exit {
    /// The exit the engine would report while SDPI holds its mutex.
    pub const SDPI_RUNNING: Self = Self { code: EXIT_MUTEX_HELD, sdpi_running: true };
}

/// Why an engine did not start or did not keep running.
#[derive(Debug)]
pub enum Failure { Exited(Exit), Other(String) }

impl Failure {
    /// Another engine owns the machine; retrying cannot help and must be left to the user.
    pub fn mutex_held(&self) -> bool { matches!(self,Self::Exited(exit) if exit.code == EXIT_MUTEX_HELD) }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exited(exit) => f.write_str(&engine_exit_message(exit.code,exit.sdpi_running)),
            Self::Other(message) => f.write_str(message),
        }
    }
}

impl From<String> for Failure { fn from(message: String) -> Self { Self::Other(message) } }
impl From<Failure> for String { fn from(failure: Failure) -> Self { failure.to_string() } }

pub struct Engine {
    child: Child,
    pipe: Arc<Pipe>,
    launch_config: Value,
    launch_targets: Vec<String>,
}

impl Engine {
    pub fn spawn(resources: &Path, log_file: &Path, settings: &Value) -> Result<Self,String> {
        let dir = directory(resources);
        for file in ["sbypass-engine.exe","WinDivert.dll","WinDivert64.sys"] {
            if !dir.join(file).is_file() { return Err(format!("Motor dosyası bulunamadı: {file}")); }
        }
        let mut cmd = Command::new(dir.join("sbypass-engine.exe"));
        let pid = std::process::id();
        cmd.args(engine_args(settings, &format!("sbypass.Engine.{pid}"), pid, log_file, autostart::current_sid().as_deref()));
        let child = Child::spawn(&cmd,&dir).map_err(|e| format!("Motor başlatılamadı: {e}"))?;
        Ok(Self {
            pipe: Arc::new(Pipe::new(child.pid)),
            child,
            launch_config: settings["engine"].clone(),
            launch_targets: target_args(settings),
        })
    }

    pub fn requires_restart(&self, settings: &Value) -> bool {
        self.launch_targets != target_args(settings) ||
            ["ipv6", "dns_fix", "dns_learning", "mode", "fake_mode"].iter().any(|key| self.launch_config[key] != settings["engine"][key])
    }

    pub fn exited(&self) -> Result<Option<Exit>, String> {
        let exit = self.child.exit_code().map_err(|e| e.to_string())?;
        Ok(exit.map(|code| {
            let code = code as i32;
            Exit { code, sdpi_running: code == EXIT_MUTEX_HELD && sdpi_engine_running() }
        }))
    }

    pub async fn ready(&self) -> Result<(),Failure> {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut last = String::new();
        while Instant::now() < deadline {
            if let Some(exit) = self.exited()? { return Err(Failure::Exited(exit)); }
            match timeout_at(deadline,self.pipe.request(json!({"cmd":"ping"}))).await {
                Ok(Ok(reply)) if reply["running"] == true => return Ok(()),
                Ok(Err(e)) => last = e,
                Err(_) => break,
                _ => {}
            }
            tokio::time::sleep_until(deadline.min(Instant::now() + Duration::from_millis(100))).await;
        }
        Err(Failure::Other(format!("Motor sekiz saniye içinde hazır olmadı. {last}")))
    }

    pub fn pipe(&self) -> Arc<Pipe> { self.pipe.clone() }

    pub async fn configure(&self, settings: &Value) -> Result<(),String> { configure(&self.pipe,settings).await }

    /// Consumes the engine: on every exit path the job handle is closed, which kills the process.
    pub async fn stop(self, reset: bool) -> Result<(),String> {
        if self.exited()?.is_some() { return Ok(()); }
        let _ = self.pipe.request(json!({"cmd":"shutdown","reset_discord_connections":reset})).await;
        let deadline = Instant::now() + Duration::from_millis(3500);
        while Instant::now() < deadline {
            if self.exited()?.is_some() { return Ok(()); }
            sleep(Duration::from_millis(50)).await;
        }
        let Engine { child, .. } = self;
        tauri::async_runtime::spawn_blocking(move || child.kill()).await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())
    }
}

pub async fn configure(pipe: &Pipe, settings: &Value) -> Result<(),String> { pipe.request(config_request(settings)).await.map(|_|()) }

/// The request that applies everything the engine can change while it runs.
pub fn config_request(settings: &Value) -> Value {
    json!({"cmd":"update_config","tcp_enabled":settings["tcp_strategy"]["enabled"],
        "split_mode":settings["tcp_strategy"]["split_mode"],"reverse_order":settings["tcp_strategy"]["reverse_order"],
        "quic_strategy":settings["quic_strategy"]["mode"],
        "reset_discord_on_stop":settings["general"]["on_stop_discord_action"]=="reset_connections"})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::defaults;

    #[test]
    fn default_args_include_ordered_profiles_and_pipe() {
        let args = engine_args(&defaults(), "sbypass.Engine.42", 42, Path::new("engine.log"), None);
        assert!(args.windows(2).any(|pair| pair == ["--profiles", "discord,roblox,browsers"]));
        assert!(args.windows(2).any(|pair| pair == ["--pipe-name", "sbypass.Engine.42"]));
    }

    #[test]
    fn discord_only_args_preserve_reset_on_stop() {
        let mut settings = defaults();
        settings["profiles"] = json!({"discord":true, "roblox":false, "browsers":false});
        let args = engine_args(&settings, "sbypass.Engine.42", 42, Path::new("engine.log"), None);
        assert!(args.windows(2).any(|pair| pair == ["--profiles", "discord"]));
        assert!(args.iter().any(|arg| arg == "--reset-discord-on-stop"));
    }

    #[test]
    fn own_applications_are_arguments_of_their_own() {
        let mut settings = defaults();
        settings["profiles"] = json!({"discord":false, "roblox":false, "browsers":false, "custom":true});
        settings["custom_apps"] = json!([{"path":r"C:\a.exe","signer":"A","sha256":null,"enabled":true}]);
        assert_eq!(target_args(&settings), ["--profiles","","--custom-signed",r"C:\a.exe","A"]);
        let args = engine_args(&settings, "sbypass.Engine.42", 42, Path::new("engine.log"), None);
        assert!(args.windows(3).any(|part| part == ["--custom-signed",r"C:\a.exe","A"]));
        // Without an enabled application the switch changes nothing for the engine.
        settings["custom_apps"][0]["enabled"] = json!(false);
        let off = target_args(&settings);
        settings["profiles"]["custom"] = json!(false);
        assert_eq!(target_args(&settings), off);
    }

    #[test]
    fn dns_learning_is_only_mentioned_when_it_is_on() {
        let args = |on: bool| {
            let mut settings = defaults();
            settings["engine"]["dns_learning"] = json!(on);
            engine_args(&settings, "sbypass.Engine.42", 42, Path::new("engine.log"), None).iter().any(|arg| arg == "--dns-learning")
        };
        assert!(args(true) && !args(false));
    }

    #[test]
    fn mutex_error_identifies_the_running_engine() {
        assert_eq!(engine_exit_message(3, true), "SDPI çalışıyor. sbypass'ı başlatmadan önce SDPI'yi kapatın.");
        assert!(engine_exit_message(3, false).contains("başka bir sbypass motoru"));
        assert_eq!(engine_exit_message(1, true), "Motor kapandı (1).");
    }

    #[test]
    fn only_exit_code_three_means_the_mutex_is_held() {
        assert!(Failure::Exited(Exit::SDPI_RUNNING).mutex_held());
        assert!(Failure::Exited(Exit { code: 3, sdpi_running: false }).mutex_held());
        for code in [0, 1, 4, -1073741819] {
            assert!(!Failure::Exited(Exit { code, sdpi_running: false }).mutex_held());
        }
        assert!(!Failure::Other(engine_exit_message(3, false)).mutex_held());
    }
}

