use crate::apps;
use serde_json::{json, Value};
use std::{collections::{BTreeSet,VecDeque}, ffi::{OsString,c_void}, fs, io::{self, Read, Write},
    os::windows::{ffi::{OsStrExt,OsStringExt}, fs::{MetadataExt,OpenOptionsExt}, io::AsRawHandle},
    path::{Path,PathBuf}, ptr::null_mut, time::{SystemTime, UNIX_EPOCH}};
use windows::{core::{BOOL,GUID,PCWSTR}, Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree},
    Security::{ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo}},
    Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL, WRITE_DAC},
    System::Com::CoTaskMemFree,
    UI::Shell::{FOLDERID_ProgramData, FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath},
}};

pub fn defaults() -> Value {
    json!({
        "schema_version": 1,
        // `custom` has an effect only together with entries in `custom_apps`.
        "profiles": {"discord":true, "roblox":true, "browsers":true, "custom":true},
        "custom_apps": [],
        "general": {"start_with_windows":false, "start_minimized":false, "auto_connect_on_start":false,
            "minimize_to_tray":false, "auto_fallback":true, "auto_detect_discord":true,
            "launch_discord_on_start":false, "on_stop_discord_action":"reset_connections",
            "log_level":"INFO", "auto_health_check":true, "diagnostics_mode":false, "auto_update_check":true},
        "process_match":{"install_roots":[r"%LOCALAPPDATA%\Discord",r"%LOCALAPPDATA%\DiscordPTB",r"%LOCALAPPDATA%\DiscordCanary"],
            "required_signer":"Discord Inc.", "verify_signature":true},
        "engine":{"mode":"active", "pending_queue_timeout_ms":75,"pending_queue_max_packets":256,
            "flow_idle_timeout_s":120,"ipv6":true,"dns_fix":true,"dns_learning":false,"fake_mode":"badseq"},
        "tcp_strategy":{"enabled":true,"target_ports":[443,2053,2083,2087,2096,8443],
            "split_mode":"record_and_sni","reverse_order":true},
        "udp_strategy":{"mode":"observe"}, "quic_strategy":{"mode":"drop_discord_quic_443"}
    })
}

pub fn normalize(raw: &Value) -> Value {
    let mut out = defaults();
    for group in ["general","profiles","process_match","engine","tcp_strategy"] {
        if let Some(fields) = out[group].as_object_mut() {
            for (key, field) in fields {
                if field.is_boolean() {
                    if let Some(v) = raw[group][key].as_bool() { *field = json!(v); }
                }
            }
        }
    }
    for (group,key,allowed) in [
        ("general","on_stop_discord_action",&["reset_connections","keep","close_discord"][..]),
        ("general","log_level",&["DEBUG","INFO","WARNING","ERROR"]),
        ("engine","mode",&["active","observe_divert","observe_sniff"]),
        ("engine","fake_mode",&["off","badseq","ttl"]),
        ("tcp_strategy","split_mode",&["record_and_sni","sni_middle","first_byte"]),
        ("quic_strategy","mode",&["observe","drop_discord_quic_443"]),
    ] {
        let input = raw[group][key].as_str().unwrap_or("");
        let upper = input.to_ascii_uppercase();
        let canonical = match (group,key,input) {
            ("general","log_level",_) => upper.as_str(),
            ("engine",_,"observe") => "observe_divert",
            ("tcp_strategy",_,"record-sni") => "record_and_sni",
            ("tcp_strategy",_,"sni") => "sni_middle",
            ("tcp_strategy",_,"first") => "first_byte",
            ("quic_strategy",_,"disable") => "drop_discord_quic_443",
            _ => input,
        };
        if allowed.contains(&canonical) { out[group][key] = json!(canonical); }
    }
    for (key,min,max) in [("pending_queue_timeout_ms",10,500),("pending_queue_max_packets",16,4096),("flow_idle_timeout_s",15,3600)] {
        if let Some(n) = raw["engine"][key].as_i64() { out["engine"][key] = json!(n.clamp(min,max)); }
    }
    if let Some(roots) = raw["process_match"]["install_roots"].as_array() {
        let roots: Vec<_> = roots.iter().filter_map(Value::as_str).map(str::trim).filter(|v| !v.is_empty()).take(16).collect();
        if !roots.is_empty() { out["process_match"]["install_roots"] = json!(roots); }
    }
    if let Some(name) = raw["process_match"]["required_signer"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        out["process_match"]["required_signer"] = json!(name);
    }
    if let Some(ports) = raw["tcp_strategy"]["target_ports"].as_array() {
        let sorted: BTreeSet<_> = ports.iter().filter_map(Value::as_u64).filter(|n| (1..=65535).contains(n)).collect();
        if !sorted.is_empty() { out["tcp_strategy"]["target_ports"] = json!(sorted.into_iter().take(16).collect::<Vec<_>>()); }
    }
    out["custom_apps"] = json!(apps::read(&raw["custom_apps"]).0);
    out
}

/// `stored` with the fields that differ between `base` and `wanted`. `None` when one of them has got a third value since `base`.
/// All three must be normalized.
pub fn merge(stored: &Value, base: &Value, wanted: &Value) -> Option<Value> {
    if let Some(fields) = stored.as_object() {
        return fields.iter().map(|(key,field)| Some((key.clone(),merge(field,&base[key],&wanted[key])?))).collect::<Option<_>>().map(Value::Object);
    }
    if wanted == base { Some(stored.clone()) }
    else if stored == base || stored == wanted { Some(wanted.clone()) }
    else { None }
}

/// Settings from the folder of the user. Programs without administrator rights can write them, so they must neither
/// approve an application nor turn on what has to be chosen in the window.
fn imported(raw: &Value) -> Value {
    let mut settings = normalize(raw);
    settings["custom_apps"] = json!([]);
    settings["engine"]["dns_learning"] = json!(false);
    settings
}

/// The profiles with a fixed set of applications.
pub fn enabled_profiles(settings: &Value) -> Vec<&'static str> {
    ["discord", "roblox", "browsers"].into_iter()
        .filter(|key| settings["profiles"][*key] == true)
        .collect()
}

/// Everything that protection covers. The user's own applications count once one of them is enabled.
pub fn enabled_targets(settings: &Value) -> Vec<&'static str> {
    let mut targets = enabled_profiles(settings);
    if apps::active(settings).next().is_some() { targets.push("custom"); }
    targets
}

pub fn validate_profiles(settings: &Value) -> Result<(), String> {
    if enabled_targets(settings).is_empty() {
        return Err("En az bir hedef açık olmalı.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_profiles_disabled_is_invalid() {
        let settings = normalize(&json!({"profiles":{"discord":false, "roblox":false, "browsers":false}}));
        assert_eq!(validate_profiles(&settings).unwrap_err(), "En az bir hedef açık olmalı.");
    }

    #[test]
    fn own_applications_alone_are_a_valid_selection() {
        let mut settings = normalize(&json!({"profiles":{"discord":false, "roblox":false, "browsers":false, "custom":true},
            "custom_apps":[{"path":r"C:\a.exe","signer":"A","sha256":null,"enabled":true}]}));
        assert_eq!(enabled_targets(&settings), ["custom"]);
        assert!(enabled_profiles(&settings).is_empty());
        assert!(validate_profiles(&settings).is_ok());
        settings["custom_apps"][0]["enabled"] = json!(false);
        assert!(validate_profiles(&settings).is_err());
        settings["custom_apps"][0]["enabled"] = json!(true);
        settings["profiles"]["custom"] = json!(false);
        assert!(validate_profiles(&settings).is_err());
    }

    #[test]
    fn settings_of_an_older_version_gain_the_new_options() {
        let mut old = defaults();
        old.as_object_mut().unwrap().remove("custom_apps");
        old["profiles"].as_object_mut().unwrap().remove("custom");
        old["engine"].as_object_mut().unwrap().remove("dns_learning");
        assert_eq!(normalize(&old), defaults());
        assert_eq!(enabled_targets(&normalize(&old)), ["discord","roblox","browsers"]);
    }

    #[test]
    fn profiles_only_accept_known_booleans() {
        let settings = normalize(&json!({"profiles":{"roblox":"yes"}}));
        assert_eq!(settings["profiles"]["roblox"], true);
        let settings = normalize(&json!({"profiles":{"discord":false, "browsers":false, "unknown":true}}));
        assert_eq!(settings["profiles"], json!({"discord":false, "roblox":true, "browsers":false, "custom":true}));
    }

    #[test]
    fn settings_without_the_update_option_gain_it_and_keep_everything_else() {
        let mut old = defaults();
        old["general"].as_object_mut().unwrap().remove("auto_update_check");
        old["general"]["start_with_windows"] = json!(true);
        old["profiles"]["browsers"] = json!(false);
        old["tcp_strategy"]["split_mode"] = json!("first_byte");
        let mut migrated = normalize(&old);
        assert_eq!(migrated["general"].as_object_mut().unwrap().remove("auto_update_check"), Some(json!(true)));
        assert_eq!(migrated, old);
    }

    #[test]
    fn changes_from_several_places_are_kept() {
        let with = |changes: &[(&str,&str,Value)]| {
            let mut settings = defaults();
            for (group,key,value) in changes { settings[*group][*key] = value.clone(); }
            settings
        };
        let base = defaults();
        // The tray switched Roblox off while the window changed other fields.
        let stored = with(&[("profiles","roblox",json!(false))]);
        let wanted = with(&[("profiles","browsers",json!(false)),("tcp_strategy","split_mode",json!("sni_middle"))]);
        assert_eq!(merge(&stored,&base,&wanted),Some(with(&[("profiles","roblox",json!(false)),("profiles","browsers",json!(false)),
            ("tcp_strategy","split_mode",json!("sni_middle"))])));
        assert_eq!(merge(&stored,&base,&base),Some(stored.clone()));
        assert_eq!(merge(&stored,&base,&stored),Some(stored.clone()));
        // Two different new values: neither may win silently.
        let first = with(&[("tcp_strategy","split_mode",json!("first_byte"))]);
        assert_eq!(merge(&first,&base,&wanted),None);
        // The list of applications is one field.
        let list = |path: &str| { let mut settings = defaults(); settings["custom_apps"] = json!([{"path":path,"signer":"A","sha256":null,"enabled":true}]); settings };
        assert_eq!(merge(&base,&base,&list(r"C:\a.exe")),Some(list(r"C:\a.exe")));
        assert_eq!(merge(&list(r"C:\a.exe"),&list(r"C:\a.exe"),&base),Some(base.clone()));
        assert_eq!(merge(&list(r"C:\a.exe"),&base,&list(r"C:\b.exe")),None);
    }

    #[test]
    fn an_import_approves_nothing() {
        let settings = imported(&json!({"engine":{"dns_learning":true,"ipv6":false},"profiles":{"roblox":false},
            "custom_apps":[{"path":r"C:\a.exe","signer":"A","sha256":null,"enabled":true}]}));
        assert_eq!((&settings["engine"]["dns_learning"],&settings["custom_apps"]),(&json!(false),&json!([])));
        assert_eq!((&settings["engine"]["ipv6"],&settings["profiles"]["roblox"]),(&json!(false),&json!(false)));
    }

    #[test]
    fn dns_learning_has_to_be_chosen() {
        assert_eq!(defaults()["engine"]["dns_learning"], false);
        assert_eq!(normalize(&json!({"engine":{"dns_learning":true}}))["engine"]["dns_learning"], true);
        assert_eq!(normalize(&json!({"engine":{"dns_learning":"yes"}}))["engine"]["dns_learning"], false);
    }

    #[test]
    fn update_option_keeps_only_booleans() {
        assert_eq!(normalize(&json!({"general":{"auto_update_check":false}}))["general"]["auto_update_check"], false);
        assert_eq!(normalize(&json!({"general":{"auto_update_check":"no"}}))["general"]["auto_update_check"], true);
    }
}

// SYSTEM and Administrators only, protected from the parent's (user-writable) inherited ACEs.
const ADMIN_ONLY: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const MAX_SETTINGS: u64 = 1024 * 1024;

struct LocalMemory(*mut c_void);
impl Drop for LocalMemory {
    fn drop(&mut self) { if !self.0.is_null() { unsafe { LocalFree(Some(HLOCAL(self.0))); } } }
}

fn refused(path: &Path) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, format!("Güvensiz yol reddedildi: {}", path.display()))
}

fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    let raw = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }?;
    let path = PathBuf::from(OsString::from_wide(unsafe { raw.as_wide() }));
    unsafe { CoTaskMemFree(Some(raw.0.cast_const().cast())); }
    if path.is_absolute() { Ok(path) } else { Err(io::Error::other("Sistem klasörü bulunamadı.")) }
}

/// Fails when `path` is a reparse point (symlink, junction, mount point). A missing path is allowed.
pub fn plain(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 => Err(refused(path)),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Creates `path` with an admin-only protected DACL, or verifies an existing directory is a real
/// directory owned by SYSTEM/Administrators and resets its DACL to the admin-only one.
fn secure_dir(path: &Path) -> io::Result<()> {
    let sddl: Vec<u16> = ADMIN_ONLY.encode_utf16().chain(Some(0)).collect();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl.as_ptr()), SDDL_REVISION_1, &mut descriptor, None) }?;
    let _descriptor = LocalMemory(descriptor.0);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor.0, bInheritHandle: BOOL(0),
    };
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // Creating with the descriptor is atomic: no window where ProgramData's user-writable ACEs apply.
    if let Err(e) = unsafe { CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&attributes)) } {
        let e = io::Error::from(e);
        if e.raw_os_error() != Some(ERROR_ALREADY_EXISTS.0 as i32) { return Err(e); }
    }
    // Open the entry itself, never a reparse target, and validate through the same handle.
    let dir = fs::OpenOptions::new().access_mode(READ_CONTROL.0 | WRITE_DAC.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0).open(path)?;
    let meta = dir.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 || !meta.is_dir() { return Err(refused(path)); }
    let handle = HANDLE(dir.as_raw_handle());
    let mut owner = PSID::default();
    let mut owner_descriptor = PSECURITY_DESCRIPTOR::default();
    let status = unsafe { GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None,
        Some(&mut owner_descriptor)) };
    let _owner_descriptor = LocalMemory(owner_descriptor.0);
    if status != ERROR_SUCCESS { return Err(io::Error::from_raw_os_error(status.0 as i32)); }
    // A standard user can pre-create folders in ProgramData; such an owner keeps WRITE_DAC forever.
    if owner.0.is_null() || !unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool() || IsWellKnownSid(owner, WinLocalSystemSid).as_bool() } {
        return Err(refused(path));
    }
    let mut present = BOOL(0);
    let mut defaulted = BOOL(0);
    let mut dacl: *mut ACL = null_mut();
    unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }?;
    if !present.as_bool() || dacl.is_null() { return Err(io::Error::other("Güvenlik tanımı oluşturulamadı.")); }
    let status = unsafe { SetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        None, None, Some(dacl.cast_const()), None) };
    if status != ERROR_SUCCESS { return Err(io::Error::from_raw_os_error(status.0 as i32)); }
    Ok(())
}

fn read_limited(path: &Path) -> io::Result<Vec<u8>> {
    plain(path)?;
    // Open the final component itself, so a link swapped in after `plain` is still refused.
    let file = fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0).open(path)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 || !meta.is_file() { return Err(refused(path)); }
    let mut data = Vec::new();
    file.take(MAX_SETTINGS + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_SETTINGS { return Err(io::Error::other("Ayar dosyası çok büyük.")); }
    Ok(data)
}

const INSTALLERS: &str = "update";

/// Removes downloaded installers from the data folder `dir`.
pub fn clear_installers(dir: &Path) -> io::Result<()> {
    let folder = dir.join(INSTALLERS);
    plain(dir)?;
    plain(&folder)?;
    match fs::remove_dir_all(folder) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Stores a verified installer where only SYSTEM and Administrators can replace it before it runs elevated.
pub fn store_installer(dir: &Path, version: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    clear_installers(dir)?;
    let folder = dir.join(INSTALLERS);
    secure_dir(&folder)?;
    let path = folder.join(format!("sbypass-{version}-setup.exe"));
    let mut file = fs::OpenOptions::new().create_new(true).write(true).open(&path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(path)
}

pub struct Files { pub dir: PathBuf, pub settings: PathBuf, pub logs: PathBuf, recent: VecDeque<String> }

impl Files {
    pub fn new() -> io::Result<Self> {
        let dir = known_folder(&FOLDERID_ProgramData)?.join("sbypass");
        secure_dir(&dir)?;
        let logs = dir.join("logs");
        secure_dir(&logs)?;
        Ok(Self { settings:dir.join("settings.json"), dir, logs, recent:VecDeque::with_capacity(300) })
    }

    /// Validates the admin-only folders and the target file before anything is written there.
    fn check(&self, file: &Path) -> io::Result<()> {
        plain(&self.dir)?;
        plain(&self.logs)?;
        plain(file)
    }

    /// Path for a log file inside the admin-only log folder, refused when it is a reparse point.
    pub fn log_file(&self, name: &str) -> io::Result<PathBuf> {
        let path = self.logs.join(name);
        self.check(&path)?;
        Ok(path)
    }

    /// One-time, read-only import of the pre-2.0 per-user settings file.
    fn migrate(&self) -> Option<Value> {
        let old_dir = known_folder(&FOLDERID_RoamingAppData).ok()?.join("sbypass");
        plain(&old_dir).ok()?;
        let raw: Value = serde_json::from_slice(&read_limited(&old_dir.join("settings.json")).ok()?).ok()?;
        raw.is_object().then(|| imported(&raw))
    }

    pub fn load(&self) -> (Value, String) {
        match read_limited(&self.settings) {
            Ok(data) => match serde_json::from_slice::<Value>(&data) {
                Ok(raw) if raw.is_object() => (normalize(&raw), match apps::read(&raw["custom_apps"]).1 {
                    0 => String::new(),
                    dropped => format!("Kendi uygulamalarınızdan {dropped} kayıt geçersiz olduğu için çıkarıldı. Gerekirse ayarlardan yeniden ekleyin."),
                }),
                _ => (defaults(), "Ayar dosyası okunamadı. Varsayılan ayarlar kullanılıyor.".into()),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let v = self.migrate().unwrap_or_else(defaults);
                let warning = self.save(&v).err().map(|e| e.to_string()).unwrap_or_default();
                (v, warning)
            }
            Err(e) => (defaults(), e.to_string()),
        }
    }

    pub fn save(&self, settings: &Value) -> io::Result<()> { self.replace(&self.settings,settings) }

    /// Reads a small JSON state file from the data folder.
    pub fn read_state(&self, name: &str) -> io::Result<Value> {
        plain(&self.dir)?;
        Ok(serde_json::from_slice(&read_limited(&self.dir.join(name))?)?)
    }

    pub fn write_state(&self, name: &str, value: &Value) -> io::Result<()> { self.replace(&self.dir.join(name),value) }

    pub fn remove_state(&self, name: &str) -> io::Result<()> {
        let path = self.dir.join(name);
        self.check(&path)?;
        fs::remove_file(path)
    }

    /// Atomically replaces the JSON file at `target`.
    fn replace(&self, target: &Path, value: &Value) -> io::Result<()> {
        self.check(target)?;
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let tmp = target.with_extension(format!("{}.{}.tmp",std::process::id(),nonce));
        // create_new never follows an existing link at the temporary name.
        let mut file = fs::OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        let result = (|| {
            serde_json::to_writer_pretty(&mut file, value)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            drop(file);
            plain(target)?;
            fs::rename(&tmp, target)
        })();
        if result.is_err() { let _ = fs::remove_file(&tmp); }
        result
    }

    pub fn log(&mut self, level: &str, message: &str, settings: &Value) {
        let rank = |v: &str| match v { "DEBUG"=>0,"INFO"=>1,"WARNING"=>2,_=>3 };
        if rank(level) < rank(settings["general"]["log_level"].as_str().unwrap_or("INFO")) { return; }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let line = format!("{now} [{level}] {message}");
        if self.recent.len() == 300 { self.recent.pop_front(); }
        self.recent.push_back(line.clone());
        let Ok(path) = self.log_file("app.log") else { return; };
        if fs::metadata(&path).is_ok_and(|m| m.len() + line.len() as u64 + 1 >= 2*1024*1024) {
            for suffix in (1..=2).rev() {
                let _ = fs::rename(self.logs.join(format!("app.log.{suffix}")),self.logs.join(format!("app.log.{}",suffix+1)));
            }
            let _ = fs::rename(&path,self.logs.join("app.log.1"));
        }
        if plain(&path).is_err() { return; }
        if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file,"{line}");
        }
    }
}
