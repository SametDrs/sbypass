//! Applications the user added. An entry names one file by its path and by what the user approved: its signer or, without
//! a signature, the SHA-256 of its content. Only the engine reads and compares the files; it is run with `--inspect-app`
//! to create an entry.

use serde_json::{json, Value};
use std::{io::Read, os::windows::process::CommandExt, path::Path, process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering}, thread, time::{Duration, Instant}};
use windows::{core::w, Win32::{
    Foundation::{ERROR_CANCELLED, HWND},
    System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE},
    UI::Shell::{Common::COMDLG_FILTERSPEC, FileOpenDialog, IFileOpenDialog, FOS_DONTADDTORECENT, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM,
        FOS_NOCHANGEDIR, SIGDN_FILESYSPATH},
}};
use windows_sys::Win32::{Globalization::{CompareStringOrdinal, CSTR_EQUAL}, System::Threading::CREATE_NO_WINDOW};

// Limits of the engine (`custom_apps.hpp`), in UTF-16 units.
pub const MAX_APPS: usize = 16;
const MAX_PATH: usize = 1024;
const MAX_SIGNER: usize = 256;

/// Hashing 512 MB from a slow disk and checking the signature take time, but not this much.
const INSPECT_LIMIT: Duration = Duration::from_secs(45);
const MAX_REPLY: u64 = 64 * 1024;

/// Why the engine did not accept a file (`--inspect-app`). The UI has a text for each.
const ERRORS: &[&str] = &["relative_path","network_path","device_path","invalid_path","not_found","access_denied","busy","not_a_file",
    "not_executable","app_alias","cloud_only","too_large","redirected","unsupported_volume","read_failed"];

fn units(text: &str) -> usize { text.encode_utf16().count() }

/// A full local path in the form the engine reports: "X:\folder\file".
fn local_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == b":\\" && units(path) <= MAX_PATH
        && !path.chars().any(|c| c < ' ') && !path[2..].contains(['<','>',':','"','|','?','*','/'])
        && path[3..].split('\\').all(|part| !matches!(part,""|"."|".."))
}

/// Compares paths like NTFS and the engine do.
fn same_path(left: &str, right: &str) -> bool {
    let (left, right): (Vec<u16>,Vec<u16>) = (left.encode_utf16().collect(),right.encode_utf16().collect());
    unsafe { CompareStringOrdinal(left.as_ptr(),left.len() as i32,right.as_ptr(),right.len() as i32,1) == CSTR_EQUAL }
}

/// The entry with nothing but its known fields, or `None` when anything about it is wrong.
fn entry(raw: &Value) -> Option<Value> {
    let path = raw["path"].as_str().filter(|path| local_path(path))?;
    let enabled = raw["enabled"].as_bool()?;
    let (signer, sha256) = match (&raw["signer"],&raw["sha256"]) {
        (Value::String(signer),Value::Null) if !signer.is_empty() && units(signer) <= MAX_SIGNER && !signer.chars().any(|c| c < ' ') => (Some(signer.clone()),None),
        (Value::Null,Value::String(hash)) if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => (None,Some(hash.to_ascii_lowercase())),
        _ => return None,
    };
    Some(json!({"path":path,"signer":signer,"sha256":sha256,"enabled":enabled}))
}

/// The valid entries of a settings file and the number of dropped ones.
pub fn read(raw: &Value) -> (Vec<Value>,usize) {
    let list = match raw {
        Value::Null => return (Vec::new(),0),
        Value::Array(list) => list,
        _ => return (Vec::new(),1),
    };
    let mut apps: Vec<Value> = Vec::new();
    for app in list.iter().filter_map(entry) {
        let known = apps.iter().any(|other| same_path(other["path"].as_str().unwrap_or_default(),app["path"].as_str().unwrap_or_default()));
        if apps.len() < MAX_APPS && !known { apps.push(app); }
    }
    let dropped = list.len() - apps.len();
    (apps,dropped)
}

/// Whether every entry of `next` has the path and the proof of a stored one or of a file inspected in this session.
/// Both come from the engine, so the window cannot approve anything else.
pub fn approved(next: &Value, stored: &Value, inspected: &[Value]) -> bool {
    let list = |settings: &Value| settings["custom_apps"].as_array().cloned().unwrap_or_default();
    let known = list(stored);
    list(next).iter().all(|app| known.iter().chain(inspected).any(|other| ["path","signer","sha256"].iter().all(|key| app[key] == other[key])))
}

/// The entries that the engine gets with these normalized settings.
pub fn active(settings: &Value) -> impl Iterator<Item=&Value> {
    let on = settings["profiles"]["custom"] == true;
    settings["custom_apps"].as_array().into_iter().flatten().filter(move |app| on && app["enabled"] == true)
}

pub fn engine_args(settings: &Value) -> Vec<String> {
    active(settings).filter_map(|app| {
        let path = app["path"].as_str()?;
        let (flag, proof) = match app["signer"].as_str() {
            Some(signer) => ("--custom-signed",signer),
            None => ("--custom-hash",app["sha256"].as_str()?),
        };
        Some([flag,path,proof].map(str::to_owned))
    }).flatten().collect()
}

/// Programs that run whatever they are given, so an entry covers more than one application.
fn interpreter(name: &str) -> bool {
    let Some(name) = name.strip_suffix(".exe") else { return false; };
    let versioned = |prefix: &str| name.strip_prefix(prefix).is_some_and(|rest| rest.trim_end_matches('w').bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    matches!(name,"py"|"pyw"|"node"|"deno"|"bun"|"java"|"javaw"|"dotnet"|"powershell"|"pwsh"|"cmd"|"wscript"|"cscript"|"mshta"|"rundll32"
        |"electron"|"autohotkey"|"autohotkey32"|"autohotkey64"|"bash"|"sh")
        || ["python","pypy","ruby","perl","php","lua"].into_iter().any(versioned)
}

/// A Python program that only starts another python.exe: the one of a virtual environment, or the `py` launcher.
fn launcher(path: &Path, name: &str) -> bool {
    if matches!(name,"py.exe"|"pyw.exe") { return true; }
    name.starts_with("python") && path.ancestors().skip(1).take(2).any(|folder| folder.join("pyvenv.cfg").is_file())
}

/// What the UI shows before the user approves a file. `reply` is the answer of the engine.
fn candidate(reply: &Value) -> Option<Value> {
    let signed = reply["signed"].as_bool()?;
    let proof = |wanted: bool, key: &str| if wanted { reply[key].clone() } else { Value::Null };
    let app = entry(&json!({"path":reply["path"],"signer":proof(signed,"signer"),"sha256":proof(!signed,"sha256"),"enabled":true}))?;
    let path = Path::new(app["path"].as_str()?);
    let name = path.file_name()?.to_str()?.to_lowercase();
    Some(json!({"interpreter":interpreter(&name),"launcher":launcher(path,&name),"app":app}))
}

/// `{"app":…}` or `{"error":code}` from the output of the engine.
fn answer(code: Option<i32>, output: &[u8]) -> Option<Value> {
    let reply: Value = serde_json::from_slice(output).ok()?;
    match (code,&reply["ok"]) {
        (Some(0),Value::Bool(true)) => candidate(&reply),
        (Some(1),Value::Bool(false)) => reply["error"].as_str().filter(|error| ERRORS.contains(error)).map(|error| json!({"error":error})),
        _ => None,
    }
}

/// Runs the engine to read the file at `path`. Blocking: ends after `INSPECT_LIMIT` or soon after `cancelled` is set.
pub fn inspect(engine_dir: &Path, path: &str, cancelled: &AtomicBool) -> Result<Value,String> {
    run(Command::new(engine_dir.join("sbypass-engine.exe")).arg("--inspect-app").arg(path).current_dir(engine_dir),INSPECT_LIMIT,cancelled)
}

fn run(command: &mut Command, limit: Duration, cancelled: &AtomicBool) -> Result<Value,String> {
    const FAILED: &str = "Dosya denetlenemedi";
    let mut child = command.creation_flags(CREATE_NO_WINDOW).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|e| format!("{FAILED}: {e}"))?;
    // Read on the side, so that neither a full pipe nor a silent engine can block.
    let out = child.stdout.take();
    let output = thread::Builder::new().spawn(move || {
        let mut data = Vec::new();
        out.map_or(Ok(0),|out| out.take(MAX_REPLY).read_to_end(&mut data)).map(|_| data)
    });
    let deadline = Instant::now() + limit;
    let status = loop {
        let error = match child.try_wait() {
            Ok(Some(status)) => break status,
            _ if output.is_err() => FAILED.into(),
            Ok(None) if cancelled.load(Ordering::Acquire) => "Uygulama kapanıyor.".into(),
            Ok(None) if Instant::now() >= deadline => "Dosyanın denetlenmesi çok uzun sürdü. Yeniden deneyin.".into(),
            Ok(None) => { thread::sleep(Duration::from_millis(25)); continue; }
            Err(e) => format!("{FAILED}: {e}"),
        };
        if child.kill().is_ok() { let _ = child.wait(); }
        return Err(error);
    };
    // The pipe is closed now that the engine has ended.
    let output = output.ok().and_then(|reader| reader.join().ok()).and_then(Result::ok).unwrap_or_default();
    answer(status.code(),&output).ok_or_else(|| format!("{FAILED}. Motor beklenmeyen bir yanıt verdi."))
}

/// Lets the user choose an .exe with the file dialog of Windows. Blocking. `None` when the user cancelled.
pub fn pick(owner: isize) -> Result<Option<String>,String> {
    // The dialog needs a thread with its own COM apartment.
    let dialog = thread::Builder::new().spawn(move || {
        struct Com;
        impl Drop for Com { fn drop(&mut self) { unsafe { CoUninitialize(); } } }
        unsafe { CoInitializeEx(None,COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) }.ok()?;
        let _com = Com;
        show_dialog(HWND(owner as *mut _))
    });
    let failed = |reason: String| format!("Dosya seçme penceresi açılamadı: {reason}");
    dialog.map_err(|e| failed(e.to_string()))?.join().map_err(|_| failed("beklenmeyen hata".into()))?
        .map_err(|e| failed(e.to_string()))
}

fn show_dialog(owner: HWND) -> windows::core::Result<Option<String>> {
    let types = [COMDLG_FILTERSPEC { pszName: w!("Uygulamalar (*.exe)"), pszSpec: w!("*.exe") }];
    unsafe {
        let dialog: IFileOpenDialog = CoCreateInstance(&FileOpenDialog,None,CLSCTX_INPROC_SERVER)?;
        dialog.SetOptions(dialog.GetOptions()? | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_NOCHANGEDIR | FOS_DONTADDTORECENT)?;
        dialog.SetFileTypes(&types)?;
        dialog.SetTitle(w!("Uygulama seçin"))?;
        match dialog.Show(Some(owner)) {
            Err(e) if e.code() == ERROR_CANCELLED.to_hresult() => return Ok(None),
            result => result?,
        }
        let name = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
        let path = name.to_string();
        CoTaskMemFree(Some(name.0.cast_const().cast()));
        Ok(Some(path?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    fn signed(path: &str) -> Value { json!({"path":path,"signer":"Örnek \"A.Ş.\"","sha256":null,"enabled":true}) }

    #[test]
    fn valid_entries_stay_as_they_are() {
        let list = json!([signed(r"C:\Program Files\Örnek\uygulama.exe"),{"path":r"D:\a.exe","signer":null,"sha256":HASH,"enabled":false}]);
        assert_eq!(read(&list),(list.as_array().unwrap().clone(),0));
        assert_eq!(read(&Value::Null),(vec![],0));
    }

    #[test]
    fn a_bad_entry_is_dropped_alone() {
        let good = signed(r"C:\a.exe");
        for path in ["","a.exe",r"\a.exe",r"C:a.exe","C:/a.exe",r"C:\",r"C:\b\",r"C:\b\\a.exe",r"C:\b\..\a.exe",r"C:\.\a.exe",r"\\server\b\a.exe",r"\\?\C:\a.exe",
            r"C:\a.exe:x","C:\\a\".exe","C:\\a\n.exe",r"C:\*.exe","ç:\\a.exe",&format!(r"C:\{}a.exe",r"a\".repeat(600))] {
            assert_eq!(read(&json!([signed(path),good])),(vec![good.clone()],1),"{path}");
        }
        for (key,value) in [("path",json!(5)),("enabled",json!("yes")),("enabled",Value::Null),("signer",json!("")),("signer",json!("a\u{1}")),("signer",json!("a".repeat(257))),
            ("signer",Value::Null),("sha256",json!(HASH))] {
            let mut bad = signed(r"C:\b.exe");
            bad[key] = value;
            assert_eq!(read(&json!([bad,good])),(vec![good.clone()],1),"{key}");
        }
        for hash in ["",&HASH[1..],&HASH.replace('9',"g"),&format!("{HASH}0")] {
            assert_eq!(read(&json!([{"path":r"C:\b.exe","signer":null,"sha256":hash,"enabled":true}])).1,1,"{hash}");
        }
        for raw in [json!({"0":good}),json!("a"),json!(true)] { assert_eq!(read(&raw),(vec![],1)); }
        assert_eq!(read(&json!([null,[],"a"])),(vec![],3));
    }

    #[test]
    fn unknown_fields_are_not_kept() {
        let mut app = signed(r"C:\a.exe");
        app["x"] = json!(1);
        assert_eq!(read(&json!([app])).0,[signed(r"C:\a.exe")]);
    }

    #[test]
    fn a_file_is_listed_once_and_the_list_is_limited() {
        let (apps, dropped) = read(&json!([signed(r"C:\Şık\Öa.exe"),signed(r"c:\şIK\öA.EXE"),signed(r"C:\Şık\oa.exe")]));
        assert_eq!((apps.len(),dropped),(3,0),"the Turkish dotless i is a letter of its own: {apps:?}");
        let (apps, dropped) = read(&json!([signed(r"C:\Şik\Öa.exe"),signed(r"c:\şIK\öA.EXE"),signed(r"C:\Şik\oa.exe")]));
        assert_eq!((apps.len(),dropped),(2,1),"{apps:?}");
        let many: Vec<_> = (0..20).map(|n| signed(&format!(r"C:\{n}.exe"))).collect();
        assert_eq!(read(&json!(many)),(many[..MAX_APPS].to_vec(),4));
    }

    #[test]
    fn only_enabled_entries_reach_the_engine_in_order() {
        let mut settings = json!({"profiles":{"custom":true},"custom_apps":[signed(r"C:\a.exe"),{"path":r"C:\b.exe","signer":null,"sha256":HASH,"enabled":true},signed(r"C:\c.exe")]});
        settings["custom_apps"][2]["enabled"] = json!(false);
        assert_eq!(engine_args(&settings),["--custom-signed",r"C:\a.exe","Örnek \"A.Ş.\"","--custom-hash",r"C:\b.exe",HASH]);
        settings["profiles"]["custom"] = json!(false);
        assert!(engine_args(&settings).is_empty());
        assert!(engine_args(&json!({"profiles":{"custom":true}})).is_empty());
    }

    #[test]
    fn only_inspected_or_stored_files_can_be_saved() {
        let list = |apps: &[&Value]| json!({"custom_apps":apps});
        let (old, new) = (signed(r"C:\a.exe"),signed(r"C:\b.exe"));
        let stored = list(&[&old]);
        assert!(approved(&stored,&stored,&[]));
        assert!(approved(&list(&[]),&stored,&[]));
        assert!(!approved(&list(&[&old,&new]),&stored,&[]));
        assert!(approved(&list(&[&old,&new]),&stored,std::slice::from_ref(&new)));
        let mut off = old.clone();
        off["enabled"] = json!(false);
        assert!(approved(&list(&[&off]),&stored,&[]));
        for (key,value) in [("path",json!(r"C:\c.exe")),("signer",json!("B")),("sha256",json!(HASH))] {
            let mut other = new.clone();
            other[key] = value;
            assert!(!approved(&list(&[&other]),&stored,std::slice::from_ref(&new)),"{key}");
        }
        // The proof of one file does not count for another.
        let mut mixed = old.clone();
        mixed["signer"] = Value::Null;
        mixed["sha256"] = json!(HASH);
        let hashed = json!({"path":r"C:\b.exe","signer":null,"sha256":HASH,"enabled":true});
        assert!(!approved(&list(&[&mixed]),&stored,&[hashed]));
    }

    #[test]
    fn interpreters_are_recognized() {
        for name in ["python.exe","pythonw.exe","python3.exe","python3.12.exe","py.exe","node.exe","javaw.exe","pwsh.exe","php.exe","lua54.exe"] { assert!(interpreter(name),"{name}"); }
        for name in ["pythonista.exe","nodepad.exe","obs64.exe","python","phpstorm64.exe","cmder.exe","rubymine.exe"] { assert!(!interpreter(name),"{name}"); }
    }

    #[test]
    fn a_virtual_environment_is_recognized() {
        let root = std::env::temp_dir().join(format!("sbypass-venv-{}",std::process::id()));
        std::fs::create_dir_all(root.join("Scripts")).unwrap();
        let python = root.join(r"Scripts\python.exe");
        assert!(!launcher(&python,"python.exe"));
        std::fs::write(root.join("pyvenv.cfg"),"").unwrap();
        assert!(launcher(&python,"python.exe"));
        assert!(!launcher(&root.join(r"Scripts\black.exe"),"black.exe"));
        assert!(launcher(Path::new(r"C:\Windows\py.exe"),"py.exe"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_answer_of_the_engine_is_checked() {
        let reply = |value: Value| value.to_string().into_bytes();
        let signed = reply(json!({"ok":true,"path":r"C:\Örnek\obs64.exe","signed":true,"signer":" A ","sha256":HASH}));
        assert_eq!(answer(Some(0),&signed),Some(json!({"interpreter":false,"launcher":false,
            "app":{"path":r"C:\Örnek\obs64.exe","signer":" A ","sha256":null,"enabled":true}})));
        let unsigned = reply(json!({"ok":true,"path":r"C:\node.exe","signed":false,"signer":null,"sha256":HASH}));
        let shown = answer(Some(0),&unsigned).unwrap();
        assert_eq!((&shown["app"]["signer"],&shown["app"]["sha256"],&shown["interpreter"]),(&Value::Null,&json!(HASH),&json!(true)));
        assert_eq!(answer(Some(1),&reply(json!({"ok":false,"error":"busy"}))),Some(json!({"error":"busy"})));
        for (code,output) in [(Some(1),signed.clone()),(None,signed),(Some(2),vec![]),(Some(0),vec![]),(Some(1),reply(json!({"ok":false,"error":"C:\\x"}))),
            (Some(0),reply(json!({"ok":true,"path":r"C:\a.exe","signed":true,"signer":null,"sha256":HASH}))),
            (Some(0),reply(json!({"ok":true,"path":"a.exe","signed":false,"signer":null,"sha256":HASH})))] {
            assert_eq!(answer(code,&output),None);
        }
    }

    #[test]
    fn a_slow_or_unwanted_inspection_is_killed() {
        let ping = || { let mut command = Command::new("ping.exe"); command.args(["-n","30","127.0.0.1"]); command };
        for (limit,cancelled,text) in [(Duration::from_millis(200),false,"uzun"),(Duration::from_secs(20),true,"kapanıyor")] {
            let started = Instant::now();
            assert!(run(&mut ping(),limit,&AtomicBool::new(cancelled)).unwrap_err().contains(text));
            assert!(started.elapsed() < Duration::from_secs(5));
        }
    }
}
