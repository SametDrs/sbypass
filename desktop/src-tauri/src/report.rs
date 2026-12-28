//! The error report: one ZIP file on the Desktop, without personal data. The app sends it nowhere, but OneDrive uploads it
//! when it synchronizes the Desktop.
//!
//! The app runs elevated, but everybody with the rights of the user can change the Desktop. The file is therefore
//! created with the rights of the user who is signed in to the Desktop, so that no link planted there can reach anything
//! this user could not change anyway. It also belongs to this user, who can delete it.

use crate::{autostart::system_dir, blocking, discord, redact::{self, Known, Redactor}, settings, zip, Shared};
use serde_json::{json, Value};
use std::{collections::BTreeSet, ffi::{OsString, c_void}, fs::{File, OpenOptions}, io::{self, Read, Seek, SeekFrom, Write},
    os::windows::{ffi::OsStringExt, fs::{MetadataExt, OpenOptionsExt}, io::{AsRawHandle, FromRawHandle, OwnedHandle}},
    path::{Path, PathBuf}, ptr::{null, null_mut}, sync::{PoisonError, atomic::{AtomicBool, Ordering}}, thread};
use tauri::{AppHandle, Manager};
use windows_sys::{core::{PCWSTR, PWSTR, w}, Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, GENERIC_WRITE, HANDLE, SYSTEMTIME},
    NetworkManagement::NetManagement::{FILTER_NORMAL_ACCOUNT, MAX_PREFERRED_LENGTH, NetApiBufferFree, NetUserEnum, USER_INFO_10},
    Security::{GetTokenInformation, ImpersonateLoggedOnUser, LookupAccountSidW, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_USER, TokenUser},
    Storage::FileSystem::{DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_NAME_OPENED, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileAttributeTagInfo, FileDispositionInfo, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
        SetFileInformationByHandle, VOLUME_NAME_NT},
    System::{Com::CoTaskMemFree, Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW,
            RegGetValueW, RegOpenKeyExW},
        SystemInformation::{GetComputerNameExW, GetLocalTime, OSVERSIONINFOW}, Threading::{GetCurrentProcess, OpenProcessToken}},
    UI::Shell::{FOLDERID_Desktop, KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath},
}};

/// How much of the end of each log is included.
const LOG_LIMIT: u64 = 512 * 1024;
const NOTHING: &str = "Kayıt yok.\n";

fn code(status: u32) -> io::Error { io::Error::from_raw_os_error(status as i32) }

/// Text of a null-terminated string. A null pointer is an empty text.
unsafe fn text(raw: PCWSTR) -> String {
    if raw.is_null() { return String::new(); }
    let mut len = 0;
    while unsafe { *raw.add(len) } != 0 { len += 1; }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw,len) })
}

/// Account name and domain of the user of a token.
fn account(token: HANDLE) -> io::Result<(String,String)> {
    let mut bytes = 0;
    unsafe { GetTokenInformation(token,TokenUser,null_mut(),0,&mut bytes); }
    let mut storage = vec![0usize;(bytes as usize).div_ceil(size_of::<usize>())];
    if (bytes as usize) < size_of::<TOKEN_USER>() ||
        unsafe { GetTokenInformation(token,TokenUser,storage.as_mut_ptr().cast(),bytes,&mut bytes) } == 0 { return Err(io::Error::last_os_error()); }
    let user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let (mut name, mut domain) = ([0u16;512],[0u16;512]);
    let (mut name_len, mut domain_len, mut kind) = (name.len() as u32,domain.len() as u32,0);
    if unsafe { LookupAccountSidW(null(),user.User.Sid,name.as_mut_ptr(),&mut name_len,domain.as_mut_ptr(),&mut domain_len,&mut kind) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let text = |buffer: &[u16], len: u32| String::from_utf16_lossy(&buffer[..(len as usize).min(buffer.len())]);
    Ok((text(&name,name_len),text(&domain,domain_len)))
}

/// Account names and full names of all local users.
fn local_users() -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    let mut resume = 0;
    loop {
        let (mut buffer, mut read, mut total) = (null_mut(),0,0);
        let status = unsafe { NetUserEnum(null(),10,FILTER_NORMAL_ACCOUNT,&mut buffer,MAX_PREFERRED_LENGTH,&mut read,&mut total,&mut resume) };
        if !buffer.is_null() {
            if status == ERROR_SUCCESS || status == ERROR_MORE_DATA {
                for user in unsafe { std::slice::from_raw_parts(buffer.cast::<USER_INFO_10>(),read as usize) } {
                    names.extend(unsafe { [text(user.usri10_name),text(user.usri10_full_name)] });
                }
            }
            unsafe { NetApiBufferFree(buffer.cast()); }
        }
        match status {
            ERROR_SUCCESS => return Ok(names),
            ERROR_MORE_DATA if read > 0 => {}
            status => return Err(code(status)),
        }
    }
}

struct Key(HKEY);
impl Drop for Key { fn drop(&mut self) { unsafe { RegCloseKey(self.0); } } }

/// Names of the profile folders of all users who ever signed in, including those of a domain.
fn profile_folders() -> io::Result<Vec<String>> {
    let mut raw = null_mut();
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE,w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"),0,KEY_READ,&mut raw) };
    if status != ERROR_SUCCESS { return Err(code(status)); }
    let list = Key(raw);
    let mut names = Vec::new();
    for index in 0.. {
        let mut sid = [0u16;256];
        let mut len = sid.len() as u32;
        match unsafe { RegEnumKeyExW(list.0,index,sid.as_mut_ptr(),&mut len,null(),null_mut(),null_mut(),null_mut()) } {
            ERROR_SUCCESS => {}
            ERROR_NO_MORE_ITEMS => break,
            status => return Err(code(status)),
        }
        // Services such as LocalSystem.
        if ["S-1-5-18","S-1-5-19","S-1-5-20"].contains(&String::from_utf16_lossy(&sid[..len as usize]).as_str()) { continue; }
        let mut path = [0u16;2048];
        let mut bytes = size_of_val(&path) as u32;
        match unsafe { RegGetValueW(list.0,sid.as_ptr(),w!("ProfileImagePath"),RRF_RT_REG_SZ,null_mut(),path.as_mut_ptr().cast(),&mut bytes) } {
            ERROR_SUCCESS => {}
            ERROR_FILE_NOT_FOUND => continue,
            status => return Err(code(status)),
        }
        let path = unsafe { text(path.as_ptr()) };
        names.extend(path.rsplit(['\\','/']).find(|part| !part.is_empty()).map(str::to_owned));
    }
    Ok(names)
}

fn computer_names() -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    // All of COMPUTER_NAME_FORMAT: NetBIOS name, host name and domain, for the computer and for a cluster.
    for format in 0..=7 {
        let mut name = [0u16;1024];
        let mut len = name.len() as u32;
        if unsafe { GetComputerNameExW(format,name.as_mut_ptr(),&mut len) } == 0 { return Err(io::Error::last_os_error()); }
        names.push(String::from_utf16_lossy(&name[..(len as usize).min(name.len())]));
    }
    Ok(names)
}

/// Every name that must not appear in the report. Without one of the lists the logs cannot be redacted.
fn known(desktop: HANDLE) -> io::Result<Known> {
    let mut own = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut own) } == 0 { return Err(io::Error::last_os_error()); }
    let own = unsafe { OwnedHandle::from_raw_handle(own) };
    let mut users = local_users()?;
    users.extend(profile_folders()?);
    let mut computers = computer_names()?;
    for token in [own.as_raw_handle(),desktop] {
        let (name, domain) = account(token)?;
        users.push(name);
        computers.push(domain);
    }
    let unique = |names: Vec<String>| names.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
    Ok(Known { users:unique(users), computers:unique(computers) })
}

#[link(name="ntdll")]
unsafe extern "system" { fn RtlGetVersion(info: *mut OSVERSIONINFOW) -> i32; }

fn windows_version() -> String {
    let mut info = OSVERSIONINFOW { dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32, ..Default::default() };
    unsafe { RtlGetVersion(&mut info); }
    let (mut revision, mut bytes) = (0u32,size_of::<u32>() as u32);
    unsafe { RegGetValueW(HKEY_LOCAL_MACHINE,w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),w!("UBR"),RRF_RT_REG_DWORD,null_mut(),
        (&raw mut revision).cast(),&mut bytes); }
    format!("{}.{}.{}.{revision}",info.dwMajorVersion,info.dwMinorVersion,info.dwBuildNumber)
}

fn now() -> zip::Stamp {
    let mut time = SYSTEMTIME::default();
    unsafe { GetLocalTime(&mut time); }
    [time.wYear,time.wMonth,time.wDay,time.wHour,time.wMinute,time.wSecond]
}

/// Whole lines from the last `limit` bytes of a log. The engine may be writing to it.
fn tail(path: &Path, limit: u64) -> io::Result<String> {
    settings::plain(path)?;
    let mut file = OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() { return Err(io::ErrorKind::InvalidInput.into()); }
    let start = meta.len().saturating_sub(limit);
    file.seek(SeekFrom::Start(start))?;
    let mut data = Vec::new();
    file.take(limit).read_to_end(&mut data)?;
    Ok(whole_lines(&data,start > 0).to_owned())
}

/// Half a line may hold half an address, which would not be recognized.
fn whole_lines(data: &[u8], cut: bool) -> String {
    let end = data.iter().rposition(|b| *b == b'\n').map_or(0,|at| at + 1);
    let start = if cut { data.iter().position(|b| *b == b'\n').map_or(end,|at| at + 1) } else { 0 };
    String::from_utf8_lossy(&data[start..end]).into_owned()
}

/// The end of a log. `older` continues it when it has just been started anew.
fn log(folder: &Path, name: &str, older: Option<&str>) -> io::Result<String> {
    settings::plain(folder)?;
    let read = |name: &str, limit| match tail(&folder.join(name),limit) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        result => result,
    };
    let recent = read(name,LOG_LIMIT)?;
    let left = LOG_LIMIT.saturating_sub(recent.len() as u64);
    let before = match older { Some(older) if left > 0 => read(older,left)?, _ => String::new() };
    Ok(before + &recent)
}

struct Part { name: &'static str, about: &'static str, content: Result<String,String> }

/// `redactor` is missing when the names to remove could not be read: free text is left out then.
fn parts(status: &Value, test: &Value, logs: &Path, windows: &str, redactor: Option<&Redactor>) -> Vec<Part> {
    let pretty = |value: &Value| serde_json::to_string_pretty(value).map_err(|_| "Yazılamadı.".to_owned());
    let redacted = |file: &str, older: Option<&str>| {
        let redactor = redactor.ok_or("Kişisel bilgiler güvenle ayıklanamadı.")?;
        // The message of the error could hold a path.
        let text = log(logs,file,older).map_err(|e| format!("Günlük okunamadı (hata {}).",e.raw_os_error().unwrap_or_default()))?;
        Ok(if text.is_empty() { NOTHING.to_owned() } else { redactor.text(&text) + "\n" })
    };
    let mut state = redact::status(status,redactor);
    state["windows_version"] = json!(windows);
    let test = if test.is_object() { pretty(&redact::connection_test(test,redactor)) } else { Ok(NOTHING.to_owned()) };
    vec![
        Part { name:"durum.json", about:"Sürümler, korumanın durumu ve sayaçlar", content:pretty(&state) },
        Part { name:"ayarlar.json", about:"Uygulama ayarları", content:pretty(&redact::settings(&status["settings"],&settings::defaults())) },
        Part { name:"baglanti-testi.json", about:"Uygulama açıldığından beri elle yapılan son bağlantı testi", content:test },
        Part { name:"uygulama-gunlugu.txt", about:"Uygulama günlüğünün sonu", content:redacted("app.log",Some("app.log.1")) },
        Part { name:"motor-gunlugu.txt", about:"Motor günlüğünün sonu", content:redacted("engine.log",None) },
    ]
}

/// The archive and whether a part is missing from it.
fn pack(mut parts: Vec<Part>, complete: bool, stamp: zip::Stamp) -> io::Result<(Vec<u8>,bool)> {
    let [year, month, day, hour, minute, _] = stamp;
    let mut intro = format!("sbypass hata raporu\nOluşturulma: {day:02}.{month:02}.{year} {hour:02}:{minute:02}\n\nsbypass bu dosyayı hiçbir yere göndermez. Masaüstünüz OneDrive ile eşitleniyorsa OneDrive dosyayı yükleyebilir. Paylaşmadan önce içine bakabilirsiniz.\n\nİçindekiler\n");
    for part in parts.iter().filter(|part| part.content.is_ok()) { intro += &format!("- {}: {}\n",part.name,part.about); }
    intro += "\nÇıkarılan bilgiler\nKullanıcı ve bilgisayar adları, klasör yolları, IP ve MAC adresleri, e-posta adresleri, SID'ler, uzun kimlik numaraları, gizli anahtarlar, imzacı adları ve ziyaret edilen site adları. Yerlerinde <yol>, <IP> veya <site> gibi işaretler durur. Discord, Roblox ve bilinen tarayıcıların imzacı adları, Discord ve Roblox test adresleri, bilinen engel sayfası ve genel DNS sunucularının adresleri kalır.\n";
    let missing: Vec<_> = parts.iter().filter_map(|part| Some((part.name,part.content.as_ref().err()?))).collect();
    if !missing.is_empty() || !complete {
        intro += "\nEklenemeyen bölümler\n";
        for (name, reason) in &missing { intro += &format!("- {name}: {reason}\n"); }
        if !complete { intro += "- Diğer dosyalardaki hata iletileri: Kişisel bilgiler güvenle ayıklanamadı.\n"; }
    }
    let partial = !missing.is_empty() || !complete;
    parts.retain(|part| part.content.is_ok());
    let mut files = vec![("OKU.txt",intro.as_bytes())];
    files.extend(parts.iter().filter_map(|part| Some((part.name,part.content.as_ref().ok()?.as_bytes()))));
    Ok((zip::archive(&files,stamp)?,partial))
}

/// The Desktop of the user of `token`, also when OneDrive or the user moved it.
fn desktop_folder(token: HANDLE) -> io::Result<PathBuf> {
    let mut raw: PWSTR = null_mut();
    let status = unsafe { SHGetKnownFolderPath(&FOLDERID_Desktop,KF_FLAG_DONT_VERIFY as u32,token,&mut raw) };
    let path = if status >= 0 && !raw.is_null() {
        let len = (0..).take_while(|at| unsafe { *raw.add(*at) } != 0).count();
        PathBuf::from(OsString::from_wide(unsafe { std::slice::from_raw_parts(raw,len) }))
    } else { PathBuf::new() };
    unsafe { CoTaskMemFree(raw.cast::<c_void>()); }
    if path.is_absolute() { Ok(path) } else { Err(io::Error::other("Masaüstü klasörü bulunamadı.")) }
}

/// Where the opened file or folder really is.
fn real_path(file: &File) -> io::Result<PathBuf> {
    let mut path = vec![0u16;32768];
    let len = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(),path.as_mut_ptr(),path.len() as u32,VOLUME_NAME_NT | FILE_NAME_OPENED) } as usize;
    match path.get(..len) {
        Some(path) if !path.is_empty() => Ok(OsString::from_wide(path).into()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Creates a new file directly in `folder`, never through a link and never over an existing file.
fn save(folder: &Path, stem: &str, data: &[u8]) -> io::Result<PathBuf> {
    // Without FILE_SHARE_DELETE the folder cannot be replaced while it is open.
    let pinned = OpenOptions::new().access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(folder)?;
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    if unsafe { GetFileInformationByHandleEx(pinned.as_raw_handle(),FileAttributeTagInfo,(&raw mut info).cast(),size_of_val(&info) as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Folders of OneDrive are reparse points as well. Only one that stands for another place has this bit.
    const NAME_SURROGATE: u32 = 0x2000_0000;
    if info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 ||
        info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 && info.ReparseTag & NAME_SURROGATE != 0 {
        return Err(io::Error::other("Masaüstü klasörü bir bağlantı."));
    }
    for attempt in 1..=20 {
        let path = folder.join(if attempt == 1 { format!("{stem}.zip") } else { format!("{stem}-{attempt}.zip") });
        // `create_new` fails for everything that exists, including links.
        let mut file = match OpenOptions::new().create_new(true).write(true).access_mode(GENERIC_WRITE | DELETE).share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            result => result?,
        };
        let result = (|| {
            if real_path(&file)?.parent() != Some(real_path(&pinned)?.as_path()) { return Err(io::Error::other("Masaüstü klasörü değişti.")); }
            file.write_all(data)?;
            file.sync_all()
        })();
        if result.is_err() {
            let delete = FILE_DISPOSITION_INFO { DeleteFile:true };
            unsafe { SetFileInformationByHandle(file.as_raw_handle(),FileDispositionInfo,(&raw const delete).cast(),size_of_val(&delete) as u32); }
        }
        return result.map(|()| path);
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

/// Saves with the rights of the user of `token`. They only apply to a thread of its own, which ends with them.
/// A panic there would end the whole app (`panic = "abort"`), so `save` may only return errors: no indexing, no unwrapping.
fn save_as(token: OwnedHandle, folder: PathBuf, stem: String, data: Vec<u8>) -> io::Result<PathBuf> {
    thread::Builder::new().spawn(move || {
        if unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) } == 0 { return Err(io::Error::last_os_error()); }
        save(&folder,&stem,&data)
    })?.join().map_err(|_| io::Error::other("Dosya yazılamadı."))?
}

/// Blocking. Returns the path of the report and whether a part is missing.
fn write(status: &Value, test: &Value, logs: &Path) -> io::Result<(PathBuf,bool)> {
    let token = discord::desktop_token(TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE)?;
    let folder = desktop_folder(token.as_raw_handle())?;
    let redactor = known(token.as_raw_handle()).ok().and_then(|known| Redactor::new(&known).ok());
    let stamp = now();
    let (data, partial) = pack(parts(status,test,logs,&windows_version(),redactor.as_ref()),redactor.is_some(),stamp)?;
    let [year, month, day, hour, minute, second] = stamp;
    let stem = format!("sbypass-rapor-{year}-{month:02}-{day:02}_{hour:02}-{minute:02}-{second:02}");
    Ok((save_as(token,folder,stem,data)?,partial))
}

struct Busy<'a>(&'a AtomicBool);
impl Drop for Busy<'_> { fn drop(&mut self) { self.0.store(false,Ordering::Release); } }

/// Creates the report from what is known already. The engine is not asked, so it may be stopped or hang.
pub async fn create(app: &AppHandle) -> Result<Value,String> {
    let state = app.state::<Shared>();
    if state.reporting.swap(true,Ordering::AcqRel) { return Err("Hata raporu zaten hazırlanıyor.".into()); }
    let _busy = Busy(&state.reporting);
    let status = crate::get_state(app.clone());
    let test = state.last_test.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let logs = state.runtime.lock().await.files.logs.clone();
    let (path, partial) = blocking(move || write(&status,&test,&logs).map_err(|e| format!("Hata raporu oluşturulamadı: {e}"))).await?;
    let file = path.file_name().map(|name| name.to_string_lossy().into_owned());
    *state.last_report.lock().unwrap_or_else(PoisonError::into_inner) = Some(path);
    Ok(json!({"file":file,"partial":partial}))
}

/// Shows the last report in its folder, with the rights of the user.
pub async fn reveal(app: &AppHandle) -> Result<(),String> {
    let path = app.state::<Shared>().last_report.lock().unwrap_or_else(PoisonError::into_inner).clone().ok_or("Henüz hata raporu yok.")?;
    blocking(move || {
        let show = || {
            let system = system_dir()?;
            let windows = system.parent().ok_or(io::ErrorKind::NotFound)?;
            let mut arguments = OsString::from("/select,\"");
            arguments.push(&path);
            arguments.push("\"");
            discord::run_as_desktop_user(&windows.join("explorer.exe"),windows,Some(&arguments))
        };
        show().map_err(|e: io::Error| format!("Klasör açılamadı: {e}"))
    }).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsStr, fs};

    struct Folder(PathBuf);
    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("sbypass-report-{name}-{}",std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Folder { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

    fn redactor() -> Redactor { Redactor::new(&Known { users:vec!["mehmet".into()], computers:vec!["MASA-ORNEK7".into()] }).unwrap() }

    #[test]
    fn a_report_never_replaces_a_file() {
        let folder = Folder::new("save");
        let first = save(&folder.0,"rapor",b"1").unwrap();
        let second = save(&folder.0,"rapor",b"2").unwrap();
        assert_eq!((first.file_name().unwrap(),second.file_name().unwrap()),(OsStr::new("rapor.zip"),OsStr::new("rapor-2.zip")));
        assert_eq!((fs::read(&first).unwrap(),fs::read(&second).unwrap()),(b"1".to_vec(),b"2".to_vec()));
        fs::remove_file(first).unwrap();
    }

    #[test]
    fn a_report_is_not_written_through_a_link() {
        let folder = Folder::new("link");
        let (target, link) = (folder.0.join("hedef"),folder.0.join("masaustu"));
        fs::create_dir(&target).unwrap();
        // A junction needs no rights.
        let made = std::process::Command::new("cmd").args(["/D","/C","mklink","/J"]).arg(&link).arg(&target).output().unwrap();
        assert!(made.status.success());
        assert!(save(&link,"rapor",b"1").is_err());
        assert_eq!(fs::read_dir(&target).unwrap().count(),0);
        fs::remove_dir(&link).unwrap();
        assert!(save(&folder.0.join("yok"),"rapor",b"1").is_err());
    }

    #[test]
    fn only_whole_lines_of_the_end_of_a_log_are_read() {
        assert_eq!(whole_lines(b"68.1.20\nbir\niki\n192.16",true),"bir\niki\n");
        assert_eq!(whole_lines(b"bir\niki\n",false),"bir\niki\n");
        for cut in [true,false] { assert_eq!(whole_lines(b"192.168.1",cut),""); }
        let folder = Folder::new("tail");
        fs::write(folder.0.join("app.log.1"),"eski\n").unwrap();
        fs::write(folder.0.join("app.log"),"yeni\n").unwrap();
        assert_eq!(log(&folder.0,"app.log",Some("app.log.1")).unwrap(),"eski\nyeni\n");
        assert_eq!(log(&folder.0,"engine.log",None).unwrap(),"");
        fs::write(folder.0.join("engine.log"),"satır\n".repeat(200_000)).unwrap();
        let end = log(&folder.0,"engine.log",None).unwrap();
        assert!(end.len() as u64 <= LOG_LIMIT && end.len() as u64 > LOG_LIMIT - 20 && end.starts_with("satır\n"));
    }

    #[test]
    fn logs_are_redacted_and_left_out_when_that_is_impossible() {
        let folder = Folder::new("parts");
        fs::write(folder.0.join("app.log"),"mehmet 192.0.2.7 hazır\n").unwrap();
        let status = json!({"app_version":"0.3.0","ui_error":"mehmet"});
        let content = |parts: &[Part], name: &str| parts.iter().find(|part| part.name == name).unwrap().content.clone();
        let redactor = redactor();
        let all = parts(&status,&Value::Null,&folder.0,"10.0.26100.1",Some(&redactor));
        assert_eq!(content(&all,"uygulama-gunlugu.txt").unwrap(),"<kullanıcı> <IP> hazır\n");
        assert_eq!(content(&all,"motor-gunlugu.txt").unwrap(),NOTHING);
        assert!(content(&all,"durum.json").unwrap().contains("10.0.26100.1"));
        assert!(!pack(all,true,now()).unwrap().1);
        let some = parts(&status,&Value::Null,&folder.0,"",None);
        assert!(content(&some,"uygulama-gunlugu.txt").is_err() && content(&some,"motor-gunlugu.txt").is_err());
        assert!(!content(&some,"durum.json").unwrap().contains("mehmet"));
        assert!(pack(some,false,now()).unwrap().1);
    }

    #[test]
    fn names_of_this_computer_can_be_read() {
        let mut token = null_mut();
        assert_ne!(unsafe { OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token) },0);
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let known = known(token.as_raw_handle()).unwrap();
        assert!(known.users.iter().any(|name| !name.is_empty()) && known.computers.iter().any(|name| !name.is_empty()));
        Redactor::new(&known).unwrap();
        assert!(windows_version().starts_with("10.0."));
    }
}
