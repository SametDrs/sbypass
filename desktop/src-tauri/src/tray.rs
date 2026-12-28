use serde_json::Value;
use std::sync::atomic::{AtomicBool,Ordering};
use tauri::{menu::{CheckMenuItem,Menu,MenuItem,PredefinedMenuItem}, tray::{MouseButton,MouseButtonState,TrayIconBuilder,TrayIconEvent}, AppHandle, Manager};
use crate::{autostart::xml_escape, settings, Phase, Shared};
use windows::{core::HSTRING, Data::Xml::Dom::XmlDocument, UI::Notifications::{ToastNotification,ToastNotificationManager}};

/// Shows a Windows toast.
pub fn notify(message: &str) -> windows::core::Result<()> {
    let doc = XmlDocument::new()?;
    let message = xml_escape(message);
    doc.LoadXml(&HSTRING::from(format!(r#"<toast duration="short"><visual><binding template="ToastGeneric"><text>sbypass</text><text>{message}</text></binding></visual></toast>"#)))?;
    let notification = ToastNotification::CreateToastNotification(&doc)?;
    ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from("com.sbypass.app"))?.Show(&notification)
}

pub fn show(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Id of the menu item, name of the profile and text.
const PROFILES: [(&str,&str,&str);4] = [("profile-discord","discord","Discord"),("profile-roblox","roblox","Roblox"),
    ("profile-browsers","browsers","Tarayıcılar"),("profile-custom","custom","Kendi uygulamaların")];

struct Profiles {
    items: Vec<(&'static str,CheckMenuItem<tauri::Wry>)>,
    /// A choice is being saved. The items are disabled until then.
    busy: AtomicBool,
}

/// Shows the saved profiles. Callers outside of `install` hold the runtime lock, so that an older state never comes last.
pub fn sync(app: &AppHandle, prefs: &Value) {
    let Some(profiles) = app.try_state::<Profiles>() else { return; };
    let on = settings::enabled_targets(prefs);
    let busy = profiles.busy.load(Ordering::Acquire);
    let own = prefs["custom_apps"].as_array().is_some_and(|apps| apps.iter().any(|app| app["enabled"] == true));
    for (profile, item) in &profiles.items {
        let _ = item.set_checked(on.contains(profile));
        let _ = item.set_enabled(!busy && (*profile != "custom" || own));
    }
}

/// The user clicked a profile. Runs on the main thread, which must not wait for the runtime lock.
fn choose(app: &AppHandle, id: &str) {
    let Some(profiles) = app.try_state::<Profiles>() else { return; };
    let Some(profile) = PROFILES.iter().find(|item| item.0 == id).map(|item| item.1) else { return; };
    // Windows has switched the check mark already.
    let Some(Ok(on)) = profiles.items.iter().find(|item| item.0 == profile).map(|item| item.1.is_checked()) else { return; };
    // The end of the running change corrects the check mark of this click.
    if profiles.busy.swap(true,Ordering::AcqRel) { return; }
    for (_, item) in &profiles.items { let _ = item.set_enabled(false); }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let result = crate::set_profile(&app,profile,on).await;
        {
            let rt = app.state::<Shared>().inner().runtime.lock().await;
            app.state::<Profiles>().busy.store(false,Ordering::Release);
            sync(&app,&rt.prefs);
        }
        if let Err(message) = result { crate::toast(&app,message).await; }
    });
}

pub fn install(app: &AppHandle, prefs: &Value) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app,"show","Göster",true,None::<&str>)?;
    let toggle = MenuItem::with_id(app,"toggle","Başlat",true,None::<&str>)?;
    let quit = MenuItem::with_id(app,"quit","Çıkış",true,None::<&str>)?;
    let mut items = Vec::new();
    for (id, profile, text) in PROFILES { items.push((profile,CheckMenuItem::with_id(app,id,text,true,false,None::<&str>)?)); }
    let menu = Menu::with_items(app,&[&show_item,&toggle,&PredefinedMenuItem::separator(app)?])?;
    for (_, item) in &items { menu.append(item)?; }
    menu.append_items(&[&PredefinedMenuItem::separator(app)?,&quit])?;
    let mut builder = TrayIconBuilder::with_id("sbypass").menu(&menu).show_menu_on_left_click(false).tooltip("sbypass · Kapalı");
    if let Some(icon) = app.default_window_icon() { builder = builder.icon(icon.clone()); }
    builder.on_tray_icon_event(|tray,event| {
        if matches!(event,TrayIconEvent::Click {button:MouseButton::Left,button_state:MouseButtonState::Up,..}) { show(tray.app_handle()); }
    }).on_menu_event(|app,event| match event.id.as_ref() {
        "show" => show(app),
        "toggle" => { let app=app.clone(); tauri::async_runtime::spawn(async move { let _ = crate::toggle(app).await; }); },
        "quit" => crate::begin_quit(app),
        id => choose(app,id),
    }).build(app)?;
    app.manage(toggle);
    app.manage(Profiles { items, busy:false.into() });
    sync(app,prefs);
    Ok(())
}

pub fn update(app: &AppHandle, phase: Phase, restart_pending: bool) {
    let (label,action) = match phase {
        Phase::Error if restart_pending => ("Yeniden başlatılacak","Yeniden başlatmayı iptal et"),
        Phase::Stopped => ("Kapalı","Başlat"), Phase::Starting => ("Bağlanıyor…","Başlatılıyor…"),
        Phase::Running => ("Koruma aktif","Durdur"), Phase::Stopping => ("Durduruluyor…","Durduruluyor…"),
        Phase::Error => ("Hata","Tekrar dene"),
    };
    if let Some(tray) = app.tray_by_id("sbypass") {
        let _ = tray.set_tooltip(Some(format!("sbypass · {label}")));
        if let Some(icon) = app.default_window_icon() {
            let mut pixels = icon.rgba().to_vec();
            let (w,h) = (icon.width(),icon.height());
            let radius = w.min(h) as f32 * 0.18;
            let color = match phase {
                Phase::Stopped => [91,100,117,255], Phase::Running => [61,220,151,255],
                Phase::Error => [255,93,108,255], _ => [245,181,68,255],
            };
            for y in 0..h {
                for x in 0..w {
                    if (x as f32 - (w as f32 - radius - 1.)).hypot(y as f32 - (h as f32 - radius - 1.)) <= radius {
                        let i = ((y*w+x)*4) as usize;
                        pixels[i..i+4].copy_from_slice(&color);
                    }
                }
            }
            let _ = tray.set_icon(Some(tauri::image::Image::new_owned(pixels,w,h)));
        }
    }
    if let Some(item) = app.try_state::<MenuItem<tauri::Wry>>() {
        let _ = item.set_text(action);
        let _ = item.set_enabled(!matches!(phase,Phase::Starting|Phase::Stopping));
    }
}
