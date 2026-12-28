//! Removes personal data from an error report. Structured data passes only when it is on a list; free text such as the
//! logs is searched for everything that looks personal. When in doubt more is removed than necessary.

use regex::{Captures, Regex};
use serde_json::{json, Map, Value};
use std::{borrow::Cow, net::{IpAddr, Ipv6Addr}};

pub const REMOVED: &str = "<çıkarıldı>";
const PATH: &str = "<yol>";
const SITE: &str = "<site>";
const SECRET: &str = "<gizli>";
const IP: &str = "<IP>";
const MAC: &str = "<MAC>";
const EMAIL: &str = "<e-posta>";
const SID: &str = "<SID>";
const USER: &str = "<kullanıcı>";
const COMPUTER: &str = "<bilgisayar>";
const SIGNER: &str = "<imzacı>";
const ID: &str = "<kimlik>";
const LONG_LINE: &str = "<uzun satır çıkarıldı>";
const MAX_LINE: usize = 8192;

/// The hosts of the connection test (`probe.rs`).
const HOSTS: &[&str] = &["discord.com","www.roblox.com"];
/// What the engine logs instead of a host name.
const NO_NAMES: &[&str] = &["","<unavailable>","<hidden>",SITE];
/// Block page of Türk Telekom and public resolvers.
const ADDRESSES: &[&str] = &["195.175.254.2","2a01:358:4014:a00::3",
    "1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4","9.9.9.9","149.112.112.112",
    "2606:4700:4700::1111","2606:4700:4700::1001","2001:4860:4860::8888","2001:4860:4860::8844","2620:fe::fe","2620:fe::9"];
const FILES: &[&str] = &["app.log","app.log.1","app.log.2","app.log.3","engine.log","settings.json","latest.json",
    "sbypass.exe","sbypass-engine.exe","windivert.dll","windivert64.sys","ipconfig.exe","schtasks.exe"];
const FOLDERS: &[&str] = &["system32","syswow64","drivers","logs","engine","update"];
/// Names in the packet filter that the engine logs.
const FILTER_FIELDS: &[&str] = &["tcp.payloadlength","tcp.payload","tcp.dstport","tcp.srcport","udp.payloadlength",
    "udp.payload","udp.dstport","udp.srcport","ip.dstaddr","ip.srcaddr","ip.protocol","ipv6.dstaddr","ipv6.srcaddr","ipv6.nexthdr"];
/// The signers of the built-in profiles (`target_profiles.cpp`). Any other may be the name of a person.
const SIGNERS: &[&str] = &["discord inc.","roblox corporation","google llc","microsoft corporation","mozilla corporation","brave software, inc.",
    "opera norway as"];
/// Accounts that every Windows has.
const COMMON_USERS: &[&str] = &["public","default","all users","default user","defaultuser0","administrator","guest",
    "defaultaccount","wdagutilityaccount","system"];

/// The only texts that structured data may contain.
const WORDS: &[&str] = &["","discord","roblox","active","observe","observe_divert","observe_sniff","off","none","badseq","badsum","ttl",
    "record_and_sni","sni_middle","first_byte","drop_discord_quic_443","reset_connections","keep","close_discord",
    "DEBUG","INFO","WARNING","ERROR","stopped","starting","running","stopping","error","idle","checking","downloading","installing",
    "ok","offline","no_resolver","dns","tcp","tls","certificate","not_applied",
    // Own applications
    "not_running","changed","missing","invalid","relative_path","network_path","device_path","invalid_path","not_found","access_denied","busy",
    "not_a_file","not_executable","app_alias","cloud_only","too_large","redirected","unsupported_volume","read_failed","duplicate",
    "invalid_signer","invalid_hash",
    // DNS learning
    "disabled","waiting","probing","confirming","learned","candidate","known_address","not_blocked","blocked_without_address","shared_hosting",
    "insufficient_evidence","captive_portal","no_reply","no_network","doh_unavailable","network_changed","rejected","aborted","manual_dns"];

const PROFILES: &[&str] = &["discord","roblox","browsers","custom"];
const PROFILE_COUNTERS: &[&str] = &["processes","tcp_flows","udp_flows","modified_connections","dns_fixes"];
const SETTINGS: &[(&str,&[&str])] = &[
    ("profiles",PROFILES),
    ("general",&["start_with_windows","start_minimized","auto_connect_on_start","minimize_to_tray","auto_fallback",
        "auto_detect_discord","launch_discord_on_start","on_stop_discord_action","log_level","auto_health_check",
        "diagnostics_mode","auto_update_check"]),
    ("process_match",&["verify_signature"]),
    ("engine",&["mode","pending_queue_timeout_ms","pending_queue_max_packets","flow_idle_timeout_s","ipv6","dns_fix","dns_learning","fake_mode"]),
    ("tcp_strategy",&["enabled","target_ports","split_mode","reverse_order"]),
    ("udp_strategy",&["mode"]),
    ("quic_strategy",&["mode"]),
];
const STATUS: &[&str] = &["engine_state","running","restart_pending","mode","ipv6"];
const CONFIG: &[&str] = &["tcp_enabled","split_mode","reverse_order","fake_mode","fake_ttl","quic_strategy","dns_fix","target_ports"];
/// A new counter of the engine has to be added here to appear in reports.
const COUNTERS: &[&str] = &["windivert_version_major","windivert_version_minor","uptime_ms","ping_ms","active_discord_processes",
    "active_discord_flows","active_discord_tcp_flows","active_discord_udp_flows","active_discord_ipv4_flows",
    "active_discord_ipv6_flows","active_non_discord_flows","socket_events_total","flow_events_total","packets_seen_total",
    "packets_discord_seen","packets_non_discord_passthrough","packets_unknown_passthrough","packets_invalid_passthrough",
    "packets_modified","packets_non_discord_modified","packets_modified_owner_unknown","tls_client_hellos_detected",
    "tls_client_hellos_sni_missing","tcp_packets_segmented","tcp_segments_injected","quic_packets_dropped_discord",
    "probe_hellos_modified","probe_hellos_rejected","dns_queries_seen","dns_queries_fixed","dns_doh_failures","dns_cache_hits",
    "dns_poison_replaced","dns_poison_dropped","bytes_discord_out","bytes_discord_in","pending_enqueued","pending_hit_discord",
    "pending_hit_non_discord","pending_timeout_passthrough","pending_overflow_passthrough"];

fn listed(list: &[&str], text: &str) -> bool { list.contains(&text.to_lowercase().as_str()) }

/// Numbers, switches and known words only.
fn scalar(value: &Value) -> Value {
    let pass = match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => true,
        Value::String(text) => WORDS.contains(&text.as_str()),
        Value::Array(items) => items.len() <= 64 && items.iter().all(Value::is_number),
        Value::Object(_) => false,
    };
    if pass { value.clone() } else { json!(REMOVED) }
}

/// The listed fields that exist, as far as `scalar` lets them pass.
fn pick(value: &Value, fields: &[&str]) -> Map<String,Value> {
    fields.iter().filter_map(|key| Some(((*key).to_owned(),scalar(value.get(key)?)))).collect()
}

/// A version such as "0.3.0".
fn version(value: &Value) -> Value {
    let Some(text) = value.as_str() else { return Value::Null; };
    let parts: Vec<_> = text.split('.').collect();
    let pass = (2..=3).contains(&parts.len()) && parts.iter().all(|part| (1..=5).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit()));
    json!(if pass { text } else { REMOVED })
}

/// Free text inside structured data. Without a redactor it is left out.
fn free(redactor: Option<&Redactor>, value: &Value) -> Value {
    match value.as_str() {
        None => Value::Null,
        Some("") => json!(""),
        Some(text) => json!(redactor.map_or_else(|| REMOVED.to_owned(),|r| r.text(text))),
    }
}

pub fn settings(prefs: &Value, defaults: &Value) -> Value {
    let mut out: Map<String,Value> = SETTINGS.iter().map(|(group,fields)| ((*group).to_owned(),Value::Object(pick(&prefs[group],fields)))).collect();
    // The values are paths and a name.
    for key in ["install_roots","required_signer"] {
        out["process_match"][format!("{key}_is_default")] = json!(prefs["process_match"][key] == defaults["process_match"][key]);
    }
    // Not which applications these are.
    out.insert("custom_apps".into(),apps(&prefs["custom_apps"],|app| {
        let mut kept = pick(app,&["enabled"]);
        kept.insert("signed".into(),json!(app["signer"].is_string()));
        kept
    }));
    Value::Object(out)
}

fn apps(list: &Value, kept: impl Fn(&Value) -> Map<String,Value>) -> Value {
    list.as_array().into_iter().flatten().take(16).map(|app| Value::Object(kept(app))).collect()
}

/// `status` is the snapshot that the UI shows.
pub fn status(status: &Value, redactor: Option<&Redactor>) -> Value {
    let mut out = pick(status,STATUS);
    // Without an answer of the engine the snapshot is filled in by the app.
    let live = status["cmd"] == "get_status";
    out.insert("app_version".into(),version(&status["app_version"]));
    out.insert("engine_answers".into(),json!(live));
    // The engine is only released together with the app, under the same version.
    out.insert(if live {"engine_version"} else {"engine_version_expected"}.into(),
        version(&status[if live {"engine_version"} else {"app_version"}]));
    for key in ["ui_error","ui_warning","last_error","last_warning"] { out.insert(key.into(),free(redactor,&status[key])); }
    out.insert("config".into(),Value::Object(pick(&status["config"],CONFIG)));
    out.insert("stats".into(),Value::Object(pick(&status["stats"],COUNTERS)));
    let profiles = PROFILES.iter().filter_map(|name| Some(((*name).to_owned(),Value::Object(pick(status["profiles"].get(name)?,PROFILE_COUNTERS))))).collect();
    out.insert("profiles".into(),Value::Object(profiles));
    out.insert("custom_apps".into(),apps(&status["custom_apps"],|app| pick(app,&["state","detail"])));
    out.insert("dns_learning".into(),Value::Object(pick(&status["dns_learning"],&["state","learned_addresses","last_result"])));
    let mut update = pick(&status["update"],&["stage","percent"]);
    update.insert("version".into(),version(&status["update"]["version"]));
    update.insert("error".into(),free(redactor,&status["update"]["error"]));
    out.insert("update".into(),Value::Object(update));
    Value::Object(out)
}

/// `test` holds the last `result` and a newer `error`, if any. Both have the time in seconds.
pub fn connection_test(test: &Value, redactor: Option<&Redactor>) -> Value {
    let mut out = Map::new();
    let result = &test["result"];
    if result.is_object() {
        let profiles: Vec<_> = result["profiles"].as_array().into_iter().flatten().take(8).map(|item| pick(item,&["id","outcome","fixed"])).collect();
        let mut kept = pick(result,&["time"]);
        kept.insert("profiles".into(),json!(profiles));
        kept.insert("suggestion".into(),Value::Object(pick(&result["suggestion"],&["split_mode","reverse_order","active"])));
        kept.insert("note".into(),free(redactor,&result["note"]));
        out.insert("result".into(),Value::Object(kept));
    }
    if test["error"].is_object() {
        let mut kept = pick(&test["error"],&["time"]);
        kept.insert("message".into(),free(redactor,&test["error"]["message"]));
        out.insert("error".into(),Value::Object(kept));
    }
    Value::Object(out)
}

/// Names that identify this computer and its users, wherever they appear.
#[derive(Default)]
pub struct Known { pub users: Vec<String>, pub computers: Vec<String> }

pub struct Redactor {
    path: Regex, kept: Regex, os_error: Regex, short: Regex, field: Regex, signer: Regex, header: Regex, secret: Regex, bearer: Regex, url: Regex,
    email: Regex, sid: Regex, mac: Regex, host: Regex, version: Regex, installer: Regex, v6: Regex, clock: Regex, v4: Regex,
    id: Regex, long: Regex, invisible: Regex, names: Vec<(Regex,&'static str)>,
    /// Finds quickly that a line holds none of the names.
    any_name: Option<Regex>,
}

impl Redactor {
    pub fn new(known: &Known) -> Result<Self,regex::Error> {
        // A path separator as it is, doubled by escaping, or percent-encoded.
        const SEP: &str = r"(?:[\\/]|%5c|%2f)+";
        const SHORT: &str = r"[^\s\\/:*?\x22'<>|,;=()\[\]]+~\d{1,6}(?:\.[\p{L}\p{N}_-]{1,3})?";
        const QUOTED: &str = r#"\\*"(?:[^"\\]|\\.)*"?|\\*'[^']*'?"#;
        let mut names = Vec::new();
        for (list, mark) in [(&known.computers,COMPUTER),(&known.users,USER)] {
            for name in variants(list) { names.push((Regex::new(&format!("(?i){}",regex::escape(&name)))?,mark)); }
        }
        let any = names.iter().map(|(name,_)| name.as_str()).collect::<Vec<_>>().join("|");
        Ok(Self {
            path: Regex::new(&format!(concat!(r"(?i)",
                // Drive, `file:` address, or a profile folder without its drive.
                r"(?:^|[^\p{{L}}\p{{N}}]|%[0-9a-f]{{2}})(?P<a>(?:[\\/]{{2,}}[?.][\\/]+)?[a-z](?::|%3a){sep}|file:{sep}|(?:users|documents and settings|home){sep}[^\s\\/])",
                // Network share or device, both ways to write it. `://` belongs to a web address.
                r"|(?P<b>\\{{2,}}(?:[?.]\\+)?[^\s\\\x22]|\\\?\?\\+[^\s\\]|[\\/]+device[\\/]+[^\s\\/])",
                r"|(?:^|[^:/])(?P<c>/{{2,}}(?:[?.]/+)?[^\s/\x22])",
                // Folder of the user through a variable.
                r"|(?P<d>%[a-z0-9_()]+%[\\/]+|~[\\/]+)",
                // Relative path that starts with a short name such as MEHMET~1.
                r"|(?P<e>{short}{sep})"),sep=SEP,short=SHORT))?,
            kept: Regex::new(r"(?i)^[a-z]:[\\/]+(?:windows|program files[\\/]+sbypass|programdata[\\/]+sbypass)(?P<tail>(?:[\\/]+[a-z0-9_.-]+)*)")?,
            os_error: Regex::new(r"(?i)\s*\(os error -?\d+\)[\s.,;)]*$")?,
            field: Regex::new(&format!(r#"(?i)\b(?P<key>(?:qname|sni|host|hostname|server_name|domain)\s*[=:]\s*)(?P<value>{QUOTED}|[^\s,;"']+)"#))?,
            short: Regex::new(SHORT)?,
            signer: Regex::new(&format!(r#"(?i)\b(?P<key>(?:subject|issuer|publisher|signer(?:[_ ]?(?:name|subject))?)[\\"']*\s*[=:]\s*)(?P<value>{QUOTED}|.+)"#))?,
            header: Regex::new(r"(?i)(?P<key>(?:authorization|cookie)[\\\x22']*\s*[=:]).*")?,
            // A password may hold any character, so without quotes everything up to the end of the line goes.
            secret: Regex::new(&format!(concat!(r"(?i)(?P<key>(?:token|secret|password|passwd|pwd|passphrase|parola|[şs][iİ]fre|api[_ -]?key|private[_ -]?key",
                r"|credential|signature|session[_ -]?id)\p{{L}}*[\\\x22']*\s*[=:]\s*)(?P<value>{}|.+)"),QUOTED))?,
            bearer: Regex::new(r"(?i)\b(?P<key>bearer|basic)\s+[a-z0-9._~+/=-]{6,}")?,
            url: Regex::new(r#"(?i)[a-z][a-z0-9+.-]*://[^\s"<>]*"#)?,
            email: Regex::new(r#"[^\s"'<>(),:;=\[\]{}|\\/]+(?:@|%40)\[?[^\s"'<>(),:;=\[\]{}|\\/]+"#)?,
            sid: Regex::new(r"(?i)S-\d+-(?:0x[0-9a-f]+|\d+)(?:-\d+)+")?,
            mac: Regex::new(r"(?i)[0-9a-f]{2}(?:-[0-9a-f]{2}){5,}|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}")?,
            host: Regex::new(r"[\p{L}\p{M}\p{N}_-]+(?:\.[\p{L}\p{M}\p{N}_-]+)+")?,
            version: Regex::new(r"^v?\d+(?:\.\d+)*\p{L}{0,3}$")?,
            installer: Regex::new(r"(?i)^sbypass-\d+\.\d+\.\d+-setup\.exe$")?,
            v6: Regex::new(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*(?P<zone>%[\p{L}\p{N}_.-]+)?")?,
            clock: Regex::new(r"^\d{1,2}:\d{2}:\d{2}(?:\.\d+)?$")?,
            v4: Regex::new(r"\d{1,3}(?:[.-]\d{1,3}){3}")?,
            // Accounts, servers and messages of Discord have such numbers.
            id: Regex::new(r"[0-9]{17,}")?,
            long: Regex::new(r"[A-Za-z0-9+/_-]{12,}={0,2}")?,
            invisible: Regex::new(r"[\p{Cc}\p{Cf}]")?,
            any_name: if any.is_empty() { None } else { Some(Regex::new(&any)?) },
            names,
        })
    }

    /// Redacts text line by line.
    pub fn text(&self, text: &str) -> String {
        text.lines().map(|line| self.line(line)).collect::<Vec<_>>().join("\n")
    }

    fn line(&self, line: &str) -> String {
        if line.len() > MAX_LINE { return LONG_LINE.into(); }
        let once = self.pass(&self.invisible.replace_all(line," "));
        // Something only found the second time means that the rules got in each other's way: better no line at all.
        if self.pass(&once) == once { once } else { REMOVED.into() }
    }

    fn pass(&self, line: &str) -> String {
        // Paths come first: they may hold anything else, and what is left of one could not be recognized any more.
        let mut text = self.short.replace_all(&self.paths(line),PATH).into_owned();
        text = self.field.replace_all(&text,|found: &Captures<'_>| {
            let value = &found["value"];
            let bare = value.trim_matches(['\\','"','\'']);
            if listed(HOSTS,bare) || NO_NAMES.contains(&bare) || bare == "." { return found[0].to_owned(); }
            hidden(found,SITE)
        }).into_owned();
        text = self.signer.replace_all(&text,|found: &Captures<'_>| {
            let bare = found["value"].trim().trim_matches(['\\','"','\'']);
            if bare.is_empty() || listed(SIGNERS,bare) { found[0].to_owned() } else { hidden(found,SIGNER) }
        }).into_owned();
        text = self.header.replace_all(&text,format!("${{key}}{SECRET}")).into_owned();
        text = self.secret.replace_all(&text,|found: &Captures<'_>| hidden(found,SECRET)).into_owned();
        text = self.bearer.replace_all(&text,format!("${{key}} {SECRET}")).into_owned();
        text = self.url.replace_all(&text,|found: &Captures<'_>| address(&found[0])).into_owned();
        for (rule, mark) in [(&self.email,EMAIL),(&self.sid,SID),(&self.mac,MAC)] { text = rule.replace_all(&text,mark).into_owned(); }
        text = replace(&self.host,&text,|name| {
            // Digits only: a version, a number, or an IPv4 address for the rule below.
            let pass = [HOSTS,FILES,FILTER_FIELDS].iter().any(|list| listed(list,name)) || self.version.is_match(name) || self.installer.is_match(name);
            (!pass).then_some(SITE)
        });
        text = self.v6.replace_all(&text,|found: &Captures<'_>| {
            let whole = &found[0];
            let core = whole.trim_end_matches(['.',':']);
            let pass = found.name("zone").is_none() && (core.is_empty() || self.clock.is_match(core) || allowed(whole) || allowed(core));
            if pass { whole.to_owned() }
            else {
                let mark = if core.len() == 17 && core.split(':').count() == 6 { MAC } else { IP };
                format!("{mark}{}",if found.name("zone").is_none() { &whole[core.len()..] } else { "" })
            }
        }).into_owned();
        text = replace(&self.v4,&text,|address| (!allowed(address)).then_some(IP));
        text = self.id.replace_all(&text,ID).into_owned();
        text = replace(&self.long,&text,|token| {
            if WORDS.contains(&token) { return None; }
            let mixed = token.bytes().any(|b| b.is_ascii_digit()) && token.bytes().any(|b| b.is_ascii_alphabetic());
            if token.len() == 12 && mixed && token.bytes().all(|b| b.is_ascii_hexdigit()) { Some(MAC) }
            else { (token.len() >= 40 || token.len() >= 20 && mixed).then_some(SECRET) }
        });
        if self.any_name.as_ref().is_some_and(|any| any.is_match(&text)) {
            for (name, mark) in &self.names { text = whole_words(name,&text,mark); }
        }
        text
    }

    fn paths(&self, line: &str) -> String {
        let mut out = String::new();
        let mut at = 0;
        while let Some(found) = self.path.captures_at(line,at) {
            let Some(start) = ["a","b","c","d","e"].iter().find_map(|name| found.name(name)) else { break; };
            let mut end = path_end(line,start.end());
            if let Some(error) = self.os_error.find(&line[start.end()..end]) { end = start.end() + error.start(); }
            out.push_str(&line[at..start.start()]);
            out.push_str(&self.path(&line[start.start()..end]));
            at = end;
        }
        out + &line[at..]
    }

    /// Only the folders of Windows and of the app itself, down to known names, stay readable.
    fn path<'a>(&self, path: &'a str) -> Cow<'a,str> {
        let Some(found) = self.kept.captures(path) else { return PATH.into(); };
        let rest = &path[found[0].len()..];
        let known = found["tail"].split(['\\','/']).filter(|part| !part.is_empty()).map(|part| part.trim_end_matches('.'))
            .all(|part| [FOLDERS,FILES].iter().any(|list| listed(list,part)) || self.installer.is_match(part));
        // Without a separator the rest is the sentence around the path.
        let ended = !rest.contains(['\\','/','%']) && !rest.starts_with(|c: char| c.is_alphanumeric() || "_-~.".contains(c));
        if known && ended { path.into() } else { PATH.into() }
    }
}

/// Where a path that contains `from` ends at the latest. File names may have spaces, so a sentence after it is included.
fn path_end(line: &str, from: usize) -> usize {
    let rest = &line[from..];
    rest.char_indices().find(|(at,c)| match c {
        '"' | '<' | '>' | '|' | '*' | '?' => true,
        ':' => !rest[at+1..].starts_with(['\\','/','%']),
        _ => false,
    }).map_or(line.len(),|(at,_)| from + at)
}

/// Keeps the scheme and host of a known host. Everything after them may tell what was requested.
fn address(url: &str) -> String {
    const HIDDEN: &str = "<adres>";
    let bare = url.trim_end_matches([')','.',',',';',':','\'']);
    let after = &url[bare.len()..];
    let Some((scheme,rest)) = bare.split_once("://") else { return format!("{HIDDEN}{after}"); };
    let (host, path) = rest.split_at(rest.find(['/','?','#','\\']).unwrap_or(rest.len()));
    let name = match host.rsplit_once(':') {
        Some((name,port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    if !listed(HOSTS,name) && !allowed(name) { return format!("{HIDDEN}{after}"); }
    let path = if ["","/","/dns-query","/resolve"].contains(&path) { path } else { "/…" };
    format!("{scheme}://{host}{path}{after}")
}

fn allowed(address: &str) -> bool {
    let canonical = |text: &str| text.parse::<IpAddr>().ok().map(|ip| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6),IpAddr::V4),
        v4 => v4,
    });
    canonical(address).is_some_and(|ip| ip != IpAddr::V6(Ipv6Addr::UNSPECIFIED) && ADDRESSES.iter().any(|known| canonical(known) == Some(ip)))
}

/// `mark` instead of the value, in quotes when that had some: a second pass has to find the same end of it.
fn hidden(found: &Captures<'_>, mark: &str) -> String {
    let quote = if found["value"].contains(['"','\'']) {"\""} else {""};
    format!("{}{quote}{mark}{quote}",&found["key"])
}

fn replace(rule: &Regex, text: &str, mark: impl Fn(&str) -> Option<&'static str>) -> String {
    rule.replace_all(text,|found: &Captures<'_>| mark(&found[0]).map_or_else(|| found[0].to_owned(),str::to_owned)).into_owned()
}

/// Every way a name may be written, the longest first.
fn variants(names: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for name in names {
        let name = name.trim();
        // A profile folder may be called "name.COMPUTER", a full name has several words.
        for part in std::iter::once(name).chain(name.split([' ','.']).filter(|part| part.chars().count() >= 3)) {
            if part.is_empty() || listed(COMMON_USERS,part) { continue; }
            // The upper and lower case of the Turkish i differ from what a case-insensitive search knows.
            for text in [part.to_owned(),part.to_lowercase(),part.to_uppercase(),part.replace('i',"İ"),part.replace('ı',"I"),part.replace('I',"ı"),part.replace('İ',"i")] {
                let mut units = [0;2];
                let escaped: String = text.chars().map(|c| if c.is_ascii() { c.to_string() }
                    else { c.encode_utf16(&mut units).iter().map(|unit| format!("\\u{unit:04x}")).collect() }).collect();
                out.extend([text,escaped]);
            }
        }
    }
    out.sort_by(|a,b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    out
}

/// Replaces a name that is not a part of a longer word, with digits after it. Marks stay as they are.
fn whole_words(name: &Regex, text: &str, mark: &str) -> String {
    let mut out = String::new();
    let mut at = 0;
    let mut from = 0;
    while let Some(found) = name.find_at(text,from) {
        let mut end = found.end();
        // A short name with a digit is rather something like "x64".
        if found.as_str().chars().count() >= 3 { end = text.len() - text[end..].trim_start_matches(char::is_numeric).len(); }
        let (before, after) = (text[..found.start()].chars().next_back(),text[end..].chars().next());
        if before.is_some_and(char::is_alphanumeric) || after.is_some_and(char::is_alphanumeric) || marked(text,found.start()) {
            from = found.start() + text[found.start()..].chars().next().map_or(1,char::len_utf8);
            continue;
        }
        out.push_str(&text[at..found.start()]);
        out.push_str(mark);
        at = end;
        from = at;
    }
    out + &text[at..]
}

/// True inside one of the marks this module writes.
fn marked(text: &str, at: usize) -> bool {
    const MARKS: &[&str] = &[REMOVED,PATH,SITE,SECRET,IP,MAC,EMAIL,SID,USER,COMPUTER,SIGNER,ID,"<adres>"];
    text[..at].rfind('<').is_some_and(|start| MARKS.iter().any(|mark| text[start..].starts_with(mark) && at < start + mark.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redactor() -> Redactor {
        let names = |list: &[&str]| list.iter().map(|name| (*name).to_owned()).collect();
        Redactor::new(&Known {
            users: names(&["Işık Örnek","zeynep","deneme.kisi","Public","kullanıcı"]),
            computers: names(&["MASA-ORNEK7","ornekag.lan"]),
        }).unwrap()
    }

    /// Everything in `secrets` must be gone from the redacted `text`.
    fn gone(text: &str, secrets: &[&str]) -> String {
        let out = redactor().text(text);
        for secret in secrets { assert!(!out.to_lowercase().contains(&secret.to_lowercase()),"{secret:?} left in {out:?}"); }
        out
    }
    #[track_caller]
    fn same(text: &str) { assert_eq!(redactor().text(text),text); }

    #[test]
    fn profile_paths_go_in_every_notation() {
        for path in [r"C:\Users\mehmet can\Belgeler\Gizli İş\not.txt", r"C:\\Users\\mehmet can\\Belgeler\\Gizli İş", "C:/Users/mehmet can/Gizli İş/not.txt",
            r"c:\uSERS\MEHMET CAN\Gizli İş", r"C:\Users\MEHMET~1\GIZLI~1\not.txt", r"C:\DOCUME~1\MEHMET~1\Gizli", r"D:\Mehmet\Gizli",
            r"\\sunucu\mehmet$\Gizli İş\not.txt", r"\\\\sunucu\\mehmet\\Gizli", "//sunucu/mehmet/Gizli İş", r"\\?\C:\Users\mehmet can\Gizli",
            r"\\?\UNC\sunucu\mehmet\Gizli", r"\??\C:\Users\mehmet\Gizli", r"\??\UNC\sunucu\mehmet\Gizli", r"\\.\C:\Users\mehmet\Gizli",
            r"\Device\HarddiskVolume3\Mehmet\Gizli", r"\Users\mehmet can\Gizli İş", r"Users\mehmet can\Gizli İş", "file:///C:/Users/mehmet can/Gizli İş",
            "file://sunucu/mehmet/Gizli İş", "file:///C:/Users/mehmet%20can/Gizli", "C%3A%5CUsers%5Cmehmet%20can%5CGizli", r"%USERPROFILE%\Mehmet Gizli\x",
            r"C:\Windows\..\Users\mehmet\Gizli", r"C:\ProgramData\sbypass\..\..\Mehmet\Gizli", r"C:\WindowsMehmet\Gizli", r"C:\Windows Mehmet\Gizli",
            r"C:\Windows\Temp\mehmet-gizli.txt", r"C:\Program Files\Mehmet\Gizli", r"C:\ProgramData\sbypass\logs\engine.log D:\Mehmet\Gizli"] {
            for text in [format!("Yol açılamadı: {path}"),format!("Yol açılamadı: \"{path}\" kapalı"),format!("path={path}")] {
                let out = gone(&text,&["mehmet","gizli","sunucu","can\\","not.txt"]);
                assert!(out.contains(PATH),"{out}");
            }
        }
    }

    #[test]
    fn text_around_a_path_stays_where_its_end_is_clear() {
        let r = redactor();
        assert_eq!(r.text(r"Yol: C:\Users\ayşe\x y.txt (os error 5)"),"Yol: <yol> (os error 5)");
        assert_eq!(r.text(r"C:\Users\ayşe\x.txt: Erişim engellendi. (os error 5)"),"<yol>: Erişim engellendi. (os error 5)");
        assert_eq!(r.text(r#"a "C:\Users\ayşe" b "D:\x y" c"#),r#"a "<yol>" b "<yol>" c"#);
        assert_eq!(r.text(r"C:\Users\ayşe C:\Users\fatma\x"),"<yol>");
        // A folder may be named like an error.
        assert_eq!(r.text(r"C:\x (os error 5)\ayşe"),"<yol>");
    }

    #[test]
    fn paths_of_the_app_and_windows_stay() {
        for text in [r"C:\ProgramData\sbypass\logs\engine.log", r"C:\Windows\System32\ipconfig.exe erişilemedi", r"D:\Program Files\sbypass\engine\WinDivert64.sys",
            r"Güvensiz yol reddedildi: C:\ProgramData\sbypass\settings.json", r"C:\ProgramData\sbypass\update\sbypass-0.3.0-setup.exe"] { same(text); }
        assert_eq!(redactor().text(r"C:\PROGRA~3\sbypass"),PATH);
    }

    #[test]
    fn names_go_in_any_case_but_not_inside_words() {
        let r = redactor();
        assert_eq!(r.text("ZEYNEP, zeynep_2 ve Zeynep'in"),"<kullanıcı>, <kullanıcı>_2 ve <kullanıcı>'in");
        assert_eq!(r.text(r"MASA-ORNEK7\zeynep | masa-ornek7"),r"<bilgisayar>\<kullanıcı> | <bilgisayar>");
        assert_eq!(r.text("zeynepler Public"),"zeynepler Public");
        assert_eq!(r.text("zeynep123, Zeynep2024'ün zeynep1x"),"<kullanıcı>, <kullanıcı>'ün zeynep1x");
        for name in ["Işık Örnek","IŞIK ÖRNEK","ışık örnek","işik","Örnek",r"I\u015f\u0131k",r"\u00D6rnek"] { assert!(r.text(&format!("[{name}]")).contains(USER),"{name}"); }
        // A name that is also the word of a mark does not break the marks.
        assert_eq!(r.text("zeynep kullanıcı"),"<kullanıcı> <kullanıcı>");
    }

    #[test]
    fn identifiers_go() {
        gone("sid S-1-5-21-1004336348-1177238915-682003330-1001, s-1-12-1-11-22-33",&["1004336348","1001","11-22"]);
        for mac in ["00-1B-44-11-3A-B7","00:1b:44:11:3a:b7","001b.4411.3ab7","001B44113AB7"] { assert_eq!(redactor().text(&format!("mac={mac}.")),"mac=<MAC>.","{mac}"); }
        for mail in ["a.b+c@example.org","çiğdem@örnek.com.tr","a.b%40example.org","ab@[192.0.2.4]"] { gone(&format!("<{mail}>"),&["a.b","çiğdem","ab@","example","örnek","192"]); }
    }

    #[test]
    fn addresses_go_except_the_known_ones() {
        for ip in ["192.168.1.20","10.0.0.5","127.0.0.1","0.0.0.0","203.0.113.77","11.1.1.1","1.1.1.12","1.1.1.123","195.175.254.20","192.168.001.020","85-105-10-20",
            "fe80::1c2d:3e4f:5a6b:7c8d%12","fe80::1%Ethernet","2001:db8::5","2001:DB8:0:0:0:0:0:5","::ffff:192.168.1.20","::1","2606:4700:4700::1112","fe80:12:34:56:78:9a:bc:de"] {
            for text in [format!("remote={ip}"),format!("remote=[{ip}]:443 x"),format!("{ip}:443, {ip}."),format!("({ip}/24)")] {
                let out = gone(&text,&[ip]);
                assert!(out.contains(IP) || out.contains(MAC),"{out}");
                assert!(!out.contains("192") && !out.contains("5a6b") && !out.contains("Ethernet"),"{out}");
            }
        }
        for ip in ADDRESSES { for text in [format!("resolver={ip} stage"),format!("[{ip}]:443"),format!("Adres: {ip}.")] { same(&text); } }
        same("::ffff:195.175.254.2");
    }

    #[test]
    fn site_names_go_except_the_test_hosts() {
        for name in ["example.org","sub.example.com.tr","xn--rnek-5qa.com","örnek.com","gateway.discord.gg","cdn.discord.com","discord.com.example.org",
            "notdiscord.com","roblox.com","a_b.example.org","20.1.168.192.in-addr.arpa","b.a.9.8.ip6.arpa","1.co"] {
            for text in [format!("sni={name}"),format!("dns qname=\"{name}\" qtype=1"),format!("{name}: engellendi"),format!("https://{name}/yol?q=1"),format!("({name}.)")] {
                gone(&text,&[name,"example","arpa","yol?"]);
            }
        }
        // Names without a dot are only recognizable by their field.
        for value in ["nas","ev-sunucusu",r#"a\"b"#] { gone(&format!("dns qname=\"{value}\" qtype=1"),&[value,"nas","sunucu"]); }
        for text in ["discord.com=ok, www.roblox.com=tls","sni=\"discord.com\" x","sni=\"<hidden>\" x","url (https://discord.com/).","https://1.1.1.1/dns-query: x"] { same(text); }
        assert_eq!(redactor().text("https://1.1.1.1/dns-query?name=example.org)"),"https://1.1.1.1/…)");
        assert_eq!(redactor().text("(https://zeynep:x@discord.com/a)"),"(<adres>)");
    }

    #[test]
    fn secrets_go() {
        for text in ["token=abc123","access_token: abc123","\"token\":\"abc123 abc123\"",r#"{\"api_key\":\"abc123\"}"#,"Authorization: Bearer abc123","Cookie: a=abc123; b=abc123",
            "parola = abc123","bearer abc123","x eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhYmMxMjMifQ.abc123","ghp_abc123abc123abc123abc123","9f86d081abc123659a2feaa0c55ad015","550e8400-abc1-41d4-a716-44665544abc123"] {
            gone(text,&["abc123","eyJ","ghp","9f86","550e"]);
        }
    }

    #[test]
    fn secrets_of_several_words_go() {
        for text in ["parola: çok gizli, uzun & kelime","Wi-Fi parolası = çok gizli kelime","password=\"çok gizli\" ","{\"password\":\"çok gizli\"}","ŞİFRE: çok gizli kelime",
            "api key: çok gizli","token='çok gizli' x"] {
            assert!(gone(text,&["çok","gizli ","kelime"]).contains(SECRET),"{text}");
        }
    }

    #[test]
    fn long_numbers_go() {
        for id in ["80351110224678912","175928847299117063","1234567890123456789","12345678901234567890"] {
            for text in [format!("id {id}"),format!("a-{id}"),format!("<@{id}>"),format!("channels/{id}/x")] { gone(&text,&[id,&id[4..]]); }
        }
        same("bytes=1234567890123456 at 1790000000");
    }

    #[test]
    fn signers_go_except_the_built_in_ones() {
        assert_eq!(redactor().text(r#"profile-signer-mismatch path="C:\\Users\\x\\update.exe" subject="Ahmet Yılmaz""#),r#"profile-signer-mismatch path="<yol>" subject="<imzacı>""#);
        for text in ["subject=Ahmet Yılmaz, Ltd. Şti.",r#"subject="OOO \"Ahmet\" Yılmaz" x"#,"signer: Ahmet Yılmaz",r#"{"signer":"Ahmet Yılmaz"}"#,"signer_name='Ahmet Yılmaz'",
            r#"subject="Discord Inc. Ahmet Yılmaz""#] { gone(text,&["ahmet","yılmaz"]); }
        for name in ["Discord Inc.","Roblox Corporation","Google LLC","Microsoft Corporation","Mozilla Corporation","Brave Software, Inc.","Opera Norway AS"] {
            same(&format!("profile-signer-mismatch subject=\"{name}\""));
        }
        same("subject=\"\"");
    }

    #[test]
    fn short_names_go_without_a_drive() {
        for text in [r"MEHMET~1\GIZLI~1\not.txt",r"dosya: MEHMET~1\Gizli İş\not.txt","MEHMET~1","(GIZLI~12.TXT)","MEHMET~1/Gizli"] {
            assert!(gone(text,&["mehmet","gizli","not.txt","~1"]).contains(PATH),"{text}");
        }
        same("yaklaşık ~5 ms");
    }

    #[test]
    fn lines_of_the_app_and_the_engine_stay_useful() {
        for text in ["1790000000 [INFO] Motor hazır.",
            "1790000000 [WARNING] Motor durumu alınamadı: Motor yanıtı zaman aşımına uğradı.",
            "1790000000 [INFO] Yeni sürüm bulundu: 0.3.0",
            "2026-12-28T14:30:12.345Z WinDivert NETWORK filter=(tcp and (tcp.DstPort == 443) and tcp.PayloadLength > 0 and tcp.Payload[0] == 0x16)",
            "2026-12-28T14:30:12.345Z doh resolver=1.1.1.1 stage=headers http_status=503 winhttp_error=12002",
            "2026-12-28T14:30:12.345Z dns summary queries_seen=1234567 queries_fixed=15 non_target_passthrough=123456",
            "2026-12-28T14:30:12.345Z probe tls split id=7 split_mode=record_and_sni(requested) fake=badseq(sent) segments_sent=3/3",
            r#"2026-12-28T14:30:12.345Z engine start args="--active" "--log-file" "C:\\ProgramData\\sbypass\\logs\\engine.log" "--client-sid" "<redacted>" "--discord-quic" "drop_discord_quic_443" ipv6=true dns_fix=true"#] { same(text); }
        assert_eq!(redactor().text("tls split pid=77 remote=[2001:db8::7]:443 sni=\"gateway.discord.gg\" split_mode=sni_middle"),
            "tls split pid=77 remote=[<IP>]:443 sni=\"<site>\" split_mode=sni_middle");
    }

    #[test]
    fn odd_lines_are_safe() {
        assert_eq!(redactor().text(&"a ".repeat(MAX_LINE)),LONG_LINE);
        assert_eq!(redactor().text("bir\r\niki\u{7}\u{200b}üç"),"bir\niki  üç");
        assert_eq!(redactor().text(""),"");
        gone("\u{fffd}C:\\Users\\\u{fffd}mehmet\\x",&["mehmet"]);
    }

    #[test]
    fn a_second_pass_changes_nothing() {
        let text = "C:\\Users\\x \"D:\\y\" https://example.org/a http://8.8.8.8/b a@b.org S-1-5-21-1-2 192.0.2.1 token=x Cookie: y";
        let once = redactor().text(text);
        assert_eq!(redactor().text(&once),once);
        assert!(!once.contains(REMOVED),"{once}");
    }

    #[test]
    fn settings_pass_by_list_only() {
        let defaults = json!({"process_match":{"install_roots":["a"],"required_signer":"b","verify_signature":true}});
        let prefs = json!({"profiles":{"discord":true,"mehmet":true},"engine":{"mode":"active","fake_mode":"mehmet","ipv6":{"mehmet":1}},
            "tcp_strategy":{"target_ports":[443,8443]},"custom_apps":[{"path":"mehmet","signer":"mehmet","sha256":null,"enabled":true},{"path":"x","signer":null,"sha256":"mehmet","enabled":"mehmet"}],
            "process_match":{"install_roots":["D:\\mehmet"],"required_signer":"b","verify_signature":true}});
        let out = settings(&prefs,&defaults);
        assert!(!out.to_string().contains("mehmet"),"{out}");
        assert_eq!(out["profiles"],json!({"discord":true}));
        assert_eq!(out["custom_apps"],json!([{"enabled":true,"signed":true},{"enabled":REMOVED,"signed":false}]));
        assert_eq!(out["engine"],json!({"mode":"active","fake_mode":REMOVED,"ipv6":REMOVED}));
        assert_eq!(out["tcp_strategy"]["target_ports"],json!([443,8443]));
        assert_eq!(out["process_match"],json!({"verify_signature":true,"install_roots_is_default":false,"required_signer_is_default":true}));
    }

    #[test]
    fn status_passes_by_list_only() {
        let raw = json!({"cmd":"get_status","engine_version":"0.3.0","app_version":"0.3.0","engine_state":"running","network_filter":"mehmet",
            "processes":[{"exe_path":"mehmet"}],"flows":[{"remote_addr":"mehmet"}],"stats":{"packets_seen_total":7,"mehmet":1,"uptime_ms":"mehmet"},
            "config":{"split_mode":"sni_middle","target_ports":["mehmet"]},
            "profiles":{"discord":{"processes":2,"mehmet":1},"custom":{"processes":"mehmet"},"mehmet":{"processes":1}},
            "custom_apps":[{"path":"C:\\mehmet.exe","state":"changed","detail":null},{"path":"mehmet","state":"invalid","detail":"access_denied"},{"state":"mehmet"}],
            "dns_learning":{"state":"learned","learned_addresses":2,"last_result":"known_address","addresses":["mehmet"]},"ui_error":"C:\\Users\\mehmet","last_error":"","settings":{"a":"mehmet"},
            "update":{"stage":"idle","version":"mehmet","error":"mehmet@example.org","percent":0}});
        for redactor in [Some(&redactor()),None] {
            let out = status(&raw,redactor);
            assert!(!out.to_string().contains("mehmet"),"{out}");
            assert_eq!((&out["engine_version"],&out["stats"]["packets_seen_total"]),(&json!("0.3.0"),&json!(7)));
            assert_eq!(out["ui_error"],if redactor.is_some() { PATH } else { REMOVED });
            assert_eq!(out["last_error"],"");
            assert_eq!(out["profiles"],json!({"discord":{"processes":2},"custom":{"processes":REMOVED}}));
            assert_eq!(out["custom_apps"],json!([{"state":"changed","detail":null},{"state":"invalid","detail":"access_denied"},{"state":REMOVED}]));
            assert_eq!(out["dns_learning"],json!({"state":"learned","learned_addresses":2,"last_result":"known_address"}));
        }
        let stopped = status(&json!({"app_version":"0.3.0","engine_version":"0.3.0","engine_state":"stopped"}),None);
        assert_eq!((&stopped["engine_answers"],&stopped["engine_version"],&stopped["engine_version_expected"]),(&json!(false),&Value::Null,&json!("0.3.0")));
    }

    #[test]
    fn connection_test_passes_by_list_only() {
        let raw = json!({"result":{"time":5,"note":"mehmet@example.org","profiles":[{"id":"discord","outcome":"ok","fixed":false,"x":"mehmet"},{"id":"mehmet"}],
            "suggestion":{"split_mode":"first_byte","label":"mehmet"}},"error":{"time":6,"message":"C:\\Users\\mehmet"}});
        for redactor in [Some(&redactor()),None] {
            let out = connection_test(&raw,redactor);
            assert!(!out.to_string().contains("mehmet"),"{out}");
            assert_eq!(out["result"]["profiles"][0],json!({"id":"discord","outcome":"ok","fixed":false}));
        }
        assert_eq!(connection_test(&Value::Null,None),json!({}));
    }
}
