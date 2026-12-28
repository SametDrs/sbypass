import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";

type Phase = "stopped" | "starting" | "running" | "stopping" | "error";
type Profile = "discord" | "roblox" | "browsers" | "custom";
/** An approved application: `signer` or, without a signature, `sha256` is what the user approved. */
interface App { path: string; signer: string | null; sha256: string | null; enabled: boolean }
interface AppStatus { path: string; state: "active" | "not_running" | "changed" | "missing" | "invalid"; detail: string | null }
interface Counters { processes: number; tcp_flows: number; udp_flows: number; modified_connections: number; dns_fixes?: number }
interface Inspection { app?: App; interpreter?: boolean; launcher?: boolean; error?: string }
interface Preferences {
  profiles: Record<Profile, boolean>;
  custom_apps: App[];
  general: Record<string, boolean | string>;
  engine: Record<string, unknown>;
  tcp_strategy: Record<string, unknown>;
  quic_strategy: { mode: string };
}
interface Snapshot {
  revision: number;
  engine_state: Phase;
  restart_pending: boolean;
  app_version: string;
  update: { stage: "idle" | "checking" | "downloading" | "installing"; version: string | null; percent: number; error: string };
  ui_error?: string;
  ui_warning?: string;
  last_error?: string;
  last_warning?: string;
  ping_ms?: number | null;
  stats?: { active_discord_processes?: number; uptime_ms?: number; dns_queries_fixed?: number; dns_poison_replaced?: number };
  mode?: string;
  config?: { tcp_enabled?: boolean };
  /** Only in the answer of a running engine. */
  profiles?: Partial<Record<Profile, Counters>>;
  custom_apps?: AppStatus[];
  dns_learning?: { state: string; learned_addresses: number; last_result?: string };
  settings: Preferences;
}

type Outcome = "ok" | "offline" | "no_resolver" | "dns" | "tcp" | "tls" | "certificate" | "not_applied";
interface TestResult {
  profiles: { id: "discord" | "roblox"; outcome: Outcome; fixed: boolean }[];
  suggestion: { split_mode: string; reverse_order: boolean; label: string; active: boolean } | null;
  note: string | null;
}

function element<T extends HTMLElement = HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Arayüz öğesi bulunamadı: ${id}`);
  return node as T;
}
const button = (id: string) => element<HTMLButtonElement>(id);
const phaseText: Record<Phase, [string, string]> = {
  stopped: ["Kapalı", "Açmak için güç düğmesine basın."],
  starting: ["Bağlanıyor…", "Motorun hazır olması bekleniyor."],
  running: ["Koruma aktif", "Açık hedefler için çalışıyor."],
  stopping: ["Durduruluyor…", "Motor kapatılıyor."],
  error: ["Hata", "Yeniden denemek için güç düğmesine basın."],
};
const restartText: [string, string] = ["Yeniden başlatılacak", "Vazgeçmek için güç düğmesine basın."];
/** Tone, result and suggestion of a connection test. */
const outcomeText: Record<Outcome, [string, string, string]> = {
  ok: ["success", "Çalışıyor", ""],
  offline: ["error", "İnternet yok", "İnternet bağlantınızı denetleyip yeniden deneyin."],
  no_resolver: ["warning", "Test edilemedi", "Güvenli DNS sunucularına ulaşılamadı. Güvenlik duvarınızı veya ağınızı denetleyin."],
  dns: ["error", "DNS engelli", "Windows doğru adresi alamıyor. Ayarlardan DNS düzeltmeyi açın; açıksa korumayı kapatıp yeniden başlatın."],
  tcp: ["error", "Sunucuya ulaşılamıyor", "Adres engelli veya hizmet kapalı olabilir. Bir süre sonra yeniden deneyin."],
  tls: ["error", "Bağlantı kurulamadı", "Engel aşılamıyor ya da hizmet geçici olarak çalışmıyor olabilir."],
  certificate: ["error", "Sertifika sorunu", "Araya giren bir antivirüs veya ağ olabilir. Bilgisayarın saatini de denetleyin."],
  not_applied: ["warning", "Kesin sonuç yok", "Koruma test bağlantısına uygulanamadı. Antivirüsün HTTPS taramasını kapatıp yeniden deneyin."],
};
const profileNames: [Profile, string][] = [["discord", "Discord"], ["roblox", "Roblox"], ["browsers", "Tarayıcılar"], ["custom", "Kendi uygulamaların"]];
/** Why the engine could not read or use a file. */
const fileErrors: Record<string, string> = {
  relative_path: "Dosyanın tam yolu alınamadı. Dosyayı yeniden seçin.",
  network_path: "Ağdaki uygulamalar eklenemez. Uygulamayı bu bilgisayara kopyalayıp oradan ekleyin.",
  device_path: "Bu tür bir konumdaki dosya eklenemez.",
  invalid_path: "Dosyanın konumu veya adı kullanılamıyor.",
  not_found: "Dosya bulunamadı.",
  access_denied: "Windows bu dosyanın okunmasına izin vermiyor.",
  busy: "Dosya şu anda başka bir program tarafından değiştiriliyor. Güncelleme sürüyorsa bitmesini bekleyin.",
  not_a_file: "Bu bir dosya değil.",
  not_executable: "Bu dosya bir Windows uygulaması değil.",
  app_alias: "Bu yalnızca bir Microsoft Store kısayolu. Uygulamanın asıl .exe dosyasını seçin.",
  cloud_only: "Dosya yalnızca bulutta duruyor. Önce bu bilgisayara indirin.",
  too_large: "Dosya 512 MB'tan büyük olduğu için denetlenemiyor.",
  redirected: "Dosyanın konumu artık başka bir yere yönleniyor.",
  unsupported_volume: "Bu sürücüdeki dosyalar denetlenemiyor. Uygulama NTFS biçimli bir sürücüde olmalı.",
  read_failed: "Dosya veya imzası şu anda denetlenemiyor.",
  duplicate: "Bu uygulama listede iki kez var.",
  invalid_signer: "Kayıttaki imzacı geçersiz. Uygulamayı kaldırıp yeniden ekleyin.",
  invalid_hash: "Kayıttaki dosya özeti geçersiz. Uygulamayı kaldırıp yeniden ekleyin.",
};
const fileError = (code: string) => fileErrors[code] ?? "Dosya denetlenemedi.";
const maxApps = 16;
let latest: Snapshot | undefined;
let testing = false;
let reporting = false;
let testResult: TestResult | undefined;
/** State the shown test result belongs to; the result is hidden once it changes. */
let testKey = "";
let formBase: Preferences | undefined;
let pending = false;
let feedback = "";
let feedbackTone = "";
let dismissed = "";
let timer: number | undefined;
const number = new Intl.NumberFormat("tr-TR");
/** Button that lost keyboard focus because it was disabled. */
let unfocused: HTMLButtonElement | undefined;
let resetTimer: number | undefined;
/** The user was told that leaving the settings drops the changes. */
let warned = false;

/** Leaves unchanged text alone: the status arrives every second and live regions would be announced again. */
function setText(id: string, text: string) {
  const node = element(id);
  if (node.textContent !== text) node.textContent = text;
}
/** Disables a button without losing the place of keyboard users. */
function disable(id: string, disabled: boolean) {
  const node = button(id);
  if (disabled && node.matches(":focus-visible")) unfocused = node;
  node.disabled = disabled;
  if (!disabled && unfocused === node) {
    unfocused = undefined;
    if (document.activeElement === document.body) node.focus();
  }
}
document.addEventListener("focusin", () => { unfocused = undefined; });
/** Text of a file or certificate, with the characters made visible that would change its reading direction. */
const plain = (text: string) => text.replace(/[\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, "\ufffd");
const fileName = (path: string) => plain(path.slice(path.lastIndexOf("\\") + 1));
const samePath = (a: App, b: App) => a.path.toLowerCase() === b.path.toLowerCase();
const sameFile = (a: App, b: App) => a.path === b.path && a.signer === b.signer && a.sha256 === b.sha256;
/** Profiles that protection covers. Own applications count once one of them is enabled. */
function isTarget({profiles, custom_apps}: Preferences, profile: Profile) {
  return profiles[profile] && (profile !== "custom" || custom_apps.some(app => app.enabled));
}

type Tone = "" | "success" | "warning";
/** False for an engine that only watches. */
const bypasses = ({mode, config}: Snapshot) => mode === "active" && config?.tcp_enabled !== false;
function appStatus({state, detail}: AppStatus, active: boolean): [Tone, string] {
  switch (state) {
    case "active": return active ? ["success", "Çalışıyor, korunuyor"] : ["warning", "Çalışıyor, yalnızca izleniyor"];
    case "changed": return ["warning", detail ? fileError(detail) : "Dosya onayınızdan sonra değişti. Yeniden onaylamanız gerekiyor."];
    case "missing": return ["warning", "Dosya bulunamadı. Uygulama başka bir klasöre taşındıysa yeniden ekleyin."];
    case "invalid": return ["warning", fileError(detail ?? "")];
    default: return detail === "checking" ? ["", "Dosya denetleniyor…"] : detail ? ["warning", fileError(detail)] : ["", "Çalışmıyor"];
  }
}
/** Whether a target is running and protected, in a few words. */
function targetStatus(snapshot: Snapshot, profile: Profile): [Tone, string] {
  if (snapshot.engine_state === "starting" || snapshot.engine_state === "stopping") return ["", "Bekleniyor…"];
  if (snapshot.engine_state !== "running") {
    // Without the engine only Discord is looked for.
    return profile === "discord" && (snapshot.stats?.active_discord_processes ?? 0) > 0 ? ["warning", "Çalışıyor, korunmuyor"] : ["", "Koruma kapalı"];
  }
  const counters = snapshot.profiles?.[profile];
  if (!counters) return ["", "Durum alınıyor…"];
  const active = bypasses(snapshot);
  if (profile === "custom") {
    const apps = snapshot.custom_apps ?? [];
    if (apps.some(app => app.state === "changed")) return ["warning", "Yeniden onay gerekiyor"];
    if (apps.some(app => app.state === "missing" || app.state === "invalid")) return ["warning", "Dosya sorunu var"];
    const count = apps.filter(app => app.state === "active").length;
    if (count > 1) return active ? ["success", `${count} uygulama korunuyor`] : ["warning", `${count} uygulama izleniyor`];
    if (count === 0) return ["", apps.some(app => app.detail === "checking") ? "Denetleniyor…" : "Çalışmıyor"];
  } else if (counters.processes === 0) return ["", "Çalışmıyor"];
  return active ? ["success", "Çalışıyor, korunuyor"] : ["warning", "Çalışıyor, izleniyor"];
}

function banner() {
  const error = latest?.ui_error || latest?.last_error;
  const message = feedback || error || latest?.ui_warning || latest?.last_warning || "";
  setText("message", message);
  element("banner").dataset.tone = feedback ? feedbackTone : error ? "error" : "warning";
  element("banner").hidden = !message || dismissed === message;
}
function notify(message: string, tone = "error") {
  window.clearTimeout(timer);
  dismissed = "";
  feedback = message;
  feedbackTone = tone;
  banner();
  if (tone === "success") timer = window.setTimeout(() => { feedback = ""; banner(); }, 3200);
}
function controls() {
  const phase = latest?.engine_state;
  const stage = latest?.update.stage;
  const installing = stage === "installing";
  disable("power", pending || installing || !phase || phase === "starting" || phase === "stopping");
  disable("launch", pending || !latest || (latest.stats?.active_discord_processes ?? 0) > 0);
  disable("test-run", testing || !latest);
  disable("test-apply", pending || installing);
  for (const id of ["repair", "settings-open", "logs"]) disable(id, pending || !latest);
  // Both close the settings, and an approval on its way would be lost.
  disable("reset", pending || !latest || choosing);
  disable("report", reporting || !latest);
  setText("report-label", reporting ? "Rapor hazırlanıyor…" : "Hata raporu oluştur");
  disable("update-install", stage !== "idle");
  disable("update-check", stage !== "idle");
  setText("update-check-label", stage === "checking" ? "Denetleniyor…" : "Güncellemeleri denetle");
  const noTarget = !!formBase && !profileNames.some(([profile]) => isTarget(formTargets(), profile));
  disable("app-add", choosing || pending || apps.length >= maxApps);
  setText("app-add-label", choosing ? "Uygulama denetleniyor…" : apps.length >= maxApps ? `En fazla ${maxApps} uygulama eklenebilir` : "Uygulama ekle");
  for (const node of element("app-list").querySelectorAll<HTMLButtonElement>(".app-renew")) node.disabled = choosing || pending;
  disable("save", pending || installing || !latest || noTarget || choosing);
  element("profile-hint").hidden = !noTarget;
}
function renderUpdate({stage, version, percent, error}: Snapshot["update"]) {
  const busy = stage === "downloading" || stage === "installing";
  element("update").hidden = !version && !error;
  setText("update-title", stage === "downloading" ? `Sürüm ${version} indiriliyor`
    : stage === "installing" ? `Sürüm ${version} kuruluyor`
    : error ? "Güncelleme kurulamadı" : `Sürüm ${version} hazır`);
  setText("update-detail", stage === "downloading" ? `%${number.format(percent)}`
    : stage === "installing" ? "sbypass kapanıp yeniden açılacak."
    : error || "Kurulurken koruma kısa süre kesilir.");
  element("update").dataset.tone = error && !busy ? "error" : "";
  element("update-progress").hidden = stage !== "downloading";
  element<HTMLProgressElement>("update-progress").value = percent;
  button("update-install").hidden = busy || !version;
  button("update-install").textContent = error ? "Yeniden dene" : "Güncelle";
}
function currentTestKey() {
  if (!latest) return "";
  const {profiles, custom_apps, engine, tcp_strategy} = latest.settings;
  return JSON.stringify([latest.engine_state === "running", profiles, custom_apps, engine, tcp_strategy]);
}
function testRow(title: string, tone: string, result: string, hint: string) {
  const row = document.createElement("li");
  row.dataset.tone = tone;
  const line = document.createElement("div");
  line.className = "test-line";
  const status = document.createElement("span");
  status.textContent = result;
  line.append(title, status);
  row.append(line);
  if (hint) {
    const text = document.createElement("p");
    text.textContent = hint;
    row.append(text);
  }
  return row;
}
function showTest(note: string, result?: TestResult) {
  testResult = result;
  testKey = currentTestKey();
  const profiles = result?.profiles ?? [];
  const hintOf = ({outcome, fixed}: TestResult["profiles"][number]) =>
    fixed ? "Başka bir bağlantı stratejisi bu hedefi açıyor." : outcomeText[outcome][2];
  // The same advice for every target is given once.
  const shared = profiles.length > 1 && profiles.every(item => hintOf(item) === hintOf(profiles[0])) ? hintOf(profiles[0]) : "";
  setText("test-note", note || shared);
  const names = Object.fromEntries(profileNames);
  const list = profiles.map(item => {
    const [tone, text] = outcomeText[item.outcome];
    return testRow(names[item.id], tone, text, shared ? "" : hintOf(item));
  });
  const settings = latest?.settings;
  if (result && settings) {
    for (const [profile, name] of profileNames.slice(2)) if (isTarget(settings, profile)) list.push(testRow(name, "", "Teste dahil değil", ""));
  }
  element("test-results").replaceChildren(...list);
  const offer = result?.suggestion;
  element("test-offer").hidden = !offer;
  element("test-offer-text").textContent = !offer ? ""
    : offer.active ? `Şu anda yedek strateji çalışıyor (${offer.label}). Kalıcı yapılsın mı?`
    : `Engeli aşan strateji: ${offer.label}. Ayarlara kaydedilsin mi?`;
  element("test-cancel").hidden = !testing;
  element("test-close").hidden = testing;
  element("test").hidden = false;
  controls();
}
function hideTest() {
  testResult = undefined;
  element("test").hidden = true;
}

const tiles = profileNames.map(([profile, name]) => {
  const item = document.createElement("li");
  const tile = document.createElement("button");
  tile.type = "button";
  tile.className = "target";
  tile.setAttribute("aria-haspopup", "dialog");
  const text = document.createElement("span");
  const title = document.createElement("strong");
  title.textContent = name;
  const status = document.createElement("span");
  status.id = `target-${profile}`;
  status.className = "presence";
  text.append(title, status);
  tile.append(text, icon("i-next"));
  tile.onclick = () => openDetail(profile);
  item.append(tile);
  element("target-list").append(item);
  return {profile, item, status: status.id};
});
function icon(name: string) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", `#${name}`);
  svg.append(use);
  return svg;
}
function paragraph(text: string) {
  const node = document.createElement("p");
  node.textContent = text;
  return node;
}

const detail = element<HTMLDialogElement>("detail");
let detailProfile: Profile | undefined;
let detailKey = "";
function detailTexts(snapshot: Snapshot, profile: Profile) {
  const texts: string[] = [];
  const counters = snapshot.profiles?.[profile];
  const running = snapshot.engine_state === "running" && counters !== undefined;
  if (profile === "browsers") texts.push("Desteklenen tarayıcılarda bütün siteler dahildir.");
  if (profile === "custom") texts.push("Bu uygulamaların yalnızca Discord ve Roblox adreslerine giden bağlantıları etkilenir.");
  if (!running) {
    // While a restart is pending the power button would cancel it.
    if (snapshot.restart_pending) texts.push("Koruma birazdan yeniden başlatılacak.");
    else if (snapshot.engine_state === "stopped" || snapshot.engine_state === "error") texts.push("Korumak için ana ekrandaki güç düğmesine basın.");
    return texts;
  }
  if (!bypasses(snapshot)) texts.push("Motor bağlantıları yalnızca izliyor, engelleri aşmıyor.");
  const open = counters.tcp_flows + counters.udp_flows;
  if (open > 0) texts.push(`Şu anda ${number.format(open)} açık bağlantı var.`);
  if (counters.modified_connections > 0) texts.push(`Koruma açıldığından beri ${number.format(counters.modified_connections)} bağlantı engele takılmaması için işlendi.`);
  if (counters.dns_fixes) texts.push(`Engellenen adresler ${number.format(counters.dns_fixes)} kez düzeltildi.`);
  if (profile !== "custom" && counters.processes === 0) texts.push("Açtığınızda kendiliğinden korunur.");
  return texts;
}
function renderDetail() {
  if (!latest || !detailProfile || !detail.open) return;
  const profile = detailProfile;
  if (!isTarget(latest.settings, profile)) { detail.close(); return; }
  const [tone, status] = targetStatus(latest, profile);
  const texts = detailTexts(latest, profile);
  const states = latest.engine_state === "running" ? latest.custom_apps ?? [] : [];
  const list = profile !== "custom" ? [] : latest.settings.custom_apps.filter(app => app.enabled).map(app => {
    const state = states.find(item => item.path === app.path);
    return {name: fileName(app.path), status: state ? appStatus(state, bypasses(latest!)) : ["", ""] as [Tone, string]};
  });
  const key = JSON.stringify([profile, tone, status, texts, list]);
  if (key === detailKey) return;
  detailKey = key;
  setText("detail-title", profileNames.find(([id]) => id === profile)?.[1] ?? "");
  setText("detail-status", status);
  element("detail-status").dataset.tone = tone;
  element("detail-text").replaceChildren(...texts.map(paragraph));
  element("detail-apps").replaceChildren(...list.map(({name, status: [tone, text]}) => {
    const item = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = name;
    item.append(title);
    if (text) {
      const line = document.createElement("span");
      line.className = "presence";
      line.dataset.tone = tone;
      line.textContent = text;
      item.append(line);
    }
    return item;
  }));
  element("detail-settings").hidden = profile !== "custom";
}
function openDetail(profile: Profile) {
  detailProfile = profile;
  detailKey = "";
  detail.showModal();
  renderDetail();
}

function render(snapshot: Snapshot) {
  if (latest && latest.revision > snapshot.revision) return;
  const prevWarning = latest?.ui_error || latest?.last_error || latest?.ui_warning || latest?.last_warning;
  latest = snapshot;
  if (prevWarning !== (snapshot.ui_error || snapshot.last_error || snapshot.ui_warning || snapshot.last_warning)) dismissed = "";
  const phase = snapshot.engine_state;
  const running = phase === "running";
  const [title, subtitle] = snapshot.restart_pending ? restartText : phaseText[phase];
  document.body.dataset.state = phase;
  setText("state-title", title);
  setText("subtitle", subtitle);
  const action = snapshot.restart_pending ? "Yeniden başlatmayı iptal et"
    : running ? "Korumayı durdur" : phase === "error" ? "Yeniden dene" : phase === "stopped" ? "Korumayı başlat" : title;
  button("power").setAttribute("aria-label", action);
  button("power").title = action;
  const closing = snapshot.settings.general.minimize_to_tray === true ? "Tepsiye küçült" : "Uygulamadan çık";
  button("close").setAttribute("aria-label", closing);
  button("close").title = closing;
  const stats = snapshot.stats;
  element("ping-value").textContent = !running || snapshot.ping_ms == null ? "—" : `${number.format(snapshot.ping_ms)} ms`;
  const seconds = Math.floor((stats?.uptime_ms ?? 0) / 1000);
  element("uptime").textContent = !running ? "—" : [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map(n => String(n).padStart(2, "0")).join(":");
  element("dns-value").textContent = !running ? "—" : number.format((stats?.dns_queries_fixed ?? 0) + (stats?.dns_poison_replaced ?? 0));
  const {discord, roblox} = snapshot.settings.profiles;
  setText("ping-label", discord ? "Discord ping" : roblox ? "Roblox ping" : "Ping");
  for (const {profile, item, status} of tiles) {
    item.hidden = !isTarget(snapshot.settings, profile);
    const [tone, text] = targetStatus(snapshot, profile);
    setText(status, text);
    element(status).dataset.tone = tone;
  }
  renderDetail();
  rebase();
  renderAppStates();
  renderLearning(snapshot);
  element("app-version").textContent = `v${snapshot.app_version}`;
  renderUpdate(snapshot.update);
  if (!testing && !element("test").hidden && testKey !== currentTestKey()) hideTest();
  banner();
  controls();
}

async function perform(job: () => Promise<void>, success?: string) {
  if (pending) return;
  pending = true;
  feedback = "";
  controls();
  banner();
  try {
    await job();
    if (success) notify(success, "success");
  } catch (e) {
    notify(String(e));
  } finally {
    pending = false;
    controls();
  }
}

const rows = [
  ["profile-options", "profiles", "discord", "Discord", ""],
  ["profile-options", "profiles", "roblox", "Roblox (oyun ve Studio)", ""],
  ["profile-options", "profiles", "browsers", "Tarayıcılar (tüm siteler)", ""],
  ["profile-options", "profiles", "custom", "Kendi uygulamaların", ""],
  ["general-options", "general", "start_with_windows", "Windows ile başlat", ""],
  ["general-options", "general", "start_minimized", "Windows ile başlarken pencereyi gizle", ""],
  ["general-options", "general", "auto_connect_on_start", "Uygulama açılınca korumayı başlat", ""],
  ["general-options", "general", "minimize_to_tray", "Kapatınca tepsiye küçült", ""],
  ["general-options", "general", "launch_discord_on_start", "Koruma başlayınca Discord'u aç", ""],
  ["general-options", "general", "auto_fallback", "Otomatik yedek strateji", "Engel aşılamazsa diğer stratejileri dener."],
  ["general-options", "general", "auto_update_check", "Güncellemeleri otomatik denetle", ""],
  ["network-options", "tcp_strategy", "reverse_order", "Ters sıra", "Bölünen parçaları sondan başa gönderir."],
  ["network-options", "engine", "ipv6", "IPv6", "IPv6 bağlantılarını da işler."],
  ["network-options", "engine", "dns_fix", "DNS düzeltme", "Engelli adresleri güvenli DNS ile çözer."],
  ["network-options", "engine", "dns_learning", "Diğer internet sağlayıcılarının engel adreslerini öğren",
    "Yalnızca başka bir internet sağlayıcısında tarayıcıdaki siteler engelli kalıyorsa açın. Birkaç sabit test adını sorgular. Aile, okul veya şirket filtresini de aşabilir."],
  ["network-options", "quic_strategy", "mode", "QUIC engelle", "Hedefleri engelin aşılabildiği TCP'ye geçirir."],
] as const;
for (const [group, , key, title, hint] of rows) {
  const label = document.createElement("label");
  label.className = "toggle-row";
  const input = document.createElement("input");
  input.type = "checkbox";
  input.id = `pref-${key}`;
  input.setAttribute("role", "switch");
  const track = document.createElement("span");
  track.className = "switch";
  const text = document.createElement("span");
  const name = document.createElement("span");
  name.id = `${input.id}-name`;
  name.textContent = title;
  input.setAttribute("aria-labelledby", name.id);
  text.append(name);
  if (hint) {
    const detail = document.createElement("small");
    detail.id = `${input.id}-hint`;
    detail.textContent = hint;
    input.setAttribute("aria-describedby", detail.id);
    text.append(detail);
  }
  label.append(text, input, track);
  element(group).append(label);
}
element("profile-options").addEventListener("change", controls);
const learning = document.createElement("span");
learning.className = "presence";
element("pref-dns_learning-hint").after(learning);
function renderLearning({engine_state, settings, dns_learning}: Snapshot) {
  const state = engine_state === "running" && settings.engine.dns_learning === true ? dns_learning?.state : undefined;
  const text = !dns_learning || !state || state === "disabled" ? ""
    : state === "learned" ? `${number.format(dns_learning.learned_addresses)} engel adresi öğrenildi.`
    : dns_learning.last_result === "manual_dns" ? "DNS sunucusunu siz seçtiğiniz için adres öğrenilmiyor."
    : state === "idle" ? "Öğrenilecek yeni bir adres bulunmadı." : "Adresler denetleniyor…";
  if (learning.textContent !== text) learning.textContent = text;
  learning.dataset.tone = state === "learned" ? "success" : "";
  learning.hidden = !text;
}

/** Applications in the open settings form. */
let apps: App[] = [];
/** The user is choosing an application, or its file is being read. */
let choosing = false;
/** The part of the settings form that decides whether there is a target. */
function formTargets() {
  const checked = (profile: Profile) => element<HTMLInputElement>(`pref-${profile}`).checked;
  return {profiles: {discord: checked("discord"), roblox: checked("roblox"), browsers: checked("browsers"), custom: checked("custom")}, custom_apps: apps} as Preferences;
}
const sameApps = (a: App[], b: App[]) => JSON.stringify(a) === JSON.stringify(b);
/**
 * Takes over what was stored while the form is open: changes from the tray, and a save that failed only after storing.
 * A field that the user changed to something else keeps its old base, so that the backend refuses to overwrite it.
 */
function rebase() {
  if (!latest || !formBase) return;
  for (const {group, key, read, show} of fields) {
    const base = formBase[group] as Record<string, unknown>;
    const stored = (latest.settings[group] as Record<string, unknown>)[key];
    if (base[key] === stored) continue;
    if (read() === base[key]) show(stored);
    if (read() === stored) base[key] = stored;
  }
  const stored = latest.settings.custom_apps;
  if (sameApps(formBase.custom_apps, stored)) return;
  if (sameApps(apps, formBase.custom_apps)) {
    apps = structuredClone(stored);
    renderApps();
  }
  if (sameApps(apps, stored)) formBase.custom_apps = structuredClone(stored);
}
const savedApp = (app: App) => latest?.settings.custom_apps.find(saved => sameFile(saved, app));
const engineState = (app: App) => latest?.engine_state === "running" && savedApp(app) ? latest.custom_apps?.find(item => item.path === app.path) : undefined;
/** Updates only the texts, so that nobody loses their place in the list. */
function renderAppStates() {
  if (!formBase) return;
  apps.forEach((app, index) => {
    const row = element("app-list").children[index] as HTMLElement | undefined;
    if (!row) return;
    const state = engineState(app);
    const [tone, text] = !savedApp(app) ? ["warning", "Kaydettiğinizde geçerli olur."] : state ? appStatus(state, bypasses(latest!)) : ["", ""];
    const line = row.querySelector<HTMLElement>(".presence")!;
    if (line.textContent !== text) line.textContent = text;
    line.dataset.tone = tone;
    line.hidden = !text;
    row.querySelector<HTMLElement>(".app-renew")!.hidden = state?.state !== "changed";
  });
}
function renderApps() {
  element("app-list").replaceChildren(...apps.map((app, index) => {
    const row = document.createElement("li");
    const name = document.createElement("strong");
    name.id = `app-${index}-name`;
    name.textContent = fileName(app.path);
    const path = document.createElement("small");
    path.textContent = path.title = plain(app.path);
    const state = document.createElement("span");
    state.className = "presence";
    const renew = document.createElement("button");
    renew.type = "button";
    renew.className = "app-renew";
    renew.textContent = "İncele ve onayla";
    renew.setAttribute("aria-describedby", name.id);
    renew.onclick = () => void inspect(app);
    const text = document.createElement("div");
    text.append(name, path, state, renew);
    const label = document.createElement("label");
    label.className = "app-switch";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.setAttribute("role", "switch");
    input.setAttribute("aria-labelledby", name.id);
    input.checked = app.enabled;
    input.onchange = () => {
      apps[index] = {...app, enabled: input.checked};
      // The row keeps its place; only its handlers need the new entry.
      app = apps[index];
      renderAppStates();
      controls();
    };
    const track = document.createElement("span");
    track.className = "switch";
    label.append(input, track);
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "app-remove";
    remove.title = "Listeden kaldır";
    remove.setAttribute("aria-label", `${name.textContent} uygulamasını kaldır`);
    remove.append(icon("i-close"));
    remove.onclick = () => {
      apps.splice(index, 1);
      renderApps();
      const next = element("app-list").querySelectorAll<HTMLButtonElement>(".app-remove")[Math.min(index, apps.length - 1)];
      (next ?? button("app-add")).focus();
    };
    row.append(text, label, remove);
    return row;
  }));
  // Without applications the switch would have no effect.
  element("pref-custom").closest("label")!.hidden = apps.length === 0;
  renderAppStates();
  controls();
}
function appMessage(text: string) {
  setText("app-message", text);
  element("app-message").hidden = !text;
  if (text) element("app-message").scrollIntoView({block: "nearest"});
}

const approve = element<HTMLDialogElement>("approve");
let approved: (() => void) | undefined;
const proof = ({signer, sha256}: App) => signer === null ? `İmzasız, dosya özeti (SHA-256): ${sha256}` : `İmzalayan: ${plain(signer)}`;
/** Shows what the user approves. `old` is the entry that the approval replaces. */
function askApproval({app, interpreter, launcher}: Inspection & {app: App}, old: App | undefined, accept: () => void) {
  setText("approve-title", old ? "Bu dosya yeniden onaylansın mı?" : "Bu uygulama eklensin mi?");
  setText("approve-name", fileName(app.path));
  setText("approve-path", plain(app.path));
  element("approve-old").hidden = element("approve-old-label").hidden = !old;
  setText("approve-old", old ? proof(old) : "");
  setText("approve-new-label", app.signer === null ? "İmzasız: yalnızca bu dosya" : "İmzalayan");
  setText("approve-new", app.signer === null ? `Dosya özeti (SHA-256): ${app.sha256}` : plain(app.signer));
  const notes: [string, string][] = [];
  if (old && old.signer !== null && app.signer === null) notes.push(["warning", "Bu dosya önceden imzalıydı, artık değil. Nereden geldiğinden emin değilseniz onaylamayın."]);
  else if (old && old.signer !== null && old.signer !== app.signer) notes.push(["warning", "İmzalayan değişti. Beklemiyorsanız onaylamayın."]);
  if (old && old.path !== app.path) notes.push(["warning", "Dosyanın konumu değişti."]);
  if (interpreter) notes.push(["warning", "Bu program başka betikleri çalıştırır. Onunla çalışan bütün betikler ve uygulamalar dahil olur."]);
  if (launcher) notes.push(["warning", "Bu python.exe bir sanal ortama ait ya da yalnızca bir başlatıcı. Bağlantıları asıl python.exe kuruyorsa onu da eklemeniz gerekebilir."]);
  notes.push(["", app.signer === null ? "Dosya her değiştiğinde, örneğin güncellendiğinde, yeniden onayınız istenir."
    : "Bu konumdaki dosya aynı imzalayandan güncelleme alırsa yeniden onay gerekmez."]);
  notes.push(["", "Yalnızca Discord ve Roblox adreslerine giden bağlantıları etkilenir."]);
  element("approve-notes").replaceChildren(...notes.map(([tone, text]) => {
    const item = document.createElement("li");
    item.dataset.tone = tone;
    item.textContent = text;
    return item;
  }));
  setText("approve-ok", old ? "Onayla" : "Ekle");
  approved = accept;
  approve.showModal();
}
/** Adds an application, or approves the changed file of `changed` again. */
async function inspect(changed?: App) {
  const form = formBase;
  if (choosing || !form) return;
  choosing = true;
  appMessage("");
  controls();
  try {
    const result = await (changed ? invoke<Inspection>("inspect_app", {path: changed.path}) : invoke<Inspection | null>("choose_app"));
    // The settings were closed in the meantime, or the user chose nothing.
    if (formBase !== form || !result) return;
    const {app} = result;
    if (!app) { appMessage(fileError(result.error ?? "")); return; }
    const old = changed ? apps.find(item => sameFile(item, changed)) : apps.find(item => samePath(item, app));
    if (changed && !old) return;
    if (old && sameFile(old, app)) {
      appMessage(changed ? "Dosya, onayladığınız dosyayla aynı. Durumu birazdan kendiliğinden düzelir." : "Bu uygulama zaten listede.");
      return;
    }
    askApproval({...result, app}, old, () => {
      if (formBase !== form) return;
      const at = old ? apps.findIndex(item => samePath(item, old)) : -1;
      const entry = {...app, enabled: old?.enabled ?? true};
      if (at >= 0) apps[at] = entry; else apps.push(entry);
      apps = apps.filter(item => item === entry || !samePath(item, entry));
      if (!old) element<HTMLInputElement>("pref-custom").checked = true;
      renderApps();
      const row = element("app-list").children[apps.indexOf(entry)];
      row?.querySelector("input")?.focus();
      row?.scrollIntoView({block: "nearest"});
    });
  } catch (e) {
    if (formBase === form) appMessage(String(e));
  } finally {
    choosing = false;
    controls();
  }
}

const splits = Array.from(document.querySelectorAll<HTMLInputElement>('input[name="split"]'));
const fakes = Array.from(document.querySelectorAll<HTMLInputElement>('input[name="fake"]'));
const stopPolicy = element<HTMLSelectElement>("stop-policy");
/** The fields of the settings form, except the applications. */
const fields: {group: "profiles" | "general" | "engine" | "tcp_strategy" | "quic_strategy"; key: string; read: () => unknown; show: (value: unknown) => void}[] = [
  ...rows.map(([, group, key]) => {
    const input = element<HTMLInputElement>(`pref-${key}`);
    const [on, off] = group === "quic_strategy" ? ["drop_discord_quic_443", "observe"] : [true, false];
    return {group, key, read: () => input.checked ? on : off, show: (value: unknown) => { input.checked = value === on; }};
  }),
  {group: "tcp_strategy", key: "split_mode", ...choice(splits)},
  {group: "engine", key: "fake_mode", ...choice(fakes)},
  {group: "general", key: "on_stop_discord_action", read: () => stopPolicy.value, show: value => { stopPolicy.value = String(value); }},
];
function choice(inputs: HTMLInputElement[]) {
  return {
    read: () => inputs.find(input => input.checked)?.value,
    show: (value: unknown) => { for (const input of inputs) input.checked = input.value === value; },
  };
}
function openSettings() {
  if (!latest) return;
  formBase = structuredClone(latest.settings);
  warned = false;
  for (const {group, key, show} of fields) show((formBase[group] as Record<string, unknown>)[key]);
  apps = structuredClone(formBase.custom_apps);
  renderApps();
  appMessage("");
  element("report-result").hidden = true;
  controls();
  element("settings-panel").inert = false;
  element("dashboard").inert = true;
  document.body.classList.add("settings-open");
  // The panel is still sliding in. Scrolling to it would move the whole page.
  element("back").focus({preventScroll: true});
}
function closeSettings() {
  formBase = undefined;
  disarmReset();
  document.body.classList.remove("settings-open");
  element("settings-panel").inert = true;
  element("dashboard").inert = false;
  element("settings-open").focus();
}
function collect(): Preferences {
  if (!formBase) throw new Error("Ayarlar henüz yüklenmedi.");
  const next = structuredClone(formBase);
  for (const {group, key, read} of fields) (next[group] as Record<string, unknown>)[key] = read();
  next.custom_apps = structuredClone(apps);
  return next;
}
/** Leaves the settings. The first attempt with unsaved changes only warns. */
function leaveSettings() {
  if (!latest || !formBase || pending) return;
  if (!warned && JSON.stringify(collect()) !== JSON.stringify(formBase)) {
    warned = true;
    notify("Değişiklikler kaydedilmedi. Kaydedin veya vazgeçmek için bir kez daha geri dönün.", "warning");
    return;
  }
  if (warned) { feedback = ""; banner(); }
  closeSettings();
}
function disarmReset() {
  window.clearTimeout(resetTimer);
  resetTimer = undefined;
  setText("reset", "Varsayılana dön");
}
/** The backend stores only what differs between `base` and `settings`, so changes from elsewhere are kept. */
async function store(command: "save_settings" | "reset_settings", args?: {base: Preferences; settings: Preferences}) {
  try {
    await invoke(command, args);
  } finally {
    // A failed call may have stored the settings as well. Without an answer the next status event tells.
    await invoke<Snapshot>("get_state").then(render, () => undefined);
  }
}
async function finishSettings(...args: Parameters<typeof store>) {
  await store(...args);
  closeSettings();
}

button("settings-open").onclick = openSettings;
button("back").onclick = leaveSettings;
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !document.querySelector("dialog[open]")) leaveSettings();
});
for (const dialog of [detail, approve]) {
  // Everything inside is covered by the child element, so only a click beside the sheet hits the dialog itself.
  dialog.onclick = event => { if (event.target === dialog) dialog.close(); };
}
button("detail-close").onclick = () => detail.close();
detail.onclose = () => { detailProfile = undefined; };
button("detail-settings").onclick = () => {
  detail.close();
  openSettings();
  const list = element("app-list");
  const scroll = document.querySelector(".settings-scroll")!;
  scroll.scrollTop += list.closest("fieldset")!.getBoundingClientRect().top - scroll.getBoundingClientRect().top;
  (list.querySelector<HTMLElement>(".app-renew:not([hidden])") ?? list.querySelector("input"))?.focus({preventScroll: true});
};
button("app-add").onclick = () => void inspect();
button("approve-cancel").onclick = () => approve.close();
button("approve-ok").onclick = () => {
  const accept = approved;
  approve.close();
  accept?.();
};
approve.onclose = () => { approved = undefined; };
element("settings-form").onsubmit = event => {
  event.preventDefault();
  if (button("save").disabled) return;
  void perform(() => finishSettings("save_settings", {base: structuredClone(formBase!), settings: collect()}), "Ayarlar kaydedildi.");
};
button("reset").onclick = () => {
  if (resetTimer === undefined) {
    setText("reset", "Tümü sıfırlansın mı?");
    resetTimer = window.setTimeout(disarmReset, 4000);
    return;
  }
  disarmReset();
  void perform(() => finishSettings("reset_settings"), "Varsayılan ayarlar uygulandı.");
};
button("power").onclick = () => void perform(() => invoke("toggle"));
button("launch").onclick = () => void perform(() => invoke("launch_discord"), "Discord başlatıldı.");
button("repair").onclick = () => {
  const online = (latest?.stats?.active_discord_processes ?? 0) > 0;
  void perform(() => invoke("repair_discord"), online ? "Discord bağlantısı yenilendi." : "DNS önbelleği temizlendi. Discord çalışmıyor.");
};
// Not run through `perform`: protection stays controllable during a test, which gives way to it.
button("test-run").onclick = async () => {
  if (testing || !latest) return;
  if (latest.engine_state !== "running") {
    showTest("Bağlantı testi için korumanın açık olması gerekir. Güç düğmesine basıp yeniden deneyin.");
    return;
  }
  const keyboard = button("test-run").matches(":focus-visible");
  testing = true;
  button("test-cancel").disabled = false;
  showTest("Hedeflere bağlanılıyor. Engel aşılamazsa diğer stratejiler de denenir; bu bir dakikayı bulabilir.");
  if (keyboard) button("test-cancel").focus();
  try {
    const result = await invoke<TestResult>("test_connection");
    testing = false;
    showTest(result.note ?? "", result);
  } catch (e) {
    testing = false;
    showTest(String(e));
  }
  if (keyboard && document.activeElement === document.body) button("test-close").focus();
};
button("test-cancel").onclick = () => {
  button("test-cancel").disabled = true;
  void invoke("cancel_test").catch(e => notify(String(e)));
};
button("test-close").onclick = () => { hideTest(); button("test-run").focus(); };
button("test-apply").onclick = () => {
  const offer = testResult?.suggestion;
  if (!latest || !offer) return;
  const settings = structuredClone(latest.settings);
  settings.tcp_strategy.split_mode = offer.split_mode;
  settings.tcp_strategy.reverse_order = offer.reverse_order;
  const base = structuredClone(latest.settings);
  void perform(() => store("save_settings", {base, settings}), "Bağlantı stratejisi kaydedildi.");
};
button("logs").onclick = () => void perform(() => invoke("open_logs_folder"));
function showReport(text: string, saved: boolean) {
  const result = element("report-result");
  result.dataset.tone = saved ? "" : "error";
  button("report-open").hidden = !saved;
  result.hidden = false;
  setText("report-text", text);
  result.scrollIntoView({block: "nearest"});
}
// Not run through `perform`: protection stays controllable while the report is written.
button("report").onclick = async () => {
  if (reporting) return;
  reporting = true;
  element("report-result").hidden = true;
  controls();
  try {
    const {file, partial} = await invoke<{file: string; partial: boolean}>("create_report");
    showReport(`Masaüstüne kaydedildi: ${file}. ${partial ? "Bazı bölümler eklenemedi; nedeni OKU.txt dosyasında." : "sbypass dosyayı hiçbir yere göndermez; Masaüstünüz OneDrive ile eşitleniyorsa OneDrive yükleyebilir."}`, true);
  } catch (e) {
    showReport(String(e), false);
  } finally {
    reporting = false;
    controls();
  }
};
button("report-open").onclick = () => void invoke("open_report_folder").catch(e => showReport(String(e), false));
// Not run through `perform`: protection stays controllable while an update is checked or downloaded.
button("update-check").onclick = async () => {
  button("update-check").disabled = true;
  try {
    const found = await invoke<boolean>("check_update");
    notify(found ? "Yeni sürüm hazır. Ana ekrandan kurabilirsiniz." : "En güncel sürümü kullanıyorsunuz.", "success");
  } catch (e) {
    notify(String(e));
  } finally {
    controls();
  }
};
button("update-install").onclick = async () => {
  button("update-install").disabled = true;
  // A failed update is reported in the update banner through the status event.
  await invoke("install_update").catch(e => notify(String(e)));
  controls();
};
button("github").onclick = () => void perform(() => invoke("open_github"));
button("minimize").onclick = () => void getCurrentWindow().minimize().catch(e => notify(String(e)));
button("close").onclick = () => void getCurrentWindow().close().catch(e => notify(String(e)));
button("dismiss").onclick = () => {
  if (feedback) feedback = "";
  else dismissed = element("message").textContent ?? "";
  banner();
};

async function initialize() {
  controls();
  try {
    await listen<Snapshot>("status", event => render(event.payload));
    render(await invoke<Snapshot>("get_state"));
  } catch (e) {
    notify(String(e));
  } finally {
    await invoke("ui_ready").catch(e => notify(String(e)));
  }
}
void initialize();
