import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";

type Phase = "stopped" | "starting" | "running" | "stopping" | "error";
interface Preferences {
  profiles: Record<"discord" | "roblox" | "browsers", boolean>;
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
  running: ["Koruma aktif", ""],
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
/** Enabled targets as a sentence start, such as "Discord, Roblox ve tarayıcılar". */
function targets({discord, roblox, browsers}: Preferences["profiles"]) {
  const names = [discord && "Discord", roblox && "Roblox", browsers && "tarayıcılar"].filter(name => name !== false);
  const last = names.pop() ?? "";
  const text = names.length ? `${names.join(", ")} ve ${last}` : last;
  return text.charAt(0).toLocaleUpperCase("tr") + text.slice(1);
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
  for (const id of ["repair", "settings-open", "reset", "logs"]) disable(id, pending || !latest);
  disable("report", reporting || !latest);
  setText("report-label", reporting ? "Rapor hazırlanıyor…" : "Hata raporu oluştur");
  disable("update-install", stage !== "idle");
  disable("update-check", stage !== "idle");
  setText("update-check-label", stage === "checking" ? "Denetleniyor…" : "Güncellemeleri denetle");
  const noTarget = !element("profile-options").querySelector("input:checked");
  disable("save", pending || installing || !latest || noTarget);
  element("profile-hint").hidden = !formBase || !noTarget;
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
  const {profiles, engine, tcp_strategy} = latest.settings;
  return JSON.stringify([latest.engine_state === "running", profiles, engine, tcp_strategy]);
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
  const names = {discord: "Discord", roblox: "Roblox"};
  const list = profiles.map(item => {
    const [tone, text] = outcomeText[item.outcome];
    return testRow(names[item.id], tone, text, shared ? "" : hintOf(item));
  });
  if (result && latest?.settings.profiles.browsers) list.push(testRow("Tarayıcılar", "", "Teste dahil değil", ""));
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
  setText("subtitle", running ? `${targets(snapshot.settings.profiles)} için açık.` : subtitle);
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
  const online = (stats?.active_discord_processes ?? 0) > 0;
  setText("presence", (online ? "Çalışıyor" : "Çalışmıyor") + (snapshot.settings.profiles.discord ? "" : " · Hedeflerde kapalı"));
  element("presence").classList.toggle("online", online);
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

const splits = Array.from(document.querySelectorAll<HTMLInputElement>('input[name="split"]'));
const fakes = Array.from(document.querySelectorAll<HTMLInputElement>('input[name="fake"]'));
const stopPolicy = element<HTMLSelectElement>("stop-policy");
function openSettings() {
  if (!latest) return;
  formBase = structuredClone(latest.settings);
  warned = false;
  for (const [, group, key] of rows) {
    const raw = (formBase[group] as Record<string, unknown>)[key];
    element<HTMLInputElement>(`pref-${key}`).checked = group === "quic_strategy" ? raw === "drop_discord_quic_443" : raw === true;
  }
  element("report-result").hidden = true;
  splits.forEach(input => { input.checked = input.value === formBase?.tcp_strategy.split_mode; });
  fakes.forEach(input => { input.checked = input.value === formBase?.engine.fake_mode; });
  stopPolicy.value = String(formBase.general.on_stop_discord_action);
  controls();
  element("settings-panel").inert = false;
  element("dashboard").inert = true;
  document.body.classList.add("settings-open");
  element("back").focus();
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
  if (!latest || !formBase) throw new Error("Ayarlar henüz yüklenmedi.");
  const next = structuredClone(latest.settings);
  for (const [, group, key] of rows) {
    const checked = element<HTMLInputElement>(`pref-${key}`).checked;
    const value = group === "quic_strategy" ? (checked ? "drop_discord_quic_443" : "observe") : checked;
    if (value !== (formBase[group] as Record<string, unknown>)[key]) {
      (next[group] as Record<string, unknown>)[key] = value;
    }
  }
  const mode = splits.find(input => input.checked)?.value;
  if (mode && mode !== formBase.tcp_strategy.split_mode) next.tcp_strategy.split_mode = mode;
  const fake = fakes.find(input => input.checked)?.value;
  if (fake && fake !== formBase.engine.fake_mode) next.engine.fake_mode = fake;
  if (stopPolicy.value !== formBase.general.on_stop_discord_action) next.general.on_stop_discord_action = stopPolicy.value;
  return next;
}
/** Leaves the settings. The first attempt with unsaved changes only warns. */
function leaveSettings() {
  if (!latest || !formBase || pending) return;
  if (!warned && JSON.stringify(collect()) !== JSON.stringify(latest.settings)) {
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
async function finishSettings(command: string, args?: {settings: Preferences}) {
  await invoke(command, args);
  render(await invoke<Snapshot>("get_state"));
  closeSettings();
}

button("settings-open").onclick = openSettings;
button("back").onclick = leaveSettings;
document.addEventListener("keydown", event => {
  if (event.key === "Escape") leaveSettings();
});
element("settings-form").onsubmit = event => {
  event.preventDefault();
  if (button("save").disabled) return;
  void perform(() => finishSettings("save_settings", {settings: collect()}), "Ayarlar kaydedildi.");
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
  void perform(async () => {
    await invoke("save_settings", {settings});
    render(await invoke<Snapshot>("get_state"));
  }, "Bağlantı stratejisi kaydedildi.");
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
    showReport(`Masaüstüne kaydedildi: ${file}. ${partial ? "Bazı bölümler eklenemedi; nedeni OKU.txt dosyasında." : "Hiçbir yere gönderilmedi."}`, true);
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
