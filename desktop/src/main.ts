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
}

function element<T extends HTMLElement = HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Arayüz öğesi bulunamadı: ${id}`);
  return node as T;
}
const button = (id: string) => element<HTMLButtonElement>(id);
const phaseText: Record<Phase, [string, string]> = {
  stopped: ["Kapalı", "Bağlanmak için güç düğmesine basın."],
  starting: ["Bağlanıyor…", "Motorun hazır olması bekleniyor."],
  running: ["Koruma aktif", "Seçili hedeflerin trafiği yönlendiriliyor."],
  stopping: ["Durduruluyor…", "Bağlantı güvenle kapatılıyor."],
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
  tls: ["error", "Engel aşılamadı", "Bağlantı site adına göre kesiliyor. Ayarlardan başka bir sahte paket seçeneği deneyin."],
  certificate: ["error", "Sertifika sorunu", "Araya giren bir antivirüs veya ağ olabilir. Bilgisayarın saatini de denetleyin."],
  not_applied: ["warning", "Kesin sonuç yok", "Koruma test bağlantısına uygulanamadı. Antivirüsün HTTPS taramasını kapatıp yeniden deneyin."],
};
let latest: Snapshot | undefined;
let testing = false;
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

function banner() {
  const error = latest?.ui_error || latest?.last_error;
  const message = feedback || error || latest?.ui_warning || latest?.last_warning || "";
  element("message").textContent = message;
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
  button("power").disabled = pending || installing || !phase || phase === "starting" || phase === "stopping";
  button("launch").disabled = pending || !latest || (latest.stats?.active_discord_processes ?? 0) > 0;
  button("test-run").disabled = testing || !latest;
  button("test-apply").disabled = pending || installing;
  for (const id of ["repair", "settings-open", "reset", "logs"]) button(id).disabled = pending || !latest;
  button("update-install").disabled = stage !== "idle";
  button("update-check").disabled = stage !== "idle";
  element("update-check-label").textContent = stage === "checking" ? "Denetleniyor…" : "Güncellemeleri denetle";
  const noTarget = !element("profile-options").querySelector("input:checked");
  button("save").disabled = pending || installing || !latest || noTarget;
  element("profile-hint").hidden = !formBase || !noTarget;
}
function renderUpdate({stage, version, percent, error}: Snapshot["update"]) {
  const busy = stage === "downloading" || stage === "installing";
  element("update").hidden = !version && !error;
  element("update-title").textContent = stage === "downloading" ? `Sürüm ${version} indiriliyor`
    : stage === "installing" ? `Sürüm ${version} kuruluyor`
    : error ? "Güncelleme kurulamadı" : `Sürüm ${version} hazır`;
  element("update-detail").textContent = stage === "downloading" ? `%${number.format(percent)}`
    : stage === "installing" ? "sbypass kapanıp yeniden açılacak."
    : error || "Kurulurken koruma kısa süre kesilir.";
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
  element("test-note").textContent = note;
  const names = {discord: "Discord", roblox: "Roblox"};
  const list = (result?.profiles ?? []).map(({id, outcome, fixed}) => {
    const [tone, text, hint] = outcomeText[outcome];
    return testRow(names[id], tone, text, fixed ? "Başka bir bağlantı stratejisi bu hedefi açıyor." : hint);
  });
  if (result && latest?.settings.profiles.browsers) list.push(testRow("Tarayıcılar", "", "Sabit test hedefi yok", ""));
  element("test-results").replaceChildren(...list);
  const offer = result?.suggestion;
  element("test-offer").hidden = !offer;
  element("test-offer-text").textContent = !offer ? ""
    : offer.active ? `Şu anda yedek strateji çalışıyor (${offer.label}). Kalıcı yapılsın mı?`
    : `Çalışan strateji: ${offer.label}. Ayarlara kaydedilsin mi?`;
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
  const [title, subtitle] = snapshot.restart_pending ? restartText : phaseText[phase];
  document.body.dataset.state = phase;
  element("state-title").textContent = title;
  element("subtitle").textContent = subtitle;
  const action = snapshot.restart_pending ? "Yeniden başlatmayı iptal et"
    : phase === "running" ? "Korumayı durdur" : phase === "error" ? "Yeniden dene" : "Korumayı başlat";
  button("power").setAttribute("aria-label", action);
  button("power").title = action;
  button("power").setAttribute("aria-pressed", String(phase === "running"));
  const stats = snapshot.stats;
  element("ping-value").textContent = snapshot.ping_ms == null ? "—" : `${number.format(snapshot.ping_ms)} ms`;
  const seconds = Math.floor((stats?.uptime_ms ?? 0) / 1000);
  element("uptime").textContent = [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map(n => String(n).padStart(2, "0")).join(":");
  element("dns-value").textContent = number.format((stats?.dns_queries_fixed ?? 0) + (stats?.dns_poison_replaced ?? 0));
  const online = (stats?.active_discord_processes ?? 0) > 0;
  element("presence").textContent = online ? "Çalışıyor" : "Çalışmıyor";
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
  ["profile-options", "profiles", "discord", "Discord"],
  ["profile-options", "profiles", "roblox", "Roblox (oyun ve Studio)"],
  ["profile-options", "profiles", "browsers", "Tarayıcılar (tüm siteler)"],
  ["general-options", "general", "start_with_windows", "Windows ile başlat"],
  ["general-options", "general", "start_minimized", "Simge durumunda başlat"],
  ["general-options", "general", "auto_connect_on_start", "Açılışta otomatik bağlan"],
  ["general-options", "general", "minimize_to_tray", "Kapatınca tepsiye küçült"],
  ["general-options", "general", "launch_discord_on_start", "Motor başlayınca Discord'u aç"],
  ["general-options", "general", "auto_fallback", "Otomatik yedek strateji"],
  ["general-options", "general", "auto_update_check", "Güncellemeleri otomatik denetle"],
  ["network-options", "tcp_strategy", "reverse_order", "Ters sıra"],
  ["network-options", "engine", "ipv6", "IPv6"],
  ["network-options", "engine", "dns_fix", "DNS düzeltme"],
  ["network-options", "quic_strategy", "mode", "QUIC engelle"],
] as const;
for (const [group, , key, title] of rows) {
  const label = document.createElement("label");
  label.className = "toggle-row";
  const input = document.createElement("input");
  input.type = "checkbox";
  input.id = `pref-${key}`;
  input.setAttribute("role", "switch");
  const track = document.createElement("span");
  track.className = "switch";
  label.append(title, input, track);
  element(group).append(label);
}
element("profile-options").addEventListener("change", controls);

const splits = Array.from(document.querySelectorAll<HTMLInputElement>('input[name="split"]'));
const fakes = Array.from(document.querySelectorAll<HTMLInputElement>('input[name="fake"]'));
const stopPolicy = element<HTMLSelectElement>("stop-policy");
function openSettings() {
  if (!latest) return;
  formBase = structuredClone(latest.settings);
  for (const [, group, key] of rows) {
    const raw = (formBase[group] as Record<string, unknown>)[key];
    element<HTMLInputElement>(`pref-${key}`).checked = group === "quic_strategy" ? raw === "drop_discord_quic_443" : raw === true;
  }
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
async function finishSettings(command: string, args?: {settings: Preferences}) {
  await invoke(command, args);
  render(await invoke<Snapshot>("get_state"));
  closeSettings();
}

button("settings-open").onclick = openSettings;
button("back").onclick = closeSettings;
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && formBase && !pending) closeSettings();
});
element("settings-form").onsubmit = event => {
  event.preventDefault();
  if (button("save").disabled) return;
  void perform(() => finishSettings("save_settings", {settings: collect()}), "Ayarlar kaydedildi.");
};
button("reset").onclick = () => void perform(() => finishSettings("reset_settings"), "Varsayılan ayarlar uygulandı.");
button("power").onclick = () => void perform(() => invoke("toggle"));
button("launch").onclick = () => void perform(() => invoke("launch_discord"), "Discord başlatıldı.");
button("repair").onclick = () => void perform(() => invoke("repair_discord"), "Bağlantı onarıldı.");
// Not run through `perform`: protection stays controllable during a test, which gives way to it.
button("test-run").onclick = async () => {
  if (testing || !latest) return;
  if (latest.engine_state !== "running") {
    showTest("Bağlantı testi için korumanın açık olması gerekir. Güç düğmesine basıp yeniden deneyin.");
    return;
  }
  testing = true;
  button("test-cancel").disabled = false;
  showTest("Hedeflere bağlanılıyor. Engel aşılamazsa diğer stratejiler de denenir; bu bir dakikayı bulabilir.");
  try {
    const result = await invoke<TestResult>("test_connection");
    testing = false;
    showTest("", result);
  } catch (e) {
    testing = false;
    showTest(String(e));
  }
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
