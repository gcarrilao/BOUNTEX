const $ = (id) => document.getElementById(id);
const send = (msg) => chrome.runtime.sendMessage(msg);
const show = (id, on) => $(id).classList.toggle("hidden", !on);

let tab = null;
let ctx = null;
let server = "";

function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) e.append(k);
  return e;
}

function ago(ts) {
  const s = Math.round((Date.now() - new Date(ts).getTime()) / 1000);
  if (s < 60) return "recién";
  if (s < 3600) return `hace ${Math.round(s / 60)} min`;
  if (s < 86400) return `hace ${Math.round(s / 3600)} h`;
  return `hace ${Math.round(s / 86400)} d`;
}

function until(ts) {
  const s = Math.round((new Date(ts).getTime() - Date.now()) / 1000);
  if (s <= 0) return null;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  if (s < 86400) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86400)} d`;
}

// identityLine renders an identity's state: kind of session, freshness, expiry.
function identityLine(id) {
  if (!id) return el("span", { class: "mut" }, el("span", { class: "dot" }), "sin sesión grabada");
  const left = id.expires_at ? until(id.expires_at) : "";
  let cls = "ok", txt = `${id.auth} · ${ago(id.updated_at)}`;
  if (id.expires_at && !left) { cls = "err"; txt = `${id.auth} · vencida, volvé a loguearte`; }
  else if (left) {
    txt += ` · vence en ${left}`;
    if (new Date(id.expires_at).getTime() - Date.now() < 15 * 60 * 1000) cls = "warn";
  }
  if (id.auth === "none") cls = "err";
  return el("span", { class: "mut" }, el("span", { class: "dot " + cls }), txt);
}

function consoleURL() {
  return ctx && ctx.console_url ? server + ctx.console_url : server;
}

async function render() {
  const st = await send({ type: "state" });
  server = st.server || "";
  $("conninfo").replaceChildren();
  if (st.connected) {
    $("conninfo").append(new URL(server).host + " · ", el("a", { onclick: disconnect }, "salir"));
  }
  show("vConnect", !st.connected);
  show("vRec", !!st.rec);
  show("vIdle", st.connected && !st.rec);
  if (!st.connected) {
    if (!$("server").value) {
      const d = await send({ type: "detect" });
      $("server").value = d.server || "";
      $("server").placeholder = d.server ? d.server : "https://tu-instancia (no encontré una local)";
    }
    return;
  }
  if (st.rec) return renderRec(st);
  if (!ctx) await loadContext("");
  if (!wlLoaded) loadWorklist();                 // the signup worklist, once per open
  if (st.lastRun && st.lastRun.lastError) $("error").textContent = st.lastRun.lastError;
}

function renderRec(st) {
  const r = st.rec;
  $("recTitle").textContent = r.account ? `Grabando como ${r.account}` : "Grabando tráfico";
  $("recSub").textContent = r.programName ? `programa ${r.programName}` : (r.program ? `programa #${r.program}` : "sin programa (tráfico global)");
  $("recIdent").replaceChildren();
  if (r.credentialId) {
    $("recIdent").append(r.identity
      ? el("div", {}, `sesión "${r.identity.name}" `, identityLine(r.identity))
      : el("div", { class: "mut" }, "Logueate en la pestaña: la sesión se guarda sola en el programa y la usan todas sus tareas."));
  }
  $("recStats").textContent = `${r.ingested} requests enviadas${st.queued ? ` · ${st.queued} en cola` : ""}${r.failed ? ` · ${r.failed} rechazadas` : ""}`;
  $("recErr").textContent = r.lastError || "";
  $("recTab").onclick = () => chrome.tabs.update(r.tabId, { active: true });
  $("recOpen").onclick = () => chrome.tabs.create({ url: server + (r.program ? "/function/programs?id=" + r.program : "/function/traffic") });
}

async function loadContext(program) {
  $("error").textContent = "";
  const out = await send({ type: "context", tab, program });
  if (!out.ok) {
    $("error").textContent = out.error;
    return;
  }
  ctx = out;
  const sel = $("program");
  sel.replaceChildren(el("option", { value: "" }, "— ninguno (tráfico global) —"));
  for (const p of ctx.programs) {
    sel.append(el("option", { value: p.id }, `${p.in_scope ? "✓ " : ""}${p.name}`));
  }
  sel.value = ctx.program || "";
  const cur = ctx.programs.find((p) => p.id === ctx.program);
  $("scope").className = "scope " + (cur && cur.in_scope ? "in" : "out");
  $("scope").textContent = !ctx.host ? "Esta pestaña no es una página web." :
    cur ? (cur.in_scope ? `${ctx.host} está en el scope` + (ctx.live_tasks ? ` · ${ctx.live_tasks} tarea(s) activa(s) usan sus sesiones` : "")
      : `${ctx.host} NO está en el scope de este programa: la sesión no se guardará`) : "";
  show("noTask", !ctx.program);
  show("accountsCard", !!ctx.program);
  if (ctx.program) renderAccounts();
}

function renderAccounts() {
  const box = $("accounts");
  box.replaceChildren();
  const accts = ctx.accounts || [];
  if (!accts.length) box.append(el("div", { class: "mut" }, "Este programa no tiene cuentas de prueba todavía. Agregá la que vas a usar."));
  for (const a of accts) {
    const role = a.note ? ` · ${a.note}` : "";
    box.append(el("div", { class: "acct" },
      el("div", { class: "who" },
        el("div", { class: "user", title: a.username }, a.username + role),
        identityLine(a.identity)),
      el("button", { class: "pri", onclick: () => start(a) }, a.identity ? "Renovar" : "Grabar")));
  }
  for (const id of ctx.other_identities || []) {
    box.append(el("div", { class: "acct" },
      el("div", { class: "who" }, el("div", { class: "user" }, `${id.name} (sin cuenta asociada)`), identityLine(id))));
  }
  const last = ctx.lastAccount;
  if (last && Date.now() - last.at < 12 * 3600 * 1000) {
    $("warnProfile").textContent = `Este perfil grabó como ${last.account} ${ago(last.at)}. Si grabás otra cuenta, cerrá sesión primero o usá otro perfil de Chrome: las cookies son del perfil.`;
    show("warnProfile", true);
    $("warnProfile").dataset.cred = String(last.credentialId);
  } else show("warnProfile", false);
}

async function start(account) {
  $("error").textContent = "";
  const warned = $("warnProfile").dataset.cred;
  if (account && warned && warned !== String(account.id) &&
      !confirm(`Este perfil tiene la sesión de otra cuenta. ¿Ya cerraste sesión y vas a entrar como ${account.username}?`)) return;
  const cur = (ctx.programs || []).find((p) => p.id === ctx.program);
  const out = await send({ type: "start", tabId: tab.id, program: ctx.program || "", programName: cur ? cur.name : "",
    credentialId: account ? account.id : 0, account: account ? account.username : "" });
  if (!out.ok) { $("error").textContent = out.error; return; }
  render();
}

async function disconnect() {
  await send({ type: "disconnect" });
  ctx = null;
  worklist = null; wlLoaded = false;
  render();
}

// ---------- signup worklist (from the recon pipeline) ----------
let worklist = null;
let wlOutcome = {};          // url -> { status, note }
let wlMode = "pick";         // "pick" | "all" (grabar todo: auto-advance on finish)
let wlCurrent = null;        // url of the app currently being worked / recorded
let wlLoaded = false;

// What came of trying to register at an app. "grabada" is success; the rest say
// why it could not be captured, so the worklist doubles as a log.
const OUTCOMES = [
  ["", "— pendiente —"],
  ["grabada", "\u2713 grabada"],
  ["otp", "no pude: OTP / tel\u00e9fono"],
  ["pago", "no pude: registro de pago"],
  ["email", "no pude: contacto por email / ventas"],
  ["captcha", "no pude: captcha me fren\u00f3"],
  ["noreg", "sin registro self-service"],
  ["otro", "otro (anotar\u2026)"],
];

function easeBadge(signup) {
  const label = { easy: "f\u00e1cil", captcha: "captcha", phone: "tel\u00e9fono", gated: "cerrado", spa: "SPA" }[signup] || signup;
  return el("span", { class: "badge b-" + (signup || "gated") }, label);
}

async function navigate(url) {
  const [t] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!t) return;
  wlCurrent = url;
  await chrome.tabs.update(t.id, { url });
  tab = { ...t, url };            // resolve by the destination host
  await loadContext("");         // auto-select the program whose scope holds it, so "Grabar" shows
}

async function setOutcome(url, status, note) {
  if (!status) delete wlOutcome[url];
  else wlOutcome[url] = { status, note: note || "" };
  await chrome.storage.local.set({ wlOutcome });
  renderWorklist();
  if (status && wlMode === "all") await nextApp();   // resolve one -> jump to the next
}

async function onOutcomePick(url, status) {
  let note = "";
  if (status === "otro") {
    note = (prompt("\u00bfPor qu\u00e9 no se pudo? (nota libre)") || "").trim();
    if (!note) { renderWorklist(); return; }         // cancelled -> leave as-is
  }
  await setOutcome(url, status, note);
}

function allRows() {
  const rows = [];
  for (const p of (worklist && worklist.programs) || []) {
    for (const r of p.register_urls || []) rows.push({ program: p.program, ...r });
  }
  return rows;
}

function renderWorklist() {
  const box = $("wl");
  box.replaceChildren();
  if (!worklist) return;
  const q = $("wlFilter").value.trim().toLowerCase();
  let shown = 0;
  for (const p of worklist.programs || []) {
    const urls = (p.register_urls || []).filter((r) =>
      !q || p.program.toLowerCase().includes(q) || (r.url || "").toLowerCase().includes(q));
    if (!urls.length) continue;
    box.append(el("div", { class: "wlprog" },
      el("b", {}, p.program),
      el("span", { class: "mut" }, `  ${p.easy || 0} f\u00e1cil \u00b7 ${p.spa || 0} SPA`)));
    for (const r of urls) {
      const oc = wlOutcome[r.url];
      shown++;
      const sel = el("select", { class: "oc", title: "resultado",
        onchange: (e) => onOutcomePick(r.url, e.target.value) });
      for (const [k, v] of OUTCOMES) {
        const o = el("option", { value: k }, v);
        if ((oc ? oc.status : "") === k) o.setAttribute("selected", "");
        sel.append(o);
      }
      const cls = "wlrow" + (oc ? (oc.status === "grabada" ? " done" : " skip") : "") + (r.url === wlCurrent ? " cur" : "");
      box.append(el("div", { class: cls },
        easeBadge(r.signup),
        el("span", { class: "u", title: r.url + (oc && oc.note ? " \u2014 " + oc.note : "") }, r.url),
        el("button", { class: "go", onclick: () => navigate(r.url) }, "Ir"),
        sel));
    }
  }
  const rows = allRows();
  const grab = rows.filter((r) => (wlOutcome[r.url] || {}).status === "grabada").length;
  const failed = rows.filter((r) => { const s = (wlOutcome[r.url] || {}).status; return s && s !== "grabada"; }).length;
  const pend = rows.length - grab - failed;
  $("wlMsg").textContent = `${rows.length} URLs \u00b7 ${grab} grabadas \u00b7 ${failed} no se pudo \u00b7 ${pend} pendientes${q ? ` \u00b7 ${shown} en filtro` : ""}`;
}

function syncModeUI() {
  $("wlMode").textContent = wlMode === "all" ? "modo: grabar todo" : "modo: pick";
  $("wlMode").className = wlMode === "all" ? "modeon" : "";
  show("wlModeHint", wlMode === "all");
}

async function setMode(m) {
  wlMode = m;
  await chrome.storage.local.set({ wlMode });
  syncModeUI();
}

async function loadWorklist() {
  $("wlMsg").textContent = "cargando\u2026";
  const stored = await chrome.storage.local.get(["wlOutcome", "wlDone", "wlMode"]);
  wlOutcome = stored.wlOutcome || {};
  if (!stored.wlOutcome && Array.isArray(stored.wlDone)) {        // migrate old done checkboxes
    for (const u of stored.wlDone) wlOutcome[u] = { status: "grabada", note: "" };
  }
  wlMode = stored.wlMode === "all" ? "all" : "pick";
  syncModeUI();
  const out = await send({ type: "worklist" });
  if (!out.ok) { $("wlMsg").textContent = out.error || "no disponible"; return; }
  worklist = out.worklist || {};
  wlLoaded = true;
  renderWorklist();
}

async function nextApp() {
  const next = allRows().find((r) => !wlOutcome[r.url]);
  if (next) { await navigate(next.url); }
  else { wlCurrent = null; renderWorklist(); $("wlMsg").textContent = "worklist completo \ud83c\udf89"; }
}

$("wlReload").onclick = loadWorklist;
$("wlProvision").onclick = async () => {
  $("wlMsg").textContent = "creando programas en BOUNTEX…";
  const out = await send({ type: "provision" });
  if (!out.ok) { $("wlMsg").textContent = out.error || "no se pudo"; return; }
  const r = out.result || {};
  $("wlMsg").textContent = `creados ${r.created || 0} · ya existían ${r.existed || 0} · ${r.scope_added || 0} reglas de scope`;
  ctx = null; wlLoaded = false;        // re-read context + worklist with the new programs
  render();
};
$("wlFilter").oninput = renderWorklist;
$("wlMode").onclick = () => setMode(wlMode === "all" ? "pick" : "all");
chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.type === "command" && msg.name === "next-app") nextApp();
});

$("connect").onclick = async () => {
  $("connect").disabled = true;
  $("connect").textContent = "Esperando autorización…";
  const out = await send({ type: "connect", server: $("server").value });
  $("connect").disabled = false;
  $("connect").textContent = "Conectar";
  $("error").textContent = out.ok ? "" : out.error;
  render();
};
$("server").addEventListener("keydown", (e) => e.key === "Enter" && $("connect").click());
$("program").onchange = () => loadContext($("program").value || "-");
$("stop").onclick = async () => {
  await send({ type: "stop" });
  ctx = null;
  const advance = wlMode === "all" && wlCurrent && !wlOutcome[wlCurrent];
  await render();                                              // back to the idle view
  if (advance) await setOutcome(wlCurrent, "grabada", "");     // finishing resolves it and jumps to the next
};
$("open").onclick = () => chrome.tabs.create({ url: consoleURL() });
$("startNoAcct").onclick = () => start(null);
$("startGlobal").onclick = () => start(null);
$("addToggle").onclick = () => { show("addForm", true); $("aUser").focus(); };
$("aCancel").onclick = () => show("addForm", false);
$("aSave").onclick = async () => {
  const username = $("aUser").value.trim();
  if (!username) return;
  const out = await send({ type: "addAccount", program: ctx.program, domain: ctx.host || "", username,
    password: $("aPass").value, note: $("aRole").value.trim() });
  if (!out.ok) { $("error").textContent = out.error; return; }
  $("aUser").value = $("aPass").value = $("aRole").value = "";
  show("addForm", false);
  loadContext(ctx.program);
};

(async () => {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  await render();
  setInterval(async () => {
    const st = await send({ type: "state" });
    if (st.rec) { show("vRec", true); show("vIdle", false); renderRec(st); }
    else if (!$("vRec").classList.contains("hidden")) { ctx = null; render(); }
  }, 1000);
})();
