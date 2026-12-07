// BOUNTEX Capture — background service worker.
//
// Connection: OAuth 2.1 against the BOUNTEX instance (the same flow the MCP
// uses): dynamic client registration with the extension's chromiumapp.org
// redirect, PKCE, launchWebAuthFlow on the consent page (which reuses the
// console session), and refresh tokens. No URL+token pasting.
//
// Recording: one tab through chrome.debugger (Network domain), for one
// program, optionally as one of the program's test accounts. Text exchanges go to
// POST /api/traffic/ingest in the background, every FLUSH_MS or FLUSH_AT
// entries, with the account id: the server turns the in-scope session
// (Authorization / Cookie / Set-Cookie) into the program session linked to it,
// which every task launched from the program uses.
//
// MV3 kills this worker after ~30 s idle. Everything that must survive lives
// in chrome.storage: the connection (local), the recording and the unsent
// queue (session). Every entry point awaits `ready`, so a debugger event that
// wakes a fresh worker continues the recording instead of dropping it.

const FLUSH_AT = 10;
const FLUSH_MS = 2000;
const MAX_QUEUE = 200;
const MAX_BODY = 256 * 1024; // UTF-16 units; the server cap (bytes) is the backstop
const MAX_TRACKED = 500;
const SKIP_MIME = ["image/", "font/", "audio/", "video/", "application/octet-stream"];
const DEFAULT_SERVERS = ["http://localhost:8787", "http://127.0.0.1:8787"];

let conn = null; // {server, clientId, redirect, access, refresh, exp}
let rec = null; // {tabId, program, programName, credentialId, account, ingested, failed, lastError, identity, startedAt}
let queue = [];
const inflight = new Map(); // debugger requestId -> partial request (lost on worker death: acceptable)
let flushTimer = null;
let flushing = false;

const ready = (async () => {
  ({ conn = null } = await chrome.storage.local.get("conn"));
  ({ rec = null, queue = [] } = await chrome.storage.session.get(["rec", "queue"]));
  if (rec) {
    // The worker restarted mid-recording: make sure the debugger is still on
    // the tab (it usually is; it survives the worker) and resume flushing.
    try {
      await chrome.debugger.attach({ tabId: rec.tabId }, "1.3");
      await chrome.debugger.sendCommand({ tabId: rec.tabId }, "Network.enable", {});
    } catch (e) {
      if (!/already attached/i.test(e.message || "")) {
        rec.lastError = "the recording stopped: " + e.message;
        await endRecording(false);
      }
    }
    badge();
    scheduleFlush();
  }
})();

// ---------- connection ----------

function b64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function probe(server) {
  try {
    const r = await fetch(server + "/.well-known/oauth-authorization-server", { cache: "no-store" });
    return r.ok;
  } catch (_) {
    return false;
  }
}

// detectServer finds a running local instance so the usual case needs no URL.
async function detectServer() {
  for (const s of DEFAULT_SERVERS) if (await probe(s)) return s;
  return "";
}

async function connect(server) {
  server = String(server || "").trim().replace(/\/+$/, "");
  if (!server) server = await detectServer();
  if (!server) return { ok: false, error: "No encontré BOUNTEX en localhost:8787. Escribí la URL de tu instancia." };
  if (!/^https?:\/\//.test(server)) server = "https://" + server;
  if (!(await probe(server))) return { ok: false, error: `No respondió ${server} (¿URL correcta? ¿certificado mTLS instalado en el navegador?)` };

  const redirect = chrome.identity.getRedirectURL("bountex");
  let clientId = conn && conn.server === server && conn.redirect === redirect ? conn.clientId : "";
  if (!clientId) {
    const r = await fetch(server + "/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "BOUNTEX Capture (navegador)", redirect_uris: [redirect] }),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) return { ok: false, error: "registro OAuth: " + (j.error_description || r.status) };
    clientId = j.client_id;
  }
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const state = b64url(crypto.getRandomValues(new Uint8Array(12)));
  const auth = new URL(server + "/oauth/authorize");
  auth.search = new URLSearchParams({
    response_type: "code", client_id: clientId, redirect_uri: redirect,
    code_challenge: challenge, code_challenge_method: "S256", state,
  }).toString();
  let back;
  try {
    back = new URL(await chrome.identity.launchWebAuthFlow({ url: auth.toString(), interactive: true }));
  } catch (e) {
    return { ok: false, error: "autorización cancelada" };
  }
  if (back.searchParams.get("state") !== state) return { ok: false, error: "respuesta OAuth inválida (state)" };
  if (back.searchParams.get("error")) return { ok: false, error: "acceso denegado" };
  const tok = await tokenRequest(server, {
    grant_type: "authorization_code", code: back.searchParams.get("code"),
    redirect_uri: redirect, client_id: clientId, code_verifier: verifier,
  });
  if (tok.error) return { ok: false, error: tok.error };
  conn = { server, clientId, redirect, ...tok };
  await chrome.storage.local.set({ conn });
  return { ok: true };
}

async function tokenRequest(server, form) {
  try {
    const r = await fetch(server + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(form).toString(),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) return { error: j.error_description || `token: HTTP ${r.status}`, fatal: r.status === 400 };
    return { access: j.access_token, refresh: j.refresh_token || form.refresh_token, exp: Date.now() + (j.expires_in || 3600) * 1000 };
  } catch (e) {
    return { error: "sin conexión con BOUNTEX: " + e.message };
  }
}

let refreshing = null;
async function accessToken() {
  if (!conn) return "";
  if (Date.now() < conn.exp - 60_000) return conn.access;
  refreshing ||= (async () => {
    const tok = await tokenRequest(conn.server, { grant_type: "refresh_token", refresh_token: conn.refresh, client_id: conn.clientId });
    if (tok.error) {
      if (tok.fatal) await disconnect(); // revoked or expired: connect again
      return;
    }
    conn = { ...conn, ...tok };
    await chrome.storage.local.set({ conn });
  })().finally(() => (refreshing = null));
  await refreshing;
  return conn ? conn.access : "";
}

async function disconnect() {
  if (rec) await endRecording(true);
  conn = null;
  await chrome.storage.local.remove("conn");
}

// api calls BOUNTEX as the operator; a 401 refreshes once.
async function api(path, opts = {}) {
  if (!conn) throw new Error("no conectado");
  for (let attempt = 0; attempt < 2; attempt++) {
    const token = await accessToken();
    if (!token) throw new Error("sesión vencida: conectá de nuevo");
    const r = await fetch(conn.server + path, {
      ...opts,
      headers: { ...(opts.headers || {}), Authorization: "Bearer " + token, ...(opts.body ? { "Content-Type": "application/json" } : {}) },
    });
    if (r.status === 401 && attempt === 0) {
      conn.exp = 0;
      continue;
    }
    const text = await r.text();
    let j = {};
    try { j = text ? JSON.parse(text) : {}; } catch (_) { j = { error: text.slice(0, 200) }; }
    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
    return j;
  }
}

// ---------- recording ----------

async function persist() {
  await chrome.storage.session.set({ rec, queue });
}

function badge() {
  if (!rec) {
    chrome.action.setBadgeText({ text: "" });
    return;
  }
  const n = rec.ingested + queue.length;
  chrome.action.setBadgeText({ text: n ? (n > 999 ? "999+" : String(n)) : "REC" });
  chrome.action.setBadgeBackgroundColor({ color: rec.lastError ? "#b91c1c" : "#c2410c" });
}

async function startRecording({ tabId, program, programName, credentialId, account }) {
  if (!conn) return { ok: false, error: "Conectá BOUNTEX primero." };
  if (rec) await endRecording(true);
  try {
    await chrome.debugger.attach({ tabId }, "1.3");
  } catch (e) {
    if (!/already attached/i.test(e.message || "")) return { ok: false, error: "no pude grabar esta pestaña: " + e.message };
  }
  await chrome.debugger.sendCommand({ tabId }, "Network.enable", {});
  rec = { tabId, program: program || "", programName: programName || "", credentialId: credentialId || 0, account: account || "",
    ingested: 0, failed: 0, lastError: "", identity: null, startedAt: Date.now() };
  queue = [];
  inflight.clear();
  if (credentialId) {
    const { lastAccount = {} } = await chrome.storage.local.get("lastAccount");
    lastAccount[`${conn.server}|p${program}`] = { credentialId, account, at: Date.now() };
    await chrome.storage.local.set({ lastAccount });
  }
  await persist();
  badge();
  chrome.alarms.create("bountex-flush", { periodInMinutes: 0.5 });
  return { ok: true };
}

async function endRecording(flushFirst) {
  const r = rec;
  if (!r) return;
  if (flushFirst) await flush(true);
  try {
    await chrome.debugger.detach({ tabId: r.tabId });
  } catch (_) { /* tab gone or already detached */ }
  rec = null;
  queue = [];
  inflight.clear();
  chrome.alarms.clear("bountex-flush");
  await chrome.storage.session.set({ rec: null, queue: [], lastRun: r });
  badge();
}

function scheduleFlush() {
  if (flushTimer || !rec) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    flush(false);
  }, FLUSH_MS);
}

async function flush(all) {
  if (flushing || !rec || !queue.length) return;
  flushing = true;
  try {
    do {
      const batch = queue.slice(0, FLUSH_AT);
      try {
        const out = await api("/api/traffic/ingest", {
          method: "POST",
          body: JSON.stringify({ exchanges: batch, program: rec.program || undefined, credential_id: rec.credentialId || undefined }),
        });
        queue.splice(0, batch.length);
        rec.ingested += out.ingested || 0;
        rec.failed += out.failed || 0;
        rec.lastError = out.identity_error ? "identidad: " + out.identity_error : "";
        if (out.identity) rec.identity = out.identity;
      } catch (e) {
        rec.lastError = "no se pudo enviar (reintento): " + e.message;
        break; // keep the batch; the next tick retries
      }
    } while (all && rec && queue.length);
  } finally {
    flushing = false;
    if (rec) {
      await persist();
      badge();
      if (queue.length) scheduleFlush();
    }
  }
}

function skipBody(mime) {
  const mt = (mime || "").toLowerCase();
  return SKIP_MIME.some((p) => mt.startsWith(p));
}

function truncate(s) {
  return s.length <= MAX_BODY ? s : s.slice(0, MAX_BODY) + "\n... [truncated by extension]";
}

function headerMap(raw) {
  const out = {};
  if (Array.isArray(raw)) {
    for (const h of raw) if (h && h.name != null) out[String(h.name).toLowerCase()] = h.value;
  } else {
    for (const [k, v] of Object.entries(raw || {})) out[String(k).toLowerCase()] = v;
  }
  return out;
}

async function queueExchange(info) {
  const response = info.response;
  const respHeaders = headerMap(response.headers);
  // requestWillBeSent misses cookies and other headers the network stack adds;
  // requestWillBeSentExtraInfo carries the ones actually sent.
  const reqHeaders = { ...(info.headers || {}), ...(info.extraHeaders || {}) };
  let respBody = "";
  if (!skipBody(respHeaders["content-type"])) {
    try {
      const body = await chrome.debugger.sendCommand({ tabId: rec.tabId }, "Network.getResponseBody", { requestId: info.requestId });
      if (body && !body.base64Encoded) respBody = truncate(body.body || "");
    } catch (_) { /* body already discarded */ }
  }
  if (!rec) return;
  queue.push({
    method: info.method, url: info.url, status: response.status || 0,
    requestHeaders: reqHeaders, requestBody: info.postData || "",
    responseHeaders: { ...respHeaders, ...(info.extraResponseHeaders || {}) }, responseBody: respBody,
  });
  if (queue.length > MAX_QUEUE) {
    queue.splice(0, queue.length - MAX_QUEUE);
    rec.lastError = "BOUNTEX no responde: se descartaron las requests más viejas";
  }
  await persist();
  badge();
  if (queue.length >= FLUSH_AT) flush(false);
  else scheduleFlush();
}

function track(id) {
  let info = inflight.get(id);
  if (!info) {
    if (inflight.size >= MAX_TRACKED) inflight.delete(inflight.keys().next().value);
    info = { requestId: id };
    inflight.set(id, info);
  }
  return info;
}

chrome.debugger.onEvent.addListener(async (source, method, params) => {
  await ready;
  if (!rec || source.tabId !== rec.tabId) return;
  switch (method) {
    case "Network.requestWillBeSent": {
      if (params.request.url.startsWith("data:")) return;
      const info = track(params.requestId);
      Object.assign(info, { method: params.request.method, url: params.request.url,
        headers: params.request.headers, postData: truncate(params.request.postData || "") });
      return;
    }
    case "Network.requestWillBeSentExtraInfo":
      track(params.requestId).extraHeaders = headerMap(params.headers);
      return;
    case "Network.responseReceivedExtraInfo":
      track(params.requestId).extraResponseHeaders = headerMap(params.headers);
      return;
    case "Network.responseReceived":
      track(params.requestId).response = params.response;
      return;
    case "Network.loadingFailed":
      inflight.delete(params.requestId);
      return;
    case "Network.loadingFinished": {
      const info = inflight.get(params.requestId);
      inflight.delete(params.requestId);
      if (info && info.response && info.url) {
        queueExchange(info).catch((e) => {
          if (rec) rec.lastError = e.message;
        });
      }
    }
  }
});

chrome.debugger.onDetach.addListener(async (source, reason) => {
  await ready;
  if (rec && source.tabId === rec.tabId) {
    rec.lastError = reason === "canceled_by_user"
      ? "Cancelaste la grabación desde la barra de Chrome."
      : "Chrome soltó la pestaña (¿abriste DevTools?). Volvé a grabar.";
    const r = rec;
    await flush(true);
    rec = null;
    await chrome.storage.session.set({ rec: null, queue: [], lastRun: r });
    chrome.alarms.clear("bountex-flush");
    badge();
  }
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  await ready;
  if (rec && rec.tabId === tabId) await endRecording(true);
});

chrome.alarms.onAlarm.addListener(async (a) => {
  await ready;
  if (a.name === "bountex-flush") await flush(true);
});

// ---------- popup API ----------

async function context(tab, program) {
  const q = new URLSearchParams({ url: tab && tab.url ? tab.url : "" });
  if (program) q.set("program", program);
  const out = await api("/api/ext/context?" + q.toString());
  const { lastAccount = {} } = await chrome.storage.local.get("lastAccount");
  out.lastAccount = out.program ? lastAccount[`${conn.server}|p${out.program}`] || null : null;
  return out;
}

// The toolbar icon opens the side panel (a persistent right pane), not a popup.
chrome.runtime.onInstalled.addListener(() => {
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
});
chrome.sidePanel && chrome.sidePanel.setPanelBehavior &&
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});

// Keyboard shortcuts. "toggle-recording" stops a live recording here (no UI
// needed); starting and "next-app" need the panel's current selection, so they
// are forwarded to the open panel, which acts on them.
chrome.commands.onCommand.addListener(async (name) => {
  await ready;
  if (name === "toggle-recording" && rec) { await endRecording(true); return; }
  chrome.runtime.sendMessage({ type: "command", name }).catch(() => {});
});

chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  (async () => {
    await ready;
    try {
      switch (msg && msg.type) {
        case "state": {
          const { lastRun = null } = await chrome.storage.session.get("lastRun");
          return reply({ ok: true, connected: !!conn, server: conn ? conn.server : "", rec, queued: queue.length, lastRun });
        }
        case "detect":
          return reply({ ok: true, server: await detectServer() });
        case "connect":
          return reply(await connect(msg.server));
        case "disconnect":
          await disconnect();
          return reply({ ok: true });
        case "context":
          return reply({ ok: true, ...(await context(msg.tab, msg.program)) });
        case "worklist":
          return reply({ ok: true, worklist: await api("/api/recon/signup_worklist") });
        case "provision":
          return reply({ ok: true, result: await api("/api/recon/provision", { method: "POST", body: "{}" }) });
        case "addAccount": {
          const c = await api(`/api/programs/${encodeURIComponent(msg.program)}/credentials`, {
            method: "POST", body: JSON.stringify({ domain: msg.domain, username: msg.username, password: msg.password, note: msg.note }),
          });
          return reply({ ok: true, account: c });
        }
        case "start":
          return reply(await startRecording(msg));
        case "stop":
          await endRecording(true);
          return reply({ ok: true });
        default:
          return reply({ ok: false, error: "mensaje desconocido" });
      }
    } catch (e) {
      reply({ ok: false, error: e.message });
    }
  })();
  return true;
});
