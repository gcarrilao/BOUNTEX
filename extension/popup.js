const $ = (id) => document.getElementById(id);

async function refreshState() {
  const st = await chrome.runtime.sendMessage({ type: "getState" });
  const lines = [];
  lines.push(st.capturing
    ? `● Recording tab ${st.tabId}`
    : "○ Not recording");
  lines.push(`ingested: ${st.ingested} · queued: ${st.queued} · failed: ${st.failed}`);
  if (st.task) lines.push(`task ${st.task}${st.identity ? ` · identity "${st.identity}"` : ""}`);
  if (st.identityStatus) lines.push(st.identityStatus);
  $("status").textContent = lines.join("\n");
  $("error").textContent = st.lastError || "";
}

// loadTasks fills the task picker from the BOUNTEX API (needs URL + token).
async function loadTasks(selected) {
  const sel = $("task");
  const serverUrl = $("serverUrl").value.trim().replace(/\/+$/, "");
  const token = $("token").value.trim();
  if (!serverUrl || !token) return;
  try {
    const res = await fetch(`${serverUrl}/api/tasks`, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const out = await res.json();
    const tasks = Array.isArray(out) ? out : (out.tasks || []);
    sel.length = 1; // keep "none"
    for (const t of tasks) {
      const opt = document.createElement("option");
      opt.value = String(t.id);
      opt.textContent = `#${t.id} — ${t.name || "(unnamed)"}`;
      sel.appendChild(opt);
    }
    sel.value = selected || "";
  } catch (e) {
    $("error").textContent = `could not list tasks: ${e.message}`;
  }
}

$("save").addEventListener("click", async () => {
  await chrome.storage.local.set({
    serverUrl: $("serverUrl").value.trim(),
    token: $("token").value.trim(),
    task: $("task").value,
    identity: $("identity").value.trim(),
  });
  $("save").textContent = "Saved ✓";
  setTimeout(() => ($("save").textContent = "Save settings"), 1200);
  loadTasks($("task").value);
});

$("start").addEventListener("click", async () => {
  // Start uses what is on screen, saved or not.
  await chrome.storage.local.set({ task: $("task").value, identity: $("identity").value.trim() });
  const out = await chrome.runtime.sendMessage({ type: "start" });
  if (out && out.ok === false) $("error").textContent = out.error || "failed to start";
  refreshState();
});

$("stop").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "stop" });
  refreshState();
});

$("flush").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "flushNow" });
  refreshState();
});

(async () => {
  const { serverUrl = "", token = "", task = "", identity = "" } =
    await chrome.storage.local.get(["serverUrl", "token", "task", "identity"]);
  $("serverUrl").value = serverUrl;
  $("token").value = token;
  $("identity").value = identity;
  await loadTasks(task);
  refreshState();
  setInterval(refreshState, 1500);
})();
