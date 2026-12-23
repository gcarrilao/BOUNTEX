package com.bountex.capture

import android.annotation.SuppressLint
import android.os.Bundle
import android.view.View
import android.webkit.CookieManager
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executor
import kotlin.concurrent.thread

/**
 * Stage 3: capture a logged-in session into BOUNTEX, the mobile twin of the
 * extension's recording. Pick a program + test account, log in to the target in
 * the in-app WebView (HITL — you clear CAPTCHA/SMS yourself), then "Capturar":
 * we read the WebView cookies and POST one in-scope exchange carrying the Cookie
 * to /api/traffic/ingest, which binds the session to the account for every task.
 */
class CaptureActivity : AppCompatActivity() {

    private lateinit var configPanel: View
    private lateinit var filterSpinner: Spinner
    private lateinit var programSpinner: Spinner
    private lateinit var accountSpinner: Spinner
    private lateinit var targetSpinner: Spinner
    private lateinit var urlInput: EditText
    private lateinit var web: WebView
    private lateinit var status: TextView
    private lateinit var captureBtn: Button
    private lateinit var fieldHint: TextView
    private lateinit var topBar: View
    private lateinit var autofillBar: View
    private lateinit var captureRow: View
    private lateinit var exitFullscreenBtn: Button
    private lateinit var recBtn: Button
    private lateinit var surfaceBtn: Button
    private lateinit var surfacePicker: View
    private lateinit var surfaceList: LinearLayout
    // Neutral colour of the ▶ button, captured at onCreate to restore it (F4).
    private var defaultBtnColor = 0
    // Fullscreen: hide the system bars + all app chrome, leaving only the WebView.
    private var fullscreen = false

    // ---- WebView egress recording (⏺ REC) ----
    // The capture tunnel + session that route the WebView through the VPS recording
    // MITM. `recording` is the operator's intent (survives a brief onPause); the
    // process-wide ProxyController override is applied ONLY while this activity is
    // foreground and torn down in onPause/onDestroy so it never leaks into another
    // WebView (e.g. OAuthWebViewActivity).
    private var tunnel: CaptureTunnel? = null
    @Volatile private var captureSession: String? = null
    private var tunnelPort = -1
    private var recording = false
    private var proxyApplied = false
    private var recStarting = false
    // Runs the ProxyController callback inline; it only flips a UI/state flag.
    private val proxyExecutor = Executor { it.run() }
    // Compare the bundled MITM CA against the server's once per app run (optional).
    private var caChecked = false

    private var programIds = listOf<String>()
    private var accountIds = listOf<Long>()
    private var accountUsernames = listOf<String>()
    private var accountDomains = listOf<String>()
    private var accountHasPass = listOf<Boolean>()
    // Role (note) per account and a freshness state for its recorded session:
    // "" | "fresh" | "soon" | "expired" (F1/F6).
    private var accountNotes = listOf<String>()
    private var accountSession = listOf<String>()
    private var targetUrls = listOf<String>()

    // Avoid re-toasting "ya hay sesión" for the same account on every reselect (F6).
    private var freshToastedCid = -1L
    // Run the login-cleaner on every page load (F8); device-only, default off.
    private var autoClean = false

    // Signup/register surfaces (per-ASSET) of the selected program. The chosen one is
    // `currentSurfaceUrl`; an SSO bounce flags THAT surface server-side, never the
    // whole program. The program's "login" label is server-derived from "has >=1
    // capturable surface", so "Worth login" already reflects surfaces.
    private var currentSurfaces = listOf<Surface>()
    private var currentSurfaceUrl: String? = null
    // Surfaces already flagged SSO this program-load — flag each at most once.
    private val flaggedSurfaces = mutableSetOf<String>()
    // Suppress the targetSpinner's adapter-set auto-open: the surface flow owns the
    // initial page open on program select; a manual target pick still navigates.
    private var ignoreTargetAutoOpen = false
    // 0-surface fallback: open the first scope target, but it may not be loaded yet
    // when the surface fetch returns — open it once the targets arrive.
    private var openScopeTargetPending = false
    // Restore the last page across launches: (programId, url) to reopen once loaded.
    private var pendingRestore: Pair<String, String>? = null
    private var restored = false

    // A program's self-serve signup surface (per-asset), from /api/companies/{id}/surfaces.
    // signup difficulty ∈ easy|spa|gated|captcha|phone|"".
    private data class Surface(
        val url: String,
        val signup: String,
        val source: String,
        val capturable: Boolean,
        val flagReason: String,
    )

    // Full program list + their labels (from /api/companies), filtered into the
    // program spinner by the chosen filter so the picker isn't a wall of apps.
    private var allProgramIds = listOf<String>()
    private var allProgramNames = listOf<String>()
    private var labelsById = mapOf<String, List<String>>()

    // Filters mirror the web Programs page. "Worth login" is the default (worth a
    // login = worth scanning); the H1-quality filters narrow it further.
    private val filters = listOf(
        "Worth login", "Fresh", "Fast pay", "Managed", "Low barrier", "Safe harbor",
        "Untouched", "Con login", "Cloudflare", "Todos",
    )
    private var filterKey = "Worth login"

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_capture)
        BountexApi.load(this)

        configPanel = findViewById(R.id.configPanel)
        filterSpinner = findViewById(R.id.filterSpinner)
        programSpinner = findViewById(R.id.programSpinner)
        accountSpinner = findViewById(R.id.accountSpinner)
        targetSpinner = findViewById(R.id.targetSpinner)
        urlInput = findViewById(R.id.urlInput)
        web = findViewById(R.id.webview)
        status = findViewById(R.id.captureStatus)
        captureBtn = findViewById(R.id.captureBtn)
        fieldHint = findViewById(R.id.fieldHint)
        topBar = findViewById(R.id.topBar)
        autofillBar = findViewById(R.id.autofillBar)
        captureRow = findViewById(R.id.captureRow)
        exitFullscreenBtn = findViewById(R.id.exitFullscreenBtn)
        recBtn = findViewById(R.id.recBtn)
        surfaceBtn = findViewById(R.id.surfaceBtn)
        surfacePicker = findViewById(R.id.surfacePicker)
        surfaceList = findViewById(R.id.surfaceList)
        defaultBtnColor = captureBtn.currentTextColor

        // Restore the last filter from the device.
        val prefs = getPreferences(MODE_PRIVATE)
        filterKey = prefs.getString("last_filter", filterKey) ?: filterKey
        autoClean = prefs.getBoolean("auto_clean", false)

        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        // Render pages at a sane mobile width and let them scroll/zoom, so desktop-ish
        // or oversized login pages don't get stuck (no visible zoom buttons).
        web.settings.useWideViewPort = true
        web.settings.loadWithOverviewMode = true
        web.settings.setSupportZoom(true)
        web.settings.builtInZoomControls = true
        web.settings.displayZoomControls = false
        web.isScrollbarFadingEnabled = true
        web.webViewClient = object : WebViewClient() {
            override fun onPageStarted(view: WebView?, url: String?, favicon: android.graphics.Bitmap?) {
                if (!url.isNullOrBlank() && url.startsWith("http")) {
                    getPreferences(MODE_PRIVATE).edit().putString("last_url", url).apply()
                    maybeFlagSso(url)
                }
            }
            override fun onPageFinished(view: WebView?, url: String?) {
                refreshReadyState(url)          // F4: arm/disarm the ▶ + login chip
                if (autoClean) runCleanLogin(false) // F8: silent one-shot cleaner
            }
        }
        CookieManager.getInstance().setAcceptCookie(true)
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, true)

        findViewById<Button>(R.id.goBtn).setOnClickListener { loadUrl() }
        findViewById<Button>(R.id.newAccountBtn).setOnClickListener { newAccount() }
        findViewById<Button>(R.id.captureBtn).setOnClickListener { capture() }
        recBtn.setOnClickListener { toggleRecord() }
        findViewById<Button>(R.id.configToggle).setOnClickListener {
            configPanel.visibility = if (configPanel.visibility == View.GONE) View.VISIBLE else View.GONE
        }
        findViewById<Button>(R.id.fullscreenBtn).setOnClickListener { setFullscreen(true) }
        exitFullscreenBtn.setOnClickListener { setFullscreen(false) }
        surfaceBtn.setOnClickListener { toggleSurfacePicker() }
        findViewById<Button>(R.id.surfacePickerClose).setOnClickListener { surfacePicker.visibility = View.GONE }
        findViewById<Button>(R.id.fillEmailBtn).apply {
            setOnClickListener { smartFill("email") }          // smart: fills the field actually present (F5)
            setOnLongClickListener { editEmailConfig(); true }  // long-press edits the email bases
        }
        findViewById<Button>(R.id.fillEmailMenuBtn).setOnClickListener { showEmailMenu(it) }
        findViewById<Button>(R.id.fillPassBtn).setOnClickListener { smartFill("password") }
        findViewById<Button>(R.id.fillPassMenuBtn).setOnClickListener { showPassMenu(it) }
        findViewById<Button>(R.id.cleanBtn).apply {
            setOnClickListener { runCleanLogin(true) }           // F8: tick remember-me + close banner
            setOnLongClickListener {                              // long-press toggles auto-clean on load
                autoClean = !autoClean
                getPreferences(MODE_PRIVATE).edit().putBoolean("auto_clean", autoClean).apply()
                done(if (autoClean) "Auto-limpiar al cargar: ON" else "Auto-limpiar al cargar: OFF")
                true
            }
        }

        programSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                if (pos in programIds.indices) {
                    getPreferences(MODE_PRIVATE).edit().putString("last_program_id", programIds[pos]).apply()
                    // The surface flow owns the initial page open; don't let the target
                    // spinner's adapter-set auto-fire pre-empt it.
                    ignoreTargetAutoOpen = true
                    openScopeTargetPending = false
                    surfacePicker.visibility = View.GONE
                    loadAccounts(programIds[pos])
                    loadTargets(programIds[pos])
                    loadSurfaces(programIds[pos])
                }
            }
            override fun onNothingSelected(p: AdapterView<*>?) {}
        }

        accountSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                // F6: if the selected account already has a live, non-expiring session,
                // say so (no need to re-login) — once per account.
                if (accountSession.getOrElse(pos) { "" } == "fresh") {
                    status.text = "● sesión capturada vigente"
                    captureBtn.setTextColor(ContextCompat.getColor(this@CaptureActivity, android.R.color.holo_green_dark))
                    val cid = accountIds.getOrElse(pos) { -1L }
                    if (cid != freshToastedCid) {
                        freshToastedCid = cid
                        Toast.makeText(
                            this@CaptureActivity,
                            "Ya hay sesión — no hace falta re-loguear salvo que quieras refrescarla.",
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
            }
            override fun onNothingSelected(p: AdapterView<*>?) {}
        }

        targetSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                if (pos in targetUrls.indices) {
                    // The surface flow owns the initial open on program select; swallow
                    // the adapter-set auto-fire once (restore / surfaces / 0-surface
                    // fallback are all handled by loadSurfaces). A genuine manual target
                    // pick below navigates to a scope root — not a capturable surface.
                    if (ignoreTargetAutoOpen) {
                        ignoreTargetAutoOpen = false
                        return
                    }
                    currentSurfaceUrl = null
                    openUrlCollapsing(targetUrls[pos])
                }
            }
            override fun onNothingSelected(p: AdapterView<*>?) {}
        }

        filterSpinner.adapter = ArrayAdapter(
            this, android.R.layout.simple_spinner_dropdown_item,
            filters.map { "Filtro: $it" }
        )
        filterSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                if (pos in filters.indices && filters[pos] != filterKey) {
                    filterKey = filters[pos]
                    getPreferences(MODE_PRIVATE).edit().putString("last_filter", filterKey).apply()
                    applyFilter()
                }
            }
            override fun onNothingSelected(p: AdapterView<*>?) {}
        }
        // Reflect the restored filter in the spinner (no-op applyFilter: guard matches).
        filters.indexOf(filterKey).takeIf { it >= 0 }?.let { filterSpinner.setSelection(it) }

        loadPrograms()
    }

    private fun setStatus(s: String) = runOnUiThread { status.text = s }

    // keep(labels) decides if a program passes the current filter.
    private fun keep(labels: List<String>): Boolean = when (filterKey) {
        "Con login" -> "login" in labels
        "Worth login" -> "login" in labels && "account" !in labels && "cloudflare" !in labels
        "Fresh" -> "fresh" in labels
        "Fast pay" -> "fast-pay" in labels
        "Managed" -> "managed" in labels
        "Low barrier" -> "low-barrier" in labels
        "Safe harbor" -> "safe-harbor" in labels
        "Untouched" -> "untouched" in labels
        "Cloudflare" -> "cloudflare" in labels
        else -> true
    }

    // Priority score (mirrors the web Programs page): managed triage and low barrier
    // weigh most, for the goal "report and get a response".
    private fun scoreOf(labels: List<String>): Int {
        var s = 0
        if ("managed" in labels) s += 3
        if ("low-barrier" in labels) s += 2
        if ("fresh" in labels) s += 2
        if ("untouched" in labels) s += 1
        if ("fast-pay" in labels) s += 1
        if ("safe-harbor" in labels) s += 1
        return s
    }

    // applyFilter rebuilds the program spinner from the full list, ranked by score.
    private fun applyFilter() {
        data class Row(val id: String, val name: String, val score: Int)
        val rows = ArrayList<Row>()
        for (i in allProgramIds.indices) {
            val pid = allProgramIds[i]
            val labels = labelsById[pid] ?: emptyList()
            // SSO/capturable is now per-surface and server-derived: the "login" label
            // already means "has >=1 capturable surface", so no device-side exclusion.
            if (!keep(labels)) continue
            val tag = if (labels.isEmpty()) "" else "  [${labels.joinToString(",")}]"
            rows.add(Row(pid, "${allProgramNames[i]}$tag", scoreOf(labels)))
        }
        rows.sortWith(compareByDescending<Row> { it.score }.thenBy { it.name })
        val ids = ArrayList(rows.map { it.id })
        val names = ArrayList(rows.map { if (it.score > 0) "${it.score} · ${it.name}" else it.name })
        runOnUiThread {
            programIds = ids
            programSpinner.adapter = ArrayAdapter(
                this, android.R.layout.simple_spinner_dropdown_item,
                if (names.isEmpty()) listOf("(ningún programa con este filtro)") else names
            )
            status.text = "${ids.size} programa(s) · filtro: $filterKey. Elegí uno, logueate y Capturar."
            // Once, on first load: reopen the last program + page the operator was on.
            if (!restored) {
                restored = true
                val savedPid = getPreferences(MODE_PRIVATE).getString("last_program_id", "") ?: ""
                val idx = ids.indexOf(savedPid)
                if (idx >= 0) {
                    val savedUrl = getPreferences(MODE_PRIVATE).getString("last_url", "") ?: ""
                    if (savedUrl.startsWith("http")) pendingRestore = savedPid to savedUrl
                    // idx 0 is already the spinner's selection — its auto-fire loads it.
                    if (idx > 0) programSpinner.setSelection(idx)
                }
            }
        }
    }

    /** Prominent result: status line + a long Toast, so it is never missed. */
    private fun done(s: String) = runOnUiThread {
        status.text = s
        Toast.makeText(this, s, Toast.LENGTH_LONG).show()
    }

    // setFullscreen hides (or restores) the system bars + every app chrome bar, so
    // the WebView owns the whole screen for navigating and scrolling. A floating
    // "⛶ Salir" button is the only control left while fullscreen (back exits too).
    private fun setFullscreen(on: Boolean) {
        fullscreen = on
        val controller = WindowInsetsControllerCompat(window, web)
        if (on) {
            controller.systemBarsBehavior =
                WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
            controller.hide(WindowInsetsCompat.Type.systemBars())
        } else {
            controller.show(WindowInsetsCompat.Type.systemBars())
        }
        val chrome = if (on) View.GONE else View.VISIBLE
        topBar.visibility = chrome
        autofillBar.visibility = chrome
        captureRow.visibility = chrome
        fieldHint.visibility = chrome
        if (on) { configPanel.visibility = View.GONE; surfacePicker.visibility = View.GONE }
        exitFullscreenBtn.visibility = if (on) View.VISIBLE else View.GONE
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        if (fullscreen) { setFullscreen(false); return }
        super.onBackPressed()
    }

    // ---- ⏺ WebView egress recording: start/stop the VPS MITM tunnel ----

    private fun toggleRecord() {
        if (recording) stopRecording() else startRecording()
    }

    // startRecording opens a capture session on the server, brings up the loopback
    // tunnel, points the WebView proxy at it, and reloads the current page so the
    // whole login journey records from the start. Guarded against double-start.
    private fun startRecording() {
        if (recording || recStarting) return
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            done("Este WebView no soporta proxy override — no puedo grabar.")
            return
        }
        val pPos = programSpinner.selectedItemPosition
        val aPos = accountSpinner.selectedItemPosition
        if (pPos !in programIds.indices) { done("Elegí un programa para grabar."); return }
        if (aPos !in accountIds.indices) { done("Elegí (o creá) una cuenta para grabar."); return }
        val pid = programIds[pPos]
        val cid = accountIds[aPos]
        val startUrl = web.url?.takeIf { it.startsWith("http") }
            ?: targetUrls.firstOrNull()
        recStarting = true
        setRecUi(starting = true)
        setStatus("Abriendo sesión de captura ...")
        thread {
            try {
                maybeCheckCa() // optional one-time CA sanity check (non-fatal)
                val body = JSONObject().put("program", pid).put("credential_id", cid).toString()
                val resp = JSONObject(BountexApi.apiPost(this, "/api/capture/session", body))
                val session = resp.optString("session")
                if (session.isEmpty()) throw RuntimeException("respuesta sin 'session'")
                captureSession = session
                val t = CaptureTunnel(this, BountexApi.currentAlias(), session)
                t.onState = { s -> setStatus(s) }
                val port = t.start()
                if (port <= 0) throw RuntimeException("no pude abrir el tunnel local")
                tunnel = t
                tunnelPort = port
                runOnUiThread {
                    recording = true
                    recStarting = false
                    applyProxyOverride(port) {
                        // Reload so the login flow is captured from byte zero.
                        if (startUrl != null) web.loadUrl(startUrl) else web.reload()
                        setRecUi(starting = false)
                        setStatus("● GRABANDO — egress por el VPS. Logueate; al terminar tocá ⏹.")
                    }
                }
            } catch (e: Exception) {
                captureSession = null
                tunnel?.stop(); tunnel = null; tunnelPort = -1
                runOnUiThread {
                    recStarting = false
                    recording = false
                    setRecUi(starting = false)
                }
                done("No pude empezar a grabar: ${e.message}")
            }
        }
    }

    // stopRecording clears the proxy override, tears down the tunnel, closes the
    // server session, and runs the existing end-of-session cookie ingest so the
    // recorded session binds to the account's identity.
    private fun stopRecording() {
        if (!recording && tunnel == null) return
        recording = false
        val session = captureSession
        clearProxyOverride {
            tunnel?.stop(); tunnel = null; tunnelPort = -1
            setRecUi(starting = false)
            setStatus("Cerrando sesión de captura ...")
            thread {
                if (session != null) {
                    try { BountexApi.apiDelete(this, "/api/capture/session/$session") } catch (_: Exception) {}
                }
                captureSession = null
            }
            // Bind the captured session to the account (reuses the ingest path).
            capture()
        }
    }

    // applyProxyOverride routes the WebView through 127.0.0.1:<port>. Only real
    // (dotted) hosts are proxied; loopback/simple hostnames go direct, so the tunnel
    // is the sole egress for every target (fail-closed — no DIRECT fallback that
    // could leak a target straight off the phone's IP).
    private fun applyProxyOverride(port: Int, then: () -> Unit) {
        try {
            val cfg = ProxyConfig.Builder()
                .addProxyRule("127.0.0.1:$port")
                .addBypassRule("localhost")
                .addBypassRule("127.0.0.1")
                .bypassSimpleHostnames()
                .build()
            ProxyController.getInstance().setProxyOverride(cfg, proxyExecutor, Runnable {
                proxyApplied = true
                runOnUiThread { then() }
            })
        } catch (e: Exception) {
            done("No pude enrutar el WebView: ${e.message}")
            runOnUiThread { then() }
        }
    }

    private fun clearProxyOverride(then: () -> Unit) {
        if (!proxyApplied || !WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            runOnUiThread { then() }; return
        }
        try {
            ProxyController.getInstance().clearProxyOverride(proxyExecutor, Runnable {
                proxyApplied = false
                runOnUiThread { then() }
            })
        } catch (_: Exception) {
            proxyApplied = false
            runOnUiThread { then() }
        }
    }

    // setRecUi reflects the recording state on the ⏺ button (red while recording).
    private fun setRecUi(starting: Boolean) = runOnUiThread {
        when {
            starting -> { recBtn.text = "…"; recBtn.setTextColor(defaultBtnColor) }
            recording -> {
                recBtn.text = "⏹"
                recBtn.setTextColor(ContextCompat.getColor(this, R.color.bx_danger))
            }
            else -> { recBtn.text = "⏺"; recBtn.setTextColor(defaultBtnColor) }
        }
    }

    // maybeCheckCa fetches the server's MITM CA once and warns if it no longer
    // matches the bundled cert (the CA was regenerated → the app needs a rebuild).
    // Best-effort and non-fatal: any failure (capture off, parse) is ignored.
    private fun maybeCheckCa() {
        if (caChecked) return
        caChecked = true
        try {
            val raw = BountexApi.apiGet(this, "/api/capture/ca")
            val serverPem = try { JSONObject(raw).optString("pem", raw) } catch (_: Exception) { raw }
            val bundled = resources.openRawResource(R.raw.bountex_mitm_ca)
                .bufferedReader().use { it.readText() }
            fun norm(s: String) = s.replace(Regex("[^A-Za-z0-9]"), "")
            if (norm(serverPem).isNotEmpty() && norm(bundled) != norm(serverPem)) {
                done("⚠ La CA del MITM cambió — reconstruí la app con el cert nuevo o la grabación fallará por TLS.")
            }
        } catch (_: Exception) {
            // capture may be off (503) or the route absent — skip silently.
        }
    }

    override fun onPause() {
        super.onPause()
        // ProxyController is process-wide: drop the override whenever we leave the
        // foreground so it never affects another WebView. The tunnel + session stay
        // up; onResume re-applies while still recording.
        if (proxyApplied) clearProxyOverride {}
    }

    override fun onResume() {
        super.onResume()
        if (recording && !proxyApplied && tunnelPort > 0) {
            applyProxyOverride(tunnelPort) {
                setStatus("● GRABANDO — egress por el VPS.")
            }
        }
    }

    override fun onDestroy() {
        // Hard teardown: never leave the process-wide proxy override or the tunnel
        // leaking past this activity.
        val session = captureSession
        if (proxyApplied && WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            try { ProxyController.getInstance().clearProxyOverride(proxyExecutor, Runnable {}) } catch (_: Exception) {}
            proxyApplied = false
        }
        tunnel?.stop(); tunnel = null
        recording = false
        if (session != null) {
            thread { try { BountexApi.apiDelete(this, "/api/capture/session/$session") } catch (_: Exception) {} }
            captureSession = null
        }
        super.onDestroy()
    }

    private fun loadPrograms() {
        setStatus("Cargando programas ...")
        thread {
            try {
                // Labels per company (id -> [login, account, cloudflare, ...]).
                labelsById = try {
                    val cs = JSONArray(BountexApi.apiGet(this, "/api/companies"))
                    val m = HashMap<String, List<String>>()
                    for (i in 0 until cs.length()) {
                        val o = cs.getJSONObject(i)
                        val la = o.optJSONArray("labels") ?: JSONArray()
                        val list = ArrayList<String>()
                        for (k in 0 until la.length()) list.add(la.getString(k))
                        m[o.get("id").toString()] = list
                    }
                    m
                } catch (_: Exception) {
                    emptyMap()
                }

                val j = JSONObject(BountexApi.apiGet(this, "/api/ext/context?url="))
                val arr = j.optJSONArray("programs") ?: JSONArray()
                val ids = ArrayList<String>()
                val names = ArrayList<String>()
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    ids.add(o.getString("id"))
                    names.add(o.optString("name").ifEmpty { "programa ${o.getString("id")}" })
                }
                allProgramIds = ids
                allProgramNames = names
                applyFilter()
            } catch (e: Exception) {
                setStatus("Error cargando programas: ${e.message}")
            }
        }
    }

    // sessionToken turns the account's recorded identity into a label token + a
    // state code: fresh (live, >24h or no expiry) / soon (<24h) / expired. No
    // identity → empty (unchanged behaviour). Any parse failure degrades to ✓.
    private fun sessionToken(identity: JSONObject?): Pair<String, String> {
        if (identity == null) return "" to ""
        val live = identity.optBoolean("live", false)
        val exp = parseExpiryMillis(identity.optString("expires_at"))
        val now = System.currentTimeMillis()
        val dayMs = 24L * 60 * 60 * 1000
        return when {
            !live -> " ·⚠sesión vencida" to "expired"
            exp != null && exp <= now -> " ·⚠sesión vencida" to "expired"
            exp != null && exp - now < dayMs -> " ·⏳vence pronto" to "soon"
            else -> " ·✓sesión" to "fresh" // live, and no expiry info or >24h out
        }
    }

    // parseExpiryMillis parses an RFC3339 instant to epoch millis. minSdk 24 bars
    // java.time, so use SimpleDateFormat on the first 19 chars as UTC; any failure
    // (odd format, short string) → null, so the caller degrades gracefully.
    private fun parseExpiryMillis(s: String?): Long? {
        if (s.isNullOrBlank() || s.length < 19) return null
        return try {
            val fmt = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", java.util.Locale.US)
            fmt.timeZone = java.util.TimeZone.getTimeZone("UTC")
            fmt.parse(s.substring(0, 19))?.time
        } catch (_: Exception) {
            null
        }
    }

    private fun loadAccounts(programId: String, selectUsername: String? = null) {
        thread {
            try {
                val j = JSONObject(BountexApi.apiGet(this, "/api/ext/context?program=$programId"))
                val arr = j.optJSONArray("accounts") ?: JSONArray()
                val labels = ArrayList<String>()
                val ids = ArrayList<Long>()
                val usernames = ArrayList<String>()
                val domains = ArrayList<String>()
                val hasPass = ArrayList<Boolean>()
                val notes = ArrayList<String>()
                val sessions = ArrayList<String>()
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    ids.add(o.getLong("id"))
                    usernames.add(o.optString("username"))
                    domains.add(o.optString("domain"))
                    hasPass.add(o.optString("password").isNotEmpty()) // masked prefix = one is stored
                    val note = o.optString("note")
                    notes.add(note)
                    // F1 role badge + F6 freshness token, from fields already in the JSON.
                    val roleBadge = if (note.isNotBlank()) " · $note" else ""
                    val (sessToken, sessState) = sessionToken(o.optJSONObject("identity"))
                    sessions.add(sessState)
                    val key = if (o.optString("password").isNotEmpty()) " ·🔑" else ""
                    labels.add("${o.optString("username", "cuenta ${o.getLong("id")}")}$roleBadge$sessToken$key")
                }
                runOnUiThread {
                    accountIds = ids
                    accountUsernames = usernames
                    accountDomains = domains
                    accountHasPass = hasPass
                    accountNotes = notes
                    accountSession = sessions
                    accountSpinner.adapter = ArrayAdapter(
                        this, android.R.layout.simple_spinner_dropdown_item,
                        if (labels.isEmpty()) listOf("(sin cuentas — creá una)") else labels
                    )
                    if (selectUsername != null) {
                        val idx = usernames.indexOfFirst { it.equals(selectUsername, ignoreCase = true) }
                        if (idx >= 0) accountSpinner.setSelection(idx)
                    }
                }
            } catch (e: Exception) {
                setStatus("Error cargando cuentas: ${e.message}")
            }
        }
    }

    private fun loadTargets(programId: String) {
        thread {
            try {
                val j = JSONObject(BountexApi.apiGet(this, "/api/programs/$programId"))
                val arr = j.optJSONArray("scope") ?: JSONArray()
                val urls = LinkedHashSet<String>()
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val kind = o.optString("kind")
                    val host = o.optString("domain")
                        .ifEmpty { o.optString("value") }
                        .ifEmpty { o.optString("raw") }
                        .trim()
                    if (host.isEmpty()) continue
                    when {
                        host.startsWith("http") -> urls.add(host)
                        kind == "root_domain" || kind == "subdomain" ||
                            (host.contains(".") && !host.contains(" ")) -> urls.add("https://$host")
                    }
                }
                val list = urls.toList()
                runOnUiThread {
                    targetUrls = list
                    targetSpinner.adapter = ArrayAdapter(
                        this, android.R.layout.simple_spinner_dropdown_item,
                        if (list.isEmpty()) listOf("(sin targets en el scope)") else list
                    )
                    // 0-surface fallback was waiting for the targets to load.
                    if (openScopeTargetPending && list.isNotEmpty()) {
                        openScopeTargetPending = false
                        ignoreTargetAutoOpen = false
                        openUrlCollapsing(list.first())
                    }
                }
            } catch (e: Exception) {
                setStatus("Error cargando targets: ${e.message}")
            }
        }
    }

    private fun loadUrl() {
        var u = urlInput.text.toString().trim()
        if (u.isEmpty()) return
        if (!u.startsWith("http")) u = "https://$u"
        web.loadUrl(u)
    }

    // ---- Per-asset signup surfaces: fetch, pick, open ----

    // loadSurfaces fetches the program's capturable signup surfaces and owns the
    // initial page open on program select: a restore reopens the saved page; >=2
    // surfaces show the picker; exactly 1 opens directly; 0 falls back to the first
    // scope target (currentSurfaceUrl = null). Runs the network off the UI thread.
    private fun loadSurfaces(programId: String) {
        thread {
            val surfaces = try {
                val raw = BountexApi.apiGet(this, "/api/companies/$programId/surfaces?capturable=true")
                val arr = JSONObject(raw).optJSONArray("surfaces") ?: JSONArray()
                val out = ArrayList<Surface>()
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    out.add(
                        Surface(
                            url = o.optString("url"),
                            signup = o.optString("signup"),
                            source = o.optString("source"),
                            capturable = o.optBoolean("capturable", true),
                            flagReason = o.optString("flag_reason"),
                        )
                    )
                }
                out.filter { it.url.isNotBlank() }
            } catch (e: Exception) {
                setStatus("No pude cargar las apps del programa: ${e.message}")
                return@thread
            }
            runOnUiThread {
                // Drop a stale response if the operator already moved to another program.
                if (selectedProgramId() != programId) return@runOnUiThread
                currentSurfaces = surfaces
                flaggedSurfaces.clear()
                val restoreUrl = pendingRestore?.takeIf { it.first == programId }?.second
                pendingRestore = null
                when {
                    restoreUrl != null -> {
                        // Resume on the saved page; treat it as the active surface only
                        // when it matches one, so SSO-bounce flags the right asset.
                        currentSurfaceUrl = if (surfaces.any { it.url == restoreUrl }) restoreUrl else null
                        openUrlCollapsing(restoreUrl)
                    }
                    surfaces.size >= 2 -> { currentSurfaceUrl = null; showSurfacePicker() }
                    surfaces.size == 1 -> openSurface(surfaces[0])
                    else -> {
                        // 0 capturable surfaces (shouldn't happen for worth-login
                        // programs): fall back to the program's scope domain.
                        currentSurfaceUrl = null
                        if (targetUrls.isNotEmpty()) openUrlCollapsing(targetUrls.first())
                        else openScopeTargetPending = true
                    }
                }
            }
        }
    }

    private fun openSurface(s: Surface) {
        currentSurfaceUrl = s.url
        surfacePicker.visibility = View.GONE
        openUrlCollapsing(s.url)
    }

    // openUrlCollapsing loads a URL and collapses the overlays so the WebView gets the
    // full screen. last_url (saved on page start) carries the surface across launches.
    private fun openUrlCollapsing(url: String) {
        urlInput.setText(url)
        web.loadUrl(url)
        configPanel.visibility = View.GONE
    }

    private fun toggleSurfacePicker() {
        if (surfacePicker.visibility == View.VISIBLE) surfacePicker.visibility = View.GONE
        else showSurfacePicker()
    }

    private fun showSurfacePicker() {
        if (currentSurfaces.isEmpty()) { done("Este programa no tiene apps capturables."); return }
        configPanel.visibility = View.GONE
        renderSurfaceList()
        surfacePicker.visibility = View.VISIBLE
    }

    // renderSurfaceList (re)builds a clickable row per surface: url + a difficulty
    // badge. Reuses the BxBar surface + dark palette.
    private fun renderSurfaceList() {
        surfaceList.removeAllViews()
        if (currentSurfaces.isEmpty()) {
            surfaceList.addView(TextView(this).apply {
                text = "No quedan apps capturables en este programa."
                setTextColor(ContextCompat.getColor(this@CaptureActivity, R.color.bx_text_muted))
                textSize = 13f
            })
            return
        }
        val pad = (10 * resources.displayMetrics.density).toInt()
        val gap = (6 * resources.displayMetrics.density).toInt()
        for (s in currentSurfaces) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                setPadding(pad, pad, pad, pad)
                isClickable = true
                background = ContextCompat.getDrawable(this@CaptureActivity, R.drawable.bx_bar_bg)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = gap }
                setOnClickListener { openSurface(s) }
            }
            row.addView(TextView(this).apply {
                text = s.url
                setTextColor(ContextCompat.getColor(this@CaptureActivity, R.color.bx_text))
                textSize = 13f
                maxLines = 2
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            row.addView(TextView(this).apply {
                text = s.signup.ifBlank { "?" }
                textSize = 11f
                setPadding(pad, pad / 2, pad, pad / 2)
                setTextColor(ContextCompat.getColor(this@CaptureActivity, badgeColor(s.signup)))
            })
            surfaceList.addView(row)
        }
    }

    private fun badgeColor(signup: String): Int = when (signup) {
        "easy" -> R.color.bx_ready
        "spa" -> R.color.bx_accent
        "gated" -> R.color.bx_warn
        "captcha" -> R.color.bx_danger
        "phone" -> R.color.bx_danger
        else -> R.color.bx_text_muted
    }

    // Role options for the Nueva-cuenta dropdown. The value sent as `note` is the
    // label itself, except "(sin rol)" → "" and "otro…" → the custom text (F1).
    private val roleLabels = listOf("(sin rol)", "attacker", "victim", "admin", "collaborator", "otro…")

    private fun roleValueOf(label: String, custom: String): String = when (label) {
        "(sin rol)" -> ""
        "otro…" -> custom.trim()
        else -> label
    }

    private fun newAccount() {
        val pos = programSpinner.selectedItemPosition
        if (pos !in programIds.indices) { setStatus("Elegí un programa primero."); return }
        val pid = programIds[pos]
        val pad = (16 * resources.displayMetrics.density).toInt()
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
        }
        val domain = EditText(this).apply { hint = "dominio (ej. zapier.com)" }
        val user = EditText(this).apply { hint = "usuario / email" }
        val pass = EditText(this).apply { hint = "password" }
        // F1: typo-proof role dropdown (the note is load-bearing on the server).
        val roleLabel = TextView(this).apply { text = "rol"; textSize = 12f }
        val roleSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(
                this@CaptureActivity, android.R.layout.simple_spinner_dropdown_item, roleLabels,
            )
        }
        val roleExplain = TextView(this).apply {
            text = "El rol nombra la identidad de la sesión: attacker y victim se prueban entre sí."
            textSize = 12f
        }
        val customNote = EditText(this).apply { hint = "nota personalizada"; visibility = View.GONE }
        roleSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, position: Int, id: Long) {
                customNote.visibility = if (roleLabels.getOrNull(position) == "otro…") View.VISIBLE else View.GONE
            }
            override fun onNothingSelected(p: AdapterView<*>?) {}
        }
        listOf(domain, user, pass, roleLabel, roleSpinner, roleExplain, customNote).forEach { box.addView(it) }
        // Pre-select from context: default to the role the program is missing.
        val existingRoles = accountNotes.map { it.lowercase() }
        val defaultLabel = when {
            "attacker" !in existingRoles -> "attacker"
            "victim" !in existingRoles -> "victim"
            else -> "(sin rol)"
        }
        roleLabels.indexOf(defaultLabel).takeIf { it >= 0 }?.let { roleSpinner.setSelection(it) }
        AlertDialog.Builder(this)
            .setTitle("Nueva cuenta de prueba")
            .setView(box)
            .setPositiveButton("Crear") { _, _ ->
                val roleValue = roleValueOf(
                    roleLabels.getOrElse(roleSpinner.selectedItemPosition) { "(sin rol)" },
                    customNote.text.toString(),
                )
                thread {
                    try {
                        val body = JSONObject()
                            .put("domain", domain.text.toString().trim())
                            .put("username", user.text.toString().trim())
                            .put("password", pass.text.toString())
                            .put("note", roleValue)
                            .toString()
                        BountexApi.apiPost(this, "/api/programs/$pid/credentials", body)
                        setStatus("Cuenta creada.")
                        loadAccounts(pid)
                    } catch (e: Exception) {
                        setStatus("No pude crear la cuenta: ${e.message}")
                    }
                }
            }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    private fun capture() {
        val pPos = programSpinner.selectedItemPosition
        val aPos = accountSpinner.selectedItemPosition
        if (pPos !in programIds.indices) { setStatus("Elegí un programa."); return }
        if (aPos !in accountIds.indices) { setStatus("Elegí (o creá) una cuenta."); return }
        val pid = programIds[pPos]
        val cid = accountIds[aPos]
        val url = web.url
        if (url.isNullOrBlank() || !url.startsWith("http")) {
            done("Primero navegá al sitio y logueate.")
            return
        }
        CookieManager.getInstance().flush()
        val cookie = CookieManager.getInstance().getCookie(url)
        if (cookie.isNullOrBlank()) {
            done("No hay cookies en esta página. ¿Estás logueado?")
            return
        }
        val ua = web.settings.userAgentString
        setStatus("Enviando sesión a BOUNTEX ...")
        thread {
            try {
                val headers = JSONObject().put("Cookie", cookie).put("User-Agent", ua)
                val ex = JSONObject()
                    .put("method", "GET").put("url", url).put("status", 200)
                    .put("requestHeaders", headers).put("responseHeaders", JSONObject())
                val body = JSONObject()
                    .put("program", pid).put("credential_id", cid)
                    .put("exchanges", JSONArray().put(ex))
                    .toString()
                val resp = JSONObject(BountexApi.apiPost(this, "/api/traffic/ingest", body))
                val ingested = resp.optInt("ingested")
                val identity = resp.optString("identity", "")
                val idErr = resp.optString("identity_error", "")
                done(when {
                    identity.isNotEmpty() -> "✅ Sesión CAPTURADA y ligada a: $identity ($ingested exchange)"
                    idErr.isNotEmpty() -> "⚠ Enviado pero sin sesión: $idErr"
                    else -> "⚠ Enviado ($ingested exchange) pero no se ligó sesión — ¿el host está en el scope del programa?"
                })
            } catch (e: Exception) {
                done("Falló el envío: ${e.message}")
            }
        }
    }

    // ---- Autofill helpers: fill the WebView login form from the chosen account ----

    private fun selectedAccountEmail(): String {
        val pos = accountSpinner.selectedItemPosition
        return if (pos in accountUsernames.indices) accountUsernames[pos] else ""
    }

    // Email bases are operator-set and live only on the device (never in the repo,
    // since BOUNTEX is public): the alias base (wearehackerone) builds the role
    // aliases, the fallback is for sites that reject the alias domain or need SSO.
    private fun aliasBase(): String =
        getPreferences(MODE_PRIVATE).getString("alias_base", "") ?: ""

    private fun fallbackEmail(): String =
        getPreferences(MODE_PRIVATE).getString("fallback_email", "") ?: ""

    private fun editEmailConfig() {
        val pad = (16 * resources.displayMetrics.density).toInt()
        val base = EditText(this).apply {
            setText(aliasBase()); hint = "alias base (ej. vos+rol@wearehackerone.com)"
        }
        val fb = EditText(this).apply {
            setText(fallbackEmail()); hint = "respaldo (ej. vos@gmail.com)"
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
            addView(base); addView(fb)
        }
        AlertDialog.Builder(this)
            .setTitle("Emails")
            .setMessage(
                "Guardados solo en este teléfono. El alias base arma +attacker/+victim; " +
                    "el respaldo se usa cuando el sitio rechaza el dominio del alias o solo acepta SSO."
            )
            .setView(box)
            .setPositiveButton("Guardar") { _, _ ->
                getPreferences(MODE_PRIVATE).edit()
                    .putString("alias_base", base.text.toString().trim())
                    .putString("fallback_email", fb.text.toString().trim())
                    .apply()
            }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    private data class EmailPick(val label: String, val value: String, val role: String)

    // emailVariants builds the picks from the selected account's email, or — when no
    // account exists yet — the configured alias base, plus the two role aliases and
    // the fallback. The +alias encodes the role, so one base covers attacker/victim.
    private fun emailVariants(): List<EmailPick> {
        val account = selectedAccountEmail()
        val base = account.ifBlank { aliasBase() }
        val out = LinkedHashMap<String, EmailPick>() // value -> pick, keeps order, dedupes
        fun add(label: String, value: String, role: String) {
            if (value.contains("@")) out.putIfAbsent(value, EmailPick(label, value, role))
        }
        if (account.contains("@")) add("login (cuenta)", account, "")
        if (base.contains("@")) {
            val local = base.substringBefore("@")
            val domain = base.substringAfter("@")
            val root = local.substringBefore("+")
            add("sin alias", "$root@$domain", "")
            add("+attacker", "$root+attacker@$domain", "attacker")
            add("+victim", "$root+victim@$domain", "victim")
        }
        val picks = out.values.toMutableList()
        val fb = fallbackEmail()
        if (fb.isNotEmpty()) picks.add(EmailPick("respaldo ($fb)", fb, "attacker"))
        picks.add(EmailPick("configurar emails…", "", "config"))
        return picks
    }

    private fun showEmailMenu(anchor: View) {
        val variants = ArrayList<EmailPick>()
        // F3: leading "copiar email" — copies the selected account's login (or the
        // first valid variant) without needing a focused field.
        val base = emailVariants()
        val copyEmail = selectedAccountEmail().ifBlank {
            base.firstOrNull { it.value.contains("@") }?.value ?: ""
        }
        if (copyEmail.contains("@")) variants.add(EmailPick("copiar email", copyEmail, "copy"))
        variants.addAll(base)
        val menu = PopupMenu(this, anchor)
        variants.forEachIndexed { i, p -> menu.menu.add(0, i, i, p.label) }
        menu.setOnMenuItemClickListener { item ->
            val p = variants[item.itemId]
            when (p.role) {
                "config" -> editEmailConfig()
                "copy" -> { copyToClipboard("bountex-email", p.value); done("Email copiado: ${p.value}") }
                else -> useEmail(p.value, p.role)
            }
            true
        }
        menu.show()
    }

    // useEmail injects the chosen email into the form and, if no test account with
    // that email exists for the program yet, creates it automatically (the pick
    // already decides the email) and selects it — ready to register and capture.
    private fun useEmail(email: String, role: String) {
        fillEmail(email)
        val pPos = programSpinner.selectedItemPosition
        if (pPos !in programIds.indices) { done("Elegí un programa primero."); return }
        val existing = accountUsernames.indexOfFirst { it.equals(email, ignoreCase = true) }
        if (existing >= 0) { runOnUiThread { accountSpinner.setSelection(existing) }; return }
        val pid = programIds[pPos]
        val domain = programDomain()
        if (domain.isEmpty()) { done("No pude deducir el dominio — elegí un target primero."); return }
        setStatus("Creando cuenta $email ...")
        thread {
            try {
                val body = JSONObject()
                    .put("domain", domain)
                    .put("username", email)
                    .put("password", "")
                    .put("note", role)
                    .toString()
                BountexApi.apiPost(this, "/api/programs/$pid/credentials", body)
                runOnUiThread { done("Cuenta $email creada — seleccionada.") }
                loadAccounts(pid, email)
            } catch (e: Exception) {
                done("No pude crear la cuenta: ${e.message}")
            }
        }
    }

    // programDomain is the host the credential is filed under — the program's root
    // from the first scope target, falling back to the page open in the WebView.
    private fun programDomain(): String {
        val fromTarget = hostOf(targetUrls.firstOrNull())
        return if (fromTarget.isNotEmpty()) fromTarget else hostOf(web.url)
    }

    private fun hostOf(u: String?): String = try {
        if (u.isNullOrBlank()) "" else java.net.URI(if (u.startsWith("http")) u else "https://$u").host ?: ""
    } catch (_: Exception) { "" }

    private fun fillEmail(email: String) {
        if (email.isBlank()) { done("Esa cuenta no tiene email."); return }
        injectValue(email, "Email", "email")
    }

    // F2 — the throwaway test password is a program-wide singleton: one password,
    // created once, reused across the program's role accounts, always copyable.
    // Device-only (never the repo); the gated endpoint already returns such test
    // passwords to the app by design. Never logged.
    private fun progPassKey(pid: String) = "prog_pass_$pid"

    private fun storedProgPass(pid: String): String =
        getPreferences(MODE_PRIVATE).getString(progPassKey(pid), "") ?: ""

    private fun saveProgPass(pid: String, pw: String) {
        getPreferences(MODE_PRIVATE).edit().putString(progPassKey(pid), pw).apply()
    }

    // resolveProgramPassword is the get-or-create for the program-wide password:
    //   1) device-stored prog_pass_<pid> → use it,
    //   2) else the account already has one on the server → fetch + cache it,
    //   3) else generate one, cache it (and, when saveOnGenerate, upsert onto this
    //      account). onReady(pw, created) fires once resolved; created=true only in
    //      case 3. Runs the blocking parts off the UI thread.
    private fun resolveProgramPassword(
        pPos: Int,
        aPos: Int,
        saveOnGenerate: Boolean = true,
        onReady: (pw: String, created: Boolean) -> Unit,
    ) {
        val pid = programIds[pPos]
        val stored = storedProgPass(pid)
        if (stored.isNotEmpty()) { onReady(stored, false); return }
        setStatus("Resolviendo password del programa ...")
        thread {
            try {
                if (accountHasPass.getOrElse(aPos) { false }) {
                    val cid = accountIds[aPos]
                    val j = JSONObject(BountexApi.apiGet(this, "/api/programs/$pid/credentials/$cid/password"))
                    val pw = j.optString("password")
                    if (pw.isNotEmpty()) {
                        saveProgPass(pid, pw)
                        onReady(pw, false)
                        return@thread
                    }
                }
                val pw = generatePassword()
                saveProgPass(pid, pw)
                if (saveOnGenerate) upsertPasswordOnAccount(pid, aPos, pw)
                onReady(pw, true)
            } catch (e: Exception) {
                done("No pude resolver la password: ${e.message}")
            }
        }
    }

    // upsertPasswordOnAccount stores pw on the selected account (same domain+username
    // → updates the row) and refreshes the list. Blocking: call from a thread.
    // Returns true on success.
    private fun upsertPasswordOnAccount(pid: String, aPos: Int, pw: String): Boolean {
        val user = accountUsernames.getOrElse(aPos) { "" }
        val domain = accountDomains.getOrElse(aPos) { "" }.ifEmpty { programDomain() }
        if (user.isEmpty() || domain.isEmpty()) { done("Falta usuario o dominio de la cuenta."); return false }
        return try {
            val body = JSONObject()
                .put("domain", domain).put("username", user)
                .put("password", pw).put("note", "") // empty note keeps the existing one
                .toString()
            BountexApi.apiPost(this, "/api/programs/$pid/credentials", body)
            loadAccounts(pid, user) // refresh (now has 🔑), keep it selected
            true
        } catch (e: Exception) {
            done("No pude guardar la password: ${e.message}")
            false
        }
    }

    // fillPassword resolves the program-wide password (get-or-create), injects it,
    // and copies it. First time on a program it also reports it is shared.
    private fun fillPassword() {
        val pPos = programSpinner.selectedItemPosition
        val aPos = accountSpinner.selectedItemPosition
        if (pPos !in programIds.indices) { done("Elegí un programa."); return }
        if (aPos !in accountIds.indices) { done("Elegí (o creá) una cuenta."); return }
        resolveProgramPassword(pPos, aPos) { pw, created ->
            runOnUiThread {
                injectValue(pw, "Password", "password")
                if (created) done("Password generada y copiada — misma para todo el programa.")
            }
        }
    }

    // generateAndSave regenerates the program password (replaces prog_pass_<pid>),
    // upserts it onto the current account, injects and re-copies it. This is the
    // "generar nueva (reemplaza en el programa)" path.
    private fun generateAndSave(pPos: Int, aPos: Int) {
        val pid = programIds[pPos]
        val pw = generatePassword()
        setStatus("Generando y guardando password ...")
        thread {
            saveProgPass(pid, pw)
            if (upsertPasswordOnAccount(pid, aPos, pw)) {
                runOnUiThread { injectValue(pw, "Password generada", "password") }
            }
        }
    }

    private fun showPassMenu(anchor: View) {
        val menu = PopupMenu(this, anchor)
        menu.menu.add(0, 0, 0, "copiar password")
        menu.menu.add(0, 1, 1, "usar la misma en esta cuenta")
        menu.menu.add(0, 2, 2, "generar nueva (reemplaza en el programa)")
        menu.menu.add(0, 3, 3, "configurar política…")
        menu.setOnMenuItemClickListener { item ->
            val pPos = programSpinner.selectedItemPosition
            val aPos = accountSpinner.selectedItemPosition
            val haveSel = pPos in programIds.indices && aPos in accountIds.indices
            when (item.itemId) {
                0 -> { // copiar password: fetch-or-generate, then copy
                    if (!haveSel) done("Elegí una cuenta.")
                    else resolveProgramPassword(pPos, aPos) { pw, _ ->
                        runOnUiThread { copyToClipboard("bountex-pass", pw); done("Password copiada — misma para todo el programa.") }
                    }
                }
                1 -> { // usar la misma en esta cuenta: upsert the program password onto it
                    if (!haveSel) done("Elegí una cuenta.")
                    else resolveProgramPassword(pPos, aPos, saveOnGenerate = false) { pw, _ ->
                        thread {
                            if (upsertPasswordOnAccount(programIds[pPos], aPos, pw)) {
                                runOnUiThread {
                                    copyToClipboard("bountex-pass", pw)
                                    done("Password aplicada a ${roleOrAccount(aPos)} (misma del programa).")
                                }
                            }
                        }
                    }
                }
                2 -> { // generar nueva: diverges any siblings → confirm
                    if (!haveSel) done("Elegí una cuenta.")
                    else AlertDialog.Builder(this)
                        .setTitle("Generar nueva password")
                        .setMessage("Reemplaza la password del programa y de esta cuenta; las cuentas que compartían la anterior dejarán de coincidir.")
                        .setPositiveButton("Generar") { _, _ -> generateAndSave(pPos, aPos) }
                        .setNegativeButton("Cancelar", null)
                        .show()
                }
                3 -> editPassPolicy()
            }
            true
        }
        menu.show()
    }

    // roleOrAccount names an account by its role note, else its username.
    private fun roleOrAccount(aPos: Int): String {
        val note = accountNotes.getOrElse(aPos) { "" }
        return if (note.isNotBlank()) note else accountUsernames.getOrElse(aPos) { "cuenta" }
    }

    // Password policy (device-only): length + whether to include symbols, for sites
    // that cap the length or reject special characters.
    private fun passLength(): Int = getPreferences(MODE_PRIVATE).getInt("pass_len", 20)
    private fun passSymbols(): Boolean = getPreferences(MODE_PRIVATE).getBoolean("pass_symbols", true)

    private fun editPassPolicy() {
        val pad = (16 * resources.displayMetrics.density).toInt()
        val lenIn = EditText(this).apply {
            setText(passLength().toString()); hint = "longitud (8–64)"
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
        }
        val symCb = CheckBox(this).apply { text = "incluir símbolos (!@#\$%…)"; isChecked = passSymbols() }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
            addView(lenIn); addView(symCb)
        }
        AlertDialog.Builder(this)
            .setTitle("Política de password")
            .setMessage("Para generar la password de las cuentas. Algunos sitios limitan la longitud o rechazan símbolos.")
            .setView(box)
            .setPositiveButton("Guardar") { _, _ ->
                val len = (lenIn.text.toString().toIntOrNull() ?: 20).coerceIn(8, 64)
                getPreferences(MODE_PRIVATE).edit()
                    .putInt("pass_len", len)
                    .putBoolean("pass_symbols", symCb.isChecked)
                    .apply()
            }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    // generatePassword: a strong random password with at least one of each required
    // class; ambiguous characters (0/O, 1/l/I) are left out. Symbols are optional.
    private fun generatePassword(): String {
        val lower = "abcdefghijkmnpqrstuvwxyz"
        val upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
        val digit = "23456789"
        val sym = "!@#\$%*-_?"
        val rnd = java.security.SecureRandom()
        val useSym = passSymbols()
        val all = lower + upper + digit + (if (useSym) sym else "")
        val len = passLength().coerceIn(8, 64)
        val out = StringBuilder()
        out.append(lower[rnd.nextInt(lower.length)])
        out.append(upper[rnd.nextInt(upper.length)])
        out.append(digit[rnd.nextInt(digit.length)])
        if (useSym) out.append(sym[rnd.nextInt(sym.length)])
        while (out.length < len) out.append(all[rnd.nextInt(all.length)])
        return out.toList().shuffled(rnd).joinToString("")
    }

    private fun selectedProgramId(): String {
        val pos = programSpinner.selectedItemPosition
        return if (pos in programIds.indices) programIds[pos] else ""
    }

    // Known federated-SSO login hosts: an internal SSO (Google/Azure/Okta/...) is not
    // a customer signup, so the SURFACE that bounced here gets flagged server-side and
    // drops out — the program stays (it may have other capturable surfaces).
    private val ssoHosts = listOf(
        "accounts.google.com", "login.microsoftonline.com", "login.microsoft.com",
        "login.live.com", "login.okta.com", "signin.aws.amazon.com", "github.com/login",
    )

    // maybeFlagSso: when the WebView lands on a federated-SSO host while a surface is
    // open, flag THAT surface server-side (once per surface) so it disappears from the
    // program, keeping the program selected and visible. Never flags the whole program.
    private fun maybeFlagSso(url: String) {
        val u = url.lowercase()
        if (ssoHosts.none { u.contains(it) }) return
        val surfaceUrl = currentSurfaceUrl ?: return
        val pid = selectedProgramId()
        if (pid.isEmpty() || surfaceUrl in flaggedSurfaces) return
        flaggedSurfaces.add(surfaceUrl) // guard against the SSO redirect chain re-firing
        thread {
            try {
                val body = JSONObject().put("url", surfaceUrl).put("reason", "sso").toString()
                BountexApi.apiPost(this, "/api/companies/$pid/surfaces/flag", body)
                runOnUiThread {
                    // We left this surface for a federated SSO: drop it, keep the program.
                    currentSurfaces = currentSurfaces.filterNot { it.url == surfaceUrl }
                    currentSurfaceUrl = null
                    if (surfacePicker.visibility == View.VISIBLE) renderSurfaceList()
                    done("Esta app es login SSO federado — la saqué de este programa.")
                }
            } catch (e: Exception) {
                flaggedSurfaces.remove(surfaceUrl) // allow a retry on the next navigation
                setStatus("No pude marcar la app como SSO: ${e.message}")
            }
        }
    }

    // injectValue sets the value of the focused field (or the best-matching visible
    // input) using the native setter + input/change events, so React-controlled
    // forms see it. kind ("email"/"password"/"") biases targeting toward the matching
    // field class (F5). The value is always copied to the clipboard first, so even a
    // miss leaves it pasteable (F3).
    private fun injectValue(value: String, what: String, kind: String = "") {
        copyToClipboard("bountex", value) // F3: always pasteable, even on no-field
        val v = JSONObject.quote(value)
        val k = JSONObject.quote(kind)
        val js = """
            (function(val, kind){
              function ok(e){ return e && (e.tagName==='INPUT'||e.tagName==='TEXTAREA') && !e.disabled && !e.readOnly; }
              function vis(i){ var s=getComputedStyle(i); return i.type!=='hidden'&&s.display!=='none'&&s.visibility!=='hidden'&&i.offsetParent!==null; }
              var ins = Array.prototype.slice.call(document.querySelectorAll('input,textarea')).filter(function(i){ return ok(i)&&vis(i); });
              var el = null;
              if(kind==='password'){ el = ins.filter(function(i){ return i.type==='password'; })[0]; }
              else if(kind==='email'){ el = ins.filter(function(i){ return i.type!=='password'; })[0]; }
              if(!el){ var a=document.activeElement; if(ok(a)&&vis(a)) el=a; }
              if(!el){ el = ins[0]; }
              if(!ok(el)) return 'no-field';
              el.focus();
              var proto = el.tagName==='TEXTAREA'?window.HTMLTextAreaElement.prototype:window.HTMLInputElement.prototype;
              var setter = Object.getOwnPropertyDescriptor(proto,'value').set;
              setter.call(el, val);
              el.dispatchEvent(new Event('input',{bubbles:true}));
              el.dispatchEvent(new Event('change',{bubbles:true}));
              return 'ok';
            })($v, $k);
        """.trimIndent()
        web.evaluateJavascript(js) { r ->
            if (r != null && r.contains("no-field")) done("Sin campo — valor copiado, pegalo a mano.")
            else setStatus("$what inyectado. (copiado)")
        }
    }

    private fun copyToClipboard(label: String, value: String) {
        if (value.isBlank()) return
        val cm = getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager
        cm.setPrimaryClip(android.content.ClipData.newPlainText(label, value))
    }

    // ---- F5: smart, context-aware fill for multi-step (email-then-password) logins ----

    // smartFill probes the current form and fills the credential class that is
    // actually present: on an email-only screen the ▶Pass button fills the email,
    // on a password-only screen the Email button fills the password; when both are
    // present each button fills its own (explicit intent honored). "none" falls back
    // to the button's named behaviour (the value is still copied by injectValue).
    private fun smartFill(preferred: String) {
        detectFieldKind { kind ->
            val fill = when (kind) {
                "email" -> "email"
                "password" -> "password"
                "both" -> preferred
                else -> preferred // none
            }
            updateFieldHint(if (kind == "none") "none" else fill)
            if (fill == "password") fillPassword() else fillEmail(selectedAccountEmail())
        }
    }

    // detectFieldKind classifies the visible form: "both" | "email" | "password" |
    // "none", reusing the same visibility filter as injectValue.
    private fun detectFieldKind(cb: (String) -> Unit) {
        val js = """
            (function(){
              function vis(i){ var s=getComputedStyle(i); return i.type!=='hidden'&&s.display!=='none'&&s.visibility!=='hidden'&&i.offsetParent!==null; }
              var ins = Array.prototype.slice.call(document.querySelectorAll('input,textarea')).filter(function(i){ return !i.disabled && !i.readOnly && vis(i); });
              var hasPass = ins.some(function(i){ return i.type==='password'; });
              function emaily(i){
                var t=(i.type||'').toLowerCase();
                var ac=(i.getAttribute('autocomplete')||'').toLowerCase();
                var n=((i.name||'')+' '+(i.id||'')).toLowerCase();
                if(t==='email'||t==='tel') return true;
                if(/email|user|login|phone|mobile/.test(ac)) return true;
                if(/email|user|login|phone|mobile/.test(n)) return true;
                if(t==='text'||t==='') return true;
                return false;
              }
              var hasEmail = ins.some(function(i){ return i.type!=='password' && emaily(i); });
              if(hasPass && hasEmail) return 'both';
              if(hasPass) return 'password';
              if(hasEmail) return 'email';
              return 'none';
            })();
        """.trimIndent()
        web.evaluateJavascript(js) { r ->
            val k = (r ?: "").trim().trim('"').ifEmpty { "none" }
            cb(k)
        }
    }

    private fun updateFieldHint(kind: String) {
        fieldHint.text = when (kind) {
            "email" -> "campo: email"
            "password" -> "campo: password"
            else -> "campo: ninguno"
        }
    }

    // ---- F4: capture-readiness — arm the ▶ + show a login-state chip ----

    // looksLoggedIn is a cheap client-side hint: there is a real session cookie (not
    // only a consent/CSRF/analytics cookie) and the URL is off the login path.
    private fun looksLoggedIn(url: String?, cookie: String?): Boolean {
        if (url.isNullOrBlank() || cookie.isNullOrBlank()) return false
        val path = try { java.net.URI(url).path?.lowercase() ?: "" } catch (_: Exception) { "" }
        if (Regex("/(login|signin|sign_in|sign-in)").containsMatchIn(path)) return false
        val junk = Regex("(?i)consent|csrf|xsrf|cookie|gdpr|banner|locale|lang|^_ga|^_gid|^_gat|timezone|^tz$")
        val names = cookie.split(";").mapNotNull { it.substringBefore("=").trim().takeIf { n -> n.isNotEmpty() } }
        return names.any { !junk.containsMatchIn(it) }
    }

    private fun refreshReadyState(url: String?) {
        if (url.isNullOrBlank() || !url.startsWith("http")) return
        val cookie = CookieManager.getInstance().getCookie(url)
        val ready = looksLoggedIn(url, cookie)
        runOnUiThread {
            captureBtn.setTextColor(
                if (ready) ContextCompat.getColor(this, android.R.color.holo_green_dark) else defaultBtnColor,
            )
            status.text = if (ready) "● logueado — listo para capturar" else "○ sin sesión"
        }
    }

    // ---- F8: one-tap login cleaner — tick remember-me + close the cookie banner ----

    // runCleanLogin is conservative: it ticks the FIRST visible remember-me checkbox
    // and clicks the FIRST visible consent/accept button; it never submits a login
    // form. report=false is the silent auto-clean path.
    private fun runCleanLogin(report: Boolean) {
        val js = """
            (function(){
              function vis(e){ if(!e) return false; var s=getComputedStyle(e); return s.display!=='none'&&s.visibility!=='hidden'&&e.offsetParent!==null; }
              var did=[];
              var boxes = Array.prototype.slice.call(document.querySelectorAll('input[type=checkbox]')).filter(vis);
              for(var i=0;i<boxes.length;i++){ var b=boxes[i];
                var lab=((b.name||'')+' '+(b.id||'')+' '+(b.getAttribute('aria-label')||'')).toLowerCase();
                var pl=b.closest('label'); if(pl) lab+=' '+((pl.innerText||'')).toLowerCase();
                if(/remember|keep.?me|stay.?signed|recordar|mantener/.test(lab)){
                  if(!b.checked){ b.click(); if(!b.checked){ b.checked=true; b.dispatchEvent(new Event('change',{bubbles:true})); } did.push('remember'); }
                  break;
                }
              }
              var btns = Array.prototype.slice.call(document.querySelectorAll('button,a,input[type=button],input[type=submit],[role=button]')).filter(vis);
              for(var j=0;j<btns.length;j++){ var t=((btns[j].innerText||btns[j].value||btns[j].getAttribute('aria-label')||'')).trim().toLowerCase();
                if(/sign|log.?in|iniciar|entrar|ingresar/.test(t)) continue;
                if(/(accept|aceptar|agree|allow all|allow cookies|got it|entendido)/.test(t)){ btns[j].click(); did.push('banner'); break; }
              }
              return did.join(',');
            })();
        """.trimIndent()
        web.evaluateJavascript(js) { r ->
            if (!report) return@evaluateJavascript
            val s = (r ?: "").trim().trim('"')
            val parts = ArrayList<String>()
            if (s.contains("remember")) parts.add("Recordarme ✓")
            if (s.contains("banner")) parts.add("banner cerrado")
            done(if (parts.isEmpty()) "Nada que limpiar." else parts.joinToString(" · "))
        }
    }
}
