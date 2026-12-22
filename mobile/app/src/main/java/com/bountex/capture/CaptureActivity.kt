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
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONArray
import org.json.JSONObject
import kotlin.concurrent.thread

/**
 * Stage 3: capture a logged-in session into BOUNTEX, the mobile twin of the
 * extension's recording. Pick a program + test account, log in to the target in
 * the in-app WebView (HITL — you clear CAPTCHA/SMS yourself), then "Capturar":
 * we read the WebView cookies and POST one in-scope exchange carrying the Cookie
 * to /api/traffic/ingest, which binds the session to the account for every task.
 */
class CaptureActivity : AppCompatActivity() {

    private lateinit var configPanel: LinearLayout
    private lateinit var filterSpinner: Spinner
    private lateinit var programSpinner: Spinner
    private lateinit var accountSpinner: Spinner
    private lateinit var targetSpinner: Spinner
    private lateinit var urlInput: EditText
    private lateinit var web: WebView
    private lateinit var status: TextView

    private var programIds = listOf<String>()
    private var accountIds = listOf<Long>()
    private var accountUsernames = listOf<String>()
    private var targetUrls = listOf<String>()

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

        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        web.webViewClient = WebViewClient()
        CookieManager.getInstance().setAcceptCookie(true)
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, true)

        findViewById<Button>(R.id.goBtn).setOnClickListener { loadUrl() }
        findViewById<Button>(R.id.newAccountBtn).setOnClickListener { newAccount() }
        findViewById<Button>(R.id.captureBtn).setOnClickListener { capture() }
        findViewById<Button>(R.id.configToggle).setOnClickListener {
            configPanel.visibility = if (configPanel.visibility == View.GONE) View.VISIBLE else View.GONE
        }
        findViewById<Button>(R.id.fillEmailBtn).apply {
            setOnClickListener { fillEmail(selectedAccountEmail()) } // default: the account's login
            setOnLongClickListener { editEmailConfig(); true }       // long-press edits the email bases
        }
        findViewById<Button>(R.id.fillEmailMenuBtn).setOnClickListener { showEmailMenu(it) }
        findViewById<Button>(R.id.fillPassBtn).setOnClickListener { fillPassword() }

        programSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                if (pos in programIds.indices) {
                    loadAccounts(programIds[pos])
                    loadTargets(programIds[pos])
                }
            }
            override fun onNothingSelected(p: AdapterView<*>?) {}
        }

        targetSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                if (pos in targetUrls.indices) {
                    urlInput.setText(targetUrls[pos])
                    web.loadUrl(targetUrls[pos])
                    // collapse the pickers so the WebView gets the full screen
                    configPanel.visibility = View.GONE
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
                    applyFilter()
                }
            }
            override fun onNothingSelected(p: AdapterView<*>?) {}
        }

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
        }
    }

    /** Prominent result: status line + a long Toast, so it is never missed. */
    private fun done(s: String) = runOnUiThread {
        status.text = s
        Toast.makeText(this, s, Toast.LENGTH_LONG).show()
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

    private fun loadAccounts(programId: String, selectUsername: String? = null) {
        thread {
            try {
                val j = JSONObject(BountexApi.apiGet(this, "/api/ext/context?program=$programId"))
                val arr = j.optJSONArray("accounts") ?: JSONArray()
                val labels = ArrayList<String>()
                val ids = ArrayList<Long>()
                val usernames = ArrayList<String>()
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    ids.add(o.getLong("id"))
                    usernames.add(o.optString("username"))
                    val sess = if (o.has("identity")) " ·✓sesión" else ""
                    labels.add("${o.optString("username", "cuenta ${o.getLong("id")}")}$sess")
                }
                runOnUiThread {
                    accountIds = ids
                    accountUsernames = usernames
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
        val note = EditText(this).apply { hint = "nota (ej. victim / attacker)" }
        listOf(domain, user, pass, note).forEach { box.addView(it) }
        AlertDialog.Builder(this)
            .setTitle("Nueva cuenta de prueba")
            .setView(box)
            .setPositiveButton("Crear") { _, _ ->
                thread {
                    try {
                        val body = JSONObject()
                            .put("domain", domain.text.toString().trim())
                            .put("username", user.text.toString().trim())
                            .put("password", pass.text.toString())
                            .put("note", note.text.toString().trim())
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
        val variants = emailVariants()
        val menu = PopupMenu(this, anchor)
        variants.forEachIndexed { i, p -> menu.menu.add(0, i, i, p.label) }
        menu.setOnMenuItemClickListener { item ->
            val p = variants[item.itemId]
            if (p.role == "config") editEmailConfig() else useEmail(p.value, p.role)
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
        injectValue(email, "Email")
    }

    private fun fillPassword() {
        val pPos = programSpinner.selectedItemPosition
        val aPos = accountSpinner.selectedItemPosition
        if (pPos !in programIds.indices) { done("Elegí un programa."); return }
        if (aPos !in accountIds.indices) { done("Elegí una cuenta."); return }
        val pid = programIds[pPos]
        val cid = accountIds[aPos]
        setStatus("Trayendo password ...")
        thread {
            try {
                val j = JSONObject(BountexApi.apiGet(this, "/api/programs/$pid/credentials/$cid/password"))
                val pw = j.optString("password")
                if (pw.isEmpty()) { done("Esa cuenta no tiene password guardada."); return@thread }
                runOnUiThread { injectValue(pw, "Password") }
            } catch (e: Exception) {
                done("No pude traer la password: ${e.message}")
            }
        }
    }

    // injectValue sets the value of the focused field (or the first visible input)
    // using the native setter + input/change events, so React-controlled forms see it.
    private fun injectValue(value: String, what: String) {
        val v = JSONObject.quote(value)
        val js = """
            (function(val){
              function ok(e){ return e && (e.tagName==='INPUT'||e.tagName==='TEXTAREA') && !e.disabled && !e.readOnly; }
              var el = document.activeElement;
              if(!ok(el)){
                var ins = Array.prototype.slice.call(document.querySelectorAll('input,textarea'));
                el = ins.filter(function(i){ var s=getComputedStyle(i); return i.type!=='hidden'&&s.display!=='none'&&s.visibility!=='hidden'&&i.offsetParent!==null; })[0];
              }
              if(!ok(el)) return 'no-field';
              el.focus();
              var proto = el.tagName==='TEXTAREA'?window.HTMLTextAreaElement.prototype:window.HTMLInputElement.prototype;
              var setter = Object.getOwnPropertyDescriptor(proto,'value').set;
              setter.call(el, val);
              el.dispatchEvent(new Event('input',{bubbles:true}));
              el.dispatchEvent(new Event('change',{bubbles:true}));
              return 'ok';
            })($v);
        """.trimIndent()
        web.evaluateJavascript(js) { r ->
            if (r != null && r.contains("no-field")) done("Tocá primero el campo del formulario.")
            else setStatus("$what inyectado.")
        }
    }
}
