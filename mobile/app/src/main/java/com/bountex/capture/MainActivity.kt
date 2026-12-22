package com.bountex.capture

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.security.KeyChain
import android.widget.Button
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import kotlin.concurrent.thread

/**
 * Stage 2: connect to BOUNTEX over OAuth 2.1 + PKCE (same flow as the extension).
 *   pick cert -> probe (mTLS) -> Conectar (register/authorize/token) -> Conectado.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var status: TextView

    // Pending PKCE state across the authorize WebView round-trip.
    private var pendingClientId: String? = null
    private var pendingVerifier: String? = null
    private var pendingState: String? = null

    private var relayOn = false

    private val notifPerm = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        // Start regardless: the relay works without the notification, Android just
        // won't show the ongoing status if the permission was denied.
        actuallyStartRelay()
    }

    private val oauth = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        val data = res.data
        if (data == null) { setStatus("Conexión cancelada."); return@registerForActivityResult }
        val err = data.getStringExtra("error")
        val code = data.getStringExtra("code")
        val state = data.getStringExtra("state")
        when {
            err != null -> setStatus("Autorización rechazada: $err")
            state != pendingState -> setStatus("Respuesta OAuth inválida (state no coincide).")
            code.isNullOrBlank() -> setStatus("No volvió el code de autorización.")
            else -> finishConnect(code)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        status = findViewById(R.id.status)
        findViewById<TextView>(R.id.appTitle).text = "BOUNTEX Capture  v${appVersion()}"
        BountexApi.load(this)
        findViewById<Button>(R.id.pickCert).setOnClickListener { pickCert() }
        findViewById<Button>(R.id.testConn).setOnClickListener { testConn() }
        findViewById<Button>(R.id.connect).setOnClickListener { startConnect() }
        findViewById<Button>(R.id.capture).setOnClickListener {
            if (!BountexApi.isConnected()) { status.text = "Conectate a BOUNTEX primero." }
            else startActivity(Intent(this, CaptureActivity::class.java))
        }
        relayOn = getSharedPreferences("bountex", MODE_PRIVATE).getBoolean("relayOn", false)
        findViewById<Button>(R.id.relayToggle).setOnClickListener { toggleRelay() }
        renderRelay()
        render()
    }

    private fun toggleRelay() {
        if (relayOn) {
            RelayService.stop(this)
            setRelay(false)
            return
        }
        if (!BountexApi.aliasSet()) { status.text = "Elegí el certificado mTLS primero."; return }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            notifPerm.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        actuallyStartRelay()
    }

    private fun actuallyStartRelay() {
        RelayService.start(this)
        setRelay(true)
    }

    private fun setRelay(on: Boolean) {
        relayOn = on
        getSharedPreferences("bountex", MODE_PRIVATE).edit().putBoolean("relayOn", on).apply()
        renderRelay()
    }

    private fun renderRelay() {
        findViewById<Button>(R.id.relayToggle).text =
            if (relayOn) "Relay Cloudflare: ON" else "Relay Cloudflare: OFF"
        findViewById<TextView>(R.id.relayStatus).text =
            if (relayOn) "Egress por el celu activo — mirá la notificación para el estado."
            else "Apagado. Encendelo para analizar apps con Cloudflare desde la IP del celu."
    }

    private fun appVersion(): String =
        try {
            packageManager.getPackageInfo(packageName, 0).versionName ?: "?"
        } catch (_: Exception) {
            "?"
        }

    private fun setStatus(s: String) = runOnUiThread { status.text = s }

    private fun render() {
        status.text = buildString {
            append(if (BountexApi.aliasSet()) "Certificado: ✅\n" else "Certificado: ✗ (elegilo)\n")
            append(if (BountexApi.isConnected()) "BOUNTEX: conectado ✅" else "BOUNTEX: sin conectar")
        }
    }

    private fun pickCert() {
        KeyChain.choosePrivateKeyAlias(this, { alias ->
            runOnUiThread {
                if (alias != null) { BountexApi.setAlias(this, alias); render() }
                else status.text = "No elegiste ningún certificado."
            }
        }, null, null, null, -1, null)
    }

    private fun testConn() {
        if (!BountexApi.aliasSet()) { status.text = "Primero elegí el certificado."; return }
        status.text = "Probando mTLS ..."
        thread {
            val msg = try {
                val code = BountexApi.probeStatus(this, "/.well-known/oauth-authorization-server")
                "mTLS OK (HTTP $code)"
            } catch (e: Exception) {
                "Falló: ${e.message}"
            }
            setStatus(msg)
        }
    }

    private fun startConnect() {
        if (!BountexApi.aliasSet()) { status.text = "Primero elegí el certificado."; return }
        status.text = "Registrando cliente OAuth ..."
        thread {
            try {
                val clientId = BountexApi.register(this)
                val verifier = BountexApi.randomVerifier()
                val state = BountexApi.randomState()
                pendingClientId = clientId
                pendingVerifier = verifier
                pendingState = state
                val url = BountexApi.authorizeUrl(clientId, BountexApi.challenge(verifier), state)
                runOnUiThread {
                    val i = Intent(this, OAuthWebViewActivity::class.java)
                    i.putExtra("url", url)
                    i.putExtra("alias", BountexApi.currentAlias())
                    status.text = "Autorizá en la pantalla de BOUNTEX ..."
                    oauth.launch(i)
                }
            } catch (e: Exception) {
                setStatus("No pude iniciar la conexión: ${e.message}")
            }
        }
    }

    private fun finishConnect(code: String) {
        setStatus("Obteniendo token ...")
        val clientId = pendingClientId
        val verifier = pendingVerifier
        if (clientId == null || verifier == null) { setStatus("Estado de conexión perdido, probá de nuevo."); return }
        thread {
            try {
                BountexApi.exchangeCode(this, clientId, code, verifier)
                setStatus("Conectado a BOUNTEX ✅")
            } catch (e: Exception) {
                setStatus("Falló el token: ${e.message}")
            } finally {
                pendingClientId = null; pendingVerifier = null; pendingState = null
            }
        }
    }
}
