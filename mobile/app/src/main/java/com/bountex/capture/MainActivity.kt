package com.bountex.capture

import android.content.SharedPreferences
import android.os.Bundle
import android.security.KeyChain
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import okhttp3.Request
import kotlin.concurrent.thread

/**
 * Stage 1: prove mTLS works from inside the APK.
 * Pick the client certificate (installed in the Android KeyChain), then hit the
 * BOUNTEX OAuth discovery endpoint over mTLS and show the result. Everything else
 * (OAuth connect, capture, notifications) builds on this working.
 */
class MainActivity : AppCompatActivity() {

    private val base = "https://vmi1472707.contaboserver.net:8444"
    private lateinit var prefs: SharedPreferences
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        prefs = getSharedPreferences("bountex", MODE_PRIVATE)
        status = findViewById(R.id.status)
        findViewById<Button>(R.id.pickCert).setOnClickListener { pickCert() }
        findViewById<Button>(R.id.testConn).setOnClickListener { testConn() }
        render()
    }

    private fun render() {
        val a = prefs.getString("alias", null)
        status.text = if (a == null)
            "Sin certificado.\nTocá \"Elegir certificado mTLS\" (antes instalalo en Ajustes → Seguridad → Instalar certificado → Certificado de usuario para VPN y apps)."
        else
            "Certificado: $a\nListo. Tocá \"Probar conexión\"."
    }

    private fun pickCert() {
        KeyChain.choosePrivateKeyAlias(this, { alias ->
            runOnUiThread {
                if (alias != null) {
                    prefs.edit().putString("alias", alias).apply()
                    render()
                } else {
                    status.text = "No elegiste ningún certificado."
                }
            }
        }, null, null, null, -1, null)
    }

    private fun testConn() {
        val alias = prefs.getString("alias", null)
        if (alias == null) { status.text = "Primero elegí el certificado."; return }
        status.text = "Probando $base ..."
        thread {
            val msg = try {
                val client = Mtls.client(this, alias)
                val req = Request.Builder()
                    .url("$base/.well-known/oauth-authorization-server")
                    .header("User-Agent", "BountexCapture/0.1 (Android)")
                    .build()
                client.newCall(req).execute().use { r ->
                    "Conexión OK: HTTP ${r.code}\nmTLS andando ✅"
                }
            } catch (e: Exception) {
                "Falló: ${e.javaClass.simpleName}: ${e.message}"
            }
            runOnUiThread { status.text = msg }
        }
    }
}
