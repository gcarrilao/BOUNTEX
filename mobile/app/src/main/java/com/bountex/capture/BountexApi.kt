package com.bountex.capture

import android.content.Context
import android.util.Base64
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Talks to the BOUNTEX instance exactly like the browser capture extension:
 * OAuth 2.1 + PKCE (dynamic client registration, authorization_code, refresh),
 * every API call carrying the bearer and refreshing once on a 401. All HTTP goes
 * through the mTLS OkHttp client (client cert from the Android KeyChain).
 *
 * Call every method off the main thread (network + KeyChain block).
 */
object BountexApi {
    const val BASE = "https://vmi1472707.contaboserver.net:8444"
    const val HOST = "vmi1472707.contaboserver.net"
    // Native-app loopback redirect (RFC 8252): the server rejects custom schemes
    // and only allows https or a loopback http URL. We never actually serve it —
    // the WebView intercepts the redirect to 127.0.0.1 and reads the code.
    const val REDIRECT = "http://127.0.0.1/callback"
    private val JSON = "application/json".toMediaType()

    data class Conn(val clientId: String, val access: String, val refresh: String, var exp: Long)

    @Volatile private var conn: Conn? = null
    @Volatile private var alias: String? = null
    @Volatile private var http: OkHttpClient? = null

    fun load(ctx: Context) {
        val p = prefs(ctx)
        alias = p.getString("alias", null)
        // Do NOT build the mTLS client here: reading the KeyChain private key
        // blocks and must never run on the main thread. It is built lazily in
        // client() from a background thread on first use.
        http = null
        val cid = p.getString("clientId", null)
        val acc = p.getString("access", null)
        val ref = p.getString("refresh", null)
        if (cid != null && acc != null && ref != null) conn = Conn(cid, acc, ref, p.getLong("exp", 0))
    }

    fun setAlias(ctx: Context, a: String?) {
        alias = a
        prefs(ctx).edit().putString("alias", a).apply()
        // Rebuilt lazily on first background use (never read the key on main thread).
        http = null
    }

    fun aliasSet() = !alias.isNullOrBlank()
    fun isConnected() = conn != null
    fun currentAlias(): String? = alias

    /** Unauthenticated mTLS probe; returns the HTTP status code. */
    fun probeStatus(ctx: Context, path: String): Int {
        val req = Request.Builder().url("$BASE$path")
            .header("User-Agent", "BountexCapture/0.2 (Android)").get().build()
        client(ctx).newCall(req).execute().use { r -> return r.code }
    }

    fun disconnect(ctx: Context) {
        conn = null
        prefs(ctx).edit().remove("clientId").remove("access").remove("refresh").remove("exp").apply()
    }

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("bountex", Context.MODE_PRIVATE)

    private fun client(ctx: Context): OkHttpClient =
        http ?: Mtls.client(ctx, alias).also { http = it }

    // ---------- PKCE ----------
    private fun b64url(b: ByteArray) =
        Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

    fun randomVerifier(): String = ByteArray(32).also { SecureRandom().nextBytes(it) }.let { b64url(it) }
    fun randomState(): String = ByteArray(12).also { SecureRandom().nextBytes(it) }.let { b64url(it) }
    fun challenge(verifier: String): String =
        b64url(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")

    // ---------- OAuth ----------
    fun register(ctx: Context): String {
        val body = JSONObject()
            .put("client_name", "BOUNTEX Capture (Android)")
            .put("redirect_uris", JSONArray().put(REDIRECT))
            .toString()
        val req = Request.Builder().url("$BASE/oauth/register")
            .post(body.toRequestBody(JSON)).build()
        client(ctx).newCall(req).execute().use { r ->
            val j = JSONObject(r.body?.string().orEmpty().ifEmpty { "{}" })
            if (!r.isSuccessful) throw RuntimeException("registro OAuth: ${j.optString("error_description", "HTTP ${r.code}")}")
            return j.getString("client_id")
        }
    }

    fun authorizeUrl(clientId: String, challenge: String, state: String): String =
        "$BASE/oauth/authorize?response_type=code&client_id=${enc(clientId)}" +
            "&redirect_uri=${enc(REDIRECT)}&code_challenge=${enc(challenge)}" +
            "&code_challenge_method=S256&state=${enc(state)}"

    fun exchangeCode(ctx: Context, clientId: String, code: String, verifier: String) {
        val form = FormBody.Builder()
            .add("grant_type", "authorization_code").add("code", code)
            .add("redirect_uri", REDIRECT).add("client_id", clientId)
            .add("code_verifier", verifier).build()
        val req = Request.Builder().url("$BASE/oauth/token").post(form).build()
        client(ctx).newCall(req).execute().use { r ->
            val j = JSONObject(r.body?.string().orEmpty().ifEmpty { "{}" })
            if (!r.isSuccessful) throw RuntimeException("token: ${j.optString("error_description", "HTTP ${r.code}")}")
            conn = Conn(clientId, j.getString("access_token"), j.optString("refresh_token", ""),
                System.currentTimeMillis() + j.optLong("expires_in", 3600) * 1000)
            save(ctx)
        }
    }

    private fun save(ctx: Context) {
        val c = conn ?: return
        prefs(ctx).edit()
            .putString("clientId", c.clientId).putString("access", c.access)
            .putString("refresh", c.refresh).putLong("exp", c.exp).apply()
    }

    private fun refresh(ctx: Context): Boolean {
        val c = conn ?: return false
        val form = FormBody.Builder().add("grant_type", "refresh_token")
            .add("refresh_token", c.refresh).add("client_id", c.clientId).build()
        val req = Request.Builder().url("$BASE/oauth/token").post(form).build()
        client(ctx).newCall(req).execute().use { r ->
            if (!r.isSuccessful) { if (r.code == 400) disconnect(ctx); return false }
            val j = JSONObject(r.body?.string().orEmpty().ifEmpty { "{}" })
            conn = Conn(c.clientId, j.getString("access_token"),
                j.optString("refresh_token", c.refresh),
                System.currentTimeMillis() + j.optLong("expires_in", 3600) * 1000)
            save(ctx); return true
        }
    }

    private fun accessToken(ctx: Context): String? {
        val c = conn ?: return null
        if (System.currentTimeMillis() < c.exp - 60_000) return c.access
        return if (refresh(ctx)) conn?.access else null
    }

    /**
     * Current OAuth access token (refreshed if near expiry) for the relay's
     * websocket Authorization header. Call off the main thread (may refresh).
     */
    fun bearer(ctx: Context): String? = accessToken(ctx)

    // ---------- authenticated calls ----------
    fun apiGet(ctx: Context, path: String): String = api(ctx, "GET", path, null)
    fun apiPost(ctx: Context, path: String, json: String): String = api(ctx, "POST", path, json)
    fun apiDelete(ctx: Context, path: String): String = api(ctx, "DELETE", path, null)

    private fun api(ctx: Context, method: String, path: String, json: String?): String {
        for (attempt in 0..1) {
            val token = accessToken(ctx) ?: throw RuntimeException("no conectado — conectá de nuevo")
            val b = Request.Builder().url("$BASE$path")
                .header("Authorization", "Bearer $token")
                .header("User-Agent", "BountexCapture/0.2 (Android)")
            when (method) {
                "POST" -> b.post((json ?: "{}").toRequestBody(JSON))
                "DELETE" -> b.delete()
                else -> b.get()
            }
            val resp = client(ctx).newCall(b.build()).execute()
            val text = resp.body?.string().orEmpty()
            val code = resp.code
            resp.close()
            if (code == 401 && attempt == 0) { conn?.exp = 0; continue }
            if (code !in 200..299) throw RuntimeException("HTTP $code: ${text.take(200)}")
            return text
        }
        throw RuntimeException("falló tras refrescar el token")
    }
}
