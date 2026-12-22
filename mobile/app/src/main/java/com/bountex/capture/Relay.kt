package com.bountex.capture

import android.content.Context
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Collections
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Reverse-SOCKS relay client. Keeps a POOL of idle mTLS websocket connections to
 * the BOUNTEX server's /api/relay/phone. Each connection carries exactly one
 * tunneled TCP stream. When the server pops a connection it sends the text frame
 * "OPEN\n<host>\n<port>"; this app dials the target from the phone's own network,
 * replies a single status byte (0x00 = connected, else failed), then pipes raw
 * bytes in both directions. Cloudflare-gated hosts therefore egress from the
 * phone's residential IP, where its cf_clearance is valid — the runner's
 * datacenter IP cannot reuse it.
 *
 * All work runs off the caller's thread. Build once, start()/stop() from a
 * foreground service so it survives the app going to the background.
 */
class Relay(
    private val appCtx: Context,
    private val alias: String?,
    private val poolSize: Int = 4,
) {
    private val running = AtomicBoolean(false)
    @Volatile private var client: OkHttpClient? = null
    private val conns = Collections.synchronizedSet(mutableSetOf<Conn>())
    private val idle = AtomicInteger(0)   // connections idle or connecting (optimistic)
    private val active = AtomicInteger(0) // streams currently piping
    private val maxTotal get() = poolSize * 3

    /** Called with a short human status string whenever the pool changes. */
    @Volatile var onState: ((String) -> Unit)? = null

    fun start() {
        if (!running.compareAndSet(false, true)) return
        thread(name = "relay-boot") {
            try {
                // Long-lived websockets: drop the read timeout and let OkHttp ping
                // to keep the NAT mapping and the TLS session alive.
                client = Mtls.client(appCtx, alias).newBuilder()
                    .readTimeout(0, TimeUnit.MILLISECONDS)
                    .pingInterval(20, TimeUnit.SECONDS)
                    .build()
            } catch (e: Exception) {
                onState?.invoke("Relay error: ${e.message}")
                running.set(false)
                return@thread
            }
            maintain()
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        synchronized(conns) { conns.toList() }.forEach { it.close() }
        conns.clear()
        idle.set(0); active.set(0)
        client = null
        onState?.invoke("Relay OFF")
    }

    fun isRunning() = running.get()

    // maintain keeps roughly poolSize idle connections, reopening as they are
    // consumed or die, until stop().
    private fun maintain() {
        while (running.get()) {
            while (running.get() && idle.get() < poolSize && conns.size < maxTotal) openOne()
            report()
            try {
                Thread.sleep(1500)
            } catch (_: InterruptedException) {
                break
            }
        }
    }

    private fun report() {
        onState?.invoke("Relay ON — ${conns.size} conexiones · ${active.get()} activas")
    }

    private fun openOne() {
        val c = client ?: return
        val rb = Request.Builder()
            .url("wss://${BountexApi.HOST}:8444/api/relay/phone")
            .header("User-Agent", "BountexRelay/0.1 (Android)")
        // The server API is behind requireAuth; the mTLS cert satisfies nginx, the
        // bearer satisfies the API. The token is read on this background thread.
        BountexApi.bearer(appCtx)?.let { rb.header("Authorization", "Bearer $it") }
        val req = rb.build()
        val conn = Conn()
        conn.idleCounted.set(true)
        idle.incrementAndGet()
        conns.add(conn)
        conn.ws = c.newWebSocket(req, conn)
    }

    private fun dropIdle(conn: Conn) {
        if (conn.idleCounted.compareAndSet(true, false)) idle.decrementAndGet()
    }

    inner class Conn : WebSocketListener() {
        var ws: WebSocket? = null
        val idleCounted = AtomicBoolean(false)
        @Volatile private var sock: Socket? = null
        private val assigned = AtomicBoolean(false)
        private val closed = AtomicBoolean(false)

        override fun onMessage(webSocket: WebSocket, text: String) {
            if (!text.startsWith("OPEN\n") || !assigned.compareAndSet(false, true)) return
            dropIdle(this) // left the idle pool; maintain() will reopen a replacement
            val parts = text.split("\n")
            val host = parts.getOrNull(1)?.trim().orEmpty()
            val port = parts.getOrNull(2)?.trim()?.toIntOrNull() ?: 0
            thread(name = "relay-stream") { dialAndPipe(webSocket, host, port) }
        }

        override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
            // After assignment, every binary frame is target-bound data.
            val s = sock ?: return
            try {
                val out = s.getOutputStream()
                out.write(bytes.toByteArray())
                out.flush()
            } catch (_: Exception) {
                close()
            }
        }

        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) = close()
        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) = close()
        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) = close()

        private fun dialAndPipe(webSocket: WebSocket, host: String, port: Int) {
            if (host.isEmpty() || port !in 1..65535) {
                webSocket.send(ByteString.of(0x01))
                close(); return
            }
            val s = try {
                Socket().apply {
                    tcpNoDelay = true
                    connect(InetSocketAddress(host, port), 15000)
                }
            } catch (_: Exception) {
                webSocket.send(ByteString.of(0x01)) // dial failed
                close(); return
            }
            sock = s
            active.incrementAndGet(); report()
            webSocket.send(ByteString.of(0x00)) // connected: must be the first binary frame
            try {
                val buf = ByteArray(32 * 1024)
                val ins = s.getInputStream()
                while (running.get()) {
                    val n = ins.read(buf)
                    if (n < 0) break
                    if (n > 0) webSocket.send(buf.copyOf(n).toByteString())
                }
            } catch (_: Exception) {
                // fall through to cleanup
            } finally {
                active.decrementAndGet()
                close()
            }
        }

        fun close() {
            if (!closed.compareAndSet(false, true)) return
            dropIdle(this)
            try {
                ws?.close(1000, null)
            } catch (_: Exception) {
            }
            try {
                ws?.cancel()
            } catch (_: Exception) {
            }
            try {
                sock?.close()
            } catch (_: Exception) {
            }
            conns.remove(this)
            report()
        }
    }
}
