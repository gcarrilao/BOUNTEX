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
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Local loopback FORWARD proxy for the capture WebView. It is the mirror image of
 * [Relay]: instead of the server popping connections and the phone dialing targets,
 * the phone ACCEPTS on a loopback [ServerSocket] and FORWARDS each connection over
 * one mTLS websocket to the BOUNTEX server's /api/capture/tunnel.
 *
 * Wiring: the WebView is pointed at 127.0.0.1:<port> via ProxyController; it speaks
 * the HTTP/CONNECT proxy protocol + end-to-end TLS to the real target. Those raw
 * bytes ride the websocket to the VPS, where the capture task's egress proxy (scope
 * check) + recording MITM handle them and dial the target from the VPS IP. This
 * class is a DUMB byte pipe — it never parses HTTP.
 *
 * Per-connection protocol (mirror of Relay, forward direction): the SERVER is the
 * dialer, so it sends ONE binary status frame first — 0x00 = upstream connected,
 * 0x01 = dial failed — then it is a verbatim byte pipe. We only start pumping the
 * accepted socket into the websocket once 0x00 arrives.
 *
 * All work runs off the caller's thread. Call [start] from a background thread (it
 * builds the mTLS client, which reads the KeyChain private key and blocks).
 */
class CaptureTunnel(
    private val appCtx: Context,
    private val alias: String?,
    private val sessionId: String,
) {
    private val running = AtomicBoolean(false)
    @Volatile private var client: OkHttpClient? = null
    @Volatile private var server: ServerSocket? = null
    private val conns = Collections.synchronizedSet(mutableSetOf<Conn>())
    private val active = AtomicInteger(0)

    /** Called with a short human status string whenever the tunnel state changes. */
    @Volatile var onState: ((String) -> Unit)? = null

    /**
     * Binds a loopback listener and starts accepting. Returns the ephemeral local
     * port the WebView proxy must target, or -1 on failure. Blocking: call off the
     * main thread (builds the mTLS client).
     */
    fun start(): Int {
        if (!running.compareAndSet(false, true)) return server?.localPort ?: -1
        try {
            // Long-lived websockets: drop the read timeout and let OkHttp ping to keep
            // the NAT mapping and the TLS session alive (same as Relay).
            client = Mtls.client(appCtx, alias).newBuilder()
                .readTimeout(0, TimeUnit.MILLISECONDS)
                .pingInterval(20, TimeUnit.SECONDS)
                .build()
            val ss = ServerSocket()
            ss.reuseAddress = true
            ss.bind(InetSocketAddress("127.0.0.1", 0))
            server = ss
        } catch (e: Exception) {
            onState?.invoke("Tunnel error: ${e.message}")
            running.set(false)
            return -1
        }
        val port = server!!.localPort
        thread(name = "capture-tunnel-accept") { acceptLoop() }
        onState?.invoke("REC listo — tunnel 127.0.0.1:$port")
        return port
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        try { server?.close() } catch (_: Exception) {}
        server = null
        synchronized(conns) { conns.toList() }.forEach { it.close() }
        conns.clear()
        active.set(0)
        client = null
        onState?.invoke("REC OFF")
    }

    fun isRunning() = running.get()

    private fun acceptLoop() {
        val ss = server ?: return
        while (running.get()) {
            val sock = try {
                ss.accept()
            } catch (_: Exception) {
                break // listener closed on stop(), or a transient error
            }
            try {
                sock.tcpNoDelay = true
            } catch (_: Exception) {
            }
            val conn = Conn(sock)
            conns.add(conn)
            conn.open()
        }
    }

    private fun report() {
        onState?.invoke("REC ● grabando — ${active.get()} conexión(es)")
    }

    inner class Conn(private val sock: Socket) : WebSocketListener() {
        private var ws: WebSocket? = null
        private val proceeded = AtomicBoolean(false)
        private val closed = AtomicBoolean(false)

        fun open() {
            val c = client
            if (c == null) { close(); return }
            val rb = Request.Builder()
                .url("wss://${BountexApi.HOST}:8444/api/capture/tunnel?session=$sessionId")
                .header("User-Agent", "BountexCapture/0.2 (Android)")
            // Behind requireAuth: nginx takes the mTLS client cert, the API the bearer.
            BountexApi.bearer(appCtx)?.let { rb.header("Authorization", "Bearer $it") }
            ws = c.newWebSocket(rb.build(), this)
        }

        override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
            if (!proceeded.get()) {
                // First binary frame is the server's dial status (mirror of Relay).
                val ok = bytes.size >= 1 && bytes[0].toInt() == 0x00
                if (!ok) { close(); return }
                if (!proceeded.compareAndSet(false, true)) return
                active.incrementAndGet(); report()
                // Now pump the accepted socket into the websocket.
                thread(name = "capture-tunnel-pump") { pumpSocketToWs(webSocket) }
                // Any extra bytes already in this first frame are payload.
                if (bytes.size > 1) writeToSocket(bytes.substring(1))
                return
            }
            writeToSocket(bytes)
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
            // The capture tunnel is a pure binary pipe; no text control frames expected.
        }

        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) = close()
        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) = close()
        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) = close()

        private fun writeToSocket(bytes: ByteString) {
            try {
                val out = sock.getOutputStream()
                out.write(bytes.toByteArray())
                out.flush()
            } catch (_: Exception) {
                close()
            }
        }

        private fun pumpSocketToWs(webSocket: WebSocket) {
            try {
                val buf = ByteArray(32 * 1024)
                val ins = sock.getInputStream()
                while (running.get()) {
                    val n = ins.read(buf)
                    if (n < 0) break
                    if (n > 0) webSocket.send(buf.copyOf(n).toByteString())
                }
            } catch (_: Exception) {
                // fall through to cleanup
            } finally {
                close()
            }
        }

        fun close() {
            if (!closed.compareAndSet(false, true)) return
            if (proceeded.get()) active.decrementAndGet()
            try { ws?.close(1000, null) } catch (_: Exception) {}
            try { ws?.cancel() } catch (_: Exception) {}
            try { sock.close() } catch (_: Exception) {}
            conns.remove(this)
            if (running.get()) report()
        }
    }
}
