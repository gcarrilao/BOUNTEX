package com.bountex.capture

import android.content.Context
import android.security.KeyChain
import okhttp3.OkHttpClient
import java.net.Socket
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509KeyManager
import javax.net.ssl.X509TrustManager

/**
 * Builds an OkHttpClient that presents the client certificate stored in the
 * Android KeyChain (by alias) for mTLS to the BOUNTEX instance. The private key
 * never leaves the system keystore: we reference it through KeyChain, we never
 * read or embed it. Server trust uses the system CA store (the VPS serves a
 * public CA cert), so only the CLIENT side is custom.
 *
 * Call off the main thread: KeyChain.getPrivateKey/getCertificateChain block.
 */
object Mtls {

    fun client(ctx: Context, alias: String?): OkHttpClient {
        val b = OkHttpClient.Builder()
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)

        if (!alias.isNullOrBlank()) {
            val app = ctx.applicationContext
            val chain = KeyChain.getCertificateChain(app, alias)
                ?: throw IllegalStateException("no pude leer la cadena del certificado '$alias'")
            val key = KeyChain.getPrivateKey(app, alias)
                ?: throw IllegalStateException("no pude leer la clave privada de '$alias'")

            val km: X509KeyManager = object : X509KeyManager {
                override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?) = arrayOf(alias)
                override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?) = alias
                override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null
                override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String? = null
                override fun getCertificateChain(a: String?): Array<X509Certificate> = chain
                override fun getPrivateKey(a: String?): PrivateKey = key
            }

            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as KeyStore?)
            val tms = tmf.trustManagers
            val x509tm = tms.first { it is X509TrustManager } as X509TrustManager

            val ssl = SSLContext.getInstance("TLS")
            ssl.init(arrayOf<KeyManager>(km), tms, null)
            b.sslSocketFactory(ssl.socketFactory, x509tm)
        }
        return b.build()
    }
}
