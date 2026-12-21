package com.bountex.capture

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.security.KeyChain
import android.webkit.ClientCertRequest
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import kotlin.concurrent.thread

/**
 * In-app WebView for the OAuth /authorize step. It presents the mTLS client cert
 * (from the KeyChain, for the BOUNTEX host only) via onReceivedClientCertRequest,
 * lets the user log in / consent on the real BOUNTEX page, and captures the
 * bountex://oauth?code=...&state=... redirect, returning code+state to the caller.
 */
class OAuthWebViewActivity : Activity() {

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val url = intent.getStringExtra("url") ?: run { finish(); return }
        val alias = intent.getStringExtra("alias")

        val wv = WebView(this)
        wv.settings.javaScriptEnabled = true
        wv.settings.domStorageEnabled = true

        wv.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val u = request.url
                if (u.host == "127.0.0.1") {
                    val data = Intent().apply {
                        putExtra("code", u.getQueryParameter("code"))
                        putExtra("state", u.getQueryParameter("state"))
                        putExtra("error", u.getQueryParameter("error"))
                    }
                    setResult(RESULT_OK, data)
                    finish()
                    return true
                }
                return false
            }

            override fun onReceivedClientCertRequest(view: WebView, request: ClientCertRequest) {
                if (request.host == BountexApi.HOST && !alias.isNullOrBlank()) {
                    thread {
                        try {
                            val pk = KeyChain.getPrivateKey(applicationContext, alias)
                            val chain = KeyChain.getCertificateChain(applicationContext, alias)
                            if (pk != null && chain != null) request.proceed(pk, chain) else request.ignore()
                        } catch (e: Exception) {
                            request.cancel()
                        }
                    }
                } else {
                    request.ignore()
                }
            }
        }

        setContentView(wv)
        wv.loadUrl(url)
    }
}
