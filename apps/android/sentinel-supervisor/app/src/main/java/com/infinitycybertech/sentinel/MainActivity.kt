package com.infinitycybertech.sentinel

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.webkit.SafeBrowsingResponse
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import android.graphics.Color
import android.graphics.Typeface
import android.text.InputType
import java.net.URI

class MainActivity : Activity() {
    private lateinit var webView: WebView
    private lateinit var statusText: TextView
    private val prefs by lazy { getSharedPreferences("sentinel_config", MODE_PRIVATE) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildShell()
        configureWebView()
        val saved = prefs.getString("server_url", null)
        if (saved.isNullOrBlank()) showServerDialog()
        else loadDashboard(saved)
    }

    private fun buildShell() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.rgb(7, 17, 31))
        }
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(16, 10, 12, 10)
            setBackgroundColor(Color.rgb(10, 23, 40))
        }
        val title = TextView(this).apply {
            text = "SENTINEL SUPERVISOR"
            textSize = 14f
            setTextColor(Color.WHITE)
            typeface = Typeface.DEFAULT_BOLD
            letterSpacing = 0.08f
        }
        statusText = TextView(this).apply {
            text = "SECURE CONSOLE"
            textSize = 9f
            setTextColor(Color.rgb(128, 158, 194))
            gravity = Gravity.CENTER_VERTICAL
            setPadding(12, 0, 8, 0)
        }
        val settings = Button(this).apply {
            text = "SERVER"
            textSize = 10f
            setOnClickListener { showServerDialog() }
        }
        bar.addView(title, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        bar.addView(statusText)
        bar.addView(settings)
        webView = WebView(this)
        root.addView(bar, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        root.addView(webView, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)
    }

    @Suppress("SetJavaScriptEnabled")
    private fun configureWebView() {
        webView.settings.javaScriptEnabled = true
        webView.settings.domStorageEnabled = true
        webView.settings.allowFileAccess = false
        webView.settings.allowContentAccess = false
        webView.settings.javaScriptCanOpenWindowsAutomatically = false
        webView.settings.setSupportMultipleWindows(false)
        webView.settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
        webView.settings.safeBrowsingEnabled = true
        webView.webChromeClient = WebChromeClient()
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                val uri = request?.url ?: return true
                if (uri.scheme != "https") {
                    Toast.makeText(this@MainActivity, "Only secure HTTPS pages are allowed.", Toast.LENGTH_LONG).show()
                    return true
                }
                return false
            }
            override fun onPageStarted(view: WebView?, url: String?, favicon: android.graphics.Bitmap?) {
                statusText.text = "CONNECTING"
            }
            override fun onPageFinished(view: WebView?, url: String?) {
                statusText.text = "CONNECTED"
            }
            override fun onReceivedError(view: WebView?, request: WebResourceRequest?, error: android.webkit.WebResourceError?) {
                if (request?.isForMainFrame == true) statusText.text = "CONNECTION ERROR"
            }
            override fun onSafeBrowsingHit(
                view: WebView?, request: WebResourceRequest?, threatType: Int,
                callback: SafeBrowsingResponse
            ) {
                statusText.text = "BLOCKED"
                callback.backToSafety(true)
            }
        }
    }

    private fun showServerDialog() {
        val input = EditText(this).apply {
            hint = "https://your-infilink-domain"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setSingleLine(true)
            setText(prefs.getString("server_url", ""))
        }
        AlertDialog.Builder(this)
            .setTitle("Connect Sentinel Supervisor")
            .setMessage("Enter the HTTPS address of your INFILINK server. The app opens its /sentinel monitoring console.")
            .setView(input)
            .setCancelable(false)
            .setPositiveButton("Connect") { _, _ ->
                val value = input.text.toString().trim().trimEnd('/')
                if (isSecureServer(value)) {
                    prefs.edit().putString("server_url", value).apply()
                    loadDashboard(value)
                } else {
                    Toast.makeText(this, "Enter a valid HTTPS server address.", Toast.LENGTH_LONG).show()
                    showServerDialog()
                }
            }
            .setNegativeButton("Cancel") { _, _ ->
                if (prefs.getString("server_url", null).isNullOrBlank()) showServerDialog()
            }
            .show()
    }

    private fun isSecureServer(value: String): Boolean = try {
        val uri = URI(value)
        uri.scheme == "https" && !uri.host.isNullOrBlank() &&
            uri.userInfo == null && uri.query == null && uri.fragment == null
    } catch (_: Exception) { false }

    private fun loadDashboard(server: String) {
        val target = "$server/sentinel"
        webView.loadUrl(target)
    }

    @Deprecated("Deprecated in Android API")
    override fun onBackPressed() {
        if (::webView.isInitialized && webView.canGoBack()) webView.goBack()
        else super.onBackPressed()
    }

    override fun onDestroy() {
        if (::webView.isInitialized) webView.destroy()
        super.onDestroy()
    }
}