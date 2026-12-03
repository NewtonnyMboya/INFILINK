package com.infilink.browser;

import android.app.Activity;
import android.app.AlertDialog;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.SslErrorHandler;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.WebChromeClient;
import android.net.http.SslError;
import android.content.Intent;
import android.widget.FrameLayout;
import android.widget.ProgressBar;
import android.view.View;
import java.util.Locale;

public final class MainActivity extends Activity {
    private WebView webView;
    private Uri trustedOrigin;
    private Uri trustedAuthOrigin;

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (!configureOrigin()) { showConfigurationError(); return; }
        FrameLayout root = new FrameLayout(this);
        webView = new WebView(this);
        ProgressBar progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setMax(100);
        root.addView(webView, new FrameLayout.LayoutParams(-1, -1));
        root.addView(progress, new FrameLayout.LayoutParams(-1, dp(3)));
        setContentView(root);

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        settings.setSupportMultipleWindows(false);
        settings.setSafeBrowsingEnabled(true);
        WebView.setWebContentsDebuggingEnabled(false);

        webView.setWebChromeClient(new WebChromeClient() {
            @Override public void onProgressChanged(WebView view, int value) {
                progress.setProgress(value);
                progress.setVisibility(value >= 100 ? View.GONE : View.VISIBLE);
            }
        });
        webView.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri target = request.getUrl();
                if (isTrustedOrigin(target)) return false;
                if (isAllowedExternalHttps(target)) confirmExternalNavigation(target);
                return true;
            }
            @Override public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                handler.cancel();
            }
        });
        webView.loadUrl(trustedOrigin.buildUpon().appendPath("browser").build().toString());
    }

    private boolean configureOrigin() {
        String configured = BuildConfig.INFILINK_BASE_URL;
        if (configured == null || configured.trim().isEmpty()) return false;
        try {
            Uri candidate = Uri.parse(configured);
            if (!"https".equals(candidate.getScheme()) || candidate.getHost() == null ||
                candidate.getUserInfo() != null ||
                (candidate.getPort() != -1 && candidate.getPort() != 443) ||
                (candidate.getPath() != null && !candidate.getPath().isEmpty() && !"/".equals(candidate.getPath())) ||
                candidate.getQuery() != null || candidate.getFragment() != null) return false;
            trustedOrigin = candidate.buildUpon().path("").build();
            String authConfigured = BuildConfig.INFILINK_AUTH_ORIGIN;
            if (authConfigured != null && !authConfigured.trim().isEmpty()) {
                Uri authCandidate = Uri.parse(authConfigured);
                if (!"https".equals(authCandidate.getScheme()) || authCandidate.getHost() == null ||
                    authCandidate.getUserInfo() != null ||
                    (authCandidate.getPort() != -1 && authCandidate.getPort() != 443) ||
                    (authCandidate.getPath() != null && !authCandidate.getPath().isEmpty() && !"/".equals(authCandidate.getPath())) ||
                    authCandidate.getQuery() != null || authCandidate.getFragment() != null) return false;
                trustedAuthOrigin = authCandidate.buildUpon().path("").build();
            }
            return true;
        } catch (RuntimeException exception) { return false; }
    }

    private boolean isTrustedOrigin(Uri target) {
        if (target == null || !"https".equalsIgnoreCase(target.getScheme()) || target.getUserInfo() != null) return false;
        boolean webOrigin = trustedOrigin.getHost().equalsIgnoreCase(target.getHost()) &&
            effectivePort(target) == effectivePort(trustedOrigin);
        boolean authOrigin = trustedAuthOrigin != null &&
            trustedAuthOrigin.getHost().equalsIgnoreCase(target.getHost()) &&
            effectivePort(target) == effectivePort(trustedAuthOrigin);
        return webOrigin || authOrigin;
    }

    private boolean isAllowedExternalHttps(Uri target) {
        if (target == null || !"https".equalsIgnoreCase(target.getScheme()) ||
            target.getHost() == null || target.getUserInfo() != null || effectivePort(target) != 443) return false;
        String host = target.getHost().toLowerCase(Locale.ROOT);
        return !host.equals("localhost") && !host.endsWith(".local") &&
            !host.matches("\\d{1,3}(\\.\\d{1,3}){3}") && !host.matches("(?i)[0-9a-f:]+");
    }

    private int effectivePort(Uri uri) { return uri.getPort() == -1 ? 443 : uri.getPort(); }

    private void confirmExternalNavigation(Uri target) {
        new AlertDialog.Builder(this).setTitle("Open external website?")
            .setMessage("This link leaves INFILINK Browser. Continue to " + target.getHost() + "?")
            .setNegativeButton("Cancel", (dialog, which) -> dialog.dismiss())
            .setPositiveButton("Open", (dialog, which) -> {
                try { startActivity(new Intent(Intent.ACTION_VIEW, target)); }
                catch (Exception ignored) {
                    new AlertDialog.Builder(this).setMessage("No compatible browser is available.")
                        .setPositiveButton("OK", null).show();
                }
            }).show();
    }

    private void showConfigurationError() {
        new AlertDialog.Builder(this).setTitle("INFILINK Browser is not configured")
            .setMessage("Set INFILINK_BASE_URL to the verified HTTPS web origin, then rebuild.")
            .setCancelable(false).setPositiveButton("Close", (dialog, which) -> finish()).show();
    }

    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    @Override public void onBackPressed() {
        if (webView != null && webView.canGoBack()) { webView.goBack(); return; }
        new AlertDialog.Builder(this).setMessage("Exit INFILINK Browser?")
            .setNegativeButton("Stay", (dialog, which) -> dialog.dismiss())
            .setPositiveButton("Exit", (dialog, which) -> finish()).show();
    }

    @Override protected void onDestroy() {
        if (webView != null) {
            webView.stopLoading(); webView.setWebChromeClient(null);
            webView.setWebViewClient(null); webView.destroy(); webView = null;
        }
        super.onDestroy();
    }
}
