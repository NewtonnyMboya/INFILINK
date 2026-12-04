package com.infilink.browser;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.graphics.Bitmap;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.content.Context;
import android.webkit.SslErrorHandler;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import java.util.Locale;

public final class MainActivity extends Activity {
    private WebView webView;
    private EditText addressBar;
    private Button backButton;
    private Button forwardButton;
    private Button reloadButton;
    private ProgressBar progress;
    private Uri trustedOrigin;
    private Uri trustedAuthOrigin;
    private String homeUrl;

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (!configureOrigin()) { showConfigurationError(); return; }

        homeUrl = trustedOrigin.buildUpon().appendPath("browser").build().toString();
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setFocusableInTouchMode(true);

        LinearLayout toolbar = new LinearLayout(this);
        toolbar.setOrientation(LinearLayout.HORIZONTAL);
        toolbar.setGravity(Gravity.CENTER_VERTICAL);
        toolbar.setPadding(dp(6), dp(6), dp(6), dp(4));

        backButton = toolbarButton("‹", "Go back");
        forwardButton = toolbarButton("›", "Go forward");
        reloadButton = toolbarButton("↻", "Reload page");
        addressBar = new EditText(this);
        addressBar.setSingleLine(true);
        addressBar.setTextSize(14);
        addressBar.setHint("Enter INFILINK address");
        addressBar.setInputType(android.text.InputType.TYPE_CLASS_TEXT |
            android.text.InputType.TYPE_TEXT_VARIATION_URI);
        addressBar.setImeOptions(EditorInfo.IME_ACTION_GO);
        addressBar.setSelectAllOnFocus(true);

        toolbar.addView(backButton, new LinearLayout.LayoutParams(dp(42), dp(44)));
        toolbar.addView(forwardButton, new LinearLayout.LayoutParams(dp(42), dp(44)));
        toolbar.addView(reloadButton, new LinearLayout.LayoutParams(dp(42), dp(44)));
        LinearLayout.LayoutParams addressParams =
            new LinearLayout.LayoutParams(0, dp(44), 1f);
        addressParams.leftMargin = dp(5);
        addressBar.setPadding(dp(10), 0, dp(10), 0);
        toolbar.addView(addressBar, addressParams);

        Button goButton = toolbarButton("Go", "Open address");
        toolbar.addView(goButton, new LinearLayout.LayoutParams(dp(48), dp(44)));

        progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setMax(100);
        progress.setVisibility(View.GONE);

        webView = new WebView(this);
        root.addView(toolbar, new LinearLayout.LayoutParams(-1, dp(56)));
        root.addView(progress, new LinearLayout.LayoutParams(-1, dp(3)));
        root.addView(webView, new LinearLayout.LayoutParams(-1, 0, 1f));
        setContentView(root);

        configureWebView();
        View.OnClickListener backAction = view -> {
            if (webView.canGoBack()) webView.goBack();
        };
        View.OnClickListener forwardAction = view -> {
            if (webView.canGoForward()) webView.goForward();
        };
        backButton.setOnClickListener(backAction);
        forwardButton.setOnClickListener(forwardAction);
        reloadButton.setOnClickListener(view -> webView.reload());
        goButton.setOnClickListener(view -> loadAddressBar());
        addressBar.setOnEditorActionListener((view, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_GO ||
                actionId == EditorInfo.IME_ACTION_DONE) {
                loadAddressBar();
                return true;
            }
            return false;
        });

        if (savedInstanceState != null && webView.restoreState(savedInstanceState) != null) {
            updateNavigationControls();
        } else {
            webView.loadUrl(homeUrl);
        }
    }

    private void configureWebView() {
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
            @Override public void onPageStarted(WebView view, String url, Bitmap favicon) {
                addressBar.setText(url);
                updateNavigationControls();
            }
            @Override public void onPageFinished(WebView view, String url) {
                addressBar.setText(url);
                updateNavigationControls();
            }
            @Override public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                handler.cancel();
            }
        });
    }

    private Button toolbarButton(String text, String description) {
        Button button = new Button(this);
        button.setText(text);
        button.setTextSize(16);
        button.setMinWidth(0);
        button.setMinimumWidth(0);
        button.setPadding(dp(2), 0, dp(2), 0);
        button.setContentDescription(description);
        return button;
    }

    private void loadAddressBar() {
        String input = addressBar.getText().toString().trim();
        if (input.isEmpty()) return;
        hideKeyboard();
        Uri target;
        try {
            String candidate = input.contains("://") ? input : "https://" + input;
            target = Uri.parse(candidate);
        } catch (RuntimeException exception) {
            showAddressError("That address is not valid.");
            return;
        }
        if (isTrustedOrigin(target)) {
            webView.loadUrl(target.toString());
        } else if (isAllowedExternalHttps(target)) {
            confirmExternalNavigation(target);
        } else {
            showAddressError("Only the configured INFILINK HTTPS origins can open inside this app. Other HTTPS sites require confirmation to open in your system browser.");
        }
    }

    private void hideKeyboard() {
        try {
            InputMethodManager manager =
                (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
            if (manager != null) manager.hideSoftInputFromWindow(addressBar.getWindowToken(), 0);
            addressBar.clearFocus();
        } catch (RuntimeException ignored) { }
    }

    private boolean configureOrigin() {
        String configured = BuildConfig.INFILINK_BASE_URL;
        if (configured == null || configured.trim().isEmpty()) return false;
        try {
            Uri candidate = Uri.parse(configured);
            if (!isCleanHttpsOrigin(candidate)) return false;
            trustedOrigin = candidate.buildUpon().path("").build();
            String authConfigured = BuildConfig.INFILINK_AUTH_ORIGIN;
            if (authConfigured != null && !authConfigured.trim().isEmpty()) {
                Uri authCandidate = Uri.parse(authConfigured);
                if (!isCleanHttpsOrigin(authCandidate)) return false;
                trustedAuthOrigin = authCandidate.buildUpon().path("").build();
            }
            return true;
        } catch (RuntimeException exception) { return false; }
    }

    private boolean isCleanHttpsOrigin(Uri uri) {
        return uri != null && "https".equalsIgnoreCase(uri.getScheme()) &&
            uri.getHost() != null && uri.getUserInfo() == null &&
            (uri.getPort() == -1 || uri.getPort() == 443) &&
            (uri.getPath() == null || uri.getPath().isEmpty() || "/".equals(uri.getPath())) &&
            uri.getQuery() == null && uri.getFragment() == null;
    }

    private boolean isTrustedOrigin(Uri target) {
        if (target == null || !"https".equalsIgnoreCase(target.getScheme()) ||
            target.getHost() == null || target.getUserInfo() != null ||
            (target.getPort() != -1 && target.getPort() != 443)) return false;
        boolean webOrigin = trustedOrigin.getHost().equalsIgnoreCase(target.getHost()) &&
            effectivePort(target) == effectivePort(trustedOrigin);
        boolean authOrigin = trustedAuthOrigin != null &&
            trustedAuthOrigin.getHost().equalsIgnoreCase(target.getHost()) &&
            effectivePort(target) == effectivePort(trustedAuthOrigin);
        return webOrigin || authOrigin;
    }

    private boolean isAllowedExternalHttps(Uri target) {
        if (target == null || !"https".equalsIgnoreCase(target.getScheme()) ||
            target.getHost() == null || target.getUserInfo() != null ||
            effectivePort(target) != 443) return false;
        String host = target.getHost().toLowerCase(Locale.ROOT);
        return !host.equals("localhost") && !host.endsWith(".local") &&
            !host.matches("\\d{1,3}(\\.\\d{1,3}){3}") &&
            !host.matches("(?i)[0-9a-f:]+");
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

    private void showAddressError(String message) {
        new AlertDialog.Builder(this).setTitle("Address not opened")
            .setMessage(message).setPositiveButton("OK", null).show();
    }

    private void updateNavigationControls() {
        if (webView == null) return;
        backButton.setEnabled(webView.canGoBack());
        forwardButton.setEnabled(webView.canGoForward());
    }

    private void showConfigurationError() {
        new AlertDialog.Builder(this).setTitle("INFILINK Browser is not configured")
            .setMessage("Set INFILINK_BASE_URL to the verified HTTPS web origin, then rebuild.")
            .setCancelable(false).setPositiveButton("Close", (dialog, which) -> finish()).show();
    }

    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    @Override protected void onSaveInstanceState(Bundle outState) {
        if (webView != null) webView.saveState(outState);
        super.onSaveInstanceState(outState);
    }

    @Override public void onBackPressed() {
        if (webView != null && webView.canGoBack()) { webView.goBack(); return; }
        new AlertDialog.Builder(this).setMessage("Exit INFILINK Browser?")
            .setNegativeButton("Stay", (dialog, which) -> dialog.dismiss())
            .setPositiveButton("Exit", (dialog, which) -> finish()).show();
    }

    @Override protected void onDestroy() {
        if (webView != null) {
            webView.stopLoading();
            webView.setWebChromeClient(null);
            webView.setWebViewClient(null);
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }
}
