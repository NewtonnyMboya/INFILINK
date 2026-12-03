# INFILINK Browser — Android Shell v1

## Purpose

Turn the existing INFILINK Browser web workspace into an Android application shell while retaining the web workspace as the shared UI. The current `/standalone` route is a PWA-oriented preview; it is not an embedded browser engine or a native Android application.

## Scope

- Android WebView host for the INFILINK Browser workspace.
- Native back handling: navigate WebView history first, otherwise show an exit confirmation.
- HTTPS-only top-level navigation by default.
- IILP addresses are submitted to the authenticated INFILINK web/gateway resolver; the WebView must not invent DNS, route around the public internet, or fetch arbitrary destinations itself.
- External schemes (intent, file, content, javascript, data, tel, market and unknown schemes) are blocked unless a narrowly scoped, reviewed handler is added.
- Download handling is disabled in v1 unless a dedicated safe download flow is implemented.
- No JavaScript-to-native bridge in v1.

## Trust boundaries

1. The Android application loads only the configured INFILINK origin over HTTPS.
2. The WebView must reject cleartext HTTP top-level navigation and mixed-content loading.
3. A resolved IILP destination is displayed to the user before opening. The app opens only HTTPS URLs with no embedded username/password and the default HTTPS port.
4. The app must not expose Keycloak tokens, IILP administrator keys, partner credentials, or runtime secrets to JavaScript, local storage, logs, or URL parameters.
5. Certificate errors are fatal. Never call `proceed()` from `onReceivedSslError`.
6. WebView debugging is disabled in release builds.
7. Safe Browsing is enabled where supported. File access, content access, universal file URL access, and mixed content are disabled.
8. External destinations open in the system browser by default. In-WebView navigation is limited to the configured INFILINK origin unless a reviewed policy explicitly permits a destination.

## Android WebView baseline

Recommended settings:

- JavaScript enabled only because the INFILINK web application requires it.
- DOM storage enabled only for the application origin; do not store credentials or sensitive tokens there.
- `allowFileAccess = false`
- `allowContentAccess = false`
- `allowFileAccessFromFileURLs = false`
- `allowUniversalAccessFromFileURLs = false`
- `mixedContentMode = MIXED_CONTENT_NEVER_ALLOW`
- `safeBrowsingEnabled = true` when available
- `setWebContentsDebuggingEnabled(false)` in release builds
- TLS certificate validation required; no custom trust-all manager.

## Navigation policy

- Initial URL: configured HTTPS INFILINK deployment origin.
- Same-origin navigation: remain in WebView.
- IILP logical address: hand to the web workspace's resolver flow; do not interpret it as a network protocol or attempt direct socket/DNS routing.
- External HTTPS destination: show hostname and ask for confirmation, then open in Android Custom Tabs or the default browser.
- HTTP, IP-literal, credential-bearing, non-default-port, local/private, and unknown-scheme destinations: reject in v1.
- Redirects to a non-allowlisted origin: hand off to the external browser only after displaying the final HTTPS hostname and asking for confirmation.

## Android 9 compatibility

- Target a currently supported Android SDK while retaining a minimum SDK compatible with Android 9 (API 28), subject to the selected WebView provider's capabilities.
- Check the installed Android System WebView / Chrome provider before launch.
- Test install, startup, sign-in, session expiry, offline behavior, back navigation, keyboard/address entry, and external-link confirmation on a physical Android 9 device.
- If the device WebView lacks a required security feature, fail closed or provide a clearly documented fallback; do not silently weaken TLS or navigation policy.

## Release gates

- [ ] Confirm the production INFILINK HTTPS origin and Keycloak redirect/callback configuration.
- [ ] Add the native Android project and pin a reviewed AndroidX WebKit dependency.
- [ ] Implement the navigation policy and TLS error handling above.
- [ ] Add automated tests for URL/scheme/origin decisions.
- [ ] Verify no secrets are present in the APK, JavaScript bundle, logs, or local storage.
- [ ] Run Android lint and release build.
- [ ] Test on Android 9 / API 28 and a current Android version.
- [ ] Complete a security review before enabling IILP resolution in production.

## Explicit non-goals

This Android shell does not bypass ISPs, DNS, network controls, certificate validation, or the public internet. It does not create a new global root DNS system. IILP names are logical registry names resolved by authorized INFILINK services and remain subject to destination policy, ownership, revocation, and user confirmation.
