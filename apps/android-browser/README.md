# INFILINK Browser — Android shell

Native Android WebView host for the INFILINK browser workspace. It opens the web application at `/browser`. Minimum Android version: Android 9 / API 28.

## Configure the trusted web origin

Supply the verified HTTPS origins at build time:

```sh
cd apps/android-browser
gradle assembleDebug \
  -PinfilinkBaseUrl=https://YOUR-VERIFIED-WEB-ORIGIN \
  -PinfilinkAuthOrigin=https://YOUR-VERIFIED-KEYCLOAK-ORIGIN
```

Alternatively set `INFILINK_BASE_URL` and `INFILINK_AUTH_ORIGIN` in the build environment. The auth origin is optional only when the deployment does not use a separate identity host. Both origins are strictly validated and only these two HTTPS origins are trusted in the WebView. Use only origins after TLS, Keycloak redirect URIs, and deployment are verified. HTTP, credentials, non-default ports, queries, and fragments are rejected.

## Security controls

- HTTPS-only application and identity origins; Android cleartext traffic is disabled.
- TLS certificate errors are cancelled, never bypassed.
- Mixed content, file access, content access, and file URL bridges are disabled.
- WebView debugging is disabled; Safe Browsing is enabled.
- Only the configured web and identity origins remain inside the WebView.
- External HTTPS links require confirmation and open in the system browser.
- HTTP and custom URI schemes are rejected.
- No JavaScript-to-native bridge, download handler, or native secret storage is exposed.

IILP names are resolved by the INFILINK web/gateway resolver, not by native DNS code in this shell.

## Build prerequisites

JDK 17, Gradle 8.9, Android SDK Platform 35, Android Build Tools, and Android Gradle Plugin 8.7.3.

This is source scaffolding, not a release APK. Build, lint, physical Android 9 tests, Keycloak sign-in tests, and security review remain release gates.
