# Sentinel Supervisor for Android

Sentinel Supervisor is the Android companion launcher for the INFILINK Sentinel monitoring console.

## Compatibility
- Android 9 (API 28) and newer.
- HTTPS server origin required.
- The app opens the authenticated web console at `/sentinel`; it does not embed credentials.

## Build
From this directory, with JDK 17, Android SDK platform 35 and Gradle 8.9 installed:

```sh
gradle --no-daemon assembleDebug
```

The debug APK is produced at `app/build/outputs/apk/debug/app-debug.apk`.

The repository workflow `.github/workflows/sentinel-android.yml` builds the debug APK and publishes it as the `sentinel.apk` workflow artifact. This is a debug-signed test build, not a production release.

## Server configuration
On first launch, enter the HTTPS origin of the deployed INFILINK web application, for example `https://your-infilink-host.example`. The app then opens `/sentinel`. Use the in-app SERVER control to change the origin.

The Sentinel web console requires an authenticated INFILINK session. Do not expose internal health endpoints publicly; configure the web server and service network so the server-side monitoring API can reach them securely.