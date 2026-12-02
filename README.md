# sentinel-android

Native Android client for Sentinel Security — enrollment via 6-digit
pairing code, 60s foreground heartbeat, offline spool, and a local VPN
DNS blocklist guard. See `docs/ARCHITECTURE.md` for the shared contract
with `routes/sentinelShield.js` (also the iOS blueprint).

## Build

Requires JDK 17 + Android SDK (compileSdk 34). No Android SDK on the
build machine yet — first build:

```bash
# one-time: install cmdline-tools, then
sdkmanager "platforms;android-34" "build-tools;34.0.0"
./gradlew assembleDebug        # debug APK
./gradlew assembleRelease      # release APK (needs signing, below)
```

## Signing (release)

1. Generate a keystore (once, keep it safe — Play requires the SAME
   key for all updates):

   ```bash
   keytool -genkeypair -v -keystore sentinel-release.jks \
     -alias sentinel -keyalg RSA -keysize 4096 -validity 10000
   ```

2. Copy `app/keystore.properties.example` → `app/keystore.properties`
   and fill in real values (or export `SENTINEL_STORE_PASSWORD` /
   `SENTINEL_KEY_PASSWORD` env vars). The file is gitignored.
3. `./gradlew assembleRelease` → `app/build/outputs/apk/release/app-release.apk`
   (unsigned unless `signingConfig` wired — wire it in
   `app/build.gradle.kts` `buildTypes.release` when the keystore exists).

GitHub Actions: `.github/workflows/android.yml` builds the debug APK on
push; release signing is intentionally NOT wired until ops provides the
keystore as repo secrets (`SENTINEL_KEYSTORE_BASE64`,
`SENTINEL_STORE_PASSWORD`, `SENTINEL_KEY_PASSWORD`).

## Install / enroll (emulator)

1. `adb install app-debug.apk`
2. In Sentinel Hub (browser or installed PWA): Devices → generate a
   6-digit pairing code.
3. In the app: enter account email + code → Pair this device.
4. "Enable VPN guard" → grant VPN permission → filter active.

## Phase-B checklist (iOS + hardening)

- Apple Developer account; Network Extension entitlement
  (`packet-tunnel-provider`); NEPacketTunnelProvider target mapping the
  same contract.
- Play Integrity / SafetyNet attestation + backend verdict endpoint.
- DNS forwarding via `protect()`ed socket (replace Phase-A drop).
- Play Store listing + internal testing track (ops step).
- Real-device verification: DNS rebinding, always-on VPN boot path,
  heartbeat under Doze.
