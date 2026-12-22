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
3. In the app: enter the 6-digit pairing code → Pair this device
   (the code is bound to your BIASHIKA account server-side; no email
   needed on-device).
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

---

## Current state (Wave-112)

- **v0.1.0 signed APK is released** on GitHub Releases and distributed through BIASHIKA `/sentinel/install` (the install page fetches `/api/v1/sentinel/releases/android/latest` and links `/releases/android/download`, which 302s to the GitHub asset — no backend disk dependency).
- **Enrollment (Wave-139 corrected)**: 6-digit pairing code minted on the BIASHIKA install page (`POST /devices/pair`) → `POST /devices/pair-complete` (code IS the credential; returns `agentToken` once + `sosLockCode`) → `POST /auth/session` Path A exchanges `deviceId`+`agentToken` for the `sentinel_session` JWT + provisioned `intelPubKey`. All three are stored in `EncryptedSharedPreferences` (`agentToken` under its own key).
- **Heartbeat**: 60s foreground `dataSync` service (single coroutine — duplicate-loop guarded) + 15-min WorkManager floor; body carries `deviceId`+`agentToken` per the backend contract; `vpnActive` reports the actual `SentinelVpnService` state (written by the service, never inferred); offline spool cap-50 with drain-on-reconnect; `nextLocalBridgeToken` rotation persisted.
- **VPN/DNS**: `SentinelVpnService` is DNS-ONLY interception — a /32 route claims a single fake resolver (`10.8.0.1`), so only IPv4/UDP port-53 packets enter tun; all other traffic bypasses the VPN untouched. (The previous `0.0.0.0/0` route blackholed non-DNS traffic and was removed.) NXDOMAIN for blocklist hits (bundled `assets/blocklist.txt` + `/devices/intel` domain indicators, works offline); upstream via `protect()`ed socket. Honest limits: IPv4 UDP/53 only — TCP DNS, IPv6 DNS and DoH/Private-DNS bypass this layer and are NOT claimed.
- **Updater**: `UpdateChecker` compares `versionCode`, verifies SHA-256 + signing-cert pin (`BuildConfig.SENTINEL_CERT_SHA256`), hands off to the system installer — never silent.
- **Signing**: release keystore is operator-held (never committed); CI secrets `SENTINEL_KEYSTORE_B64`, `SENTINEL_KEYSTORE_PASSWORD`, `SENTINEL_KEY_ALIAS`, `SENTINEL_KEY_PASSWORD`. See `docs/RELEASE.md`.

## Contract drift notes

`docs/ARCHITECTURE.md` remains accurate; deltas since Phase A: `/devices/pair` is now self-service (ownerEmail forced server-side, 5/hr), and releases may be remote-backed via `downloadUrl` (see backend README).

> **Documentation is part of the change.** Any wave that adds, removes, or changes behavior must update README.md and relevant docs/ in the same commit — a PR that changes behavior without updating docs is incomplete.

## AdShield (Wave-113)

DNS-layer ad/tracker filtering: `AdShieldStore`/`AdShieldEngine`/`AdShieldSync` enforce the signed `/adshield/intel` bundle + per-owner policy offline; verdict order allowlist → blocklist → intel; stats are aggregate counters only. Full contract + desktop/iOS capability notes: `docs/ADSHIELD.md`. Honest limit: HTTPS in-content ads are not DNS-blockable.

### Wave-139 signed-intel trust contract

- **Ed25519 only.** `canonSigEd25519` over the canonical `domain|category` LF-joined sorted payload is the sole accepted signature, verified against `intelPubKey` provisioned by `/auth/session`. The legacy HMAC paths were removed — the symmetric verify secret is never provisioned to devices, so they could never verify anyway (and accepting them would be a downgrade path).
- **Missing/invalid signature ⇒ reject.** The last-known-good bundle keeps enforcing; unsigned bundles (backend `SENTINEL_INTEL_SIGNING_KEY` unset) are rejected rather than silently trusted. Ops must set `SENTINEL_INTEL_SIGNING_KEY` + `SENTINEL_INTEL_PUBLIC_KEY` for intel updates to flow.
- **Delta merge, never replace.** `?since=<version>` responses merge into the stored set via `IntelMerger` (entries upsert, `removed[]` tombstones delete, `expiresAt` honoured). Revoked/expired indicators are removed explicitly (backend Wave-139 contract).
- **Tests**: `app/src/test/` JVM unit tests cover merge semantics, tombstones, expiry, Ed25519 accept/reject/tamper and verdict precedence (`./gradlew testDebugUnitTest`).
