# Sentinel Android — Release & Distribution

## Keystore (ONE TIME — losing it breaks updates forever)

```bash
keytool -genkeypair -v -keystore sentinel-release.jks \
  -alias sentinel -keyalg RSA -keysize 4096 -validity 10000
```

**Backup warning**: Google Play and every installed device trusts ONLY
this key. Lose it and you can never ship an update to existing installs
— users must uninstall/reinstall. Store the `.jks` + passwords in the
company password manager AND an offline encrypted backup.

Get the cert fingerprint (pin this in `SENTINEL_ANDROID_CERT_SHA256`
and bake into `BuildConfig.SENTINEL_CERT_SHA256`):

```bash
keytool -list -v -keystore sentinel-release.jks -alias sentinel \
  | grep "SHA256:"
```

## CI secrets (GitHub repo → Settings → Secrets)

- `SENTINEL_KEYSTORE_B64` — `base64 -w0 sentinel-release.jks`
- `SENTINEL_KEYSTORE_PASSWORD`, `SENTINEL_KEY_PASSWORD`, `SENTINEL_KEY_ALIAS`
- `SENTINEL_ANDROID_CERT_SHA256` — colon-free or colon-separated SHA-256 certificate fingerprint of the already-published v0.1.0 APK. The release workflow refuses to build/publish an update unless the new APK signer matches this exact fingerprint. Never set this from a newly generated key.

`.github/workflows/release.yml` builds + signs + `apksigner verify` +
SHA-256 on `v*` tags. Never commit the keystore or passwords.

## Publish checklist

1. Bump `versionCode` (+1, never reuse) and `versionName` in
   `app/build.gradle.kts`.
2. Tag `vX.Y.Z` → CI produces signed APK + `sha256.txt`.
3. Copy APK into `SENTINEL_RELEASES_DIR` on the backend host (outside
   webroot).
4. `POST /api/v1/sentinel/releases/android/publish` (staff JWT or API
   key) with `{ version, versionCode, sha256, filePath, sizeBytes,
   minSdk, releaseNotes, certSha256 }` — cert must match
   `SENTINEL_ANDROID_CERT_SHA256` when pinned.
5. Verify `GET /releases/android/latest` returns the new version and
   `/releases/android/download` streams the APK.
6. Prior approved releases stay for rollback; mark old ones
   `rolled-back` via DB if needed.

## Download surface

`/sentinel/install` (stdio-front) fetches `/releases/android/latest`
pre-login and shows version/date/size/SHA-256/install steps. The app's
`UpdateChecker` does the same check in-app and hands off to the system
installer — user confirmation always required.
