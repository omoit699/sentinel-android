# Sentinel Mobile — Shared Contract (Phase A)

This document is the binding contract between the Sentinel mobile apps
(Android now, iOS in Phase B) and `routes/sentinelShield.js`. It mirrors
the desktop daemon's enrollment/heartbeat contract exactly so one backend
serves all platforms.

## 1. Device identity

- `deviceId` — server-issued `DEV-XXXXXXXX` (minted by the backend at
  pairing/installer time; the app stores it verbatim).
- Agent token — `agt_<base64url>` issued once by `POST /devices/pair-complete`
  or embedded by the installer route. Stored hashed server-side
  (`agentTokenHash`); the app keeps the plaintext only in
  `EncryptedSharedPreferences`.
- `sentinel_session` — the app's ONLY credential. JSON
  `{ token, deviceId, email }`. The JWT payload is
  `{ scope: 'sentinel', deviceId, ownerEmail }`, signed with
  `SENTINEL_JWT_SECRET`, 30-day expiry. It is NOT a BIASHIKA token and
  must never be sent to BIASHIKA endpoints.

## 2. Enrollment (first run)

```
POST {apiBase}/api/v1/sentinel/auth/session     (no auth header)
{ "email": "<owner email>", "pairingCode": "123456" }
→ 200 { "token": "<jwt>", "deviceId": "DEV-…", "email": "…" }
```

- The 6-digit pairing code is minted on the BIASHIKA browser surface
  (`POST /devices/pair`, staff/key-gated) or by an existing session.
- Codes are single-use, expire in 15 min, and are bound to an
  `unpaired` `ProtectedDevice` row.
- On success the app stores `sentinel_session` + `deviceId` in
  `EncryptedSharedPreferences` (`SentinelStore`) and starts
  `SentinelHeartbeatService`.
- Daemon re-login path (not used by the UI yet):
  `{ "deviceId", "agentToken" }` → same response shape.

All API calls send `X-App-ID: studio` (the Sentinel API lives in the
studio app context; `sentinel` is NOT a registered appId and 403s).

## 3. Heartbeat (every 60 s, foreground `dataSync` service)

```
POST {apiBase}/api/v1/sentinel/devices/heartbeat
Authorization: Bearer <sentinel_session.token>
{
  "deviceId": "DEV-…",
  "os": "android",                // OS_PLATFORMS already includes android|ios
  "osVersion": "14",
  "securityPatch": "2025-11-05",
  "uptimeSec": 12345,
  "batteryPercent": 87,
  "charging": false,
  "vpnActive": true,
  "timestamp": 1733…,
  "localBridgeToken": "<rotated token>"   // adopted from prior response
}
→ 200 { ..., "nextLocalBridgeToken": "<new>" }   // adopt + persist
```

Desktop `HBODY` parity fields: `deviceId`, `os`, `osVersion`,
`securityPatch` (≈ BIOS/OS build), `uptimeSec`, `batteryPercent`,
`charging`, `vpnActive` (≈ firewallActive analog), `timestamp`,
`localBridgeToken`.

## 4. Token rotation

`nextLocalBridgeToken` in a 200 response REPLACES the stored
`localBridgeToken` (same semantics as the desktop daemon's spool-adopt
logic). Rotation is per-device and server-driven; the app must persist
the newest value before the next beat.

## 5. Offline spool

- File: `filesDir/spool.jsonl` — one JSON heartbeat payload per line.
- Cap: 50 lines (drop oldest on overflow — same as desktop `tail -50`).
- Drain: on every loop iteration after a successful beat, replay
  oldest-first until a non-200 or empty file.
- Spool is app-private; never leaves the device except via heartbeat.

## 6. VPN / DNS guard (DNS-only scope)

`SentinelVpnService` (`android.net.VpnService`) establishes a local
tunnel (`10.8.0.2/32`) and routes only the configured IPv4 DNS resolver
address (/32) through the TUN interface. It deliberately does NOT install
a default route: the packet loop is not a general IP forwarder.

- IPv4 UDP/53 queries to the configured resolver are parsed.
- Blocklisted qnames → NXDOMAIN (RCODE=3) synthesized locally.
- Allowed/non-blocked UDP DNS queries are forwarded upstream through a
  `protect()`ed socket to avoid a VPN routing loop.
- Ordinary IP traffic is intentionally left outside the tunnel. TCP DNS,
  IPv6 DNS, DoH inspection and general IP forwarding are not implemented.
  Do not describe this as full-device VPN protection.
- The current resolver configuration must resolve to IPv4. An IPv6-only
  resolver is rejected rather than creating an unsafe tunnel.
- VPN permission denial, tunnel establishment failure or invalid resolver
  stops the filter and reports inactive state. Physical-device validation
  is still required for ordinary browsing, resolver failure, DoH, IPv6,
  network transitions and Android always-on behavior.
- Always-on VPN: `BootReceiver` restarts the DNS-only tunnel only when the
  user enabled Android always-on VPN; otherwise heartbeat restarts alone.

## 7. Posture collector (honest capability reporting)

Reported each beat: `osVersion`, `securityPatch`, `uptimeSec`,
`batteryPercent`, `charging`, `vpnActive`. Play Integrity / SafetyNet
attestation is Phase-B (requires Play Console + backend verdict
endpoint); device-admin state is reported via `vpnActive` only until
then. No capability is claimed that isn't measured.

## 8. Platform status

- **Android**: this repo — enrollment, heartbeat, spool, DNS-only UDP/53 filter with a resolver-scoped route. Debug build CI passed;
  physical-device DNS/network acceptance is still required.
- **iOS**: Phase B — blocked on Apple Developer account +
  `com.apple.developer.networking.networkextension` entitlement and
  `packet-tunnel-provider` extension target. Same contract; the iOS
  app maps `SentinelVpnService` → NEPacketTunnelProvider.
- **Backend**: `OS_PLATFORMS` already includes `android`/`ios`;
  `/devices/enroll` and heartbeat accept them unchanged. No new
  endpoints were added for mobile.
