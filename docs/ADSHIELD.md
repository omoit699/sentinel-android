# AdShield — cross-platform ad/tracker filtering architecture

Wave-113 contract. DNS-layer enforcement only — honest capability note:
HTTPS in-content ads served from content domains (e.g. YouTube video
ads, in-app ad SDKs tunneling through the app's own domain) are NOT
blockable at the DNS layer on any platform. Do not claim otherwise.

## Policy + intel contract (backend, `/api/v1/sentinel/adshield/*`)

- `SentinelAdPolicy` — per-owner: `masterEnabled`, `profile`
  (strict/balanced/relaxed), `categories` map (8 enums),
  `customBlocklist`/`customAllowlist`, `pausedUntil`.
- `SentinelAdIntel` — global curated set: `domain` (unique), `category`,
  `confidence`, `source` (feed provenance — multiple feeds merge via
  upsert), `falsePositiveCount`, `status` (active/review/disabled),
  `expiresAt` TTL (~30d).
- `GET /adshield/intel?since=` returns `{version, generatedAt, entries,
  signature}` — HMAC-SHA256 over the payload with `SENTINEL_JWT_SECRET`.
  Devices MUST verify the signature before applying a bundle and keep
  the last-good bundle on failure (offline enforcement).
- `POST /adshield/stats` accepts aggregated counters ONLY — URL-bearing
  fields are rejected (`PRIVACY_REJECTED`).
- Verdict order in the DNS filter: **custom allowlist → custom blocklist
  → intel category set** (allow always wins).

## Android (implemented this wave)

- `AdShieldStore` — policy + signed bundle + counters in
  EncryptedSharedPreferences.
- `AdShieldEngine` — in-memory sets; `verdict(domain)` returns
  allow/custom/category/null.
- `SentinelVpnService.dnsLoop` — checks verdict before threat-intel
  blocklist; NXDOMAIN on hit; bumps per-category stats.
- `AdShieldSync` — runs on heartbeat cadence; verifies HMAC, keeps
  last-good on failure.
- `MainActivity` — read-only status line (master/profile/blocked count);
  full editor UI is Phase-B.

## Desktop daemons (architecture — next wave)

- **Windows**: DNS filter inside the existing agent — intercept/resolve
  via the local bridge (`127.0.0.1:48910`) or a hosts-style map rebuilt
  from the signed bundle; reuse `AdShieldEngine` verdict order.
- **macOS**: Network Extension (`NEDNSProxyProvider` or content-filter
  provider) — same bundle contract; entitlement required.
- **Linux**: dnsmasq `address=/#/` sinkhole or nftables redirect to a
  local resolver fed by the bundle; systemd-resolved stub listener.

## iOS capability report (no code this wave)

- `NEDNSProxyProvider` — DNS-level blocking only; matches our contract,
  requires `com.apple.developer.networking.networkextension` +
  `dns-proxy` entitlement (same approval as packet-tunnel).
- `NEPacketTunnelProvider` — full tunnel; already scaffolded; heavier
  review, needed if we later forward non-DNS traffic.
- Content-filter (`NEFilterDataProvider`) — per-flow HTTP filtering;
  can see hostnames/SNI but still cannot decrypt HTTPS content; gives
  slightly more signal than DNS (e.g. first-party ad domains) but same
  HTTPS limitation.
- **Unmanaged iPhones**: DNS-proxy and packet-tunnel both work without
  supervision; content-filter NE providers also work unmanaged. MDM
  supervision only needed for system-wide VPN lockdown policies, not
  for basic filtering.
