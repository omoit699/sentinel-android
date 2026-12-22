package app.sentinel.security

import org.json.JSONObject
import java.time.Instant
import java.util.Base64

/** Loads policy + last-verified intel bundle into lookup sets.
 *  DNS-layer only — HTTPS in-content ads are NOT blockable here.
 *
 *  Trust model (Wave-139): Ed25519 `canonSigEd25519` over the canonical
 *  'domain|category' LF-joined sorted payload is the ONLY accepted
 *  signature. The legacy HMAC paths are unverifiable on-device (the
 *  verify secret never leaves the backend/daemon provisioning channel),
 *  so they were removed rather than kept as a downgrade path. When the
 *  backend has no SENTINEL_INTEL_SIGNING_KEY, bundles arrive unsigned
 *  and are rejected — the last-known-good bundle keeps enforcing. */
object AdShieldEngine {

    data class Loaded(
        val enabled: Boolean,
        val allow: Set<String>,
        val customBlock: Set<String>,
        val intel: Map<String, String>, // domain -> category
        val paused: Boolean,
    )

    private var cached: Loaded? = null

    fun reload(ctx: android.content.Context): Loaded {
        val pol = runCatching { JSONObject(AdShieldStore.policyJson(ctx) ?: "{}") }.getOrDefault(JSONObject())
        val paused = runCatching {
            val pu = pol.optString("pausedUntil")
            pu.isNotEmpty() && Instant.parse(pu).isAfter(Instant.now())
        }.getOrDefault(false)
        val enabled = pol.optBoolean("masterEnabled", true) && !paused

        val allow = pol.optJSONArray("customAllowlist")?.let { a ->
            (0 until a.length()).map { a.getString(it).lowercase() }.toSet()
        } ?: emptySet()
        val customBlock = pol.optJSONArray("customBlocklist")?.let { a ->
            (0 until a.length()).map { a.getString(it).lowercase() }.toSet()
        } ?: emptySet()

        val intel = mutableMapOf<String, String>()
        val now = Instant.now()
        runCatching {
            val bundle = JSONObject(AdShieldStore.bundleJson(ctx) ?: "{}")
            val arr = bundle.optJSONArray("entries")
            if (arr != null) for (i in 0 until arr.length()) {
                val e = arr.getJSONObject(i)
                // Per-entry expiry (backend Wave-139 contract) — expired
                // indicators stop enforcing even before the next sync.
                val exp = e.optString("expiresAt")
                if (exp.isNotEmpty() && runCatching { Instant.parse(exp).isBefore(now) }.getOrDefault(false)) continue
                intel[e.getString("domain").lowercase()] = e.optString("category", "unknown")
            }
        }
        return Loaded(enabled, allow, customBlock, intel, paused).also { cached = it }
    }

    fun current(): Loaded? = cached

    /** Returns 'allow' | 'custom' | category | null (forward). */
    fun verdict(domain: String, l: Loaded): String? {
        val d = domain.lowercase()
        if (d in l.allow) return "allow"
        if (d in l.customBlock) return "custom"
        return l.intel[d] // category string or null
    }

    /** Canonical signed payload: 'domain|category' per entry, sorted,
     *  LF-joined — byte-identical to the backend's `canon` construction. */
    fun canonOf(bundleJson: String): String? = runCatching {
        val entries = JSONObject(bundleJson).optJSONArray("entries") ?: return null
        (0 until entries.length()).map { i ->
            val e = entries.getJSONObject(i)
            "${e.optString("domain")}|${e.optString("category")}"
        }.sorted().joinToString("\n")
    }.getOrNull()

    /** Verify canonSigEd25519 over the canonical payload. Public key is
     *  the X.509 DER bytes (base64) provisioned at enrollment via
     *  /auth/session `intelPubKey` — asymmetric, so a compromised device
     *  cannot forge intel for other devices. */
    fun verifyCanonEd25519(bundleJson: String, publicKeyB64: String): Boolean = runCatching {
        val sigB64 = JSONObject(bundleJson).optString("canonSigEd25519")
        if (sigB64.isEmpty() || publicKeyB64.isEmpty()) return false
        val canon = canonOf(bundleJson) ?: return false
        val keyBytes = Base64.getDecoder().decode(publicKeyB64)
        val pub = java.security.KeyFactory.getInstance("Ed25519")
            .generatePublic(java.security.spec.X509EncodedKeySpec(keyBytes))
        val verifier = java.security.Signature.getInstance("Ed25519")
        verifier.initVerify(pub)
        verifier.update(canon.toByteArray(Charsets.UTF_8))
        verifier.verify(Base64.getDecoder().decode(sigB64))
    }.getOrDefault(false)
}
