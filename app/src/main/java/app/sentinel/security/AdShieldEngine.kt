package app.sentinel.security

import android.content.Context
import org.json.JSONObject
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Loads policy + signed intel bundle into lookup sets.
 *  DNS-layer only — HTTPS in-content ads are NOT blockable here. */
object AdShieldEngine {

    data class Loaded(
        val enabled: Boolean,
        val allow: Set<String>,
        val customBlock: Set<String>,
        val intel: Map<String, String>, // domain -> category
        val paused: Boolean,
    )

    private var cached: Loaded? = null

    fun reload(ctx: Context): Loaded {
        val pol = runCatching { JSONObject(AdShieldStore.policyJson(ctx) ?: "{}") }.getOrDefault(JSONObject())
        val paused = runCatching {
            val pu = pol.optString("pausedUntil")
            pu.isNotEmpty() && java.time.Instant.parse(pu).isAfter(java.time.Instant.now())
        }.getOrDefault(false)
        val enabled = pol.optBoolean("masterEnabled", true) && !paused

        val allow = pol.optJSONArray("customAllowlist")?.let { a ->
            (0 until a.length()).map { a.getString(it).lowercase() }.toSet()
        } ?: emptySet()
        val customBlock = pol.optJSONArray("customBlocklist")?.let { a ->
            (0 until a.length()).map { a.getString(it).lowercase() }.toSet()
        } ?: emptySet()

        val intel = mutableMapOf<String, String>()
        runCatching {
            val bundle = JSONObject(AdShieldStore.bundleJson(ctx) ?: "{}")
            val arr = bundle.optJSONArray("entries")
            if (arr != null) for (i in 0 until arr.length()) {
                val e = arr.getJSONObject(i)
                intel[e.getString("domain").lowercase()] = e.optString("category", "unknown")
            }
        }
        return Loaded(enabled, allow, customBlock, intel, paused).also { cached = it }
    }

    fun current(): Loaded? = cached

    /** Returns 'allow' | 'custom' | category | null (forward). */
    /**
     * Match a queried host against an exact domain or one of its parent
     * domains. A dot boundary is required so unrelated suffixes cannot
     * match. Allow rules take precedence over block rules.
     */
    fun verdict(domain: String, l: Loaded): String? {
        val d = domain.trim().lowercase().trimEnd('.')
        if (!isValidDomain(d)) return null
        if (matchesDomainRule(d, l.allow)) return "allow"
        if (matchesDomainRule(d, l.customBlock)) return "custom"
        return l.intel.entries
            .filter { (rule, _) -> domainMatches(d, rule) }
            .maxByOrNull { (rule, _) -> rule.length }
            ?.value
    }

    private fun matchesDomainRule(domain: String, rules: Set<String>): Boolean =
        rules.any { domainMatches(domain, it) }

    private fun domainMatches(domain: String, rule: String): Boolean {
        val normalized = rule.trim().lowercase().trimEnd('.')
        return normalized.isNotEmpty() &&
            (domain == normalized || domain.endsWith(".$normalized"))
    }

    private fun isValidDomain(domain: String): Boolean {
        if (domain.isEmpty() || domain.length > 253) return false
        return domain.split('.').all { label ->
            label.isNotEmpty() && label.length <= 63 &&
                label.first().isLetterOrDigit() && label.last().isLetterOrDigit() &&
                label.all { it.isLetterOrDigit() || it == '-' }
        }
    }

    /** Wave-138: verify canonSigEd25519 over the canonical
     *  'domain|category' LF-joined sorted payload. Public key is the
     *  X.509 DER bytes (base64) provisioned at enrollment — asymmetric,
     *  so a compromised device cannot forge intel for other devices. */
    fun verifyCanonEd25519(bundleJson: String, publicKeyB64: String): Boolean = runCatching {
        val j = JSONObject(bundleJson)
        val sigB64 = j.optString("canonSigEd25519")
        if (sigB64.isEmpty()) return false
        val entries = j.optJSONArray("entries") ?: return false
        val lines = (0 until entries.length()).map { i ->
            val e = entries.getJSONObject(i)
            "${e.optString("domain")}|${e.optString("category")}"
        }.sorted()
        val canon = lines.joinToString("
")
        val keyBytes = android.util.Base64.decode(publicKeyB64, android.util.Base64.DEFAULT)
        val pub = java.security.KeyFactory.getInstance("Ed25519")
            .generatePublic(java.security.spec.X509EncodedKeySpec(keyBytes))
        val verifier = java.security.Signature.getInstance("Ed25519")
        verifier.initVerify(pub)
        verifier.update(canon.toByteArray(Charsets.UTF_8))
        verifier.verify(android.util.Base64.decode(sigB64, android.util.Base64.DEFAULT))
    }.getOrDefault(false)

    /** Verify bundle HMAC before trusting it (called by sync worker). */
    fun verifySignature(bundleJson: String, secret: String): Boolean = runCatching {
        val j = JSONObject(bundleJson)
        val sig = j.optString("signature")
        j.remove("signature")
        val payload = j.toString()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(), "HmacSHA256"))
        val expected = mac.doFinal(payload.toByteArray()).joinToString("") { "%02x".format(it) }
        MessageDigest.isEqual(expected.toByteArray(), sig.toByteArray())
    }.getOrDefault(false)
}
