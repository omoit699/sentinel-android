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
    fun verdict(domain: String, l: Loaded): String? {
        val d = domain.lowercase()
        if (d in l.allow) return "allow"
        if (d in l.customBlock) return "custom"
        return l.intel[d] // category string or null
    }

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
