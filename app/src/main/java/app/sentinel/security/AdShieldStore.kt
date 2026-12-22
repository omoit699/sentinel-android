package app.sentinel.security

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.json.JSONObject

/** AdShield policy + last-good signed intel bundle (offline enforcement). */
object AdShieldStore {
    private const val PREFS = "adshield_secure"
    private const val KEY_POLICY = "policy"
    private const val KEY_BUNDLE = "intel_bundle"
    private const val KEY_STATS = "stats"

    private fun prefs(ctx: Context) = EncryptedSharedPreferences.create(
        ctx, PREFS,
        MasterKey.Builder(ctx).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    fun policyJson(ctx: Context): String? = prefs(ctx).getString(KEY_POLICY, null)
    fun bundleJson(ctx: Context): String? = prefs(ctx).getString(KEY_BUNDLE, null)
    fun statsJson(ctx: Context): String = prefs(ctx).getString(KEY_STATS, "{}") ?: "{}"

    fun savePolicy(ctx: Context, json: String) = prefs(ctx).edit().putString(KEY_POLICY, json).apply()
    fun saveBundle(ctx: Context, json: String) = prefs(ctx).edit().putString(KEY_BUNDLE, json).apply()

    /** Merge a verified DELTA bundle into the last-known-good full set.
     *  The backend's ?since= response contains only entries changed since
     *  the supplied version — replacing the stored bundle would silently
     *  drop every unchanged indicator. Merge semantics:
     *   - `entries[]` upsert by domain (domain|category|expiresAt kept).
     *   - `removed[]` (backend tombstones for revoked/expired indicators)
     *     deletes matching domains.
     *   - entries whose expiresAt already passed are dropped.
     *   - version = max(previous, delta) so the next ?since= stays monotonic.
     *  Caller MUST only invoke this after signature verification passes;
     *  on any parse failure the previous bundle is left untouched. */
    fun mergeVerifiedDelta(ctx: Context, deltaJson: String): Boolean =
        IntelMerger.merge(bundleJson(ctx), deltaJson)?.let { saveBundle(ctx, it); true } ?: false

    fun bumpStats(ctx: Context, category: String) {
        val j = runCatching { JSONObject(statsJson(ctx)) }.getOrDefault(JSONObject())
        val total = j.optInt("blocked", 0) + 1
        j.put("blocked", total)
        val by = j.optJSONObject("byCategory") ?: JSONObject().also { j.put("byCategory", it) }
        by.put(category, by.optInt(category, 0) + 1)
        prefs(ctx).edit().putString(KEY_STATS, j.toString()).apply()
    }
}
