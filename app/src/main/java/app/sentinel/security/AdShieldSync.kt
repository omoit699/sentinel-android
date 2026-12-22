package app.sentinel.security

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** Syncs AdShield policy + signed intel delta on heartbeat cadence.
 *  Trust contract (Wave-139):
 *   - Ed25519 `canonSigEd25519` is REQUIRED and must verify against the
 *     `intelPubKey` provisioned by /auth/session at enrollment.
 *   - If the signature is absent OR invalid the bundle is REJECTED and
 *     the last-known-good intel keeps enforcing — there is no HMAC
 *     downgrade path on Android (the symmetric verify secret is never
 *     provisioned to devices).
 *   - Verified deltas MERGE into the stored set (entries upsert,
 *     `removed[]` tombstones delete) — they never replace it. */
object AdShieldSync {

    suspend fun sync(ctx: Context): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            // 1) policy
            get(ctx, "/api/v1/sentinel/adshield/policy")?.let {
                it.optJSONObject("policy")?.let { p -> AdShieldStore.savePolicy(ctx, p.toString()) }
            }
            // 2) intel delta — since=<last merged bundle version>
            val since = runCatching {
                JSONObject(AdShieldStore.bundleJson(ctx) ?: "{}").optLong("version", 0)
            }.getOrDefault(0)
            val bundle = get(ctx, "/api/v1/sentinel/adshield/intel?since=$since")
                ?: return@runCatching false
            // Strict asymmetric verify — no downgrade.
            val session = runCatching { JSONObject(SentinelStore.sessionJson(ctx) ?: "{}") }.getOrNull()
            val intelPub = session?.optString("intelPubKey") ?: ""
            val hasSig = bundle.optString("canonSigEd25519").isNotEmpty()
            val ok = intelPub.isNotEmpty() && hasSig &&
                AdShieldEngine.verifyCanonEd25519(bundle.toString(), intelPub)
            if (!ok) return@runCatching false // keep last-known-good
            AdShieldStore.mergeVerifiedDelta(ctx, bundle.toString())
            true
        }.getOrDefault(false)
    }

    private fun sessionToken(ctx: Context): String? = runCatching {
        JSONObject(SentinelStore.sessionJson(ctx) ?: "{}").optString("token").ifEmpty { null }
    }.getOrNull()

    private fun get(ctx: Context, path: String): JSONObject? = runCatching {
        val conn = URL("${SentinelStore.apiBase(ctx)}$path").openConnection() as HttpURLConnection
        conn.connectTimeout = 10000; conn.readTimeout = 15000
        conn.setRequestProperty("X-App-ID", "studio")
        sessionToken(ctx)?.let { conn.setRequestProperty("Authorization", "Bearer $it") }
        if (conn.responseCode != 200) return null
        JSONObject(conn.inputStream.bufferedReader().readText())
    }.getOrNull()
}
