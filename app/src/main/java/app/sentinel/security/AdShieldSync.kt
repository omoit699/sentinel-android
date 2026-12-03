package app.sentinel.security

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** Syncs AdShield policy + signed intel bundle on heartbeat cadence.
 *  Keeps last-good bundle on any failure; verifies HMAC before applying. */
object AdShieldSync {

    suspend fun sync(ctx: Context): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            // 1) policy
            get(ctx, "/api/v1/sentinel/adshield/policy")?.let {
                it.optJSONObject("policy")?.let { p -> AdShieldStore.savePolicy(ctx, p.toString()) }
            }
            // 2) intel delta — since=<last bundle version>
            val since = runCatching {
                JSONObject(AdShieldStore.bundleJson(ctx) ?: "{}").optLong("version", 0)
            }.getOrDefault(0)
            val bundle = get(ctx, "/api/v1/sentinel/adshield/intel?since=$since") ?: return@runCatching false
            val secret = sessionToken(ctx) ?: return@runCatching false
            // Wave-138: prefer Ed25519 canon verify when the bundle carries
            // canonSigEd25519 and an intelPubKey was provisioned at session
            // time; fall back to the legacy bundle-HMAC during rollover.
            val session = runCatching { JSONObject(SentinelStore.sessionJson(ctx) ?: "{}") }.getOrNull()
            val intelPub = session?.optString("intelPubKey") ?: ""
            val canonOk = intelPub.isNotEmpty() && bundle.optString("canonSigEd25519").isNotEmpty() &&
                AdShieldEngine.verifyCanonEd25519(bundle.toString(), intelPub)
            if (!canonOk && !AdShieldEngine.verifySignature(bundle.toString(), secret)) return@runCatching false
            AdShieldStore.saveBundle(ctx, bundle.toString())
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
