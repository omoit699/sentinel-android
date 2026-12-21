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
            // Fetch a complete active snapshot. The backend's `since` mode
            // returns only changed entries and has no deletion tombstones; storing
            // that delta as a complete bundle would either erase old entries or
            // retain revoked/expired entries indefinitely.
            val bundle = get(ctx, "/api/v1/sentinel/adshield/intel?since=0") ?: return@runCatching false
            val session = runCatching { JSONObject(SentinelStore.sessionJson(ctx) ?: "{}") }.getOrNull()
            val intelPub = session?.optString("intelPubKey") ?: ""
            // The session JWT is NOT an HMAC signing key. Require the backend's
            // Ed25519 signature and fail closed if the public key/signature is
            // missing or invalid; do not accept an unverifiable intel bundle.
            if (intelPub.isBlank() || bundle.optString("canonSigEd25519").isBlank()) return@runCatching false
            if (!AdShieldEngine.verifyCanonEd25519(bundle.toString(), intelPub)) return@runCatching false
            AdShieldStore.saveBundle(ctx, bundle.toString())
            true
        }.getOrDefault(false)
    }

    private fun sessionToken(ctx: Context): String? = runCatching {
        JSONObject(SentinelStore.sessionJson(ctx) ?: "{}").optString("token").ifEmpty { null }
    }.getOrNull()

    private fun get(ctx: Context, path: String): JSONObject? = runCatching {
        val conn = URL("${SentinelStore.apiBase(ctx)}$path").openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = 10000
            conn.readTimeout = 15000
            conn.setRequestProperty("X-App-ID", "studio")
            sessionToken(ctx)?.let { conn.setRequestProperty("Authorization", "Bearer $it") }
            if (conn.responseCode != 200) return null
            JSONObject(conn.inputStream.bufferedReader().readText())
        } finally {
            conn.disconnect()
        }
    }.getOrNull()
}
