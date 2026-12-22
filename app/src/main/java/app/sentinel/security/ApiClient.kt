package app.sentinel.security

import android.content.Context
import org.json.JSONObject
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL

/** Minimal Sentinel API client — shared contract per docs/ARCHITECTURE.md. */
object ApiClient {

    private fun post(ctx: Context, path: String, body: JSONObject, auth: Boolean = true): JSONObject {
        val conn = URL("${SentinelStore.apiBase(ctx)}$path").openConnection() as HttpURLConnection
        conn.requestMethod = "POST"
        conn.setRequestProperty("Content-Type", "application/json")
        conn.setRequestProperty("X-App-ID", "studio")
        if (auth) SentinelStore.sessionJson(ctx)?.let { s ->
            runCatching { JSONObject(s).optString("token") }.getOrNull()?.takeIf { it.isNotEmpty() }
                ?.let { conn.setRequestProperty("Authorization", "Bearer $it") }
        }
        conn.doOutput = true
        conn.connectTimeout = 10000
        conn.readTimeout = 15000
        OutputStreamWriter(conn.outputStream).use { it.write(body.toString()) }
        val code = conn.responseCode
        val text = runCatching {
            (if (code in 200..299) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.readText().orEmpty()
        }.getOrDefault("")
        conn.disconnect()
        return JSONObject(if (text.isBlank()) "{}" else text).put("__http", code)
    }

    /** First-run pairing — POST /devices/pair-complete. The 6-digit code
     *  IS the credential; returns the device agentToken ONCE (only its
     *  hash is stored server-side) plus the one-time SOS lock code. */
    fun pairComplete(ctx: Context, pairingCode: String, osPlatform: String = "android"): JSONObject =
        post(ctx, "/api/v1/sentinel/devices/pair-complete", JSONObject()
            .put("pairingCode", pairingCode.trim())
            .put("osPlatform", osPlatform)
            .put("deviceName", android.os.Build.MODEL ?: "Android device")
            .put("osVersion", android.os.Build.VERSION.RELEASE ?: "")
            .put("hardware", JSONObject()
                .put("hardwareUuid", android.provider.Settings.Secure.getString(ctx.contentResolver, android.provider.Settings.Secure.ANDROID_ID) ?: "")
                .put("model", android.os.Build.MODEL ?: ""),
            ), auth = false)

    /** Sentinel-scoped session mint — POST /auth/session Path A. Requires
     *  the paired deviceId + agentToken; returns the sentinel_session JWT
     *  and the provisioned intelPubKey (Ed25519 intel verification). */
    fun session(ctx: Context, deviceId: String, agentToken: String): JSONObject =
        post(ctx, "/api/v1/sentinel/auth/session", JSONObject()
            .put("deviceId", deviceId)
            .put("agentToken", agentToken), auth = false)

    /** 60s heartbeat — deviceId + agentToken in body (backend contract);
     *  Bearer sentinel_session JWT is also accepted for fleet-scoped calls. */
    fun heartbeat(ctx: Context, payload: JSONObject): JSONObject =
        post(ctx, "/api/v1/sentinel/devices/heartbeat", payload)

    /** Device intel feed — GET /devices/intel?deviceId=&agentToken=.
     *  Returns the 24h signed indicator set (ip/fingerprint/domain) the
     *  device is expected to enforce. Auth = per-device agent credentials. */
    fun deviceIntel(ctx: Context): JSONObject {
        val deviceId = SentinelStore.deviceId(ctx) ?: ""
        val agentToken = SentinelStore.agentToken(ctx) ?: ""
        val url = "${SentinelStore.apiBase(ctx)}/api/v1/sentinel/devices/intel" +
            "?deviceId=${java.net.URLEncoder.encode(deviceId, "UTF-8")}" +
            "&agentToken=${java.net.URLEncoder.encode(agentToken, "UTF-8")}"
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 10000; conn.readTimeout = 15000
        conn.setRequestProperty("X-App-ID", "studio")
        val code = conn.responseCode
        val text = runCatching {
            (if (code in 200..299) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.readText().orEmpty()
        }.getOrDefault("")
        conn.disconnect()
        return JSONObject(if (text.isBlank()) "{}" else text).put("__http", code)
    }
}
