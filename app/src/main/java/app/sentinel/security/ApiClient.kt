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

    /** Path B — first-run pairing: 6-digit code + owner email. */
    fun enroll(ctx: Context, email: String, pairingCode: String): JSONObject =
        post(ctx, "/api/v1/sentinel/auth/session", JSONObject()
            .put("email", email.trim().lowercase())
            .put("pairingCode", pairingCode.trim()), auth = false)

    /** 60s heartbeat — same payload shape as the desktop daemon. */
    fun heartbeat(ctx: Context, payload: JSONObject): JSONObject =
        post(ctx, "/api/v1/sentinel/devices/heartbeat", payload)

    /** Local blocklist seed for the VPN DNS filter. */
    fun blocklist(ctx: Context): JSONObject =
        post(ctx, "/api/v1/sentinel/blocklist/status", JSONObject(), auth = true)
}
