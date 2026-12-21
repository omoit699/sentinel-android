package app.sentinel.security

import android.content.Context
import org.json.JSONObject
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

/** Minimal Sentinel API client — shared contract per docs/ARCHITECTURE.md. */
object ApiClient {

    private fun post(ctx: Context, path: String, body: JSONObject, auth: Boolean = true): JSONObject {
        val base = SentinelStore.apiBase(ctx).trimEnd('/')
        val url = URL("$base$path")
        require(url.protocol.equals("https", ignoreCase = true)) {
            "Sentinel API must use HTTPS"
        }
        val conn = url.openConnection() as HttpURLConnection
        try {
            conn.requestMethod = "POST"
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("X-App-ID", "studio")
            if (auth) {
                SentinelStore.sessionJson(ctx)?.let { session ->
                    runCatching { JSONObject(session).optString("token") }
                        .getOrNull()
                        ?.takeIf { it.isNotBlank() }
                        ?.let { conn.setRequestProperty("Authorization", "Bearer $it") }
                }
            }
            conn.connectTimeout = 10000
            conn.readTimeout = 15000
            conn.doOutput = true
            OutputStreamWriter(conn.outputStream, StandardCharsets.UTF_8).use {
                it.write(body.toString())
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { reader ->
                val result = StringBuilder()
                val buffer = CharArray(8192)
                while (true) {
                    val count = reader.read(buffer)
                    if (count < 0) break
                    if (result.length + count > MAX_RESPONSE_CHARS) {
                        throw IllegalStateException("Sentinel API response exceeds size limit")
                    }
                    result.append(buffer, 0, count)
                }
                result.toString()
            }.orEmpty()
            return JSONObject(if (text.isBlank()) "{}" else text).put("__http", code)
        } finally {
            conn.disconnect()
        }
    }

    /** Path B — first-run pairing: 6-digit code + owner email. */
    fun enroll(ctx: Context, email: String, pairingCode: String): JSONObject =
        post(ctx, "/api/v1/sentinel/auth/session", JSONObject()
            .put("email", email.trim().lowercase())
            .put("pairingCode", pairingCode.trim()), auth = false)

    /** 60s heartbeat — same payload shape as the desktop daemon. */
    fun heartbeat(ctx: Context, payload: JSONObject): JSONObject =
        post(ctx, "/api/v1/sentinel/devices/heartbeat", payload)

    private const val MAX_RESPONSE_CHARS = 1_048_576
}
