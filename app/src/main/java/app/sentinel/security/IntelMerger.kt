package app.sentinel.security

import org.json.JSONArray
import org.json.JSONObject

/** Pure delta-merge for verified AdShield intel bundles — no Android
 *  dependencies so it is unit-testable on the JVM.
 *
 *  Semantics (backend Wave-139 contract):
 *   - `entries[]` upsert by lowercase domain (category/expiresAt kept).
 *   - `removed[]` tombstones delete matching domains (revocations,
 *     disabled or expired indicators).
 *   - entries whose expiresAt already passed are dropped.
 *   - version = max(previous, delta) — monotonic ?since= cursor.
 *  Returns the merged bundle JSON, or null on any parse failure
 *  (caller keeps the previous last-known-good bundle). */
object IntelMerger {

    fun merge(previousJson: String?, deltaJson: String, now: java.time.Instant = java.time.Instant.now()): String? = runCatching {
        val delta = JSONObject(deltaJson)
        val prev = runCatching { JSONObject(previousJson ?: "{}") }.getOrDefault(JSONObject())
        val merged = LinkedHashMap<String, JSONObject>()
        prev.optJSONArray("entries")?.let { a ->
            for (i in 0 until a.length()) {
                val e = a.getJSONObject(i)
                merged[e.optString("domain").lowercase()] = e
            }
        }
        delta.optJSONArray("entries")?.let { a ->
            for (i in 0 until a.length()) {
                val e = a.getJSONObject(i)
                merged[e.optString("domain").lowercase()] = e
            }
        }
        delta.optJSONArray("removed")?.let { a ->
            for (i in 0 until a.length()) merged.remove(a.optString(i).lowercase())
        }
        val out = JSONArray()
        merged.values.forEach { e ->
            val exp = e.optString("expiresAt")
            val expired = exp.isNotEmpty() && runCatching {
                java.time.Instant.parse(exp).isBefore(now)
            }.getOrDefault(false)
            if (!expired) out.put(e)
        }
        JSONObject()
            .put("version", maxOf(prev.optLong("version", 0), delta.optLong("version", 0)))
            .put("generatedAt", delta.optString("generatedAt"))
            .put("entries", out)
            .toString()
    }.getOrNull()
}
