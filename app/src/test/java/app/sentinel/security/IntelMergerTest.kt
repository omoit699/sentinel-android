package app.sentinel.security

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.time.Instant

class IntelMergerTest {

    private fun bundle(version: Long, entries: List<Pair<String, String>>, removed: List<String> = emptyList()): String {
        val arr = org.json.JSONArray()
        entries.forEach { (d, c) -> arr.put(JSONObject().put("domain", d).put("category", c)) }
        val j = JSONObject().put("version", version).put("entries", arr)
        if (removed.isNotEmpty()) j.put("removed", org.json.JSONArray(removed))
        return j.toString()
    }

    private fun domains(json: String): Set<String> {
        val arr = JSONObject(json).getJSONArray("entries")
        return (0 until arr.length()).map { arr.getJSONObject(it).getString("domain").lowercase() }.toSet()
    }

    @Test fun `delta merges with previous verified set`() {
        val prev = bundle(100, listOf("a.com" to "ads", "b.com" to "tracker"))
        val delta = bundle(200, listOf("c.com" to "malware"))
        val merged = IntelMerger.merge(prev, delta)!!
        assertEquals(setOf("a.com", "b.com", "c.com"), domains(merged))
        assertEquals(200L, JSONObject(merged).getLong("version"))
    }

    @Test fun `delta upserts existing domain`() {
        val prev = bundle(100, listOf("a.com" to "ads"))
        val delta = bundle(200, listOf("A.COM" to "phishing"))
        val merged = JSONObject(IntelMerger.merge(prev, delta)!!)
        val arr = merged.getJSONArray("entries")
        assertEquals(1, arr.length())
        assertEquals("phishing", arr.getJSONObject(0).getString("category"))
    }

    @Test fun `removed tombstones delete indicators`() {
        val prev = bundle(100, listOf("a.com" to "ads", "b.com" to "tracker", "c.com" to "malware"))
        val delta = bundle(200, emptyList(), removed = listOf("b.com"))
        val merged = IntelMerger.merge(prev, delta)!!
        assertEquals(setOf("a.com", "c.com"), domains(merged))
    }

    @Test fun `expired entries are dropped`() {
        val prev = """{"version":1,"entries":[{"domain":"old.com","category":"ads","expiresAt":"2000-01-01T00:00:00Z"},{"domain":"new.com","category":"ads","expiresAt":"2999-01-01T00:00:00Z"}]}"""
        val delta = bundle(2, emptyList())
        val merged = IntelMerger.merge(prev, delta)!!
        assertEquals(setOf("new.com"), domains(merged))
    }

    @Test fun `version never regresses`() {
        val prev = bundle(500, listOf("a.com" to "ads"))
        val delta = bundle(300, listOf("b.com" to "ads"))
        assertEquals(500L, JSONObject(IntelMerger.merge(prev, delta)!!).getLong("version"))
    }

    @Test fun `malformed delta returns null and keeps previous`() {
        assertNull(IntelMerger.merge("""{"version":1}""", "not json"))
    }

    @Test fun `empty previous works as full snapshot`() {
        val delta = bundle(10, listOf("a.com" to "ads"))
        assertEquals(setOf("a.com"), domains(IntelMerger.merge(null, delta)!!))
    }
}
