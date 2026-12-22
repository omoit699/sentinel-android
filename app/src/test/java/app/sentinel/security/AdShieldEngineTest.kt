package app.sentinel.security

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

class AdShieldEngineTest {

    private fun entriesJson(entries: List<Pair<String, String>>): JSONArray {
        val a = JSONArray()
        entries.forEach { (d, c) -> a.put(JSONObject().put("domain", d).put("category", c)) }
        return a
    }

    private fun canon(entries: List<Pair<String, String>>): String =
        entries.map { "${it.first}|${it.second}" }.sorted().joinToString("\n")

    private fun signedBundle(entries: List<Pair<String, String>>): Pair<String, String> {
        val kg = KeyPairGenerator.getInstance("Ed25519")
        val kp = kg.generateKeyPair()
        val canonStr = canon(entries)
        val sig = Signature.getInstance("Ed25519")
        sig.initSign(kp.private)
        sig.update(canonStr.toByteArray(Charsets.UTF_8))
        val bundle = JSONObject()
            .put("version", 1)
            .put("entries", entriesJson(entries))
            .put("canonSigEd25519", Base64.getEncoder().encodeToString(sig.sign()))
        return bundle.toString() to Base64.getEncoder().encodeToString(kp.public.encoded)
    }

    @Test fun `valid Ed25519 bundle verifies`() {
        val (bundle, pub) = signedBundle(listOf("a.com" to "ads", "b.com" to "tracker"))
        assertTrue(AdShieldEngine.verifyCanonEd25519(bundle, pub))
    }

    @Test fun `tampered entry is rejected`() {
        val (bundle, pub) = signedBundle(listOf("a.com" to "ads"))
        val j = JSONObject(bundle)
        j.getJSONArray("entries").getJSONObject(0).put("category", "phishing")
        assertFalse(AdShieldEngine.verifyCanonEd25519(j.toString(), pub))
    }

    @Test fun `signature from different key is rejected`() {
        val (bundle, _) = signedBundle(listOf("a.com" to "ads"))
        val other = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        assertFalse(AdShieldEngine.verifyCanonEd25519(bundle, Base64.getEncoder().encodeToString(other.public.encoded)))
    }

    @Test fun `missing signature or key rejects`() {
        val (bundle, pub) = signedBundle(listOf("a.com" to "ads"))
        val noSig = JSONObject(bundle).apply { remove("canonSigEd25519") }
        assertFalse(AdShieldEngine.verifyCanonEd25519(noSig.toString(), pub))
        assertFalse(AdShieldEngine.verifyCanonEd25519(bundle, ""))
    }

    @Test fun `canonOf matches backend domain-pipe-category format`() {
        val j = JSONObject().put("entries", entriesJson(listOf("b.com" to "tracker", "a.com" to "ads")))
        assertEquals("a.com|ads\nb.com|tracker", AdShieldEngine.canonOf(j.toString()))
    }

    @Test fun `verdict precedence allow custom intel`() {
        val l = AdShieldEngine.Loaded(
            enabled = true,
            allow = setOf("ok.com"),
            customBlock = setOf("bad.com"),
            intel = mapOf("intel.com" to "malware"),
            paused = false,
        )
        assertEquals("allow", AdShieldEngine.verdict("ok.com", l))
        assertEquals("custom", AdShieldEngine.verdict("bad.com", l))
        assertEquals("malware", AdShieldEngine.verdict("intel.com", l))
        assertNull(AdShieldEngine.verdict("clean.com", l))
        assertEquals("malware", AdShieldEngine.verdict("INTEL.COM", l)) // case-insensitive
    }
}
