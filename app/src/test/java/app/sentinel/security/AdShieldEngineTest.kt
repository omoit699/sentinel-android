package app.sentinel.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AdShieldEngineTest {

    private val policy = AdShieldEngine.Loaded(
        enabled = true,
        allow = setOf("trusted.example"),
        customBlock = setOf("ads.example"),
        intel = mapOf("malware.example" to "malware"),
        paused = false,
    )

    @Test
    fun blocksExactCustomDomain() {
        assertEquals("custom", AdShieldEngine.verdict("ads.example", policy))
    }

    @Test
    fun blocksSubdomainsOfCustomDomain() {
        assertEquals("custom", AdShieldEngine.verdict("cdn.ads.example", policy))
    }

    @Test
    fun doesNotMatchUnrelatedSuffix() {
        assertNull(AdShieldEngine.verdict("notads.example", policy))
    }

    @Test
    fun allowlistOverridesParentBlockRule() {
        val withAllow = policy.copy(allow = setOf("safe.ads.example"))
        assertEquals("allow", AdShieldEngine.verdict("img.safe.ads.example", withAllow))
    }

    @Test
    fun matchesThreatIntelParentDomain() {
        assertEquals("malware", AdShieldEngine.verdict("host.malware.example", policy))
    }

    @Test
    fun respectsDisabledThreatCategories() {
        val withCategoryDisabled = policy.copy(disabledCategories = setOf("malware"))
        assertNull(AdShieldEngine.verdict("host.malware.example", withCategoryDisabled))
    }

    @Test
    fun rejectsMalformedDomain() {
        assertNull(AdShieldEngine.verdict("bad..example", policy))
        assertNull(AdShieldEngine.verdict("-bad.example", policy))
        assertNull(AdShieldEngine.verdict("bad.example/path", policy))
    }

    @Test
    fun verifiesBackendEd25519CanonicalSignature() {
        val pair = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val canonical = "ads.example|adware\nmalware.example|malware"
        val signer = java.security.Signature.getInstance("Ed25519")
        signer.initSign(pair.private)
        signer.update(canonical.toByteArray(Charsets.UTF_8))
        val signature = java.util.Base64.getEncoder().encodeToString(signer.sign())
        val publicKey = java.util.Base64.getEncoder().encodeToString(pair.public.encoded)
        val bundle = org.json.JSONObject()
            .put("entries", org.json.JSONArray()
                .put(org.json.JSONObject().put("domain", "malware.example").put("category", "malware"))
                .put(org.json.JSONObject().put("domain", "ads.example").put("category", "adware")))
            .put("canonSigEd25519", signature)

        assertEquals(true, AdShieldEngine.verifyCanonEd25519(bundle.toString(), publicKey))
    }

    @Test
    fun rejectsTamperedBackendEd25519CanonicalSignature() {
        val pair = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val signer = java.security.Signature.getInstance("Ed25519")
        signer.initSign(pair.private)
        signer.update("safe.example|adware".toByteArray(Charsets.UTF_8))
        val signature = java.util.Base64.getEncoder().encodeToString(signer.sign())
        val publicKey = java.util.Base64.getEncoder().encodeToString(pair.public.encoded)
        val tampered = org.json.JSONObject()
            .put("entries", org.json.JSONArray()
                .put(org.json.JSONObject().put("domain", "evil.example").put("category", "malware")))
            .put("canonSigEd25519", signature)

        assertEquals(false, AdShieldEngine.verifyCanonEd25519(tampered.toString(), publicKey))
    }
}
