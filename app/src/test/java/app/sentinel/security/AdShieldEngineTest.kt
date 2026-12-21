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
    fun rejectsMalformedDomain() {
        assertNull(AdShieldEngine.verdict("bad..example", policy))
        assertNull(AdShieldEngine.verdict("-bad.example", policy))
        assertNull(AdShieldEngine.verdict("bad.example/path", policy))
    }
}
