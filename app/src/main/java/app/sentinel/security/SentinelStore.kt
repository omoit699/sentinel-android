package app.sentinel.security

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * Sentinel-scoped credential store. Holds ONLY the sentinel_session
 * issued by POST /api/v1/sentinel/auth/session — never BIASHIKA tokens.
 */
object SentinelStore {
    private const val PREFS = "sentinel_secure"
    private const val KEY_SESSION = "sentinel_session"
    private const val KEY_DEVICE_ID = "device_id"
    private const val KEY_API_BASE = "api_base"
    private const val KEY_DNS_RESOLVER = "dns_resolver"
    private const val KEY_AGENT_TOKEN = "agent_token"      // agt_… (daemon re-login)
    private const val KEY_LOCAL_BRIDGE = "local_bridge_token"
    private const val KEY_VPN_ACTIVE = "vpn_active"

    // Shared process lock prevents the foreground service and WorkManager
    // fallback from racing heartbeat token rotation or the offline spool.
    val heartbeatLock = Any()

    private fun prefs(ctx: Context): SharedPreferences {
        val key = MasterKey.Builder(ctx)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        return EncryptedSharedPreferences.create(
            ctx, PREFS, key,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    fun saveSession(ctx: Context, sessionJson: String, deviceId: String, apiBase: String) {
        prefs(ctx).edit()
            .putString(KEY_SESSION, sessionJson)
            .putString(KEY_DEVICE_ID, deviceId)
            .putString(KEY_API_BASE, apiBase)
            .apply()
    }

    fun sessionJson(ctx: Context): String? = prefs(ctx).getString(KEY_SESSION, null)
    fun deviceId(ctx: Context): String? = prefs(ctx).getString(KEY_DEVICE_ID, null)
    fun apiBase(ctx: Context): String =
        prefs(ctx).getString(KEY_API_BASE, null) ?: "https://api.ebakasi.app"
    fun dnsResolver(ctx: Context): String =
        prefs(ctx).getString(KEY_DNS_RESOLVER, null) ?: "1.1.1.1"

    fun setDnsResolver(ctx: Context, resolver: String) {
        prefs(ctx).edit().putString(KEY_DNS_RESOLVER, resolver).apply()
    }

    fun agentToken(ctx: Context): String? = prefs(ctx).getString(KEY_AGENT_TOKEN, null)
    fun setAgentToken(ctx: Context, token: String?) {
        prefs(ctx).edit().putString(KEY_AGENT_TOKEN, token).apply()
    }

    fun localBridgeToken(ctx: Context): String? = prefs(ctx).getString(KEY_LOCAL_BRIDGE, null)
    fun setLocalBridgeToken(ctx: Context, token: String?) {
        prefs(ctx).edit().putString(KEY_LOCAL_BRIDGE, token).apply()
    }

    fun setVpnActive(ctx: Context, active: Boolean) {
        prefs(ctx).edit().putBoolean(KEY_VPN_ACTIVE, active).apply()
    }

    fun isVpnActive(ctx: Context): Boolean {
        if (!prefs(ctx).getBoolean(KEY_VPN_ACTIVE, false)) return false
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
        return cm.allNetworks.any { network ->
            cm.getNetworkCapabilities(network)
                ?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }

    fun clear(ctx: Context) {
        prefs(ctx).edit().clear().apply()
    }
}
