package app.sentinel.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * BOOT_COMPLETED → restart the heartbeat foreground service.
 * VPN restarts ONLY when the user enabled always-on VPN in system
 * settings (we never self-start the tunnel without that consent).
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        if (SentinelStore.sessionJson(context) == null) return // not enrolled
        SentinelHeartbeatService.start(context)
        // VpnService.prepare() only reports whether the user granted VPN
        // consent; it does NOT indicate Android's always-on VPN setting.
        // Restart only when Settings explicitly names this package.
        val alwaysOn = runCatching {
            android.provider.Settings.Secure.getString(
                context.contentResolver,
                android.provider.Settings.Secure.ALWAYS_ON_VPN_APP
            ) == context.packageName
        }.getOrDefault(false)
        if (alwaysOn) {
            context.startService(Intent(context, SentinelVpnService::class.java))
        }
    }
}
