package app.sentinel.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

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
        val alwaysOn = runCatching {
            VpnService.prepare(context) == null // already-consented always-on state
        }.getOrDefault(false)
        if (alwaysOn) {
            context.startService(Intent(context, SentinelVpnService::class.java))
        }
    }
}
