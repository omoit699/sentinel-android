package app.sentinel.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * BOOT_COMPLETED → restart the heartbeat foreground service.
 * The VPN tunnel restarts ONLY if it was active when the device went
 * down (persisted by SentinelVpnService itself) — VpnService.prepare()
 * returning null only proves consent was granted once, NOT that the
 * user wants the tunnel back after reboot.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        if (SentinelStore.sessionJson(context) == null) return // not paired
        SentinelHeartbeatService.start(context)
        if (SentinelStore.vpnActive(context)) {
            context.startService(Intent(context, SentinelVpnService::class.java))
        }
    }
}
