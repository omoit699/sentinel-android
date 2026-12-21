package app.sentinel.security

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.Job
import org.json.JSONObject
import java.io.File

/**
 * 60s heartbeat loop — same payload shape as the desktop daemon
 * (docs/ARCHITECTURE.md §3), os:'android'. Adopts nextLocalBridgeToken
 * rotation; offline events spool to spool.jsonl (cap 50) and drain on
 * reconnect. Android 14+: foregroundServiceType=dataSync + persistent
 * notification are mandatory.
 */
class SentinelHeartbeatService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var localBridgeToken: String? = null
    private var heartbeatJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        isRunning = true
        localBridgeToken = SentinelStore.localBridgeToken(this)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForegroundWithNotification()
        if (heartbeatJob?.isActive != true) {
            heartbeatJob = scope.launch { heartbeatLoop() }
        }
        return START_STICKY
    }

    private fun startForegroundWithNotification() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, "Sentinel Guard", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val n = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Sentinel Security Guard")
            .setContentText("Device monitoring active — DNS guard status shown in app")
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(1, n)
        }
    }

    private suspend fun heartbeatLoop() {
        var nextIntelSyncAt = 0L
        while (kotlinx.coroutines.currentCoroutineContext().isActive) {
            synchronized(SentinelStore.heartbeatLock) {
                runCatching { beat() }
                drainSpool()
            }
            val now = android.os.SystemClock.elapsedRealtime()
            if (now >= nextIntelSyncAt) {
                runCatching { AdShieldSync.sync(this@SentinelHeartbeatService) }
                nextIntelSyncAt = now + 15 * 60_000L
            }
            delay(60_000)
        }
    }

    private fun beat() {
        val deviceId = SentinelStore.deviceId(this) ?: return
        val payload = JSONObject()
            .put("deviceId", deviceId)
            .put("os", "android")
            .put("osVersion", Build.VERSION.RELEASE)
            .put("securityPatch", Build.VERSION.SECURITY_PATCH)
            .put("uptimeSec", android.os.SystemClock.elapsedRealtime() / 1000)
            .put("batteryPercent", batteryPercent())
            .put("charging", isCharging())
            .put("vpnActive", vpnActive())
            .put("timestamp", System.currentTimeMillis())
        localBridgeToken?.let { payload.put("localBridgeToken", it) }
        val resp = runCatching { ApiClient.heartbeat(this, payload) }.getOrElse {
            spool(payload.toString())
            return
        }
        if (resp.optInt("__http") == 200) {
            resp.optString("nextLocalBridgeToken").takeIf { it.isNotEmpty() }?.let {
                localBridgeToken = it
                SentinelStore.setLocalBridgeToken(this, it)
            }
        } else {
            spool(payload.toString())
        }
    }

    private fun batteryPercent(): Int? = runCatching {
        val bm = getSystemService(Context.BATTERY_SERVICE) as android.os.BatteryManager
        bm.getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CAPACITY)
    }.getOrNull()

    private fun isCharging(): Boolean {
        val i = registerReceiver(null, android.content.IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        return i?.getIntExtra(android.os.BatteryManager.EXTRA_STATUS, -1) in listOf(
            android.os.BatteryManager.BATTERY_STATUS_CHARGING,
            android.os.BatteryManager.BATTERY_STATUS_FULL
        )
    }

    private fun vpnActive(): Boolean = SentinelStore.isVpnActive(this)

    // Offline spool: app-private spool.jsonl, cap 50, drain oldest-first.
    private fun spool(line: String) {
        val f = File(filesDir, "spool.jsonl")
        f.appendText(line + "\n")
        val lines = f.readLines()
        if (lines.size > 50) f.writeText(lines.takeLast(50).joinToString("\n") + "\n")
    }

    private fun drainSpool() {
        val f = File(filesDir, "spool.jsonl")
        if (!f.exists() || f.length() == 0L) return
        val lines = f.readLines().filter { it.isNotBlank() }
        var idx = 0
        var token = SentinelStore.localBridgeToken(this) ?: localBridgeToken
        while (idx < lines.size) {
            val payload = try {
                JSONObject(lines[idx])
            } catch (_: Exception) {
                idx++
                continue
            }
            token?.let { payload.put("localBridgeToken", it) }
            val resp = runCatching {
                ApiClient.heartbeat(this, payload)
            }.getOrNull() ?: break
            if (resp.optInt("__http") != 200) break
            resp.optString("nextLocalBridgeToken").takeIf { it.isNotEmpty() }?.let {
                token = it
                localBridgeToken = it
                SentinelStore.setLocalBridgeToken(this, it)
            }
            idx++
        }
        if (idx > 0) {
            val rest = lines.drop(idx)
            if (rest.isEmpty()) f.delete() else f.writeText(rest.joinToString("\n") + "\n")
        }
    }

    override fun onDestroy() {
        isRunning = false
        heartbeatJob?.cancel()
        scope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
        super.onDestroy()
    }

    companion object {
        const val CHANNEL = "sentinel_guard"
        @Volatile var isRunning: Boolean = false
            private set
        fun start(ctx: Context) {
            val i = Intent(ctx, SentinelHeartbeatService::class.java)
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
        }
        fun stop(ctx: Context) = ctx.stopService(Intent(ctx, SentinelHeartbeatService::class.java))
    }
}
