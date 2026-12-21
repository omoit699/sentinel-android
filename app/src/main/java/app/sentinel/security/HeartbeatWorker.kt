package app.sentinel.security

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * WorkManager fallback heartbeat — 15min periodic floor (Android minimum)
 * keeps beats alive when the foreground service is killed by the OS.
 * The foreground service remains the primary 60s loop; this worker only
 * guarantees liveness, it does not replace it.
 */
class HeartbeatWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {

    override suspend fun doWork(): Result {
        // The foreground service owns the 60-second heartbeat while alive.
        // WorkManager is only a fallback after Android stops that service;
        // running both creates token-rotation and spool-order races.
        if (SentinelHeartbeatService.isRunning) return Result.success()
        val deviceId = SentinelStore.deviceId(applicationContext) ?: return Result.success()
        val payload = JSONObject()
            .put("deviceId", deviceId)
            .put("os", "android")
            .put("osVersion", android.os.Build.VERSION.RELEASE)
            .put("securityPatch", android.os.Build.VERSION.SECURITY_PATCH)
            .put("uptimeSec", android.os.SystemClock.elapsedRealtime() / 1000)
            .put("vpnActive", false)
            .put("timestamp", System.currentTimeMillis())
        SentinelStore.localBridgeToken(applicationContext)
            ?.let { payload.put("localBridgeToken", it) }
        val resp = runCatching {
            ApiClient.heartbeat(applicationContext, payload)
        }.getOrNull()
        if (resp == null || resp.optInt("__http") != 200) {
            spool(payload.toString())
            return Result.retry()
        }
        resp.optString("nextLocalBridgeToken").takeIf { it.isNotEmpty() }
            ?.let { SentinelStore.setLocalBridgeToken(applicationContext, it) }
        drainSpool()
        return Result.success()
    }

    private fun spool(line: String) {
        val f = File(applicationContext.filesDir, "spool.jsonl")
        f.appendText(line + "\n")
        val lines = f.readLines()
        if (lines.size > 50) f.writeText(lines.takeLast(50).joinToString("\n") + "\n")
    }

    private fun drainSpool() {
        val f = File(applicationContext.filesDir, "spool.jsonl")
        if (!f.exists() || f.length() == 0L) return
        val lines = f.readLines().filter { it.isNotBlank() }
        var idx = 0
        while (idx < lines.size) {
            val resp = runCatching {
                ApiClient.heartbeat(applicationContext, JSONObject(lines[idx]))
            }.getOrNull() ?: break
            if (resp.optInt("__http") != 200) break
            idx++
        }
        if (idx > 0) {
            val rest = lines.drop(idx)
            if (rest.isEmpty()) f.delete() else f.writeText(rest.joinToString("\n") + "\n")
        }
    }

    companion object {
        private const val WORK = "sentinel_heartbeat"
        fun schedule(ctx: Context) {
            val req = PeriodicWorkRequestBuilder<HeartbeatWorker>(15, TimeUnit.MINUTES)
                .build()
            WorkManager.getInstance(ctx)
                .enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.UPDATE, req)
        }
        fun cancel(ctx: Context) = WorkManager.getInstance(ctx).cancelUniqueWork(WORK)
    }
}
