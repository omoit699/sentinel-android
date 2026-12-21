package app.sentinel.security

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * In-app updater. Downloads only HTTPS release URLs from the configured
 * Sentinel API host or the official Sentinel GitHub release path, verifies
 * size, SHA-256, package identity and signer before opening Android's
 * user-confirmed package installer.
 */
object UpdateChecker {

    private const val MAX_APK_BYTES = 100L * 1024L * 1024L
    private const val GITHUB_RELEASE_PREFIX =
        "/omoit699/sentinel-android/releases/download/"

    data class Release(
        val version: String,
        val versionCode: Int,
        val sha256: String,
        val downloadUrl: String,
        val releaseNotes: String,
        val sizeBytes: Long,
        val minSdk: Int,
    )

    suspend fun latest(ctx: Context): Release? = withContext(Dispatchers.IO) {
        runCatching {
            val url = URL("${SentinelStore.apiBase(ctx).trimEnd('/')}/api/v1/sentinel/releases/android/latest")
            val conn = url.openConnection() as HttpURLConnection
            try {
                conn.connectTimeout = 10000
                conn.readTimeout = 15000
                conn.instanceFollowRedirects = false
                if (conn.responseCode != 200) return@runCatching null
                val j = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
                Release(
                    version = j.optString("version"),
                    versionCode = j.optInt("versionCode"),
                    sha256 = j.optString("sha256").lowercase(),
                    downloadUrl = j.optString("downloadUrl"),
                    releaseNotes = j.optString("releaseNotes"),
                    sizeBytes = j.optLong("sizeBytes", 0L),
                    minSdk = j.optInt("minSdk", 26),
                )
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }

    fun updateAvailable(ctx: Context, r: Release): Boolean =
        r.versionCode > currentVersionCode(ctx) && r.minSdk <= Build.VERSION.SDK_INT

    private fun currentVersionCode(ctx: Context): Long = runCatching {
        val info = ctx.packageManager.getPackageInfo(ctx.packageName, 0)
        if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
    }.getOrDefault(0L)

    /** Download + verify. Returns null on any validation or transport failure. */
    suspend fun downloadVerified(ctx: Context, r: Release): File? = withContext(Dispatchers.IO) {
        runCatching {
            if (r.sha256.matches(Regex("[a-f0-9]{64}")).not()) return@runCatching null
            if (r.minSdk > Build.VERSION.SDK_INT) return@runCatching null
            if (r.sizeBytes < 0L || r.sizeBytes > MAX_APK_BYTES) return@runCatching null
            val target = resolveDownloadUrl(ctx, r.downloadUrl) ?: return@runCatching null
            val conn = target.openConnection() as HttpURLConnection
            try {
                conn.connectTimeout = 15000
                conn.readTimeout = 30000
                conn.instanceFollowRedirects = true
                if (conn.responseCode != 200) return@runCatching null
                // Reject unexpected redirect destinations even though the
                // downloaded APK is independently hash- and signer-verified.
                if (!isAllowedDownloadUrl(ctx, conn.url)) return@runCatching null
                val contentLength = conn.contentLengthLong
                if (contentLength > MAX_APK_BYTES) return@runCatching null
                if (r.sizeBytes > 0L && contentLength > 0L && contentLength != r.sizeBytes) {
                    return@runCatching null
                }

                val tmp = File(ctx.cacheDir, "sentinel-update.apk")
                var total = 0L
                try {
                    FileOutputStream(tmp).use { out ->
                        conn.inputStream.use { input ->
                            val buffer = ByteArray(16 * 1024)
                            while (true) {
                                val count = input.read(buffer)
                                if (count < 0) break
                                total += count
                                if (total > MAX_APK_BYTES ||
                                    (r.sizeBytes > 0L && total > r.sizeBytes)) {
                                    throw IllegalStateException("APK exceeds declared size limit")
                                }
                                out.write(buffer, 0, count)
                            }
                        }
                    }
                    if (r.sizeBytes > 0L && total != r.sizeBytes) {
                        tmp.delete()
                        return@runCatching null
                    }
                    if (sha256(tmp) != r.sha256) {
                        tmp.delete()
                        return@runCatching null
                    }
                    if (!signingCertMatches(ctx, tmp)) {
                        tmp.delete()
                        return@runCatching null
                    }
                    tmp
                } catch (e: Exception) {
                    tmp.delete()
                    throw e
                }
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }

    private fun resolveDownloadUrl(ctx: Context, raw: String): URL? = runCatching {
        if (raw.isBlank()) return null
        val base = URL(SentinelStore.apiBase(ctx))
        val candidate = if (raw.startsWith("https://", ignoreCase = true) || raw.startsWith("http://", ignoreCase = true)) {
            URL(raw)
        } else if (raw.startsWith("/")) {
            URL(base, raw)
        } else {
            return null
        }
        candidate.takeIf { isAllowedDownloadUrl(ctx, it) }
    }.getOrNull()

    private fun isAllowedDownloadUrl(ctx: Context, url: URL): Boolean {
        if (!url.protocol.equals("https", ignoreCase = true)) return false
        val baseHost = runCatching { URL(SentinelStore.apiBase(ctx)).host.lowercase() }.getOrNull()
            ?: return false
        if (url.host.equals(baseHost, ignoreCase = true)) return true
        return url.host.equals("github.com", ignoreCase = true) &&
            url.path.startsWith(GITHUB_RELEASE_PREFIX)
    }

    private fun sha256(f: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { s ->
            val buf = ByteArray(8192)
            while (true) {
                val n = s.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    /** Verify package identity and compare the candidate APK signer to the installed app. */
    private fun signingCertMatches(ctx: Context, apk: File): Boolean = runCatching {
        val pm = ctx.packageManager
        if (Build.VERSION.SDK_INT >= 28) {
            val flags = PackageManager.GET_SIGNING_CERTIFICATES
            val installedInfo = pm.getPackageInfo(ctx.packageName, flags)
            val candidateInfo = pm.getPackageArchiveInfo(apk.absolutePath, flags) ?: return false
            if (candidateInfo.packageName != ctx.packageName) return false
            val installed = installedInfo.signingInfo?.apkContentsSigners ?: return false
            val candidate = candidateInfo.signingInfo?.apkContentsSigners ?: return false
            val installedHashes = installed.map { sha256Bytes(it.toByteArray()) }.toSet()
            val candidateHashes = candidate.map { sha256Bytes(it.toByteArray()) }.toSet()
            if (installedHashes != candidateHashes) return false
            val pinned = BuildConfig.SENTINEL_CERT_SHA256.trim().lowercase()
            pinned.isEmpty() || installedHashes.contains(pinned)
        } else {
            @Suppress("DEPRECATION")
            val installedInfo = pm.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNATURES)
            @Suppress("DEPRECATION")
            val candidateInfo = pm.getPackageArchiveInfo(apk.absolutePath, PackageManager.GET_SIGNATURES)
                ?: return false
            if (candidateInfo.packageName != ctx.packageName) return false
            @Suppress("DEPRECATION")
            val installed = installedInfo.signatures ?: return false
            @Suppress("DEPRECATION")
            val candidate = candidateInfo.signatures ?: return false
            installed.map { sha256Bytes(it.toByteArray()) }.toSet() ==
                candidate.map { sha256Bytes(it.toByteArray()) }.toSet()
        }
    }.getOrDefault(false)

    private fun sha256Bytes(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /**
     * Open the system installer only after the user has granted this app
     * permission to request package installs. Returns false when Settings
     * was opened and the user must return and retry.
     */
    fun promptInstall(ctx: Context, apk: File): Boolean {
        if (Build.VERSION.SDK_INT >= 26 && !ctx.packageManager.canRequestPackageInstalls()) {
            val settings = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${ctx.packageName}")
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            ctx.startActivity(settings)
            return false
        }
        val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", apk)
        val intent = Intent(Intent.ACTION_INSTALL_PACKAGE).apply {
            data = uri
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            putExtra(Intent.EXTRA_RETURN_RESULT, true)
        }
        ctx.startActivity(intent)
        return true
    }
}
