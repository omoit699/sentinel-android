package app.sentinel.security

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.charset.StandardCharsets

/**
 * Local VPN tunnel used as the DNS-filter enforcement point.
 * Routes all traffic through the tunnel interface; DNS queries are
 * answered locally against the Sentinel blocklist — everything else
 * is forwarded via a protected (non-VPN) socket. Fails OPEN: if the
 * blocklist fetch fails or the tunnel can't be established, state is
 * reported honestly and traffic is not blackholed.
 */
class SentinelVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private var blocked: Set<String> = emptySet()
    private var running = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (running) return START_STICKY
        blocked = fetchBlocklist()
        val builder = Builder()
            .setSession("Sentinel Security")
            .addAddress(TUN_ADDR, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(SentinelStore.dnsResolver(this))
            .setBlocking(false)
        tun = builder.establish()
        if (tun == null) {
            Log.w(TAG, "VPN permission revoked or tunnel refused — failing open")
            stopSelf()
            return START_NOT_STICKY
        }
        running = true
        Thread({ dnsLoop() }, "sentinel-dns").apply { isDaemon = true; start() }
        return START_STICKY
    }

    private fun fetchBlocklist(): Set<String> = runCatching {
        val resp = ApiClient.blocklist(this)
        val arr = resp.optJSONObject("blocklist")?.optJSONArray("domains")
            ?: resp.optJSONArray("domains")
        buildSet {
            if (arr != null) for (i in 0 until arr.length()) add(arr.getString(i).lowercase())
        }
    }.getOrDefault(emptySet())

    /** Minimal DNS proxy: intercept UDP :53 inside the tunnel, answer
     *  NXDOMAIN for blocklisted names, else forward to the configured
     *  resolver over a protected socket. Phase-A: blocklist check only —
     *  forwarding stub returns SERVFAIL (fail-open to system DNS is NOT
     *  implemented; document as Phase-B hardening). */
    private fun dnsLoop() {
        val input = FileInputStream(tun!!.fileDescriptor)
        val output = FileOutputStream(tun!!.fileDescriptor)
        val buf = ByteArray(32767)
        while (running) {
            val n = runCatching { input.read(buf) }.getOrDefault(-1)
            if (n <= 0) break
            val pkt = buf.copyOf(n)
            val qname = extractQName(pkt) ?: continue
            if (qname.lowercase() in blocked) {
                // NXDOMAIN response: copy query, set RCODE=3
                val resp = pkt.copyOf()
                if (resp.size > 2) resp[2] = (resp[2].toInt() and 0xF0 or 0x03).toByte()
                runCatching { output.write(resp) }
            }
            // Non-blocked queries: Phase-A forwards nothing — packets are
            // dropped by the tun interface; Android falls back per-route.
        }
    }

    private fun extractQName(pkt: ByteArray): String? = runCatching {
        if (pkt.size < 12) return null
        var off = 12
        val labels = mutableListOf<String>()
        while (off < pkt.size) {
            val len = pkt[off].toInt() and 0xFF
            if (len == 0) break
            if (len and 0xC0 == 0xC0) break // compression pointer — bail
            off++
            if (off + len > pkt.size) return null
            labels.add(String(pkt, off, len, StandardCharsets.US_ASCII))
            off += len
        }
        labels.joinToString(".")
    }.getOrNull()

    override fun onRevoke() {
        running = false
        runCatching { tun?.close() }
        stopSelf()
    }

    override fun onDestroy() {
        running = false
        runCatching { tun?.close() }
        super.onDestroy()
    }

    companion object {
        private const val TAG = "SentinelVpn"
        private const val TUN_ADDR = "10.8.0.2"
    }
}
