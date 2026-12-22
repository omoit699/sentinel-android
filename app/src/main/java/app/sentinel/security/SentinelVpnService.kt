package app.sentinel.security

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.charset.StandardCharsets

/**
 * DNS-filter enforcement point — DNS-ONLY interception, no default
 * route. The tunnel claims a single fake resolver address (DNS_ADDR)
 * via a /32 route, so ONLY IPv4/UDP DNS packets enter the tun fd;
 * every other packet stays on the underlying network untouched.
 * (The previous 0.0.0.0/0 route blackholed all non-DNS traffic —
 * removed until a real packet-forwarding engine exists.)
 * Blocklisted/AdShielded names get a synthesized NXDOMAIN; everything
 * else is forwarded to the configured upstream resolver through a
 * protect()ed socket. Honest limits: IPv4 UDP/53 only — TCP DNS, IPv6
 * DNS and DoH/Private-DNS bypass this layer and are NOT claimed.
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
            .addRoute(DNS_ADDR, 32)          // only DNS-destined packets enter tun
            .addDnsServer(DNS_ADDR)
            .allowFamily(android.system.OsConstants.AF_INET)
            .setBlocking(false)
        tun = builder.establish()
        if (tun == null) {
            Log.w(TAG, "VPN permission revoked or tunnel refused — DNS filter not active")
            stopSelf()
            return START_NOT_STICKY
        }
        running = true
        SentinelStore.setVpnActive(this, true)
        Thread({ dnsLoop() }, "sentinel-dns").apply { isDaemon = true; start() }
        return START_STICKY
    }

    private fun fetchBlocklist(): Set<String> {
        // Bundled snapshot first — DNS filtering must work fully offline.
        val local = runCatching {
            assets.open("blocklist.txt").bufferedReader().useLines { lines ->
                lines.filter { it.isNotBlank() && !it.startsWith("#") }
                    .map { it.trim().lowercase() }.toSet()
            }
        }.getOrDefault(emptySet())
        // Remote feed = /devices/intel domain indicators (the 24h
        // blocklist). /blocklist/status returns counters only — it was
        // never a domain source.
        val remote = runCatching {
            val resp = ApiClient.deviceIntel(this)
            val arr = resp.optJSONArray("indicators")
            buildSet {
                if (arr != null) for (i in 0 until arr.length()) {
                    val ind = arr.getJSONObject(i)
                    if (ind.optString("type") == "domain") add(ind.optString("value").lowercase())
                }
            }
        }.getOrDefault(emptySet())
        return local + remote // remote wins on conflict; union covers offline
    }

    /** DNS proxy over the tun interface: intercept IPv4/UDP dst-port-53
     *  packets bound for DNS_ADDR, NXDOMAIN blocklisted names locally,
     *  forward everything else to the configured resolver through a
     *  protect()ed socket so replies re-enter via tun write. Only DNS
     *  traffic reaches this loop — the /32 route guarantees it. */
    private fun dnsLoop() {
        val input = FileInputStream(tun!!.fileDescriptor)
        val output = FileOutputStream(tun!!.fileDescriptor)
        val buf = ByteArray(32767)
        val resolver = InetAddress.getByName(SentinelStore.dnsResolver(this))
        val upstream = java.net.DatagramSocket()
        protect(upstream) // bypass the VPN — replies re-enter via tun write
        upstream.soTimeout = 5000
        // AdShield: policy + last-good signed bundle — offline enforcement.
        val adShield = AdShieldEngine.reload(this)
        while (running) {
            val n = runCatching { input.read(buf) }.getOrDefault(-1)
            if (n <= 0) break
            val pkt = buf.copyOf(n)
            val dns = extractDnsQuery(pkt) ?: continue // non-UDP/53 → drop (Phase-B)
            val q = dns.qname.lowercase()
            val verdict = if (adShield.enabled) AdShieldEngine.verdict(q, adShield) else null
            if (verdict == "allow") {
                val respPayload = forwardDns(upstream, resolver, dns.payload) ?: continue
                output.write(wrapResponse(pkt, dns, resolver, respPayload))
                continue
            }
            if (verdict != null || q in blocked) {
                output.write(nxdomain(pkt))
                if (verdict != null && verdict != "custom") AdShieldStore.bumpStats(this, verdict)
                continue
            }
            val respPayload = forwardDns(upstream, resolver, dns.payload) ?: continue
            output.write(wrapResponse(pkt, dns, resolver, respPayload))
        }
        runCatching { upstream.close() }
    }

    private data class DnsQuery(
        val qname: String, val payload: ByteArray,
        val srcIp: ByteArray, val srcPort: Int, val dstIp: ByteArray, val id: Int,
    )

    /** Parse a minimal IPv4/UDP packet; returns null unless it is a
     *  UDP datagram to port 53 with a parseable qname. */
    private fun extractDnsQuery(pkt: ByteArray): DnsQuery? {
        if (pkt.size < 42) return null
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || pkt.size < ihl + 8) return null
        if (pkt[9].toInt() and 0xFF != 17) return null // UDP only
        val srcIp = pkt.copyOfRange(12, 16)
        val dstIp = pkt.copyOfRange(16, 20)
        val udpOff = ihl
        val srcPort = ((pkt[udpOff].toInt() and 0xFF) shl 8) or (pkt[udpOff + 1].toInt() and 0xFF)
        val dstPort = ((pkt[udpOff + 2].toInt() and 0xFF) shl 8) or (pkt[udpOff + 3].toInt() and 0xFF)
        if (dstPort != 53) return null
        val udpLen = ((pkt[udpOff + 4].toInt() and 0xFF) shl 8) or (pkt[udpOff + 5].toInt() and 0xFF)
        val dnsStart = udpOff + 8
        val dnsEnd = minOf(pkt.size, dnsStart + maxOf(0, udpLen - 8))
        if (dnsEnd - dnsStart < 12) return null
        val payload = pkt.copyOfRange(dnsStart, dnsEnd)
        val qname = extractQName(payload) ?: return null
        val id = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
        return DnsQuery(qname, payload, srcIp, srcPort, dstIp, id)
    }

    private fun extractQName(dns: ByteArray): String? = runCatching {
        if (dns.size < 12) return null
        var off = 12
        val labels = mutableListOf<String>()
        while (off < dns.size) {
            val len = dns[off].toInt() and 0xFF
            if (len == 0) break
            if (len and 0xC0 == 0xC0) break
            off++
            if (off + len > dns.size) return null
            labels.add(String(dns, off, len, StandardCharsets.US_ASCII))
            off += len
        }
        labels.joinToString(".")
    }.getOrNull()

    private fun forwardDns(sock: java.net.DatagramSocket, resolver: java.net.InetAddress, payload: ByteArray): ByteArray? =
        runCatching {
            sock.send(java.net.DatagramPacket(payload, payload.size, resolver, 53))
            val buf = ByteArray(4096)
            val p = java.net.DatagramPacket(buf, buf.size)
            sock.receive(p)
            buf.copyOf(p.length)
        }.getOrNull()

    /** Re-wrap a resolver DNS response into an IPv4/UDP packet addressed
     *  back to the original tun client (src↔dst swapped, checksums set). */
    private fun wrapResponse(query: ByteArray, q: DnsQuery, resolver: java.net.InetAddress, dns: ByteArray): ByteArray {
        val udpLen = 8 + dns.size
        val ipLen = 20 + udpLen
        val out = ByteArray(ipLen)
        out[0] = 0x45
        out[2] = (ipLen shr 8).toByte(); out[3] = ipLen.toByte()
        out[8] = 64 // TTL
        out[9] = 17  // UDP
        q.dstIp.copyInto(out, 12)  // src = resolver-side dst (the queried server)
        q.srcIp.copyInto(out, 16)  // dst = original client
        val u = 20
        out[u] = (53 shr 8).toByte(); out[u + 1] = 53.toByte()
        out[u + 2] = (q.srcPort shr 8).toByte(); out[u + 3] = q.srcPort.toByte()
        out[u + 4] = (udpLen shr 8).toByte(); out[u + 5] = udpLen.toByte()
        // UDP checksum = 0 (valid for IPv4)
        dns.copyInto(out, u + 8)
        // IPv4 header checksum
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((out[i].toInt() and 0xFF) shl 8) or (out[i + 1].toInt() and 0xFF)
        }
        while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        val cksum = sum.inv() and 0xFFFF
        out[10] = (cksum shr 8).toByte(); out[11] = cksum.toByte()
        return out
    }

    /** Synthesized NXDOMAIN: echo the query DNS payload with RCODE=3. */
    private fun nxdomain(pkt: ByteArray): ByteArray {
        val q = extractDnsQuery(pkt) ?: return pkt
        val dns = q.payload.copyOf()
        dns[2] = (dns[2].toInt() and 0xF0 or 0x03).toByte()
        return wrapResponse(pkt, q, InetAddress.getByName("0.0.0.0"), dns)
    }

    override fun onRevoke() {
        running = false
        SentinelStore.setVpnActive(this, false)
        runCatching { tun?.close() }
        stopSelf()
    }

    override fun onDestroy() {
        running = false
        SentinelStore.setVpnActive(this, false)
        runCatching { tun?.close() }
        super.onDestroy()
    }

    companion object {
        private const val TAG = "SentinelVpn"
        private const val TUN_ADDR = "10.8.0.2"
        private const val DNS_ADDR = "10.8.0.1"
    }
}
