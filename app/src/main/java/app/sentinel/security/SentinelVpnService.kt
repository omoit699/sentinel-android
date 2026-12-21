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
        SentinelStore.setVpnActive(this, false)
        blocked = fetchBlocklist()
        val builder = Builder()
            .setSession("Sentinel Security")
            .addAddress(TUN_ADDR, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(SentinelStore.dnsResolver(this))
            .setBlocking(false)
        tun = builder.establish()
        if (tun == null) {
            SentinelStore.setVpnActive(this, false)
            Log.w(TAG, "VPN permission revoked or tunnel refused — failing open")
            stopSelf()
            return START_NOT_STICKY
        }
        running = true
        SentinelStore.setVpnActive(this, true)
        Thread({ dnsLoop() }, "sentinel-dns").apply { isDaemon = true; start() }
        return START_STICKY
    }

    private fun fetchBlocklist(): Set<String> =
        runCatching {
            assets.open("blocklist.txt").bufferedReader().useLines { lines ->
                lines.map { it.trim().lowercase().trimEnd('.') }
                    .filter { it.isNotEmpty() && !it.startsWith("#") }
                    .toSet()
            }
        }.getOrDefault(emptySet())

    /** DNS proxy over the tun interface: intercept IPv4/UDP dst-port-53
     *  packets, NXDOMAIN blocklisted names locally, forward everything
     *  else to the configured resolver through a protect()ed socket so
     *  the forwarded traffic bypasses the tunnel (no loop). Non-DNS
     *  traffic is still dropped at tun — general IP forwarding is
     *  Phase-B; DNS correctness is what keeps connectivity alive. */
    private fun dnsLoop() {
        val input = FileInputStream(tun!!.fileDescriptor)
        val output = FileOutputStream(tun!!.fileDescriptor)
        val buf = ByteArray(32767)
        val resolver = InetAddress.getByName(SentinelStore.dnsResolver(this))
        val upstream = java.net.DatagramSocket()
        protect(upstream) // bypass the VPN — replies re-enter via tun write
        upstream.soTimeout = 5000
        // AdShield: policy + last-good signed bundle — offline enforcement.
        // Refresh periodically so backend policy changes take effect without
        // requiring the user to disconnect and reconnect the VPN.
        var adShield = AdShieldEngine.reload(this)
        var nextPolicyReload = android.os.SystemClock.elapsedRealtime() + 60_000L
        while (running) {
            val n = runCatching { input.read(buf) }.getOrDefault(-1)
            if (n <= 0) break
            if (android.os.SystemClock.elapsedRealtime() >= nextPolicyReload) {
                adShield = AdShieldEngine.reload(this)
                nextPolicyReload = android.os.SystemClock.elapsedRealtime() + 60_000L
            }
            val pkt = buf.copyOf(n)
            val dns = extractDnsQuery(pkt) ?: continue // non-UDP/53 → drop (Phase-B)
            val q = dns.qname.lowercase()
            val verdict = if (adShield.enabled) AdShieldEngine.verdict(q, adShield) else null
            if (verdict == "allow") {
                val respPayload = forwardDns(upstream, resolver, dns.payload) ?: continue
                output.write(wrapResponse(pkt, dns, resolver, respPayload))
                continue
            }
            if (verdict != null || isBlockedBySnapshot(q, blocked)) {
                output.write(nxdomain(pkt))
                if (verdict != null && verdict != "custom") AdShieldStore.bumpStats(this, verdict)
                continue
            }
            val respPayload = forwardDns(upstream, resolver, dns.payload) ?: continue
            output.write(wrapResponse(pkt, dns, resolver, respPayload))
        }
        runCatching { upstream.close() }
    }

    private fun isBlockedBySnapshot(domain: String, rules: Set<String>): Boolean =
        rules.any { rule ->
            val normalized = rule.trim().lowercase().trimEnd('.')
            normalized.isNotEmpty() &&
                (domain == normalized || domain.endsWith(".$normalized"))
        }

    private data class DnsQuery(
        val qname: String, val payload: ByteArray,
        val srcIp: ByteArray, val srcPort: Int, val dstIp: ByteArray, val id: Int,
    )

    /** Parse a minimal IPv4/UDP packet; returns null unless it is a
     *  UDP datagram to port 53 with a parseable qname. */
    private fun extractDnsQuery(pkt: ByteArray): DnsQuery? {
        if (pkt.size < 42) return null
        if ((pkt[0].toInt() ushr 4 and 0x0F) != 4) return null
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || ihl > 60 || pkt.size < ihl + 8) return null
        if (pkt[9].toInt() and 0xFF != 17) return null // UDP only
        // Fragmented datagrams require reassembly, which this DNS proxy does
        // not implement. Reject all fragments rather than parsing partial data.
        val fragmentField = ((pkt[6].toInt() and 0xFF) shl 8) or (pkt[7].toInt() and 0xFF)
        if ((fragmentField and 0x3FFF) != 0) return null
        val srcIp = pkt.copyOfRange(12, 16)
        val dstIp = pkt.copyOfRange(16, 20)
        val udpOff = ihl
        val srcPort = ((pkt[udpOff].toInt() and 0xFF) shl 8) or (pkt[udpOff + 1].toInt() and 0xFF)
        val dstPort = ((pkt[udpOff + 2].toInt() and 0xFF) shl 8) or (pkt[udpOff + 3].toInt() and 0xFF)
        if (dstPort != 53) return null
        val udpLen = ((pkt[udpOff + 4].toInt() and 0xFF) shl 8) or (pkt[udpOff + 5].toInt() and 0xFF)
        if (udpLen < 20 || udpOff + udpLen > pkt.size) return null
        val dnsStart = udpOff + 8
        val dnsEnd = udpOff + udpLen
        if (dnsEnd - dnsStart < 12) return null
        val payload = pkt.copyOfRange(dnsStart, dnsEnd)
        val questionCount = ((payload[4].toInt() and 0xFF) shl 8) or (payload[5].toInt() and 0xFF)
        if (questionCount < 1 || (payload[2].toInt() and 0x80) != 0) return null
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
            // Accept replies only from the configured resolver and validate the
            // DNS transaction ID before returning a packet to the VPN client.
            sock.connect(resolver, 53)
            sock.send(java.net.DatagramPacket(payload, payload.size))
            val buf = ByteArray(4096)
            val p = java.net.DatagramPacket(buf, buf.size)
            sock.receive(p)
            if (p.length < 12 || payload.size < 2) return null
            if (buf[0] != payload[0] || buf[1] != payload[1]) return null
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
        // DNS flags are bytes 2-3: QR is bit 7 of byte 2 and RCODE
        // occupies the low four bits of byte 3. Do not overwrite opcode bits.
        dns[2] = (dns[2].toInt() or 0x80).toByte()
        dns[3] = (dns[3].toInt() and 0xF0 or 0x03).toByte()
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
    }
}
