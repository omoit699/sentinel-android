package app.sentinel.security

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Enrollment + status screen. Pairing-code exchange hits
 * POST /api/v1/sentinel/devices/pair-complete then /auth/session —
 * stores agentToken + sentinel_session in EncryptedSharedPreferences.
 * No BIASHIKA storage, no WebView.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var status: TextView
    private lateinit var codeInput: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        status = findViewById(R.id.status)
        codeInput = findViewById(R.id.codeInput)
        findViewById<Button>(R.id.enrollButton).setOnClickListener { enroll() }
        findViewById<Button>(R.id.vpnButton).setOnClickListener { startVpn() }
        findViewById<Button>(R.id.updateButton).setOnClickListener { checkUpdate() }
        refreshStatus()
        refreshAdShield()
    }

    override fun onResume() { super.onResume(); refreshStatus(); refreshAdShield() }

    private fun refreshStatus() {
        val enrolled = SentinelStore.sessionJson(this) != null && SentinelStore.agentToken(this) != null
        val vpn = if (SentinelStore.vpnActive(this)) "VPN DNS filter: active" else "VPN DNS filter: off"
        val ad = runCatching {
            val s = org.json.JSONObject(AdShieldStore.statsJson(this)).optInt("blocked", 0)
            "AdShield blocked=$s"
        }.getOrDefault("AdShield: no stats")
        status.text = if (enrolled) {
            "Paired — device ${SentinelStore.deviceId(this) ?: "?"}\n" +
                "Heartbeat: active · $vpn · $ad"
        } else {
            "Not paired — enter the 6-digit pairing code from Sentinel Hub."
        }
    }

    /** Two-step enrollment (backend contract):
     *  1) POST /devices/pair-complete — the 6-digit code mints the device
     *     agentToken (shown once) and marks the device 'protected'.
     *  2) POST /auth/session Path A — exchanges deviceId+agentToken for
     *     the sentinel_session JWT + provisioned intelPubKey used to
     *     verify Ed25519 intel bundles. */
    private fun enroll() {
        val code = codeInput.text.toString()
        if (!code.matches(Regex("\\d{6}"))) {
            status.text = "Enter the 6-digit pairing code from Sentinel Hub."
            return
        }
        status.text = "Pairing device…"
        CoroutineScope(Dispatchers.IO).launch {
            val paired = runCatching { ApiClient.pairComplete(this@MainActivity, code) }
                .getOrElse {
                    withContext(Dispatchers.Main) { status.text = "Network error — try again." }
                    return@launch
                }
            val deviceId = paired.optString("deviceId")
            val agentToken = paired.optString("agentToken")
            if (deviceId.isEmpty() || agentToken.isEmpty()) {
                withContext(Dispatchers.Main) {
                    status.text = paired.optString("error", "Pairing failed — check the code.")
                }
                return@launch
            }
            SentinelStore.setAgentToken(this@MainActivity, agentToken)
            // Step 2 — sentinel session JWT + intel public key (best-effort;
            // heartbeats work without it, intel verify requires it).
            val sess = runCatching { ApiClient.session(this@MainActivity, deviceId, agentToken) }.getOrNull()
            val sessionJson = JSONObject()
                .put("token", sess?.optString("token") ?: "")
                .put("deviceId", deviceId)
                .put("email", sess?.optString("email") ?: "")
                .put("intelPubKey", sess?.optString("intelPubKey") ?: "")
                .toString()
            withContext(Dispatchers.Main) {
                SentinelStore.saveSession(
                    this@MainActivity, sessionJson, deviceId,
                    SentinelStore.apiBase(this@MainActivity)
                )
                SentinelHeartbeatService.start(this@MainActivity)
                HeartbeatWorker.schedule(this@MainActivity)
                val sos = paired.optString("sosLockCode")
                status.text = "Device paired. Heartbeat started — enable the VPN DNS filter below." +
                    if (sos.isNotEmpty()) "\nSOS lock code (shown once): $sos" else ""
            }
        }
    }

    // AdShield section: policy mirrors + stats from AdShieldStore.
    private fun refreshAdShield() {
        val stats = runCatching { org.json.JSONObject(AdShieldStore.statsJson(this)) }.getOrDefault(org.json.JSONObject())
        val pol = runCatching { org.json.JSONObject(AdShieldStore.policyJson(this) ?: "{}") }.getOrDefault(org.json.JSONObject())
        val state = if (pol.length() == 0) "no policy synced" else
            "master=${pol.optBoolean("masterEnabled", true)} profile=${pol.optString("profile","balanced")}${if (pol.optString("pausedUntil").isNotEmpty()) " paused" else ""}"
        status.text = status.text.toString() + "\nAdShield: $state · blocked=${stats.optInt("blocked",0)}"
    }

    private fun checkUpdate() {
        status.text = "Checking for updates…"
        kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Main).launch {
            val r = UpdateChecker.latest(this@MainActivity)
            if (r == null) { status.text = "Update check failed — try again."; return@launch }
            if (!UpdateChecker.updateAvailable(this@MainActivity, r)) {
                status.text = "Up to date (v${r.version})."; return@launch
            }
            status.text = "v${r.version} available — downloading…"
            val apk = UpdateChecker.downloadVerified(this@MainActivity, r)
            if (apk == null) {
                status.text = "Update verification failed — keeping current install."; return@launch
            }
            UpdateChecker.promptInstall(this@MainActivity, apk)
            status.text = "Confirm the install in the system prompt."
        }
    }

    private fun startVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            startActivityForResult(intent, VPN_REQUEST)
        } else {
            startService(Intent(this, SentinelVpnService::class.java))
            status.text = "VPN guard starting…"
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST && resultCode == Activity.RESULT_OK) {
            startService(Intent(this, SentinelVpnService::class.java))
            status.text = "VPN guard active."
        }
    }

    companion object { private const val VPN_REQUEST = 0x5E11 }
}
