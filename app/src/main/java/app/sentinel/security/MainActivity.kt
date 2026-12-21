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
 * POST /api/v1/sentinel/auth/session Path B — stores sentinel_session
 * in EncryptedSharedPreferences. No BIASHIKA storage, no WebView.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var status: TextView
    private lateinit var emailInput: EditText
    private lateinit var codeInput: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        status = findViewById(R.id.status)
        emailInput = findViewById(R.id.emailInput)
        codeInput = findViewById(R.id.codeInput)
        findViewById<Button>(R.id.enrollButton).setOnClickListener { enroll() }
        findViewById<Button>(R.id.vpnButton).setOnClickListener { startVpn() }
        findViewById<Button>(R.id.updateButton).setOnClickListener { checkUpdate() }
        refreshStatus()
        refreshAdShield()
    }

    override fun onResume() { super.onResume(); refreshStatus(); refreshAdShield() }

    private fun refreshStatus() {
        val enrolled = SentinelStore.sessionJson(this) != null
        val cm = getSystemService(android.content.Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
        val vpnActive = cm.allNetworks.any { network ->
            cm.getNetworkCapabilities(network)
                ?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true
        }
        status.text = if (enrolled) {
            "Enrolled — device ${SentinelStore.deviceId(this) ?: "?"}\n" +
                "Heartbeat service: ${if (SentinelHeartbeatService.isRunning) "running" else "not running"}\n" +
                "DNS guard: ${if (vpnActive) "VPN connected" else "not active"}"
        } else {
            "Not enrolled — enter the 6-digit pairing code from Sentinel Hub."
        }
    }

    private fun enroll() {
        val email = emailInput.text.toString()
        val code = codeInput.text.toString()
        if (email.isBlank() || !code.matches(Regex("\\d{6}"))) {
            status.text = "Enter your email and the 6-digit pairing code."
            return
        }
        status.text = "Exchanging pairing code…"
        CoroutineScope(Dispatchers.IO).launch {
            val resp = runCatching { ApiClient.enroll(this@MainActivity, email, code) }
                .getOrElse {
                    withContext(Dispatchers.Main) { status.text = "Network error — try again." }
                    return@launch
                }
            val token = resp.optString("token")
            withContext(Dispatchers.Main) {
                if (token.isNotEmpty()) {
                    SentinelStore.saveSession(
                        this@MainActivity,
                        JSONObject().put("token", token).put("deviceId", resp.optString("deviceId"))
                            .put("email", resp.optString("email"))
                            .put("intelPubKey", resp.optString("intelPubKey")).toString(),
                        resp.optString("deviceId"),
                        SentinelStore.apiBase(this@MainActivity)
                    )
                    SentinelHeartbeatService.start(this@MainActivity)
                    HeartbeatWorker.schedule(this@MainActivity)
                    status.text = "Enrolled! Heartbeat started — enable the VPN guard below."
                } else {
                    status.text = resp.optString("error", "Pairing failed — check the code.")
                }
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
            val opened = runCatching {
                UpdateChecker.promptInstall(this@MainActivity, apk)
            }.getOrElse {
                status.text = "Could not open Android's installer. Check install permissions and try again."
                return@launch
            }
            status.text = if (opened) {
                "Confirm the Sentinel update in Android's installer."
            } else {
                "Allow installs from Sentinel in Android settings, return here, and check for the update again."
            }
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
