package com.zeroauthy.tv

import android.graphics.Bitmap
import android.os.Bundle
import android.os.SystemClock
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.unit.dp
import androidx.tv.material3.*
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.Future

class MainActivity : ComponentActivity() {
    private val executor = Executors.newSingleThreadExecutor()
    private var job: Future<*>? = null
    private var generation = 0
    private var message by mutableStateOf("Sign in with your phone or computer.")
    private var code by mutableStateOf("")
    private var uri by mutableStateOf("")
    private var qr by mutableStateOf<Bitmap?>(null)
    private var tokens by mutableStateOf<JSONObject?>(null)
    private var busy by mutableStateOf(false)
    private val client by lazy { OAuthClient(BuildConfig.ISSUER, BuildConfig.CLIENT_ID) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Column(Modifier.fillMaxSize().background(Color(0xFF101820)).padding(40.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    Text("zeroauthy TV")
                    Text(message)
                    if (code.isNotEmpty()) { Text(code); Text(uri) }
                    qr?.let { Image(it.asImageBitmap(), "Scan to open the activation page", Modifier.size(220.dp)) }
                    Row(horizontalArrangement = Arrangement.spacedBy(20.dp)) {
                        if (tokens == null) Button(onClick = { signIn() }, enabled = !busy) { Text("Sign in") }
                        else Button(onClick = { refresh() }, enabled = !busy && !tokens!!.optString("refresh_token").isBlank()) { Text("Refresh tokens") }
                        Button(onClick = { logout() }) { Text(if (busy) "Cancel / local logout" else "Local logout") }
                    }
                }
            }
        }
    }
    private fun work(action: (Int) -> Unit) {
        busy = true
        val run = ++generation
        job = executor.submit {
            try { action(run) }
            catch (_: InterruptedException) { Thread.currentThread().interrupt() }
            catch (_: Exception) { update(run) {
                tokens = null; code = ""; uri = ""; qr = null
                message = "Request failed. Check your configuration and connection, then sign in again."
            } }
            finally { update(run) { busy = false } }
        }
    }
    private fun update(run: Int, action: () -> Unit) = runOnUiThread { if (run == generation) action() }
    private fun signIn() = work { run ->
        val device = client.start(BuildConfig.AUDIENCE)
        val started = SystemClock.elapsedRealtime()
        val image = qrCode(device.getString("verification_uri_complete"))
        val userCode = device.getString("user_code")
        val verificationUri = device.getString("verification_uri")
        update(run) {
            code = userCode
            uri = verificationUri
            qr = image
            message = "Open the address or scan the QR code. Confirm the code on your phone."
        }
        val poller = DevicePoller(SystemClock::elapsedRealtime, Thread::sleep) { client.poll(device.getString("device_code")) }
        when (val result = poller.poll(device.optLong("interval", 5), device.getLong("expires_in"), started)) {
            is PollResult.Success -> {
                val received = JSONObject(result.body)
                val name = displayName(received.getString("id_token"))
                update(run) { tokens = received; code = ""; uri = ""; qr = null; message = "Signed in as $name" }
            }
            is PollResult.Error -> update(run) {
                code = ""; uri = ""; qr = null
                message = when (result.code) {
                    "access_denied" -> "Sign-in was declined. You can start again."
                    "expired_token" -> "The code expired. Start again for a new code."
                    else -> "Sign-in failed. Start again."
                }
            }
        }
    }
    private fun refresh() {
        val previous = tokens ?: return
        work { run ->
            val received = client.refresh(previous.getString("refresh_token"))
            // Rotation: replace the old token whenever a new one is returned.
            if (!received.has("refresh_token")) received.put("refresh_token", previous.getString("refresh_token"))
            if (!received.has("id_token")) received.put("id_token", previous.getString("id_token"))
            val name = displayName(received.getString("id_token"))
            update(run) { tokens = received; message = "Tokens refreshed for $name" }
        }
    }
    private fun logout() {
        generation++
        job?.cancel(true)
        tokens = null; code = ""; uri = ""; qr = null; busy = false
        message = "Signed out locally. The browser session is unchanged."
    }
    override fun onDestroy() { logout(); executor.shutdownNow(); super.onDestroy() }
}

private fun qrCode(value: String): Bitmap {
    val matrix = QRCodeWriter().encode(value, BarcodeFormat.QR_CODE, 400, 400)
    val pixels = IntArray(400 * 400) { i -> if (matrix[i % 400, i / 400]) android.graphics.Color.BLACK else android.graphics.Color.WHITE }
    return Bitmap.createBitmap(pixels, 400, 400, Bitmap.Config.ARGB_8888)
}
