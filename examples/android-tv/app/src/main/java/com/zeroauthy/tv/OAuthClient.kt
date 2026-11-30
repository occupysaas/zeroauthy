package com.zeroauthy.tv

import android.util.Base64
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder

/** No SDK, cookies, secret, token logging or persistent token storage. */
class OAuthClient(private val issuer: String, private val clientId: String) {
    init {
        val uri = URI(issuer)
        require(uri.scheme == "https" || (BuildConfig.DEBUG && uri.scheme == "http" && uri.host in listOf("localhost", "127.0.0.1", "10.0.2.2"))) { "Use an HTTPS issuer (debug permits loopback HTTP)." }
        require(uri.host != null && uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null)
    }
    fun post(path: String, fields: Map<String, String>): Pair<Int, String> {
        val connection = URL(issuer.trimEnd('/') + path).openConnection() as HttpURLConnection
        try {
            connection.requestMethod = "POST"
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 10000
            connection.readTimeout = 10000
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            val form = (fields + ("client_id" to clientId)).entries.joinToString("&") {
                URLEncoder.encode(it.key, "UTF-8") + "=" + URLEncoder.encode(it.value, "UTF-8")
            }.toByteArray(Charsets.UTF_8)
            connection.setFixedLengthStreamingMode(form.size)
            connection.outputStream.use { it.write(form) }
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val bytes = stream?.use { it.readBytesBounded() } ?: byteArrayOf()
            return status to String(bytes, Charsets.UTF_8)
        } finally { connection.disconnect() }
    }
    private fun java.io.InputStream.readBytesBounded(): ByteArray {
        val output = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        while (true) {
            val count = read(buffer)
            if (count < 0) break
            require(output.size() + count <= 1048576) { "Response too large" }
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }
    fun start(audience: String): JSONObject {
        val fields = mutableMapOf("scope" to "openid profile offline_access")
        if (audience.isNotBlank()) fields["audience"] = audience
        val (status, body) = post("/oauth/device/code", fields)
        check(status == 200) { "Device authorization request failed (HTTP $status)." }
        return JSONObject(body)
    }
    fun poll(code: String): PollResult {
        val (status, body) = post("/oauth/token", mapOf("grant_type" to "urn:ietf:params:oauth:grant-type:device_code", "device_code" to code))
        if (status == 200) return PollResult.Success(body)
        return PollResult.Error(JSONObject(body).optString("error", "http_error"))
    }
    fun refresh(token: String): JSONObject {
        val (status, body) = post("/oauth/token", mapOf("grant_type" to "refresh_token", "refresh_token" to token))
        check(status == 200) { "Refresh failed (HTTP $status). Sign in again." }
        return JSONObject(body)
    }
}

// Display only: this ID token came directly from our token endpoint over TLS.
// This decode is NOT signature validation and must never authorize an API call.
fun displayName(idToken: String): String {
    val payload = idToken.split('.').getOrNull(1) ?: return "Signed-in user"
    val claims = JSONObject(String(Base64.decode(payload, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING), Charsets.UTF_8))
    return claims.optString("name").ifBlank { claims.optString("nickname").ifBlank { "Signed-in user" } }
}
