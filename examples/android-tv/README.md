# zeroauthy Android TV device-flow sample

A minimal Kotlin and Jetpack Compose for TV application: request a device
code, show its user code and activation address plus a QR code of
`verification_uri_complete`, wait for approval, display the ID token's name,
refresh tokens, and log out locally. TV Material buttons support D-pad focus.
No Leanback UI or Auth0 SDK is used. HTTP uses `HttpURLConnection`; JSON uses
Android's `org.json`. ZXing **core 3.5.3** generates the QR bitmap locally:
it is a small, established encoder with no camera or network permissions,
so the activation URL is never sent to a QR service.

## Configure zeroauthy

Merge this into your seed (see [device flow](../../docs/device-flow.md) and
[the example seed](../testing/seed.yaml)). Use a tenant host reachable from
both the TV and the phone/browser:

```yaml
tenants:
  - name: acme
    domains: [auth.example.com]
    clients:
      - client_id: living-room-tv
        name: Living Room TV
        app_type: native
        is_first_party: true
        token_endpoint_auth_method: none
        grant_types: ["urn:ietf:params:oauth:grant-type:device_code", refresh_token]
        refresh_token: {rotation_type: rotating, expiration_type: expiring}
    connections:
      - name: Username-Password-Authentication
        enabled_clients: [living-room-tv]
```

The client is public: there is no client secret. The request scopes are
`openid profile offline_access`. Leave `audience` empty to request no API;
if you set it, configure an API allowing offline access and the appropriate
client grant/scopes as described in the device-flow documentation.

## Build and run

Pinned versions: Gradle **8.9** (wrapper JAR and distribution SHA-256 checked
in), Android Gradle Plugin **8.7.3**, Kotlin/Compose compiler plugin
**2.0.21**, Compose UI/Foundation **1.7.6**, TV Material **1.0.0**, Activity
Compose **1.9.3**, ZXing core **3.5.3**, JUnit **4.13.2**. Versions are in
`gradle/libs.versions.toml`. Requires JDK **17**, Android platform **35**,
build-tools **35.0.1**; minimum device API **23**, target API **35**.

From this directory:

```sh
export JAVA_HOME=/usr/lib/jvm/java-17-openjdk
export ANDROID_HOME="$HOME/Android/Sdk"
export TMPDIR=/dev/shm/za46-w3
mkdir -p "$TMPDIR"
./gradlew test assembleDebug \
  -Pissuer=https://auth.example.com \
  -PclientId=living-room-tv \
  -Paudience=
"$ANDROID_HOME/platform-tools/adb" install -r app/build/outputs/apk/debug/app-debug.apk
"$ANDROID_HOME/platform-tools/adb" shell am start -n com.zeroauthy.tv/.MainActivity
```

Use an Android TV emulator (API 35) or an Android TV device with USB/network
ADB enabled. Select **Sign in** with the remote/D-pad, scan the QR on your
phone (or type the displayed address and code in a browser), confirm the
matching code, sign in, and return to the TV. Select **Refresh tokens** to
exercise refresh-token rotation, then **Local logout**. Denial and code
expiry clear the activation display and allow a new sign-in attempt.

For a local zeroauthy listening on port 8080, seed a `localhost` tenant and
forward the device port, then build with a matching issuer:

```sh
"$ANDROID_HOME/platform-tools/adb" reverse tcp:8080 tcp:8080
./gradlew test assembleDebug -Pissuer=http://localhost:8080 -PclientId=living-room-tv
```

zeroauthy advertises an **HTTPS** activation URL even when the device request
uses local HTTP. For this HTTP-only debug setup, open
`http://localhost:8080/activate` explicitly in a browser on the development
computer and type the displayed user code; do not scan the HTTPS QR code.
The phone's `localhost` is not your computer. To exercise the exact advertised
URL and QR flow, use a reachable HTTPS tenant (including a trusted TLS proxy
for local development), with the same host and port reachable by TV and phone. Only debug builds permit HTTP, and only for `localhost`,
`127.0.0.1` or the emulator host alias `10.0.2.2`. Release builds require
HTTPS. The issuer, client ID and audience become public `BuildConfig`
fields via Gradle properties; never put secrets in them.

## Polling and token handling

The plain Kotlin poller waits the returned `interval` before its first and
each subsequent request (5 seconds when missing). `authorization_pending`
continues; each `slow_down` adds **5 seconds** to every subsequent wait.
`expired_token`, `access_denied` and other errors stop immediately. A
monotonic clock enforces the local expiry deadline. Network timeouts stop
the attempt; use **Sign in** to retry rather than hammering the endpoint.
Cancellation interrupts the wait, and results from cancelled work are
ignored. JVM tests inject a fake clock, sleeper and token endpoint.

Tokens exist only in memory and disappear on local logout/activity teardown;
they are never logged, backed up or saved. A refresh response replaces the
previous refresh token when rotation returns a new one. Local logout does
not revoke a refresh token or end the browser session. A production app that
persists tokens needs device secure storage and a deliberate revocation
policy. The sample only decodes the name claim of the ID token received
directly from the configured token endpoint over TLS; it does not validate
JWTs for authorization and does not call a protected API.

There is deliberately **no CI workflow** for this sample (Plan 46 §5.3).
For every release, run the `./gradlew test assembleDebug` command above,
record the result, and exercise sign-in, refresh and local logout on a TV
emulator/device against the release server. The APK is a local build output
and is not committed.
