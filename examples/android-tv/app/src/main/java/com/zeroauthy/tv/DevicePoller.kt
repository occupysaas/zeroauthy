package com.zeroauthy.tv

sealed interface PollResult {
    data class Success(val body: String) : PollResult
    data class Error(val code: String) : PollResult
}

/** Blocking, Android-free RFC 8628 loop. All time values are monotonic milliseconds. */
class DevicePoller(
    private val clock: () -> Long,
    private val sleep: (Long) -> Unit,
    private val request: () -> PollResult,
) {
    fun poll(intervalSeconds: Long, expiresInSeconds: Long, startedAt: Long = clock()): PollResult {
        // Reject malformed/unbounded server durations before multiplying into milliseconds.
        require(intervalSeconds in 0..86400 && expiresInSeconds in 1..86400)
        var interval = (if (intervalSeconds > 0) intervalSeconds else 5) * 1000
        val deadline = startedAt + expiresInSeconds * 1000
        while (true) {
            if (Thread.currentThread().isInterrupted) throw InterruptedException()
            val due = clock() + interval
            if (due >= deadline) return PollResult.Error("expired_token")
            // A sleeper may wake early: do not issue a request until the interval elapsed.
            while (true) {
                val remaining = due - clock()
                if (remaining <= 0) break
                sleep(remaining)
            }
            if (clock() >= deadline) return PollResult.Error("expired_token")
            if (Thread.currentThread().isInterrupted) throw InterruptedException()
            when (val reply = request()) {
                is PollResult.Success -> return reply
                is PollResult.Error -> when (reply.code) {
                    "authorization_pending" -> Unit
                    "slow_down" -> interval += 5000
                    else -> return reply
                }
            }
        }
    }
}
