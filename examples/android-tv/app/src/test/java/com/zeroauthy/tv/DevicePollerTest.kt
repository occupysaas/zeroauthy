package com.zeroauthy.tv

import org.junit.Assert.*
import org.junit.Test

class DevicePollerTest {
    private fun runFlow(errors: List<String>, interval: Long = 3, expires: Long = 100): Pair<List<Long>, PollResult> {
        var now = 0L
        val requests = mutableListOf<Long>()
        val replies = errors.iterator()
        val result = DevicePoller({ now }, { now += it }, {
            requests += now
            if (replies.hasNext()) PollResult.Error(replies.next()) else PollResult.Success("tokens")
        }).poll(interval, expires)
        return requests to result
    }
    @Test fun intervalAndPendingAreHonoured() {
        val (times, result) = runFlow(listOf("authorization_pending", "authorization_pending"))
        assertEquals(listOf(3000L, 6000L, 9000L), times)
        assertTrue(result is PollResult.Success)
    }
    @Test fun slowDownAddsFiveSecondsPermanently() {
        val (times, _) = runFlow(listOf("slow_down", "authorization_pending", "slow_down"))
        assertEquals(listOf(3000L, 11000L, 19000L, 32000L), times)
    }
    @Test fun terminalErrorsStopPolling() {
        for (error in listOf("expired_token", "access_denied", "invalid_grant")) {
            val (times, result) = runFlow(listOf(error))
            assertEquals(listOf(3000L), times)
            assertEquals(PollResult.Error(error), result)
        }
    }
    @Test fun localExpiryStopsBeforeAnotherRequest() {
        val (times, result) = runFlow(listOf("authorization_pending"), expires = 5)
        assertEquals(listOf(3000L), times)
        assertEquals(PollResult.Error("expired_token"), result)
    }
    @Test fun missingIntervalDefaultsToFiveSeconds() {
        assertEquals(listOf(5000L), runFlow(emptyList(), interval = 0).first)
    }
    @Test fun advancingClockNeverCausesNegativeSleep() {
        var tick = 0L
        var requests = 0
        val result = DevicePoller({ tick.also { tick += 600 } }, {
            require(it >= 0) { "negative sleep" }
            tick += it
        }, { requests++; PollResult.Success("ok") }).poll(1, 60)
        assertTrue(result is PollResult.Success)
        assertEquals(1, requests)
    }
    @Test fun earlyWakeDoesNotPollEarly() {
        var now = 0L
        var sleeps = 0
        var requestedAt = 0L
        DevicePoller({ now }, { now += minOf(it, 500); sleeps++ }, {
            requestedAt = now
            PollResult.Success("ok")
        }).poll(3, 60)
        assertEquals(3000L, requestedAt)
        assertEquals(6, sleeps)
    }
    @Test fun interruptedSleepCancelsWithoutPolling() {
        try {
            DevicePoller({ 0L }, { throw InterruptedException() }, { fail("unexpected request"); PollResult.Success("") }).poll(5, 60)
            fail("expected cancellation")
        } catch (_: InterruptedException) { }
    }
}
