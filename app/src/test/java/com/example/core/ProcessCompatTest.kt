package com.example.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.atomic.AtomicBoolean

class ProcessCompatTest {

    private class FakeProcess(
        initialExited: Boolean,
        private val exitCode: Int = 0,
        private val throwOnDestroy: Boolean = false
    ) : Process() {
        val destroyed = AtomicBoolean(false)
        @Volatile
        var exited: Boolean = initialExited

        override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
        override fun getInputStream(): InputStream = ByteArrayInputStream(ByteArray(0))
        override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))

        override fun waitFor(): Int {
            exited = true
            return exitCode
        }

        override fun exitValue(): Int {
            if (!exited) throw IllegalThreadStateException("still running")
            return exitCode
        }

        override fun destroy() {
            destroyed.set(true)
            exited = true
            if (throwOnDestroy) throw SecurityException("simulated")
        }
    }

    @Test
    fun waitForProcessCompat_returnsTrueWhenAlreadyExited() {
        val proc = FakeProcess(initialExited = true)
        assertTrue(waitForProcessCompat(proc, 100L))
        assertTrue(waitForProcessCompat(proc, Long.MAX_VALUE))
    }

    @Test
    fun waitForProcessCompat_returnsFalseOnTimeout() {
        val proc = FakeProcess(initialExited = false)
        assertFalse(waitForProcessCompat(proc, 30L))
        assertFalse(waitForProcessCompat(proc, 0L))
    }

    @Test
    fun destroyProcessCompat_handlesNullSuccessAndExceptions() {
        destroyProcessCompat(null)

        val normal = FakeProcess(initialExited = false)
        destroyProcessCompat(normal)
        assertTrue(normal.destroyed.get())

        val throwing = FakeProcess(initialExited = false, throwOnDestroy = true)
        destroyProcessCompat(throwing)
        assertTrue(throwing.destroyed.get())
    }
}
