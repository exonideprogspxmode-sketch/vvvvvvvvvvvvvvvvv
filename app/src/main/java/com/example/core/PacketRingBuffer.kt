package com.example.core

import com.example.model.CapturedPacket

/**
 * Thread-safe bounded ring buffer storing CapturedPacket entries newest-first.
 * Enforces an upper cap (500..15,000) to prevent unbounded memory growth; full history
 * is continuously persisted to disk via AutoSaveManager (.tgxs) when auto-save is enabled.
 */
class PacketRingBuffer(initialCapacity: Int = DEFAULT_BUFFER_LIMIT) {

    private var maxCapacity: Int = normalizeCapacity(initialCapacity)
    private val deque = ArrayDeque<CapturedPacket>(1024)
    private val lock = Any()

    fun setMaxCapacity(limit: Int) {
        synchronized(lock) {
            maxCapacity = normalizeCapacity(limit)
            while (deque.size > maxCapacity) {
                deque.removeLast()
            }
        }
    }

    fun getMaxCapacity(): Int = synchronized(lock) { maxCapacity }

    fun pushNewest(packet: CapturedPacket) {
        synchronized(lock) {
            deque.addFirst(packet)
            while (deque.size > maxCapacity) {
                deque.removeLast()
            }
        }
    }

    fun pushAllNewest(packets: List<CapturedPacket>) {
        if (packets.isEmpty()) return
        synchronized(lock) {
            for (pkt in packets) {
                deque.addFirst(pkt)
            }
            while (deque.size > maxCapacity) {
                deque.removeLast()
            }
        }
    }

    /**
     * Restores a list already ordered newest-first (e.g. loaded from AutoSaveManager on app launch).
     * Only populates if the buffer is currently empty so live packets arriving earlier are preserved.
     */
    fun restoreNewestFirstIfEmpty(packetsNewestFirst: List<CapturedPacket>): Boolean {
        if (packetsNewestFirst.isEmpty()) return false
        synchronized(lock) {
            if (deque.isNotEmpty()) return false
            val count = packetsNewestFirst.size.coerceAtMost(maxCapacity)
            for (i in 0 until count) {
                deque.addLast(packetsNewestFirst[i])
            }
            return true
        }
    }

    fun replaceAllNewestFirst(packetsNewestFirst: List<CapturedPacket>) {
        synchronized(lock) {
            deque.clear()
            val count = packetsNewestFirst.size.coerceAtMost(maxCapacity)
            for (i in 0 until count) {
                deque.addLast(packetsNewestFirst[i])
            }
        }
    }

    /** Returns Triple(totalSize, magicCount, reassembledCount) under a single lock acquisition. */
    fun countStats(): Triple<Int, Int, Int> {
        synchronized(lock) {
            var magic = 0
            var reassembled = 0
            for (item in deque) {
                if (item.magicKeyHex != null || !item.magicName.isNullOrBlank() || item.cmdId != null) {
                    magic++
                }
                if (item.isReassembled) {
                    reassembled++
                }
            }
            return Triple(deque.size, magic, reassembled)
        }
    }

    fun toggleStar(packetId: Long): Boolean {
        synchronized(lock) {
            for (i in deque.indices) {
                val item = deque[i]
                if (item.id == packetId) {
                    val updated = item.copy(isStarred = !item.isStarred)
                    deque[i] = updated
                    return updated.isStarred
                }
            }
            return false
        }
    }

    fun clear() {
        synchronized(lock) {
            deque.clear()
        }
    }

    fun snapshot(limit: Int = Int.MAX_VALUE): List<CapturedPacket> {
        synchronized(lock) {
            if (deque.isEmpty()) return emptyList()
            val count = if (limit <= 0 || limit >= deque.size) deque.size else limit
            val result = ArrayList<CapturedPacket>(count)
            for (i in 0 until count) {
                result.add(deque[i])
            }
            return result
        }
    }

    fun snapshotAll(): List<CapturedPacket> = snapshot(Int.MAX_VALUE)

    fun snapshotMatching(
        limit: Int = Int.MAX_VALUE,
        predicate: (CapturedPacket) -> Boolean
    ): List<CapturedPacket> {
        synchronized(lock) {
            if (deque.isEmpty()) return emptyList()
            val cap = if (limit <= 0) Int.MAX_VALUE else limit
            val result = ArrayList<CapturedPacket>(cap.coerceAtMost(256))
            for (item in deque) {
                if (predicate(item)) {
                    result.add(item)
                    if (result.size >= cap) break
                }
            }
            return result
        }
    }

    /**
     * Returns both the capped newest-first matching items and the exact total matching count
     * in a single lock acquisition for smooth Floating Packet Viewer updates.
     */
    fun snapshotMatchingWithCount(
        limit: Int,
        predicate: (CapturedPacket) -> Boolean
    ): Pair<List<CapturedPacket>, Int> {
        synchronized(lock) {
            if (deque.isEmpty()) return emptyList<CapturedPacket>() to 0
            val cap = if (limit <= 0) Int.MAX_VALUE else limit
            val result = ArrayList<CapturedPacket>(cap.coerceAtMost(256))
            var totalMatches = 0
            for (item in deque) {
                if (predicate(item)) {
                    totalMatches++
                    if (result.size < cap) {
                        result.add(item)
                    }
                }
            }
            return result to totalMatches
        }
    }

    fun findById(packetId: Long): CapturedPacket? {
        synchronized(lock) {
            return deque.firstOrNull { it.id == packetId }
        }
    }

    fun size(): Int = synchronized(lock) { deque.size }

    companion object {
        const val MIN_BUFFER_LIMIT = 500
        const val DEFAULT_BUFFER_LIMIT = 5_000
        const val MAX_BUFFER_LIMIT = 15_000

        @Deprecated("Unbounded memory is disabled to prevent OOM; use MAX_BUFFER_LIMIT.")
        const val UNLIMITED_BUFFER_LIMIT = MAX_BUFFER_LIMIT

        fun normalizeCapacity(limit: Int): Int =
            if (limit <= 0) MAX_BUFFER_LIMIT else limit.coerceIn(MIN_BUFFER_LIMIT, MAX_BUFFER_LIMIT)
    }
}
