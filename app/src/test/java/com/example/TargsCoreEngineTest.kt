package com.example

import com.example.core.AlertEvaluator
import com.example.core.AutoSaveManager
import com.example.core.ConnectionStatusMonitor
import com.example.core.DnsTlsParser
import com.example.core.EncryptedExportManager
import com.example.core.EndpointCheckPhase
import com.example.core.EndpointValidationResult
import com.example.core.MagicByteCatalog
import com.example.core.MagicCategory
import com.example.core.MagicPacketDecodeResult
import com.example.core.MuxDecoderEngine
import com.example.core.PacketCaptureManager
import com.example.core.PacketRingBuffer
import com.example.core.ProtoWireDecoder
import com.example.core.RootDiagnosticsEngine
import com.example.core.StructuredPacketFormatter
import com.example.core.SyntaxHighlighter
import com.example.core.TcpStreamReassembler
import com.example.core.TcpdumpInstaller
import com.example.core.TgcxBinaryCodec
import com.example.core.TgcxPayloadType
import com.example.core.UidSocketTracker
import com.example.core.defaultAlertRules
import com.example.model.ByteOrderMode
import com.example.model.CapturedPacket
import com.example.model.CpuSnapshot
import com.example.model.DecoderFieldRule
import com.example.model.DecoderProfile
import com.example.model.DirectionFilter
import com.example.model.FieldType
import com.example.model.NetworkThroughput
import com.example.model.PacketDirection
import com.example.model.PacketSource
import com.example.model.PreTransformType
import com.example.model.ProtocolFilter
import com.example.model.SocketEntry
import com.example.model.TargetAppInfo
import com.example.model.TrafficFilterRules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import kotlinx.coroutines.runBlocking
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class TargsCoreEngineTest {

    @Test
    fun `tgcx proprietary binary codec round-trips and rejects tampering or wrong passphrase`() {
        val sampleJson = """{"moduleId":"ff_mux","name":"Mux Profile","targetPorts":[39698,443]}"""

        // Passphrase-protected module container (reduced KDF rounds for fast JVM test execution)
        val encoded = TgcxBinaryCodec.encode(
            jsonPayload = sampleJson,
            payloadType = TgcxPayloadType.MODULE_CONFIG,
            passphrase = "secret-tgcx-key",
            kdfKiloIterations = 10
        )

        // Verify custom header magic and version
        assertEquals(0x54.toByte(), encoded[0])
        assertEquals(0x47.toByte(), encoded[1])
        assertEquals(0x43.toByte(), encoded[2])
        assertEquals(0x58.toByte(), encoded[3])
        assertEquals(TgcxBinaryCodec.VERSION, encoded[8])

        // Valid decode
        val decoded = TgcxBinaryCodec.decode(encoded, "secret-tgcx-key")
        assertTrue(decoded.success)
        assertEquals(TgcxPayloadType.MODULE_CONFIG, decoded.payloadType)
        assertTrue(decoded.usesCustomPassphrase)
        assertEquals(sampleJson, decoded.jsonText)

        // Missing passphrase rejected
        val missingPass = TgcxBinaryCodec.decode(encoded, null)
        assertFalse(missingPass.success)
        assertTrue(missingPass.usesCustomPassphrase)

        // Wrong passphrase rejected by HMAC footer
        val wrongPass = TgcxBinaryCodec.decode(encoded, "wrong-key")
        assertFalse(wrongPass.success)

        // Single-bit body tamper rejected immediately before decryption
        val tampered = encoded.copyOf()
        tampered[TgcxBinaryCodec.HEADER_SIZE + 2] = (tampered[TgcxBinaryCodec.HEADER_SIZE + 2].toInt() xor 0x01).toByte()
        val tamperedRes = TgcxBinaryCodec.decode(tampered, "secret-tgcx-key")
        assertFalse(tamperedRes.success)

        // Truncated container rejected
        val truncated = encoded.copyOfRange(0, 30)
        assertFalse(TgcxBinaryCodec.decode(truncated, "secret-tgcx-key").success)
    }

    @Test
    fun `tgcx envelope container without passphrase succeeds for session archive`() {
        val json = """{"packetCount":2,"packets":[]}"""
        val bytes = TgcxBinaryCodec.encode(
            jsonPayload = json,
            payloadType = TgcxPayloadType.SESSION_ARCHIVE,
            passphrase = null,
            kdfKiloIterations = 10
        )
        val decoded = TgcxBinaryCodec.decode(bytes, null)
        assertTrue(decoded.success)
        assertFalse(decoded.usesCustomPassphrase)
        assertEquals(TgcxPayloadType.SESSION_ARCHIVE, decoded.payloadType)
        assertEquals(json, decoded.jsonText)
    }

    @Test
    fun `packet ring buffer enforces fifo eviction and star toggling`() {
        val buffer = PacketRingBuffer(initialCapacity = 250)
        assertEquals(PacketRingBuffer.MIN_BUFFER_LIMIT, buffer.getMaxCapacity())
        val base = CapturedPacket(
            id = 1L,
            timestampMs = 1000L,
            timestampText = "00:00:01",
            protocol = "TCP",
            sourceIp = "10.0.0.2",
            sourcePort = 40000,
            destIp = "1.1.1.1",
            destPort = 443,
            direction = PacketDirection.OUTBOUND,
            lengthBytes = 64,
            rawBytes = byteArrayOf(0x01, 0x02),
            summary = "test",
            source = PacketSource.KERNEL_SOCKET_FLOW,
            matchesTargetFilter = true
        )

        for (i in 1L..600L) {
            buffer.pushNewest(base.copy(id = i))
        }
        assertEquals(500, buffer.size())
        val snap = buffer.snapshot()
        // Newest should be 600, oldest retained should be 101
        assertEquals(600L, snap.first().id)
        assertEquals(101L, snap.last().id)

        val starredNow = buffer.toggleStar(600L)
        assertTrue(starredNow)
        assertTrue(buffer.snapshot().first().isStarred)
    }

    @Test
    fun `extractTlsSni parses hostname from synthetic TLS ClientHello and buildPcapBytes writes pcap magic`() {
        val hostBytes = "edge.freefiremobile.com".toByteArray(Charsets.US_ASCII)
        val sniEntryLen = 1 + 2 + hostBytes.size
        val sniExtLen = 2 + sniEntryLen
        val extBlockLen = 4 + sniExtLen

        val clientHelloBody = ByteBuffer.allocate(2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extBlockLen)
            .order(ByteOrder.BIG_ENDIAN)
            .apply {
                putShort(0x0303) // TLS 1.2
                put(ByteArray(32)) // Random
                put(0) // SessionID len
                putShort(2) // Cipher suites len
                putShort(0x1301)
                put(1) // Compression len
                put(0) // null compression
                putShort(extBlockLen.toShort())
                putShort(0x0000) // SNI extension type
                putShort(sniExtLen.toShort())
                putShort(sniEntryLen.toShort())
                put(0x00) // DNS hostname type
                putShort(hostBytes.size.toShort())
                put(hostBytes)
            }.array()

        val record = ByteArray(5 + 4 + clientHelloBody.size)
        record[0] = 0x16 // Handshake
        record[1] = 0x03
        record[2] = 0x01
        record[5] = 0x01 // ClientHello
        System.arraycopy(clientHelloBody, 0, record, 9, clientHelloBody.size)

        assertEquals("edge.freefiremobile.com", PacketCaptureManager.extractTlsSni(record))

        val pkt = CapturedPacket(
            id = 42L,
            timestampMs = 1_700_000_000_000L,
            timestampText = "12:00:00",
            protocol = "TLS",
            sourceIp = "10.0.0.2",
            sourcePort = 51000,
            destIp = "104.16.1.1",
            destPort = 443,
            sniOrDomain = "edge.freefiremobile.com",
            lengthBytes = record.size,
            rawBytes = record,
            summary = "TLS ClientHello",
            source = PacketSource.ROOT_TCPDUMP,
            matchesTargetFilter = true
        )
        val pcap = PacketCaptureManager.buildPcapBytes(listOf(pkt))
        assertTrue(pcap.size > 40)
        val magic = ByteBuffer.wrap(pcap, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
        assertEquals(0xA1B2C3D4.toInt(), magic)
    }

    @Test
    fun `mux decoder parses channel length xor and utf8 fields`() {
        val engine = MuxDecoderEngine()
        val rawPlain = PacketCaptureManager.hexToBytes("00 1A 00 05 00 00 00 09 54 41 52 47 53")
        val xored = ByteArray(rawPlain.size) { i -> (rawPlain[i].toInt() xor 0x5A).toByte() }
        val profile = DecoderProfile(
            id = "test_xor",
            name = "Test XOR",
            description = "Unit test profile",
            byteOrder = ByteOrderMode.BIG_ENDIAN,
            preTransform = PreTransformType.XOR_KEY,
            transformKeyHex = "5A",
            muxChannelOffset = 0,
            muxChannelLength = 2,
            payloadLengthOffset = 2,
            payloadLengthSize = 2,
            fields = listOf(
                DecoderFieldRule("c1", "Seq", FieldType.UINT32, 4, 4),
                DecoderFieldRule("c2", "Tag", FieldType.UTF8_STRING, 8, 5)
            )
        )

        val out = engine.decode(xored, profile)
        assertEquals(0x1AL, out.muxChannelId)
        assertEquals(5, out.declaredPayloadLength)
        assertEquals("9 (0x00000009)", out.decodedFields[0].formattedValue)
        assertEquals("TARGS", out.decodedFields[1].formattedValue)
    }

    @Test
    fun `aes gcm export encrypts and verifies with correct passphrase`() {
        val manager = EncryptedExportManager()
        val sample = """{"brand":"TARGS CODE","cpu":42.5,"muxChannel":26}"""
        val (saltB64, ivB64, cipherB64) = manager.encryptText(sample, "targs-secret-passphrase")

        val decrypted = manager.decryptText(saltB64, ivB64, cipherB64, "targs-secret-passphrase")
        assertEquals(sample, decrypted)

        var failed = false
        try {
            manager.decryptText(saltB64, ivB64, cipherB64, "wrong-passphrase")
        } catch (_: Throwable) {
            failed = true
        }
        assertTrue(failed)
    }

    @Test
    fun `alert evaluator fires on cpu threshold breach`() {
        val evaluator = AlertEvaluator()
        val rules = defaultAlertRules()
        val alerts = evaluator.evaluateTelemetry(
            rules = rules,
            cpu = CpuSnapshot(totalUsagePercent = 92f),
            net = NetworkThroughput(rxBytesPerSec = 500, txBytesPerSec = 500)
        )
        assertEquals(1, alerts.size)
        assertTrue(alerts.first().title.contains("CPU"))
    }

    @Test
    fun `protocol filter strictly isolates tcp udp http_tls and starred traffic`() {
        val tcpPkt = CapturedPacket(
            id = 1,
            timestampMs = 1000L,
            timestampText = "00:00:01",
            protocol = "TCP",
            sourceIp = "10.0.0.2",
            sourcePort = 51000,
            destIp = "1.1.1.1",
            destPort = 39698,
            lengthBytes = 64,
            rawBytes = byteArrayOf(0x00, 0x1A),
            summary = "TCP 51000->39698",
            source = PacketSource.KERNEL_SOCKET_FLOW,
            matchesTargetFilter = true,
            isStarred = true
        )
        val udpPkt = tcpPkt.copy(id = 2, protocol = "UDP", destPort = 10001, matchesTargetFilter = false, isStarred = false)
        val httpPkt = tcpPkt.copy(id = 3, protocol = "HTTP", destPort = 80, matchesTargetFilter = false, isStarred = false)
        val tlsPkt = tcpPkt.copy(id = 4, protocol = "TLS", destPort = 443, matchesTargetFilter = false, isStarred = false)
        val dnsPkt = tcpPkt.copy(id = 5, protocol = "DNS", destPort = 53, streamKey = "UDP|10.0.0.2:51000<->1.1.1.1:53", isStarred = false)
        val quicPkt = tcpPkt.copy(id = 6, protocol = "QUIC", destPort = 443, isStarred = false)
        val wsPkt = tcpPkt.copy(id = 7, protocol = "WS", destPort = 8080, isStarred = false)

        assertTrue(PacketCaptureManager.matchesProtocolFilter(tcpPkt, ProtocolFilter.ALL))
        assertTrue(PacketCaptureManager.matchesProtocolFilter(tcpPkt, ProtocolFilter.TCP))
        assertFalse(PacketCaptureManager.matchesProtocolFilter(udpPkt, ProtocolFilter.TCP))
        assertTrue(PacketCaptureManager.matchesProtocolFilter(udpPkt, ProtocolFilter.UDP))
        assertTrue(PacketCaptureManager.matchesProtocolFilter(quicPkt, ProtocolFilter.UDP))
        assertFalse(PacketCaptureManager.matchesProtocolFilter(tcpPkt, ProtocolFilter.UDP))
        assertTrue(PacketCaptureManager.matchesProtocolFilter(httpPkt, ProtocolFilter.HTTP))
        assertTrue(PacketCaptureManager.matchesProtocolFilter(wsPkt, ProtocolFilter.HTTP))
        assertFalse(PacketCaptureManager.matchesProtocolFilter(tlsPkt, ProtocolFilter.HTTP))
        assertTrue(PacketCaptureManager.matchesProtocolFilter(tlsPkt, ProtocolFilter.TLS))
        assertTrue(PacketCaptureManager.matchesProtocolFilter(dnsPkt, ProtocolFilter.DNS))
        assertTrue(PacketCaptureManager.matchesProtocolFilter(dnsPkt, ProtocolFilter.UDP))
        assertFalse(PacketCaptureManager.matchesProtocolFilter(dnsPkt, ProtocolFilter.TCP))
        assertTrue(PacketCaptureManager.matchesProtocolFilter(tcpPkt, ProtocolFilter.STARRED))
        assertFalse(PacketCaptureManager.matchesProtocolFilter(udpPkt, ProtocolFilter.STARRED))
    }

    @Test
    fun `bundled assets main_module tgcx exists and decodes cleanly`() {
        val candidates = listOf(
            java.io.File("src/main/assets/main_module.tgcx"),
            java.io.File("app/src/main/assets/main_module.tgcx")
        )
        val assetFile = candidates.firstOrNull { it.exists() }
            ?: error("main_module.tgcx not found in assets directory")

        val decoded = TgcxBinaryCodec.decode(assetFile.readBytes(), null)
        assertTrue("Expected bundled main_module.tgcx to verify: ${decoded.error}", decoded.success)
        assertEquals(TgcxPayloadType.MODULE_CONFIG, decoded.payloadType)
        assertTrue(decoded.jsonText.contains("com.dts.freefireth"))
        assertTrue(decoded.jsonText.contains("freefire_mux_frame"))
    }

    @Test
    fun `uid socket tracker maps ports to target uid and builds uid-aware bpf`() {
        val tracker = UidSocketTracker()
        val target = TargetAppInfo(
            packageName = "com.dts.freefireth",
            displayName = "Free Fire",
            uid = 10215,
            targetUids = setOf(10215),
            muxFilterEnabled = true,
            customPorts = listOf(39698, 443)
        )
        val sockets = listOf(
            SocketEntry(
                protocol = "UDP",
                localAddress = "10.0.0.2",
                localPort = 54321,
                remoteAddress = "203.0.113.10",
                remotePort = 39698,
                state = "ESTABLISHED",
                uid = 10215,
                matchesTarget = true
            ),
            SocketEntry(
                protocol = "TCP",
                localAddress = "10.0.0.2",
                localPort = 51111,
                remoteAddress = "1.1.1.1",
                remotePort = 443,
                state = "ESTABLISHED",
                uid = 10100,
                matchesTarget = false
            )
        )

        val snap = tracker.updateFromSockets(target, sockets)
        assertTrue(snap.activeLocalPorts.contains(54321))
        assertFalse(snap.activeLocalPorts.contains(51111))

        assertEquals(10215, tracker.resolvePacketUid("UDP", "10.0.0.2", 54321, "203.0.113.10", 39698))
        assertEquals(10100, tracker.resolvePacketUid("TCP", "1.1.1.1", 443, "10.0.0.2", 51111))
        // Cross-protocol lookup must not leak across UDP vs TCP
        assertNull(tracker.resolvePacketUid("TCP", "10.0.0.2", 54321, "203.0.113.10", 39698))
    }

    @Test
    fun `tcpdump installer validates ELF magic header and rejects invalid files`() {
        val tmpElf = java.io.File.createTempFile("valid_elf", ".bin")
        val tmpBad = java.io.File.createTempFile("bad_elf", ".bin")
        try {
            val elfBytes = ByteArray(128).apply {
                this[0] = 0x7F
                this[1] = 'E'.code.toByte()
                this[2] = 'L'.code.toByte()
                this[3] = 'F'.code.toByte()
            }
            tmpElf.writeBytes(elfBytes)
            tmpBad.writeBytes("NOT_AN_ELF_BINARY_TEXT_HEADER_000000000000000000000000000000000000".toByteArray())

            assertTrue(TcpdumpInstaller.isLocalFileValidElf(tmpElf))
            assertFalse(TcpdumpInstaller.isLocalFileValidElf(tmpBad))
        } finally {
            tmpElf.delete()
            tmpBad.delete()
        }
    }

    @Test
    fun `magic byte catalog categorizes FF msg keys and HTTP APIs accurately`() {
        assertEquals("Group_Invite", MagicByteCatalog.MSG_KEY_NAMES[0x0502])
        assertEquals(
            MagicCategory.INVITE,
            MagicByteCatalog.categorizeMagic(
                msgKey = 0x0502,
                msgName = "Group_Invite",
                cmdId = null,
                cmdName = null
            )
        )
        assertEquals(
            MagicCategory.INVITE,
            MagicByteCatalog.categorizeMagic(
                msgKey = null,
                msgName = null,
                cmdId = 32,
                cmdName = "InviteToClan",
                isHttpApi = true
            )
        )
    }

    @Test
    fun `proto wire decoder unwraps 6B FF AES-128-CBC protobuf packet into pretty JSON`() {
        val protoBody = PacketCaptureManager.hexToBytes("08 9A B2 C1 04 10 01 18 02")
        val cipherBody = ProtoWireDecoder.aesEncryptStatic(protoBody)
            ?: error("AES encryption failed")
        val framed = ByteArray(6 + cipherBody.size).apply {
            this[0] = 0x05
            this[1] = 0x02
            this[2] = 0x00
            this[3] = 0x00
            this[4] = ((cipherBody.size shr 8) and 0xFF).toByte()
            this[5] = (cipherBody.size and 0xFF).toByte()
            System.arraycopy(cipherBody, 0, this, 6, cipherBody.size)
        }

        val res = ProtoWireDecoder.decodeRawBytes(framed)
        assertTrue(res.isMagicPacket)
        assertEquals(0x0502, res.magicKey)
        assertEquals("Group_Invite", res.magicName)
        assertEquals(MagicCategory.INVITE, res.magicCategory)
        assertTrue(res.prettyJson.contains("\"Group_Invite\""))
        assertTrue(res.prettyJson.contains("\"INVITE\""))
        assertTrue(res.prettyJson.contains("\n  "))
    }

    @Test
    fun `packet ring buffer with zero limit retains unlimited packets without eviction`() {
        assertEquals(PacketRingBuffer.MAX_BUFFER_LIMIT, PacketRingBuffer.normalizeCapacity(0))
        val buffer = PacketRingBuffer(initialCapacity = PacketRingBuffer.MAX_BUFFER_LIMIT)
        val template = CapturedPacket(
            id = 1L,
            timestampMs = 1000L,
            timestampText = "00:00:01",
            protocol = "TCP",
            sourceIp = "10.0.0.2",
            sourcePort = 40000,
            destIp = "1.1.1.1",
            destPort = 443,
            direction = PacketDirection.OUTBOUND,
            lengthBytes = 32,
            rawBytes = byteArrayOf(0x05, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x01),
            summary = "unlimited-test",
            source = PacketSource.KERNEL_SOCKET_FLOW,
            matchesTargetFilter = true
        )

        for (i in 1L..12_500L) {
            buffer.pushNewest(template.copy(id = i))
        }

        assertEquals(12_500, buffer.size())
        val all = buffer.snapshotAll()
        assertEquals(12_500, all.size)
        assertEquals(12_500L, all.first().id)
        assertEquals(1L, all.last().id)
        assertEquals(7500L, buffer.findById(7500L)?.id)
    }

    private fun samplePacket(
        id: Long = 1L,
        timestampMs: Long = 1_700_000_000_000L,
        protocol: String = "TCP",
        sourceIp: String = "10.0.0.2",
        sourcePort: Int = 52000,
        destIp: String = "203.0.113.10",
        destPort: Int = 443,
        direction: PacketDirection = PacketDirection.OUTBOUND,
        rawBytes: ByteArray = byteArrayOf(0x01, 0x02),
        sniOrDomain: String? = null,
        tcpFlags: Int = 0,
        tcpFlagsLabel: String = "",
        tcpSeqNum: Long = 0L,
        isReassembled: Boolean = false,
        streamKey: String? = null,
        magicName: String? = null,
        dnsSummary: String? = null
    ) = CapturedPacket(
        id = id,
        timestampMs = timestampMs,
        timestampText = "12:00:00.000",
        protocol = protocol,
        sourceIp = sourceIp,
        sourcePort = sourcePort,
        destIp = destIp,
        destPort = destPort,
        direction = direction,
        lengthBytes = rawBytes.size,
        rawBytes = rawBytes,
        summary = "$protocol $sourcePort->$destPort",
        source = PacketSource.ROOT_TCPDUMP,
        matchesTargetFilter = true,
        sniOrDomain = sniOrDomain,
        tcpFlags = tcpFlags,
        tcpFlagsLabel = tcpFlagsLabel,
        tcpSeqNum = tcpSeqNum,
        isReassembled = isReassembled,
        streamKey = streamKey,
        magicName = magicName,
        dnsSummary = dnsSummary
    )

    @Test
    fun `captured packet remote endpoints respect inbound vs outbound direction`() {
        val outbound = samplePacket(
            sourceIp = "10.0.0.5",
            sourcePort = 54321,
            destIp = "198.51.100.20",
            destPort = 39698,
            direction = PacketDirection.OUTBOUND,
            sniOrDomain = "login.example.com"
        )
        assertEquals("198.51.100.20", outbound.remoteIp)
        assertEquals(39698, outbound.remotePort)
        assertEquals("login.example.com", outbound.remoteHost)

        val inbound = samplePacket(
            sourceIp = "198.51.100.20",
            sourcePort = 39698,
            destIp = "10.0.0.5",
            destPort = 54321,
            direction = PacketDirection.INBOUND
        )
        assertEquals("198.51.100.20", inbound.remoteIp)
        assertEquals(39698, inbound.remotePort)
        assertEquals("198.51.100.20", inbound.remoteHost)
    }

    @Test
    fun `uid socket tracker canonicalizes ipv6, preserves snapshot on empty poll, and rejects ambiguous shared ports`() {
        val tracker = UidSocketTracker()
        val target = TargetAppInfo("com.dts.freefireth", "Free Fire", uid = 10215, targetUids = setOf(10215))

        val sockets = listOf(
            SocketEntry("TCP6", "2001:0db8::0001", 55000, "2606:4700:4700::1111", 443, "ESTABLISHED", 10215, true),
            SocketEntry("UDP", "10.0.0.2", 53530, "0.0.0.0", 0, "CLOSE", 10215, true),
            SocketEntry("UDP", "10.0.0.2", 53530, "0.0.0.0", 0, "CLOSE", 10111, false),
            SocketEntry("UDP", "10.0.0.2", 53053, "1.1.1.1", 53, "ESTABLISHED", 10215, true)
        )
        tracker.updateFromSockets(target, sockets)

        // Expanded IPv6 literal matches compressed form without DNS
        assertEquals(
            10215,
            tracker.resolvePacketUid("TLS", "2001:db8:0:0:0:0:0:1", 55000, "2606:4700:4700:0:0:0:0:1111", 443)
        )
        // DNS resolves against UDP socket
        assertEquals(10215, tracker.resolvePacketUid("DNS", "10.0.0.2", 53053, "1.1.1.1", 53))

        // Shared wildcard port owned by two different UIDs must not leak to either UID
        assertNull(tracker.resolvePacketUid("UDP", "10.0.0.2", 53530, "198.51.100.9", 9999))

        // Transient empty poll (allowEmpty = false) preserves prior valid snapshot
        val preserved = tracker.updateFromSockets(target, emptyList(), allowEmpty = false)
        assertTrue(preserved.activeLocalPorts.contains(55000))
        assertEquals(
            10215,
            tracker.resolvePacketUid("TCP", "2001:db8::1", 55000, "2606:4700:4700::1111", 443)
        )
    }

    @Test
    fun `packet capture manager handles nanosecond pcap tso gso, ipv6 round-trip, and offset hex import`() {
        val manager = PacketCaptureManager(RootDiagnosticsEngine(), UidSocketTracker())
        val target = TargetAppInfo("com.dts.freefireth", "Free Fire", uid = 10215)

        // Build IPv4 TCP with totalLen == 0 (TSO)
        val v4Payload = "HELLO_TSO_1234".toByteArray(Charsets.US_ASCII)
        val v4Frame = ByteBuffer.allocate(20 + 20 + v4Payload.size).order(ByteOrder.BIG_ENDIAN).apply {
            put(0x45.toByte()); put(0); putShort(0) // TSO totalLen = 0
            putShort(1); putShort(0); put(64); put(6); putShort(0)
            put(byteArrayOf(10, 0, 0, 2)); put(byteArrayOf(198.toByte(), 51, 100, 1))
            putShort(50001.toShort()); putShort(39698.toShort())
            putInt(100); putInt(0); put(0x50.toByte()); put(0x18.toByte())
            putShort(4096); putShort(0); putShort(0)
            put(v4Payload)
        }.array()

        // Build IPv6 UDP with payloadLen == 0 (GSO)
        val v6Payload = "HELLO_GSO_5678".toByteArray(Charsets.US_ASCII)
        val v6Frame = ByteBuffer.allocate(40 + 8 + v6Payload.size).order(ByteOrder.BIG_ENDIAN).apply {
            putInt(0x60000000); putShort(0) // GSO payloadLen = 0
            put(17); put(64)
            put(ByteArray(15) { 0 }); put(1) // ::1
            put(byteArrayOf(0x20, 0x01, 0x0d, 0xb8.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2))
            putShort(50002.toShort()); putShort(10001.toShort())
            putShort((8 + v6Payload.size).toShort()); putShort(0)
            put(v6Payload)
        }.array()

        val nsPcap = ByteArrayOutputStream().apply {
            write(ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0xA1B23C4D.toInt()) // nanosecond magic
                putShort(2); putShort(4); putInt(0); putInt(0); putInt(65535); putInt(101)
            }.array())
            for ((idx, frame) in listOf(v4Frame, v6Frame).withIndex()) {
                write(ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putInt(1_700_000_000 + idx)
                    putInt(250_000_000) // 250ms in ns
                    putInt(frame.size); putInt(frame.size)
                }.array())
                write(frame)
            }
        }.toByteArray()

        val imported = manager.parseImportedStream(ByteArrayInputStream(nsPcap), "trace.pcap", target)
        assertEquals(2, imported.size)
        assertEquals(1_700_000_000_250L, imported[0].timestampMs)
        assertEquals("HELLO_TSO_1234", imported[0].rawBytes.toString(Charsets.US_ASCII))
        assertEquals("HELLO_GSO_5678", imported[1].rawBytes.toString(Charsets.US_ASCII))
        assertTrue(imported[0].tcpFlagsLabel.contains("PSH"))

        // IPv6 export -> re-import round-trip
        val exported = PacketCaptureManager.buildPcapBytes(listOf(imported[1]))
        val reimported = manager.parseImportedStream(ByteArrayInputStream(exported), "v6.pcap", target)
        assertEquals(1, reimported.size)
        assertEquals("HELLO_GSO_5678", reimported[0].rawBytes.toString(Charsets.US_ASCII))
        assertEquals(10001, reimported[0].destPort)

        // Offset-annotated hex dump import
        val hexDump = """
            0000: 05 02 00 00 00 04 de ad  be ef                    ..........
            0010: 01 02 03 04 05 06                                 ......
        """.trimIndent()
        val hexImported = manager.parseImportedStream(
            ByteArrayInputStream(hexDump.toByteArray(Charsets.UTF_8)),
            "dump.txt",
            target
        )
        assertEquals(1, hexImported.size)
        assertEquals(16, hexImported[0].rawBytes.size)
        assertEquals(PacketSource.HEX_IMPORT, hexImported[0].source)
    }

    @Test
    fun `direction, empty-payload, id, reasm, and hex payload query filters match accurately`() {
        val outPkt = samplePacket(id = 77L, direction = PacketDirection.OUTBOUND, rawBytes = byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte()))
        val inEmpty = samplePacket(id = 78L, direction = PacketDirection.INBOUND, rawBytes = ByteArray(0))
        val reasmPkt = samplePacket(id = 79L, isReassembled = true, rawBytes = "MajorLoginOK".toByteArray())

        assertTrue(PacketCaptureManager.matchesDirectionAndSize(outPkt, DirectionFilter.OUT, hideEmptyPayloads = true))
        assertFalse(PacketCaptureManager.matchesDirectionAndSize(outPkt, DirectionFilter.IN, hideEmptyPayloads = false))
        assertFalse(PacketCaptureManager.matchesDirectionAndSize(inEmpty, DirectionFilter.IN, hideEmptyPayloads = true))
        assertTrue(PacketCaptureManager.matchesDirectionAndSize(inEmpty, DirectionFilter.IN, hideEmptyPayloads = false))

        assertTrue(PacketCaptureManager.matchesTrafficQuery(outPkt, TrafficFilterRules(searchQuery = "#77")))
        assertFalse(PacketCaptureManager.matchesTrafficQuery(outPkt, TrafficFilterRules(searchQuery = "#78")))
        assertTrue(PacketCaptureManager.matchesTrafficQuery(outPkt, TrafficFilterRules(searchQuery = "DE AD BE")))
        assertTrue(PacketCaptureManager.matchesTrafficQuery(outPkt, TrafficFilterRules(searchQuery = "0xdeadbeef")))
        assertTrue(PacketCaptureManager.matchesTrafficQuery(reasmPkt, TrafficFilterRules(searchQuery = "REASM")))
        assertTrue(PacketCaptureManager.matchesTrafficQuery(reasmPkt, TrafficFilterRules(searchQuery = "majorlogin")))
    }

    @Test
    fun `proto wire decoder applies dynamic session aes key override and decodes http chunked and form bodies`() {
        val customKey = ByteArray(16) { (0x10 + it).toByte() }
        val customIv = ByteArray(16) { (0xA0 + it).toByte() }
        val protoBody = PacketCaptureManager.hexToBytes("08 9A B2 C1 04 10 07 1A 05 54 41 52 47 53")
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(customKey, "AES"), IvParameterSpec(customIv))
        val encrypted = cipher.doFinal(protoBody)
        val framed = ByteArray(6 + encrypted.size).apply {
            this[0] = 0x05; this[1] = 0x02; this[2] = 0x00; this[3] = 0x00
            this[4] = ((encrypted.size shr 8) and 0xFF).toByte()
            this[5] = (encrypted.size and 0xFF).toByte()
            System.arraycopy(encrypted, 0, this, 6, encrypted.size)
        }

        try {
            assertTrue(ProtoWireDecoder.setSessionAesKey(customKey, customIv, "MANUAL"))
            assertTrue(ProtoWireDecoder.hasSessionAesKey())
            val res = ProtoWireDecoder.decodeRawBytes(framed, protocol = "TCP")
            assertTrue(res.isMagicPacket)
            assertEquals("Group_Invite", res.magicName)
            assertNotNull(res.decryptedHex)
            assertEquals(
                "089AB2C10410071A055441524753",
                res.decryptedHex?.replace(" ", "")?.uppercase()
            )
        } finally {
            ProtoWireDecoder.clearSessionAesKey()
        }
        assertFalse(ProtoWireDecoder.hasSessionAesKey())

        // HTTP chunked response
        val chunked = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n_world\r\n0\r\n\r\n"
            .toByteArray(Charsets.ISO_8859_1)
        val chunkRes = ProtoWireDecoder.decodeRawBytes(chunked, protocol = "HTTP")
        assertTrue(chunkRes.prettyJson.contains("hello_world"))
        assertTrue(chunkRes.prettyJson.contains("200"))

        // HTTP form-urlencoded request
        val form = "POST /auth/token HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nregion=IND&uid=4242"
            .toByteArray(Charsets.ISO_8859_1)
        val formRes = ProtoWireDecoder.decodeRawBytes(form, protocol = "HTTP")
        assertTrue(formRes.prettyJson.contains("IND"))
        assertTrue(formRes.prettyJson.contains("4242"))
    }

    @Test
    fun `dns tls parser decodes dns response with compression pointer, quic header, strings, and curl`() {
        val dns = byteArrayOf(
            0x12, 0x34, 0x81.toByte(), 0x80.toByte(),
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            3, 'a'.code.toByte(), 'p'.code.toByte(), 'i'.code.toByte(),
            7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(), 0,
            0x00, 0x01, 0x00, 0x01,
            0xC0.toByte(), 0x0C, 0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x01, 0x2C, 0x00, 0x04,
            93, 184.toByte(), 216.toByte(), 34
        )
        val parsed = DnsTlsParser.parseDns(dns)
        assertNotNull(parsed)
        assertTrue(parsed!!.isResponse)
        assertEquals("api.example.com", parsed.primaryDomain)
        assertEquals("93.184.216.34", parsed.answers.first().data)
        assertTrue(parsed.toCompactSummary().contains("93.184.216.34"))

        // QUIC v1 long header
        assertTrue(DnsTlsParser.isQuicLongHeader(byteArrayOf(0xC0.toByte(), 0x00, 0x00, 0x00, 0x01, 0x08, 0x11)))
        assertFalse(DnsTlsParser.isQuicLongHeader(byteArrayOf(0x40, 0x00, 0x00, 0x00, 0x01, 0x08, 0x11)))

        // Printable string extraction
        val blob = byteArrayOf(0x00, 0x01) + "PlayerAlpha".toByteArray() + byteArrayOf(0x00, 0xFF.toByte()) + "hi".toByteArray() + byteArrayOf(0x00) + "Room999".toByteArray()
        assertEquals(listOf("PlayerAlpha", "Room999"), DnsTlsParser.extractPrintableStrings(blob, minLen = 4))

        // cURL generation
        val req = "POST /v1/ping HTTP/1.1\r\nHost: edge.example.com\r\nX-Tag: ok\r\n\r\n{\"a\":1}".toByteArray()
        val curl = DnsTlsParser.buildCurlCommand(req, "198.51.100.1", 80)
        assertNotNull(curl)
        assertTrue(curl!!.startsWith("curl -X POST 'http://edge.example.com/v1/ping'"))
        assertTrue(curl.contains("-H 'X-Tag: ok'"))
        assertTrue(curl.contains("--data-raw '{\"a\":1}'"))
    }

    @Test
    fun `tcp stream reassembler merges out-of-order http segments and follows interleaved streams safely`() {
        val reassembler = TcpStreamReassembler()
        val s1 = "POST /api HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n1234".toByteArray()
        val s2 = "567".toByteArray()
        val s3 = "890".toByteArray()

        val p1 = samplePacket(id = 1, rawBytes = s1, tcpSeqNum = 1000L, tcpFlags = TcpStreamReassembler.TCP_ACK)
        val p3 = samplePacket(id = 2, rawBytes = s3, tcpSeqNum = 1000L + s1.size + s2.size, tcpFlags = TcpStreamReassembler.TCP_PSH or TcpStreamReassembler.TCP_ACK)
        val p2 = samplePacket(id = 3, rawBytes = s2, tcpSeqNum = 1000L + s1.size, tcpFlags = TcpStreamReassembler.TCP_ACK)

        assertTrue(reassembler.offerTcpSegment(p1).isEmpty())
        assertTrue(reassembler.offerTcpSegment(p3).isEmpty())
        val emitted = reassembler.offerTcpSegment(p2)
        assertEquals(1, emitted.size)
        assertEquals("HTTP", emitted.first().protocolHint)
        assertTrue(emitted.first().payload.toString(Charsets.ISO_8859_1).endsWith("1234567890"))

        // Follow a 48-packet interleaved stream with out-of-order TCP seqs (guards against TimSort contract failure)
        val flowPackets = ArrayList<CapturedPacket>()
        var outSeq = 10_000L
        var inSeq = 50_000L
        for (i in 0 until 24) {
            val swapSeq = if (i % 2 == 0) outSeq + 4 else outSeq
            outSeq += 4
            flowPackets.add(
                samplePacket(
                    id = (i * 2 + 1).toLong(),
                    timestampMs = 1_700_000_000_000L + i * 10L,
                    sourceIp = "10.0.0.2",
                    sourcePort = 44444,
                    destIp = "198.51.100.7",
                    destPort = 80,
                    direction = PacketDirection.OUTBOUND,
                    rawBytes = "OUT!".toByteArray(),
                    tcpSeqNum = swapSeq
                )
            )
            flowPackets.add(
                samplePacket(
                    id = (i * 2 + 2).toLong(),
                    timestampMs = 1_700_000_000_005L + i * 10L,
                    sourceIp = "198.51.100.7",
                    sourcePort = 80,
                    destIp = "10.0.0.2",
                    destPort = 44444,
                    direction = PacketDirection.INBOUND,
                    rawBytes = "IN".toByteArray(),
                    tcpSeqNum = inSeq
                )
            )
            inSeq += 2
        }
        val followed = TcpStreamReassembler.followStream(flowPackets, flowPackets.first())
        assertEquals(48, followed.segmentCount)
        assertEquals(24 * 4, followed.clientBytes)
        assertEquals(24 * 2, followed.serverBytes)
        assertTrue(followed.formattedTranscript.contains(">>> OUT"))
        assertTrue(followed.formattedTranscript.contains("<<< IN"))
    }

    @Test
    fun `auto save manager sanitizeFileName strips traversal paths and blocks reserved marker`() {
        assertEquals("passwd", AutoSaveManager.sanitizeFileName("../../etc/passwd"))
        assertEquals("evil.tgxs", AutoSaveManager.sanitizeFileName("..\\..\\evil.tgxs"))
        assertEquals("", AutoSaveManager.sanitizeFileName(".."))
        assertEquals("", AutoSaveManager.sanitizeFileName("."))
        assertEquals("", AutoSaveManager.sanitizeFileName(".last_cleared_ms"))
        assertEquals("session_01.tgxs", AutoSaveManager.sanitizeFileName("session_01.tgxs"))
    }

    @Test
    fun `packet ring buffer replaceAllNewestFirst and countStats track magic and reassembled totals`() {
        val buf = PacketRingBuffer(initialCapacity = 100)
        val items = listOf(
            samplePacket(id = 3, magicName = "Group_Invite"),
            samplePacket(id = 2, isReassembled = true, magicName = "MajorLogin"),
            samplePacket(id = 1)
        )
        buf.replaceAllNewestFirst(items)
        assertEquals(3, buf.size())
        assertEquals(3L, buf.snapshot().first().id)
        val (total, magic, reasm) = buf.countStats()
        assertEquals(3, total)
        assertEquals(2, magic)
        assertEquals(1, reasm)
    }

    @Test
    fun `structured packet formatter handles tcp control and reassembled dns metadata`() {
        val synPkt = samplePacket(
            id = 90L,
            rawBytes = ByteArray(0),
            tcpFlags = TcpStreamReassembler.TCP_SYN,
            tcpFlagsLabel = "SYN",
            tcpSeqNum = 12345L
        )
        val synReport = StructuredPacketFormatter.format(synPkt, ProtoWireDecoder.decodePacket(synPkt))
        assertTrue(synReport.packetName.isNotBlank())
        assertTrue(synReport.plainTextSummary.contains("SYN"))

        val dnsPkt = samplePacket(
            id = 91L,
            protocol = "DNS",
            destPort = 53,
            isReassembled = true,
            dnsSummary = "DNS Q A api.example.com"
        )
        val dnsReport = StructuredPacketFormatter.format(dnsPkt, ProtoWireDecoder.decodePacket(dnsPkt))
        assertEquals("DNS", dnsReport.categoryLabel)
        assertTrue(dnsReport.plainTextSummary.contains("REASM") || dnsReport.plainTextSummary.contains("DNS"))
    }

    @Test
    fun `recheckUnresolvedPacket preserves udp family for dns packets`() {
        val tracker = UidSocketTracker()
        val target = TargetAppInfo("com.dts.freefireth", "Free Fire", uid = 10215, targetUids = setOf(10215))
        tracker.updateFromSockets(
            target,
            listOf(SocketEntry("UDP", "10.0.0.2", 54053, "8.8.8.8", 53, "ESTABLISHED", 10215, true))
        )
        val manager = PacketCaptureManager(RootDiagnosticsEngine(), tracker)
        val unresolvedDns = samplePacket(
            id = 100L,
            protocol = "DNS",
            sourceIp = "10.0.0.2",
            sourcePort = 54053,
            destIp = "8.8.8.8",
            destPort = 53,
            streamKey = "UDP|10.0.0.2:54053<->8.8.8.8:53"
        ).copy(matchesTargetFilter = false)
        val resolved = manager.recheckUnresolvedPacket(unresolvedDns, target)
        assertNotNull(resolved)
        assertEquals(10215, resolved?.matchedUid)
        assertTrue(resolved?.matchesTargetFilter == true)
    }

    @Test
    fun `connection status monitor restricts reachability checks to loopback and private lan hosts`() {
        val allowed = listOf("127.0.0.1", "localhost", "::1", "10.0.0.5", "172.16.0.1", "172.31.255.254", "192.168.1.10", "169.254.1.2", "fe80::1", "fd12::1")
        for (host in allowed) {
            val res = ConnectionStatusMonitor.validateLocalOrLanTarget(host, "8080")
            assertTrue("Expected $host to be allowed, got $res", res is EndpointValidationResult.Valid)
        }
        val rejected = listOf("8.8.8.8", "1.1.1.1", "example.com", "172.15.0.1", "172.32.0.1", "http://127.0.0.1", "127.0.0.1/test", "")
        for (host in rejected) {
            val res = ConnectionStatusMonitor.validateLocalOrLanTarget(host, "8080")
            assertTrue("Expected $host to be rejected", res is EndpointValidationResult.Invalid)
        }
        assertTrue(ConnectionStatusMonitor.validateLocalOrLanTarget("127.0.0.1", "0") is EndpointValidationResult.Invalid)
        assertTrue(ConnectionStatusMonitor.validateLocalOrLanTarget("127.0.0.1", "65536") is EndpointValidationResult.Invalid)
        assertTrue(ConnectionStatusMonitor.validateLocalOrLanTarget("127.0.0.1", "abc") is EndpointValidationResult.Invalid)
    }

    @Test
    fun `connection status monitor checks loopback socket open, closed, and rejects public ip`() = runBlocking {
        val rejected = ConnectionStatusMonitor.checkTcpReachability("1.1.1.1", "443", timeoutMs = 500)
        assertEquals(EndpointCheckPhase.INVALID, rejected.phase)

        val closedPort: Int
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val port = server.localPort
            closedPort = port
            val openRes = ConnectionStatusMonitor.checkTcpReachability("127.0.0.1", port.toString(), timeoutMs = 1_000)
            assertEquals(EndpointCheckPhase.CONNECTED, openRes.phase)
            assertNotNull(openRes.latencyMs)
            assertTrue((openRes.latencyMs ?: 0) >= 1)
        }

        val closedRes = ConnectionStatusMonitor.checkTcpReachability("127.0.0.1", closedPort.toString(), timeoutMs = 1_000)
        assertEquals(EndpointCheckPhase.UNREACHABLE, closedRes.phase)
        assertNull(closedRes.latencyMs)
    }

    @Test
    fun `syntax highlighter sanitizes control bytes preserves whitespace truncates and detects printable text`() {
        val raw = "A\u0000B\u0007C\nD\tE\u007FF"
        val clean = SyntaxHighlighter.sanitizeDisplayText(raw)
        assertFalse(clean.contains('\u0000'))
        assertEquals("A·B·C\nD\tE·F", clean)

        val longText = "X".repeat(200)
        val truncated = SyntaxHighlighter.sanitizeDisplayText(longText, maxChars = 100)
        assertTrue(truncated.startsWith("X".repeat(100)))
        assertTrue(truncated.contains("truncated 100 chars"))

        val allNull = SyntaxHighlighter.sanitizeDisplayText("\u0000\u0000\u0001\u0002")
        assertFalse(SyntaxHighlighter.hasPrintableContent(allNull))
        assertFalse(SyntaxHighlighter.hasPrintableContent("···   \n\t\uFFFD"))
        assertTrue(SyntaxHighlighter.hasPrintableContent("···ok···"))
    }

    @Test
    fun `proto wire decoder classifies unknown-key 6B frame and direct aes payload using session aes key`() {
        val customKey = ByteArray(16) { (0x21 + it).toByte() }
        val customIv = ByteArray(16) { (0xB1 + it).toByte() }
        val protoBody = PacketCaptureManager.hexToBytes("08 9A B2 C1 04 10 07 1A 05 54 41 52 47 53")
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(customKey, "AES"), IvParameterSpec(customIv))
        val encrypted = cipher.doFinal(protoBody)
        val unknownKeyFramed = ByteArray(6 + encrypted.size).apply {
            this[0] = 0x7E; this[1] = 0x7E; this[2] = 0x00; this[3] = 0x00
            this[4] = ((encrypted.size shr 8) and 0xFF).toByte()
            this[5] = (encrypted.size and 0xFF).toByte()
            System.arraycopy(encrypted, 0, this, 6, encrypted.size)
        }

        try {
            assertTrue(ProtoWireDecoder.setSessionAesKey(customKey, customIv, "TEST"))
            val framedMeta = ProtoWireDecoder.classifyPacketMetadata("TCP", unknownKeyFramed)
            assertTrue("Expected unknown-key frame with session AES body to classify as magic", framedMeta.isMagicPacket)
            assertEquals("0x7E7E", framedMeta.magicKeyHex)

            val directMeta = ProtoWireDecoder.classifyPacketMetadata("TCP", encrypted)
            assertTrue("Expected direct AES-protobuf payload with session key to classify as magic", directMeta.isMagicPacket)
        } finally {
            ProtoWireDecoder.clearSessionAesKey()
        }
    }

    @Test
    fun `proto wire decoder decodeRawBytes aligns isMagicPacket with classifyPacketMetadata for json and random frames`() {
        val jsonBytes = """{"status":"ok","count":3}""".toByteArray(Charsets.UTF_8)
        val jsonMeta = ProtoWireDecoder.classifyPacketMetadata("TCP", jsonBytes)
        val jsonDec = ProtoWireDecoder.decodeRawBytes(jsonBytes, protocol = "TCP")
        assertFalse(jsonMeta.isMagicPacket)
        assertFalse(jsonDec.isMagicPacket)
        assertEquals("json", jsonDec.decodeMode)

        // Unknown 6-byte header wrapping invalid non-protobuf random-looking bytes (wire type 7 / truncated)
        val randomBody = byteArrayOf(
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(),
            0x0F, 0xFE.toByte(), 0x00, 0x80.toByte()
        )
        val bogusFramed = ByteArray(6 + randomBody.size).apply {
            this[0] = 0x7D; this[1] = 0x7D; this[2] = 0x00; this[3] = 0x00
            this[4] = 0x00; this[5] = randomBody.size.toByte()
            System.arraycopy(randomBody, 0, this, 6, randomBody.size)
        }
        val bogusMeta = ProtoWireDecoder.classifyPacketMetadata("TCP", bogusFramed)
        val bogusDec = ProtoWireDecoder.decodeRawBytes(bogusFramed, protocol = "TCP")
        assertFalse(bogusMeta.isMagicPacket)
        assertFalse(bogusDec.isMagicPacket)
    }

    @Test
    fun `structured packet formatter sanitizes nul bytes and emits fallback section for empty MajorLogin`() {
        val pkt = samplePacket(id = 201L, rawBytes = byteArrayOf(0x01, 0x02))
        val nulDecoded = MagicPacketDecodeResult(
            isMagicPacket = true,
            magicKey = 0x0502,
            magicKeyHex = "0x0502",
            magicName = "Group_Invite",
            magicCategory = MagicCategory.INVITE,
            decodeMode = "protobuf_raw",
            confidence = "high",
            decodedMap = linkedMapOf(
                "body" to linkedMapOf<String, Any?>(
                    "nickname" to "Alpha\u0000Beta\u0001"
                )
            ),
            prettyJson = "{}"
        )
        val nulReport = StructuredPacketFormatter.format(pkt, nulDecoded)
        val allValues = nulReport.sections.flatMap { it.fields }.map { it.value }
        assertTrue(allValues.isNotEmpty())
        assertTrue(allValues.none { it.contains('\u0000') })
        assertTrue(allValues.any { it.contains("Alpha·Beta·") })

        val emptyLoginDecoded = MagicPacketDecodeResult(
            isMagicPacket = true,
            magicName = "MajorLogin",
            schemaName = "MajorLogin",
            magicCategory = MagicCategory.LOGIN,
            decodeMode = "ff_header_only",
            confidence = "high",
            decodedMap = linkedMapOf("body" to linkedMapOf<String, Any?>()),
            prettyJson = "{}"
        )
        val loginReport = StructuredPacketFormatter.format(pkt, emptyLoginDecoded)
        assertTrue("Expected non-empty fallback section for empty MajorLogin", loginReport.sections.isNotEmpty())
    }
}

