package com.example.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.ConnectException
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class DeviceNetworkStatus(
    val isConnected: Boolean = false,
    val transportLabel: String = "Checking",
    val isValidated: Boolean = false,
    val isMetered: Boolean = false,
    val hasVpnTransport: Boolean = false,
    val localIpAddress: String = "",
    val interfaceName: String = "",
    val systemProxyLabel: String? = null
)

enum class EndpointCheckPhase {
    IDLE,
    CHECKING,
    CONNECTED,
    UNREACHABLE,
    INVALID
}

data class LocalEndpointStatus(
    val host: String = "127.0.0.1",
    val portText: String = "8080",
    val phase: EndpointCheckPhase = EndpointCheckPhase.IDLE,
    val latencyMs: Int? = null,
    val statusMessage: String = "Tap Check Status to test a local or LAN port",
    val lastCheckedText: String = "",
    val autoRefresh: Boolean = false
)

sealed interface EndpointValidationResult {
    data class Valid(val host: String, val port: Int) : EndpointValidationResult
    data class Invalid(val message: String) : EndpointValidationResult
}

/**
 * Passive, read-only device connectivity observer and loopback/LAN TCP reachability check.
 *
 * Uses Android's default network callback (requires only ACCESS_NETWORK_STATE) and restricts
 * reachability probes strictly to loopback and private LAN addresses with zero payload sent.
 */
object ConnectionStatusMonitor {

    private const val DEFAULT_TIMEOUT_MS = 2_000

    private val timeFormat = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat = SimpleDateFormat("HH:mm:ss", Locale.US)
    }

    fun observeDeviceNetwork(context: Context): Flow<DeviceNetworkStatus> = callbackFlow {
        val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (cm == null) {
            trySend(DeviceNetworkStatus(isConnected = false, transportLabel = "Unavailable"))
            close()
            return@callbackFlow
        }

        fun emitSnapshot() {
            trySend(snapshotDeviceNetwork(cm))
        }

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = emitSnapshot()
            override fun onLost(network: Network) = emitSnapshot()
            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
                emitSnapshot()
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
                emitSnapshot()
        }

        emitSnapshot()
        val registered = runCatching {
            cm.registerDefaultNetworkCallback(callback)
        }.isSuccess

        awaitClose {
            if (registered) {
                runCatching { cm.unregisterNetworkCallback(callback) }
            }
        }
    }.distinctUntilChanged()

    private fun snapshotDeviceNetwork(cm: ConnectivityManager): DeviceNetworkStatus {
        return runCatching {
            val active = cm.activeNetwork
            val caps = active?.let { cm.getNetworkCapabilities(it) }
            val links = active?.let { cm.getLinkProperties(it) }
            val proxyInfo = cm.defaultProxy
            val proxyLabel = proxyInfo
                ?.takeIf { !it.host.isNullOrBlank() && it.port in 1..65535 }
                ?.let { "${it.host}:${it.port}" }

            if (active == null || caps == null) {
                return@runCatching DeviceNetworkStatus(
                    isConnected = false,
                    transportLabel = "Offline",
                    systemProxyLabel = proxyLabel
                )
            }

            val hasVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            val transport = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular"
                hasVpn -> "VPN"
                else -> "Network"
            }
            val isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            val isMetered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            val addrs = links?.linkAddresses.orEmpty().mapNotNull { it.address }.filter { !it.isLoopbackAddress }
            val preferredAddr = addrs.firstOrNull { it is Inet4Address } ?: addrs.firstOrNull()
            val localIp = preferredAddr?.hostAddress?.substringBefore('%').orEmpty()
            val iface = links?.interfaceName.orEmpty()

            DeviceNetworkStatus(
                isConnected = true,
                transportLabel = transport,
                isValidated = isValidated,
                isMetered = isMetered,
                hasVpnTransport = hasVpn,
                localIpAddress = localIp,
                interfaceName = iface,
                systemProxyLabel = proxyLabel
            )
        }.getOrElse {
            DeviceNetworkStatus(isConnected = false, transportLabel = "Unknown")
        }
    }

    fun validateLocalOrLanTarget(hostRaw: String, portRaw: String): EndpointValidationResult {
        val cleaned = hostRaw.trim().lowercase(Locale.US).trim('[', ']')
        if (cleaned.isEmpty()) {
            return EndpointValidationResult.Invalid("Enter a local host or LAN IP (e.g. 127.0.0.1).")
        }
        if (cleaned.any { it.isWhitespace() } || cleaned.contains("://") || cleaned.contains('/')) {
            return EndpointValidationResult.Invalid("Enter only the host or IP address without a URL scheme.")
        }
        val port = portRaw.trim().toIntOrNull()
        if (port == null || port !in 1..65535) {
            return EndpointValidationResult.Invalid("Port must be a number between 1 and 65535.")
        }
        if (!isLoopbackOrPrivateHost(cleaned)) {
            return EndpointValidationResult.Invalid("Only local (127.0.0.1, localhost, ::1) or private LAN IPs are allowed.")
        }
        return EndpointValidationResult.Valid(cleaned, port)
    }

    fun isLoopbackOrPrivateHost(host: String): Boolean {
        val h = host.trim().lowercase(Locale.US).trim('[', ']')
        if (h == "localhost" || h == "::1") return true

        val v4Parts = h.split('.')
        if (v4Parts.size == 4 && v4Parts.all { it.isNotEmpty() && it.length <= 3 && it.all(Char::isDigit) }) {
            val octets = v4Parts.map { it.toIntOrNull() ?: return false }
            if (octets.any { it !in 0..255 }) return false
            val (o0, o1) = octets[0] to octets[1]
            return o0 == 127 ||
                o0 == 10 ||
                (o0 == 172 && o1 in 16..31) ||
                (o0 == 192 && o1 == 168) ||
                (o0 == 169 && o1 == 254)
        }

        if (h.contains(':') && h.length <= 45 && h.all { it in '0'..'9' || it in 'a'..'f' || it == ':' }) {
            return h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")
        }
        return false
    }

    suspend fun checkTcpReachability(
        hostRaw: String,
        portRaw: String,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
        autoRefresh: Boolean = false
    ): LocalEndpointStatus {
        val validation = validateLocalOrLanTarget(hostRaw, portRaw)
        val nowText = timeFormat.get()?.format(Date()).orEmpty()
        if (validation is EndpointValidationResult.Invalid) {
            return LocalEndpointStatus(
                host = hostRaw.trim(),
                portText = portRaw.trim(),
                phase = EndpointCheckPhase.INVALID,
                latencyMs = null,
                statusMessage = validation.message,
                lastCheckedText = nowText,
                autoRefresh = false
            )
        }
        val target = validation as EndpointValidationResult.Valid
        val safeTimeout = timeoutMs.coerceIn(250, 5_000)

        return withContext(Dispatchers.IO) {
            val startNs = System.nanoTime()
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(target.host, target.port), safeTimeout)
                }
                val rttMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                LocalEndpointStatus(
                    host = target.host,
                    portText = target.port.toString(),
                    phase = EndpointCheckPhase.CONNECTED,
                    latencyMs = rttMs,
                    statusMessage = "Listening on ${target.host}:${target.port} ($rttMs ms)",
                    lastCheckedText = nowText,
                    autoRefresh = autoRefresh
                )
            } catch (_: SocketTimeoutException) {
                LocalEndpointStatus(
                    host = target.host,
                    portText = target.port.toString(),
                    phase = EndpointCheckPhase.UNREACHABLE,
                    latencyMs = null,
                    statusMessage = "Timed out after ${safeTimeout} ms",
                    lastCheckedText = nowText,
                    autoRefresh = autoRefresh
                )
            } catch (_: ConnectException) {
                LocalEndpointStatus(
                    host = target.host,
                    portText = target.port.toString(),
                    phase = EndpointCheckPhase.UNREACHABLE,
                    latencyMs = null,
                    statusMessage = "Nothing listening on ${target.host}:${target.port}",
                    lastCheckedText = nowText,
                    autoRefresh = autoRefresh
                )
            } catch (_: UnknownHostException) {
                LocalEndpointStatus(
                    host = target.host,
                    portText = target.port.toString(),
                    phase = EndpointCheckPhase.UNREACHABLE,
                    latencyMs = null,
                    statusMessage = "Could not resolve ${target.host}",
                    lastCheckedText = nowText,
                    autoRefresh = autoRefresh
                )
            } catch (e: IOException) {
                LocalEndpointStatus(
                    host = target.host,
                    portText = target.port.toString(),
                    phase = EndpointCheckPhase.UNREACHABLE,
                    latencyMs = null,
                    statusMessage = "Unreachable: ${e.message?.take(60) ?: e.javaClass.simpleName}",
                    lastCheckedText = nowText,
                    autoRefresh = autoRefresh
                )
            } catch (_: IllegalArgumentException) {
                LocalEndpointStatus(
                    host = target.host,
                    portText = target.port.toString(),
                    phase = EndpointCheckPhase.INVALID,
                    latencyMs = null,
                    statusMessage = "Invalid endpoint address.",
                    lastCheckedText = nowText,
                    autoRefresh = false
                )
            }
        }
    }
}
