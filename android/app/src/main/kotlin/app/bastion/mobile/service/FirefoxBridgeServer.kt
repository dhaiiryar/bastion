package app.bastion.mobile.service

import app.bastion.mobile.core.BridgeCheckUrlRequest
import app.bastion.mobile.core.BridgeErrorResponse
import app.bastion.mobile.core.BridgeHeartbeatRequest
import app.bastion.mobile.core.BridgePairResponse
import app.bastion.mobile.core.BridgePairResult
import app.bastion.mobile.core.BridgeReportUsageRequest
import app.bastion.mobile.core.BridgeWsAuthAck
import app.bastion.mobile.core.BridgeWsRequest
import app.bastion.mobile.core.FirefoxBridgeDelegate
import app.bastion.mobile.core.FirefoxBridgeSecurity
import app.bastion.mobile.core.SlidingWindowRateLimiter
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.put
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Loopback-only (`127.0.0.1`) HTTP/1.1 + RFC 6455 WebSocket server for the opt-in
 * Firefox for Android companion extension.
 *
 * Security invariants:
 * - Always binds explicitly to IPv4 loopback `127.0.0.1` (zero LAN exposure).
 * - Requires strict `Host` (`127.0.0.1:<port>` or `localhost:<port>`) and `Origin`
 *   (`moz-extension://<uuid>`, pinned on pairing) on every HTTP request and WS upgrade.
 * - Requires constant-time SHA-256 bearer-token authentication on all endpoints (and as
 *   the first WebSocket message within 3 seconds; never via URL query strings).
 * - Enforces sliding-window rate limits, bounded payloads, and bounded concurrent sockets.
 * - Never logs bearer tokens, Authorization headers, or checked URLs.
 */
class FirefoxBridgeServer(
    private val delegate: FirefoxBridgeDelegate,
    private val requestedPort: Int = FirefoxBridgeSecurity.DEFAULT_PORT,
    private val allowEphemeralPort: Boolean = false,
    private val requestLimiter: SlidingWindowRateLimiter = SlidingWindowRateLimiter(
        maxRequests = FirefoxBridgeSecurity.DEFAULT_RATE_LIMIT_PER_WINDOW,
    ),
    private val authFailLimiter: SlidingWindowRateLimiter = SlidingWindowRateLimiter(
        maxRequests = FirefoxBridgeSecurity.DEFAULT_AUTH_FAIL_LIMIT_PER_WINDOW,
    ),
) {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val running = AtomicBoolean(false)
    private val activeConnections = AtomicInteger(0)
    private val activeWsConnections = AtomicInteger(0)
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()

    @Volatile
    private var serverSocket: ServerSocket? = null

    @Volatile
    private var boundPortValue: Int = -1

    @Volatile
    private var boundAddressValue: InetAddress? = null

    private var acceptThread: Thread? = null
    private var workerPool: ExecutorService? = null

    val isRunning: Boolean get() = running.get()
    val boundPort: Int get() = boundPortValue
    val boundAddress: InetAddress? get() = boundAddressValue

    fun start() {
        require(FirefoxBridgeSecurity.isValidLoopbackPort(requestedPort, allowEphemeralPort)) {
            "Invalid loopback bridge port: $requestedPort"
        }
        if (!running.compareAndSet(false, true)) return

        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val socket = ServerSocket()
        try {
            socket.reuseAddress = true
            socket.bind(InetSocketAddress(loopback, requestedPort), 16)
        } catch (t: Throwable) {
            running.set(false)
            runCatching { socket.close() }
            throw t
        }

        serverSocket = socket
        boundAddressValue = socket.inetAddress
        boundPortValue = socket.localPort

        val pool = Executors.newFixedThreadPool(FirefoxBridgeSecurity.MAX_CONCURRENT_CONNECTIONS) { runnable ->
            Thread(runnable, "bastion-fx-bridge-worker").apply { isDaemon = true }
        }
        workerPool = pool

        val thread = Thread({ acceptLoop(socket, pool) }, "bastion-fx-bridge-accept").apply { isDaemon = true }
        acceptThread = thread
        thread.start()
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        val socket = serverSocket
        serverSocket = null
        runCatching { socket?.close() }
        for (client in activeSockets) {
            runCatching { client.close() }
        }
        activeSockets.clear()
        workerPool?.shutdownNow()
        workerPool = null
        acceptThread?.interrupt()
        acceptThread = null
        boundPortValue = -1
        boundAddressValue = null
    }

    private fun acceptLoop(server: ServerSocket, pool: ExecutorService) {
        while (running.get() && !server.isClosed) {
            val client = try {
                server.accept()
            } catch (_: SocketException) {
                break
            } catch (_: IOException) {
                if (!running.get()) break
                continue
            }

            if (activeConnections.incrementAndGet() > FirefoxBridgeSecurity.MAX_CONCURRENT_CONNECTIONS) {
                activeConnections.decrementAndGet()
                try {
                    client.soTimeout = 1000
                    writeHttpJson(
                        output = client.getOutputStream(),
                        statusCode = 503,
                        statusText = "Service Unavailable",
                        body = json.encodeToString(
                            BridgeErrorResponse(code = "busy", message = "Too many concurrent bridge connections."),
                        ),
                        allowedOrigin = null,
                    )
                } catch (_: Throwable) {
                } finally {
                    runCatching { client.close() }
                }
                continue
            }

            activeSockets.add(client)
            try {
                pool.execute {
                    try {
                        handleClient(client)
                    } finally {
                        activeSockets.remove(client)
                        activeConnections.decrementAndGet()
                        runCatching { client.close() }
                    }
                }
            } catch (_: Throwable) {
                activeSockets.remove(client)
                activeConnections.decrementAndGet()
                runCatching { client.close() }
            }
        }
    }

    private fun handleClient(socket: Socket) {
        socket.soTimeout = HTTP_READ_TIMEOUT_MS
        val input = BufferedInputStream(socket.getInputStream())
        val output = BufferedOutputStream(socket.getOutputStream())

        val req = when (val parsed = readHttpRequest(input)) {
            is ParsedHttp.Error -> {
                writeError(output, parsed.statusCode, parsed.statusText, parsed.code, parsed.message, null)
                return
            }
            is ParsedHttp.Ok -> parsed.request
        }

        // Strict Host check against the actual bound loopback port (prevents DNS rebinding).
        val hostHeader = req.singleHeader("host")
        if (!FirefoxBridgeSecurity.isValidHostHeader(hostHeader, boundPortValue)) {
            writeError(output, 403, "Forbidden", "invalid_host", "Invalid Host header for loopback bridge.", null)
            return
        }

        // Reject credentials placed in URL query strings before any auth/routing.
        if (FirefoxBridgeSecurity.hasForbiddenQueryToken(req.query)) {
            writeError(output, 400, "Bad Request", "token_in_query", "Bearer tokens are not allowed in query strings.", null)
            return
        }

        // Rate limit before origin/auth processing to cap probing overhead.
        if (!requestLimiter.tryAcquire()) {
            val retryAfter = requestLimiter.retryAfterSecs()
            writeError(
                output = output,
                statusCode = 429,
                statusText = "Too Many Requests",
                code = "rate_limited",
                message = "Too many requests; retry shortly.",
                allowedOrigin = null,
                extraHeaders = mapOf("Retry-After" to retryAfter.toString()),
            )
            return
        }

        val config = delegate.currentConfig()
        val originHeader = req.singleHeader("origin")
        val normalizedOrigin = FirefoxBridgeSecurity.normalizeMozExtensionOrigin(originHeader)
        if (normalizedOrigin == null) {
            writeError(output, 403, "Forbidden", "invalid_origin", "Origin must be a valid moz-extension:// origin.", null)
            return
        }

        // CORS preflight validates Host and Origin; allows unpaired extension to perform pairing preflight.
        if (req.method == "OPTIONS") {
            if (!FirefoxBridgeSecurity.isValidOriginHeader(originHeader, config.pairedOrigin)) {
                writeError(output, 403, "Forbidden", "origin_mismatch", "Origin does not match the paired extension.", null)
                return
            }
            writeCorsPreflight(output, normalizedOrigin)
            return
        }

        if (!config.enabled) {
            writeError(output, 503, "Service Unavailable", "bridge_disabled", "Firefox companion bridge is disabled.", normalizedOrigin)
            return
        }

        // Enforce pinned origin on every endpoint (pairing itself enforces it atomically after bearer auth).
        if (req.path != "/v1/pair" && !FirefoxBridgeSecurity.isValidOriginHeader(originHeader, config.pairedOrigin)) {
            writeError(output, 403, "Forbidden", "origin_mismatch", "Origin does not match the paired extension.", null)
            return
        }

        // WebSocket upgrade requires prior pairing and authenticates via first frame.
        if (req.path == "/v1/ws") {
            if (config.pairedOrigin.isNullOrBlank() || config.tokenHashHex.isNullOrBlank()) {
                writeError(
                    output,
                    403,
                    "Forbidden",
                    "not_paired",
                    "Pair this extension with /v1/pair before opening a WebSocket.",
                    normalizedOrigin,
                )
                return
            }
            if (activeWsConnections.incrementAndGet() > MAX_WS_CONNECTIONS) {
                activeWsConnections.decrementAndGet()
                writeError(
                    output,
                    503,
                    "Service Unavailable",
                    "ws_busy",
                    "Too many concurrent WebSocket connections.",
                    normalizedOrigin,
                )
                return
            }
            try {
                handleWebSocketUpgrade(socket, input, output, req, normalizedOrigin)
            } finally {
                activeWsConnections.decrementAndGet()
            }
            return
        }

        // All HTTP API endpoints require constant-time bearer-token auth.
        val tokenHash = config.tokenHashHex
        if (!verifyRequestAuth(output, req.singleHeader("authorization"), tokenHash, normalizedOrigin)) {
            return
        }

        routeHttp(output, req, normalizedOrigin, tokenHash!!)
    }

    private fun verifyRequestAuth(
        output: OutputStream,
        authHeader: String?,
        expectedTokenHashHex: String?,
        allowedOrigin: String?,
    ): Boolean {
        if (authFailLimiter.isLimited()) {
            writeError(
                output = output,
                statusCode = 429,
                statusText = "Too Many Requests",
                code = "auth_rate_limited",
                message = "Too many failed authentication attempts; retry shortly.",
                allowedOrigin = allowedOrigin,
                extraHeaders = mapOf("Retry-After" to authFailLimiter.retryAfterSecs().toString()),
            )
            return false
        }
        if (!FirefoxBridgeSecurity.verifyBearerHeader(authHeader, expectedTokenHashHex)) {
            authFailLimiter.tryAcquire()
            writeError(
                output = output,
                statusCode = 401,
                statusText = "Unauthorized",
                code = "unauthorized",
                message = "Missing or invalid bearer token.",
                allowedOrigin = allowedOrigin,
                extraHeaders = mapOf("WWW-Authenticate" to "Bearer"),
            )
            return false
        }
        return true
    }

    private fun routeHttp(
        output: OutputStream,
        req: HttpRequest,
        origin: String,
        verifiedTokenHash: String,
    ) {
        try {
            when (req.path) {
                "/v1/pair" -> {
                    if (req.method != "POST") {
                        writeMethodNotAllowed(output, "POST, OPTIONS", origin)
                        return
                    }
                    when (val res = delegate.pairOrigin(origin, verifiedTokenHash)) {
                        is BridgePairResult.OriginMismatch -> {
                            writeError(output, 403, "Forbidden", "origin_mismatch", res.message, null)
                        }
                        is BridgePairResult.TokenRevoked -> {
                            writeError(output, 401, "Unauthorized", "unauthorized", res.message, origin)
                        }
                        is BridgePairResult.Paired -> {
                            val status = delegate.onGetStatus()
                            val payload = BridgePairResponse(
                                ok = true,
                                pairedOrigin = res.origin,
                                bridgeVersion = FirefoxBridgeSecurity.BRIDGE_VERSION,
                                activeWebBlocks = status.activeWebBlocks,
                                activeBlockCount = status.activeBlockCount,
                                lockedBlockCount = status.lockedBlockCount,
                                serverTime = Instant.now().toString(),
                                nextHeartbeatSecs = status.nextHeartbeatSecs,
                            )
                            writeHttpJson(output, 200, "OK", json.encodeToString(payload), origin)
                        }
                    }
                }
                "/v1/heartbeat" -> {
                    if (req.method != "POST") {
                        writeMethodNotAllowed(output, "POST, OPTIONS", origin)
                        return
                    }
                    val body = if (req.body.isEmpty()) {
                        BridgeHeartbeatRequest()
                    } else {
                        json.decodeFromString<BridgeHeartbeatRequest>(req.body)
                    }
                    val ack = delegate.onHeartbeat(body, verifiedTokenHash)
                    writeHttpJson(output, 200, "OK", json.encodeToString(ack), origin)
                }
                "/v1/status" -> {
                    if (req.method != "GET") {
                        writeMethodNotAllowed(output, "GET, OPTIONS", origin)
                        return
                    }
                    writeHttpJson(output, 200, "OK", json.encodeToString(delegate.onGetStatus()), origin)
                }
                "/v1/allowances" -> {
                    if (req.method != "GET") {
                        writeMethodNotAllowed(output, "GET, OPTIONS", origin)
                        return
                    }
                    writeHttpJson(output, 200, "OK", json.encodeToString(delegate.onGetAllowances()), origin)
                }
                "/v1/check-url" -> {
                    if (req.method != "POST") {
                        writeMethodNotAllowed(output, "POST, OPTIONS", origin)
                        return
                    }
                    val body = json.decodeFromString<BridgeCheckUrlRequest>(req.body)
                    if (!FirefoxBridgeSecurity.isValidHttpUrl(body.url)) {
                        writeError(output, 400, "Bad Request", "invalid_url", "URL must be a valid http or https address.", origin)
                        return
                    }
                    val result = delegate.onCheckUrl(body.url)
                    writeHttpJson(output, 200, "OK", json.encodeToString(result), origin)
                }
                "/v1/report-usage" -> {
                    if (req.method != "POST") {
                        writeMethodNotAllowed(output, "POST, OPTIONS", origin)
                        return
                    }
                    val body = json.decodeFromString<BridgeReportUsageRequest>(req.body)
                    val normalized = FirefoxBridgeSecurity.normalizeWebDomain(body.domain)
                    if (normalized == null) {
                        writeError(output, 400, "Bad Request", "invalid_domain", "Domain must be a valid hostname.", origin)
                        return
                    }
                    if (body.durationSecs !in 1..FirefoxBridgeSecurity.MAX_USAGE_DURATION_SECS) {
                        writeError(output, 400, "Bad Request", "invalid_duration", "duration_secs must be between 1 and 3600.", origin)
                        return
                    }
                    val safeUrl = body.url?.takeIf { FirefoxBridgeSecurity.isValidHttpUrl(it) }
                    val ack = delegate.onReportUsage(body.copy(domain = normalized, url = safeUrl))
                    writeHttpJson(output, 200, "OK", json.encodeToString(ack), origin)
                }
                else -> {
                    writeError(output, 404, "Not Found", "not_found", "Unknown endpoint.", origin)
                }
            }
        } catch (_: kotlinx.serialization.SerializationException) {
            writeError(output, 400, "Bad Request", "invalid_json", "Invalid JSON request body.", origin)
        } catch (_: IllegalArgumentException) {
            writeError(output, 400, "Bad Request", "invalid_request", "Invalid request parameters.", origin)
        } catch (_: Throwable) {
            writeError(output, 500, "Internal Server Error", "internal_error", "Bridge request failed.", origin)
        }
    }

    private fun handleWebSocketUpgrade(
        socket: Socket,
        input: InputStream,
        output: OutputStream,
        req: HttpRequest,
        origin: String,
    ) {
        if (req.method != "GET") {
            writeMethodNotAllowed(output, "GET", origin)
            return
        }
        val upgrade = req.singleHeader("upgrade")
        val connection = req.singleHeader("connection")
        val wsKey = req.singleHeader("sec-websocket-key")
        val wsVersion = req.singleHeader("sec-websocket-version")
        val hasUpgradeToken = connection != null &&
            connection.split(',').any { it.trim().equals("upgrade", ignoreCase = true) }
        if (!upgrade.equals("websocket", ignoreCase = true) ||
            !hasUpgradeToken ||
            wsKey.isNullOrBlank() ||
            wsVersion != "13"
        ) {
            writeError(output, 400, "Bad Request", "invalid_websocket", "Invalid WebSocket upgrade headers.", origin)
            return
        }

        val acceptKey = FirefoxBridgeSecurity.computeWebSocketAcceptKey(wsKey)
        val handshake = buildString {
            append("HTTP/1.1 101 Switching Protocols\r\n")
            append("Upgrade: websocket\r\n")
            append("Connection: Upgrade\r\n")
            append("Sec-WebSocket-Accept: ").append(acceptKey).append("\r\n")
            append("X-Content-Type-Options: nosniff\r\n")
            append("\r\n")
        }
        output.write(handshake.toByteArray(Charsets.ISO_8859_1))
        output.flush()

        // First frame must authenticate within WS_AUTH_TIMEOUT_MS.
        socket.soTimeout = WS_AUTH_TIMEOUT_MS
        var authenticated = false
        var verifiedTokenHash: String? = null
        while (running.get() && !socket.isClosed) {
            val frame = try {
                readWsFrame(input)
            } catch (_: SocketTimeoutException) {
                if (!authenticated) {
                    sendWsClose(output, 4401, "Authentication timeout")
                } else {
                    sendWsClose(output, 1000, "Idle timeout")
                }
                break
            } catch (_: WsProtocolException) {
                sendWsClose(output, 1002, "Protocol error")
                break
            } catch (_: WsTooBigException) {
                sendWsClose(output, 1009, "Message too large")
                break
            } catch (_: EOFException) {
                break
            } catch (_: IOException) {
                break
            } ?: break

            when (frame.opcode) {
                0x8 -> {
                    sendWsClose(output, 1000, "")
                    break
                }
                0x9 -> {
                    // RFC 6455 section 5.5 caps control frame payloads at 125 bytes.
                    if (frame.payload.size > 125) {
                        sendWsClose(output, 1002, "Ping payload too large")
                        break
                    }
                    sendWsFrame(output, 0xA, frame.payload)
                }
                0xA -> {
                    // Ignore pong frames.
                }
                0x1 -> {
                    if (!requestLimiter.tryAcquire()) {
                        sendWsJson(
                            output,
                            json.encodeToString(
                                BridgeErrorResponse(code = "rate_limited", message = "Too many messages; retry shortly."),
                            ),
                        )
                        continue
                    }
                    val text = try {
                        decodeStrictUtf8(frame.payload)
                    } catch (_: CharacterCodingException) {
                        sendWsClose(output, 1007, "Invalid UTF-8")
                        break
                    }
                    val parsed = try {
                        json.decodeFromString<BridgeWsRequest>(text)
                    } catch (_: Throwable) {
                        sendWsJson(
                            output,
                            json.encodeToString(BridgeErrorResponse(code = "invalid_json", message = "Invalid JSON message.")),
                        )
                        if (!authenticated) {
                            sendWsClose(output, 4401, "Unauthorized")
                            break
                        }
                        continue
                    }

                    if (!authenticated) {
                        val config = delegate.currentConfig()
                        if (parsed.type != "auth" || authFailLimiter.isLimited() ||
                            !FirefoxBridgeSecurity.verifyTokenConstantTime(parsed.token, config.tokenHashHex)
                        ) {
                            if (parsed.type == "auth" && !authFailLimiter.isLimited()) {
                                authFailLimiter.tryAcquire()
                            }
                            sendWsJson(
                                output,
                                json.encodeToString(
                                    BridgeErrorResponse(
                                        id = parsed.id,
                                        code = if (authFailLimiter.isLimited()) "auth_rate_limited" else "unauthorized",
                                        message = "Authentication required.",
                                    ),
                                ),
                            )
                            sendWsClose(output, 4401, "Unauthorized")
                            break
                        }
                        if (!FirefoxBridgeSecurity.isValidOriginHeader(origin, config.pairedOrigin)) {
                            sendWsJson(
                                output,
                                json.encodeToString(
                                    BridgeErrorResponse(id = parsed.id, code = "origin_mismatch", message = "Origin mismatch."),
                                ),
                            )
                            sendWsClose(output, 4403, "Origin mismatch")
                            break
                        }
                        authenticated = true
                        verifiedTokenHash = config.tokenHashHex
                        socket.soTimeout = WS_IDLE_TIMEOUT_MS
                        sendWsJson(
                            output,
                            json.encodeToString(
                                BridgeWsAuthAck(
                                    id = parsed.id,
                                    ok = true,
                                    pairedOrigin = config.pairedOrigin ?: origin,
                                ),
                            ),
                        )
                    } else {
                        val current = delegate.currentConfig()
                        val expectedHash = verifiedTokenHash
                        if (!current.enabled) {
                            sendWsJson(
                                output,
                                json.encodeToString(
                                    BridgeErrorResponse(id = parsed.id, code = "bridge_disabled", message = "Firefox companion bridge is disabled."),
                                ),
                            )
                            sendWsClose(output, 1001, "Bridge disabled")
                            break
                        }
                        if (expectedHash.isNullOrBlank() || current.tokenHashHex != expectedHash) {
                            sendWsJson(
                                output,
                                json.encodeToString(
                                    BridgeErrorResponse(id = parsed.id, code = "unauthorized", message = "Pairing token was revoked or changed."),
                                ),
                            )
                            sendWsClose(output, 4401, "Unauthorized")
                            break
                        }
                        if (!FirefoxBridgeSecurity.isValidOriginHeader(origin, current.pairedOrigin)) {
                            sendWsJson(
                                output,
                                json.encodeToString(
                                    BridgeErrorResponse(id = parsed.id, code = "origin_mismatch", message = "Origin no longer matches pairing."),
                                ),
                            )
                            sendWsClose(output, 4403, "Origin mismatch")
                            break
                        }
                        val responseJson = handleWsMessage(parsed, expectedHash)
                        sendWsJson(output, responseJson)
                    }
                }
                else -> {
                    sendWsClose(output, 1003, "Unsupported frame opcode")
                    break
                }
            }
        }
    }

    private fun handleWsMessage(req: BridgeWsRequest, verifiedTokenHash: String): String {
        return try {
            when (req.type) {
                "heartbeat" -> {
                    val ack = delegate.onHeartbeat(
                        BridgeHeartbeatRequest(
                            browser = req.browser,
                            extensionVersion = req.extensionVersion,
                            profileId = req.profileId,
                        ),
                        verifiedTokenHash,
                    )
                    withId(req.id, json.encodeToJsonElement(ack))
                }
                "status" -> withId(req.id, json.encodeToJsonElement(delegate.onGetStatus()))
                "get_allowances" -> withId(req.id, json.encodeToJsonElement(delegate.onGetAllowances()))
                "check_url" -> {
                    val url = req.url.orEmpty()
                    if (!FirefoxBridgeSecurity.isValidHttpUrl(url)) {
                        json.encodeToString(
                            BridgeErrorResponse(id = req.id, code = "invalid_url", message = "URL must be a valid http or https address."),
                        )
                    } else {
                        withId(req.id, json.encodeToJsonElement(delegate.onCheckUrl(url)))
                    }
                }
                "report_usage" -> {
                    val normalized = FirefoxBridgeSecurity.normalizeWebDomain(req.domain.orEmpty())
                    val duration = req.durationSecs ?: 0
                    if (normalized == null) {
                        json.encodeToString(
                            BridgeErrorResponse(id = req.id, code = "invalid_domain", message = "Domain must be a valid hostname."),
                        )
                    } else if (duration !in 1..FirefoxBridgeSecurity.MAX_USAGE_DURATION_SECS) {
                        json.encodeToString(
                            BridgeErrorResponse(id = req.id, code = "invalid_duration", message = "duration_secs must be between 1 and 3600."),
                        )
                    } else {
                        val safeUrl = req.url?.takeIf { FirefoxBridgeSecurity.isValidHttpUrl(it) }
                        val ack = delegate.onReportUsage(
                            BridgeReportUsageRequest(
                                domain = normalized,
                                durationSecs = duration,
                                url = safeUrl,
                                background = req.background ?: false,
                            ),
                        )
                        withId(req.id, json.encodeToJsonElement(ack))
                    }
                }
                else -> json.encodeToString(
                    BridgeErrorResponse(id = req.id, code = "unknown_type", message = "Unsupported message type."),
                )
            }
        } catch (_: Throwable) {
            json.encodeToString(
                BridgeErrorResponse(id = req.id, code = "internal_error", message = "Bridge request failed."),
            )
        }
    }

    private fun withId(id: Long, element: JsonElement): String {
        val obj = element as? JsonObject ?: return json.encodeToString(
            BridgeErrorResponse(id = id, code = "internal_error", message = "Invalid response payload."),
        )
        val merged = buildJsonObject {
            put("id", JsonPrimitive(id))
            for ((k, v) in obj) {
                put(k, v)
            }
        }
        return json.encodeToString(merged)
    }

    private fun readHttpRequest(input: InputStream): ParsedHttp {
        val headerBytes = ByteArrayOutputStream()
        var matched = 0
        val sentinel = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
        while (matched < 4) {
            val b = input.read()
            if (b == -1) return ParsedHttp.Error(400, "Bad Request", "malformed_http", "Incomplete HTTP request.")
            if (b == 0) return ParsedHttp.Error(400, "Bad Request", "malformed_http", "Invalid null byte in HTTP headers.")
            headerBytes.write(b)
            if (headerBytes.size() > FirefoxBridgeSecurity.MAX_REQUEST_BYTES) {
                return ParsedHttp.Error(431, "Request Header Fields Too Large", "headers_too_large", "HTTP headers exceed size limit.")
            }
            matched = when {
                b == sentinel[matched].toInt() -> matched + 1
                b == '\r'.code -> 1
                else -> 0
            }
        }

        val rawHeaders = headerBytes.toByteArray().toString(Charsets.ISO_8859_1).dropLast(4)
        val lines = rawHeaders.split("\r\n")
        if (lines.isEmpty()) {
            return ParsedHttp.Error(400, "Bad Request", "malformed_http", "Empty HTTP request.")
        }
        val reqParts = lines[0].split(' ')
        if (reqParts.size != 3 || !reqParts[2].startsWith("HTTP/1.")) {
            return ParsedHttp.Error(400, "Bad Request", "malformed_http", "Invalid HTTP request line.")
        }
        val method = reqParts[0].uppercase()
        val target = reqParts[1]
        if (!target.startsWith("/")) {
            return ParsedHttp.Error(400, "Bad Request", "malformed_http", "Invalid request target.")
        }
        val path = target.substringBefore('?')
        val query = if ('?' in target) target.substringAfter('?') else null

        val headers = LinkedHashMap<String, MutableList<String>>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            val colon = line.indexOf(':')
            if (colon <= 0) {
                return ParsedHttp.Error(400, "Bad Request", "malformed_http", "Invalid HTTP header line.")
            }
            val name = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()
            headers.getOrPut(name) { mutableListOf() }.add(value)
        }

        // Reject ambiguous duplicate security-sensitive headers.
        for (sensitive in listOf("host", "origin", "authorization", "content-length")) {
            if ((headers[sensitive]?.size ?: 0) > 1) {
                return ParsedHttp.Error(400, "Bad Request", "duplicate_header", "Duplicate $sensitive header.")
            }
        }
        if (headers.containsKey("transfer-encoding")) {
            return ParsedHttp.Error(400, "Bad Request", "unsupported_encoding", "Chunked transfer encoding is not supported.")
        }

        val contentLength = headers["content-length"]?.firstOrNull()?.let { rawLen ->
            val parsed = rawLen.toIntOrNull()
            if (parsed == null || parsed < 0) {
                return ParsedHttp.Error(400, "Bad Request", "invalid_content_length", "Invalid Content-Length header.")
            }
            if (parsed > FirefoxBridgeSecurity.MAX_REQUEST_BYTES) {
                return ParsedHttp.Error(413, "Payload Too Large", "payload_too_large", "Request body exceeds size limit.")
            }
            parsed
        } ?: 0

        val bodyBytes = ByteArray(contentLength)
        var offset = 0
        while (offset < contentLength) {
            val read = input.read(bodyBytes, offset, contentLength - offset)
            if (read == -1) {
                return ParsedHttp.Error(400, "Bad Request", "incomplete_body", "Incomplete HTTP request body.")
            }
            offset += read
        }

        val body = try {
            bodyBytes.toString(Charsets.UTF_8)
        } catch (_: Throwable) {
            return ParsedHttp.Error(400, "Bad Request", "invalid_utf8", "Request body is not valid UTF-8.")
        }

        return ParsedHttp.Ok(HttpRequest(method, path, query, headers, body))
    }

    private fun readWsFrame(input: InputStream): WsFrame? {
        val b0 = input.read()
        if (b0 == -1) return null
        val b1 = input.read()
        if (b1 == -1) throw EOFException()

        val fin = (b0 and 0x80) != 0
        val rsv = (b0 and 0x70)
        val opcode = b0 and 0x0F
        val masked = (b1 and 0x80) != 0
        if (!fin || rsv != 0) throw WsProtocolException()
        if (!masked) throw WsProtocolException()

        var length = (b1 and 0x7F)
        if (length == 126) {
            val hi = input.read()
            val lo = input.read()
            if (hi == -1 || lo == -1) throw EOFException()
            length = (hi shl 8) or lo
        } else if (length == 127) {
            throw WsTooBigException()
        }
        if (length > FirefoxBridgeSecurity.MAX_WS_MESSAGE_BYTES) {
            throw WsTooBigException()
        }

        val mask = ByteArray(4)
        readFully(input, mask)
        val payload = ByteArray(length)
        readFully(input, payload)
        for (i in payload.indices) {
            payload[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
        }
        return WsFrame(opcode, payload)
    }

    private fun readFully(input: InputStream, buffer: ByteArray) {
        var offset = 0
        while (offset < buffer.size) {
            val read = input.read(buffer, offset, buffer.size - offset)
            if (read == -1) throw EOFException()
            offset += read
        }
    }

    private fun sendWsJson(output: OutputStream, jsonText: String) {
        sendWsFrame(output, 0x1, jsonText.toByteArray(Charsets.UTF_8))
    }

    private fun sendWsClose(output: OutputStream, code: Int, reason: String) {
        val reasonBytes = reason.toByteArray(Charsets.UTF_8)
        val payload = ByteArray(2 + reasonBytes.size)
        payload[0] = ((code ushr 8) and 0xFF).toByte()
        payload[1] = (code and 0xFF).toByte()
        System.arraycopy(reasonBytes, 0, payload, 2, reasonBytes.size)
        runCatching { sendWsFrame(output, 0x8, payload) }
    }

    private fun sendWsFrame(output: OutputStream, opcode: Int, payload: ByteArray) {
        val out = ByteArrayOutputStream()
        out.write(0x80 or (opcode and 0x0F))
        when {
            payload.size <= 125 -> out.write(payload.size)
            payload.size <= 65535 -> {
                out.write(126)
                out.write((payload.size ushr 8) and 0xFF)
                out.write(payload.size and 0xFF)
            }
            else -> throw WsTooBigException()
        }
        out.write(payload)
        output.write(out.toByteArray())
        output.flush()
    }

    private fun writeCorsPreflight(output: OutputStream, allowedOrigin: String) {
        val response = buildString {
            append("HTTP/1.1 204 No Content\r\n")
            append("Access-Control-Allow-Origin: ").append(allowedOrigin).append("\r\n")
            append("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n")
            append("Access-Control-Allow-Headers: Authorization, Content-Type\r\n")
            append("Access-Control-Max-Age: 600\r\n")
            append("Vary: Origin\r\n")
            append("X-Content-Type-Options: nosniff\r\n")
            append("Cache-Control: no-store\r\n")
            append("Connection: close\r\n")
            append("\r\n")
        }
        output.write(response.toByteArray(Charsets.ISO_8859_1))
        output.flush()
    }

    private fun writeMethodNotAllowed(output: OutputStream, allow: String, origin: String) {
        writeError(
            output = output,
            statusCode = 405,
            statusText = "Method Not Allowed",
            code = "method_not_allowed",
            message = "HTTP method not allowed for this endpoint.",
            allowedOrigin = origin,
            extraHeaders = mapOf("Allow" to allow),
        )
    }

    private fun writeError(
        output: OutputStream,
        statusCode: Int,
        statusText: String,
        code: String,
        message: String,
        allowedOrigin: String?,
        extraHeaders: Map<String, String> = emptyMap(),
    ) {
        writeHttpJson(
            output = output,
            statusCode = statusCode,
            statusText = statusText,
            body = json.encodeToString(BridgeErrorResponse(code = code, message = message)),
            allowedOrigin = allowedOrigin,
            extraHeaders = extraHeaders,
        )
    }

    private fun writeHttpJson(
        output: OutputStream,
        statusCode: Int,
        statusText: String,
        body: String,
        allowedOrigin: String?,
        extraHeaders: Map<String, String> = emptyMap(),
    ) {
        val bodyBytes = body.toByteArray(Charsets.UTF_8)
        val headers = buildString {
            append("HTTP/1.1 ").append(statusCode).append(' ').append(statusText).append("\r\n")
            append("Content-Type: application/json; charset=utf-8\r\n")
            append("Content-Length: ").append(bodyBytes.size).append("\r\n")
            append("X-Content-Type-Options: nosniff\r\n")
            append("Cache-Control: no-store\r\n")
            if (allowedOrigin != null) {
                append("Access-Control-Allow-Origin: ").append(allowedOrigin).append("\r\n")
                append("Vary: Origin\r\n")
            }
            for ((k, v) in extraHeaders) {
                append(k).append(": ").append(v).append("\r\n")
            }
            append("Connection: close\r\n")
            append("\r\n")
        }
        output.write(headers.toByteArray(Charsets.ISO_8859_1))
        output.write(bodyBytes)
        output.flush()
    }

    private data class HttpRequest(
        val method: String,
        val path: String,
        val query: String?,
        val headers: Map<String, List<String>>,
        val body: String,
    ) {
        fun singleHeader(name: String): String? = headers[name.lowercase()]?.firstOrNull()
    }

    private sealed interface ParsedHttp {
        data class Ok(val request: HttpRequest) : ParsedHttp
        data class Error(val statusCode: Int, val statusText: String, val code: String, val message: String) : ParsedHttp
    }

    private data class WsFrame(val opcode: Int, val payload: ByteArray)
    private class WsProtocolException : Exception()
    private class WsTooBigException : Exception()

    private fun decodeStrictUtf8(bytes: ByteArray): String =
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()

    companion object {
        private const val HTTP_READ_TIMEOUT_MS = 5000
        private const val WS_AUTH_TIMEOUT_MS = 3000
        private const val WS_IDLE_TIMEOUT_MS = 60_000
        private const val MAX_WS_CONNECTIONS = 4
    }
}
