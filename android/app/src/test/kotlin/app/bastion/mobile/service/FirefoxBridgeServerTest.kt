package app.bastion.mobile.service

import app.bastion.mobile.core.BridgeAllowanceStatus
import app.bastion.mobile.core.BridgeAllowancesResponse
import app.bastion.mobile.core.BridgeCheckUrlResponse
import app.bastion.mobile.core.BridgeHeartbeatRequest
import app.bastion.mobile.core.BridgeHeartbeatResponse
import app.bastion.mobile.core.BridgePairResult
import app.bastion.mobile.core.BridgeReportUsageRequest
import app.bastion.mobile.core.BridgeStatusResponse
import app.bastion.mobile.core.BridgeUsageAckResponse
import app.bastion.mobile.core.FirefoxBridgeConfig
import app.bastion.mobile.core.FirefoxBridgeDelegate
import app.bastion.mobile.core.FirefoxBridgeSecurity
import app.bastion.mobile.core.SlidingWindowRateLimiter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import java.security.SecureRandom
import java.util.Base64

class FirefoxBridgeServerTest {
    private val extA = "moz-extension://11111111-2222-3333-4444-555555555555"
    private val extB = "moz-extension://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

    private class FakeDelegate(token: String) : FirefoxBridgeDelegate {
        @Volatile
        var enabled = true

        @Volatile
        var tokenHash: String? = FirefoxBridgeSecurity.hashToken(token)

        @Volatile
        var pairedOrigin: String? = null

        @Volatile
        var heartbeatCalls = 0
        val recordedUsage = mutableListOf<BridgeReportUsageRequest>()

        override fun currentConfig(): FirefoxBridgeConfig = FirefoxBridgeConfig(
            enabled = enabled,
            port = FirefoxBridgeSecurity.DEFAULT_PORT,
            tokenHashHex = tokenHash,
            pairedOrigin = pairedOrigin,
        )

        override fun pairOrigin(origin: String, expectedTokenHash: String): BridgePairResult {
            if (!enabled || tokenHash != expectedTokenHash) {
                return BridgePairResult.TokenRevoked("Token revoked.")
            }
            val existing = pairedOrigin
            if (existing != null && existing != origin) {
                return BridgePairResult.OriginMismatch("Already paired to another extension.")
            }
            pairedOrigin = origin
            return BridgePairResult.Paired(origin)
        }

        override fun onHeartbeat(
            request: BridgeHeartbeatRequest,
            expectedTokenHash: String,
        ): BridgeHeartbeatResponse {
            if (enabled && tokenHash == expectedTokenHash) {
                heartbeatCalls += 1
            }
            return BridgeHeartbeatResponse(
                serverTime = "2026-12-30T00:00:00Z",
                activeWebBlocks = true,
                nextHeartbeatSecs = 5,
                vpnRunning = true,
                accessibilityActive = false,
            )
        }

        override fun onGetStatus(): BridgeStatusResponse = BridgeStatusResponse(
            daemonVersion = "0.1.0-test",
            activeWebBlocks = true,
            activeBlockCount = 1,
            lockedBlockCount = 1,
            vpnRunning = true,
            accessibilityActive = false,
            serverTime = "2026-12-30T00:00:00Z",
            allowances = listOf(
                BridgeAllowanceStatus(
                    blockId = "blk-1",
                    blockName = "No Shorts",
                    date = "2026-12-30",
                    dailyLimitSecs = 600,
                    usedSecs = 120,
                    remainingSecs = 480,
                    exhausted = false,
                ),
            ),
        )

        override fun onGetAllowances(): BridgeAllowancesResponse = BridgeAllowancesResponse(
            allowances = onGetStatus().allowances,
        )

        override fun onCheckUrl(url: String): BridgeCheckUrlResponse {
            val blocked = url.contains("youtube.com/shorts")
            return BridgeCheckUrlResponse(
                url = url,
                blocked = blocked,
                matchedBlocks = if (blocked) listOf("blk-shorts") else emptyList(),
                matchedBlockNames = if (blocked) listOf("No Shorts") else emptyList(),
            )
        }

        override fun onReportUsage(request: BridgeReportUsageRequest): BridgeUsageAckResponse {
            recordedUsage.add(request)
            return BridgeUsageAckResponse(recordedSecs = request.durationSecs, triggeredBlocks = emptyList())
        }
    }

    private data class RawHttpResponse(
        val statusCode: Int,
        val headers: Map<String, String>,
        val body: String,
    )

    private fun sendRawHttp(port: Int, rawRequest: String): RawHttpResponse {
        Socket("127.0.0.1", port).use { socket ->
            socket.soTimeout = 3000
            val out = socket.getOutputStream()
            out.write(rawRequest.toByteArray(Charsets.UTF_8))
            out.flush()
            val raw = socket.getInputStream().readBytes().toString(Charsets.UTF_8)
            val split = raw.indexOf("\r\n\r\n")
            val head = if (split >= 0) raw.substring(0, split) else raw
            val body = if (split >= 0) raw.substring(split + 4) else ""
            val lines = head.split("\r\n")
            val statusCode = lines.first().split(' ')[1].toInt()
            val headers = lines.drop(1).associate { line ->
                line.substringBefore(':').trim().lowercase() to line.substringAfter(':').trim()
            }
            return RawHttpResponse(statusCode, headers, body)
        }
    }

    private fun buildHttp(
        method: String,
        target: String,
        port: Int,
        host: String = "127.0.0.1:$port",
        origin: String? = extA,
        auth: String? = null,
        body: String = "",
        extraHeaders: List<String> = emptyList(),
    ): String {
        val bodyBytes = body.toByteArray(Charsets.UTF_8)
        return buildString {
            append("$method $target HTTP/1.1\r\n")
            if (host.isNotEmpty()) append("Host: $host\r\n")
            if (origin != null) append("Origin: $origin\r\n")
            if (auth != null) append("Authorization: $auth\r\n")
            if (bodyBytes.isNotEmpty()) {
                append("Content-Type: application/json\r\n")
                append("Content-Length: ${bodyBytes.size}\r\n")
            }
            for (h in extraHeaders) append("$h\r\n")
            append("\r\n")
            append(body)
        }
    }

    private fun sendMaskedWsFrame(out: OutputStream, opcode: Int, payload: ByteArray) {
        val mask = ByteArray(4).also { SecureRandom().nextBytes(it) }
        val frame = ByteArrayOutputStream()
        frame.write(0x80 or (opcode and 0x0F))
        when {
            payload.size <= 125 -> frame.write(0x80 or payload.size)
            payload.size <= 65535 -> {
                frame.write(0x80 or 126)
                frame.write((payload.size ushr 8) and 0xFF)
                frame.write(payload.size and 0xFF)
            }
        }
        frame.write(mask)
        for (i in payload.indices) {
            frame.write(payload[i].toInt() xor mask[i % 4].toInt())
        }
        out.write(frame.toByteArray())
        out.flush()
    }

    private fun sendMaskedWsText(out: OutputStream, text: String) {
        sendMaskedWsFrame(out, 0x1, text.toByteArray(Charsets.UTF_8))
    }

    private fun readWsFrame(input: InputStream): Pair<Int, ByteArray> {
        val b0 = input.read()
        val b1 = input.read()
        val opcode = b0 and 0x0F
        var len = b1 and 0x7F
        if (len == 126) {
            len = (input.read() shl 8) or input.read()
        }
        val buf = ByteArray(len)
        var off = 0
        while (off < len) {
            val r = input.read(buf, off, len - off)
            if (r == -1) break
            off += r
        }
        return opcode to buf
    }

    private fun readWsText(input: InputStream): Pair<Int, String> {
        val (op, buf) = readWsFrame(input)
        return op to buf.toString(Charsets.UTF_8)
    }

    private fun openWs(port: Int, wsKey: String, origin: String = extA): Pair<Socket, InputStream> {
        val socket = Socket("127.0.0.1", port)
        socket.soTimeout = 3000
        val upgrade = buildString {
            append("GET /v1/ws HTTP/1.1\r\n")
            append("Host: 127.0.0.1:$port\r\n")
            append("Origin: $origin\r\n")
            append("Upgrade: websocket\r\n")
            append("Connection: Upgrade\r\n")
            append("Sec-WebSocket-Key: $wsKey\r\n")
            append("Sec-WebSocket-Version: 13\r\n\r\n")
        }
        socket.getOutputStream().write(upgrade.toByteArray(Charsets.ISO_8859_1))
        socket.getOutputStream().flush()
        val input = socket.getInputStream()
        val headerBuf = ByteArrayOutputStream()
        var matched = 0
        val end = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
        while (matched < 4) {
            val b = input.read()
            headerBuf.write(b)
            matched = if (b == end[matched].toInt()) matched + 1 else if (b == '\r'.code) 1 else 0
        }
        assertTrue(headerBuf.toString(Charsets.ISO_8859_1).startsWith("HTTP/1.1 101"))
        return socket to input
    }

    @Test
    fun bindsStrictlyToLoopbackAndEnforcesAuthHostOriginAndPathBlocking() {
        val token = FirefoxBridgeSecurity.generateToken()
        val delegate = FakeDelegate(token)
        val server = FirefoxBridgeServer(delegate = delegate, requestedPort = 0, allowEphemeralPort = true)
        server.start()
        try {
            val port = server.boundPort
            assertTrue(server.boundAddress!!.isLoopbackAddress)
            assertEquals("127.0.0.1", server.boundAddress!!.hostAddress)

            // Reject missing/wrong token (401)
            assertEquals(401, sendRawHttp(port, buildHttp("GET", "/v1/status", port)).statusCode)
            assertEquals(401, sendRawHttp(port, buildHttp("GET", "/v1/status", port, auth = "Bearer wrong")).statusCode)

            // Reject token in query string (400)
            assertEquals(400, sendRawHttp(port, buildHttp("GET", "/v1/status?token=$token", port)).statusCode)

            // Reject wrong Host (403)
            assertEquals(403, sendRawHttp(port, buildHttp("GET", "/v1/status", port, host = "evil.example:$port", auth = "Bearer $token")).statusCode)
            assertEquals(403, sendRawHttp(port, buildHttp("GET", "/v1/status", port, host = "192.168.1.5:$port", auth = "Bearer $token")).statusCode)

            // Reject missing or wrong Origin (403)
            assertEquals(403, sendRawHttp(port, buildHttp("GET", "/v1/status", port, origin = null, auth = "Bearer $token")).statusCode)
            assertEquals(403, sendRawHttp(port, buildHttp("GET", "/v1/status", port, origin = "https://evil.example", auth = "Bearer $token")).statusCode)

            // Reject duplicate Host header (400)
            assertEquals(
                400,
                sendRawHttp(
                    port,
                    buildHttp("GET", "/v1/status", port, auth = "Bearer $token", extraHeaders = listOf("Host: 127.0.0.1:$port")),
                ).statusCode,
            )

            // CORS preflight echoes validated origin, never wildcard
            val preflight = sendRawHttp(port, buildHttp("OPTIONS", "/v1/check-url", port, origin = extA))
            assertEquals(204, preflight.statusCode)
            assertEquals(extA, preflight.headers["access-control-allow-origin"])

            // Pair extA (pins origin)
            val pairRes = sendRawHttp(port, buildHttp("POST", "/v1/pair", port, origin = extA, auth = "Bearer $token", body = "{}"))
            assertEquals(200, pairRes.statusCode)
            assertTrue(pairRes.body.contains(extA))

            // Second extension origin rejected after pairing (403)
            assertEquals(403, sendRawHttp(port, buildHttp("GET", "/v1/status", port, origin = extB, auth = "Bearer $token")).statusCode)
            assertEquals(403, sendRawHttp(port, buildHttp("POST", "/v1/pair", port, origin = extB, auth = "Bearer $token", body = "{}")).statusCode)

            // URL-path blocking works
            val blocked = sendRawHttp(
                port,
                buildHttp("POST", "/v1/check-url", port, origin = extA, auth = "Bearer $token", body = """{"url":"https://youtube.com/shorts/abc"}"""),
            )
            assertEquals(200, blocked.statusCode)
            assertTrue(blocked.body.contains("\"blocked\":true"))
            assertTrue(blocked.body.contains("No Shorts"))

            val allowed = sendRawHttp(
                port,
                buildHttp("POST", "/v1/check-url", port, origin = extA, auth = "Bearer $token", body = """{"url":"https://youtube.com/watch?v=1"}"""),
            )
            assertEquals(200, allowed.statusCode)
            assertTrue(allowed.body.contains("\"blocked\":false"))

            // Heartbeat, status, and allowances payloads
            val hb = sendRawHttp(
                port,
                buildHttp("POST", "/v1/heartbeat", port, origin = extA, auth = "Bearer $token", body = """{"browser":"firefox-android","extension_version":"0.1.0"}"""),
            )
            assertEquals(200, hb.statusCode)
            assertTrue(hb.body.contains("\"type\":\"heartbeat_ack\""))
            assertTrue(hb.body.contains("\"vpn_running\":true"))
            assertEquals(1, delegate.heartbeatCalls)

            val statusRes = sendRawHttp(port, buildHttp("GET", "/v1/status", port, origin = extA, auth = "Bearer $token"))
            assertEquals(200, statusRes.statusCode)
            assertTrue(statusRes.body.contains("\"daemon_version\":\"0.1.0-test\""))
            assertTrue(statusRes.body.contains("\"locked_block_count\":1"))
            assertTrue(statusRes.body.contains("\"No Shorts\""))

            val allowancesRes = sendRawHttp(port, buildHttp("GET", "/v1/allowances", port, origin = extA, auth = "Bearer $token"))
            assertEquals(200, allowancesRes.statusCode)
            assertTrue(allowancesRes.body.contains("\"remaining_secs\":480"))

            // Active tab usage reporting forwards url and validates bounds
            val usageOk = sendRawHttp(
                port,
                buildHttp("POST", "/v1/report-usage", port, origin = extA, auth = "Bearer $token", body = """{"domain":"YouTube.COM","duration_secs":15,"url":"https://youtube.com/shorts/abc"}"""),
            )
            assertEquals(200, usageOk.statusCode)
            assertEquals("youtube.com", delegate.recordedUsage.single().domain)
            assertEquals(15, delegate.recordedUsage.single().durationSecs)
            assertEquals("https://youtube.com/shorts/abc", delegate.recordedUsage.single().url)

            val usageBad = sendRawHttp(
                port,
                buildHttp("POST", "/v1/report-usage", port, origin = extA, auth = "Bearer $token", body = """{"domain":"youtube.com","duration_secs":99999}"""),
            )
            assertEquals(400, usageBad.statusCode)

            // Oversized payload rejected (413)
            val hugeReq = "POST /v1/check-url HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nOrigin: $extA\r\nAuthorization: Bearer $token\r\nContent-Length: 999999\r\n\r\n"
            assertEquals(413, sendRawHttp(port, hugeReq).statusCode)
        } finally {
            server.stop()
        }
    }

    @Test
    fun enforcesRateLimitingAndReturns429() {
        val token = FirefoxBridgeSecurity.generateToken()
        val delegate = FakeDelegate(token)
        val server = FirefoxBridgeServer(
            delegate = delegate,
            requestedPort = 0,
            allowEphemeralPort = true,
            requestLimiter = SlidingWindowRateLimiter(maxRequests = 2, windowMs = 60_000L),
        )
        server.start()
        try {
            val port = server.boundPort
            assertEquals(200, sendRawHttp(port, buildHttp("GET", "/v1/status", port, auth = "Bearer $token")).statusCode)
            assertEquals(200, sendRawHttp(port, buildHttp("GET", "/v1/status", port, auth = "Bearer $token")).statusCode)
            val limited = sendRawHttp(port, buildHttp("GET", "/v1/status", port, auth = "Bearer $token"))
            assertEquals(429, limited.statusCode)
            assertTrue(limited.headers.containsKey("retry-after"))
        } finally {
            server.stop()
        }
    }

    @Test
    fun webSocketRequiresPairingRevokesLiveSessionsAndClosesOnStop() {
        val token = FirefoxBridgeSecurity.generateToken()
        val delegate = FakeDelegate(token)
        val server = FirefoxBridgeServer(delegate = delegate, requestedPort = 0, allowEphemeralPort = true)
        server.start()
        try {
            val port = server.boundPort
            val wsKey = Base64.getEncoder().encodeToString("0123456789abcdef".toByteArray())

            // Unpaired WS rejected (403 not_paired)
            val unpairedUpgrade = buildString {
                append("GET /v1/ws HTTP/1.1\r\n")
                append("Host: 127.0.0.1:$port\r\n")
                append("Origin: $extA\r\n")
                append("Upgrade: websocket\r\n")
                append("Connection: Upgrade\r\n")
                append("Sec-WebSocket-Key: $wsKey\r\n")
                append("Sec-WebSocket-Version: 13\r\n\r\n")
            }
            val unpairedRes = sendRawHttp(port, unpairedUpgrade)
            assertEquals(403, unpairedRes.statusCode)
            assertTrue(unpairedRes.body.contains("not_paired"))

            // Pin origin before testing live WS flows
            delegate.pairedOrigin = extA

            // Wrong Origin rejected at upgrade
            val badUpgrade = buildString {
                append("GET /v1/ws HTTP/1.1\r\n")
                append("Host: 127.0.0.1:$port\r\n")
                append("Origin: https://evil.example\r\n")
                append("Upgrade: websocket\r\n")
                append("Connection: Upgrade\r\n")
                append("Sec-WebSocket-Key: $wsKey\r\n")
                append("Sec-WebSocket-Version: 13\r\n\r\n")
            }
            assertEquals(403, sendRawHttp(port, badUpgrade).statusCode)

            // Oversized ping payload rejected with close 1002
            openWs(port, wsKey).let { (socket, input) ->
                socket.use {
                    sendMaskedWsFrame(it.getOutputStream(), 0x9, ByteArray(126))
                    val (op, payload) = readWsFrame(input)
                    assertEquals(0x8, op)
                    val code = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
                    assertEquals(1002, code)
                }
            }

            // Invalid UTF-8 text payload rejected with close 1007
            openWs(port, wsKey).let { (socket, input) ->
                socket.use {
                    sendMaskedWsFrame(it.getOutputStream(), 0x1, byteArrayOf(0xFF.toByte(), 0xFE.toByte()))
                    val (op, payload) = readWsFrame(input)
                    assertEquals(0x8, op)
                    val code = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
                    assertEquals(1007, code)
                }
            }

            // Unauthenticated WS check_url rejected
            openWs(port, wsKey).let { (socket, input) ->
                socket.use {
                    sendMaskedWsText(it.getOutputStream(), """{"id":1,"type":"check_url","url":"https://youtube.com/shorts/1"}""")
                    val (op, msg) = readWsText(input)
                    assertEquals(0x1, op)
                    assertTrue(msg.contains("unauthorized"))
                }
            }

            // Authenticated WS rejects subsequent message after token revocation
            openWs(port, wsKey).let { (socket, input) ->
                socket.use {
                    sendMaskedWsText(it.getOutputStream(), """{"id":1,"type":"auth","token":"$token"}""")
                    val (authOp, authMsg) = readWsText(input)
                    assertEquals(0x1, authOp)
                    assertTrue(authMsg.contains("\"type\":\"auth_ack\""))

                    sendMaskedWsText(it.getOutputStream(), """{"id":2,"type":"check_url","url":"https://youtube.com/shorts/99"}""")
                    val (checkOp, checkMsg) = readWsText(input)
                    assertEquals(0x1, checkOp)
                    assertTrue(checkMsg.contains("\"id\":2"))
                    assertTrue(checkMsg.contains("\"blocked\":true"))

                    delegate.tokenHash = null
                    sendMaskedWsText(it.getOutputStream(), """{"id":3,"type":"check_url","url":"https://youtube.com/shorts/100"}""")
                    val (revokedOp, revokedMsg) = readWsText(input)
                    assertEquals(0x1, revokedOp)
                    assertTrue(revokedMsg.contains("unauthorized"))
                }
            }

            // stop() immediately closes open WS client sockets
            delegate.tokenHash = FirefoxBridgeSecurity.hashToken(token)
            val (liveSocket, liveInput) = openWs(port, wsKey)
            liveSocket.use {
                sendMaskedWsText(it.getOutputStream(), """{"id":1,"type":"auth","token":"$token"}""")
                val (_, authMsg) = readWsText(liveInput)
                assertTrue(authMsg.contains("auth_ack"))
                server.stop()
                assertEquals(-1, liveInput.read())
            }
        } finally {
            server.stop()
        }
    }
}
