package com.flutterguard.cli

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.ArrayDeque
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Consent-gated CLI telemetry, driven through the same [runMain] wrapper that
 * production `main` uses. Transport proof is a real JDK HttpServer on loopback:
 * no mock-only assertions, no production URI ever contacted.
 */
class TelemetryTest {

    private data class Run(val code: Int, val out: String, val err: String, val console: String)

    private data class Record(
        val method: String,
        val path: String,
        val query: String?,
        val contentType: String?,
        val headers: Map<String, List<String>>,
        val body: ByteArray,
    )

    private class Capture(status: Int = 204, private val hang: Boolean = false) : AutoCloseable {
        val requests = CopyOnWriteArrayList<Record>()
        val server: HttpServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)

        init {
            server.createContext("/api/events") { ex: HttpExchange ->
                requests.add(
                    Record(
                        ex.requestMethod,
                        ex.requestURI.path,
                        ex.requestURI.query,
                        ex.requestHeaders.getFirst("Content-Type"),
                        ex.requestHeaders.toMap(),
                        ex.requestBody.readBytes(),
                    ),
                )
                if (!hang) {
                    ex.sendResponseHeaders(status, -1)
                    ex.close()
                }
            }
            server.start()
        }

        val uri: URI get() = URI.create("http://127.0.0.1:${server.address.port}/api/events")

        override fun close() = server.stop(0)
    }

    private class Fixture(
        val dir: Path,
        var terminal: Boolean = false,
        var ci: Boolean = false,
        var transport: (ByteArray) -> Unit = {},
        answers: List<String?> = emptyList(),
    ) {
        val out = StringBuilder()
        val err = StringBuilder()
        val console = StringBuilder()
        private val queue = ArrayDeque<String?>(answers)
        var reads = 0
            private set

        fun queue(vararg answers: String?) = answers.forEach { queue.addLast(it) }

        fun deps() = CliDeps(
            out = out,
            err = err,
            console = console,
            readLine = { reads++; queue.pollFirst() },
            isTerminal = { terminal },
            isCi = { ci },
            configHome = dir,
            transport = transport,
        )

        fun run(vararg args: String): Run {
            out.setLength(0)
            err.setLength(0)
            console.setLength(0)
            val code = runMain(arrayOf(*args), deps())
            return Run(code, out.toString(), err.toString(), console.toString())
        }

        fun scanArgs(tag: String = "a", gated: Boolean = false, sarif: Boolean = false): Array<String> {
            val apk = SyntheticApk.build(dir.toFile(), name = "$tag.apk")
            val args = mutableListOf("scan", apk.path, "--json", dir.resolve("$tag.json").toString())
            if (sarif) args += listOf("--sarif", dir.resolve("$tag.sarif").toString())
            if (gated) args += listOf("--fail-on", "confirmed")
            return args.toTypedArray()
        }
    }

    private fun <T> withFixtureResult(block: (Fixture) -> T): T {
        val dir = Files.createTempDirectory("fg-telemetry")
        try {
            return block(Fixture(dir))
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    private fun withFixture(block: (Fixture) -> Unit) = withFixtureResult(block)

    private fun consentFile(dir: Path): Path = configFile(dir)

    private fun writeConsent(dir: Path, text: String) {
        val file = consentFile(dir)
        Files.createDirectories(file.parent)
        Files.writeString(file, text, StandardCharsets.UTF_8)
    }

    private fun optIn(dir: Path) = writeConsent(dir, """{"version":1,"consent":true}""")

    private fun onlyConfig(dir: Path): List<String> =
        Files.list(dir.resolve("flutterguard")).use { it.map { p -> p.fileName.toString() }.toList() }

    private fun assertExactEvent(body: ByteArray) {
        val text = String(body, StandardCharsets.UTF_8)
        assertEquals(EVENT_JSON, text)
        for (marker in listOf("fixture", "com.example", ".apk", ".json", "gate", "finding", "CONFIRMED", "/tmp")) {
            assertFalse("event body leaked $marker", text.contains(marker, ignoreCase = true))
        }
    }

    @Test
    fun productionConstantsArePinned() {
        assertEquals("https://flutterguard.dev/api/events", PRODUCTION_URI)
        assertEquals(1, POLICY_VERSION)
        assertEquals("{\"schema\":1,\"event\":\"cli.completed\"}", EVENT_JSON)
        assertArrayEquals("{\"schema\":1,\"event\":\"cli.completed\"}".toByteArray(StandardCharsets.UTF_8), EVENT_BODY)
        assertEquals(
            Paths.get("/tmp/fg-xdg/flutterguard/analytics.json"),
            configFile(Paths.get("/tmp/fg-xdg")),
        )
        assertEquals(
            Paths.get("/home/me/.config/flutterguard/analytics.json"),
            configFile(configDirFrom(null, "/home/me")),
        )
    }

    @Test
    fun ciEnvPredicateRecognizesBothFlags() {
        assertTrue(ciFromEnv { if (it == "CI") "true" else null })
        assertTrue(ciFromEnv { if (it == "GITHUB_ACTIONS") "TRUE" else null })
        assertFalse(ciFromEnv { if (it == "CI") "false" else null })
        assertFalse(ciFromEnv { null })
    }

    @Test
    fun firstPromptYesPersistsAndSendsExactBodyOnce() = withFixture { f ->
        Capture().use { cap ->
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            f.queue("yes")
            val r = f.run(*f.scanArgs())

            assertEquals(0, r.code)
            assertEquals("", r.out)
            assertTrue("prompt must reach the console writer: ${r.console}", r.console.contains("Allow? [y/N]"))
            assertFalse("prompt must not leak into out", r.out.contains("Allow"))
            assertFalse("prompt must not leak into err", r.err.contains("Allow"))
            assertEquals(1, cap.requests.size)
            val req = cap.requests[0]
            assertEquals("POST", req.method)
            assertEquals("/api/events", req.path)
            assertEquals(null, req.query)
            assertEquals("application/json", req.contentType)
            assertFalse("no app identity header", req.headers.keys.any { it.equals("Authorization", true) || it.startsWith("X-FG", true) })
            assertExactEvent(req.body)
            assertEquals("""{"version":1,"consent":true}""", Files.readString(consentFile(f.dir)))
        }
    }

    @Test
    fun firstPromptShortYesAndGatedExitOneStillSendOnce() = withFixture { f ->
        Capture().use { cap ->
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            f.queue("y")
            val r = f.run(*f.scanArgs("g", gated = true))
            assertEquals(1, r.code)
            assertTrue("gate text unchanged: ${r.err}", r.err.contains("gate:"))
            assertEquals("", r.out)
            assertEquals(1, cap.requests.size)
        }
    }

    @Test
    fun firstPromptNoPersistsDenialAndSendsNothing() = withFixture { f ->
        Capture().use { cap ->
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            f.queue("no")
            val r = f.run(*f.scanArgs())
            assertEquals(0, r.code)
            assertEquals(0, cap.requests.size)
            assertTrue(r.console.contains("Allow"))
            assertEquals("""{"version":1,"consent":false}""", Files.readString(consentFile(f.dir)))
        }
    }

    @Test
    fun eofDefaultsToNo() = withFixture { f ->
        Capture().use { cap ->
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            val r = f.run(*f.scanArgs()) // no queued answer => readLine() == null
            assertEquals(0, r.code)
            assertEquals(1, f.reads)
            assertEquals(0, cap.requests.size)
            assertEquals("""{"version":1,"consent":false}""", Files.readString(consentFile(f.dir)))
        }
    }

    @Test
    fun unknownAnswersDefaultToNo() {
        for (answer in listOf("maybe", "", "Y E S", "1")) {
            withFixture { f ->
                Capture().use { cap ->
                    f.terminal = true
                    f.transport = { bytes -> nativePost(cap.uri, bytes) }
                    f.queue(answer)
                    val r = f.run(*f.scanArgs())
                    assertEquals("answer '$answer'", 0, r.code)
                    assertEquals("answer '$answer'", 0, cap.requests.size)
                    assertEquals("answer '$answer'", """{"version":1,"consent":false}""", Files.readString(consentFile(f.dir)))
                }
            }
        }
    }

    @Test
    fun noninteractiveNeverReadsPromptsOrSends() = withFixture { f ->
        Capture().use { cap ->
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            val baseline = f.run(*f.scanArgs("base"))
            f.queue("y") // buffered input must be ignored without a terminal
            val r = f.run(*f.scanArgs("buffered"))
            assertEquals(0, r.code)
            assertEquals(0, f.reads)
            assertEquals("", r.console)
            assertEquals(0, cap.requests.size)
            assertFalse("a scan must not create a preference", Files.exists(consentFile(f.dir)))
            assertEquals(baseline.code, r.code)
            assertEquals(baseline.out, r.out)
            assertEquals(baseline.err, r.err)
        }
    }

    @Test
    fun storedOptInNoninteractiveSendsNothing() = withFixture { f ->
        Capture().use { cap ->
            optIn(f.dir)
            f.terminal = false
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            f.queue("y") // buffered input must be ignored without a terminal
            val r = f.run(*f.scanArgs())
            assertEquals(0, r.code)
            assertEquals("", r.out)
            assertEquals("", r.console)
            assertEquals(0, f.reads)
            assertEquals(0, cap.requests.size)
            assertEquals("""{"version":1,"consent":true}""", Files.readString(consentFile(f.dir)))
        }
    }

    @Test
    fun ciIgnoresStoredOptInEvenWhenTerminal() = withFixture { f ->
        Capture().use { cap ->
            val baseline = f.run(*f.scanArgs("base"))
            optIn(f.dir)
            f.terminal = true
            f.ci = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            f.queue("y")
            val r = f.run(*f.scanArgs("ci"))
            assertEquals(baseline.code, r.code)
            assertEquals(baseline.out, r.out)
            assertEquals(baseline.err, r.err)
            assertEquals("", r.console)
            assertEquals(0, f.reads)
            assertEquals(0, cap.requests.size)
            assertEquals("""{"version":1,"consent":true}""", Files.readString(consentFile(f.dir)))
        }
    }

    @Test
    fun storedOptInInteractiveDoesNotRepromptAndSendsOnce() = withFixture { f ->
        Capture().use { cap ->
            optIn(f.dir)
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            val r = f.run(*f.scanArgs("two", sarif = true))
            assertEquals(0, r.code)
            assertEquals(0, f.reads)
            assertEquals("", r.console)
            assertEquals(1, cap.requests.size)
        }
    }

    @Test
    fun storedOptInGatedScanSendsExactlyOneEvent() = withFixture { f ->
        Capture().use { cap ->
            optIn(f.dir)
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            val r = f.run(*f.scanArgs("g", gated = true))
            assertEquals(1, r.code)
            assertEquals(1, cap.requests.size)
        }
    }

    @Test
    fun analyticsCommandsNeverEmitAndManagePreference() = withFixture { f ->
        Capture().use { cap ->
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }

            val s0 = f.run("analytics", "status")
            assertEquals(0, s0.code)
            assertEquals(0, cap.requests.size)
            assertFalse(Files.exists(consentFile(f.dir)))

            val enable = f.run("analytics", "enable")
            assertEquals(0, enable.code)
            assertEquals(0, cap.requests.size)
            assertEquals("""{"version":1,"consent":true}""", Files.readString(consentFile(f.dir)))

            val s1 = f.run("analytics", "status")
            assertEquals(0, s1.code)
            assertTrue(s1.console.contains("enabled"))
            assertEquals(0, cap.requests.size)

            val disable = f.run("analytics", "disable")
            assertEquals(0, disable.code)
            assertEquals(0, cap.requests.size)
            assertEquals("""{"version":1,"consent":false}""", Files.readString(consentFile(f.dir)))
        }
    }

    @Test
    fun revocationStaysOffAcrossRunsWithoutPrompt() = withFixture { f ->
        Capture().use { cap ->
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            assertEquals(0, f.run("analytics", "disable").code)
            f.queue("y") // explicit denial must not be re-prompted
            val r = f.run(*f.scanArgs())
            assertEquals(0, r.code)
            assertEquals(0, f.reads)
            assertEquals("", r.console)
            assertEquals(0, cap.requests.size)
            assertEquals("""{"version":1,"consent":false}""", Files.readString(consentFile(f.dir)))
        }
    }

    @Test
    fun unknownAnalyticsSubcommandExitsTwoWithoutSending() = withFixture { f ->
        Capture().use { cap ->
            optIn(f.dir)
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            val r = f.run("analytics", "bogus")
            assertEquals(2, r.code)
            assertTrue(r.err.isNotBlank())
            assertEquals(0, cap.requests.size)
        }
    }

    @Test
    fun corruptStaleAndUnreadablePreferencesFailClosed() {
        val fixtures = listOf(
            "not-json",
            "{}",
            """{"version":0,"enabled":true}""",
            """{"version":999,"enabled":true}""",
            """{"version":1,"enabled":"yes"}""",
            """{"version":1,"consent":"true"}""",
        )
        for (text in fixtures) {
            withFixture { f ->
                Capture().use { cap ->
                    writeConsent(f.dir, text)
                    f.terminal = true
                    f.transport = { bytes -> nativePost(cap.uri, bytes) }
                    val r = f.run(*f.scanArgs())
                    assertEquals("fixture $text", 0, r.code)
                    assertEquals("fixture $text", "", r.out)
                    assertEquals("fixture $text", 0, cap.requests.size)
                    assertEquals("fixture $text", "", r.console)
                    assertEquals("fixture $text", text, Files.readString(consentFile(f.dir)))
                    assertFalse("no stack trace: ${r.err}", r.err.contains("Exception"))
                }
            }
        }
        withFixture { f ->
            Capture().use { cap ->
                val file = consentFile(f.dir)
                Files.createDirectories(file.parent)
                Files.createDirectory(file) // a non-regular file at the config path
                f.terminal = true
                f.transport = { bytes -> nativePost(cap.uri, bytes) }
                val r = f.run(*f.scanArgs())
                assertEquals(0, r.code)
                assertEquals(0, cap.requests.size)
                assertEquals("", r.console)
            }
        }
    }

    @Test
    fun configLocationAndMinimalFieldsAfterCommands() = withFixture { f ->
        f.run("analytics", "enable")
        assertEquals(listOf("analytics.json"), onlyConfig(f.dir))
        val obj = JSONObject(Files.readString(consentFile(f.dir)))
        assertEquals(setOf("version", "consent"), obj.keySet().toSet())
        assertEquals(1, obj.getInt("version"))
        assertTrue(obj.getBoolean("consent"))
        f.run("analytics", "disable")
        assertEquals(listOf("analytics.json"), onlyConfig(f.dir))
        assertEquals(false, JSONObject(Files.readString(consentFile(f.dir))).getBoolean("consent"))
    }

    @Test
    fun failedConfigWriteFailsClosedWithoutTempFiles() = withFixture { f ->
        Capture().use { cap ->
            val file = consentFile(f.dir)
            Files.createDirectories(file.parent)
            Files.createDirectory(file) // atomic rename onto a directory must fail
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            f.queue("yes")
            val scan = f.run(*f.scanArgs())
            assertEquals(0, scan.code)
            assertEquals(0, cap.requests.size)
            assertFalse("no stack trace: ${scan.err}", scan.err.contains("Exception"))

            val enable = f.run("analytics", "enable")
            assertEquals(2, enable.code)
            assertTrue(enable.err.isNotBlank())
            assertEquals(0, cap.requests.size)
            assertEquals(emptyList<String>(), onlyConfig(f.dir).filter { it != "analytics.json" })
        }
    }

    @Test
    fun yesIsNotSentWhenConsentCannotBePersisted() = withFixture { f ->
        Capture().use { cap ->
            // A regular file where the config directory should be: the preference
            // reads as undecided, so the prompt happens, but persistence fails.
            f.dir.resolve("flutterguard").toFile().writeText("not a directory")
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            f.queue("y")
            val r = f.run(*f.scanArgs())
            assertEquals(0, r.code)
            assertEquals(1, f.reads)
            assertTrue("prompt still shown: ${r.console}", r.console.contains("Allow? [y/N]"))
            assertEquals(0, cap.requests.size)
            assertFalse("no stack trace: ${r.err}", r.err.contains("Exception"))
            assertFalse("no consent was persisted", Files.isRegularFile(consentFile(f.dir)))
            val leftovers = Files.list(f.dir).use { stream ->
                stream.map { it.fileName.toString() }
                    .filter { it.startsWith(".analytics.") || it.endsWith(".tmp") }
                    .toList()
            }
            assertEquals(emptyList<String>(), leftovers)
        }
    }

    @Test
    fun transportFailureDoesNotChangeScanOrQueue() = withFixture { f ->
        val baseline = withFixtureResult { b -> b.run(*b.scanArgs("base")) }
        Capture(status = 500).use { cap ->
            optIn(f.dir)
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            val r = f.run(*f.scanArgs("fail"))
            assertEquals(baseline.code, r.code)
            assertEquals(baseline.out, r.out)
            assertEquals(baseline.err, r.err)
            assertFalse(r.err.contains("Exception"))
            assertEquals(1, cap.requests.size)
        }
        Capture().use { cap ->
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            val r = f.run(*f.scanArgs("again"))
            assertEquals(0, r.code)
            assertEquals(1, cap.requests.size) // a new event, never a replay
        }
        assertEquals(listOf("analytics.json"), onlyConfig(f.dir))
    }

    @Test
    fun throwingTransportIsIsolated() = withFixture { f ->
        val baseline = withFixtureResult { b -> b.run(*b.scanArgs("base")) }
        optIn(f.dir)
        f.terminal = true
        f.transport = { throw IOException("simulated transport failure") }
        val r = f.run(*f.scanArgs("thrown"))
        assertEquals(baseline.code, r.code)
        assertEquals(baseline.out, r.out)
        assertEquals(baseline.err, r.err)
        assertFalse(r.err.contains("Exception"))
        assertEquals(listOf("analytics.json"), onlyConfig(f.dir))
    }

    @Test
    fun refusedConnectionIsIsolatedAndNotQueued() = withFixture { f ->
        optIn(f.dir)
        f.terminal = true
        val probe = ServerSocket(0)
        val port = probe.localPort
        probe.close()
        f.transport = { bytes -> nativePost(URI.create("http://127.0.0.1:$port/api/events"), bytes) }
        val r = f.run(*f.scanArgs())
        assertEquals(0, r.code)
        assertEquals("", r.out)
        assertFalse("no stack trace: ${r.err}", r.err.contains("Exception"))
        assertEquals(listOf("analytics.json"), onlyConfig(f.dir))
    }

    @Test
    fun hungTransportIsBoundedAndAttemptedOnce() = withFixture { f ->
        val baseline = withFixtureResult { b -> b.run(*b.scanArgs("base")) }
        optIn(f.dir)
        f.terminal = true
        val start = System.nanoTime()
        Capture(hang = true).use { cap ->
            f.transport = { bytes -> nativePost(cap.uri, bytes) }
            val r = f.run(*f.scanArgs("hung"))
            val elapsedMs = (System.nanoTime() - start) / 1_000_000
            assertTrue("bounded request took ${elapsedMs}ms", elapsedMs < 3000)
            assertEquals(baseline.code, r.code)
            assertEquals(baseline.out, r.out)
            assertEquals(baseline.err, r.err)
            assertFalse(r.err.contains("Exception"))
            assertEquals(1, cap.requests.size)
        }
    }

    @Test
    fun directRunCliAndExitTwoPathsNeverSend() = withFixture { f ->
        Capture().use { cap ->
            optIn(f.dir)
            f.terminal = true
            f.transport = { bytes -> nativePost(cap.uri, bytes) }

            val apk = SyntheticApk.build(f.dir.toFile(), name = "direct.apk")
            val directOut = StringBuilder()
            val directErr = StringBuilder()
            val direct = runCli(
                arrayOf("scan", apk.path, "--json", f.dir.resolve("direct.json").toString()),
                directOut,
                directErr,
            )
            assertEquals(0, direct)
            assertEquals("", directOut.toString())
            assertEquals(0, cap.requests.size)

            assertEquals(2, f.run("scan").code)
            assertEquals(2, f.run("bogus").code)
            val bad = f.dir.resolve("bad.apk").toFile().apply { writeText("not an apk") }
            assertEquals(2, f.run("scan", bad.path, "--json", f.dir.resolve("bad.json").toString()).code)
            val existing = f.dir.resolve("existing.json").toFile().apply { writeText("KEEP") }
            assertEquals(2, f.run("scan", apk.path, "--json", existing.path).code)
            assertEquals("KEEP", existing.readText())

            Thread.currentThread().interrupt()
            try {
                assertEquals(2, f.run(*f.scanArgs("cancel")).code)
            } finally {
                Thread.interrupted()
            }
            assertEquals(0, cap.requests.size)
        }
    }
}
