package com.flutterguard.cli

import org.json.JSONObject
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.time.Duration

internal const val PRODUCTION_URI = "https://flutterguard.dev/api/events"
internal const val POLICY_VERSION = 1
internal const val EVENT_JSON = """{"schema":1,"event":"cli.completed"}"""
internal val EVENT_BODY: ByteArray = EVENT_JSON.toByteArray(StandardCharsets.UTF_8)
internal const val CONSENT_PROMPT =
    "FlutterGuard can send one fixed usage event (cli.completed) after each completed scan. " +
        "No scan data is sent. Allow? [y/N] "

internal enum class Consent { OPTED_IN, OPTED_OUT, UNDECIDED, INVALID }

/** XDG base directory; the CLI appends `flutterguard/analytics.json` itself. */
internal fun configDirFrom(xdg: String?, home: String): Path =
    if (!xdg.isNullOrBlank()) Paths.get(xdg) else Paths.get(home, ".config")

internal fun defaultConfigDir(): Path =
    configDirFrom(System.getenv("XDG_CONFIG_HOME"), System.getProperty("user.home"))

internal fun configFile(configHome: Path): Path =
    configHome.resolve("flutterguard").resolve("analytics.json")

internal fun envFlagFrom(get: (String) -> String?, name: String): Boolean =
    get(name)?.equals("true", ignoreCase = true) == true

internal fun ciFromEnv(get: (String) -> String?): Boolean =
    envFlagFrom(get, "CI") || envFlagFrom(get, "GITHUB_ACTIONS")

/**
 * Versioned, minimal preference store. Any content other than exactly
 * `{"version":1,"consent":true|false}` is treated as invalid (off). Writes are
 * staged in the target directory, fsynced and atomically renamed; if the rename
 * cannot be atomic the write fails closed instead of falling back to a partial
 * publication.
 */
internal class ConsentStore(configHome: Path) {
    private val dir: Path = configHome.resolve("flutterguard")
    private val file: Path = configFile(configHome)

    fun read(): Consent {
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) return Consent.UNDECIDED
        if (!Files.isRegularFile(file)) return Consent.INVALID
        val obj = try {
            JSONObject(Files.readString(file, StandardCharsets.UTF_8))
        } catch (e: Exception) {
            return Consent.INVALID
        }
        return try {
            if (obj.length() != 2) return Consent.INVALID
            val version = obj.opt("version")
            val consent = obj.opt("consent")
            if (version !is Int || version != POLICY_VERSION) return Consent.INVALID
            if (consent !is Boolean) return Consent.INVALID
            if (consent) Consent.OPTED_IN else Consent.OPTED_OUT
        } catch (e: Exception) {
            Consent.INVALID
        }
    }

    fun write(enabled: Boolean): Boolean {
        val payload = """{"version":$POLICY_VERSION,"consent":$enabled}"""
            .toByteArray(StandardCharsets.UTF_8)
        var tmp: Path? = null
        return try {
            Files.createDirectories(dir)
            tmp = Files.createTempFile(dir, ".analytics.", ".tmp")
            Files.write(tmp, payload)
            FileChannel.open(tmp, StandardOpenOption.WRITE).use { it.force(true) }
            try {
                Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (e: AtomicMoveNotSupportedException) {
                return false // fail closed: never fall back to a non-atomic write
            }
            tmp = null
            true
        } catch (e: Exception) {
            false
        } finally {
            if (tmp != null) runCatching { Files.deleteIfExists(tmp) }
        }
    }
}

/**
 * Native JDK HTTP, bounded to 1s connect / 2s total, no redirects, no retries
 * and no queue. The caller must isolate every failure from the scan result.
 */
internal fun nativePost(uri: URI, body: ByteArray = EVENT_BODY) {
    val client = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(1))
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()
    val request = HttpRequest.newBuilder(uri)
        .timeout(Duration.ofSeconds(2))
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofByteArray(body))
        .build()
    client.send(request, HttpResponse.BodyHandlers.discarding())
}
