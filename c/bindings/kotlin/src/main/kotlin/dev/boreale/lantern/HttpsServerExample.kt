// The HTTPS side of a device that gives its files (Sharing.kt), with the JDK's own
// com.sun.net.httpserver (no dependency; on Android, take Ktor or NanoHTTPD with the
// same calls): it speaks TLS with the app's certificate, asks `Sharing.answer()`, and
// sends the bytes that the answer names.
package dev.boreale.lantern

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.security.KeyStore
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

// What the HTTP server writes itself, from the length it is given
private val framing = setOf("content-length", "transfer-encoding", "connection")

/**
 * Starts an HTTPS server on `at` for `sharing`. `keys` holds the certificate that `sharing` was
 * made with, alone, and its key. `open` gives the bytes of a part, from its offset; close what it
 * gave is done here. Start it when the user turns sharing on, and stopServing() it when they turn it off.
 */
fun serveFiles(
    sharing: Sharing, at: InetSocketAddress, keys: KeyStore, password: CharArray, open: (SharedPart) -> InputStream,
): HttpsServer {
    val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
    managers.init(keys, password)
    val tls = SSLContext.getInstance("TLS")
    tls.init(managers.keyManagers, null, null)
    val https = HttpsServer.create(at, 0)
    https.httpsConfigurator = HttpsConfigurator(tls)
    https.executor = Executors.newFixedThreadPool(4)
    https.createContext("/") { exchange -> exchange.use { answer(sharing, it, open) } }
    https.start()
    return https
}

/** Stops a server of serveFiles(), its transfers cut. */
fun stopServing(https: HttpsServer) {
    https.stop(0)
    (https.executor as ExecutorService).shutdownNow()
}

private fun answer(sharing: Sharing, exchange: HttpExchange, open: (SharedPart) -> InputStream) {
    val headers = exchange.requestHeaders.flatMap { (name, values) -> values.flatMap { listOf(name, it) } }
    val answer = sharing.answer(
        exchange.requestMethod,
        exchange.requestURI.rawPath + (exchange.requestURI.rawQuery?.let { "?$it" } ?: ""),
        headers.toTypedArray(),
        exchange.remoteAddress.address.hostAddress,
        tls = true,
    )
    // Closed even when the console cut the connection: the next one waits for its place
    answer.use {
        val bodyless = exchange.requestMethod == "HEAD"
        for ((name, value) in it.headers.toList().chunked(2)) {
            // To HEAD, the length is that of the file, and the JDK would write none
            if (bodyless || name.lowercase() !in framing) exchange.responseHeaders.set(name, value)
        }
        val part = it.part
        val length = part?.length ?: it.body.size.toLong()
        exchange.sendResponseHeaders(it.status, if (bodyless || length == 0L) -1 else length)
        if (bodyless || length == 0L) return
        if (part == null) exchange.responseBody.write(it.body) else open(part).use { from -> send(sharing, from, exchange, length) }
    }
}

private fun send(sharing: Sharing, from: InputStream, exchange: HttpExchange, length: Long) {
    val piece = ByteArray(65536)
    var left = length
    while (left > 0) {
        if (!sharing.isOn) throw IOException("sharing was turned off")
        val read = from.read(piece, 0, minOf(left, piece.size.toLong()).toInt())
        if (read < 0) throw IOException("the file is shorter than it was")
        exchange.responseBody.write(piece, 0, read)
        left -= read
    }
}
