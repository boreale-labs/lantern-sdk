package dev.boreale.lantern

/** A request as the server of the tests sees it: `path` after the API's base. */
internal class Asked(val method: String, val path: String, val headers: Map<String, String>, val body: ByteArray) {
    val text: String get() = body.decodeToString()

    override fun toString() = "$method $path"
}

internal fun answer(document: String, status: Int = 200) =
    HttpResponse(status, json.toTypedArray(), document.toByteArray())

internal fun refuse(status: Int, code: String) = HttpResponse(
    status, problem.toTypedArray(),
    """{"schema":1,"title":"No","status":$status,"code":"$code"}""".toByteArray(),
)

internal val nothing = HttpResponse(204, emptyArray(), ByteArray(0))

/** A server of the specification's handshake, `hello` changed, whose other answers a test gives. */
internal class ScriptedServer(
    private val hello: (String) -> String = { it },
    private val answers: (Asked) -> HttpResponse,
) : Transport {
    val asked = mutableListOf<Asked>()
    var reachable = true

    override fun send(method: String, url: String, headers: Array<String>, body: ByteArray): HttpResponse {
        if (!reachable) throw java.io.IOException("no route")
        val path = url.removePrefix("https://shelf.example.org")
        if (path == "/.well-known/lantern") return answer(hello(String(example("handshake.json"))))
        val lines = headers.toList().chunked(2).associate { (name, value) -> name to value }
        val request = Asked(method, path.removePrefix("/api/lantern/v1"), lines, body)
        asked += request
        return answers(request)
    }

    /** Signed in, after the handshake. */
    fun <T> client(
        pace: PaceWatch? = null, longestWaitSeconds: Int = 600, line: ServerLine? = null, use: (Client) -> T,
    ): T =
        Client(
            "https://shelf.example.org", "LanternKotlin/0.5", "switch", this,
            pace = pace, longestWaitSeconds = longestWaitSeconds, line = line,
        ).use {
            it.handshake()
            it.setToken(TOKEN)
            use(it)
        }
}

internal fun sha256(bytes: ByteArray): String =
    java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
