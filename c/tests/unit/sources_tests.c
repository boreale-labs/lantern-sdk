/* The mirrors a grant names (SPEC.md § 19.7) and the chunks read from them (§ 22.5), through the C API: a
 * server that names mirrors, and mirrors that serve, lie, refuse or show another key, answered from memory.
 * Every name here is made up. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))
#define ORIGIN "https://shelf.example.org"
#define UID "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14"
#define NOW 1798000000
#define CHUNK 65536u
#define FILE_SIZE (5u * CHUNK + 1234u)
#define CHUNKS 6u
#define ALWAYS SIZE_MAX

/* A mirror: what it does of a request for bytes */
typedef struct mirror
{
    const char* host;
    size_t lies_at; /* the byte it gives wrong; ALWAYS: none */
    uint16_t says; /* a status alone; 0: it serves */
    const char* spki; /* what the grant says of its key, in hex; NULL: the CA store */
} mirror;

typedef struct fleet
{
    counting_allocator counter;
    lantern_allocator allocator;
    uint8_t* file;
    uint8_t sha256[32];
    char hex[65];
    char index[1024];
    uint8_t index_sha256[32];
    char grant[512];
    char handshake[1024];
    mirror mirrors[4];
    size_t mirror_count;
    /* Who was asked for bytes, in turn, and from which: "host first;" */
    char asked[512];
    bool leaked; /* a mirror got more than the grant and what the request needs */
    int unmarked; /* requests to a mirror with neither `by_ca` nor `check` */
    int by_ca;
    uint32_t patience;
    const char* mirror_pace; /* what the mirrors say of themselves; NULL: nothing */
    int heard;
    lantern_pace_heard last; /* what the client's watch heard last */
    lantern_pace_watch* watch;
    lantern_transport* transport;
    lantern_clock* clock;
    lantern_client* client;
    lantern_source_memory* memory;
    lantern_app_chunks* chunks;
    lantern_download_target target;
} fleet;

static const uint8_t shown_spki[] = "the key every mirror shows";

static int64_t fixed_time(void* user)
{
    (void)user;
    return NOW;
}

static void heard(void* user, const lantern_pace_heard* said)
{
    fleet* f = user;
    ++f->heard;
    f->last = *said;
}

static void base64(const uint8_t* bytes, size_t size, bool url, char* out)
{
    const char* letters = url ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                              : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t at           = 0;
    for (size_t i = 0; i < size; i += 3)
    {
        const size_t left   = size - i;
        const uint32_t bits = (uint32_t)bytes[i] << 16U | (left > 1 ? (uint32_t)bytes[i + 1] << 8U : 0U)
            | (left > 2 ? (uint32_t)bytes[i + 2] : 0U);
        for (size_t k = 0; k < 4; ++k)
        {
            if (k <= left)
                out[at++] = letters[bits >> (18U - 6U * (uint32_t)k) & 63U];
            else if (!url)
                out[at++] = '=';
        }
    }
    out[at] = '\0';
}

static bool header_is(const lantern_header* header, const char* name)
{
    return strlen(name) == header->name.size && memcmp(header->name.data, name, header->name.size) == 0;
}

static const lantern_header* header_of(const lantern_request* request, const char* name)
{
    for (size_t i = 0; i < request->header_count; ++i)
    {
        if (header_is(&request->headers[i], name))
            return &request->headers[i];
    }
    return NULL;
}

static lantern_status json(lantern_response* response, const char* body)
{
    if (lantern_response_status(response, 200)
        && lantern_response_header(response, "Content-Type", 12, "application/json", 16))
        lantern_response_body(response, (const uint8_t*)body, strlen(body));
    return LANTERN_OK;
}

/* The range asked for, or the whole file, with the byte `lies_at` wrong */
static lantern_status serve(fleet* f, const lantern_request* request, const char* host, size_t host_size,
    size_t lies_at, lantern_response* response)
{
    unsigned long first         = 0;
    unsigned long last          = FILE_SIZE - 1;
    const lantern_header* range = header_of(request, "Range");
    if (range != NULL && sscanf(range->value.data, "bytes=%lu-%lu", &first, &last) < 1)
        abort();
    if (last >= FILE_SIZE)
        last = FILE_SIZE - 1;
    const size_t at = strlen(f->asked);
    snprintf(f->asked + at, sizeof(f->asked) - at, "%.*s %lu;", (int)host_size, host, first);
    char content_range[96];
    const int size
        = snprintf(content_range, sizeof(content_range), "bytes %lu-%lu/%u", first, last, FILE_SIZE);
    if (!lantern_response_status(response, range == NULL ? 200 : 206))
        return LANTERN_OK;
    if (range != NULL && !lantern_response_header(response, "Content-Range", 13, content_range, (size_t)size))
        return LANTERN_OK;
    if (f->mirror_pace != NULL && strcmp(host, "shelf") != 0
        && !lantern_response_header(response, "Lantern-Pace", 12, f->mirror_pace, strlen(f->mirror_pace)))
        return LANTERN_OK;
    /* By pieces, as a network gives them */
    for (size_t i = first; i <= last;)
    {
        uint8_t piece[10000];
        const size_t take = last - i + 1 < sizeof(piece) ? last - i + 1 : sizeof(piece);
        memcpy(piece, f->file + i, take);
        if (lies_at >= i && lies_at < i + take)
            piece[lies_at - i] ^= 1U;
        if (!lantern_response_body(response, piece, take))
            break;
        i += take;
    }
    return LANTERN_OK;
}

static lantern_status from_mirror(
    fleet* f, const lantern_request* request, lantern_response* response, lantern_error* error)
{
    const char* host       = request->url.data + 8;
    const size_t host_size = strcspn(host, "/");
    const mirror* asked    = NULL;
    for (size_t i = 0; i < f->mirror_count; ++i)
    {
        if (strlen(f->mirrors[i].host) == host_size && memcmp(f->mirrors[i].host, host, host_size) == 0)
            asked = &f->mirrors[i];
    }
    if (asked == NULL)
        return LANTERN_ERROR_TRANSPORT;
    f->unmarked += request->check == NULL && !request->by_ca ? 1 : 0;
    f->by_ca += request->by_ca ? 1 : 0;
    f->patience = request->patience_ms;
    if (request->check != NULL
        && !lantern_connection_check_accept(request->check, shown_spki, sizeof(shown_spki)))
    {
        lantern_error_set(error, LANTERN_ERROR_TRANSPORT, "the check closed the connection");
        return LANTERN_ERROR_TRANSPORT;
    }
    for (size_t i = 0; i < request->header_count; ++i)
    {
        const lantern_header* h = &request->headers[i];
        if (!header_is(h, "Lantern-Grant") && !header_is(h, "User-Agent") && !header_is(h, "Range"))
            f->leaked = true;
    }
    if (header_of(request, "Lantern-Grant") == NULL)
        f->leaked = true;
    if (asked->says != 0)
    {
        lantern_response_status(response, asked->says);
        return LANTERN_OK;
    }
    return serve(f, request, host, host_size, asked->lies_at, response);
}

static lantern_status fleet_send(
    void* user, const lantern_request* request, lantern_response* response, lantern_error* error)
{
    fleet* f = user;
    if (strncmp(request->url.data, ORIGIN "/", strlen(ORIGIN) + 1) != 0)
        return from_mirror(f, request, response, error);
    if (request->by_ca)
        f->leaked = true;
    const char* path = request->url.data + strlen(ORIGIN);
    if (strcmp(path, "/.well-known/lantern") == 0)
        return json(response, f->handshake);
    if (strncmp(path, "/api/lantern/v1/chunks/", 23) == 0)
        return json(response, f->index);
    if (strncmp(path, "/api/lantern/v1/grants/", 23) == 0)
    {
        char body[4096];
        size_t at = (size_t)snprintf(body, sizeof(body),
            "{\"schema\":1,\"sha256\":\"%s\",\"size\":%u,\"grant\":\"%s\","
            "\"expires\":\"2027-01-01T00:00:00Z\",\"sources\":[",
            f->hex, FILE_SIZE, f->grant);
        for (size_t i = 0; i < f->mirror_count; ++i)
        {
            const mirror* m = &f->mirrors[i];
            at += (size_t)snprintf(body + at, sizeof(body) - at,
                "%s{\"url\":\"https://%s/blobs/sha256/%s\"%s%s%s}", i == 0 ? "" : ",", m->host, f->hex,
                m->spki == NULL ? "" : ",\"spki\":\"", m->spki == NULL ? "" : m->spki,
                m->spki == NULL ? "" : "\"");
        }
        snprintf(body + at, sizeof(body) - at, "]}");
        return json(response, body);
    }
    if (strcmp(path, "/api/lantern/v1/files/f_frost") == 0)
        return serve(f, request, "shelf", 5, ALWAYS, response);
    lantern_response_status(response, 404);
    return LANTERN_OK;
}

static void name_mirror(fleet* f, const char* host, size_t lies_at)
{
    mirror* m  = &f->mirrors[f->mirror_count++];
    m->host    = host;
    m->lies_at = lies_at;
}

/* The grant of the file, its index and the handshake, signed by the server's key */
static bool fleet_papers(fleet* f)
{
    f->file = malloc(FILE_SIZE);
    if (f->file == NULL)
        abort();
    uint32_t seed = 21;
    for (size_t i = 0; i < FILE_SIZE; ++i)
    {
        seed       = seed * 1664525u + 1013904223u;
        f->file[i] = (uint8_t)(seed >> 24U);
    }
    lantern_sha256(f->file, FILE_SIZE, f->sha256);
    lantern_digest_to_hex(f->sha256, f->hex);

    size_t at = (size_t)snprintf(f->index, sizeof(f->index),
        "{\"chunker\":{\"alg\":\"lantern-fixed-1\",\"size\":%u},\"chunks\":[", CHUNK);
    for (size_t i = 0; i < FILE_SIZE; i += CHUNK)
    {
        const size_t size = FILE_SIZE - i < CHUNK ? FILE_SIZE - i : CHUNK;
        uint8_t digest[32];
        char hex[65];
        lantern_sha256(f->file + i, size, digest);
        lantern_digest_to_hex(digest, hex);
        at += (size_t)snprintf(
            f->index + at, sizeof(f->index) - at, "%s[%zu,\"%s\"]", i == 0 ? "" : ",", size, hex);
    }
    snprintf(f->index + at, sizeof(f->index) - at, "],\"schema\":1,\"sha256\":\"%s\",\"size\":%u}", f->hex,
        FILE_SIZE);
    lantern_sha256((const uint8_t*)f->index, strlen(f->index), f->index_sha256);

    uint8_t key_seed[32];
    memset(key_seed, 7, sizeof(key_seed));
    lantern_device_key* key = NULL;
    if (!CHECK_STATUS(lantern_device_key_from_seed(key_seed, NULL, &key, NULL), LANTERN_OK))
        return false;
    char payload[256];
    const int size = snprintf(payload, sizeof(payload),
        "{\"exp\":%d,\"purpose\":\"lantern-grant-1\",\"sha256\":\"%s\",\"size\":%u,\"uid\":\"" UID "\"}",
        NOW + 600, f->hex, FILE_SIZE);
    uint8_t signature[64];
    lantern_device_key_sign(key, (const uint8_t*)payload, (size_t)size, signature);
    base64((const uint8_t*)payload, (size_t)size, true, f->grant);
    const size_t dot  = strlen(f->grant);
    f->grant[dot]     = '.';
    f->grant[dot + 1] = '\0';
    base64(signature, sizeof(signature), true, f->grant + dot + 1);

    uint8_t public_key[32];
    char public_text[48];
    lantern_device_key_public_key(key, public_key);
    base64(public_key, sizeof(public_key), false, public_text);
    lantern_device_key_free(key);
    snprintf(f->handshake, sizeof(f->handshake),
        "{\"schema\":1,\"uid\":\"" UID
        "\",\"name\":\"Fleet shelf\",\"base\":\"/api/lantern\",\"versions\":[1],"
        "\"platforms\":[\"switch\"],\"account\":{\"state\":\"active\",\"scopes\":[\"library\"],\"bound\":"
        "false},"
        "\"features\":{\"library\":1,\"peers\":1,\"deltas\":1},\"auth\":{\"bearer_only\":true,\"skew\":300},"
        "\"peers\":{\"key\":\"%s\",\"grant_lifetime\":600},\"limits\":{\"page_size\":500}}",
        public_text);
    return true;
}

static bool fleet_open(fleet* f, bool checks_peers, bool judges_mirrors)
{
    memset(f, 0, sizeof(*f));
    f->allocator = counting_allocator_make(&f->counter);
    if (!fleet_papers(f))
        return false;
    lantern_transport_callbacks transport = LANTERN_INIT(lantern_transport_callbacks);
    transport.user                        = f;
    transport.send                        = fleet_send;
    transport.checks_peers                = checks_peers;
    transport.judges_mirrors              = judges_mirrors;
    lantern_clock_callbacks clock         = LANTERN_INIT(lantern_clock_callbacks);
    clock.unix_seconds                    = fixed_time;
    lantern_pace_callbacks pace           = LANTERN_INIT(lantern_pace_callbacks);
    pace.user                             = f;
    pace.heard                            = heard;
    lantern_error error                   = LANTERN_INIT(lantern_error);
    const lantern_allocator* a            = &f->allocator;
    char url[128];
    snprintf(url, sizeof(url), "/api/lantern/v1/chunks/sha256/%s", f->hex);
    lantern_download_target target = LANTERN_INIT(lantern_download_target);
    f->target                      = target;
    f->target.url                  = "/api/lantern/v1/files/f_frost";
    f->target.size                 = FILE_SIZE;
    memcpy(f->target.sha256, f->sha256, 32);
    if (!CHECK_CALL(lantern_transport_create(&transport, a, &f->transport, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_clock_create(&clock, a, &f->clock, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_pace_watch_create(&pace, a, &f->watch, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_source_memory_create(a, &f->memory, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_app_chunks_create(url, strlen(f->index), f->index_sha256, a, &f->chunks, &error),
            LANTERN_OK, &error))
        return false;
    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = ORIGIN;
    config.user_agent            = "LanternTests/0.7";
    config.platform              = "switch";
    config.accept_language       = "fr";
    config.transport             = f->transport;
    config.clock                 = f->clock;
    config.allocator             = a;
    config.pace                  = f->watch;
    lantern_handshake* handshake = NULL;
    const bool opened = CHECK_CALL(lantern_client_create(&config, &f->client, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_client_handshake(f->client, &handshake, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_client_set_bearer_token(f->client, "lt_lea-0123456789", &error), LANTERN_OK, &error);
    lantern_handshake_free(handshake);
    return opened;
}

static void fleet_close(fleet* f)
{
    lantern_client_free(f->client);
    lantern_app_chunks_free(f->chunks);
    lantern_source_memory_free(f->memory);
    lantern_pace_watch_free(f->watch);
    lantern_clock_free(f->clock);
    lantern_transport_free(f->transport);
    free(f->file);
    CHECK(f->counter.live == 0);
    CHECK(f->counter.bytes == 0);
}

static lantern_file_sources* found(fleet* f, bool with_index)
{
    lantern_error error        = LANTERN_INIT(lantern_error);
    lantern_file_sources* file = NULL;
    CHECK_CALL(
        lantern_file_sources_create(f->memory, &f->target, &f->allocator, &file, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_client_find_sources(f->client, file, with_index ? f->chunks : NULL, &error),
        LANTERN_OK, &error);
    CHECK((lantern_file_sources_index(file) != NULL) == with_index);
    return file;
}

/* The whole file, and who was asked for it */
static void downloads(fleet* f, bool with_index, int restarts, const char* asked)
{
    f->asked[0]                   = '\0';
    lantern_error error           = LANTERN_INIT(lantern_error);
    lantern_file_sources* file    = found(f, with_index);
    lantern_download_state* state = NULL;
    memory_sink sink;
    lantern_download_sink* out = memory_sink_make(&sink);
    CHECK_CALL(lantern_download_state_create(&f->allocator, &state, &error), LANTERN_OK, &error);
    CHECK_CALL(
        lantern_client_download_with_sources(f->client, file, state, out, NULL, &error), LANTERN_OK, &error);
    CHECK(sink.size == FILE_SIZE && memcmp(sink.bytes, f->file, FILE_SIZE) == 0);
    CHECK(sink.restarts == restarts);
    if (strcmp(f->asked, asked) != 0)
        test_fail(__FILE__, __LINE__, f->asked);
    uint64_t from_sources = 0;
    uint64_t from_server  = 0;
    lantern_file_sources_read(file, &from_sources, &from_server);
    CHECK(from_sources + from_server >= FILE_SIZE);
    CHECK(!f->leaked && f->unmarked == 0);
    lantern_download_sink_free(out);
    memory_sink_clear(&sink);
    lantern_download_state_free(state);
    lantern_file_sources_free(file);
}

/* L-19.7-7: a mirror gets the grant alone */
static void a_file_comes_from_the_mirror_its_grant_names(void)
{
    fleet f;
    if (fleet_open(&f, true, true))
    {
        downloads(&f, true, 0, "shelf 0;"); /* no mirror named: the server */
        name_mirror(&f, "north.example.org", ALWAYS);
        name_mirror(&f, "south.example.org", ALWAYS);
        downloads(&f, true, 0, "north.example.org 0;");
        CHECK(f.by_ca == 1);
        CHECK(f.patience > 0);
        downloads(&f, false, 0, "north.example.org 0;");
    }
    fleet_close(&f);
}

/* L-6.7-6: a mirror knows no account */
static void a_mirror_s_pace_is_told_without_whose_limit_it_is(void)
{
    fleet f;
    if (fleet_open(&f, true, true))
    {
        name_mirror(&f, "north.example.org", ALWAYS);
        f.mirror_pace = "limited;on=account;for=60";
        downloads(&f, true, 0, "north.example.org 0;");
        CHECK(f.heard == 1);
        CHECK(f.last.from == LANTERN_BYTES_FROM_MIRROR && f.last.wait_ms == 0);
        CHECK(memcmp(f.last.file, f.sha256, 32) == 0);
        CHECK(f.last.pace.word == LANTERN_PACE_LIMITED && f.last.pace.on == LANTERN_PACE_ON_UNSAID);
        CHECK(f.last.pace.ends_in == 60);
    }
    fleet_close(&f);
}

/* L-19.7-9, L-19.7-10: a lie costs one chunk, and the mirror for an hour */
static void a_mirror_that_lies_is_left(void)
{
    fleet f;
    if (fleet_open(&f, true, true))
    {
        name_mirror(&f, "north.example.org", CHUNK + 100);
        name_mirror(&f, "south.example.org", ALWAYS);
        downloads(&f, true, 0, "north.example.org 0;south.example.org 65536;");
        downloads(&f, true, 0, "south.example.org 0;");
    }
    fleet_close(&f);
    /* Without an index the whole file tells, and is read again */
    if (fleet_open(&f, true, true))
    {
        name_mirror(&f, "north.example.org", CHUNK + 100);
        downloads(&f, false, 1, "north.example.org 0;shelf 0;");
    }
    fleet_close(&f);
}

/* L-19.7-8, L-19.7-11: the server is always the last source */
static void mirrors_that_refuse_end_on_the_server(void)
{
    fleet f;
    if (fleet_open(&f, true, true))
    {
        name_mirror(&f, "north.example.org", ALWAYS);
        name_mirror(&f, "south.example.org", ALWAYS);
        f.mirrors[0].says = 302;
        f.mirrors[1].says = 500;
        downloads(&f, true, 0, "shelf 0;");
        CHECK(f.by_ca == 2);
    }
    fleet_close(&f);
}

/* L-19.7-6: the spki, on the connection itself, or the CA store; a transport that can judge neither is
 * never sent a grant */
static void a_mirror_is_trusted_by_its_key_or_by_the_ca_store(void)
{
    static const char other[] = "4444444444444444444444444444444444444444444444444444444444444444";
    char shown[65];
    uint8_t digest[32];
    lantern_sha256(shown_spki, sizeof(shown_spki), digest);
    lantern_digest_to_hex(digest, shown);
    for (int able = 0; able < 4; ++able)
    {
        const bool checks = (able & 1) != 0;
        const bool judges = (able & 2) != 0;
        fleet f;
        if (fleet_open(&f, checks, judges))
        {
            name_mirror(&f, "north.example.org", ALWAYS);
            name_mirror(&f, "south.example.org", ALWAYS);
            name_mirror(&f, "west.example.org", ALWAYS);
            f.mirrors[0].spki = other;
            f.mirrors[1].spki = shown;
            downloads(&f, true, 0,
                checks       ? "south.example.org 0;"
                    : judges ? "west.example.org 0;"
                             : "shelf 0;");
            CHECK(f.by_ca == (judges && !checks ? 1 : 0));
        }
        fleet_close(&f);
    }
}

/* L-22.5-1: an installer reads the chunks it needs, each checked before it is given */
static void chunks_are_read_as_an_installer_needs_them(void)
{
    fleet f;
    if (fleet_open(&f, true, true))
    {
        name_mirror(&f, "north.example.org", 3 * CHUNK + 1);
        lantern_error error        = LANTERN_INIT(lantern_error);
        lantern_file_sources* file = found(&f, true);
        CHECK(lantern_file_sources_left(file) == 1);
        CHECK(lantern_chunk_index_count(lantern_file_sources_index(file)) == CHUNKS);
        CHECK(lantern_file_sources_offset_of(file, 3) == 3 * CHUNK);
        CHECK(lantern_file_sources_offset_of(file, 99) == FILE_SIZE);
        size_t first = 0;
        size_t count = 0;
        CHECK(lantern_file_sources_chunks_of(file, 2 * CHUNK + 5, 3 * CHUNK, &first, &count));
        CHECK(first == 2 && count == 2);
        memory_sink sink;
        lantern_download_sink* out = memory_sink_make(&sink);
        CHECK_CALL(
            lantern_client_read_chunks(f.client, file, first, count, out, NULL, &error), LANTERN_OK, &error);
        CHECK(sink.size == 2 * CHUNK && memcmp(sink.bytes, f.file + 2 * CHUNK, sink.size) == 0);
        CHECK(strcmp(f.asked, "north.example.org 131072;shelf 196608;") == 0);
        CHECK(lantern_file_sources_left(file) == 0);
        uint64_t from_sources = 0;
        uint64_t from_server  = 0;
        lantern_file_sources_read(file, &from_sources, &from_server);
        CHECK(from_sources == CHUNK && from_server == CHUNK);

        CHECK(!lantern_file_sources_chunks_of(file, 0, FILE_SIZE, &first, &count));
        CHECK(first == 0 && count == 0);
        CHECK(!lantern_file_sources_chunks_of(file, 5, 4, NULL, NULL));
        CHECK_STATUS(
            lantern_client_read_chunks(f.client, file, CHUNKS, 1, out, NULL, NULL), LANTERN_ERROR_USAGE);
        lantern_download_sink_free(out);
        memory_sink_clear(&sink);
        lantern_file_sources_free(file);

        file = found(&f, false);
        CHECK(lantern_file_sources_offset_of(file, 0) == 0);
        CHECK(!lantern_file_sources_chunks_of(file, 0, 1, &first, &count));
        lantern_file_sources_free(file);
    }
    fleet_close(&f);
}

static void a_flag_stops_a_download(void)
{
    fleet f;
    if (fleet_open(&f, true, true))
    {
        name_mirror(&f, "north.example.org", ALWAYS);
        lantern_error error           = LANTERN_INIT(lantern_error);
        lantern_file_sources* file    = found(&f, true);
        lantern_stop* stop            = NULL;
        lantern_download_state* state = NULL;
        memory_sink sink;
        lantern_download_sink* out = memory_sink_make(&sink);
        CHECK_STATUS(lantern_stop_create(&f.allocator, &stop, NULL), LANTERN_OK);
        CHECK_STATUS(lantern_download_state_create(&f.allocator, &state, NULL), LANTERN_OK);
        CHECK(!lantern_stop_is_set(stop));
        lantern_stop_set(stop, true);
        CHECK_STATUS(lantern_client_download_with_sources(f.client, file, state, out, stop, &error),
            LANTERN_ERROR_USAGE);
        CHECK_STATUS(
            lantern_client_read_chunks(f.client, file, 0, 1, out, stop, &error), LANTERN_ERROR_USAGE);
        CHECK(sink.size == 0);
        lantern_stop_set(stop, false);
        CHECK_CALL(lantern_client_download_with_sources(f.client, file, state, out, stop, &error), LANTERN_OK,
            &error);
        CHECK(sink.size == FILE_SIZE);
        lantern_download_sink_free(out);
        memory_sink_clear(&sink);
        lantern_download_state_free(state);
        lantern_stop_free(stop);
        lantern_file_sources_free(file);
    }
    fleet_close(&f);
}

/* § 19.2's public mirrors, after the grant's sources */
static void the_document_s_mirrors_are_tried_after(void)
{
    fleet f;
    if (fleet_open(&f, true, true))
    {
        name_mirror(&f, "north.example.org", ALWAYS);
        f.mirrors[0].says          = 404;
        lantern_error error        = LANTERN_INIT(lantern_error);
        lantern_file_sources* file = found(&f, true);
        char url[160];
        snprintf(url, sizeof(url), "https://public.example.org/blobs/sha256/%s", f.hex);
        const char* const urls[] = { url, "http://plain.example.org/x" };
        const char* const none[] = { url, NULL };
        CHECK_STATUS(lantern_file_sources_add_mirrors(file, none, 2, NULL), LANTERN_ERROR_USAGE);
        CHECK(lantern_file_sources_left(file) == 1);
        CHECK_CALL(lantern_file_sources_add_mirrors(file, urls, 2, &error), LANTERN_OK, &error);
        CHECK(lantern_file_sources_left(file) == 2);
        lantern_file_sources_free(file);
    }
    fleet_close(&f);
}

static void an_update_reads_its_chunks_from_the_sources(void)
{
    fleet f;
    if (fleet_open(&f, true, true))
    {
        name_mirror(&f, "north.example.org", ALWAYS);
        lantern_error error        = LANTERN_INIT(lantern_error);
        lantern_file_sources* file = found(&f, false);
        /* The older version holds all but the first chunk */
        uint8_t* old = malloc(FILE_SIZE);
        if (old == NULL)
            abort();
        memcpy(old, f.file, FILE_SIZE);
        memset(old, 'x', CHUNK);
        lantern_seed seed             = { 0 };
        seed.bytes                    = old;
        seed.size                     = FILE_SIZE;
        lantern_delta_options options = LANTERN_INIT(lantern_delta_options);
        options.sources               = file;
        lantern_delta_report report   = LANTERN_INIT(lantern_delta_report);
        memory_sink sink;
        lantern_download_sink* out = memory_sink_make(&sink);
        CHECK_CALL(lantern_client_download_with_seeds(
                       f.client, &f.target, f.chunks, &seed, 1, out, &options, &report, &error),
            LANTERN_OK, &error);
        CHECK(!report.whole_file && report.from_ranges == CHUNK);
        CHECK(sink.size == FILE_SIZE && memcmp(sink.bytes, f.file, FILE_SIZE) == 0);
        CHECK(strcmp(f.asked, "north.example.org 0;") == 0);
        /* An app built before `sources`: its shorter struct names none */
        f.asked[0]          = '\0';
        options.struct_size = offsetof(lantern_delta_options, sources);
        CHECK_CALL(lantern_client_download_with_seeds(
                       f.client, &f.target, f.chunks, &seed, 1, out, &options, &report, &error),
            LANTERN_OK, &error);
        CHECK(strcmp(f.asked, "shelf 0;") == 0);
        lantern_download_sink_free(out);
        memory_sink_clear(&sink);
        free(old);
        lantern_file_sources_free(file);
    }
    fleet_close(&f);
}

static void what_is_missing_is_told(void)
{
    fleet f;
    if (fleet_open(&f, true, true))
    {
        lantern_file_sources* file = NULL;
        lantern_app_chunks* chunks = NULL;
        CHECK_STATUS(lantern_source_memory_create(NULL, NULL, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_stop_create(NULL, NULL, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_file_sources_create(NULL, &f.target, NULL, &file, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_app_chunks_create(NULL, 1, f.sha256, NULL, &chunks, NULL), LANTERN_ERROR_USAGE);
        CHECK(file == NULL && chunks == NULL);
        CHECK_STATUS(lantern_client_find_sources(f.client, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_download_with_sources(f.client, NULL, NULL, NULL, NULL, NULL),
            LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_read_chunks(f.client, NULL, 0, 1, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
        CHECK(lantern_file_sources_index(NULL) == NULL && lantern_file_sources_left(NULL) == 0);
        CHECK(!lantern_stop_is_set(NULL));
        lantern_stop_set(NULL, true);
        lantern_stop_free(NULL);
        lantern_file_sources_free(NULL);
        lantern_source_memory_free(NULL);
        lantern_app_chunks_free(NULL);
    }
    fleet_close(&f);
}

const test_case sources_tests[] = {
    { "sources: a file from the mirror its grant names", a_file_comes_from_the_mirror_its_grant_names },
    { "sources: a mirror's pace, without whose limit it is (L-6.7-6)",
        a_mirror_s_pace_is_told_without_whose_limit_it_is },
    { "sources: a mirror that lies is left", a_mirror_that_lies_is_left },
    { "sources: mirrors that refuse end on the server", mirrors_that_refuse_end_on_the_server },
    { "sources: a mirror's key, or the CA store", a_mirror_is_trusted_by_its_key_or_by_the_ca_store },
    { "sources: chunks read as they are needed", chunks_are_read_as_an_installer_needs_them },
    { "sources: a flag stops a download", a_flag_stops_a_download },
    { "sources: the document's mirrors come after", the_document_s_mirrors_are_tried_after },
    { "sources: an update reads from them", an_update_reads_its_chunks_from_the_sources },
    { "sources: what is missing is told", what_is_missing_is_told },
};
const size_t sources_test_count = COUNT(sources_tests);
