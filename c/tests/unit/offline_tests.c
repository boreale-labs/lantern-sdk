/* A server that is away (SPEC.md § 27), through the C API: a client that keeps its permit, and a mirror or a
 * console that gives a file on it, each on its own side of the same calls. Every name here is made up. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))
#define ORIGIN "https://attic.example.org"
#define NORTH "https://north.example.org/lantern"
#define CONSOLE "https://192.168.1.20:47116/lantern"
#define UID "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14"
#define PEER "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23"
#define NOW 1798000000
#define DAY 86400
#define WITHDRAWN                                                                                            \
    "{\"files\":[],\"iat\":%d,\"keys\":[],\"purpose\":\"lantern-withdrawn-1\",\"schema\":1,"                 \
    "%s%s%s\"uid\":\"" UID "\"}"

static const uint8_t game[]       = "a small game that a mirror holds, and that a console lends";
static const uint8_t shown_spki[] = "the key that the holder shows";
#define GAME_SIZE (sizeof(game) - 1)

typedef struct attic
{
    counting_allocator counter;
    lantern_allocator allocator;
    uint8_t sha256[32];
    char hex[65];
    uint8_t spki[32];
    char spki_hex[65];
    char spki_named[65]; /* what the permit's answer says; empty: the CA store decides */
    char permit[1024];
    char root[65];
    char handshake[1200];
    char withdrawn[1024];
    char card[1024];
    char shared[256]; /* the body of the last PUT of a card */
    char kept[4096]; /* what the holder had kept */
    bool up;
    bool forgets_witness; /* a transport that never asks it */
    int permits_sent;
    int asked; /* how often the holder asked its server */
    uint32_t within;
    uint32_t random;
    lantern_transport* transport;
    lantern_clock* clock;
    lantern_random* dice;
    lantern_client* client;
    lantern_source_memory* memory;
    lantern_offline_holder* holder;
    lantern_peer_gate* gate;
    lantern_download_target target;
} attic;

static int64_t fixed_time(void* user)
{
    (void)user;
    return NOW;
}

static lantern_status dice(void* user, uint8_t* out, size_t size)
{
    attic* f = user;
    for (size_t i = 0; i < size; ++i)
    {
        f->random = f->random * 1664525u + 1013904223u;
        out[i]    = (uint8_t)(f->random >> 24U);
    }
    return LANTERN_OK;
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

/* `<payload>.<signature>`, as a server signs in advance */
static void sign_statement(const lantern_device_key* key, const char* payload, char* out)
{
    uint8_t signature[64];
    lantern_device_key_sign(key, (const uint8_t*)payload, strlen(payload), signature);
    base64((const uint8_t*)payload, strlen(payload), true, out);
    const size_t dot = strlen(out);
    out[dot]         = '.';
    base64(signature, sizeof(signature), true, out + dot + 1);
}

static const char* header_of(const lantern_request* request, const char* name)
{
    for (size_t i = 0; i < request->header_count; ++i)
    {
        const lantern_header* h = &request->headers[i];
        if (strlen(name) == h->name.size && memcmp(h->name.data, name, h->name.size) == 0)
            return h->value.data;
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

/* What a console's own HTTP server does with a request: the gate decides, the app sends */
static lantern_status holder_send(
    attic* f, const lantern_request* request, lantern_response* response, lantern_error* error)
{
    lantern_connection_check* check = request->check != NULL ? request->check : request->witness;
    if (check == NULL && header_of(request, "Lantern-Permit") != NULL)
        test_fail(__FILE__, __LINE__, "a permit over a connection that nobody checks");
    if (check != NULL && !(f->forgets_witness && check == request->witness)
        && !lantern_connection_check_accept(check, shown_spki, sizeof(shown_spki)))
    {
        lantern_error_set(error, LANTERN_ERROR_TRANSPORT, "the check closed the connection");
        return LANTERN_ERROR_TRANSPORT;
    }
    f->within = request->within_ms;
    f->permits_sent += header_of(request, "Lantern-Permit") != NULL ? 1 : 0;
    const char* host = request->url.data + strlen("https://");
    char name[64];
    snprintf(name, sizeof(name), "%.*s", (int)strcspn(host, "/"), host);
    lantern_peer_request in     = LANTERN_INIT(lantern_peer_request);
    in.method                   = request->method_name.data;
    in.target                   = strchr(host, '/');
    in.range                    = header_of(request, "Range");
    in.remote_address           = "192.168.1.40";
    in.host                     = name;
    in.permit                   = header_of(request, "Lantern-Permit");
    in.proof                    = header_of(request, "Lantern-Proof");
    in.holder                   = header_of(request, "Lantern-Holder");
    in.signature_input          = header_of(request, "Signature-Input");
    in.signature                = header_of(request, "Signature");
    in.tls                      = true;
    lantern_peer_answer* answer = NULL;
    if (!CHECK_CALL(lantern_peer_gate_handle(f->gate, &in, &answer, error), LANTERN_OK, error))
        return LANTERN_ERROR_TRANSPORT;
    bool open = lantern_response_status(response, lantern_peer_answer_status(answer));
    for (size_t i = 0; open && i < lantern_peer_answer_header_count(answer); ++i)
    {
        lantern_header h;
        if (lantern_peer_answer_header_at(answer, i, &h))
            open = lantern_response_header(response, h.name.data, h.name.size, h.value.data, h.value.size);
    }
    const lantern_str body = lantern_peer_answer_body(answer);
    if (open && body.size != 0)
        lantern_response_body(response, (const uint8_t*)body.data, body.size);
    else if (open && lantern_peer_answer_serve(answer) && !lantern_peer_answer_index(answer))
        lantern_response_body(
            response, game + lantern_peer_answer_offset(answer), (size_t)lantern_peer_answer_length(answer));
    if (lantern_peer_answer_slot(answer))
        lantern_peer_gate_release(f->gate);
    lantern_peer_answer_free(answer);
    return LANTERN_OK;
}

static lantern_status attic_send(
    void* user, const lantern_request* request, lantern_response* response, lantern_error* error)
{
    attic* f = user;
    if (strncmp(request->url.data, ORIGIN "/", strlen(ORIGIN) + 1) != 0)
        return holder_send(f, request, response, error);
    if (!f->up)
    {
        lantern_error_set(error, LANTERN_ERROR_TRANSPORT, "the server is unplugged");
        return LANTERN_ERROR_TRANSPORT;
    }
    const char* path = request->url.data + strlen(ORIGIN);
    char body[4096];
    if (strcmp(path, "/.well-known/lantern") == 0)
        return json(response, f->handshake);
    if (strncmp(path, "/api/lantern/v1/offline/files/", 30) == 0)
    {
        snprintf(body, sizeof(body), "{\"schema\":1,\"files\":[\"%s\"]}", f->hex);
        return json(response, body);
    }
    if (strcmp(path, "/api/lantern/v1/offline/withdrawn") == 0)
        return json(response, f->withdrawn);
    if (strcmp(path, "/api/lantern/v1/offline/card") == 0)
    {
        snprintf(f->shared, sizeof(f->shared), "%s %.*s", request->method_name.data, (int)request->body_size,
            request->body_size == 0 ? "" : (const char*)request->body);
        snprintf(body, sizeof(body), "{\"schema\":1,\"card\":\"%s\"}", f->card);
        return json(response, body);
    }
    if (strncmp(path, "/api/lantern/v1/offline", 23) == 0)
    {
        snprintf(body, sizeof(body),
            "{\"schema\":1,\"permit\":\"%s\",\"expires\":\"2027-01-01T00:00:00Z\","
            "\"files\":{\"url\":\"/api/lantern/v1/offline/files/%s\"},"
            "\"mirrors\":[{\"url\":\"" NORTH "\"%s%s%s}]}",
            f->permit, f->root, f->spki_named[0] == '\0' ? "" : ",\"spki\":\"", f->spki_named,
            f->spki_named[0] == '\0' ? "" : "\"");
        return json(response, body);
    }
    lantern_response_status(response, 404);
    return LANTERN_OK;
}

static bool size_of(void* user, const uint8_t sha256[32], uint64_t* size)
{
    const attic* f = user;
    *size          = GAME_SIZE;
    return memcmp(sha256, f->sha256, 32) == 0;
}

static void ask_withdrawn(void* user, lantern_withdrawn_answer* answer)
{
    attic* f = user;
    ++f->asked;
    if (f->up)
        lantern_client_ask_withdrawn(f->client, answer);
}

static void keep(void* user, lantern_str kept)
{
    attic* f = user;
    snprintf(f->kept, sizeof(f->kept), "%s", kept.data);
}

/* The permit, the card, the empty list of what was withdrawn, and the handshake */
static void attic_papers(attic* f, const lantern_device_key* server, const lantern_device_key* device)
{
    lantern_sha256(game, GAME_SIZE, f->sha256);
    lantern_digest_to_hex(f->sha256, f->hex);
    lantern_sha256(shown_spki, sizeof(shown_spki), f->spki);
    lantern_digest_to_hex(f->spki, f->spki_hex);
    uint8_t leaf[33] = { 0 };
    uint8_t root[32];
    memcpy(leaf + 1, f->sha256, 32);
    lantern_sha256(leaf, sizeof(leaf), root);
    lantern_digest_to_hex(root, f->root);
    uint8_t key[32];
    char device_text[48];
    char server_text[48];
    lantern_device_key_public_key(device, key);
    base64(key, sizeof(key), false, device_text);
    lantern_device_key_public_key(server, key);
    base64(key, sizeof(key), false, server_text);

    char payload[768];
    snprintf(payload, sizeof(payload),
        "{\"account\":\"a_leas-account\",\"count\":1,\"exp\":%d,\"iat\":%d,\"key\":\"%s\","
        "\"purpose\":\"lantern-permit-1\",\"root\":\"%s\",\"uid\":\"" UID "\"}",
        NOW + 7 * DAY, NOW, device_text, f->root);
    sign_statement(server, payload, f->permit);
    snprintf(payload, sizeof(payload),
        "{\"exp\":%d,\"iat\":%d,\"peer\":\"" PEER
        "\",\"purpose\":\"lantern-card-1\",\"spki\":\"%s\",\"uid\":\"" UID "\"}",
        NOW + DAY, NOW, f->spki_hex);
    sign_statement(server, payload, f->card);

    char list[256];
    uint8_t signature[64];
    char signature_text[96];
    snprintf(list, sizeof(list), WITHDRAWN, NOW - DAY, "", "", "");
    lantern_device_key_sign(server, (const uint8_t*)list, strlen(list), signature);
    base64(signature, sizeof(signature), false, signature_text);
    snprintf(
        f->withdrawn, sizeof(f->withdrawn), WITHDRAWN, NOW - DAY, "\"signature\":\"", signature_text, "\",");

    snprintf(f->handshake, sizeof(f->handshake),
        "{\"schema\":1,\"uid\":\"" UID
        "\",\"name\":\"Attic shelf\",\"base\":\"/api/lantern\",\"versions\":[1],"
        "\"platforms\":[\"switch\"],\"account\":{\"state\":\"active\",\"scopes\":[\"library\"],\"bound\":"
        "true},"
        "\"features\":{\"library\":1,\"peers\":1,\"offline\":1},\"auth\":{\"bearer_only\":true,\"skew\":300},"
        "\"peers\":{\"key\":\"%s\",\"grant_lifetime\":600},\"offline\":{\"lifetime\":604800,\"peers\":true},"
        "\"limits\":{\"page_size\":500}}",
        server_text);
}

static bool attic_open(attic* f)
{
    memset(f, 0, sizeof(*f));
    f->allocator               = counting_allocator_make(&f->counter);
    f->up                      = true;
    const lantern_allocator* a = &f->allocator;
    lantern_error error        = LANTERN_INIT(lantern_error);
    uint8_t seed[32];
    lantern_device_key* server = NULL;
    lantern_device_key* device = NULL;
    memset(seed, 9, sizeof(seed));
    bool good = CHECK_CALL(lantern_device_key_from_seed(seed, a, &server, &error), LANTERN_OK, &error);
    memset(seed, 4, sizeof(seed));
    good = good && CHECK_CALL(lantern_device_key_from_seed(seed, a, &device, &error), LANTERN_OK, &error);
    if (!good)
        return false;
    attic_papers(f, server, device);

    lantern_transport_callbacks transport = LANTERN_INIT(lantern_transport_callbacks);
    transport.user                        = f;
    transport.send                        = attic_send;
    transport.checks_peers                = true;
    transport.judges_mirrors              = true;
    lantern_clock_callbacks clock         = LANTERN_INIT(lantern_clock_callbacks);
    clock.unix_seconds                    = fixed_time;
    lantern_random_callbacks random       = LANTERN_INIT(lantern_random_callbacks);
    random.user                           = f;
    random.fill                           = dice;
    good = CHECK_CALL(lantern_transport_create(&transport, a, &f->transport, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_clock_create(&clock, a, &f->clock, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_random_create(&random, a, &f->dice, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_source_memory_create(a, &f->memory, &error), LANTERN_OK, &error);
    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = ORIGIN;
    config.user_agent            = "LanternTests/1.0";
    config.platform              = "switch";
    config.transport             = f->transport;
    config.clock                 = f->clock;
    config.random                = f->dice;
    config.allocator             = a;
    good = good && CHECK_CALL(lantern_client_create(&config, &f->client, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_client_set_credentials(f->client, "lt_lea-0123456789", device, &error),
            LANTERN_OK, &error);

    lantern_grant_key key = { .uid = UID };
    lantern_device_key_public_key(server, key.key);
    lantern_offline_holder_options options = LANTERN_INIT(lantern_offline_holder_options);
    options.server                         = &key;
    options.has_spki                       = true;
    options.account                        = "a_leas-account";
    memcpy(options.spki, f->spki, 32);
    lantern_offline_home_callbacks home = LANTERN_INIT(lantern_offline_home_callbacks);
    home.user                           = f;
    home.ask_withdrawn                  = ask_withdrawn;
    home.keep                           = keep;
    lantern_held_files_callbacks files  = LANTERN_INIT(lantern_held_files_callbacks);
    files.user                          = f;
    files.size_of                       = size_of;
    good                                = good
        && CHECK_CALL(lantern_offline_holder_create(&options, &home, f->clock, a, &f->holder, &error),
            LANTERN_OK, &error)
        && CHECK_CALL(lantern_peer_gate_create(&key, 1, &files, f->clock, NULL, a, &f->gate, &error),
            LANTERN_OK, &error);
    lantern_peer_gate_set_offline(f->gate, f->holder);

    lantern_download_target target = LANTERN_INIT(lantern_download_target);
    f->target                      = target;
    f->target.url                  = "/api/lantern/v1/files/f_attic";
    f->target.size                 = GAME_SIZE;
    memcpy(f->target.sha256, f->sha256, 32);
    lantern_device_key_free(device);
    lantern_device_key_free(server);
    return good;
}

static void attic_close(attic* f)
{
    lantern_peer_gate_free(f->gate);
    lantern_offline_holder_free(f->holder);
    lantern_client_free(f->client);
    lantern_source_memory_free(f->memory);
    lantern_random_free(f->dice);
    lantern_clock_free(f->clock);
    lantern_transport_free(f->transport);
    CHECK(f->counter.live == 0);
    CHECK(f->counter.bytes == 0);
}

static lantern_kept_permit* permit_of(attic* f)
{
    lantern_error error       = LANTERN_INIT(lantern_error);
    lantern_kept_permit* kept = NULL;
    CHECK_CALL(
        lantern_client_permit(f->client, NULL, NULL, &f->allocator, &kept, &error), LANTERN_OK, &error);
    CHECK(kept != NULL);
    return kept;
}

/* The file, on `kept`, and how it ended */
static lantern_status downloads(
    attic* f, const lantern_kept_permit* kept, bool with_console, lantern_error* error)
{
    lantern_peer_endpoint endpoint            = LANTERN_INIT(lantern_peer_endpoint);
    endpoint.host                             = "192.168.1.20";
    endpoint.port                             = 47116;
    endpoint.base                             = "/lantern";
    endpoint.tls                              = true;
    lantern_peer_identity identity            = LANTERN_INIT(lantern_peer_identity);
    identity.uid                              = PEER;
    const lantern_peer_endpoint* peers[]      = { &endpoint };
    const lantern_peer_identity* identities[] = { &identity };
    lantern_nearby_file* file                 = NULL;
    lantern_download_state* state             = NULL;
    memory_sink sink;
    lantern_download_sink* out = memory_sink_make(&sink);
    CHECK_CALL(lantern_nearby_file_create(f->memory, &f->target, kept, peers, identities,
                   with_console ? 1 : 0, lantern_client_server_time(f->client), &f->allocator, &file, error),
        LANTERN_OK, error);
    CHECK_CALL(lantern_client_find_index(f->client, file, NULL, error), LANTERN_OK, error);
    CHECK(lantern_nearby_file_index(file) == NULL);
    CHECK_CALL(lantern_download_state_create(&f->allocator, &state, error), LANTERN_OK, error);
    const lantern_status status
        = lantern_client_download_without_server(f->client, file, state, out, NULL, error);
    uint64_t mirrors = 0;
    uint64_t lent    = 0;
    uint64_t server  = 0;
    lantern_nearby_file_read(file, &mirrors, &lent, &server);
    if (status == LANTERN_OK)
    {
        CHECK(sink.size == GAME_SIZE && memcmp(sink.bytes, game, GAME_SIZE) == 0);
        CHECK((with_console ? lent : mirrors) == GAME_SIZE);
        CHECK(server == 0);
        CHECK(f->within > 0);
    }
    CHECK(lantern_nearby_file_away(file));
    lantern_download_sink_free(out);
    memory_sink_clear(&sink);
    lantern_download_state_free(state);
    lantern_nearby_file_free(file);
    return status;
}

static void a_permit_is_kept_and_read_back(void)
{
    attic f;
    if (attic_open(&f))
    {
        lantern_error error       = LANTERN_INIT(lantern_error);
        lantern_kept_permit* kept = permit_of(&f);
        CHECK(lantern_kept_permit_ends(kept) == NOW + 7 * DAY);
        CHECK(lantern_kept_permit_peers(kept));
        CHECK(strcmp(lantern_kept_permit_account(kept).data, "a_leas-account") == 0);
        lantern_grant_key server;
        CHECK(lantern_kept_permit_server(kept, &server));
        CHECK(strcmp(server.uid, UID) == 0);
        CHECK(!lantern_kept_permit_server(NULL, &server));
        CHECK(lantern_kept_permit_lists(kept, f.sha256, NOW));
        CHECK(!lantern_kept_permit_lists(kept, f.sha256, NOW + 7 * DAY));
        CHECK(!lantern_kept_permit_lists(kept, f.spki, NOW));
        CHECK(lantern_client_offers(f.client, LANTERN_FAMILY_OFFLINE) == 1);

        lantern_string* text = NULL;
        CHECK_CALL(lantern_kept_permit_write(kept, &f.allocator, &text, &error), LANTERN_OK, &error);
        const lantern_str json    = lantern_string_view(text);
        lantern_kept_permit* back = NULL;
        CHECK_CALL(
            lantern_kept_permit_read(json.data, json.size, &f.allocator, &back, &error), LANTERN_OK, &error);
        CHECK(lantern_kept_permit_lists(back, f.sha256, NOW));
        lantern_kept_permit_free(back);
        CHECK(lantern_kept_permit_read(json.data, json.size - 1, &f.allocator, &back, &error) != LANTERN_OK);
        CHECK(back == NULL);
        lantern_string_free(text);

        /* Nothing is asked again the same day, the server away or not */
        f.up                      = false;
        lantern_kept_permit* same = NULL;
        CHECK_CALL(
            lantern_client_permit(f.client, kept, NULL, &f.allocator, &same, &error), LANTERN_OK, &error);
        CHECK(same != NULL);
        lantern_kept_permit_free(same);
        lantern_kept_permit_free(kept);
    }
    attic_close(&f);
}

/* § 27.4 to § 27.6, both sides */
static void a_file_while_the_server_is_away(void)
{
    for (int by_spki = 0; by_spki < 2; ++by_spki)
    {
        attic f;
        if (attic_open(&f))
        {
            lantern_error error = LANTERN_INIT(lantern_error);
            if (by_spki == 1)
                memcpy(f.spki_named, f.spki_hex, sizeof(f.spki_named));
            lantern_kept_permit* kept = permit_of(&f);
            CHECK(lantern_offline_holder_follow(f.holder));
            CHECK(f.asked == 1 && f.kept[0] == '{');
            f.up = false;
            CHECK_CALL(downloads(&f, kept, false, &error), LANTERN_OK, &error);
            CHECK(f.permits_sent == 1);
            CHECK(downloads(&f, NULL, false, &error) == LANTERN_ERROR_TRANSPORT);
            CHECK(!lantern_offline_erases(&error));
            /* Its user stops sharing: the server's own error comes back */
            lantern_offline_holder_set_enabled(f.holder, false);
            CHECK(downloads(&f, kept, false, &error) == LANTERN_ERROR_TRANSPORT);
            CHECK(strstr(error.detail, "unplugged") != NULL);
            lantern_kept_permit_free(kept);
        }
        attic_close(&f);
    }
}

/* L-27.6-3: no permit over a connection whose key nobody looked at, or another's */
static void a_mirror_that_shows_another_key(void)
{
    attic f;
    if (attic_open(&f))
    {
        lantern_error error = LANTERN_INIT(lantern_error);
        CHECK(lantern_offline_holder_follow(f.holder));
        lantern_kept_permit* kept = permit_of(&f);
        f.up                      = false;
        f.forgets_witness         = true;
        CHECK(downloads(&f, kept, false, &error) == LANTERN_ERROR_TRANSPORT);
        CHECK(f.permits_sent == 0);
        lantern_kept_permit_free(kept);
        f.up = true;
        memset(f.spki_named, 'a', 64);
        kept = permit_of(&f);
        f.up = false;
        CHECK(downloads(&f, kept, false, &error) == LANTERN_ERROR_TRANSPORT);
        CHECK(f.permits_sent == 0);
        lantern_kept_permit_free(kept);
    }
    attic_close(&f);
}

/* § 27.5: a console, once its server's card says that it is its own */
static void a_console_lends_on_a_permit(void)
{
    attic f;
    if (attic_open(&f))
    {
        lantern_error error = LANTERN_INIT(lantern_error);
        memset(f.spki_named, 'a', 64); /* the mirror is out of the way */
        lantern_kept_permit* kept = permit_of(&f);
        CHECK(lantern_offline_holder_follow(f.holder));
        lantern_string* card = NULL;
        CHECK_CALL(lantern_client_share_card(f.client, PEER, f.spki, &f.allocator, &card, &error), LANTERN_OK,
            &error);
        char expected[256];
        snprintf(expected, sizeof(expected), "PUT {\"schema\":1,\"peer\":\"" PEER "\",\"spki\":\"%s\"}",
            f.spki_hex);
        CHECK(strcmp(f.shared, expected) == 0);
        lantern_string* none = NULL;
        CHECK(lantern_client_share_card(f.client, UID, f.spki, &f.allocator, &none, &error) != LANTERN_OK);
        CHECK(none == NULL);
        f.up = false;
        CHECK(downloads(&f, kept, true, &error) == LANTERN_ERROR_TRANSPORT); /* no card yet */
        CHECK(f.permits_sent == 0);
        lantern_offline_holder_set_card(f.holder, lantern_string_view(card).data);
        CHECK_CALL(downloads(&f, kept, true, &error), LANTERN_OK, &error);
        CHECK(f.permits_sent == 1);
        lantern_string* state = NULL;
        CHECK_CALL(lantern_offline_holder_kept(f.holder, &f.allocator, &state, &error), LANTERN_OK, &error);
        CHECK(strstr(lantern_string_view(state).data, lantern_string_view(card).data) != NULL);
        lantern_string_free(state);
        f.up = true;
        CHECK_CALL(lantern_client_drop_card(f.client, &error), LANTERN_OK, &error);
        CHECK(strcmp(f.shared, "DELETE ") == 0);
        lantern_string_free(card);
        lantern_kept_permit_free(kept);
    }
    attic_close(&f);
}

/* § 19.5: what the app gives to the system's discovery, or answers itself */
/* The consoles a permit may go to, with those of a link between two devices or not */
static size_t consoles_asked(attic* f, const lantern_kept_permit* kept, bool links)
{
    lantern_peer_endpoint found[3];
    lantern_peer_identity said[3];
    const lantern_peer_endpoint* peers[3];
    const lantern_peer_identity* identities[3];
    const char* const hosts[] = { "169.254.12.34", "169.254.12.35", "192.168.1.20" };
    const char* const uids[]
        = { PEER, "7c1e5a90-6d2f-4b83-a914-3f8e2d7b6c01", "3b8d2f61-9a4c-4e75-b0d2-6c1f8e3a9d47" };
    for (size_t i = 0; i < 3; ++i)
    {
        found[i]      = LANTERN_INIT(lantern_peer_endpoint);
        found[i].host = hosts[i];
        found[i].port = 47116;
        found[i].base = "/lantern";
        found[i].tls  = i != 1; /* the second answers plain HTTP on the link */
        said[i]       = LANTERN_INIT(lantern_peer_identity);
        said[i].uid   = uids[i];
        peers[i]      = &found[i];
        identities[i] = &said[i];
    }
    lantern_error error       = LANTERN_INIT(lantern_error);
    lantern_nearby_file* none = NULL;
    lantern_nearby_file* file = NULL;
    const int64_t now         = lantern_client_server_time(f->client);
    CHECK_CALL(lantern_nearby_file_create_with_links(
                   f->memory, &f->target, kept, NULL, NULL, 0, now, links, &f->allocator, &none, &error),
        LANTERN_OK, &error);
    CHECK_CALL(lantern_nearby_file_create_with_links(f->memory, &f->target, kept, peers, identities, 3, now,
                   links, &f->allocator, &file, &error),
        LANTERN_OK, &error);
    const size_t consoles = lantern_nearby_file_left(file) - lantern_nearby_file_left(none);
    if (!links)
    {
        /* false is lantern_nearby_file_create() */
        lantern_nearby_file* same = NULL;
        CHECK_CALL(lantern_nearby_file_create(
                       f->memory, &f->target, kept, peers, identities, 3, now, &f->allocator, &same, &error),
            LANTERN_OK, &error);
        CHECK(lantern_nearby_file_left(same) == lantern_nearby_file_left(file));
        lantern_nearby_file_free(same);
    }
    lantern_nearby_file_free(file);
    lantern_nearby_file_free(none);
    return consoles;
}

/* [L-19.8-3] [L-27.5-7] Without its server too: closed by default, HTTPS alone */
static void a_permit_goes_to_a_link_s_console_only_once_open(void)
{
    attic f;
    if (attic_open(&f))
    {
        lantern_kept_permit* kept = permit_of(&f);
        CHECK(lantern_kept_permit_peers(kept));
        CHECK(consoles_asked(&f, kept, false) == 1); /* the home's */
        CHECK(consoles_asked(&f, kept, true) == 2); /* and the link's, over HTTPS */
        lantern_kept_permit_free(kept);
    }
    attic_close(&f);
}

static void a_device_that_shares_says_so(void)
{
    lantern_error error            = LANTERN_INIT(lantern_error);
    const char* servers[]          = { UID };
    lantern_peer_announcement says = LANTERN_INIT(lantern_peer_announcement);
    says.uid                       = PEER;
    says.name                      = "Pocket phone";
    says.port                      = 9443;
    says.has_spki                  = true;
    memset(says.spki, 0xab, sizeof(says.spki));
    says.servers      = servers;
    says.server_count = 1;

    lantern_strings* txt = NULL;
    CHECK_CALL(lantern_peer_txt(&says, NULL, &txt, &error), LANTERN_OK, &error);
    CHECK(lantern_strings_count(txt) == 6);
    CHECK(strcmp(lantern_strings_at(txt, 0).data, "uid=" PEER) == 0);
    CHECK(strcmp(lantern_strings_at(txt, 1).data, "servers=" UID) == 0);
    CHECK(strcmp(lantern_strings_at(txt, 2).data, "path=/lantern") == 0);
    CHECK(strcmp(lantern_strings_at(txt, 4).data, "tls=1") == 0);
    lantern_strings_free(txt);

    lantern_peer_responder* responder = NULL;
    CHECK_CALL(lantern_peer_responder_create(&says, NULL, &responder, &error), LANTERN_OK, &error);
    const lantern_str asks = lantern_discovery_request_peers();
    lantern_str reply      = { NULL, 0 };
    CHECK(lantern_peer_responder_reply(
        responder, (const uint8_t*)asks.data, asks.size, "192.168.1.30", &reply));
    lantern_peer_reply* read = NULL;
    CHECK_CALL(lantern_read_peer_datagram((const uint8_t*)reply.data, reply.size, NULL, &read, &error),
        LANTERN_OK, &error);
    CHECK(lantern_peer_serves(read, UID));
    lantern_peer_reply_free(read);
    /* Neither a server's request, nor a global address */
    const lantern_str plain = lantern_discovery_request();
    CHECK(!lantern_peer_responder_reply(
        responder, (const uint8_t*)plain.data, plain.size, "192.168.1.30", &reply));
    CHECK(!lantern_peer_responder_reply(
        responder, (const uint8_t*)asks.data, asks.size, "203.0.113.4", &reply));
    lantern_peer_responder_free(responder);

    says.name = NULL;
    CHECK(lantern_peer_txt(&says, NULL, &txt, &error) == LANTERN_ERROR_USAGE);
    CHECK(txt == NULL);
    CHECK(lantern_peer_responder_create(&says, NULL, &responder, &error) == LANTERN_ERROR_USAGE);
    CHECK(responder == NULL);
    CHECK(lantern_peer_txt(NULL, NULL, &txt, &error) == LANTERN_ERROR_USAGE);
    CHECK(!lantern_peer_responder_reply(NULL, NULL, 0, NULL, &reply));
    lantern_peer_responder_free(NULL);
}

static void what_erases_a_permit(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    CHECK(!lantern_offline_erases(NULL));
    CHECK(!lantern_offline_erases(&error));
    error.http_status = 401;
    CHECK(lantern_offline_erases(&error));
    error.http_status = 403;
    CHECK(!lantern_offline_erases(&error));
    snprintf(error.code_text, sizeof(error.code_text), "account_frozen");
    CHECK(lantern_offline_erases(&error));
    error.http_status = 503;
    CHECK(!lantern_offline_erases(&error));
}

static void null_arguments_are_told(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    CHECK(lantern_client_permit(NULL, NULL, NULL, NULL, NULL, &error) == LANTERN_ERROR_USAGE);
    CHECK(lantern_kept_permit_read(NULL, 1, NULL, NULL, &error) == LANTERN_ERROR_USAGE);
    CHECK(lantern_nearby_file_create(NULL, NULL, NULL, NULL, NULL, 0, 0, NULL, NULL, &error)
        == LANTERN_ERROR_USAGE);
    CHECK(lantern_offline_holder_create(NULL, NULL, NULL, NULL, NULL, &error) == LANTERN_ERROR_USAGE);
    CHECK(lantern_client_find_index(NULL, NULL, NULL, &error) == LANTERN_ERROR_USAGE);
    CHECK(lantern_client_drop_card(NULL, &error) == LANTERN_ERROR_USAGE);
    CHECK(!lantern_offline_holder_follow(NULL));
    CHECK(lantern_offline_holder_kept(NULL, NULL, NULL, &error) == LANTERN_ERROR_USAGE);
    CHECK(lantern_kept_permit_account(NULL).data != NULL);
    lantern_client_ask_withdrawn(NULL, NULL);
    lantern_withdrawn_answer_set(NULL, 200, NULL, 0, NULL);
    lantern_offline_holder_set_card(NULL, NULL);
    lantern_offline_holder_set_enabled(NULL, true);
    lantern_peer_gate_set_offline(NULL, NULL);
    lantern_offline_holder_free(NULL);
    lantern_nearby_file_free(NULL);
    lantern_kept_permit_free(NULL);
}

const test_case offline_tests[] = {
    { "offline: a permit is kept, and read back", a_permit_is_kept_and_read_back },
    { "offline: a file while the server is away", a_file_while_the_server_is_away },
    { "offline: a mirror that shows another key", a_mirror_that_shows_another_key },
    { "offline: a console lends on a permit", a_console_lends_on_a_permit },
    { "offline: a permit goes to a link's console only once open (L-19.8-3)",
        a_permit_goes_to_a_link_s_console_only_once_open },
    { "offline: a device that shares says so", a_device_that_shares_says_so },
    { "offline: what erases a permit", what_erases_a_permit },
    { "offline: NULL arguments are told", null_arguments_are_told },
};
const size_t offline_test_count = COUNT(offline_tests);
