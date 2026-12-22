/* A peer's connection through the C API (§ 19.5, § 19.6): the pins the app
 * keeps, what its user is asked, and that nothing goes to a peer before it was
 * admitted; spec/vectors' peer-pinning. Every name and key is made up. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"
#include "vectors.h"

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))
#define ORIGIN "https://shelf.example.org"
#define PEER_UID "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"
#define PEER_HOST "192.168.1.20"
static const char file_bytes[] = "Frostline Tales, a package made up for the tests";

/* The keys the vectors call a and b */
static const uint8_t spki_a[] = { 0x30, 0x03, 0x01, 0x02, 0x03 };
static const uint8_t spki_b[] = { 0x30, 0x03, 0x04, 0x05, 0x06 };

static bool digest_of_key(char key, uint8_t out[32])
{
    if (key == '\0')
        return false;
    lantern_sha256(key == 'a' ? spki_a : spki_b, sizeof(spki_a), out);
    return true;
}

/* The app: one pin, and a user who always answers the same. */
typedef struct app
{
    bool pinned;
    char uid[40];
    lantern_peer_pin pin;
    int loads;
    int stores;
    lantern_status load_status;
    lantern_status store_status;
    lantern_peer_choice answer;
    int asked;
    lantern_peer_prompt prompt; /* the last, its texts below */
    char prompt_uid[40];
    char prompt_words[512];
    lantern_peer_choice prompt_choices[4];
    bool released;
} app;

static lantern_status app_load(void* user, lantern_str uid, lantern_peer_pin* out, bool* found)
{
    app* a = user;
    ++a->loads;
    if (a->load_status != LANTERN_OK)
        return a->load_status;
    *found = a->pinned && strcmp(a->uid, uid.data) == 0;
    if (*found)
    {
        out->mode = a->pin.mode;
        memcpy(out->spki, a->pin.spki, 32);
    }
    return LANTERN_OK;
}

static lantern_status app_store(void* user, lantern_str uid, const lantern_peer_pin* pin)
{
    app* a = user;
    ++a->stores;
    if (a->store_status != LANTERN_OK)
        return a->store_status;
    a->pinned = true;
    a->pin    = *pin;
    snprintf(a->uid, sizeof(a->uid), "%s", uid.data);
    return LANTERN_OK;
}

static lantern_peer_choice app_choose(void* user, const lantern_peer_prompt* prompt)
{
    app* a = user;
    ++a->asked;
    a->prompt = *prompt;
    snprintf(a->prompt_uid, sizeof(a->prompt_uid), "%s", prompt->uid.data);
    snprintf(a->prompt_words, sizeof(a->prompt_words), "%s", prompt->words.data);
    for (size_t i = 0; i < prompt->choice_count && i < COUNT(a->prompt_choices); ++i)
        a->prompt_choices[i] = prompt->choices[i];
    return a->answer;
}

static void app_release(void* user)
{
    ((app*)user)->released = true;
}

static lantern_peer_trust* trust_of(app* a, bool asks, const lantern_allocator* allocator)
{
    lantern_peer_trust_callbacks callbacks = LANTERN_INIT(lantern_peer_trust_callbacks);
    callbacks.user                         = a;
    callbacks.load                         = app_load;
    callbacks.store                        = app_store;
    callbacks.choose                       = asks ? app_choose : NULL;
    callbacks.release                      = app_release;
    lantern_peer_trust* trust              = NULL;
    CHECK_STATUS(lantern_peer_trust_create(&callbacks, allocator, &trust, NULL), LANTERN_OK);
    return trust;
}

/* A client, a peer that holds a file, and the grant for it. */
typedef struct rig
{
    fake_server server;
    lantern_transport* transport;
    lantern_client* client;
    lantern_grant* grant;
    lantern_peer_endpoint peer;
    lantern_peer_identity identity;
    lantern_download_target target;
    char path[128];
} rig;

static bool rig_open(rig* r, bool tls, char key)
{
    memset(r, 0, sizeof(*r));
    fake_init(&r->server, ORIGIN);
    r->server.peer_origin    = tls ? "https://" PEER_HOST ":47116" : "http://" PEER_HOST ":47116";
    r->server.peer_spki      = key == 'b' ? spki_b : spki_a;
    r->server.peer_spki_size = sizeof(spki_a);
    r->transport             = fake_peer_transport(&r->server, NULL);

    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = ORIGIN;
    config.user_agent            = "LanternCTests/0.6";
    config.transport             = r->transport;
    if (r->transport == NULL || lantern_client_create(&config, &r->client, NULL) != LANTERN_OK)
        return false;

    r->target      = LANTERN_INIT(lantern_download_target);
    r->target.url  = "v1/apps/a_1/file";
    r->target.size = sizeof(file_bytes) - 1;
    lantern_sha256((const uint8_t*)file_bytes, sizeof(file_bytes) - 1, r->target.sha256);
    char hex[65];
    lantern_digest_to_hex(r->target.sha256, hex);
    snprintf(r->path, sizeof(r->path), "/lantern/v1/blobs/sha256/%s", hex);
    fake_add(&r->server, "HEAD", r->path, 200, NULL);
    fake_header(
        fake_add(&r->server, "GET", r->path, 200, file_bytes), "Content-Type", "application/octet-stream");
    char json[256];
    snprintf(json, sizeof(json),
        "{\"schema\":1,\"sha256\":\"%s\",\"size\":%zu,\"grant\":\"payload.signature\","
        "\"expires\":\"2026-12-22T09:40:00Z\"}",
        hex, sizeof(file_bytes) - 1);
    if (lantern_read_grant(json, strlen(json), NULL, NULL, &r->grant, NULL) != LANTERN_OK)
        return false;

    r->peer         = LANTERN_INIT(lantern_peer_endpoint);
    r->peer.host    = PEER_HOST;
    r->peer.port    = 47116;
    r->peer.base    = "/lantern";
    r->peer.tls     = tls;
    r->identity     = LANTERN_INIT(lantern_peer_identity);
    r->identity.uid = PEER_UID;
    return true;
}

static void rig_close(rig* r)
{
    lantern_grant_free(r->grant);
    lantern_client_free(r->client);
    lantern_transport_free(r->transport);
}

#define OPEN(r, tls, key)                                                                                    \
    do                                                                                                       \
    {                                                                                                        \
        if (!rig_open(&(r), (tls), (key)))                                                                   \
        {                                                                                                    \
            rig_close(&(r));                                                                                 \
            REQUIRE(false);                                                                                  \
        }                                                                                                    \
    } while (0)

static lantern_status ask(
    rig* r, const lantern_peer_identity* identity, lantern_peer_trust* trust, bool* holds)
{
    return lantern_client_peer_holds_with_trust(r->client, &r->peer, identity, r->grant, trust, holds, NULL);
}

/* The file from the peer; its size, or 0. */
static lantern_status fetch(
    rig* r, const lantern_peer_identity* identity, lantern_peer_trust* trust, size_t* got)
{
    memory_sink sink;
    lantern_download_sink* out    = memory_sink_make(&sink);
    lantern_download_state* state = NULL;
    lantern_status status         = lantern_download_state_create(NULL, &state, NULL);
    if (status == LANTERN_OK)
        status = lantern_client_download_from_peer_with_trust(
            r->client, &r->peer, identity, r->grant, &r->target, state, out, trust, NULL);
    *got = sink.size;
    lantern_download_state_free(state);
    lantern_download_sink_free(out);
    memory_sink_clear(&sink);
    return status;
}

/* Each row of § 19.6's table, over a connection: goes on, or asks and is refused. */
/* L-19.6-3, L-19.6-4 */
static void states_of_the_vectors(void)
{
    REQUIRE(COUNT(peer_cases) >= 17);
    for (size_t i = 0; i < COUNT(peer_cases); ++i)
    {
        const peer_case* v = &peer_cases[i];
        rig r;
        OPEN(r, v->tls, v->presented);
        app a = { 0 };
        if (v->pinned)
        {
            a.pinned = true;
            snprintf(a.uid, sizeof(a.uid), "%s", PEER_UID);
            a.pin.mode = digest_of_key(v->pin, a.pin.spki) ? LANTERN_PEER_PIN_TLS : LANTERN_PEER_PIN_PLAIN;
        }
        lantern_peer_trust* trust = trust_of(&a, true, NULL);
        REQUIRE(trust != NULL);
        r.identity.uid      = v->has_uid ? PEER_UID : NULL;
        r.identity.has_spki = digest_of_key(v->announced, r.identity.spki);

        fprintf(stderr, "  vector: %s\n", v->name);
        lantern_peer_state state = -1;
        CHECK(!lantern_peer_trust_last_state(trust, &state));
        bool holds = false;
        CHECK_STATUS(ask(&r, &r.identity, trust, &holds), v->asks ? LANTERN_ERROR_REFUSED : LANTERN_OK);
        CHECK(holds == !v->asks);
        CHECK(lantern_peer_trust_last_state(trust, &state));
        CHECK(state == v->state);
        CHECK(a.asked == (v->asks ? 1 : 0));
        /* The grant went nowhere before the peer was admitted (L-19.6-1) */
        CHECK(r.server.peer_requests == (v->asks ? 0 : 1));
        CHECK(a.stores == (v->state == LANTERN_PEER_FIRST_SIGHT ? 1 : 0));
        if (!v->has_uid)
            CHECK(a.loads == 0);
        if (v->asks)
        {
            CHECK(a.prompt.state == v->state);
            CHECK(strcmp(a.prompt_uid, v->has_uid ? PEER_UID : "") == 0);
            CHECK(strcmp(a.prompt_words, lantern_peer_state_words(v->state, v->has_uid)) == 0);
            REQUIRE(a.prompt.choice_count == v->choice_count);
            CHECK(a.prompt_choices[0] == LANTERN_PEER_TRUST_ONCE);
            CHECK(v->choice_count == 2 || a.prompt_choices[1] == LANTERN_PEER_PIN);
            CHECK(a.prompt_choices[v->choice_count - 1] == LANTERN_PEER_REFUSE);
            CHECK(a.prompt.tls == v->tls);
            uint8_t digest[32];
            CHECK(a.prompt.has_presented == digest_of_key(v->presented, digest));
            CHECK(!a.prompt.has_presented || memcmp(a.prompt.presented, digest, 32) == 0);
            CHECK(a.prompt.has_announced == digest_of_key(v->announced, digest));
            CHECK(!a.prompt.has_announced || memcmp(a.prompt.announced, digest, 32) == 0);
            CHECK(a.prompt.has_pinned == digest_of_key(v->pin, digest));
            CHECK(!a.prompt.has_pinned || memcmp(a.prompt.pinned, digest, 32) == 0);
        }
        lantern_peer_trust_free(trust);
        CHECK(a.released);
        rig_close(&r);
    }
}

/* L-19.5-5 */
static void identities_of_the_vectors(void)
{
    REQUIRE(COUNT(identity_cases) >= 7);
    for (size_t i = 0; i < COUNT(identity_cases); ++i)
    {
        const identity_case* v = &identity_cases[i];
        fprintf(stderr, "  vector: %s\n", v->name);
        CHECK(STR_EQ(lantern_peer_identity_uid(v->txt_uid, v->reply_uid), v->uid));
    }
    CHECK(lantern_is_peer_uid(PEER_UID));
    CHECK(!lantern_is_peer_uid("0B6F1D4E-52A7-4C1B-9E30-7D2C8A41F6B3"));
    CHECK(!lantern_is_peer_uid("Lea's Switch"));
    CHECK(!lantern_is_peer_uid(NULL));
}

/* What an app gets that configured nothing: every peer refused, nothing sent. */
/* L-19.6-5 */
static void refused_by_default(void)
{
    for (int tls = 0; tls < 2; ++tls)
    {
        rig r;
        OPEN(r, tls == 1, 'a');
        r.identity.has_spki = digest_of_key('a', r.identity.spki);
        bool holds          = true;
        size_t got          = 0;
        CHECK_STATUS(
            lantern_client_peer_holds(r.client, &r.peer, r.grant, &holds, NULL), LANTERN_ERROR_REFUSED);
        CHECK(!holds);
        CHECK_STATUS(ask(&r, &r.identity, NULL, &holds), LANTERN_ERROR_REFUSED);
        CHECK_STATUS(fetch(&r, &r.identity, NULL, &got), LANTERN_ERROR_REFUSED);
        /* Pins kept, but nobody to ask, and a user who does not choose */
        app a                     = { 0 };
        lantern_peer_trust* trust = trust_of(&a, false, NULL);
        CHECK_STATUS(ask(&r, NULL, trust, &holds), LANTERN_ERROR_REFUSED);
        CHECK_STATUS(fetch(&r, NULL, trust, &got), LANTERN_ERROR_REFUSED);
        lantern_peer_trust_free(trust);
        trust    = trust_of(&a, true, NULL);
        a.answer = 77;
        CHECK_STATUS(fetch(&r, NULL, trust, &got), LANTERN_ERROR_REFUSED);
        CHECK(a.asked == 1);
        lantern_peer_trust_free(trust);
        CHECK(got == 0);
        CHECK(a.stores == 0);
        CHECK(r.server.peer_requests == 0);
        rig_close(&r);
    }
}

/* Once: for the transfer, the question and the file; asked again for the next. */
static void trusted_once(void)
{
    rig r;
    OPEN(r, true, 'a');
    app a                     = { 0 };
    a.answer                  = LANTERN_PEER_TRUST_ONCE;
    lantern_peer_trust* trust = trust_of(&a, true, NULL);
    bool holds                = false;
    size_t got                = 0;
    CHECK_STATUS(ask(&r, &r.identity, trust, &holds), LANTERN_OK);
    CHECK(holds);
    CHECK_STATUS(fetch(&r, &r.identity, trust, &got), LANTERN_OK);
    CHECK(got == sizeof(file_bytes) - 1);
    CHECK(a.asked == 1);
    char grant[64];
    CHECK(fake_last_header(&r.server, "Lantern-Grant", grant, sizeof(grant)) != NULL);
    CHECK(strcmp(grant, "payload.signature") == 0);
    CHECK_STATUS(ask(&r, &r.identity, trust, &holds), LANTERN_OK);
    CHECK(a.asked == 2);
    lantern_peer_trust_end_transfer(trust);
    CHECK_STATUS(ask(&r, &r.identity, trust, &holds), LANTERN_OK);
    CHECK(a.asked == 3);
    CHECK(a.stores == 0);
    lantern_peer_trust_free(trust);
    rig_close(&r);
}

/* Pinned: known from then on; another key asks, and the pin stays when it is refused. */
static void pinned_then_changed(void)
{
    rig r;
    OPEN(r, true, 'a');
    app a                     = { 0 };
    a.answer                  = LANTERN_PEER_PIN;
    lantern_peer_trust* trust = trust_of(&a, true, NULL);
    size_t got                = 0;
    CHECK_STATUS(fetch(&r, &r.identity, trust, &got), LANTERN_OK);
    CHECK(a.asked == 1);
    CHECK(a.pinned && a.pin.mode == LANTERN_PEER_PIN_TLS && a.pin.struct_size == sizeof(lantern_peer_pin));
    uint8_t digest[32];
    digest_of_key('a', digest);
    CHECK(memcmp(a.pin.spki, digest, 32) == 0);
    CHECK(strcmp(a.uid, PEER_UID) == 0);
    CHECK_STATUS(fetch(&r, &r.identity, trust, &got), LANTERN_OK);
    CHECK(a.asked == 1);

    a.answer           = LANTERN_PEER_REFUSE;
    r.server.peer_spki = spki_b;
    const int before   = r.server.peer_requests;
    CHECK_STATUS(fetch(&r, &r.identity, trust, &got), LANTERN_ERROR_REFUSED);
    CHECK(got == 0);
    CHECK(a.prompt.state == LANTERN_PEER_CHANGED);
    CHECK(r.server.peer_requests == before);
    CHECK(memcmp(a.pin.spki, digest, 32) == 0);
    lantern_peer_trust_free(trust);
    rig_close(&r);

    /* Plain HTTP, pinned as such */
    OPEN(r, false, 'a');
    a        = (app) { 0 };
    a.answer = LANTERN_PEER_PIN;
    trust    = trust_of(&a, true, NULL);
    CHECK_STATUS(fetch(&r, &r.identity, trust, &got), LANTERN_OK);
    CHECK(a.pinned && a.pin.mode == LANTERN_PEER_PIN_PLAIN);
    CHECK_STATUS(fetch(&r, &r.identity, trust, &got), LANTERN_OK);
    CHECK(a.asked == 1);
    lantern_peer_trust_free(trust);
    rig_close(&r);
}

/* L-19.6-10: nothing is kept about a peer with no uid, whatever the answer. */
static void no_pin_without_a_uid(void)
{
    static const char* const uids[] = { NULL, "", "Lea's Switch" };
    for (size_t i = 0; i < COUNT(uids); ++i)
    {
        rig r;
        OPEN(r, true, 'a');
        app a                     = { 0 };
        a.answer                  = LANTERN_PEER_PIN;
        lantern_peer_trust* trust = trust_of(&a, true, NULL);
        r.identity.uid            = uids[i];
        r.identity.has_spki       = digest_of_key('a', r.identity.spki);
        bool holds                = false;
        CHECK_STATUS(ask(&r, &r.identity, trust, &holds), LANTERN_ERROR_REFUSED);
        a.answer = LANTERN_PEER_TRUST_ONCE;
        CHECK_STATUS(ask(&r, &r.identity, trust, &holds), LANTERN_OK);
        CHECK(holds);
        CHECK(a.asked == 2);
        CHECK(a.loads == 0 && a.stores == 0);
        lantern_peer_trust_free(trust);
        rig_close(&r);
    }
}

/* A store that fails, or gives what it cannot: never read as "no pin". */
static void a_store_that_fails(void)
{
    rig r;
    OPEN(r, true, 'a');
    app a                     = { 0 };
    a.answer                  = LANTERN_PEER_TRUST_ONCE;
    lantern_peer_trust* trust = trust_of(&a, true, NULL);
    r.identity.has_spki       = digest_of_key('a', r.identity.spki);
    bool holds                = false;
    a.load_status             = LANTERN_ERROR_STORAGE;
    CHECK_STATUS(ask(&r, &r.identity, trust, &holds), LANTERN_ERROR_STORAGE);
    a.load_status  = LANTERN_OK;
    a.store_status = LANTERN_ERROR_STORAGE; /* first sight, which could not be kept */
    CHECK_STATUS(ask(&r, &r.identity, trust, &holds), LANTERN_ERROR_STORAGE);
    a.store_status = LANTERN_OK;
    a.pinned       = true;
    a.pin.mode     = 9;
    snprintf(a.uid, sizeof(a.uid), "%s", PEER_UID);
    CHECK_STATUS(ask(&r, &r.identity, trust, &holds), LANTERN_ERROR_STORAGE);
    CHECK(a.asked == 0);
    CHECK(r.server.peer_requests == 0);
    lantern_peer_trust_free(trust);
    rig_close(&r);
}

/* The app's own transport: one that does not know the check never gets the
 * request, and an answer that comes without it is not read. */
static void transports_that_do_not_check(void)
{
    rig r;
    OPEN(r, true, 'a');
    app a                     = { 0 };
    a.answer                  = LANTERN_PEER_TRUST_ONCE;
    lantern_peer_trust* trust = trust_of(&a, true, NULL);
    bool holds                = false;
    size_t got                = 0;
    r.server.forgets_check    = true;
    CHECK_STATUS(ask(&r, &r.identity, trust, &holds), LANTERN_ERROR_REFUSED);
    CHECK(!holds);
    CHECK_STATUS(fetch(&r, &r.identity, trust, &got), LANTERN_ERROR_REFUSED);
    CHECK(got == 0);

    lantern_transport* older     = fake_transport(&r.server, NULL);
    lantern_client* client       = NULL;
    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = ORIGIN;
    config.user_agent            = "LanternCTests/0.6";
    config.transport             = older;
    REQUIRE_STATUS(lantern_client_create(&config, &client, NULL), LANTERN_OK);
    const int before = r.server.requests;
    CHECK_STATUS(
        lantern_client_peer_holds_with_trust(client, &r.peer, &r.identity, r.grant, trust, &holds, NULL),
        LANTERN_ERROR_UNSUPPORTED);
    CHECK(r.server.requests == before);
    CHECK(a.asked == 0);
    lantern_client_free(client);
    lantern_transport_free(older);
    lantern_peer_trust_free(trust);
    rig_close(&r);
}

/* The certificate whole, as an app's TLS stack gives it. */
static void a_certificate_is_checked_by_its_key(void)
{
    rig r;
    OPEN(r, true, 'a');
    const spki_vector* v = &spki_vectors[0];
    const size_t size    = strlen(v->der) / 2;
    uint8_t* der         = malloc(size);
    REQUIRE(der != NULL && hex_to_bytes(v->der, der, size));
    r.server.peer_certificate      = der;
    r.server.peer_certificate_size = size;
    app a                          = { 0 };
    lantern_peer_trust* trust      = trust_of(&a, true, NULL);
    r.identity.has_spki            = hex_to_bytes(v->spki_sha256, r.identity.spki, 32);
    bool holds                     = false;
    CHECK_STATUS(ask(&r, &r.identity, trust, &holds), LANTERN_OK);
    CHECK(holds && a.asked == 0 && a.stores == 1);
    CHECK(memcmp(a.pin.spki, r.identity.spki, 32) == 0);
    /* Not a certificate: closed, and nobody asked about it */
    r.server.peer_certificate_size = 10;
    CHECK(ask(&r, &r.identity, trust, &holds) < 0);
    CHECK(!holds && a.asked == 0);
    CHECK(!lantern_connection_check_accept(NULL, spki_a, sizeof(spki_a)));
    CHECK(!lantern_connection_check_accept_certificate(NULL, der, size));
    lantern_peer_trust_free(trust);
    rig_close(&r);
    free(der);
}

/* A socket on which one peer answers. */
typedef struct answering
{
    char reply[1024];
    bool answered;
} answering;

static lantern_status udp_send(
    void* user, const char* address, uint16_t port, const uint8_t* bytes, size_t size)
{
    (void)user;
    (void)address;
    (void)port;
    (void)bytes;
    (void)size;
    return LANTERN_OK;
}

static lantern_status udp_receive(
    void* user, uint8_t* buffer, size_t capacity, uint32_t timeout_ms, lantern_datagram* out, bool* received)
{
    (void)timeout_ms;
    answering* a      = user;
    const size_t size = strlen(a->reply);
    *received         = !a->answered && size <= capacity;
    a->answered       = true;
    if (*received)
    {
        memcpy(buffer, a->reply, size);
        out->size = size;
        snprintf(out->address, sizeof(out->address), "%s", PEER_HOST);
        out->port = 47115;
    }
    return LANTERN_OK;
}

static bool any_server(void* user, const lantern_discovered_server* server)
{
    (void)user;
    (void)server;
    return true;
}

typedef struct seen_peer
{
    int count;
    char uid[40];
    bool has_spki;
    uint8_t spki[32];
} seen_peer;

static bool on_peer(void* user, const lantern_discovered_peer* peer)
{
    seen_peer* seen = user;
    ++seen->count;
    snprintf(seen->uid, sizeof(seen->uid), "%s", peer->uid.data);
    seen->has_spki = peer->has_spki;
    memcpy(seen->spki, peer->spki, 32);
    return true;
}

/* § 19.5: discovery gives what the peer says it is, a uid that is no UUID being none. */
static void discovery_gives_the_identity(void)
{
    static const char* const uids[] = { PEER_UID, "lea-switch" };
    for (size_t i = 0; i < COUNT(uids); ++i)
    {
        answering a = { "", false };
        snprintf(a.reply, sizeof(a.reply),
            "{\"lantern\":\"peer\",\"schema\":1,\"uid\":\"%s\",\"name\":\"Lea's Switch\",\"port\":47116,"
            "\"base\":\"/lantern\",\"tls\":true,\"spki\":\"%s\",\"slots\":2,"
            "\"servers\":[\"6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14\"]}",
            uids[i], spki_vectors[0].spki_sha256);
        lantern_udp_callbacks callbacks = LANTERN_INIT(lantern_udp_callbacks);
        callbacks.user                  = &a;
        callbacks.send_to               = udp_send;
        callbacks.receive               = udp_receive;
        lantern_udp_socket* socket      = NULL;
        REQUIRE_STATUS(lantern_udp_socket_create(&callbacks, NULL, &socket, NULL), LANTERN_OK);
        seen_peer seen                    = { 0 };
        lantern_discovery_options options = LANTERN_INIT(lantern_discovery_options);
        options.address                   = "192.168.1.255";
        options.wait_ms                   = 50;
        options.peers                     = true;
        options.on_peer                   = on_peer;
        CHECK_STATUS(lantern_discover(socket, &options, any_server, &seen, NULL), LANTERN_OK);
        CHECK(seen.count == 1);
        CHECK(strcmp(seen.uid, i == 0 ? PEER_UID : "") == 0);
        uint8_t announced[32];
        CHECK(hex_to_bytes(spki_vectors[0].spki_sha256, announced, 32));
        CHECK(seen.has_spki && memcmp(seen.spki, announced, 32) == 0);
        lantern_udp_socket_free(socket);
    }
}

static void names_words_and_misuse(void)
{
    CHECK(strcmp(lantern_peer_state_name(LANTERN_PEER_FIRST_SIGHT), "first sight") == 0);
    CHECK(strcmp(lantern_peer_state_name(6), "") == 0);
    CHECK(strcmp(lantern_peer_state_words(-1, true), "") == 0);
    for (lantern_peer_state state = LANTERN_PEER_KNOWN; state <= LANTERN_PEER_UNPROTECTED; ++state)
        CHECK(strlen(lantern_peer_state_words(state, true)) > 10);
    CHECK(strcmp(lantern_peer_state_words(LANTERN_PEER_UNPINNABLE, true),
              lantern_peer_state_words(LANTERN_PEER_UNPINNABLE, false))
        != 0);

    lantern_peer_trust* trust              = NULL;
    lantern_peer_trust_callbacks callbacks = LANTERN_INIT(lantern_peer_trust_callbacks);
    callbacks.load                         = app_load;
    CHECK_STATUS(lantern_peer_trust_create(&callbacks, NULL, &trust, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_peer_trust_create(NULL, NULL, &trust, NULL), LANTERN_ERROR_USAGE);
    CHECK(trust == NULL);
    lantern_peer_trust_free(NULL);
    lantern_peer_trust_end_transfer(NULL);
    CHECK(!lantern_peer_trust_last_state(NULL, NULL));

    counting_allocator counter        = { 0, 0, 0 };
    const lantern_allocator allocator = counting_allocator_make(&counter);
    app a                             = { 0 };
    trust                             = trust_of(&a, true, &allocator);
    CHECK(counter.live > 0);
    lantern_peer_trust_free(trust);
    CHECK(counter.live == 0);
    CHECK(a.released);
}

const test_case peer_trust_tests[] = {
    { "peer trust: the states of the vectors", states_of_the_vectors },
    { "peer trust: the identities of the vectors", identities_of_the_vectors },
    { "peer trust: refused by default", refused_by_default },
    { "peer trust: once", trusted_once },
    { "peer trust: pinned, then changed", pinned_then_changed },
    { "peer trust: no pin without a uid", no_pin_without_a_uid },
    { "peer trust: a store that fails", a_store_that_fails },
    { "peer trust: transports that do not check", transports_that_do_not_check },
    { "peer trust: a certificate, by its key", a_certificate_is_checked_by_its_key },
    { "peer trust: discovery gives the identity", discovery_gives_the_identity },
    { "peer trust: names, words and misuse", names_words_and_misuse },
};
const size_t peer_trust_test_count = COUNT(peer_trust_tests);
