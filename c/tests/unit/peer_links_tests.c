/* A link between two devices through the C API (§ 19.8): its addresses,
 * 169.254.0.0/16, are among a device's networks over HTTPS alone, and only
 * while the app says that its user opened one. spec/vectors' peer-links, then
 * as many refusals as acceptances, on the client and on the peer. Every name
 * and key is made up. */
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
#define SERVER_UID "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14"
#define LINK "169.254.12.34"
#define HOME "192.168.1.20"
#define FAR "192.0.2.10"
static const char file_bytes[] = "Moss and Ember, a package made up for the tests";

/* Two keys a peer may show */
static const uint8_t spki_a[] = { 0x30, 0x03, 0x01, 0x02, 0x03 };
static const uint8_t spki_b[] = { 0x30, 0x03, 0x04, 0x05, 0x06 };

/* The app: one pin, and a user who always answers the same. */
typedef struct app
{
    bool pinned;
    lantern_peer_pin pin;
    int loads;
    int stores;
    lantern_peer_choice answer;
    int asked;
    lantern_peer_state state; /* of the last question */
} app;

static lantern_status app_load(void* user, lantern_str uid, lantern_peer_pin* out, bool* found)
{
    app* a = user;
    ++a->loads;
    *found = a->pinned && strcmp(uid.data, PEER_UID) == 0;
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
    (void)uid;
    ++a->stores;
    a->pinned = true;
    a->pin    = *pin;
    return LANTERN_OK;
}

static lantern_peer_choice app_choose(void* user, const lantern_peer_prompt* prompt)
{
    app* a = user;
    ++a->asked;
    a->state = prompt->state;
    return a->answer;
}

static lantern_peer_trust* trust_of(app* a)
{
    lantern_peer_trust_callbacks callbacks = LANTERN_INIT(lantern_peer_trust_callbacks);
    callbacks.user                         = a;
    callbacks.load                         = app_load;
    callbacks.store                        = app_store;
    callbacks.choose                       = app_choose;
    lantern_peer_trust* trust              = NULL;
    CHECK_STATUS(lantern_peer_trust_create(&callbacks, NULL, &trust, NULL), LANTERN_OK);
    return trust;
}

/* A client, a peer at `host` that holds a file, and the grant for it. */
typedef struct rig
{
    fake_server server;
    lantern_transport* transport;
    lantern_client* client;
    lantern_grant* grant;
    lantern_peer_endpoint peer;
    lantern_peer_identity identity;
    char origin[64];
    char path[128];
} rig;

static bool rig_open(rig* r, const char* host, bool tls, char key)
{
    memset(r, 0, sizeof(*r));
    fake_init(&r->server, ORIGIN);
    snprintf(r->origin, sizeof(r->origin), "%s://%s:47116", tls ? "https" : "http", host);
    r->server.peer_origin    = r->origin;
    r->server.peer_spki      = key == 'b' ? spki_b : spki_a;
    r->server.peer_spki_size = sizeof(spki_a);
    r->transport             = fake_peer_transport(&r->server, NULL);

    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = ORIGIN;
    config.user_agent            = "Links/1.0";
    config.transport             = r->transport;
    if (r->transport == NULL || lantern_client_create(&config, &r->client, NULL) != LANTERN_OK)
        return false;

    uint8_t sha256[32];
    lantern_sha256((const uint8_t*)file_bytes, sizeof(file_bytes) - 1, sha256);
    char hex[65];
    lantern_digest_to_hex(sha256, hex);
    snprintf(r->path, sizeof(r->path), "/lantern/v1/blobs/sha256/%s", hex);
    fake_add(&r->server, "HEAD", r->path, 200, NULL);
    char json[256];
    snprintf(json, sizeof(json),
        "{\"schema\":1,\"sha256\":\"%s\",\"size\":%zu,\"grant\":\"payload.signature\","
        "\"expires\":\"2026-12-22T09:40:00Z\"}",
        hex, sizeof(file_bytes) - 1);
    if (lantern_read_grant(json, strlen(json), NULL, NULL, &r->grant, NULL) != LANTERN_OK)
        return false;

    r->peer         = LANTERN_INIT(lantern_peer_endpoint);
    r->peer.host    = host;
    r->peer.port    = 47116;
    r->peer.base    = "/lantern";
    r->peer.tls     = tls;
    r->identity     = LANTERN_INIT(lantern_peer_identity);
    r->identity.uid = PEER_UID;
    if (tls)
    {
        /* It announces the key it shows */
        r->identity.has_spki = true;
        lantern_sha256(r->server.peer_spki, sizeof(spki_a), r->identity.spki);
    }
    return true;
}

static void rig_close(rig* r)
{
    lantern_grant_free(r->grant);
    lantern_client_free(r->client);
    lantern_transport_free(r->transport);
}

#define OPEN(r, host, tls, key)                                                                              \
    do                                                                                                       \
    {                                                                                                        \
        if (!rig_open(&(r), (host), (tls), (key)))                                                           \
        {                                                                                                    \
            rig_close(&(r));                                                                                 \
            REQUIRE(false);                                                                                  \
        }                                                                                                    \
    } while (0)

static lantern_status ask(rig* r, lantern_peer_trust* trust, bool* holds)
{
    return lantern_client_peer_holds_with_trust(
        r->client, &r->peer, &r->identity, r->grant, trust, holds, NULL);
}

/* The addresses (vectors/peer-links.json). */

/* [L-19.8-1] [L-19.8-2] [L-19.4-6] Where an address stands, and what a client does of a peer there */
static void the_address_of_every_vector(void)
{
    REQUIRE(COUNT(peer_link_cases) >= 16);
    bool kinds[5] = { false, false, false, false, false };
    uint8_t sha[32];
    lantern_sha256((const uint8_t*)file_bytes, sizeof(file_bytes) - 1, sha);
    for (size_t i = 0; i < COUNT(peer_link_cases); ++i)
    {
        const peer_link_case* v = &peer_link_cases[i];
        fprintf(stderr, "  vector: %s\n", v->name);
        const bool link = v->kind == LANTERN_PEER_ADDRESS_LINK;
        CHECK(lantern_peer_address_of(v->address) == v->kind);
        REQUIRE(v->kind >= 0 && v->kind < 5);
        kinds[v->kind] = true;
        CHECK(v->plain_http
            == (v->kind == LANTERN_PEER_ADDRESS_LOOPBACK || v->kind == LANTERN_PEER_ADDRESS_PRIVATE));
        CHECK(lantern_is_private_host(v->address) == (v->kind == LANTERN_PEER_ADDRESS_PRIVATE));
        CHECK(lantern_is_link_host(v->address) == link);
        CHECK(lantern_peer_over_link_of(v->address, false) == v->over_plain_http);
        CHECK(lantern_peer_over_link_of(v->address, true) == v->over_https);
        /* One of a device's networks to a client: a private one, or the link over HTTPS once its user
         * opened it */
        CHECK(lantern_near_peer(v->address, true, false) == v->plain_http);
        CHECK(lantern_near_peer(v->address, true, true) == (v->plain_http || link));
        CHECK(lantern_near_peer(v->address, false, true) == v->plain_http);
        if (strchr(v->address, '%') == NULL)
        {
            /* Plain HTTP there, with a grant: only to a private network or loopback */
            lantern_peer_endpoint peer = LANTERN_INIT(lantern_peer_endpoint);
            peer.host                  = v->address;
            peer.port                  = 47116;
            peer.base                  = "/l";
            lantern_string* url        = NULL;
            CHECK((lantern_peer_blob_url(&peer, sha, NULL, &url, NULL) == LANTERN_OK) == v->plain_http);
            lantern_string_free(url);
        }
    }
    /* The vectors name every kind */
    for (size_t kind = 0; kind < COUNT(kinds); ++kind)
        CHECK(kinds[kind]);
    CHECK(lantern_is_link_host("::ffff:169.254.12.34")); /* as a socket bound to "::" shows it */
    CHECK(lantern_peer_address_of(NULL) == LANTERN_PEER_ADDRESS_NONE);
    CHECK(!lantern_is_link_host(NULL));
    CHECK(lantern_peer_over_link_of(NULL, false) == LANTERN_PEER_OVER_LINK_STATES);
    CHECK(!lantern_near_peer(NULL, true, true));
}

/* The client: closed unless the app says that its user opened a link. */

/* [L-19.8-3] The range is closed by default: an HTTPS peer of a link is not asked, nor connected to */
static void no_client_asks_a_link_s_peer_by_itself(void)
{
    rig r;
    OPEN(r, LINK, true, 'a');
    app a                     = { 0 };
    a.answer                  = LANTERN_PEER_PIN;
    lantern_peer_trust* trust = trust_of(&a);
    bool holds                = true;
    CHECK(!lantern_client_peer_links(r.client));
    CHECK_STATUS(ask(&r, trust, &holds), LANTERN_ERROR_REFUSED);
    CHECK(!holds);
    CHECK(r.server.peer_requests == 0);
    CHECK(a.asked == 0 && a.loads == 0 && a.stores == 0);
    /* Once its user opened a link: first sight, as on any network */
    lantern_client_set_peer_links(r.client, true);
    CHECK(lantern_client_peer_links(r.client));
    CHECK_STATUS(ask(&r, trust, &holds), LANTERN_OK);
    CHECK(holds);
    CHECK(r.server.peer_requests == 1);
    CHECK(a.asked == 0 && a.stores == 1);
    /* …and closed again when the transfer ends */
    lantern_client_set_peer_links(r.client, false);
    CHECK_STATUS(ask(&r, trust, &holds), LANTERN_ERROR_REFUSED);
    CHECK(r.server.peer_requests == 1);
    lantern_peer_trust_free(trust);
    rig_close(&r);
    lantern_client_set_peer_links(NULL, true);
    CHECK(!lantern_client_peer_links(NULL));
}

/* [L-19.8-2] Open or not, plain HTTP is not spoken there; elsewhere stays out too */
static void a_plain_peer_of_a_link_is_never_asked_even_once_open(void)
{
    static const struct
    {
        const char* host;
        bool tls;
    } out[] = { { LINK, false }, { FAR, true }, { "169.255.0.1", true }, { "169.253.255.255", true } };
    for (int links = 0; links < 2; ++links)
    {
        for (size_t i = 0; i < COUNT(out); ++i)
        {
            rig r;
            OPEN(r, out[i].host, out[i].tls, 'a');
            lantern_client_set_peer_links(r.client, links == 1);
            app a                     = { 0 };
            a.answer                  = LANTERN_PEER_PIN;
            lantern_peer_trust* trust = trust_of(&a);
            bool holds                = true;
            CHECK_STATUS(ask(&r, trust, &holds), LANTERN_ERROR_REFUSED);
            CHECK(!holds);
            CHECK(r.server.peer_requests == 0);
            CHECK(a.asked == 0 && a.stores == 0);
            lantern_string* url = NULL;
            CHECK(lantern_peer_blob_url(&r.peer, r.identity.spki, NULL, &url, NULL) == LANTERN_ERROR_REFUSED);
            lantern_peer_trust_free(trust);
            rig_close(&r);
        }
    }
}

/* [L-19.8-2] Refused whatever its user would answer, and nothing is kept; a `plain` pin made on a home's
 * network lets nothing through on a link, and stays what it was */
static void plain_http_on_a_link_is_refused_without_a_question(void)
{
    static const lantern_peer_choice answers[] = { LANTERN_PEER_PIN, LANTERN_PEER_TRUST_ONCE };
    for (int pinned = 0; pinned < 2; ++pinned)
    {
        for (size_t i = 0; i < COUNT(answers); ++i)
        {
            rig r;
            OPEN(r, LINK, false, 'a');
            lantern_client_set_peer_links(r.client, true);
            app a                     = { 0 };
            a.answer                  = answers[i];
            a.pinned                  = pinned == 1;
            a.pin.mode                = LANTERN_PEER_PIN_PLAIN;
            lantern_peer_trust* trust = trust_of(&a);
            bool holds                = true;
            CHECK_STATUS(ask(&r, trust, &holds), LANTERN_ERROR_REFUSED);
            CHECK(!holds);
            CHECK(r.server.peer_requests == 0);
            CHECK(a.asked == 0 && a.stores == 0);
            CHECK(a.pinned == (pinned == 1) && a.pin.mode == LANTERN_PEER_PIN_PLAIN);
            lantern_peer_state state = -1;
            CHECK(!lantern_peer_trust_last_state(trust, &state));
            lantern_peer_trust_free(trust);
            rig_close(&r);
        }
    }
    /* The same peer on a home's network: known by its `plain` pin, and asked about without one, as § 19.6
     * says */
    for (int pinned = 0; pinned < 2; ++pinned)
    {
        rig r;
        OPEN(r, HOME, false, 'a');
        app a                     = { 0 };
        a.answer                  = LANTERN_PEER_REFUSE;
        a.pinned                  = pinned == 1;
        a.pin.mode                = LANTERN_PEER_PIN_PLAIN;
        lantern_peer_trust* trust = trust_of(&a);
        bool holds                = false;
        CHECK_STATUS(ask(&r, trust, &holds), pinned == 1 ? LANTERN_OK : LANTERN_ERROR_REFUSED);
        CHECK(a.asked == (pinned == 1 ? 0 : 1));
        CHECK(pinned == 1 || a.state == LANTERN_PEER_UNPROTECTED);
        CHECK(r.server.peer_requests == pinned);
        lantern_peer_trust_free(trust);
        rig_close(&r);
    }
}

/* [L-19.8-2] First sight pins, a known peer goes on, a changed one asks and is refused by default */
static void over_https_the_states_of_19_6_apply_as_they_are(void)
{
    app a    = { 0 };
    a.answer = LANTERN_PEER_REFUSE;
    uint8_t first[32];
    lantern_sha256(spki_a, sizeof(spki_a), first);
    lantern_peer_state state = -1;
    bool holds               = false;
    {
        rig r;
        OPEN(r, LINK, true, 'a');
        lantern_client_set_peer_links(r.client, true);
        lantern_peer_trust* trust = trust_of(&a);
        CHECK_STATUS(ask(&r, trust, &holds), LANTERN_OK);
        CHECK(lantern_peer_trust_last_state(trust, &state) && state == LANTERN_PEER_FIRST_SIGHT);
        CHECK(a.stores == 1 && a.pin.mode == LANTERN_PEER_PIN_TLS && memcmp(a.pin.spki, first, 32) == 0);
        lantern_peer_trust_end_transfer(trust);
        CHECK_STATUS(ask(&r, trust, &holds), LANTERN_OK);
        CHECK(lantern_peer_trust_last_state(trust, &state) && state == LANTERN_PEER_KNOWN);
        CHECK(a.asked == 0);
        CHECK(r.server.peer_requests == 2);
        lantern_peer_trust_free(trust);
        rig_close(&r);
    }
    {
        /* Another key, announced too */
        rig r;
        OPEN(r, LINK, true, 'b');
        lantern_client_set_peer_links(r.client, true);
        lantern_peer_trust* trust = trust_of(&a);
        CHECK_STATUS(ask(&r, trust, &holds), LANTERN_ERROR_REFUSED);
        CHECK(a.asked == 1 && a.state == LANTERN_PEER_CHANGED);
        CHECK(r.server.peer_requests == 0);
        CHECK(a.stores == 1 && memcmp(a.pin.spki, first, 32) == 0);
        lantern_peer_trust_free(trust);
        rig_close(&r);
    }
}

/* The peer. */

typedef struct shelf
{
    uint8_t sha[32];
    uint64_t size;
} shelf;

static bool held_size(void* user, const uint8_t sha256[32], uint64_t* size)
{
    const shelf* held = user;
    if (memcmp(held->sha, sha256, 32) != 0)
        return false;
    *size = held->size;
    return true;
}

static int64_t gate_time(void* user)
{
    (void)user;
    return grant_cases[0].peer_time;
}

/* Why a gate turns `remote` away before it reads its grant: 'l' (HTTPS alone on a link), 'n' (not one of its
 * networks); 0 when it goes on to judge the grant, which is good. */
static char refusal(lantern_peer_gate* gate, lantern_peer_request request, const char* remote, bool tls)
{
    request.remote_address      = remote;
    request.tls                 = tls;
    lantern_peer_answer* answer = NULL;
    char why                    = '?';
    if (lantern_peer_gate_handle(gate, &request, &answer, NULL) != LANTERN_OK)
        return why;
    const lantern_str body = lantern_peer_answer_body(answer);
    if (lantern_peer_answer_status(answer) == 200)
        why = '\0';
    else if (lantern_peer_answer_status(answer) == 403 && body.size > 0
        && strstr(body.data, "\"code\":\"forbidden\"") != NULL)
        why = strstr(body.data, "link between two devices") != NULL ? 'l' : 'n';
    lantern_peer_answer_free(answer);
    return why;
}

static bool replies(lantern_peer_responder* responder, const char* from)
{
    const lantern_str asks = lantern_discovery_request_peers();
    lantern_str reply      = { NULL, 0 };
    return lantern_peer_responder_reply(responder, (const uint8_t*)asks.data, asks.size, from, &reply);
}

static lantern_peer_responder* responder_of(bool tls)
{
    const char* servers[]          = { SERVER_UID };
    lantern_peer_announcement says = LANTERN_INIT(lantern_peer_announcement);
    says.uid                       = PEER_UID;
    says.name                      = "Noor's console";
    says.port                      = 47116;
    says.has_spki                  = tls;
    memset(says.spki, 0xab, sizeof(says.spki));
    says.servers                      = servers;
    says.server_count                 = 1;
    lantern_peer_responder* responder = NULL;
    CHECK_STATUS(lantern_peer_responder_create(&says, NULL, &responder, NULL), LANTERN_OK);
    return responder;
}

/* [L-19.8-1] [L-19.8-3] Plain HTTP: 403 and no reply to a link's devices, open or not. HTTPS: closed by
 * default, open once its user opened a link; elsewhere stays out either way */
static void a_peer_answers_a_link_over_https_once_its_user_opened_one(void)
{
    const grant_case* valid = &grant_cases[0];
    lantern_grant_key server;
    server.uid = valid->server_uid;
    REQUIRE(hex_to_bytes(valid->server_key, server.key, 32));
    shelf held;
    REQUIRE(hex_to_bytes(valid->path_sha256, held.sha, 32));
    lantern_grant_claims claims = LANTERN_INIT(lantern_grant_claims);
    REQUIRE_STATUS(lantern_verify_grant(valid->grant, held.sha, valid->peer_time, &server, 1, &claims, NULL),
        LANTERN_OK);
    held.size                          = claims.size;
    lantern_held_files_callbacks files = LANTERN_INIT(lantern_held_files_callbacks);
    files.user                         = &held;
    files.size_of                      = held_size;
    lantern_clock_callbacks clock      = LANTERN_INIT(lantern_clock_callbacks);
    clock.unix_seconds                 = gate_time;
    lantern_clock* time_source         = NULL;
    REQUIRE_STATUS(lantern_clock_create(&clock, NULL, &time_source, NULL), LANTERN_OK);
    lantern_peer_limits limits = LANTERN_INIT(lantern_peer_limits);
    limits.per_second          = 100;
    lantern_peer_gate* gate    = NULL;
    REQUIRE_STATUS(
        lantern_peer_gate_create(&server, 1, &files, time_source, &limits, NULL, &gate, NULL), LANTERN_OK);
    char target[160];
    snprintf(target, sizeof(target), "/lantern/v1/blobs/sha256/%s", valid->path_sha256);
    lantern_peer_request request  = LANTERN_INIT(lantern_peer_request);
    request.method                = "HEAD";
    request.target                = target;
    request.grant                 = valid->grant;
    lantern_peer_responder* https = responder_of(true);
    lantern_peer_responder* plain = responder_of(false);
    REQUIRE(https != NULL && plain != NULL);

    for (int links = 0; links < 2; ++links)
    {
        /* Closed, as when made; then its user opened a link */
        lantern_peer_gate_set_links(gate, links == 1);
        lantern_peer_responder_set_links(https, links == 1);
        lantern_peer_responder_set_links(plain, links == 1);
        /* Plain HTTP is never spoken there */
        CHECK(refusal(gate, request, LINK, false) == 'l');
        CHECK(refusal(gate, request, HOME, false) == '\0');
        CHECK(!replies(plain, LINK));
        CHECK(replies(plain, HOME));
        /* Over HTTPS: only once open, then judged as any caller, by its grant */
        CHECK(refusal(gate, request, LINK, true) == (links == 1 ? '\0' : 'n'));
        CHECK(replies(https, LINK) == (links == 1));
        CHECK(refusal(gate, request, HOME, true) == '\0');
        CHECK(replies(https, HOME));
        CHECK(refusal(gate, request, "169.253.255.255", true) == 'n');
        CHECK(refusal(gate, request, "169.255.0.1", true) == 'n');
        CHECK(refusal(gate, request, FAR, true) == 'n');
        CHECK(!replies(https, FAR));
    }
    /* …and closed again when its user closes the link */
    lantern_peer_gate_set_links(gate, false);
    lantern_peer_responder_set_links(https, false);
    CHECK(refusal(gate, request, LINK, true) == 'n');
    CHECK(!replies(https, LINK));
    lantern_peer_gate_set_links(NULL, true);
    lantern_peer_responder_set_links(NULL, true);

    lantern_peer_responder_free(https);
    lantern_peer_responder_free(plain);
    lantern_peer_gate_free(gate);
    lantern_clock_free(time_source);
}

const test_case peer_links_tests[] = {
    { "peer links: the address of every vector (L-19.8-1, L-19.8-2)", the_address_of_every_vector },
    { "peer links: no client asks a link's peer by itself (L-19.8-3)",
        no_client_asks_a_link_s_peer_by_itself },
    { "peer links: a plain peer of a link is never asked, even once open (L-19.8-2)",
        a_plain_peer_of_a_link_is_never_asked_even_once_open },
    { "peer links: plain HTTP on a link is refused without a question (L-19.8-2)",
        plain_http_on_a_link_is_refused_without_a_question },
    { "peer links: over HTTPS the states of 19.6 apply as they are (L-19.8-2)",
        over_https_the_states_of_19_6_apply_as_they_are },
    { "peer links: a peer answers a link over HTTPS, once its user opened one (L-19.8-1, L-19.8-3)",
        a_peer_answers_a_link_over_https_once_its_user_opened_one },
};
const size_t peer_links_test_count = COUNT(peer_links_tests);
