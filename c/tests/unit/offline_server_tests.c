/* What a server of the C API signs for when it is away (§ 27; lantern_offline_store, lantern_offline_app),
 * and takes back: over callbacks of the app's, a server freed and made again over the same blobs. What a
 * permit holds is tested by the C++ library (cpp/tests/unit/server_offline_tests.cpp). Every name here is
 * made up. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define ORIGIN "https://shelf.example.org"
#define BASE "/api/lantern"
#define HELLO "/.well-known/lantern"
#define ROUTE BASE "/v1/offline"
#define TOKEN "et_salon-0123456789abcdef0123456789abcdef"
#define NEW_TOKEN "et_attic-0123456789abcdef0123456789abcdef"
#define PLAIN_TOKEN "et_phone-0123456789abcdef0123456789abcdef"
#define CARD                                                                                                 \
    "{\"schema\":1,\"peer\":\"0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23\",\"spki\":"                              \
    "\"77ab01c477ab01c477ab01c477ab01c477ab01c477ab01c477ab01c477ab01c4\"}"
#define NOW INT64_C(1798100000)
#define BLOBS 8
#define PACKAGE "a small game that this shelf holds"

typedef struct shelf
{
    counting_allocator counter;
    lantern_allocator allocator;
    /* The app's blobs */
    char names[BLOBS][120];
    char* bytes[BLOBS];
    size_t sizes[BLOBS];
    bool failing;
    /* The app's library */
    bool lists; /* it lists its game */
    /* What the app says of the permits */
    lantern_status answer;
    uint16_t http_status;
    uint32_t retry_after;
    bool unplugged; /* its game is away for a moment */
    char asked[200]; /* platform, address, account */
    char device[80];
    char left_out[80];
    int released;
    int nonce;
    int64_t now;
    lantern_device_key* key;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_account_store* accounts;
    lantern_blob_store* blobs;
    lantern_offline_store* store;
    lantern_offline_app* app;
    lantern_server* server;
} shelf;

static lantern_str str_of(const char* text)
{
    const lantern_str out = { text, strlen(text) };
    return out;
}

static int slot_of(const shelf* s, lantern_str name)
{
    for (int i = 0; i < BLOBS; ++i)
        if (s->bytes[i] != NULL && strcmp(s->names[i], name.data) == 0)
            return i;
    return -1;
}

static lantern_status disk(const shelf* s, lantern_error* error)
{
    if (!s->failing)
        return LANTERN_OK;
    lantern_error_set(error, LANTERN_ERROR_STORAGE, "the disk is gone");
    return LANTERN_ERROR_STORAGE;
}

static lantern_status read_blob(
    void* user, lantern_str name, size_t max_bytes, lantern_blob_sink* sink, lantern_error* error)
{
    const shelf* s = user;
    const int at   = slot_of(s, name);
    (void)max_bytes;
    if (disk(s, error) != LANTERN_OK)
        return LANTERN_ERROR_STORAGE;
    return at < 0 ? LANTERN_OK : lantern_blob_sink_set(sink, (const uint8_t*)s->bytes[at], s->sizes[at]);
}

static lantern_status remove_blob(void* user, lantern_str name, lantern_error* error)
{
    shelf* s     = user;
    const int at = slot_of(s, name);
    if (disk(s, error) != LANTERN_OK)
        return LANTERN_ERROR_STORAGE;
    if (at >= 0)
    {
        free(s->bytes[at]);
        s->bytes[at] = NULL;
    }
    return LANTERN_OK;
}

static lantern_status write_blob(
    void* user, lantern_str name, const uint8_t* bytes, size_t size, lantern_error* error)
{
    shelf* s = user;
    if (remove_blob(user, name, error) != LANTERN_OK)
        return LANTERN_ERROR_STORAGE;
    for (int i = 0; i < BLOBS; ++i)
    {
        if (s->bytes[i] != NULL)
            continue;
        s->bytes[i] = malloc(size + 1);
        if (s->bytes[i] == NULL)
            abort();
        memcpy(s->bytes[i], bytes, size);
        s->bytes[i][size] = '\0';
        s->sizes[i]       = size;
        snprintf(s->names[i], sizeof(s->names[i]), "%s", name.data);
        return LANTERN_OK;
    }
    return LANTERN_ERROR_STORAGE;
}

static int blobs_kept(const shelf* s)
{
    int kept = 0;
    for (int i = 0; i < BLOBS; ++i)
        kept += s->bytes[i] != NULL ? 1 : 0;
    return kept;
}

static lantern_status one_platform(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    return lantern_platform_sink_add(sink, "switch");
}

static lantern_status one_game(
    void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error)
{
    (void)filter;
    (void)error;
    if (!((const shelf*)user)->lists)
        return LANTERN_OK;
    lantern_app_entry entry = LANTERN_INIT(lantern_app_entry);
    entry.id                = "a_frostline";
    entry.platform          = "switch";
    entry.title_id          = "0100AB1200010000";
    entry.app_id            = "0100AB1200010000";
    entry.type              = "base";
    entry.version_name      = "1.0.0";
    entry.name              = "Frostline Tales";
    entry.size              = sizeof(PACKAGE) - 1;
    entry.format            = "nsp";
    lantern_sha256((const uint8_t*)PACKAGE, sizeof(PACKAGE) - 1, entry.sha256);
    entry.added     = "2026-10-10T12:00:00Z";
    entry.file_name = "f_frostline";
    return lantern_app_sink_add(sink, &entry);
}

static lantern_status no_file(void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)user;
    (void)name;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static lantern_status fill_random(void* user, uint8_t* out, size_t size)
{
    (void)user;
    memset(out, 0x5a, size);
    return LANTERN_OK;
}

static int64_t shelf_time(void* user)
{
    return ((const shelf*)user)->now;
}

static lantern_status said(const shelf* s, lantern_error* error)
{
    if (s->answer != LANTERN_OK)
    {
        lantern_error_set(error, s->answer, "Later.");
        error->http_status = s->http_status;
        error->retry_after = s->retry_after;
    }
    return s->answer;
}

static lantern_status on_mirrors(
    void* user, const lantern_offline_query* query, lantern_offline_mirror_sink* sink, lantern_error* error)
{
    shelf* s = user;
    uint8_t spki[32];
    memset(spki, 0xab, sizeof(spki));
    CHECK(query->struct_size == sizeof(*query));
    snprintf(s->asked, sizeof(s->asked), "%s %s %s", query->platform.data, query->address.data,
        query->account.data);
    snprintf(s->device, sizeof(s->device), "%s", query->device_id.data);
    CHECK_STATUS(lantern_offline_mirror_sink_add(sink, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_offline_mirror_sink_add(NULL, ORIGIN, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_offline_mirror_sink_add(sink, "http://192.0.2.4/lantern", NULL), LANTERN_OK);
    CHECK_STATUS(
        lantern_offline_mirror_sink_add(sink, "https://north.example.org/lantern", spki), LANTERN_OK);
    CHECK_STATUS(lantern_offline_mirror_sink_add(sink, "https://east.example.org", NULL), LANTERN_OK);
    return said(s, error);
}

static void on_left_out(void* user, lantern_str url)
{
    snprintf(((shelf*)user)->left_out, sizeof(((shelf*)user)->left_out), "%s", url.data);
}

static lantern_status on_away(void* user, lantern_offline_file_sink* sink, lantern_error* error)
{
    const shelf* s = user;
    uint8_t sha256[32];
    lantern_sha256((const uint8_t*)PACKAGE, sizeof(PACKAGE) - 1, sha256);
    CHECK_STATUS(lantern_offline_file_sink_add(sink, NULL), LANTERN_ERROR_USAGE);
    if (s->unplugged)
        CHECK_STATUS(lantern_offline_file_sink_add(sink, sha256), LANTERN_OK);
    return said(s, error);
}

static void on_release(void* user)
{
    ++((shelf*)user)->released;
}

static lantern_server_options options_of(const shelf* s)
{
    static uint8_t seed[32];
    lantern_sha256((const uint8_t*)"the shelf's key", 15, seed);
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                   = "Frostline shelf";
    options.base                   = BASE;
    options.accounts               = s->accounts;
    options.grant_seed             = seed;
    options.offline                = s->store;
    options.offline_app            = s->app;
    return options;
}

/* The server and the store of its permits, opened over the shelf's blobs; `state` is what it finds. */
static bool shelf_start(shelf* s, lantern_durable_state state)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    if (!CHECK_CALL(lantern_offline_store_create_durable(s->blobs, NULL, &s->allocator, &s->store, &error),
            LANTERN_OK, &error))
        return false;
    CHECK(lantern_offline_store_state(s->store) == state);
    const lantern_server_options options = options_of(s);
    return CHECK_CALL(
        lantern_server_create(&options, s->library, s->random, s->clock, &s->allocator, &s->server, &error),
        LANTERN_OK, &error);
}

static void shelf_stop(shelf* s)
{
    lantern_server_free(s->server);
    lantern_offline_store_free(s->store);
    s->server = NULL;
    s->store  = NULL;
}

static bool shelf_open(shelf* s)
{
    static const char* const scopes[] = { "library" };
    memset(s, 0, sizeof(*s));
    s->allocator        = counting_allocator_make(&s->counter);
    s->lists            = true;
    s->now              = NOW;
    lantern_error error = LANTERN_INIT(lantern_error);
    uint8_t seed[32];
    uint8_t public_key[32];
    lantern_sha256((const uint8_t*)TOKEN, strlen(TOKEN), seed);
    lantern_random_callbacks random   = LANTERN_INIT(lantern_random_callbacks);
    random.fill                       = fill_random;
    lantern_clock_callbacks clock     = LANTERN_INIT(lantern_clock_callbacks);
    clock.user                        = s;
    clock.unix_seconds                = shelf_time;
    lantern_library_callbacks games   = LANTERN_INIT(lantern_library_callbacks);
    games.user                        = s;
    games.platforms                   = one_platform;
    games.apps                        = one_game;
    games.file                        = no_file;
    lantern_blob_callbacks blobs      = LANTERN_INIT(lantern_blob_callbacks);
    blobs.user                        = s;
    blobs.read                        = read_blob;
    blobs.write                       = write_blob;
    blobs.remove                      = remove_blob;
    lantern_account_info account      = LANTERN_INIT(lantern_account_info);
    account.name                      = "lea";
    account.scopes                    = scopes;
    account.scope_count               = 1;
    lantern_offline_app_callbacks app = LANTERN_INIT(lantern_offline_app_callbacks);
    app.user                          = s;
    app.mirrors                       = on_mirrors;
    app.left_out                      = on_left_out;
    app.away                          = on_away;
    app.release                       = on_release;
    const lantern_allocator* memory   = &s->allocator;
    if (!CHECK_CALL(lantern_device_key_from_seed(seed, memory, &s->key, &error), LANTERN_OK, &error))
        return false;
    lantern_device_key_public_key(s->key, public_key);
    return CHECK_CALL(lantern_random_create(&random, memory, &s->random, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_clock_create(&clock, memory, &s->clock, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_library_create(&games, memory, &s->library, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_blob_store_create(&blobs, memory, &s->blobs, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_create_memory(memory, &s->accounts, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_account(s->accounts, &account, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_token(s->accounts, str_of(TOKEN), str_of("lea"),
                          str_of("Salon"), scopes, 1, public_key, NOW, NULL, &error),
            LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_token(s->accounts, str_of(PLAIN_TOKEN), str_of("lea"),
                          str_of("Phone"), scopes, 1, NULL, NOW, NULL, &error),
            LANTERN_OK, &error)
        && CHECK_CALL(lantern_offline_app_create(&app, memory, &s->app, &error), LANTERN_OK, &error)
        && shelf_start(s, LANTERN_DURABLE_NOTHING);
}

static void shelf_close(shelf* s)
{
    shelf_stop(s);
    CHECK(s->released == 0);
    lantern_offline_app_free(s->app);
    CHECK(s->released == 1);
    lantern_account_store_free(s->accounts);
    lantern_blob_store_free(s->blobs);
    lantern_library_free(s->library);
    lantern_clock_free(s->clock);
    lantern_random_free(s->random);
    lantern_device_key_free(s->key);
    for (int i = 0; i < BLOBS; ++i)
        free(s->bytes[i]);
    CHECK(s->counter.live == 0);
    CHECK(s->counter.bytes == 0);
}

/* The status of the answer to the device of `token`, which signs when it has a key, and its body.
 */
static uint16_t ask(shelf* s, const char* token, const char* method, const char* target, const char* body,
    char* out, size_t out_size)
{
    char authorization[100];
    char uri[300];
    char nonce[40];
    char digest[55] = "";
    snprintf(authorization, sizeof(authorization), "Bearer %s", token);
    snprintf(uri, sizeof(uri), "%s%s", ORIGIN, target);
    snprintf(nonce, sizeof(nonce), "offline-server-nonce-%06d", ++s->nonce);
    lantern_error error       = LANTERN_INIT(lantern_error);
    lantern_string* input     = NULL;
    lantern_string* signature = NULL;
    lantern_header headers[6] = { { str_of("Host"), str_of("shelf.example.org") },
        { str_of("Authorization"), str_of(authorization) } };
    size_t count              = 2;
    if (body != NULL)
    {
        uint8_t sha256[32];
        lantern_sha256((const uint8_t*)body, strlen(body), sha256);
        lantern_format_digest_field(sha256, digest);
        headers[count].name    = str_of("Content-Digest");
        headers[count++].value = str_of(digest);
        headers[count].name    = str_of("Content-Type");
        headers[count++].value = str_of("application/json");
    }
    if (strcmp(token, PLAIN_TOKEN) != 0)
    {
        lantern_signed_components parts = LANTERN_INIT(lantern_signed_components);
        parts.method                    = method;
        parts.target_uri                = uri;
        parts.authorization             = authorization;
        parts.content_digest            = digest;
        if (!CHECK_CALL(
                lantern_sign_components(s->key, &parts, s->now, nonce, NULL, &input, &signature, &error),
                LANTERN_OK, &error))
            return 0;
        headers[count].name    = str_of("Signature-Input");
        headers[count++].value = lantern_string_view(input);
        headers[count].name    = str_of("Signature");
        headers[count++].value = lantern_string_view(signature);
    }
    lantern_server_request request    = LANTERN_INIT(lantern_server_request);
    request.method                    = str_of(method);
    request.target                    = str_of(target);
    request.headers                   = headers;
    request.header_count              = count;
    request.body                      = (const uint8_t*)body;
    request.body_size                 = body == NULL ? 0 : strlen(body);
    request.scheme                    = str_of("https");
    request.remote                    = str_of("192.0.2.7");
    lantern_server_response* response = NULL;
    CHECK_CALL(lantern_server_handle(s->server, &request, &response, &error), LANTERN_OK, &error);
    const uint16_t status = lantern_server_response_status(response);
    const lantern_str got = lantern_server_response_body(response);
    CHECK(got.size < out_size);
    const size_t size = got.size < out_size ? got.size : 0;
    if (size != 0)
        memcpy(out, got.data, size);
    out[size] = '\0';
    lantern_server_response_free(response);
    lantern_string_free(input);
    lantern_string_free(signature);
    return status;
}

/* Whether the answer has this status, and says `part` (NULL: anything). */
static bool answers(
    shelf* s, const char* token, const char* method, const char* target, uint16_t status, const char* part)
{
    char body[4096];
    const uint16_t got = ask(s, token, method, target, NULL, body, sizeof(body));
    if (got == status && (part == NULL || strstr(body, part) != NULL))
        return true;
    printf("%s %s: %u %s\n", method, target, (unsigned)got, body);
    return false;
}

static void a_permit_and_its_mirrors(void)
{
    shelf s;
    if (!shelf_open(&s))
        return;
    CHECK(answers(&s, TOKEN, "GET", HELLO, 200, "\"offline\":{\"lifetime\":604800,\"peers\":false}"));
    CHECK(answers(&s, PLAIN_TOKEN, "GET", HELLO, 200, "\"offline\":0"));
    CHECK(answers(&s, PLAIN_TOKEN, "GET", ROUTE, 403, "\"forbidden\""));
    char body[4096];
    CHECK(ask(&s, TOKEN, "GET", ROUTE "?platform=switch", NULL, body, sizeof(body)) == 200);
    CHECK(strstr(body, "\"count\":1") != NULL);
    CHECK(strstr(body, "\"mirrors\":[{\"url\":\"https://north.example.org/lantern\",\"spki\":\"abababab")
        != NULL);
    CHECK(strstr(body, "{\"url\":\"https://east.example.org\"}") != NULL);
    CHECK(strcmp(s.asked, "switch 192.0.2.7 lea") == 0 && s.device[0] != '\0');
    CHECK(strcmp(s.left_out, "http://192.0.2.4/lantern") == 0);
    char* files = strstr(body, ROUTE "/files/");
    CHECK(files != NULL);
    if (files != NULL)
    {
        files[strcspn(files, "\"")] = '\0';
        char target[200];
        snprintf(target, sizeof(target), "%s", files);
        CHECK(answers(&s, TOKEN, "GET", target, 200, "{\"schema\":1,\"files\":[\""));
    }

    /* What the owner changes */
    lantern_error error               = LANTERN_INIT(lantern_error);
    lantern_offline_settings settings = LANTERN_INIT(lantern_offline_settings);
    settings.lifetime                 = 60;
    CHECK(lantern_server_set_offline_settings(s.server, &settings, &error) == LANTERN_ERROR_USAGE);
    CHECK(ask(&s, TOKEN, "PUT", ROUTE "/card", CARD, body, sizeof(body)) == 403);
    settings.lifetime = 3600;
    settings.peers    = true;
    CHECK_CALL(lantern_server_set_offline_settings(s.server, &settings, &error), LANTERN_OK, &error);
    CHECK(answers(&s, TOKEN, "GET", HELLO, 200, "\"offline\":{\"lifetime\":3600,\"peers\":true}"));
    CHECK(ask(&s, TOKEN, "PUT", ROUTE "/card", CARD, body, sizeof(body)) == 200);
    CHECK(strstr(body, "\"card\":\"") != NULL);
    CHECK(answers(&s, TOKEN, "DELETE", ROUTE "/card", 204, NULL));
    lantern_offline_settings now = LANTERN_INIT(lantern_offline_settings);
    lantern_server_offline_settings(s.server, &now);
    CHECK(!now.off && now.lifetime == 3600 && now.peers);
    lantern_offline_settings off = LANTERN_INIT(lantern_offline_settings);
    off.off                      = true;
    CHECK_CALL(lantern_server_set_offline_settings(s.server, &off, &error), LANTERN_OK, &error);
    CHECK(answers(&s, TOKEN, "GET", ROUTE, 404, NULL));
    shelf_close(&s);
}

static void a_right_that_went_is_withdrawn(void)
{
    shelf s;
    if (!shelf_open(&s))
        return;
    CHECK(answers(&s, TOKEN, "GET", ROUTE, 200, "\"permit\":\""));
    CHECK(blobs_kept(&s) == 2);

    /* On a disk that was unplugged, or while the library is read: nothing is withdrawn */
    s.lists     = false;
    s.unplugged = true;
    CHECK(answers(&s, TOKEN, "GET", ROUTE "/withdrawn", 200, "\"files\":[]"));
    s.unplugged   = false;
    s.answer      = LANTERN_ERROR_STORAGE;
    s.http_status = 503;
    s.retry_after = 30;
    CHECK(answers(&s, TOKEN, "GET", ROUTE "/withdrawn", 503, "Later."));
    s.http_status = 0;
    CHECK(answers(&s, TOKEN, "GET", ROUTE "/withdrawn", 500, NULL));
    s.answer = LANTERN_OK;

    /* The file left while the server was stopped: the next one, over the same blobs, withdraws it */
    shelf_stop(&s);
    if (!shelf_start(&s, LANTERN_DURABLE_LOADED))
        return;
    CHECK(answers(&s, TOKEN, "GET", ROUTE "/withdrawn", 200, "\"files\":[[\""));
    s.lists = true;
    CHECK(answers(&s, TOKEN, "GET", ROUTE, 200, "\"permit\":\""));

    /* A device revoked: the key of its permits, told to the one paired since */
    lantern_error error               = LANTERN_INIT(lantern_error);
    static const char* const scopes[] = { "library" };
    uint8_t public_key[32];
    lantern_device_key_public_key(s.key, public_key);
    CHECK_CALL(lantern_server_revoke_device(s.server, s.device, &error), LANTERN_OK, &error);
    CHECK(answers(&s, TOKEN, "GET", ROUTE "/withdrawn", 401, NULL));
    CHECK_CALL(lantern_account_store_add_token(s.accounts, str_of(NEW_TOKEN), str_of("lea"), str_of("Attic"),
                   scopes, 1, public_key, NOW, NULL, &error),
        LANTERN_OK, &error);
    CHECK(answers(&s, NEW_TOKEN, "GET", ROUTE "/withdrawn", 200, "\"keys\":[[\""));
    shelf_close(&s);
}

static void what_a_store_needs(void)
{
    shelf s;
    if (!shelf_open(&s))
        return;
    lantern_error error               = LANTERN_INIT(lantern_error);
    lantern_server* server            = NULL;
    lantern_server_options options    = options_of(&s);
    lantern_offline_settings settings = LANTERN_INIT(lantern_offline_settings);
    settings.lifetime                 = 31 * 86400;
    options.offline_settings          = &settings;
    CHECK(lantern_server_create(&options, s.library, s.random, s.clock, NULL, &server, &error)
        == LANTERN_ERROR_USAGE);
    options            = options_of(&s);
    options.grant_seed = NULL;
    CHECK(lantern_server_create(&options, s.library, s.random, s.clock, NULL, &server, &error)
        == LANTERN_ERROR_USAGE);
    options          = options_of(&s);
    options.accounts = NULL;
    CHECK(lantern_server_create(&options, s.library, s.random, s.clock, NULL, &server, &error)
        == LANTERN_ERROR_USAGE);
    options         = options_of(&s);
    options.offline = NULL;
    CHECK(lantern_server_create(&options, s.library, s.random, s.clock, NULL, &server, &error)
        == LANTERN_ERROR_USAGE);
    CHECK(server == NULL);

    /* Nothing is signed that could not be taken back */
    s.failing = true;
    CHECK(answers(&s, TOKEN, "GET", ROUTE, 500, NULL));
    s.failing = false;
    CHECK(answers(&s, TOKEN, "GET", ROUTE, 200, NULL));

    lantern_offline_store* store = NULL;
    lantern_blob_callbacks blobs = LANTERN_INIT(lantern_blob_callbacks);
    blobs.user                   = &s;
    blobs.read                   = read_blob;
    blobs.write                  = write_blob;
    lantern_blob_store* kept     = NULL;
    CHECK_CALL(lantern_blob_store_create(&blobs, NULL, &kept, &error), LANTERN_OK, &error);
    CHECK(lantern_offline_store_create_durable(kept, NULL, NULL, &store, &error) == LANTERN_ERROR_USAGE);
    CHECK(lantern_offline_store_create_durable(NULL, NULL, NULL, &store, &error) == LANTERN_ERROR_USAGE);
    CHECK(lantern_offline_store_create_durable(s.blobs, "not a name", NULL, &store, &error)
        == LANTERN_ERROR_USAGE);
    CHECK(store == NULL);
    lantern_blob_store_free(kept);
    CHECK_CALL(lantern_offline_store_create_memory(NULL, &store, &error), LANTERN_OK, &error);
    CHECK(lantern_offline_store_state(store) == LANTERN_DURABLE_NOTHING);
    lantern_offline_store_free(store);
    lantern_offline_store_free(NULL);

    /* An app that has nothing to say */
    lantern_offline_app* silent               = NULL;
    const lantern_offline_app_callbacks empty = LANTERN_INIT(lantern_offline_app_callbacks);
    CHECK(lantern_offline_app_create(NULL, NULL, &silent, &error) == LANTERN_ERROR_USAGE);
    CHECK_CALL(lantern_offline_app_create(&empty, NULL, &silent, &error), LANTERN_OK, &error);
    lantern_server_free(s.server);
    s.server            = NULL;
    options             = options_of(&s);
    options.offline_app = silent;
    CHECK_CALL(lantern_server_create(&options, s.library, s.random, s.clock, &s.allocator, &s.server, &error),
        LANTERN_OK, &error);
    char body[4096];
    CHECK(ask(&s, TOKEN, "GET", ROUTE, NULL, body, sizeof(body)) == 200);
    CHECK(strstr(body, "mirrors") == NULL);
    lantern_server_free(s.server);
    s.server = NULL;
    lantern_offline_app_free(silent);
    lantern_offline_app_free(NULL);

    /* A server without them */
    options             = options_of(&s);
    options.offline     = NULL;
    options.offline_app = NULL;
    CHECK_CALL(lantern_server_create(&options, s.library, s.random, s.clock, &s.allocator, &s.server, &error),
        LANTERN_OK, &error);
    lantern_offline_settings now = LANTERN_INIT(lantern_offline_settings);
    lantern_server_offline_settings(s.server, &now);
    CHECK(now.off);
    CHECK(lantern_server_set_offline_settings(s.server, &now, &error) == LANTERN_ERROR_USAGE);
    CHECK(lantern_server_set_offline_settings(NULL, &now, &error) == LANTERN_ERROR_USAGE);
    now.off = false;
    lantern_server_offline_settings(NULL, &now);
    CHECK(now.off);
    CHECK(answers(&s, TOKEN, "GET", ROUTE, 404, NULL));
    shelf_close(&s);
}

const test_case offline_server_tests[] = {
    { "offline server: a permit, its list, its mirrors and a card (L-27.1-2, L-27.1-5, L-27.5-1)",
        a_permit_and_its_mirrors },
    { "offline server: a right that went is withdrawn, after a restart too (L-27.3-1, L-27.3-2)",
        a_right_that_went_is_withdrawn },
    { "offline server: what a store of permits needs", what_a_store_needs },
};
const size_t offline_server_test_count = sizeof(offline_server_tests) / sizeof(offline_server_tests[0]);
