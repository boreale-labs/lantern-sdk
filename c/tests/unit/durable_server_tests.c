/* What a server keeps across a restart, through the C API: the accounts, their devices, the requests for
 * games (§ 11), the sync data (§ 20), the journal of the events (§ 18) and the secret, over the app's blobs.
 * A server is made, used, freed with all its stores and made again over the same blobs. Every name here is
 * made up (Mira, Noor). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"
#define MIRA "et_mira-0123456789abcdef0123456789abcdef"
#define NOOR "et_noor-0123456789abcdef0123456789abcdef"
#define LAMP "0100AB1200010000"
#define WISH_KEY "switch/" LAMP
#define LATER "{\"schema\":99,\"kept\":\"by a later version\"}"

/* ------------------------------------------------------ The app's blobs */

#define BLOBS_MAX 12
typedef struct kept_blob
{
    bool used;
    char name[100];
    uint8_t* bytes; /* NUL-terminated, for strstr */
    size_t size;
} kept_blob;

typedef struct disk
{
    kept_blob blobs[BLOBS_MAX];
    lantern_status failing;
    int appended;
    int released;
} disk;

static lantern_status disk_fails(const disk* d, lantern_error* error)
{
    if (d->failing != LANTERN_OK)
        lantern_error_set(error, d->failing, "the disk is full");
    return d->failing;
}

static kept_blob* blob_named(disk* d, const char* name)
{
    for (size_t i = 0; i < BLOBS_MAX; ++i)
        if (d->blobs[i].used && strcmp(d->blobs[i].name, name) == 0)
            return &d->blobs[i];
    return NULL;
}

/* Puts `size` bytes after the first `keep` ones of the blob, made when it is not there */
static lantern_status disk_put(disk* d, const char* name, size_t keep, const uint8_t* bytes, size_t size)
{
    kept_blob* blob = blob_named(d, name);
    for (size_t i = 0; blob == NULL && i < BLOBS_MAX; ++i)
        if (!d->blobs[i].used)
            blob = &d->blobs[i];
    if (blob == NULL)
        return LANTERN_ERROR_LIMIT;
    uint8_t* larger = realloc(blob->bytes, keep + size + 1);
    if (larger == NULL)
        return LANTERN_ERROR_MEMORY;
    if (size > 0)
        memcpy(larger + keep, bytes, size);
    larger[keep + size] = 0;
    blob->used          = true;
    blob->bytes         = larger;
    blob->size          = keep + size;
    snprintf(blob->name, sizeof(blob->name), "%s", name);
    return LANTERN_OK;
}

static void disk_write_text(disk* d, const char* name, const char* text)
{
    CHECK(disk_put(d, name, 0, (const uint8_t*)text, strlen(text)) == LANTERN_OK);
}

static bool disk_has(disk* d, const char* name, const char* text)
{
    const kept_blob* blob = blob_named(d, name);
    return blob != NULL && strstr((const char*)blob->bytes, text) != NULL;
}

static void disk_clear(disk* d)
{
    for (size_t i = 0; i < BLOBS_MAX; ++i)
        free(d->blobs[i].bytes);
    memset(d, 0, sizeof(*d));
}

static lantern_status cb_read(
    void* user, lantern_str name, size_t max_bytes, lantern_blob_sink* sink, lantern_error* error)
{
    (void)max_bytes;
    disk* d = user;
    if (disk_fails(d, error) != LANTERN_OK)
        return d->failing;
    const kept_blob* blob = blob_named(d, name.data);
    return blob == NULL ? LANTERN_OK : lantern_blob_sink_set(sink, blob->bytes, blob->size);
}

static lantern_status cb_write(
    void* user, lantern_str name, const uint8_t* bytes, size_t size, lantern_error* error)
{
    disk* d = user;
    return disk_fails(d, error) != LANTERN_OK ? d->failing : disk_put(d, name.data, 0, bytes, size);
}

static lantern_status cb_append(
    void* user, lantern_str name, const uint8_t* bytes, size_t size, lantern_error* error)
{
    disk* d = user;
    if (disk_fails(d, error) != LANTERN_OK)
        return d->failing;
    ++d->appended;
    const kept_blob* blob = blob_named(d, name.data);
    return disk_put(d, name.data, blob == NULL ? 0 : blob->size, bytes, size);
}

static lantern_status cb_remove(void* user, lantern_str name, lantern_error* error)
{
    disk* d = user;
    if (disk_fails(d, error) != LANTERN_OK)
        return d->failing;
    kept_blob* blob = blob_named(d, name.data);
    if (blob != NULL)
    {
        free(blob->bytes);
        memset(blob, 0, sizeof(*blob));
    }
    return LANTERN_OK;
}

static void cb_release(void* user)
{
    disk* d = user;
    ++d->released;
}

static lantern_blob_callbacks disk_callbacks(disk* d)
{
    lantern_blob_callbacks callbacks = LANTERN_INIT(lantern_blob_callbacks);
    callbacks.user                   = d;
    callbacks.read                   = cb_read;
    callbacks.write                  = cb_write;
    callbacks.append                 = cb_append;
    callbacks.remove                 = cb_remove;
    callbacks.release                = cb_release;
    return callbacks;
}

/* ------------------------------------------------- A server over them */

static lantern_status one_platform(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    return lantern_platform_sink_add(sink, "switch");
}

static lantern_status no_apps(
    void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error)
{
    (void)user;
    (void)filter;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static lantern_status no_file(void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)user;
    (void)name;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

/* Never the same bytes twice, the runs of a test included */
static lantern_status fill_random(void* user, uint8_t* out, size_t size)
{
    uint32_t* seed = user;
    for (size_t i = 0; i < size; ++i)
    {
        *seed  = *seed * 1103515245U + 12345U;
        out[i] = (uint8_t)(*seed >> 16);
    }
    return LANTERN_OK;
}

static int64_t fixed_time(void* user)
{
    (void)user;
    return 1790000000; /* 2026-09-21T14:13:20Z */
}

typedef struct rig
{
    counting_allocator counter;
    lantern_allocator allocator;
    disk* disk;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_blob_store* blobs;
    lantern_account_store* accounts;
    lantern_request_store* requests;
    lantern_sync_store* sync;
    lantern_event_log* events;
    uint8_t secret[32];
    bool secret_kept;
    lantern_server* server;
} rig;

static lantern_str str_of(const char* text)
{
    return (lantern_str) { text, strlen(text) };
}

static bool add_person(rig* r, const char* name, const char* token)
{
    static const char* const scopes[] = { "library", "requests", "sync.read", "sync.write" };
    lantern_error error               = LANTERN_INIT(lantern_error);
    lantern_account_info account      = LANTERN_INIT(lantern_account_info);
    account.name                      = name;
    account.scopes                    = scopes;
    account.scope_count               = 4;
    return CHECK_CALL(lantern_account_store_add_account(r->accounts, &account, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, str_of(token), str_of(name),
                          str_of("Console"), scopes, 4, NULL, 1789999000, NULL, &error),
            LANTERN_OK, &error);
}

static bool rig_open(rig* r, disk* d, uint32_t* seed)
{
    memset(r, 0, sizeof(*r));
    r->disk                                   = d;
    r->allocator                              = counting_allocator_make(&r->counter);
    lantern_error error                       = LANTERN_INIT(lantern_error);
    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.user                     = seed;
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds              = fixed_time;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.platforms                       = one_platform;
    callbacks.apps                            = no_apps;
    callbacks.file                            = no_file;
    const lantern_blob_callbacks blobs        = disk_callbacks(d);
    const lantern_allocator* memory           = &r->allocator;
    if (!CHECK_CALL(lantern_random_create(&random_callbacks, memory, &r->random, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_clock_create(&clock_callbacks, memory, &r->clock, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_library_create(&callbacks, memory, &r->library, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_blob_store_create(&blobs, memory, &r->blobs, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_account_store_create_durable(r->blobs, NULL, memory, &r->accounts, &error),
            LANTERN_OK, &error)
        || !CHECK_CALL(lantern_request_store_create_durable(r->blobs, NULL, memory, &r->requests, &error),
            LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_sync_store_create_durable(r->blobs, NULL, r->random, 0, memory, &r->sync, &error),
            LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_event_log_create_durable(r->blobs, NULL, memory, &r->events, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_durable_secret(r->blobs, NULL, r->random, r->secret, &r->secret_kept, &error),
            LANTERN_OK, &error))
        return false;
    CHECK(lantern_event_log_state(r->events) == LANTERN_DURABLE_NOTHING);
    if (lantern_account_store_state(r->accounts) == LANTERN_DURABLE_NOTHING
        && (!add_person(r, "mira", MIRA) || !add_person(r, "noor", NOOR)))
        return false;
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                   = "Frostline shelf";
    options.base                   = BASE;
    options.accounts               = r->accounts;
    options.requests               = r->requests;
    options.sync                   = r->sync;
    options.events                 = true;
    options.event_log              = r->events;
    options.secret                 = r->secret;
    return CHECK_CALL(
        lantern_server_create(&options, r->library, r->random, r->clock, memory, &r->server, &error),
        LANTERN_OK, &error);
}

static void rig_close(rig* r)
{
    const int released = r->disk->released;
    lantern_server_free(r->server);
    lantern_event_log_free(r->events);
    lantern_sync_store_free(r->sync);
    lantern_request_store_free(r->requests);
    lantern_account_store_free(r->accounts);
    lantern_blob_store_free(r->blobs);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    CHECK(r->blobs == NULL || r->disk->released == released + 1);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

static lantern_status ask(const rig* r, const char* method, const char* target, const char* token,
    const char* body, lantern_server_response** out)
{
    char bearer[160];
    snprintf(bearer, sizeof(bearer), "Bearer %s", token);
    const lantern_header headers[]
        = { { str_of("Authorization"), str_of(bearer) }, { str_of("Host"), str_of("shelf.example.org") },
              { str_of("Content-Type"), str_of("application/json") } };
    lantern_server_request request = LANTERN_INIT(lantern_server_request);
    request.method                 = str_of(method);
    request.target                 = str_of(target);
    request.headers                = headers;
    request.header_count           = body != NULL ? 3 : 2;
    request.body                   = (const uint8_t*)body;
    request.body_size              = body != NULL ? strlen(body) : 0;
    request.scheme                 = str_of("https");
    request.remote                 = str_of("192.0.2.1");
    lantern_error error            = LANTERN_INIT(lantern_error);
    return lantern_server_handle(r->server, &request, out, &error);
}

/* The status of a request, and its body in `out` when it is not NULL */
static int answer(const rig* r, const char* method, const char* target, const char* token, const char* body,
    char* out, size_t size)
{
    lantern_server_response* response = NULL;
    if (ask(r, method, target, token, body, &response) != LANTERN_OK)
        return -1;
    const int status       = lantern_server_response_status(response);
    const lantern_str said = lantern_server_response_body(response);
    if (out != NULL)
        snprintf(out, size, "%.*s", (int)said.size, said.size == 0 ? "" : said.data);
    lantern_server_response_free(response);
    return status;
}

/* What follows `before` in `text`, up to `end` */
static bool part_of(const char* text, const char* before, char end, char* out, size_t size)
{
    const char* at = strstr(text, before);
    if (at == NULL)
        return false;
    at += strlen(before);
    const char* stop = strchr(at, end);
    if (stop == NULL || (size_t)(stop - at) >= size)
        return false;
    memcpy(out, at, (size_t)(stop - at));
    out[stop - at] = '\0';
    return true;
}

/* The status of a stream asked for, and what its first step says */
static int stream_from(const rig* r, const char* since, const char* token, char* out, size_t size)
{
    char target[256];
    snprintf(target, sizeof(target), BASE "/v1/events%s%s",
        since == NULL ? "" : "?since=", since == NULL ? "" : since);
    lantern_server_response* stream = NULL;
    if (ask(r, "GET", target, token, NULL, &stream) != LANTERN_OK)
        return -1;
    const int status = lantern_server_response_status(stream);
    out[0]           = '\0';
    lantern_str said = { NULL, 0 };
    if (status == 200 && lantern_server_response_step(stream, 0, &said, NULL) && said.size > 0)
        snprintf(out, size, "%.*s", (int)said.size, said.data);
    lantern_server_response_free(stream);
    return status;
}

#define ASK_BODY "{\"schema\":1,\"platform\":\"switch\",\"title_id\":\"" LAMP "\"}"

static int wish(const rig* r, const char* token, const char* generation)
{
    char body[512];
    snprintf(body, sizeof(body),
        "{\"schema\":1,\"generation\":\"%s\",\"items\":[{\"key\":\"" WISH_KEY
        "\",\"value\":{\"platform\":\"switch\",\"title_id\":\"" LAMP
        "\"},\"updated\":\"2026-09-01T10:00:00.000Z\"}]}",
        generation);
    return answer(r, "PATCH", BASE "/v1/sync/wishes", token, body, NULL, 0);
}

/* ------------------------------------------------------------------ Tests */

/* L-18.1-3, L-20.5-1 */
static void a_restart_finds_everything(void)
{
    static disk d;
    uint32_t seed = 7;
    char text[4096];
    char generation[64];
    char request_id[64];
    char event_id[128];
    uint8_t secret[32];
    rig r;
    if (!rig_open(&r, &d, &seed))
    {
        rig_close(&r);
        disk_clear(&d);
        return;
    }
    CHECK(r.secret_kept);
    memcpy(secret, r.secret, sizeof(secret));
    CHECK(answer(&r, "GET", BASE "/v1/sync", MIRA, NULL, text, sizeof(text)) == 200);
    CHECK(part_of(text, "\"generation\":\"", '"', generation, sizeof(generation)));
    CHECK(stream_from(&r, NULL, MIRA, text, sizeof(text)) == 200);
    CHECK(part_of(text, "id: ", '\n', event_id, sizeof(event_id)));
    CHECK(answer(&r, "POST", BASE "/v1/requests", MIRA, ASK_BODY, text, sizeof(text)) == 201);
    CHECK(part_of(text, "\"id\":\"", '"', request_id, sizeof(request_id)));
    CHECK(wish(&r, MIRA, generation) == 200);
    CHECK(d.appended > 0);
    /* A token is kept by its hash alone */
    for (size_t i = 0; i < BLOBS_MAX; ++i)
        CHECK(!d.blobs[i].used || strstr((const char*)d.blobs[i].bytes, MIRA) == NULL);
    rig_close(&r);

    if (rig_open(&r, &d, &seed))
    {
        CHECK(lantern_account_store_state(r.accounts) == LANTERN_DURABLE_LOADED);
        CHECK(lantern_request_store_state(r.requests) == LANTERN_DURABLE_LOADED);
        CHECK(lantern_event_log_state(r.events) == LANTERN_DURABLE_LOADED);
        CHECK(r.secret_kept && memcmp(secret, r.secret, sizeof(secret)) == 0);
        /* The token still opens the account, whose request and wish are there */
        CHECK(answer(&r, "GET", BASE "/v1/requests", MIRA, NULL, text, sizeof(text)) == 200);
        CHECK(strstr(text, request_id) != NULL);
        CHECK(answer(&r, "GET", BASE "/v1/sync/wishes", MIRA, NULL, text, sizeof(text)) == 200);
        CHECK(strstr(text, generation) != NULL && strstr(text, WISH_KEY) != NULL);
        CHECK(lantern_sync_store_state(r.sync, str_of("mira")) == LANTERN_DURABLE_NOTHING);
        /* An event id of the run before goes on from there: what came after it is said */
        CHECK(stream_from(&r, event_id, MIRA, text, sizeof(text)) == 200);
        CHECK(strstr(text, "event: sync") != NULL);
        /* An account that is there already is not made twice */
        const char* const scopes[] = { "library" };
        lantern_account_info again = LANTERN_INIT(lantern_account_info);
        again.name                 = "mira";
        again.scopes               = scopes;
        again.scope_count          = 1;
        CHECK_STATUS(lantern_account_store_add_account(r.accounts, &again, NULL), LANTERN_ERROR_USAGE);
    }
    rig_close(&r);

    /* Another secret: the ids of the runs before are not this server's */
    const lantern_str name = str_of("secret");
    CHECK(cb_remove(&d, name, NULL) == LANTERN_OK);
    if (rig_open(&r, &d, &seed))
        CHECK(stream_from(&r, event_id, MIRA, text, sizeof(text)) != 200);
    rig_close(&r);
    disk_clear(&d);
}

/* L-20.5-3 */
static void an_account_deleted_is_gone_from_the_blobs(void)
{
    static disk d;
    uint32_t seed = 11;
    char text[4096];
    char generation[64];
    rig r;
    if (rig_open(&r, &d, &seed))
    {
        const char* const tokens[] = { MIRA, NOOR };
        for (size_t i = 0; i < 2; ++i)
        {
            CHECK(answer(&r, "GET", BASE "/v1/sync", tokens[i], NULL, text, sizeof(text)) == 200);
            CHECK(part_of(text, "\"generation\":\"", '"', generation, sizeof(generation)));
            CHECK(wish(&r, tokens[i], generation) == 200);
            CHECK(answer(&r, "POST", BASE "/v1/requests", tokens[i], ASK_BODY, NULL, 0) == 201);
        }
        CHECK(blob_named(&d, "sync.noor") != NULL);
        CHECK(disk_has(&d, "events", "noor"));
        CHECK_STATUS(lantern_server_delete_account(r.server, "noor", NULL), LANTERN_OK);
        CHECK(blob_named(&d, "sync.noor") == NULL);
        for (size_t i = 0; i < BLOBS_MAX; ++i)
            CHECK(!d.blobs[i].used || strstr((const char*)d.blobs[i].bytes, "noor") == NULL);
        CHECK(disk_has(&d, "accounts", "mira") && disk_has(&d, "requests", "mira"));
    }
    rig_close(&r);
    if (rig_open(&r, &d, &seed))
    {
        CHECK(answer(&r, "GET", BASE "/v1/requests", NOOR, NULL, NULL, 0) == 401);
        CHECK(answer(&r, "GET", BASE "/v1/requests", MIRA, NULL, NULL, 0) == 200);
    }
    rig_close(&r);
    disk_clear(&d);
}

static void what_a_later_version_wrote_is_not_written_over(void)
{
    static disk d;
    uint32_t seed = 13;
    char text[4096];
    rig r;
    disk_write_text(&d, "requests", LATER);
    disk_write_text(&d, "sync.mira", LATER);
    disk_write_text(&d, "events", LATER "\n");
    disk_write_text(&d, "secret", LATER);
    if (rig_open(&r, &d, &seed))
    {
        CHECK(lantern_request_store_state(r.requests) == LANTERN_DURABLE_NEWER);
        CHECK(lantern_event_log_state(r.events) == LANTERN_DURABLE_NEWER);
        CHECK(!r.secret_kept);
        CHECK(answer(&r, "POST", BASE "/v1/requests", MIRA, ASK_BODY, NULL, 0) == 500);
        CHECK(answer(&r, "GET", BASE "/v1/sync", MIRA, NULL, NULL, 0) == 500);
        CHECK(lantern_sync_store_state(r.sync, str_of("mira")) == LANTERN_DURABLE_NEWER);
        /* The others go on, and so do the events, in memory */
        CHECK(answer(&r, "GET", BASE "/v1/sync", NOOR, NULL, NULL, 0) == 200);
        CHECK(lantern_sync_store_state(r.sync, str_of("noor")) == LANTERN_DURABLE_NOTHING);
        CHECK(stream_from(&r, NULL, NOOR, text, sizeof(text)) == 200);
    }
    rig_close(&r);
    CHECK(disk_has(&d, "requests", "later") && disk_has(&d, "sync.mira", "later"));
    CHECK(disk_has(&d, "events", "later") && disk_has(&d, "secret", "later"));
    disk_clear(&d);
}

static void a_disk_that_fails_is_told(void)
{
    static disk d;
    uint32_t seed = 17;
    rig r;
    if (rig_open(&r, &d, &seed))
    {
        lantern_error error = LANTERN_INIT(lantern_error);
        d.failing           = LANTERN_ERROR_STORAGE;
        CHECK(answer(&r, "POST", BASE "/v1/requests", MIRA, ASK_BODY, NULL, 0) == 500);
        lantern_account_store* accounts = NULL;
        CHECK_STATUS(lantern_account_store_create_durable(r.blobs, NULL, &r.allocator, &accounts, &error),
            LANTERN_ERROR_STORAGE);
        CHECK(accounts == NULL && strcmp(error.detail, "the disk is full") == 0);
        uint8_t secret[32];
        bool kept = true;
        CHECK_STATUS(
            lantern_durable_secret(r.blobs, "other", r.random, secret, &kept, &error), LANTERN_ERROR_STORAGE);
        CHECK(!kept);
        d.failing = LANTERN_OK;

        /* Not one of the library's: an error, and never replaced */
        disk_write_text(&d, "odd", "no");
        lantern_request_store* requests = NULL;
        CHECK_STATUS(lantern_account_store_create_durable(r.blobs, "odd", &r.allocator, &accounts, &error),
            LANTERN_ERROR_STORAGE);
        CHECK_STATUS(lantern_request_store_create_durable(r.blobs, "odd", &r.allocator, &requests, &error),
            LANTERN_ERROR_STORAGE);
        CHECK_STATUS(
            lantern_durable_secret(r.blobs, "odd", r.random, secret, NULL, &error), LANTERN_ERROR_STORAGE);
        CHECK(accounts == NULL && requests == NULL && disk_has(&d, "odd", "no"));
    }
    rig_close(&r);
    disk_clear(&d);
}

static void the_stores_must_be_made_right(void)
{
    static disk d;
    uint32_t seed = 19;
    rig r;
    if (rig_open(&r, &d, &seed))
    {
        const lantern_allocator* memory = &r.allocator;
        lantern_account_store* accounts = NULL;
        lantern_request_store* requests = NULL;
        lantern_sync_store* sync        = NULL;
        lantern_event_log* events       = NULL;
        const lantern_status bad        = LANTERN_ERROR_USAGE;
        uint8_t secret[32];
        CHECK_STATUS(lantern_account_store_create_durable(NULL, NULL, memory, &accounts, NULL), bad);
        CHECK_STATUS(lantern_account_store_create_durable(r.blobs, NULL, memory, NULL, NULL), bad);
        CHECK_STATUS(lantern_account_store_create_durable(r.blobs, "../a", memory, &accounts, NULL), bad);
        CHECK_STATUS(lantern_request_store_create_durable(NULL, NULL, memory, &requests, NULL), bad);
        CHECK_STATUS(lantern_request_store_create_durable(r.blobs, NULL, memory, NULL, NULL), bad);
        CHECK_STATUS(lantern_sync_store_create_durable(NULL, NULL, r.random, 0, memory, &sync, NULL), bad);
        CHECK_STATUS(lantern_sync_store_create_durable(r.blobs, NULL, NULL, 0, memory, &sync, NULL), bad);
        CHECK_STATUS(lantern_sync_store_create_durable(r.blobs, NULL, r.random, 0, memory, NULL, NULL), bad);
        CHECK_STATUS(
            lantern_sync_store_create_durable(r.blobs, NULL, r.random, 100001, memory, &sync, NULL), bad);
        CHECK_STATUS(lantern_sync_store_create_durable(
                         r.blobs, "a-prefix-of-more-than-31-bytes.x", r.random, 0, memory, &sync, NULL),
            bad);
        CHECK_STATUS(lantern_event_log_create_durable(NULL, NULL, memory, &events, NULL), bad);
        CHECK_STATUS(lantern_event_log_create_durable(r.blobs, NULL, memory, NULL, NULL), bad);
        CHECK_STATUS(lantern_event_log_create_durable(r.blobs, ".hidden", memory, &events, NULL), bad);
        CHECK_STATUS(lantern_durable_secret(NULL, NULL, r.random, secret, NULL, NULL), bad);
        CHECK_STATUS(lantern_durable_secret(r.blobs, NULL, NULL, secret, NULL, NULL), bad);
        CHECK_STATUS(lantern_durable_secret(r.blobs, NULL, r.random, NULL, NULL, NULL), bad);

        /* Blobs of an app built before: no `append`, and no `remove` */
        lantern_blob_callbacks old = disk_callbacks(&d);
        old.struct_size            = offsetof(lantern_blob_callbacks, remove);
        lantern_blob_store* blobs  = NULL;
        CHECK_STATUS(lantern_blob_store_create(&old, memory, &blobs, NULL), LANTERN_OK);
        CHECK_STATUS(lantern_event_log_create_durable(blobs, NULL, memory, &events, NULL), bad);
        CHECK_STATUS(lantern_sync_store_create_durable(blobs, NULL, r.random, 0, memory, &sync, NULL), bad);
        CHECK_STATUS(lantern_account_store_create_durable(blobs, "old", memory, &accounts, NULL), LANTERN_OK);
        lantern_account_store_free(accounts);
        lantern_blob_store_free(blobs);
        CHECK(requests == NULL && sync == NULL && events == NULL);

        /* A journal of events is nothing without them */
        lantern_library_callbacks callbacks = LANTERN_INIT(lantern_library_callbacks);
        callbacks.platforms                 = one_platform;
        callbacks.apps                      = no_apps;
        callbacks.file                      = no_file;
        lantern_library* library            = NULL;
        lantern_server* server              = NULL;
        CHECK_STATUS(lantern_library_create(&callbacks, memory, &library, NULL), LANTERN_OK);
        lantern_server_options options = LANTERN_INIT(lantern_server_options);
        options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
        options.name                   = "Frostline shelf";
        options.event_log              = r.events;
        CHECK_STATUS(lantern_server_create(&options, library, r.random, r.clock, memory, &server, NULL), bad);
        CHECK(server == NULL);
        lantern_library_free(library);
    }
    rig_close(&r);
    disk_clear(&d);

    lantern_event_log_free(NULL);
    CHECK(lantern_account_store_state(NULL) == LANTERN_DURABLE_NOTHING);
    CHECK(lantern_request_store_state(NULL) == LANTERN_DURABLE_NOTHING);
    CHECK(lantern_sync_store_state(NULL, str_of("mira")) == LANTERN_DURABLE_NOTHING);
    CHECK(lantern_event_log_state(NULL) == LANTERN_DURABLE_NOTHING);
}

const test_case durable_server_tests[] = {
    { "durable server: a restart finds everything", a_restart_finds_everything },
    { "durable server: an account deleted is gone from the blobs",
        an_account_deleted_is_gone_from_the_blobs },
    { "durable server: what a later version wrote is not written over",
        what_a_later_version_wrote_is_not_written_over },
    { "durable server: a disk that fails is told", a_disk_that_fails_is_told },
    { "durable server: the stores must be made right", the_stores_must_be_made_right },
};
const size_t durable_server_test_count = sizeof(durable_server_tests) / sizeof(durable_server_tests[0]);
