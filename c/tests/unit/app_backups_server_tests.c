/* The apps' own backups (§ 9.5) of a server, through the C API: over the app's callbacks, in memory and over
 * the app's blobs; one kept as sent, listed, read back and erased, the owner's say, the limits, a failing
 * callback; and an account deleted whole from the app's own pages (§ 5.7). Every name here is made up. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"
#define BACKUPS BASE "/v1/app-backups"
#define SELF "org.example.frostline"
#define KEY_ID "0a1b2c3d4e5f6071"
#define MIRA "et_mira-0123456789abcdef0123456789abcdef"
#define NOOR "et_noor-0123456789abcdef0123456789abcdef"
#define KEPT_MAX 6
#define SIZE 600

typedef struct kept_backup
{
    bool used;
    char user[24];
    char platform[16];
    char homebrew[48];
    char backup_id[64];
    char created[32];
    char device[32];
    char device_id[64];
    char scheme[32];
    char key_id[24];
    uint8_t sha256[32];
    uint8_t* bytes;
    size_t size;
    uint64_t seq;
    char part_text[4][33];
    const char* parts[4];
    size_t part_count;
    char app_version[65];
} kept_backup;

typedef struct kept_blob
{
    bool used;
    char name[97];
    uint8_t* bytes;
    size_t size;
} kept_blob;

/* What the app keeps: backups for its callbacks, blobs for the library's durable store */
typedef struct app_state
{
    kept_backup backups[KEPT_MAX];
    kept_blob blobs[KEPT_MAX];
    uint64_t next;
    int released;
    lantern_status failing;
} app_state;

static bool same(const char* kept, lantern_str given)
{
    return strlen(kept) == given.size && (given.size == 0 || memcmp(kept, given.data, given.size) == 0);
}

static lantern_status fails(const app_state* state, lantern_error* error)
{
    if (state->failing != LANTERN_OK)
        lantern_error_set(error, state->failing, "the disk is gone");
    return state->failing;
}

static void released(void* user)
{
    ++((app_state*)user)->released;
}

static uint8_t* copy_of(const uint8_t* bytes, size_t size)
{
    uint8_t* copy = malloc(size + 1);
    if (copy == NULL)
        abort();
    if (size > 0)
        memcpy(copy, bytes, size);
    copy[size] = 0;
    return copy;
}

/* ------------------------------------------- The app's own store */

static lantern_status cb_backups(
    void* user, lantern_str account, lantern_app_backup_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (uint64_t seq = 1; seq <= state->next; ++seq)
        for (size_t i = 0; i < KEPT_MAX; ++i)
        {
            const kept_backup* b = &state->backups[i];
            if (!b->used || b->seq != seq || !same(b->user, account))
                continue;
            lantern_stored_app_backup entry = LANTERN_INIT(lantern_stored_app_backup);
            entry.platform                  = b->platform;
            entry.homebrew                  = b->homebrew;
            entry.backup_id                 = b->backup_id;
            entry.created                   = b->created;
            entry.size                      = b->size;
            memcpy(entry.sha256, b->sha256, 32);
            entry.device            = b->device;
            entry.device_id         = b->device_id;
            entry.encryption_scheme = b->scheme;
            entry.encryption_key_id = b->key_id;
            entry.parts             = b->parts;
            entry.part_count        = b->part_count;
            entry.app_version       = b->app_version;
            CHECK_STATUS(lantern_app_backup_sink_add(sink, &entry), LANTERN_ERROR_USAGE); /* no `seq` */
            entry.seq = b->seq;
            if (lantern_app_backup_sink_add(sink, &entry) != LANTERN_OK)
                return LANTERN_ERROR_USAGE;
        }
    return LANTERN_OK;
}

static lantern_status read_kept(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)error;
    const kept_backup* b = user;
    *read                = 0;
    if (offset < b->size)
    {
        *read = (size_t)(b->size - offset < size ? b->size - offset : size);
        memcpy(out, b->bytes + offset, *read);
    }
    return LANTERN_OK;
}

static lantern_status cb_archive(
    void* user, lantern_str account, lantern_str backup_id, lantern_file_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_backup* b = &state->backups[i];
        if (!b->used || !same(b->user, account) || !same(b->backup_id, backup_id))
            continue;
        lantern_file_info info = LANTERN_INIT(lantern_file_info);
        info.size              = b->size;
        memcpy(info.sha256, b->sha256, 32);
        info.content_type                    = "application/octet-stream";
        lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
        reader.user                          = b;
        reader.read                          = read_kept;
        return lantern_file_sink_set(sink, &info, &reader);
    }
    return LANTERN_OK;
}

static lantern_status cb_keep(void* user, lantern_str account, const lantern_stored_app_backup* backup,
    const uint8_t* bytes, size_t size, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    CHECK(backup->seq == 0 && backup->size == size);
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_backup* b = &state->backups[i];
        if (b->used)
            continue;
        b->used = true;
        snprintf(b->user, sizeof(b->user), "%.*s", (int)account.size, account.data);
        snprintf(b->platform, sizeof(b->platform), "%s", backup->platform);
        snprintf(b->homebrew, sizeof(b->homebrew), "%s", backup->homebrew);
        snprintf(b->backup_id, sizeof(b->backup_id), "%s", backup->backup_id);
        snprintf(b->created, sizeof(b->created), "%s", backup->created);
        snprintf(b->device, sizeof(b->device), "%s", backup->device);
        snprintf(b->device_id, sizeof(b->device_id), "%s", backup->device_id);
        snprintf(b->scheme, sizeof(b->scheme), "%s", backup->encryption_scheme);
        snprintf(b->key_id, sizeof(b->key_id), "%s", backup->encryption_key_id);
        memcpy(b->sha256, backup->sha256, 32);
        CHECK(backup->part_count <= 4);
        b->part_count = backup->part_count <= 4 ? backup->part_count : 4;
        for (size_t p = 0; p < b->part_count; ++p)
        {
            snprintf(b->part_text[p], sizeof(b->part_text[p]), "%s", backup->parts[p]);
            b->parts[p] = b->part_text[p];
        }
        snprintf(b->app_version, sizeof(b->app_version), "%s",
            backup->app_version == NULL ? "" : backup->app_version);
        b->bytes = copy_of(bytes, size);
        b->size  = size;
        b->seq   = ++state->next;
        return LANTERN_OK;
    }
    return LANTERN_ERROR_LIMIT;
}

static lantern_status cb_drop(
    void* user, lantern_str account, const lantern_str* backup_ids, size_t count, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t n = 0; n < count; ++n)
        for (size_t i = 0; i < KEPT_MAX; ++i)
        {
            kept_backup* b = &state->backups[i];
            if (!b->used || !same(b->user, account) || !same(b->backup_id, backup_ids[n]))
                continue;
            free(b->bytes);
            memset(b, 0, sizeof(*b));
        }
    return LANTERN_OK;
}

static lantern_status cb_forget(void* user, lantern_str account, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_backup* b = &state->backups[i];
        if (!b->used || !same(b->user, account))
            continue;
        free(b->bytes);
        memset(b, 0, sizeof(*b));
    }
    return LANTERN_OK;
}

static lantern_status cb_forget_parts(void* user, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        state->backups[i].part_count     = 0;
        state->backups[i].app_version[0] = '\0';
    }
    return LANTERN_OK;
}

static lantern_app_backup_callbacks store_callbacks(app_state* state)
{
    lantern_app_backup_callbacks callbacks = LANTERN_INIT(lantern_app_backup_callbacks);
    callbacks.user                         = state;
    callbacks.backups                      = cb_backups;
    callbacks.archive                      = cb_archive;
    callbacks.keep                         = cb_keep;
    callbacks.drop                         = cb_drop;
    callbacks.forget                       = cb_forget;
    callbacks.forget_parts                 = cb_forget_parts;
    callbacks.release                      = released;
    return callbacks;
}

/* ------------------------------------------- The app's blobs */

static lantern_status blob_read(
    void* user, lantern_str name, size_t max_bytes, lantern_blob_sink* sink, lantern_error* error)
{
    app_state* state = user;
    (void)max_bytes;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (state->blobs[i].used && same(state->blobs[i].name, name))
            return lantern_blob_sink_set(sink, state->blobs[i].bytes, state->blobs[i].size);
    return LANTERN_OK;
}

static lantern_status blob_remove(void* user, lantern_str name, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (state->blobs[i].used && same(state->blobs[i].name, name))
        {
            free(state->blobs[i].bytes);
            memset(&state->blobs[i], 0, sizeof(state->blobs[i]));
        }
    return LANTERN_OK;
}

static lantern_status blob_write(
    void* user, lantern_str name, const uint8_t* bytes, size_t size, lantern_error* error)
{
    app_state* state = user;
    if (blob_remove(user, name, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_blob* blob = &state->blobs[i];
        if (blob->used)
            continue;
        blob->used  = true;
        blob->bytes = copy_of(bytes, size);
        blob->size  = size;
        snprintf(blob->name, sizeof(blob->name), "%.*s", (int)name.size, name.data);
        return LANTERN_OK;
    }
    return LANTERN_ERROR_LIMIT;
}

static lantern_blob_callbacks blob_callbacks(app_state* state)
{
    lantern_blob_callbacks callbacks = LANTERN_INIT(lantern_blob_callbacks);
    callbacks.user                   = state;
    callbacks.read                   = blob_read;
    callbacks.write                  = blob_write;
    callbacks.release                = released;
    callbacks.remove                 = blob_remove;
    return callbacks;
}

static size_t blobs_of(const app_state* state)
{
    size_t count = 0;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        count += state->blobs[i].used ? 1 : 0;
    return count;
}

/* ------------------------------------------- A server */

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

/* Never the same bytes twice: two backups must not share an id */
static lantern_status fill_random(void* user, uint8_t* out, size_t size)
{
    (void)user;
    static uint32_t drawn;
    for (size_t i = 0; i < size; ++i)
        out[i] = (uint8_t)(0x30 + (drawn++ * 7 + i * 13) % 90);
    return LANTERN_OK;
}

static int64_t fixed_time(void* user)
{
    (void)user;
    return 1790000000;
}

typedef enum store_kind
{
    STORE_NONE,
    STORE_CALLBACKS,
    STORE_MEMORY,
    STORE_DURABLE
} store_kind;

typedef struct rig
{
    counting_allocator counter;
    lantern_allocator allocator;
    app_state app;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_account_store* accounts;
    lantern_blob_store* blobs;
    lantern_app_backup_store* store;
    lantern_server_options options;
    lantern_server* server;
} rig;

static lantern_str str_of(const char* text)
{
    const lantern_str out = { text, strlen(text) };
    return out;
}

static bool add_account(rig* r, const char* name, const char* token, lantern_error* error)
{
    static const char* const scopes[] = { "library", "app_backups" };
    lantern_account_info account      = LANTERN_INIT(lantern_account_info);
    account.name                      = name;
    account.scopes                    = scopes;
    account.scope_count               = 2;
    return CHECK_CALL(lantern_account_store_add_account(r->accounts, &account, error), LANTERN_OK, error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, str_of(token), str_of(name),
                          str_of("Console"), scopes, 2, NULL, 1789000000, NULL, error),
            LANTERN_OK, error);
}

static bool open_store(rig* r, store_kind kind, lantern_error* error)
{
    const lantern_app_backup_callbacks callbacks = store_callbacks(&r->app);
    const lantern_blob_callbacks blobs           = blob_callbacks(&r->app);
    switch (kind)
    {
        case STORE_CALLBACKS:
            return CHECK_CALL(lantern_app_backup_store_create(&callbacks, &r->allocator, &r->store, error),
                LANTERN_OK, error);
        case STORE_MEMORY:
            return CHECK_CALL(
                lantern_app_backup_store_create_memory(&r->allocator, &r->store, error), LANTERN_OK, error);
        case STORE_DURABLE:
            return CHECK_CALL(
                       lantern_blob_store_create(&blobs, &r->allocator, &r->blobs, error), LANTERN_OK, error)
                && CHECK_CALL(
                    lantern_app_backup_store_create_durable(r->blobs, NULL, &r->allocator, &r->store, error),
                    LANTERN_OK, error);
        default:
            return true;
    }
}

/* mira and noor hold the scope app_backups; the owner said `mode` */
static bool rig_open(rig* r, store_kind kind, lantern_app_backups_mode mode)
{
    memset(r, 0, sizeof(*r));
    r->allocator                              = counting_allocator_make(&r->counter);
    lantern_error error                       = LANTERN_INIT(lantern_error);
    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds              = fixed_time;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.platforms                       = one_platform;
    callbacks.apps                            = no_apps;
    callbacks.file                            = no_file;
    if (!CHECK_CALL(
            lantern_random_create(&random_callbacks, &r->allocator, &r->random, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_account_store_create_memory(&r->allocator, &r->accounts, &error), LANTERN_OK, &error)
        || !add_account(r, "mira", MIRA, &error) || !add_account(r, "noor", NOOR, &error)
        || !open_store(r, kind, &error))
        return false;
    const lantern_server_options blank = LANTERN_INIT(lantern_server_options);
    r->options                         = blank;
    r->options.uid                     = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    r->options.name                    = "Frostline shelf";
    r->options.base                    = BASE;
    r->options.accounts                = r->accounts;
    r->options.app_backups             = r->store;
    r->options.app_backups_mode        = mode;
    r->options.app_backups_kept        = 2;
    r->options.app_backup_size         = 1 << 20;
    r->options.app_backups_total       = 2 << 20;
    return CHECK_CALL(lantern_server_create(
                          &r->options, r->library, r->random, r->clock, &r->allocator, &r->server, &error),
        LANTERN_OK, &error);
}

static void rig_close(rig* r)
{
    lantern_server_free(r->server);
    lantern_app_backup_store_free(r->store);
    lantern_blob_store_free(r->blobs);
    lantern_account_store_free(r->accounts);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        free(r->app.backups[i].bytes);
        free(r->app.blobs[i].bytes);
    }
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

/* `sha-256=:BASE64:` of some bytes */
static void content_digest(const uint8_t* bytes, size_t size, char* out, size_t out_size)
{
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t hash[33]          = { 0 };
    lantern_sha256(bytes, size, hash);
    char text[45];
    for (size_t i = 0, at = 0; i < 33; i += 3)
    {
        const uint32_t v = ((uint32_t)hash[i] << 16) | ((uint32_t)hash[i + 1] << 8) | hash[i + 2];
        for (int shift = 18; shift >= 0; shift -= 6)
            text[at++] = table[(v >> shift) & 63];
    }
    text[43] = '=';
    text[44] = '\0';
    snprintf(out, out_size, "sha-256=:%s:", text);
}

static lantern_server_response* ask_told(const rig* r, const char* method, const char* target,
    const char* token, const uint8_t* body, size_t body_size, const char* parts, const char* app_version)
{
    char bearer[80];
    char digest[96];
    snprintf(bearer, sizeof(bearer), "Bearer %s", token);
    content_digest(body, body_size, digest, sizeof(digest));
    lantern_header headers[8] = {
        { str_of("Host"), str_of("shelf.example.org") },
        { str_of("Authorization"), str_of(bearer) },
        { str_of("Lantern-Platform"), str_of("switch") },
        { str_of("Content-Type"), str_of("application/octet-stream") },
        { str_of("Content-Digest"), str_of(digest) },
        { str_of("Lantern-Save-Encryption"), str_of("lantern-app-e2e-1; key_id=" KEY_ID) },
    };
    lantern_server_request request = LANTERN_INIT(lantern_server_request);
    request.method                 = str_of(method);
    request.target                 = str_of(target);
    request.headers                = headers;
    request.header_count           = body == NULL ? 3 : 6;
    if (parts != NULL)
    {
        headers[request.header_count].name    = str_of("Lantern-App-Backup-Parts");
        headers[request.header_count++].value = str_of(parts);
    }
    if (app_version != NULL)
    {
        headers[request.header_count].name    = str_of("Lantern-App-Version");
        headers[request.header_count++].value = str_of(app_version);
    }
    request.body                      = body;
    request.body_size                 = body_size;
    request.scheme                    = str_of("https");
    request.remote                    = str_of("127.0.0.1");
    lantern_error error               = LANTERN_INIT(lantern_error);
    lantern_server_response* response = NULL;
    CHECK_CALL(lantern_server_handle(r->server, &request, &response, &error), LANTERN_OK, &error);
    return response;
}

static lantern_server_response* ask(const rig* r, const char* method, const char* target, const char* token,
    const uint8_t* body, size_t body_size)
{
    return ask_told(r, method, target, token, body, body_size, NULL, NULL);
}

/* A request's status, its answer freed */
static int status_of(const rig* r, const char* method, const char* target, const char* token)
{
    lantern_server_response* response = ask(r, method, target, token, NULL, 0);
    const int status                  = lantern_server_response_status(response);
    lantern_server_response_free(response);
    return status;
}

/* What an app sends: LTNAPP01, the key id's 8 bytes, then what nobody here can open */
static void make_sealed(uint8_t* out, size_t size, uint8_t fill)
{
    static const uint8_t key_id[8] = { 0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x60, 0x71 };
    memset(out, fill, size);
    memcpy(out, "LTNAPP01", 8);
    memcpy(out + 8, key_id, 8);
}

/* Sends one of `fill`: its status, and its id in `id` */
static int send_one(const rig* r, const char* token, uint8_t fill, char* id, size_t id_size)
{
    uint8_t sealed[SIZE];
    make_sealed(sealed, sizeof(sealed), fill);
    lantern_server_response* response = ask(r, "POST", BACKUPS "/" SELF, token, sealed, sizeof(sealed));
    const int status                  = lantern_server_response_status(response);
    const lantern_str body            = lantern_server_response_body(response);
    if (id_size > 0)
        id[0] = '\0';
    lantern_app_backup* entry = NULL;
    if (status < 300 && id_size > 0
        && CHECK_STATUS(lantern_read_app_backup(body.data, body.size, NULL, NULL, &entry, NULL), LANTERN_OK))
    {
        const lantern_str given = lantern_app_backup_get_backup_id(entry);
        snprintf(id, id_size, "%.*s", (int)given.size, given.data);
        CHECK(STR_EQ(lantern_app_backup_get_homebrew(entry), SELF));
        CHECK(STR_EQ(lantern_app_backup_get_device(entry), "Console"));
        lantern_app_backup_free(entry);
    }
    lantern_server_response_free(response);
    return status;
}

static size_t listed(const rig* r, const char* token)
{
    lantern_server_response* response = ask(r, "GET", BACKUPS, token, NULL, 0);
    CHECK(lantern_server_response_status(response) == 200);
    const lantern_str body    = lantern_server_response_body(response);
    lantern_app_backups* page = NULL;
    size_t count              = SIZE_MAX;
    if (CHECK_STATUS(lantern_read_app_backups(body.data, body.size, NULL, NULL, &page, NULL), LANTERN_OK))
        count = lantern_app_backups_get_items_count(page);
    lantern_app_backups_free(page);
    lantern_server_response_free(response);
    return count;
}

static void target_of(char* out, size_t size, const char* id)
{
    snprintf(out, size, "%s/%s/%s", BACKUPS, SELF, id);
}

/* ------------------------------------------- The cases */

/* L-9.5-4, L-9.5-8, L-9.5-9, L-9.5-10 */
static void exercise_a_store(store_kind kind)
{
    rig r;
    if (rig_open(&r, kind, LANTERN_APP_BACKUPS_OPEN))
    {
        char first[64];
        char second[64];
        char third[64];
        char target[160];
        CHECK(listed(&r, MIRA) == 0);
        CHECK(send_one(&r, MIRA, 'a', first, sizeof(first)) == 201);
        CHECK(send_one(&r, MIRA, 'a', second, sizeof(second)) == 200); /* the same bytes again */
        CHECK(strcmp(first, second) == 0);
        CHECK(listed(&r, MIRA) == 1);
        CHECK(listed(&r, NOOR) == 0);

        /* Given back as sent, to its account alone */
        uint8_t sealed[SIZE];
        uint8_t back[SIZE + 1];
        make_sealed(sealed, sizeof(sealed), 'a');
        target_of(target, sizeof(target), first);
        lantern_server_response* response = ask(&r, "GET", target, MIRA, NULL, 0);
        uint64_t length                   = 0;
        size_t read                       = 0;
        CHECK(lantern_server_response_status(response) == 200);
        CHECK(lantern_server_response_file(response, &length) && length == SIZE);
        CHECK_STATUS(
            lantern_server_response_read_file(response, 0, back, sizeof(back), &read, NULL), LANTERN_OK);
        CHECK(read == SIZE && memcmp(back, sealed, SIZE) == 0);
        lantern_server_response_free(response);
        CHECK(status_of(&r, "GET", target, NOOR) == 404);
        CHECK(status_of(&r, "DELETE", target, NOOR) == 404);

        /* Two are kept: the oldest goes */
        CHECK(send_one(&r, MIRA, 'b', second, sizeof(second)) == 201);
        CHECK(send_one(&r, MIRA, 'c', third, sizeof(third)) == 201);
        CHECK(listed(&r, MIRA) == 2);
        CHECK(status_of(&r, "GET", target, MIRA) == 404);

        target_of(target, sizeof(target), second);
        CHECK(status_of(&r, "DELETE", target, MIRA) == 204);
        CHECK(listed(&r, MIRA) == 1);
        CHECK(status_of(&r, "DELETE", BACKUPS "/" SELF, MIRA) == 204);
        CHECK(listed(&r, MIRA) == 0);
    }
    rig_close(&r);
    CHECK(kind == STORE_MEMORY || r.app.released == 1);
}

static void over_the_apps_callbacks(void)
{
    exercise_a_store(STORE_CALLBACKS);
}

static void in_memory(void)
{
    exercise_a_store(STORE_MEMORY);
}

static void over_the_apps_blobs(void)
{
    exercise_a_store(STORE_DURABLE);
}

/* A list in one blob, a backup in one of its own, read back by the next store */
static void the_blobs_come_back(void)
{
    rig r;
    if (rig_open(&r, STORE_DURABLE, LANTERN_APP_BACKUPS_OPEN))
    {
        lantern_error error             = LANTERN_INIT(lantern_error);
        lantern_app_backup_store* again = NULL;
        CHECK(lantern_app_backup_store_state(r.store) == LANTERN_DURABLE_NOTHING);
        char id[64];
        CHECK(send_one(&r, MIRA, 'a', id, sizeof(id)) == 201);
        CHECK(blobs_of(&r.app) == 2);
        CHECK_CALL(
            lantern_app_backup_store_create_durable(r.blobs, "app_backups", &r.allocator, &again, &error),
            LANTERN_OK, &error);
        CHECK(lantern_app_backup_store_state(again) == LANTERN_DURABLE_LOADED);

        /* A server over what was read back gives it, and erases its blob */
        lantern_server_free(r.server);
        lantern_app_backup_store_free(r.store);
        r.server              = NULL;
        r.store               = again;
        r.options.app_backups = again;
        lantern_library_free(r.library);
        r.library                           = NULL;
        lantern_library_callbacks callbacks = LANTERN_INIT(lantern_library_callbacks);
        callbacks.platforms                 = one_platform;
        callbacks.apps                      = no_apps;
        callbacks.file                      = no_file;
        CHECK_CALL(lantern_library_create(&callbacks, &r.allocator, &r.library, &error), LANTERN_OK, &error);
        if (CHECK_CALL(lantern_server_create(
                           &r.options, r.library, r.random, r.clock, &r.allocator, &r.server, &error),
                LANTERN_OK, &error))
        {
            char target[160];
            target_of(target, sizeof(target), id);
            CHECK(listed(&r, MIRA) == 1);
            CHECK(status_of(&r, "GET", target, MIRA) == 200);
            CHECK(status_of(&r, "DELETE", target, MIRA) == 204);
            CHECK(blobs_of(&r.app) == 1);
        }
    }
    rig_close(&r);
}

/* A backup must be erasable: blobs that remove nothing are refused, though the other stores take them */
static void blobs_that_remove_nothing_are_refused(void)
{
    app_state app;
    memset(&app, 0, sizeof(app));
    lantern_error error              = LANTERN_INIT(lantern_error);
    lantern_blob_callbacks callbacks = blob_callbacks(&app);
    callbacks.remove                 = NULL;
    lantern_blob_store* blobs        = NULL;
    lantern_app_backup_store* store  = NULL;
    lantern_activity_store* activity = NULL;
    REQUIRE_CALL(lantern_blob_store_create(&callbacks, NULL, &blobs, &error), LANTERN_OK, &error);
    CHECK_STATUS(
        lantern_app_backup_store_create_durable(blobs, NULL, NULL, &store, &error), LANTERN_ERROR_USAGE);
    CHECK(store == NULL);
    CHECK_CALL(
        lantern_activity_store_create_durable(blobs, NULL, NULL, &activity, &error), LANTERN_OK, &error);
    lantern_activity_store_free(activity);
    lantern_blob_store_free(blobs);

    /* A struct from before `remove` was there says nothing of it */
    callbacks             = blob_callbacks(&app);
    callbacks.struct_size = offsetof(lantern_blob_callbacks, remove);
    REQUIRE_CALL(lantern_blob_store_create(&callbacks, NULL, &blobs, &error), LANTERN_OK, &error);
    CHECK_STATUS(
        lantern_app_backup_store_create_durable(blobs, NULL, NULL, &store, &error), LANTERN_ERROR_USAGE);
    lantern_blob_store_free(blobs);
    CHECK(app.released == 2);
}

/* L-9.5-1, L-9.5-22 */
static void the_owner_decides(void)
{
    rig r;
    if (rig_open(&r, STORE_MEMORY, LANTERN_APP_BACKUPS_OFF))
    {
        lantern_error error = LANTERN_INIT(lantern_error);
        char id[64];
        char target[160];
        CHECK(lantern_server_app_backups_mode(r.server) == LANTERN_APP_BACKUPS_OFF);
        CHECK(status_of(&r, "GET", BACKUPS, MIRA) == 404);
        CHECK_CALL(lantern_server_set_app_backups_mode(r.server, LANTERN_APP_BACKUPS_OPEN, &error),
            LANTERN_OK, &error);
        CHECK(lantern_server_app_backups_mode(r.server) == LANTERN_APP_BACKUPS_OPEN);
        CHECK(send_one(&r, MIRA, 'a', id, sizeof(id)) == 201);
        CHECK_CALL(lantern_server_set_app_backups_mode(r.server, LANTERN_APP_BACKUPS_CLOSED, &error),
            LANTERN_OK, &error);
        CHECK(lantern_server_app_backups_mode(r.server) == LANTERN_APP_BACKUPS_CLOSED);
        CHECK(send_one(&r, MIRA, 'b', NULL, 0) == 403);
        target_of(target, sizeof(target), id);
        CHECK(status_of(&r, "GET", target, MIRA) == 200);
        CHECK(status_of(&r, "DELETE", target, MIRA) == 204);
        CHECK_STATUS(lantern_server_set_app_backups_mode(r.server, 3, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(
            lantern_server_set_app_backups_mode(NULL, LANTERN_APP_BACKUPS_OFF, &error), LANTERN_ERROR_USAGE);
    }
    rig_close(&r);

    if (rig_open(&r, STORE_NONE, LANTERN_APP_BACKUPS_OFF))
    {
        CHECK_STATUS(lantern_server_set_app_backups_mode(r.server, LANTERN_APP_BACKUPS_OPEN, NULL),
            LANTERN_ERROR_USAGE);
        CHECK(status_of(&r, "GET", BACKUPS, MIRA) == 404);
    }
    rig_close(&r);
}

/* L-9.5-7, L-9.5-10 */
static void the_limits_are_the_options(void)
{
    rig r;
    if (rig_open(&r, STORE_MEMORY, LANTERN_APP_BACKUPS_OPEN))
    {
        lantern_server_response* response = ask(&r, "GET", "/.well-known/lantern", MIRA, NULL, 0);
        const lantern_str body            = lantern_server_response_body(response);
        CHECK(body.data != NULL && strstr(body.data, "\"app_backup_size\":1048576") != NULL);
        CHECK(body.data != NULL && strstr(body.data, "\"app_backups_kept\":2") != NULL);
        lantern_server_response_free(response);

        uint8_t* large = malloc((1 << 20) + 1);
        REQUIRE(large != NULL);
        make_sealed(large, (1 << 20) + 1, 'x');
        response = ask(&r, "POST", BACKUPS "/" SELF, MIRA, large, (1 << 20) + 1);
        CHECK(lantern_server_response_status(response) == 413);
        lantern_server_response_free(response);
        free(large);
    }
    rig_close(&r);
}

static void refuses_what_is_misused(void)
{
    rig r;
    if (rig_open(&r, STORE_MEMORY, LANTERN_APP_BACKUPS_OPEN))
    {
        lantern_error error             = LANTERN_INIT(lantern_error);
        lantern_server* server          = NULL;
        lantern_app_backup_store* store = NULL;
        lantern_server_options options  = r.options;
        options.accounts                = NULL;
        CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, NULL, &server, &error),
            LANTERN_ERROR_USAGE);
        options                  = r.options;
        options.app_backups_mode = 7;
        CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, NULL, &server, &error),
            LANTERN_ERROR_USAGE);
        options             = r.options;
        options.app_backups = NULL; /* open, and nowhere to keep them */
        CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, NULL, &server, &error),
            LANTERN_ERROR_USAGE);
        options                 = r.options;
        options.app_backup_size = 1000; /* under 1 MiB */
        CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, NULL, &server, &error),
            LANTERN_ERROR_USAGE);
        CHECK(server == NULL);

        lantern_app_backup_callbacks callbacks = store_callbacks(&r.app);
        callbacks.drop                         = NULL;
        CHECK_STATUS(lantern_app_backup_store_create(&callbacks, NULL, &store, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_app_backup_store_create(NULL, NULL, &store, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(
            lantern_app_backup_store_create_durable(NULL, NULL, NULL, &store, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_app_backup_store_create_memory(NULL, NULL, &error), LANTERN_ERROR_USAGE);
        CHECK(store == NULL);
        CHECK_STATUS(lantern_app_backup_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
        CHECK(lantern_app_backup_store_state(NULL) == LANTERN_DURABLE_NOTHING);
        lantern_app_backup_store_free(NULL);
    }
    rig_close(&r);
}

static void a_failing_store_is_a_500(void)
{
    const store_kind kinds[] = { STORE_CALLBACKS, STORE_DURABLE };
    for (size_t i = 0; i < 2; ++i)
    {
        rig r;
        if (rig_open(&r, kinds[i], LANTERN_APP_BACKUPS_OPEN))
        {
            char id[64];
            char target[160];
            CHECK(send_one(&r, MIRA, 'a', id, sizeof(id)) == 201);
            target_of(target, sizeof(target), id);
            r.app.failing = LANTERN_ERROR_STORAGE;
            CHECK(send_one(&r, MIRA, 'b', NULL, 0) == 500);
            CHECK(status_of(&r, "GET", target, MIRA) == 500);
            CHECK(status_of(&r, "DELETE", target, MIRA) == 500);
            r.app.failing = LANTERN_OK;
            CHECK(status_of(&r, "GET", target, MIRA) == 200);
            CHECK(listed(&r, MIRA) == 1);
        }
        rig_close(&r);
    }
}

/* L-5.7-6: whatever the owner says of them, an account deleted takes them along */
static void an_account_deleted_takes_them_along(void)
{
    rig r;
    if (rig_open(&r, STORE_CALLBACKS, LANTERN_APP_BACKUPS_OPEN))
    {
        lantern_error error = LANTERN_INIT(lantern_error);
        char id[64];
        CHECK(send_one(&r, MIRA, 'a', id, sizeof(id)) == 201);
        CHECK(send_one(&r, NOOR, 'b', id, sizeof(id)) == 201);
        CHECK_CALL(lantern_server_set_app_backups_mode(r.server, LANTERN_APP_BACKUPS_OFF, &error), LANTERN_OK,
            &error);

        /* A store that fails says so, and the call can be made again */
        r.app.failing = LANTERN_ERROR_STORAGE;
        CHECK_STATUS(lantern_server_delete_account(r.server, "mira", &error), LANTERN_ERROR_STORAGE);
        r.app.failing = LANTERN_OK;
        CHECK_STATUS(lantern_server_delete_account(r.server, "mira", &error), LANTERN_ABSENT);
        size_t left = 0;
        for (size_t i = 0; i < KEPT_MAX; ++i)
            if (r.app.backups[i].used)
            {
                ++left;
                CHECK(strcmp(r.app.backups[i].user, "noor") == 0);
            }
        CHECK(left == 1);
        CHECK(status_of(&r, "GET", BASE "/v1/apps", MIRA) == 401);
        CHECK(status_of(&r, "GET", BASE "/v1/apps", NOOR) == 200);

        CHECK_CALL(lantern_server_delete_account(r.server, "noor", &error), LANTERN_OK, &error);
        CHECK_STATUS(lantern_server_delete_account(r.server, "nobody", &error), LANTERN_ABSENT);
        CHECK_STATUS(lantern_server_delete_account(r.server, NULL, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_delete_account(NULL, "noor", &error), LANTERN_ERROR_USAGE);
    }
    rig_close(&r);
}

/* Sends one of `fill` with what it holds: its status, and the entry's parts and version as answered */
static int send_parts(
    const rig* r, uint8_t fill, const char* parts, const char* version, char* said, size_t said_size)
{
    uint8_t sealed[SIZE];
    make_sealed(sealed, sizeof(sealed), fill);
    lantern_server_response* response
        = ask_told(r, "POST", BACKUPS "/" SELF, MIRA, sealed, sizeof(sealed), parts, version);
    const int status          = lantern_server_response_status(response);
    const lantern_str body    = lantern_server_response_body(response);
    lantern_app_backup* entry = NULL;
    if (said != NULL)
        said[0] = '\0';
    if (status < 300 && said != NULL
        && CHECK_STATUS(lantern_read_app_backup(body.data, body.size, NULL, NULL, &entry, NULL), LANTERN_OK))
    {
        size_t at = 0;
        for (size_t i = 0; i < lantern_app_backup_get_parts_count(entry); ++i)
        {
            const lantern_str part = lantern_app_backup_get_parts_at(entry, i);
            at += (size_t)snprintf(said + at, said_size - at, "%.*s,", (int)part.size, part.data);
        }
        const lantern_str given = lantern_app_backup_get_app_version(entry);
        snprintf(said + at, said_size - at, "%.*s", (int)given.size, given.data);
        lantern_app_backup_free(entry);
    }
    lantern_server_response_free(response);
    return status;
}

/* How many of mira's listed backups say what they hold */
static size_t telling(const rig* r)
{
    lantern_server_response* response = ask(r, "GET", BACKUPS, MIRA, NULL, 0);
    const lantern_str body            = lantern_server_response_body(response);
    lantern_app_backups* page         = NULL;
    size_t count                      = 0;
    if (CHECK_STATUS(lantern_read_app_backups(body.data, body.size, NULL, NULL, &page, NULL), LANTERN_OK))
        for (size_t i = 0; i < lantern_app_backups_get_items_count(page); ++i)
        {
            const lantern_app_backup* entry = lantern_app_backups_get_items_at(page, i);
            count += lantern_app_backup_get_parts_count(entry) > 0
                    || lantern_app_backup_get_app_version(entry).size > 0
                ? 1
                : 0;
        }
    lantern_app_backups_free(page);
    lantern_server_response_free(response);
    return count;
}

static bool handshake_says(const rig* r, const char* text)
{
    lantern_server_response* response = ask(r, "GET", "/.well-known/lantern", MIRA, NULL, 0);
    const lantern_str body            = lantern_server_response_body(response);
    const bool said                   = body.data != NULL && strstr(body.data, text) != NULL;
    lantern_server_response_free(response);
    return said;
}

/* L-9.5-32, L-9.5-33, L-9.5-34, L-9.5-35, L-9.5-37 */
static void what_a_backup_holds_over(store_kind kind)
{
    rig r;
    if (rig_open(&r, kind, LANTERN_APP_BACKUPS_OPEN))
    {
        lantern_error error = LANTERN_INIT(lantern_error);
        char said[128];
        /* Not asked: ignored, whatever their form */
        CHECK(lantern_server_app_backup_parts(r.server) == LANTERN_APP_BACKUP_PARTS_NONE);
        CHECK(!handshake_says(&r, "app_backup_parts"));
        CHECK(send_parts(&r, 'a', "Activity", NULL, said, sizeof(said)) == 201);
        CHECK(strcmp(said, "") == 0);

        CHECK_CALL(lantern_server_set_app_backup_parts(r.server, LANTERN_APP_BACKUP_PARTS_REQUIRED, &error),
            LANTERN_OK, &error);
        CHECK(lantern_server_app_backup_parts(r.server) == LANTERN_APP_BACKUP_PARTS_REQUIRED);
        CHECK(handshake_says(&r, "\"app_backup_parts\":\"required\""));
        CHECK(send_parts(&r, 'b', NULL, NULL, NULL, 0) == 403);
        CHECK(send_parts(&r, 'b', "activity", NULL, NULL, 0) == 400);
        CHECK(send_parts(&r, 'b', NULL, "1.5.0", NULL, 0) == 400);
        CHECK(send_parts(&r, 'b', "activity, activity", "1.5.0", NULL, 0) == 400);
        CHECK(send_parts(&r, 'b', "Frostline", "1.5.0", NULL, 0) == 400);
        CHECK(send_parts(&r, 'b', "activity, settings", "1.5.0", said, sizeof(said)) == 201);
        CHECK(strcmp(said, "activity,settings,1.5.0") == 0);
        /* The same bytes again: the entry as it is */
        CHECK(send_parts(&r, 'b', "settings", "1.6.0", said, sizeof(said)) == 200);
        CHECK(strcmp(said, "activity,settings,1.5.0") == 0);
        CHECK(telling(&r) == 1);

        CHECK_CALL(lantern_server_set_app_backup_parts(r.server, LANTERN_APP_BACKUP_PARTS_OPTIONAL, &error),
            LANTERN_OK, &error);
        CHECK(handshake_says(&r, "\"app_backup_parts\":\"optional\""));
        CHECK(telling(&r) == 1);
        CHECK_CALL(lantern_server_set_app_backup_parts(r.server, LANTERN_APP_BACKUP_PARTS_NONE, &error),
            LANTERN_OK, &error);
        CHECK(!handshake_says(&r, "app_backup_parts"));
        CHECK(telling(&r) == 0);
        CHECK_STATUS(lantern_server_set_app_backup_parts(r.server, 4, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_set_app_backup_parts(NULL, LANTERN_APP_BACKUP_PARTS_NONE, &error),
            LANTERN_ERROR_USAGE);
    }
    rig_close(&r);
}

static void what_a_backup_holds(void)
{
    what_a_backup_holds_over(STORE_CALLBACKS);
    what_a_backup_holds_over(STORE_MEMORY);
    what_a_backup_holds_over(STORE_DURABLE);
}

/* L-9.5-36: a server that starts asking nothing erases what its store kept */
static void a_start_that_asks_nothing_erases(void)
{
    rig r;
    if (rig_open(&r, STORE_CALLBACKS, LANTERN_APP_BACKUPS_OPEN))
    {
        lantern_error error = LANTERN_INIT(lantern_error);
        lantern_server_free(r.server);
        r.server                   = NULL;
        r.options.app_backup_parts = LANTERN_APP_BACKUP_PARTS_PROPOSED;
        REQUIRE_CALL(
            lantern_server_create(&r.options, r.library, r.random, r.clock, &r.allocator, &r.server, &error),
            LANTERN_OK, &error);
        CHECK(send_parts(&r, 'a', "activity", "1.5.0", NULL, 0) == 201);
        CHECK(r.app.backups[0].part_count == 1);
        lantern_server_free(r.server);
        r.server                   = NULL;
        r.options.app_backup_parts = LANTERN_APP_BACKUP_PARTS_NONE;
        REQUIRE_CALL(
            lantern_server_create(&r.options, r.library, r.random, r.clock, &r.allocator, &r.server, &error),
            LANTERN_OK, &error);
        CHECK(r.app.backups[0].used && r.app.backups[0].part_count == 0);
        CHECK(r.app.backups[0].app_version[0] == '\0');
    }
    rig_close(&r);
}

/* A store of the app's that cannot erase them: the server over it cannot ask */
static void a_store_that_cannot_erase_them_cannot_be_asked(void)
{
    rig r;
    if (rig_open(&r, STORE_NONE, LANTERN_APP_BACKUPS_OFF))
    {
        lantern_error error                    = LANTERN_INIT(lantern_error);
        lantern_app_backup_callbacks callbacks = store_callbacks(&r.app);
        callbacks.forget_parts                 = NULL;
        lantern_app_backup_store* store        = NULL;
        REQUIRE_CALL(
            lantern_app_backup_store_create(&callbacks, &r.allocator, &store, &error), LANTERN_OK, &error);
        lantern_server_options options = r.options;
        options.app_backups            = store;
        options.app_backup_parts       = LANTERN_APP_BACKUP_PARTS_OPTIONAL;
        lantern_server* server         = NULL;
        CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, NULL, &server, &error),
            LANTERN_ERROR_USAGE);
        options.app_backup_parts = LANTERN_APP_BACKUP_PARTS_NONE;
        REQUIRE_CALL(lantern_server_create(&options, r.library, r.random, r.clock, NULL, &server, &error),
            LANTERN_OK, &error);
        CHECK_STATUS(lantern_server_set_app_backup_parts(server, LANTERN_APP_BACKUP_PARTS_OPTIONAL, &error),
            LANTERN_ERROR_USAGE);
        lantern_server_free(server);
        lantern_app_backup_store_free(store);
    }
    rig_close(&r);
}

const test_case app_backups_server_tests[] = {
    { "app backups server: over the app's callbacks", over_the_apps_callbacks },
    { "app backups server: in memory", in_memory },
    { "app backups server: over the app's blobs", over_the_apps_blobs },
    { "app backups server: the blobs come back", the_blobs_come_back },
    { "app backups server: blobs that remove nothing are refused", blobs_that_remove_nothing_are_refused },
    { "app backups server: the owner decides", the_owner_decides },
    { "app backups server: what a backup holds", what_a_backup_holds },
    { "app backups server: a start that asks nothing erases", a_start_that_asks_nothing_erases },
    { "app backups server: a store that cannot erase cannot be asked",
        a_store_that_cannot_erase_them_cannot_be_asked },
    { "app backups server: the limits are the options", the_limits_are_the_options },
    { "app backups server: refuses what is misused", refuses_what_is_misused },
    { "app backups server: a failing store is a 500", a_failing_store_is_a_500 },
    { "app backups server: an account deleted takes them along", an_account_deleted_takes_them_along },
};
const size_t app_backups_server_test_count
    = sizeof(app_backups_server_tests) / sizeof(app_backups_server_tests[0]);
