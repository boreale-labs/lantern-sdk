/* Telemetry on a server (SPEC.md § 5.10) and the lists of games counted from it (§ 6.5), through the C API:
 * clients agree, send, read and stop against a server in the same process, its telemetry kept by the app's
 * callbacks, in memory or over blobs; what the server's own pages read for a use; its owner's settings; and
 * what each refuses. No socket. Every name here is made up. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define ORIGIN "https://shelf.example.org"
#define LEA "et_lea-0123456789abcdef0123456789abcdef"
#define NOA "et_noa-0123456789abcdef0123456789abcdef"
#define MONDAY 1797845435 /* 2026-12-21T09:30:35Z, of 2026-W52 */
#define DAY 86400
#define CONSOLE "Q7rT2mXv9KpLw4ZsB1nYcE"
#define OTHER "Yb7sKq2LmX4tRv9cJd1NwA"
#define SHELF "org.example.shelf"
#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

#define VIEW LANTERN_TELEMETRY_USE_VIEW
#define STATISTICS LANTERN_TELEMETRY_USE_STATISTICS
#define MESSAGES LANTERN_TELEMETRY_USE_MESSAGES
#define RANKINGS LANTERN_TELEMETRY_USE_RANKINGS
#define HISTORY LANTERN_TELEMETRY_USE_HISTORY
#define ALL_SECTIONS                                                                                         \
    (LANTERN_TELEMETRY_SECTION_SYSTEM | LANTERN_TELEMETRY_SECTION_APPS | LANTERN_TELEMETRY_SECTION_HOMEBREW  \
        | LANTERN_TELEMETRY_SECTION_PLAY | LANTERN_TELEMETRY_SECTION_TRANSFERS)

static const char* const games[]
    = { "0100AA0000010000", "0100AA0000020000", "0100AA0000030000", "0100AA0000040000" };
static const char* const game_names[] = { "Amber Dunes", "Brass Orchard", "Copper Harbor", "Distant Bells" };

static bool same(const char* kept, lantern_str given)
{
    return strlen(kept) == given.size && (given.size == 0 || memcmp(kept, given.data, given.size) == 0);
}

static lantern_str str_of(const char* text)
{
    const lantern_str out = { text, strlen(text) };
    return out;
}

static char* copy_of(const char* text, size_t size)
{
    char* out = malloc(size + 1);
    if (out == NULL)
        abort();
    if (size > 0)
        memcpy(out, text, size);
    out[size] = '\0';
    return out;
}

/* ------------------------------------------------------ The app's own store */

#define KEPT_MAX 8

typedef struct kept_entry
{
    bool used; /* an entry; otherwise only `ended`, when it is not empty */
    char user[16];
    char console[64];
    char homebrew[64];
    char platform[16];
    char consent[64];
    char device[32];
    char device_id[64];
    char since[16];
    char ended[64];
    lantern_telemetry_info info; /* its numbers: the texts are above */
    char* document;
    char* history;
} kept_entry;

typedef struct kept_blob
{
    bool used;
    char name[97];
    char* bytes;
    size_t size;
} kept_blob;

typedef struct app_state
{
    kept_entry entries[KEPT_MAX];
    kept_blob blobs[KEPT_MAX];
    char* rankings;
    uint64_t next;
    int64_t now;
    int released;
    bool no_seq;
    lantern_status failing;
} app_state;

static lantern_status fails(const app_state* state, lantern_error* error)
{
    if (state->failing != LANTERN_OK)
        lantern_error_set(error, state->failing, "the database is down");
    return state->failing;
}

static void released(void* user)
{
    ++((app_state*)user)->released;
}

static void copy_text(char* out, size_t room, const char* text)
{
    const int wrote = snprintf(out, room, "%s", text);
    CHECK(wrote >= 0 && (size_t)wrote < room);
}
#define COPY(to, from) copy_text((to), sizeof(to), (from))

/* The place of a key, or a free one for it with `make` */
static kept_entry* entry_of(app_state* state, const lantern_telemetry_key* key, bool make)
{
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_entry* e = &state->entries[i];
        if (strcmp(e->user, key->user) == 0 && strcmp(e->console, key->console) == 0
            && strcmp(e->homebrew, key->homebrew) == 0)
            return e;
    }
    for (size_t i = 0; make && i < KEPT_MAX; ++i)
    {
        kept_entry* e = &state->entries[i];
        if (e->user[0] != '\0')
            continue;
        COPY(e->user, key->user);
        COPY(e->console, key->console);
        COPY(e->homebrew, key->homebrew);
        return e;
    }
    return NULL;
}

static void clear_entry(kept_entry* e)
{
    free(e->document);
    free(e->history);
    memset(e, 0, sizeof(*e));
}

static lantern_status cb_entries(
    void* user, lantern_str account, lantern_telemetry_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    /* The first received first */
    for (uint64_t seq = 1; seq <= state->next; ++seq)
    {
        for (size_t i = 0; i < KEPT_MAX; ++i)
        {
            const kept_entry* e = &state->entries[i];
            if (!e->used || e->info.seq != seq || (account.size > 0 && !same(e->user, account)))
                continue;
            lantern_telemetry_info info = e->info;
            info.user                   = e->user;
            info.console                = e->console;
            info.homebrew               = e->homebrew;
            info.platform               = e->platform;
            info.consent                = e->consent;
            info.device                 = e->device;
            info.device_id              = e->device_id;
            info.since                  = e->since;
            if (lantern_telemetry_sink_add(sink, &info) != LANTERN_OK)
                return LANTERN_ERROR_USAGE;
        }
    }
    return LANTERN_OK;
}

static lantern_status put_text(lantern_blob_sink* sink, const char* text)
{
    return text == NULL ? LANTERN_OK : lantern_blob_sink_set(sink, (const uint8_t*)text, strlen(text));
}

static lantern_status cb_document(
    void* user, const lantern_telemetry_key* key, lantern_blob_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    const kept_entry* e = entry_of(state, key, false);
    return e == NULL ? LANTERN_OK : put_text(sink, e->document);
}

static lantern_status cb_history(
    void* user, const lantern_telemetry_key* key, lantern_blob_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    const kept_entry* e = entry_of(state, key, false);
    return e == NULL ? LANTERN_OK : put_text(sink, e->history);
}

static lantern_status cb_save(void* user, const lantern_telemetry_info* entry, lantern_str document,
    lantern_str history, uint64_t* seq, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    CHECK(entry->struct_size == sizeof(*entry));
    const lantern_telemetry_key key = { entry->user, entry->console, entry->homebrew };
    kept_entry* e                   = entry_of(state, &key, true);
    if (e == NULL)
        return LANTERN_ERROR_LIMIT;
    free(e->document);
    free(e->history);
    e->used     = true;
    e->ended[0] = '\0';
    e->info     = *entry;
    e->document = copy_of(document.data, document.size);
    e->history  = history.size > 0 ? copy_of(history.data, history.size) : NULL;
    COPY(e->platform, entry->platform);
    COPY(e->consent, entry->consent);
    COPY(e->device, entry->device);
    COPY(e->device_id, entry->device_id);
    COPY(e->since, entry->since);
    if (e->info.seq == 0)
        e->info.seq = ++state->next;
    *seq = state->no_seq ? 0 : e->info.seq;
    return LANTERN_OK;
}

static lantern_status cb_drop(
    void* user, const lantern_telemetry_key* key, lantern_str ended, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    kept_entry* e = entry_of(state, key, ended.size > 0);
    if (e == NULL)
        return LANTERN_OK;
    clear_entry(e);
    if (ended.size > 0)
    {
        COPY(e->user, key->user);
        COPY(e->console, key->console);
        COPY(e->homebrew, key->homebrew);
        COPY(e->ended, ended.data);
    }
    return LANTERN_OK;
}

static lantern_status cb_ended(
    void* user, const lantern_telemetry_key* key, lantern_blob_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    const kept_entry* e = entry_of(state, key, false);
    return e == NULL || e->ended[0] == '\0' ? LANTERN_OK : put_text(sink, e->ended);
}

static lantern_status cb_forget(void* user, lantern_str account, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (same(state->entries[i].user, account))
            clear_entry(&state->entries[i]);
    return LANTERN_OK;
}

static lantern_status cb_rankings(void* user, lantern_blob_sink* sink, lantern_error* error)
{
    app_state* state = user;
    return fails(state, error) != LANTERN_OK ? state->failing : put_text(sink, state->rankings);
}

static lantern_status cb_keep_rankings(void* user, lantern_str rankings, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    free(state->rankings);
    state->rankings = rankings.size > 0 ? copy_of(rankings.data, rankings.size) : NULL;
    return LANTERN_OK;
}

static lantern_telemetry_callbacks telemetry_callbacks(app_state* state)
{
    lantern_telemetry_callbacks callbacks = LANTERN_INIT(lantern_telemetry_callbacks);
    callbacks.user                        = state;
    callbacks.entries                     = cb_entries;
    callbacks.document                    = cb_document;
    callbacks.history                     = cb_history;
    callbacks.save                        = cb_save;
    callbacks.drop                        = cb_drop;
    callbacks.ended                       = cb_ended;
    callbacks.forget                      = cb_forget;
    callbacks.release                     = released;
    callbacks.rankings                    = cb_rankings;
    callbacks.keep_rankings               = cb_keep_rankings;
    return callbacks;
}

/* ------------------------------------------------------ The app's blobs */

static kept_blob* blob_of(app_state* state, lantern_str name)
{
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (state->blobs[i].used && same(state->blobs[i].name, name))
            return &state->blobs[i];
    return NULL;
}

static lantern_status blob_read(
    void* user, lantern_str name, size_t max_bytes, lantern_blob_sink* sink, lantern_error* error)
{
    app_state* state = user;
    (void)max_bytes;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    const kept_blob* blob = blob_of(state, name);
    return blob == NULL ? LANTERN_OK : lantern_blob_sink_set(sink, (const uint8_t*)blob->bytes, blob->size);
}

static lantern_status blob_remove(void* user, lantern_str name, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    kept_blob* blob = blob_of(state, name);
    if (blob != NULL)
    {
        free(blob->bytes);
        memset(blob, 0, sizeof(*blob));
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
        blob->bytes = copy_of((const char*)bytes, size);
        blob->size  = size;
        snprintf(blob->name, sizeof(blob->name), "%.*s", (int)name.size, name.data);
        return LANTERN_OK;
    }
    return LANTERN_ERROR_LIMIT;
}

static size_t blobs_of(const app_state* state)
{
    size_t count = 0;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        count += state->blobs[i].used ? 1 : 0;
    return count;
}

/* ------------------------------------------- A server, and clients of it */

static lantern_status one_platform(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    return lantern_platform_sink_add(sink, "switch");
}

static lantern_status every_game(
    void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error)
{
    (void)user;
    (void)filter;
    (void)error;
    for (size_t i = 0; i < COUNT(games); ++i)
    {
        char id[16];
        snprintf(id, sizeof(id), "a_%u", (unsigned)i);
        lantern_app_entry entry = LANTERN_INIT(lantern_app_entry);
        entry.id                = id;
        entry.platform          = "switch";
        entry.title_id          = games[i];
        entry.app_id            = games[i];
        entry.type              = "base";
        entry.version_name      = "1.0.0";
        entry.name              = game_names[i];
        entry.size              = 4;
        entry.format            = "nsp";
        lantern_sha256((const uint8_t*)games[i], strlen(games[i]), entry.sha256);
        entry.added                 = "2026-10-10T12:00:00Z";
        entry.file_name             = id;
        const lantern_status status = lantern_app_sink_add(sink, &entry);
        if (status != LANTERN_OK)
            return status;
    }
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

static int64_t kept_time(void* user)
{
    return ((const app_state*)user)->now;
}

typedef enum store_kind
{
    STORE_CALLBACKS,
    STORE_CALLBACKS_NO_RANKINGS,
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
    lantern_telemetry_store* telemetry;
    lantern_server_options options;
    lantern_server* server;
    lantern_transport* transport;
    lantern_client* lea;
    lantern_client* noa;
} rig;

/* The transport: the server's own handling, no socket */
static lantern_status loop_send(
    void* user, const lantern_request* request, lantern_response* response, lantern_error* error)
{
    const rig* r = user;
    lantern_header headers[24];
    if (request->header_count + 1 > COUNT(headers) || strncmp(request->url.data, ORIGIN, strlen(ORIGIN)) != 0)
        return LANTERN_ERROR_TRANSPORT;
    for (size_t i = 0; i < request->header_count; ++i)
        headers[i] = request->headers[i];
    headers[request->header_count].name  = str_of("Host");
    headers[request->header_count].value = str_of("shelf.example.org");
    lantern_server_request asked         = LANTERN_INIT(lantern_server_request);
    asked.method                         = request->method_name;
    asked.target                         = str_of(request->url.data + strlen(ORIGIN));
    asked.headers                        = headers;
    asked.header_count                   = request->header_count + 1;
    asked.body                           = request->body;
    asked.body_size                      = request->body_size;
    asked.scheme                         = str_of("https");
    asked.remote                         = str_of("192.0.2.1");
    lantern_server_response* answer      = NULL;
    const lantern_status status          = lantern_server_handle(r->server, &asked, &answer, error);
    if (status != LANTERN_OK)
        return status;
    bool wanted = lantern_response_status(response, lantern_server_response_status(answer));
    for (size_t i = 0; wanted && i < lantern_server_response_header_count(answer); ++i)
    {
        const lantern_header header = lantern_server_response_header(answer, i);
        wanted                      = lantern_response_header(
            response, header.name.data, header.name.size, header.value.data, header.value.size);
    }
    const lantern_str body = lantern_server_response_body(answer);
    if (wanted && body.size > 0)
        lantern_response_body(response, (const uint8_t*)body.data, body.size);
    lantern_server_response_free(answer);
    return LANTERN_OK;
}

static bool open_store(rig* r, store_kind kind, lantern_error* error)
{
    lantern_telemetry_callbacks callbacks = telemetry_callbacks(&r->app);
    lantern_blob_callbacks blobs          = LANTERN_INIT(lantern_blob_callbacks);
    blobs.user                            = &r->app;
    blobs.read                            = blob_read;
    blobs.write                           = blob_write;
    blobs.remove                          = blob_remove;
    if (kind == STORE_CALLBACKS_NO_RANKINGS)
        callbacks.keep_rankings = NULL; /* one without the other is none */
    switch (kind)
    {
        case STORE_CALLBACKS:
        case STORE_CALLBACKS_NO_RANKINGS:
            return CHECK_CALL(lantern_telemetry_store_create(&callbacks, &r->allocator, &r->telemetry, error),
                LANTERN_OK, error);
        case STORE_MEMORY:
            return CHECK_CALL(lantern_telemetry_store_create_memory(&r->allocator, &r->telemetry, error),
                LANTERN_OK, error);
        case STORE_DURABLE:
            return CHECK_CALL(
                       lantern_blob_store_create(&blobs, &r->allocator, &r->blobs, error), LANTERN_OK, error)
                && CHECK_CALL(lantern_telemetry_store_create_durable(
                                  r->blobs, NULL, &r->allocator, &r->telemetry, error),
                    LANTERN_OK, error);
    }
    return false;
}

static bool open_client(rig* r, const char* token, lantern_client** out)
{
    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = ORIGIN;
    config.user_agent            = "LanternCTests/0.6";
    config.platform              = "switch";
    config.transport             = r->transport;
    config.random                = r->random;
    config.allocator             = &r->allocator;
    if (token == NULL)
        config.clock = r->clock; /* it pairs: its signatures are of the server's time */
    lantern_error error = LANTERN_INIT(lantern_error);
    return CHECK_CALL(lantern_client_create(&config, out, &error), LANTERN_OK, &error)
        && (token == NULL
            || CHECK_CALL(lantern_client_set_bearer_token(*out, token, &error), LANTERN_OK, &error));
}

static bool add_account(rig* r, const char* name, const char* token, lantern_error* error)
{
    static const char* const scopes[] = { "library", "account" };
    lantern_account_info account      = LANTERN_INIT(lantern_account_info);
    account.name                      = name;
    account.scopes                    = scopes;
    account.scope_count               = COUNT(scopes);
    return CHECK_CALL(lantern_account_store_add_account(r->accounts, &account, error), LANTERN_OK, error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, str_of(token), str_of(name),
                          str_of("Living room"), scopes, COUNT(scopes), NULL, MONDAY - 60, NULL, error),
            LANTERN_OK, error);
}

static lantern_status rig_serve(rig* r, const lantern_telemetry_settings* settings, lantern_error* error)
{
    lantern_server_free(r->server);
    r->server                     = NULL;
    r->options.telemetry          = r->telemetry;
    r->options.telemetry_settings = settings;
    return lantern_server_create(
        &r->options, r->library, r->random, r->clock, &r->allocator, &r->server, error);
}

static bool rig_prepare(rig* r, store_kind kind)
{
    memset(r, 0, sizeof(*r));
    r->app.now                              = MONDAY;
    r->allocator                            = counting_allocator_make(&r->counter);
    lantern_error error                     = LANTERN_INIT(lantern_error);
    lantern_clock_callbacks clock_callbacks = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.user                    = &r->app;
    clock_callbacks.unix_seconds            = kept_time;
    lantern_library_callbacks callbacks     = LANTERN_INIT(lantern_library_callbacks);
    callbacks.platforms                     = one_platform;
    callbacks.apps                          = every_game;
    callbacks.file                          = no_file;
    lantern_transport_callbacks transport   = LANTERN_INIT(lantern_transport_callbacks);
    transport.user                          = r;
    transport.send                          = loop_send;
    const bool opened
        = CHECK_CALL(lantern_random_create_system(&r->allocator, &r->random, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_account_store_create_memory(&r->allocator, &r->accounts, &error), LANTERN_OK, &error)
        && add_account(r, "lea", LEA, &error) && add_account(r, "noa", NOA, &error)
        && open_store(r, kind, &error)
        && CHECK_CALL(
            lantern_transport_create(&transport, &r->allocator, &r->transport, &error), LANTERN_OK, &error)
        && open_client(r, LEA, &r->lea) && open_client(r, NOA, &r->noa);
    r->options          = LANTERN_INIT(lantern_server_options);
    r->options.uid      = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    r->options.name     = "Frostline shelf";
    r->options.base     = "/api/lantern";
    r->options.accounts = r->accounts;
    return opened;
}

static void greet(lantern_client* client)
{
    lantern_error error      = LANTERN_INIT(lantern_error);
    lantern_handshake* shake = NULL;
    CHECK_CALL(lantern_client_handshake(client, &shake, &error), LANTERN_OK, &error);
    lantern_handshake_free(shake);
}

static bool rig_open(rig* r, store_kind kind, const lantern_telemetry_settings* settings)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    if (!rig_prepare(r, kind) || !CHECK_CALL(rig_serve(r, settings, &error), LANTERN_OK, &error))
        return false;
    greet(r->lea);
    greet(r->noa);
    return true;
}

static void rig_close(rig* r)
{
    lantern_client_free(r->lea);
    lantern_client_free(r->noa);
    lantern_transport_free(r->transport);
    lantern_server_free(r->server);
    lantern_telemetry_store_free(r->telemetry);
    lantern_blob_store_free(r->blobs);
    lantern_account_store_free(r->accounts);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        clear_entry(&r->app.entries[i]);
        free(r->app.blobs[i].bytes);
    }
    free(r->app.rankings);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

/* ---------------------------------------------------------- What they do */

static lantern_telemetry_settings settings_of(uint32_t uses)
{
    lantern_telemetry_settings settings = LANTERN_INIT(lantern_telemetry_settings);
    settings.uses                       = uses;
    return settings;
}

static telemetry_sample sample_of(const char* console, const char* version)
{
    const telemetry_sample sample = { console, SHELF, version, games, 3 };
    return sample;
}

/* How many entries the server's pages read for a use, of an account or of everyone */
static size_t read_for(const rig* r, uint32_t use, const char* user)
{
    lantern_kept_telemetry* kept = NULL;
    lantern_error error          = LANTERN_INIT(lantern_error);
    CHECK_CALL(
        lantern_server_telemetry(r->server, use, user, &r->allocator, &kept, &error), LANTERN_OK, &error);
    const size_t count = lantern_kept_telemetry_count(kept);
    lantern_kept_telemetry_free(kept);
    return count;
}

static void check_entry(const rig* r)
{
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_kept_telemetry* kept = NULL;
    CHECK_CALL(
        lantern_server_telemetry(r->server, VIEW, NULL, &r->allocator, &kept, &error), LANTERN_OK, &error);
    lantern_telemetry_info info = LANTERN_INIT(lantern_telemetry_info);
    if (CHECK_CALL(lantern_kept_telemetry_count(kept) == 1 ? LANTERN_OK : LANTERN_ABSENT, LANTERN_OK, &error)
        && lantern_kept_telemetry_at(kept, 0, &info))
    {
        CHECK(strcmp(info.user, "lea") == 0 && strcmp(info.console, CONSOLE) == 0);
        CHECK(strcmp(info.homebrew, SHELF) == 0 && strcmp(info.platform, "switch") == 0);
        CHECK(strcmp(info.device, "Living room") == 0 && info.device_id[0] != '\0');
        CHECK(info.consent[0] != '\0' && info.received == MONDAY - MONDAY % 60);
        CHECK(info.uses == (VIEW | HISTORY) && info.stopped_uses == 0 && info.stopped_sections == 0);
        CHECK(info.sections
            == (LANTERN_TELEMETRY_SECTION_SYSTEM | LANTERN_TELEMETRY_SECTION_APPS
                | LANTERN_TELEMETRY_SECTION_PLAY));
        CHECK(info.refused == 0 && info.rankings_accounts == 0 && info.size > 0 && info.seq > 0);
        CHECK(strcmp(info.since, "2026-12-21") == 0 && !info.history_without_limit);
        CHECK(info.history_days == 365 && info.history_size > 0);
    }
    CHECK(!lantern_kept_telemetry_at(kept, 1, &info));
    lantern_kept_telemetry_free(kept);
}

static void check_history(const rig* r)
{
    lantern_error error                = LANTERN_INIT(lantern_error);
    const lantern_telemetry_key key    = { "lea", CONSOLE, SHELF };
    lantern_telemetry_history* history = NULL;
    CHECK_CALL(lantern_server_telemetry_history(r->server, VIEW, &key, &r->allocator, &history, &error),
        LANTERN_OK, &error);
    lantern_telemetry_change change = LANTERN_INIT(lantern_telemetry_change);
    CHECK(lantern_telemetry_history_change_count(history) == 6); /* five of the first day */
    if (lantern_telemetry_history_change_at(history, 5, &change))
    {
        CHECK(strcmp(change.day, "2026-12-22") == 0 && strcmp(change.part, "system") == 0 && change.known);
        CHECK(strstr(change.before, "\"23.0.1\"") != NULL && strstr(change.after, "\"23.1.0\"") != NULL);
    }
    CHECK(!lantern_telemetry_history_change_at(history, 6, &change));
    lantern_telemetry_minutes minutes = { NULL, NULL, 0 };
    CHECK(lantern_telemetry_history_played_count(history) == 3);
    CHECK(lantern_telemetry_history_played_at(history, 2, &minutes));
    CHECK(minutes.minutes == 60 && minutes.week != NULL && strcmp(minutes.week, "2026-W51") == 0);
    CHECK(!lantern_telemetry_history_played_at(history, 3, &minutes));
    lantern_telemetry_history_free(history);
}

static void a_whole_life(store_kind kind)
{
    rig r;
    lantern_telemetry_settings settings = settings_of(VIEW | STATISTICS | HISTORY);
    lantern_telemetry_agreement* agreed = NULL;
    if (rig_open(&r, kind, &settings))
    {
        lantern_error error             = LANTERN_INIT(lantern_error);
        const lantern_telemetry_key key = { "lea", CONSOLE, SHELF };
        telemetry_sample sample         = sample_of(CONSOLE, "23.0.1");
        CHECK_CALL(telemetry_agree_and_send(r.lea, r.random, &sample, VIEW | HISTORY, &agreed, &error),
            LANTERN_OK, &error);
        check_entry(&r);

        /* L-5.10-27: only what its use is in effect for */
        CHECK(read_for(&r, STATISTICS, NULL) == 0 && read_for(&r, VIEW, "lea") == 1);
        CHECK(read_for(&r, VIEW, "noa") == 0);
        lantern_telemetry* document = NULL;
        CHECK_CALL(lantern_server_telemetry_document(r.server, VIEW, &key, &r.allocator, &document, &error),
            LANTERN_OK, &error);
        CHECK(STR_EQ(lantern_client_app_get_name(lantern_telemetry_get_app(document)), "Paper Shelf"));
        CHECK(lantern_telemetry_get_uses_count(document) == 2);
        lantern_telemetry_free(document);
        document = NULL;
        CHECK_STATUS(lantern_server_telemetry_document(r.server, STATISTICS, &key, NULL, &document, NULL),
            LANTERN_ABSENT);
        CHECK(document == NULL);

        /* L-5.10-38: the next day, another system */
        r.app.now += DAY;
        sample.system_version = "23.1.0";
        CHECK_CALL(
            telemetry_agree_and_send(r.lea, r.random, &sample, 0, &agreed, &error), LANTERN_OK, &error);
        check_history(&r);

        /* A restart finds it all */
        if (kind == STORE_DURABLE)
        {
            lantern_telemetry_store_free(r.telemetry);
            r.telemetry = NULL;
            CHECK_CALL(lantern_telemetry_store_create_durable(
                           r.blobs, "telemetry", &r.allocator, &r.telemetry, &error),
                LANTERN_OK, &error);
            CHECK(lantern_telemetry_store_state(r.telemetry) == LANTERN_DURABLE_LOADED);
        }
        CHECK_CALL(rig_serve(&r, &settings, &error), LANTERN_OK, &error);
        check_history(&r);

        /* L-5.10-28, L-5.10-29: one use, then all of it, which its agreement does not bring back */
        CHECK_CALL(
            lantern_client_stop_telemetry(r.lea, CONSOLE, SHELF, "history", &error), LANTERN_OK, &error);
        lantern_telemetry_history* history = NULL;
        CHECK_STATUS(
            lantern_server_telemetry_history(r.server, VIEW, &key, NULL, &history, NULL), LANTERN_ABSENT);
        CHECK(history == NULL && read_for(&r, VIEW, "lea") == 1);
        CHECK_CALL(lantern_client_stop_telemetry(r.lea, CONSOLE, SHELF, NULL, &error), LANTERN_OK, &error);
        CHECK(read_for(&r, VIEW, NULL) == 0);
        CHECK(telemetry_agree_and_send(r.lea, r.random, &sample, 0, &agreed, &error) < 0);
        CHECK(error.code == LANTERN_CODE_GONE);

        /* A new agreement does, and goes with the account */
        lantern_telemetry_agreement_free(agreed);
        agreed = NULL;
        CHECK_CALL(
            telemetry_agree_and_send(r.lea, r.random, &sample, VIEW, &agreed, &error), LANTERN_OK, &error);
        CHECK(read_for(&r, VIEW, NULL) == 1);
        CHECK_CALL(lantern_server_delete_account(r.server, "lea", &error), LANTERN_OK, &error);
        CHECK(read_for(&r, VIEW, NULL) == 0);
        for (size_t i = 0; i < KEPT_MAX; ++i)
            CHECK(!r.app.entries[i].used && r.app.entries[i].ended[0] == '\0');
        CHECK(blobs_of(&r.app) == (kind == STORE_DURABLE ? 1 : 0)); /* the list alone */
    }
    lantern_telemetry_agreement_free(agreed);
    rig_close(&r);
    CHECK(r.app.released == (kind == STORE_CALLBACKS ? 1 : 0));
}

static void over_callbacks(void)
{
    a_whole_life(STORE_CALLBACKS);
}

static void in_memory(void)
{
    a_whole_life(STORE_MEMORY);
}

static void over_blobs(void)
{
    a_whole_life(STORE_DURABLE);
}

/* L-5.10-1, L-5.10-3, L-5.10-42 */
static void what_the_owner_decides(void)
{
    rig r;
    lantern_telemetry_agreement* agreed = NULL;
    if (rig_open(&r, STORE_MEMORY, NULL))
    {
        lantern_error error           = LANTERN_INIT(lantern_error);
        const telemetry_sample sample = sample_of(CONSOLE, "23.0.1");
        /* Off: nothing to ask */
        CHECK_STATUS(
            telemetry_agree_and_send(r.lea, r.random, &sample, VIEW, &agreed, &error), LANTERN_ABSENT);
        lantern_kept_telemetry_settings* kept = NULL;
        CHECK_CALL(
            lantern_server_telemetry_settings(r.server, &r.allocator, &kept, &error), LANTERN_OK, &error);
        const lantern_telemetry_settings* now = lantern_kept_telemetry_settings_get(kept);
        CHECK(now != NULL && now->struct_size == sizeof(*now) && now->uses == 0);
        CHECK(now->sections == ALL_SECTIONS && now->size == 1048576 && now->days == 180);
        CHECK(!now->history_without_limit && now->history_days == 365 && now->entries == 64);
        CHECK(now->rankings_accounts == 5 && now->rankings == 15 && now->unranked_count == 0);
        lantern_kept_telemetry_settings_free(kept);

        /* Turned on while the server runs */
        const lantern_ranked_game unranked[] = { { "switch", games[0] } };
        lantern_telemetry_settings chosen    = settings_of(VIEW | STATISTICS | HISTORY);
        chosen.sections                      = LANTERN_TELEMETRY_SECTION_SYSTEM;
        chosen.size                          = 65536;
        chosen.days                          = 30;
        chosen.history_without_limit         = true;
        chosen.history_days                  = 12;
        chosen.entries                       = 2;
        chosen.rankings_accounts             = 3;
        chosen.rankings                      = LANTERN_RANKING_RISING;
        chosen.unranked                      = unranked;
        chosen.unranked_count                = COUNT(unranked);
        CHECK_CALL(lantern_server_set_telemetry_settings(r.server, &chosen, &error), LANTERN_OK, &error);
        CHECK_CALL(lantern_server_telemetry_settings(r.server, NULL, &kept, &error), LANTERN_OK, &error);
        now = lantern_kept_telemetry_settings_get(kept);
        CHECK(now->uses == chosen.uses && now->sections == chosen.sections && now->size == 65536);
        CHECK(now->days == 30 && now->history_without_limit && now->history_days == 0);
        CHECK(now->entries == 2 && now->rankings_accounts == 3 && now->rankings == LANTERN_RANKING_RISING);
        CHECK(now->unranked_count == 1 && strcmp(now->unranked[0].title_id, games[0]) == 0
            && strcmp(now->unranked[0].platform, "switch") == 0);
        lantern_kept_telemetry_settings_free(kept);
        greet(r.lea);
        CHECK_CALL(
            telemetry_agree_and_send(r.lea, r.random, &sample, VIEW, &agreed, &error), LANTERN_OK, &error);

        /* What it no longer offers goes at once, and what is too old by itself */
        chosen.uses = STATISTICS;
        CHECK_CALL(lantern_server_set_telemetry_settings(r.server, &chosen, &error), LANTERN_OK, &error);
        CHECK(read_for(&r, VIEW, NULL) == 0);
        greet(r.lea);
        lantern_telemetry_agreement_free(agreed);
        agreed = NULL;
        CHECK_CALL(telemetry_agree_and_send(r.lea, r.random, &sample, STATISTICS, &agreed, &error),
            LANTERN_OK, &error);
        CHECK(read_for(&r, STATISTICS, NULL) == 1);
        r.app.now += 31 * (int64_t)DAY;
        CHECK_CALL(lantern_server_sweep_telemetry(r.server, &error), LANTERN_OK, &error);
        CHECK(read_for(&r, STATISTICS, NULL) == 0);
    }
    lantern_telemetry_agreement_free(agreed);
    rig_close(&r);
}

static void settings_that_say_what_they_may_not(void)
{
    lantern_telemetry_settings good = settings_of(VIEW);
    CHECK(lantern_telemetry_settings_problem(&good)[0] == '\0');
    CHECK(lantern_telemetry_settings_problem(NULL)[0] != '\0');
    lantern_telemetry_settings bad[9];
    for (size_t i = 0; i < COUNT(bad); ++i)
        bad[i] = good;
    bad[0].uses           = HISTORY; /* alone */
    bad[1].size           = 100;
    bad[2].days           = 29;
    bad[3].uses           = 64;
    bad[4].sections       = 32;
    bad[5].rankings       = 16;
    bad[6].unranked_count = 1;
    bad[7].days           = 367;
    bad[8].uses           = RANKINGS;
    bad[8].sections       = LANTERN_TELEMETRY_SECTION_SYSTEM;
    rig r;
    if (rig_prepare(&r, STORE_CALLBACKS_NO_RANKINGS))
    {
        lantern_error error = LANTERN_INIT(lantern_error);
        for (size_t i = 0; i < COUNT(bad); ++i)
        {
            CHECK(lantern_telemetry_settings_problem(&bad[i])[0] != '\0');
            CHECK_STATUS(rig_serve(&r, &bad[i], NULL), LANTERN_ERROR_USAGE);
        }
        CHECK_CALL(rig_serve(&r, &good, &error), LANTERN_OK, &error);
        for (size_t i = 0; i < COUNT(bad); ++i)
            CHECK_STATUS(lantern_server_set_telemetry_settings(r.server, &bad[i], NULL), LANTERN_ERROR_USAGE);
        /* A store that keeps no rankings */
        const lantern_telemetry_settings ranked = settings_of(VIEW | RANKINGS);
        CHECK(lantern_telemetry_settings_problem(&ranked)[0] == '\0');
        CHECK_STATUS(lantern_server_set_telemetry_settings(r.server, &ranked, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(rig_serve(&r, &ranked, NULL), LANTERN_ERROR_USAGE);
        /* A title of no list */
        lantern_ranking_title title   = { (lantern_ranking)3, "Both", NULL, 0 };
        r.options.ranking_titles      = &title;
        r.options.ranking_title_count = 1;
        CHECK_STATUS(rig_serve(&r, &good, NULL), LANTERN_ERROR_USAGE);
        r.options.ranking_titles = NULL;
        CHECK_STATUS(rig_serve(&r, &good, NULL), LANTERN_ERROR_USAGE);
        r.options.ranking_title_count = 0;
        /* Without a store */
        lantern_telemetry_store* const store = r.telemetry;
        r.telemetry                          = NULL;
        CHECK_STATUS(rig_serve(&r, &good, NULL), LANTERN_ERROR_USAGE);
        CHECK_CALL(rig_serve(&r, NULL, &error), LANTERN_OK, &error);
        CHECK_STATUS(lantern_server_set_telemetry_settings(r.server, &good, NULL), LANTERN_ERROR_USAGE);
        r.telemetry = store;
    }
    rig_close(&r);
}

/* § 6.5, L-5.10-41 to L-5.10-52 */
static void the_lists_of_the_week(store_kind kind)
{
    rig r;
    lantern_telemetry_agreement* leas        = NULL;
    lantern_telemetry_agreement* noas        = NULL;
    const lantern_ranked_game unranked[]     = { { "switch", games[3] } };
    lantern_telemetry_settings settings      = settings_of(VIEW | RANKINGS);
    settings.rankings_accounts               = 2;
    settings.unranked                        = unranked;
    settings.unranked_count                  = COUNT(unranked);
    const lantern_localized_text installed[] = { { "en", "On every shelf" }, { "fr", "Sur chaque console" } };
    const lantern_ranking_title titles[]     = {
        { LANTERN_RANKING_MOST_PLAYED, "This week's favourites", NULL, 0 },
        { LANTERN_RANKING_MOST_INSTALLED, NULL, installed, COUNT(installed) },
    };
    if (rig_prepare(&r, kind))
    {
        lantern_error error           = LANTERN_INIT(lantern_error);
        r.options.ranking_titles      = titles;
        r.options.ranking_title_count = COUNT(titles);
        CHECK_CALL(rig_serve(&r, &settings, &error), LANTERN_OK, &error);
        greet(r.lea);
        greet(r.noa);
        const telemetry_sample hers   = { CONSOLE, SHELF, "23.0.1", games, 4 };
        const telemetry_sample theirs = { OTHER, SHELF, "23.0.1", games, 4 };
        CHECK_CALL(
            telemetry_agree_and_send(r.lea, r.random, &hers, RANKINGS, &leas, &error), LANTERN_OK, &error);
        CHECK_CALL(
            telemetry_agree_and_send(r.noa, r.random, &theirs, RANKINGS, &noas, &error), LANTERN_OK, &error);

        lantern_kept_rankings* rankings = NULL;
        CHECK_CALL(lantern_server_rankings(r.server, &r.allocator, &rankings, &error), LANTERN_OK, &error);
        CHECK(STR_EQ(lantern_kept_rankings_get_calculated(rankings), "2026-12-21"));
        CHECK(STR_EQ(lantern_kept_rankings_get_first_week(rankings), "2026-W48"));
        CHECK(STR_EQ(lantern_kept_rankings_get_last_week(rankings), "2026-W51"));
        CHECK(lantern_kept_rankings_get_accounts(rankings) == 2);
        CHECK(lantern_kept_rankings_count(rankings, LANTERN_RANKING_MOST_PLAYED) == 3);
        CHECK(lantern_kept_rankings_count(rankings, LANTERN_RANKING_NONE) == 0);
        lantern_ranked_game game = { NULL, NULL };
        for (size_t i = 0; i < 3; ++i)
        {
            CHECK(lantern_kept_rankings_at(rankings, LANTERN_RANKING_MOST_INSTALLED, i, &game));
            CHECK(strcmp(game.platform, "switch") == 0 && strcmp(game.title_id, games[i]) == 0);
        }
        CHECK(!lantern_kept_rankings_at(rankings, LANTERN_RANKING_MOST_INSTALLED, 3, &game));
        lantern_kept_rankings_free(rankings);

        lantern_sections* sections = NULL;
        CHECK_CALL(lantern_client_sections(r.lea, &sections, &error), LANTERN_OK, &error);
        uint32_t found = 0;
        for (size_t i = 0; i < lantern_sections_get_sections_count(sections); ++i)
        {
            const lantern_section* section = lantern_sections_get_sections_at(sections, i);
            const lantern_ranking kind_of  = lantern_section_ranking(section);
            found |= (uint32_t)kind_of;
            CHECK(kind_of == LANTERN_RANKING_NONE || lantern_section_get_apps_count(section) == 3);
            if (kind_of == LANTERN_RANKING_MOST_PLAYED)
                CHECK(STR_EQ(lantern_section_get_title(section), "This week's favourites"));
            if (kind_of == LANTERN_RANKING_MOST_INSTALLED)
                CHECK(STR_EQ(lantern_section_get_title(section), "On every shelf"));
        }
        CHECK((found & LANTERN_RANKING_MOST_PLAYED) != 0 && (found & LANTERN_RANKING_MOST_INSTALLED) != 0);
        lantern_sections_free(sections);

        /* Counted once a week: they stay after the accounts, and a restart, until their use is off */
        CHECK(r.app.rankings != NULL || kind != STORE_CALLBACKS);
        CHECK_CALL(lantern_server_delete_account(r.server, "noa", &error), LANTERN_OK, &error);
        CHECK_CALL(rig_serve(&r, &settings, &error), LANTERN_OK, &error);
        CHECK_CALL(lantern_server_rankings(r.server, NULL, &rankings, &error), LANTERN_OK, &error);
        CHECK(lantern_kept_rankings_count(rankings, LANTERN_RANKING_MOST_PLAYED) == 3);
        lantern_kept_rankings_free(rankings);
        settings.uses = VIEW;
        CHECK_CALL(lantern_server_set_telemetry_settings(r.server, &settings, &error), LANTERN_OK, &error);
        CHECK_STATUS(lantern_server_rankings(r.server, NULL, &rankings, NULL), LANTERN_ABSENT);
        CHECK(rankings == NULL && r.app.rankings == NULL);
    }
    lantern_telemetry_agreement_free(leas);
    lantern_telemetry_agreement_free(noas);
    rig_close(&r);
}

static void the_lists_over_callbacks(void)
{
    the_lists_of_the_week(STORE_CALLBACKS);
}

static void the_lists_over_blobs(void)
{
    the_lists_of_the_week(STORE_DURABLE);
}

static void a_failing_store(void)
{
    rig r;
    const lantern_telemetry_settings settings = settings_of(VIEW | HISTORY);
    lantern_telemetry_agreement* agreed       = NULL;
    if (rig_open(&r, STORE_CALLBACKS, &settings))
    {
        lantern_error error             = LANTERN_INIT(lantern_error);
        const lantern_telemetry_key key = { "lea", CONSOLE, SHELF };
        const telemetry_sample sample   = sample_of(CONSOLE, "23.0.1");
        CHECK_CALL(telemetry_agree_and_send(r.lea, r.random, &sample, VIEW | HISTORY, &agreed, &error),
            LANTERN_OK, &error);
        r.app.failing                      = LANTERN_ERROR_STORAGE;
        lantern_telemetry_entries* page    = NULL;
        lantern_kept_telemetry* kept       = NULL;
        lantern_telemetry* document        = NULL;
        lantern_telemetry_history* history = NULL;
        CHECK_STATUS(lantern_client_telemetry(r.lea, NULL, &page, &error), LANTERN_ERROR_PROTOCOL);
        CHECK(error.http_status == 500);
        CHECK_STATUS(
            lantern_client_stop_telemetry(r.lea, CONSOLE, SHELF, NULL, NULL), LANTERN_ERROR_PROTOCOL);
        CHECK_STATUS(
            lantern_server_telemetry(r.server, VIEW, NULL, NULL, &kept, &error), LANTERN_ERROR_STORAGE);
        CHECK(strstr(error.detail, "the database is down") != NULL);
        CHECK_STATUS(lantern_server_telemetry_document(r.server, VIEW, &key, NULL, &document, NULL),
            LANTERN_ERROR_STORAGE);
        CHECK_STATUS(lantern_server_sweep_telemetry(r.server, NULL), LANTERN_ERROR_STORAGE);
        CHECK(kept == NULL && document == NULL && page == NULL);
        r.app.failing = LANTERN_OK;

        /* An entry kept without its place, a history that is not one */
        r.app.no_seq = true;
        CHECK_STATUS(
            telemetry_agree_and_send(r.lea, r.random, &sample, 0, &agreed, NULL), LANTERN_ERROR_PROTOCOL);
        r.app.no_seq  = false;
        kept_entry* e = entry_of(&r.app, &key, false);
        if (e != NULL)
        {
            free(e->history);
            e->history = copy_of("[]", 2);
        }
        CHECK(lantern_server_telemetry_history(r.server, VIEW, &key, NULL, &history, NULL) < 0);
        CHECK(history == NULL);

        /* An account deleted says that something of it is left */
        r.app.failing = LANTERN_ERROR_STORAGE;
        CHECK_STATUS(lantern_server_delete_account(r.server, "lea", NULL), LANTERN_ERROR_STORAGE);
        r.app.failing = LANTERN_OK;
        CHECK_STATUS(lantern_server_delete_account(r.server, "lea", NULL), LANTERN_ABSENT);
        CHECK(read_for(&r, VIEW, NULL) == 0);
    }
    lantern_telemetry_agreement_free(agreed);
    rig_close(&r);
}

static void what_each_refuses(void)
{
    lantern_error error                   = LANTERN_INIT(lantern_error);
    app_state state                       = { 0 };
    lantern_telemetry_callbacks callbacks = telemetry_callbacks(&state);
    lantern_telemetry_store* store        = NULL;
    callbacks.ended                       = NULL;
    CHECK_STATUS(lantern_telemetry_store_create(&callbacks, NULL, &store, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_telemetry_store_create(NULL, NULL, &store, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_telemetry_store_create_memory(NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_telemetry_store_create_durable(NULL, NULL, NULL, &store, NULL), LANTERN_ERROR_USAGE);
    CHECK(store == NULL && state.released == 0);
    lantern_blob_callbacks blobs = LANTERN_INIT(lantern_blob_callbacks);
    blobs.user                   = &state;
    blobs.read                   = blob_read;
    blobs.write                  = blob_write;
    lantern_blob_store* kept     = NULL;
    CHECK_CALL(lantern_blob_store_create(&blobs, NULL, &kept, &error), LANTERN_OK, &error);
    CHECK_STATUS(lantern_telemetry_store_create_durable(kept, NULL, NULL, &store, NULL), LANTERN_ERROR_USAGE);
    lantern_blob_store_free(kept);
    lantern_telemetry_store_free(NULL);
    CHECK(lantern_telemetry_store_state(NULL) == LANTERN_DURABLE_NOTHING);
    CHECK_STATUS(lantern_telemetry_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);

    rig r;
    const lantern_telemetry_settings settings = settings_of(VIEW);
    if (rig_open(&r, STORE_MEMORY, &settings))
    {
        const lantern_telemetry_key key    = { "lea", CONSOLE, SHELF };
        lantern_kept_telemetry* entries    = NULL;
        lantern_telemetry* document        = NULL;
        lantern_telemetry_history* history = NULL;
        const uint32_t uses[]              = { 0, VIEW | STATISTICS, 64 };
        for (size_t i = 0; i < COUNT(uses); ++i)
        {
            CHECK_STATUS(
                lantern_server_telemetry(r.server, uses[i], NULL, NULL, &entries, NULL), LANTERN_ERROR_USAGE);
            CHECK_STATUS(lantern_server_telemetry_document(r.server, uses[i], &key, NULL, &document, NULL),
                LANTERN_ERROR_USAGE);
            CHECK_STATUS(lantern_server_telemetry_history(r.server, uses[i], &key, NULL, &history, NULL),
                LANTERN_ERROR_USAGE);
        }
        /* HISTORY is no use of its own to read for */
        CHECK_STATUS(
            lantern_server_telemetry(r.server, HISTORY, NULL, NULL, &entries, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_telemetry_document(r.server, VIEW, NULL, NULL, &document, NULL),
            LANTERN_ERROR_USAGE);
        CHECK_STATUS(
            lantern_server_telemetry_document(r.server, VIEW, &key, NULL, &document, NULL), LANTERN_ABSENT);
    }
    rig_close(&r);

    lantern_kept_telemetry_settings* given = NULL;
    lantern_kept_rankings* rankings        = NULL;
    lantern_telemetry_info info            = LANTERN_INIT(lantern_telemetry_info);
    CHECK_STATUS(lantern_server_telemetry_settings(NULL, NULL, &given, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_server_set_telemetry_settings(NULL, &settings, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_server_sweep_telemetry(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_server_telemetry(NULL, VIEW, NULL, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_server_rankings(NULL, NULL, &rankings, NULL), LANTERN_ERROR_USAGE);
    CHECK(lantern_kept_telemetry_settings_get(NULL) == NULL);
    CHECK(lantern_kept_telemetry_count(NULL) == 0 && !lantern_kept_telemetry_at(NULL, 0, &info));
    CHECK(lantern_telemetry_history_change_count(NULL) == 0);
    CHECK(lantern_telemetry_history_played_count(NULL) == 0);
    CHECK(lantern_kept_rankings_count(NULL, LANTERN_RANKING_RISING) == 0);
    CHECK(lantern_kept_rankings_get_accounts(NULL) == 0);
    CHECK(lantern_kept_rankings_get_calculated(NULL).size == 0);
    lantern_kept_telemetry_settings_free(NULL);
    lantern_kept_telemetry_free(NULL);
    lantern_telemetry_history_free(NULL);
    lantern_kept_rankings_free(NULL);
}

/* § 5.10 "What a server asks for", § 5.2 "While it waits" (API 59) */
static void what_the_server_requires(void)
{
    const uint32_t system_bit                 = LANTERN_TELEMETRY_SECTION_SYSTEM;
    const uint32_t play                       = LANTERN_TELEMETRY_SECTION_PLAY;
    const lantern_telemetry_settings settings = settings_of(VIEW);
    lantern_telemetry_asks asks               = LANTERN_INIT(lantern_telemetry_asks);
    asks.required.sections                    = system_bit;
    asks.required.uses                        = VIEW;
    asks.proposed.sections                    = play;
    CHECK(lantern_telemetry_asks_problem(&settings, &asks)[0] == '\0');
    CHECK(lantern_telemetry_asks_problem(&settings, NULL)[0] == '\0');
    CHECK(lantern_telemetry_asks_problem(NULL, &asks)[0] != '\0');
    lantern_telemetry_asks bad = asks;
    bad.proposed.sections      = system_bit; /* required or proposed, not both */
    CHECK(lantern_telemetry_asks_problem(&settings, &bad)[0] != '\0');
    bad               = asks;
    bad.required.uses = HISTORY; /* a use the server does not make */
    CHECK(lantern_telemetry_asks_problem(&settings, &bad)[0] != '\0');
    lantern_telemetry_asks none = asks;
    none.required.sections      = 1U << 20; /* no section */
    CHECK(lantern_telemetry_asks_problem(&settings, &none)[0] != '\0');

    rig r;
    lantern_client* fresh = NULL;
    if (rig_prepare(&r, STORE_MEMORY) && open_client(&r, NULL, &fresh))
    {
        lantern_error error      = LANTERN_INIT(lantern_error);
        r.options.telemetry_asks = &bad;
        CHECK_STATUS(rig_serve(&r, &settings, NULL), LANTERN_ERROR_USAGE);
        r.options.telemetry_asks = &none;
        CHECK_STATUS(rig_serve(&r, &settings, NULL), LANTERN_ERROR_USAGE);
        r.options.telemetry_asks = &asks;
        CHECK_CALL(rig_serve(&r, &settings, &error), LANTERN_OK, &error);
        greet(r.lea);
        greet(r.noa);

        /* What is asked for comes back as it was given, and a change of the settings keeps it */
        lantern_telemetry_asks read = LANTERN_INIT(lantern_telemetry_asks);
        CHECK_CALL(lantern_server_get_telemetry_asks(r.server, &read, &error), LANTERN_OK, &error);
        CHECK(read.required.sections == system_bit && read.required.uses == VIEW);
        CHECK(read.proposed.sections == play && read.proposed.uses == 0 && !read.has_held_from);
        CHECK_CALL(lantern_server_set_telemetry_settings(r.server, &settings, &error), LANTERN_OK, &error);
        CHECK_CALL(lantern_server_get_telemetry_asks(r.server, &read, &error), LANTERN_OK, &error);
        CHECK(read.required.sections == system_bit && read.required.uses == VIEW);
        const lantern_telemetry_settings other = settings_of(LANTERN_TELEMETRY_USE_STATISTICS);
        CHECK_STATUS(lantern_server_set_telemetry_settings(r.server, &other, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_set_telemetry_asks(r.server, &bad, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_set_telemetry_asks(r.server, &none, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_set_telemetry_asks(NULL, &asks, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_get_telemetry_asks(r.server, NULL, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_get_telemetry_asks(NULL, &read, NULL), LANTERN_ERROR_USAGE);

        /* Before a code: the handshake says it, and the plan is a screen first */
        CHECK(lantern_client_get_asks(fresh) == NULL);
        greet(fresh);
        const lantern_handshake_asks* said = lantern_client_get_asks(fresh);
        CHECK(said != NULL && lantern_handshake_asks_get_telemetry(said) != NULL);
        const uint32_t reads      = system_bit | play;
        lantern_pairing_plan plan = LANTERN_INIT(lantern_pairing_plan);
        CHECK_CALL(lantern_client_plan_pairing(fresh, reads, NULL, &plan, &error), LANTERN_OK, &error);
        CHECK(plan.has_screen && !plan.pair && !plan.has_agreed);
        CHECK(plan.required.sections == system_bit && plan.required.uses == VIEW);
        CHECK(plan.proposed.sections == play && plan.unread == 0);
        CHECK(plan.why == LANTERN_PAIRING_REFUSAL_NONE);
        const lantern_telemetry_choices nothing = { 0, 0 };
        CHECK_CALL(lantern_client_plan_pairing(fresh, reads, &nothing, &plan, &error), LANTERN_OK, &error);
        CHECK(!plan.pair && plan.why == LANTERN_PAIRING_REFUSAL_REFUSED);
        const lantern_telemetry_choices yes = { system_bit | play, VIEW };
        CHECK_CALL(lantern_client_plan_pairing(fresh, reads, &yes, &plan, &error), LANTERN_OK, &error);
        CHECK(plan.pair && plan.has_agreed && plan.why == LANTERN_PAIRING_REFUSAL_NONE);
        CHECK(plan.agreed.sections == system_bit && plan.agreed.uses == VIEW);
        const lantern_telemetry_choices unknown = { 1U << 20, 0 };
        CHECK_STATUS(lantern_client_plan_pairing(fresh, reads, &unknown, &plan, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_plan_pairing(fresh, 1U << 20, NULL, &plan, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_plan_pairing(NULL, reads, NULL, &plan, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_plan_pairing(fresh, reads, NULL, NULL, NULL), LANTERN_ERROR_USAGE);

        /* No code without the agreement, and nothing is sent; none with less than what is required */
        static const char* const scopes[] = { "library", "account" };
        lantern_pairing_options options   = LANTERN_INIT(lantern_pairing_options);
        options.device                    = "Den console";
        options.scopes                    = scopes;
        options.scope_count               = COUNT(scopes);
        lantern_pairing* pairing          = NULL;
        CHECK_STATUS(lantern_client_start_pairing(fresh, &options, &pairing, &error), LANTERN_ERROR_USAGE);
        const lantern_telemetry_choices less = { system_bit, 0 };
        options.agreed                       = &less;
        CHECK_STATUS(lantern_client_start_pairing(fresh, &options, &pairing, NULL), LANTERN_ERROR_USAGE);
        options.agreed = &unknown;
        CHECK_STATUS(lantern_client_start_pairing(fresh, &options, &pairing, NULL), LANTERN_ERROR_USAGE);
        /* The server requires more since the handshake: it refuses, and says what it asks now */
        const lantern_telemetry_settings wider = settings_of(VIEW | LANTERN_TELEMETRY_USE_DOWNLOADS);
        lantern_telemetry_asks more            = asks;
        more.required.uses                     = VIEW | LANTERN_TELEMETRY_USE_DOWNLOADS;
        more.has_held_from                     = true;
        more.held_from                         = MONDAY;
        CHECK_CALL(lantern_server_set_telemetry_settings(r.server, &wider, &error), LANTERN_OK, &error);
        CHECK_CALL(lantern_server_set_telemetry_asks(r.server, &more, &error), LANTERN_OK, &error);
        CHECK_CALL(lantern_server_get_telemetry_asks(r.server, &read, &error), LANTERN_OK, &error);
        CHECK(read.has_held_from && read.held_from == MONDAY);
        options.agreed = &plan.agreed;
        CHECK(lantern_client_start_pairing(fresh, &options, &pairing, &error) != LANTERN_OK);
        CHECK(error.code == LANTERN_CODE_AGREEMENT_REQUIRED && error.http_status == 403);
        CHECK(strcmp(lantern_code_name(error.code), "agreement_required") == 0);
        CHECK(!lantern_client_get_held(fresh)); /* it has no token to hold */
        const lantern_telemetry_choices both = { system_bit, VIEW | LANTERN_TELEMETRY_USE_DOWNLOADS };
        CHECK_CALL(lantern_client_plan_pairing(fresh, reads, &both, &plan, &error), LANTERN_OK, &error);
        CHECK(plan.pair && plan.agreed.uses == (VIEW | LANTERN_TELEMETRY_USE_DOWNLOADS));
        CHECK_CALL(lantern_server_set_telemetry_asks(r.server, &asks, &error), LANTERN_OK, &error);
        CHECK_CALL(lantern_server_set_telemetry_settings(r.server, &settings, &error), LANTERN_OK, &error);
        greet(fresh);
        CHECK_CALL(lantern_client_plan_pairing(fresh, reads, &yes, &plan, &error), LANTERN_OK, &error);
        CHECK_CALL(lantern_client_start_pairing(fresh, &options, &pairing, &error), LANTERN_OK, &error);

        /* While the device shows its code */
        const lantern_str code = lantern_pairing_code_get_code(lantern_pairing_get_code(pairing));
        uint32_t left          = 0;
        CHECK(lantern_pairing_get_stage(pairing) == LANTERN_PAIRING_STAGE_WAITING);
        CHECK(lantern_pairing_get_left(pairing, &left) && left > 0 && left <= 600);
        CHECK(lantern_pairing_get_left(pairing, NULL));
        lantern_poll_state state = LANTERN_POLL_PAIRED;
        r.app.now += 10;
        CHECK_CALL(lantern_client_poll_pairing(fresh, pairing, NULL, &state, &error), LANTERN_OK, &error);
        CHECK(state == LANTERN_POLL_WAITING);
        CHECK(lantern_pairing_get_stage(pairing) == LANTERN_PAIRING_STAGE_WAITING);

        lantern_waiting_pairing* waiting = NULL;
        CHECK_CALL(lantern_server_waiting_pairing(r.server, code, &waiting, &error), LANTERN_OK, &error);
        const lantern_telemetry_choices agreed = lantern_waiting_pairing_get_agreed(waiting);
        CHECK(agreed.sections == system_bit && agreed.uses == VIEW);
        lantern_waiting_pairing_free(waiting);
        uint32_t server_left = 0;
        CHECK_CALL(lantern_server_pairing_left(r.server, code, &server_left, &error), LANTERN_OK, &error);
        CHECK(server_left == 590);
        CHECK_CALL(lantern_server_saw_pairing(r.server, code, &error), LANTERN_OK, &error);
        r.app.now += 10;
        CHECK_CALL(lantern_client_poll_pairing(fresh, pairing, NULL, &state, &error), LANTERN_OK, &error);
        CHECK(state == LANTERN_POLL_WAITING);
        CHECK(lantern_pairing_get_stage(pairing) == LANTERN_PAIRING_STAGE_SEEN);

        /* Refused on the server's side: the poll says which end it was */
        CHECK_CALL(lantern_server_refuse_pairing(r.server, code, &error), LANTERN_OK, &error);
        r.app.now += 10;
        CHECK(lantern_client_poll_pairing(fresh, pairing, NULL, &state, &error) != LANTERN_OK);
        CHECK(error.http_status == 410);
        CHECK(lantern_pairing_get_stage(pairing) == LANTERN_PAIRING_STAGE_REFUSED);
        CHECK(!lantern_pairing_get_left(pairing, &left));
        CHECK_STATUS(lantern_server_saw_pairing(r.server, code, &error), LANTERN_ABSENT);
        CHECK_STATUS(lantern_server_pairing_left(r.server, code, &server_left, &error), LANTERN_ABSENT);
        lantern_pairing_free(pairing);

        /* A device that sent nothing of what is required is held, a day after it was paired */
        lantern_strings* held = NULL;
        CHECK_CALL(lantern_server_held_devices(r.server, str_of(""), &r.allocator, &held, &error), LANTERN_OK,
            &error);
        CHECK(lantern_strings_count(held) == 0);
        lantern_strings_free(held);
        r.app.now += 2 * 86400;
        CHECK_CALL(lantern_server_held_devices(r.server, str_of(""), &r.allocator, &held, &error), LANTERN_OK,
            &error);
        CHECK(lantern_strings_count(held) == 2);
        lantern_strings_free(held);
        CHECK_CALL(lantern_server_held_devices(r.server, str_of("lea"), &r.allocator, &held, &error),
            LANTERN_OK, &error);
        CHECK(lantern_strings_count(held) == 1);
        lantern_strings_free(held);
        lantern_apps_page* apps = NULL;
        CHECK(lantern_client_apps(r.lea, NULL, &apps, &error) != LANTERN_OK);
        CHECK(error.code == LANTERN_CODE_AGREEMENT_REQUIRED && error.http_status == 403);
        CHECK(lantern_client_get_held(r.lea));
        CHECK(!lantern_client_get_held(r.noa));
        lantern_apps_page_free(apps);
    }
    lantern_client_free(fresh);
    rig_close(&r);

    /* A poll's answer, read alone */
    static const char seen[] = "{\"schema\":1,\"state\":\"seen\",\"expires\":30}";
    bool has_left            = false;
    uint32_t left            = 0;
    CHECK(lantern_read_pairing_state(202, seen, sizeof(seen) - 1, true, 400, &has_left, &left)
        == LANTERN_PAIRING_STAGE_SEEN);
    CHECK(has_left && left == 30);
    CHECK(lantern_read_pairing_state(202, NULL, 0, true, 400, &has_left, &left)
        == LANTERN_PAIRING_STAGE_WAITING);
    CHECK(has_left && left == 400);
    CHECK(lantern_read_pairing_state(410, NULL, 0, false, 0, &has_left, NULL) == LANTERN_PAIRING_STAGE_ENDED);
    CHECK(!has_left);
    CHECK(lantern_read_pairing_state(200, NULL, 0, false, 0, NULL, NULL) == LANTERN_PAIRING_STAGE_PAIRED);

    /* Nothing given */
    CHECK(lantern_pairing_get_stage(NULL) == LANTERN_PAIRING_STAGE_ENDED);
    CHECK(!lantern_pairing_get_left(NULL, &left));
    CHECK(lantern_client_get_asks(NULL) == NULL && !lantern_client_get_held(NULL));
    CHECK(lantern_waiting_pairing_get_agreed(NULL).sections == 0);
    CHECK_STATUS(lantern_server_saw_pairing(NULL, str_of("KQ4M-7TXD"), NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_server_pairing_left(NULL, str_of("KQ4M-7TXD"), &left, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_server_held_devices(NULL, str_of(""), NULL, NULL, NULL), LANTERN_ERROR_USAGE);
}

/* § 5.12 the services a server requires, § 9.1 saves closed to new ones (API 66) */
static void the_services_it_requires(void)
{
    const lantern_telemetry_settings settings = settings_of(VIEW);
    rig r;
    lantern_client* fresh    = NULL;
    lantern_save_store* kept = NULL;
    lantern_error error      = LANTERN_INIT(lantern_error);
    if (rig_prepare(&r, STORE_MEMORY) && open_client(&r, NULL, &fresh))
    {
        /* A level needs the service's store */
        r.options.saves_level = LANTERN_SERVICE_LEVEL_REQUIRED;
        CHECK_STATUS(rig_serve(&r, &settings, NULL), LANTERN_ERROR_USAGE);
        r.options.saves_level = 7;
        CHECK_STATUS(rig_serve(&r, &settings, NULL), LANTERN_ERROR_USAGE);
        CHECK_CALL(lantern_save_store_create_memory(&r.allocator, &kept, &error), LANTERN_OK, &error);
        r.options.saves       = kept;
        r.options.saves_level = LANTERN_SERVICE_LEVEL_REQUIRED;
        CHECK_CALL(rig_serve(&r, &settings, &error), LANTERN_OK, &error);

        greet(fresh);
        const lantern_handshake_asks* said = lantern_client_get_asks(fresh);
        CHECK(said != NULL && lantern_handshake_asks_get_services(said) != NULL);

        lantern_services_plan plan = LANTERN_INIT(lantern_services_plan);
        const uint32_t offers      = LANTERN_SERVICE_SAVES;
        CHECK_CALL(lantern_client_plan_services(fresh, offers, NULL, &plan, &error), LANTERN_OK, &error);
        CHECK(plan.has_screen && !plan.pair && plan.agreed_services == 0);
        CHECK(plan.required == LANTERN_SERVICE_SAVES && plan.proposed == 0 && plan.optional == 0);
        const uint32_t refused = 0;
        CHECK_CALL(lantern_client_plan_services(fresh, offers, &refused, &plan, &error), LANTERN_OK, &error);
        CHECK(!plan.pair && plan.why == LANTERN_PAIRING_REFUSAL_REFUSED);
        CHECK_CALL(lantern_client_plan_services(fresh, offers, &offers, &plan, &error), LANTERN_OK, &error);
        CHECK(plan.pair && plan.agreed_services == LANTERN_SERVICE_SAVES);
        CHECK_STATUS(lantern_client_plan_services(fresh, 1U << 20, NULL, &plan, NULL), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_plan_services(NULL, offers, NULL, &plan, NULL), LANTERN_ERROR_USAGE);

        /* No code without the agreement, and nothing is sent */
        static const char* const scopes[] = { "library", "saves" };
        lantern_pairing_options options   = LANTERN_INIT(lantern_pairing_options);
        options.device                    = "Den console";
        options.scopes                    = scopes;
        options.scope_count               = COUNT(scopes);
        lantern_pairing* pairing          = NULL;
        CHECK_STATUS(lantern_client_start_pairing(fresh, &options, &pairing, &error), LANTERN_ERROR_USAGE);
        options.agreed_services = LANTERN_SERVICE_SAVES;
        CHECK_CALL(lantern_client_start_pairing(fresh, &options, &pairing, &error), LANTERN_OK, &error);
        const lantern_str code           = lantern_pairing_code_get_code(lantern_pairing_get_code(pairing));
        lantern_waiting_pairing* waiting = NULL;
        CHECK_CALL(lantern_server_waiting_pairing(r.server, code, &waiting, &error), LANTERN_OK, &error);
        CHECK(lantern_waiting_pairing_get_agreed_services(waiting) == LANTERN_SERVICE_SAVES);
        lantern_waiting_pairing_free(waiting);
        lantern_pairing_free(pairing);

        /* Closed to new saves: said, and no longer required */
        CHECK(lantern_client_saves_open(fresh) == false); /* no token: no saves offered */
        CHECK(lantern_server_saves_new(r.server));
        CHECK_CALL(lantern_server_set_saves_new(r.server, false, &error), LANTERN_OK, &error);
        CHECK(!lantern_server_saves_new(r.server));
        greet(fresh);
        CHECK(lantern_client_get_asks(fresh) == NULL);
        CHECK_CALL(lantern_server_set_service_levels(
                       r.server, LANTERN_SERVICE_LEVEL_OPTIONAL, LANTERN_SERVICE_LEVEL_PROPOSED, &error),
            LANTERN_OK, &error);
        CHECK_STATUS(lantern_server_set_service_levels(
                         r.server, LANTERN_SERVICE_LEVEL_REQUIRED, LANTERN_SERVICE_LEVEL_OPTIONAL, NULL),
            LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_set_saves_new(NULL, true, NULL), LANTERN_ERROR_USAGE);
        CHECK(lantern_waiting_pairing_get_agreed_services(NULL) == 0);
        CHECK(!lantern_server_saves_new(NULL) && !lantern_client_saves_open(NULL));
    }
    lantern_client_free(fresh);
    /* The server borrows the store: it goes first, and rig_close() counts what is left */
    lantern_server_free(r.server);
    r.server = NULL;
    lantern_save_store_free(kept);
    rig_close(&r);
}

const test_case telemetry_server_tests[] = {
    { "telemetry server: agreed, sent, read and stopped, over the app's callbacks", over_callbacks },
    { "telemetry server: agreed, sent, read and stopped, in memory", in_memory },
    { "telemetry server: agreed, sent, read and stopped, over blobs", over_blobs },
    { "telemetry server: what its owner decides", what_the_owner_decides },
    { "telemetry server: settings that say what they may not", settings_that_say_what_they_may_not },
    { "telemetry server: the lists of the week, over the app's callbacks", the_lists_over_callbacks },
    { "telemetry server: the lists of the week, over blobs", the_lists_over_blobs },
    { "telemetry server: a failing store", a_failing_store },
    { "telemetry server: what each refuses", what_each_refuses },
    { "telemetry server: what it requires, and where a pairing stands", what_the_server_requires },
    { "services: what a server requires, and saves closed to new ones", the_services_it_requires },
};
const size_t telemetry_server_test_count = COUNT(telemetry_server_tests);
