/* The account of a device (§ 5.8), the messages with the administrators (§ 5.9) and what a server says of
 * itself (§ 4.2), through the C API: a client against a server in the same process, its stores the app's
 * callbacks, the library's in memory or over blobs; what each refuses, what a failing callback gives, and
 * that nothing leaks or is released twice. No socket. Every name here is made up (Lea, Ada, Mira). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"
#include "vectors.h"

#define ORIGIN "https://shelf.example.org"
#define BASE "/api/lantern"
#define LEA "et_lea-0123456789abcdef0123456789abcdef"
#define ADA "et_ada-0123456789abcdef0123456789abcdef"
#define LEA_BEARER "Bearer " LEA
#define ADA_BEARER "Bearer " ADA
#define GAME "0100AB1200010000"
#define NOW 1790000000

static bool same(const char* kept, lantern_str given)
{
    return strlen(kept) == given.size && (given.size == 0 || memcmp(kept, given.data, given.size) == 0);
}

static lantern_str str_of(const char* text)
{
    const lantern_str out = { text, strlen(text) };
    return out;
}

/* ------------------------------------------------------ The app's own stores */

#define KEPT_MAX 8

typedef struct kept_activity
{
    bool used;
    char id[64];
    char user[32];
    char kind[16];
    char device[64];
    char device_id[64];
    char platform[16];
    char title_id[40];
    char homebrew[64];
    char name[64];
    int64_t time;
    uint64_t seq;
} kept_activity;

typedef struct kept_message
{
    bool used;
    bool from_server;
    bool hidden; /* from its account's view */
    char id[64];
    char by[32];
    char user[32];
    char client_id[LANTERN_CLIENT_ID_SIZE];
    char body[128];
    char language[16];
    char reply_to[64];
    char subject_kind[16];
    char subject_platform[16];
    char subject_ident[40];
    char level[16];
    char author[32];
    char device[64];
    int64_t created;
    uint64_t seq;
} kept_message;

typedef struct kept_blob
{
    bool used;
    char name[97];
    uint8_t* bytes;
    size_t size;
} kept_blob;

/* What the callbacks keep, and how they fail */
typedef struct app_state
{
    kept_activity activity[KEPT_MAX];
    kept_message messages[KEPT_MAX];
    kept_blob blobs[2];
    uint64_t next;
    uint64_t read; /* of lea, the one account the callbacks know */
    int writes;
    int released;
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
    snprintf(out, room, "%s", text != NULL ? text : "");
}
#define COPY(to, from) copy_text((to), sizeof(to), (from))

static lantern_status activity_add(
    void* user, const lantern_activity_info* item, int64_t since, bool* kept, lantern_error* error)
{
    app_state* state = user;
    (void)since;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_activity* a = &state->activity[i];
        if (a->used)
            continue;
        a->used = true;
        COPY(a->id, item->id);
        COPY(a->user, item->user);
        COPY(a->kind, item->kind);
        COPY(a->device, item->device);
        COPY(a->device_id, item->device_id);
        COPY(a->platform, item->platform);
        COPY(a->title_id, item->title_id);
        COPY(a->homebrew, item->homebrew);
        COPY(a->name, item->name);
        a->time = item->time;
        a->seq  = ++state->next;
        *kept   = true;
        return LANTERN_OK;
    }
    return LANTERN_ERROR_LIMIT;
}

static lantern_status activity_of(
    void* user, lantern_str account, int64_t since, lantern_activity_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = KEPT_MAX; i-- > 0;)
    {
        const kept_activity* a = &state->activity[i];
        if (!a->used || !same(a->user, account) || a->time <= since)
            continue;
        lantern_activity_info item = LANTERN_INIT(lantern_activity_info);
        item.id                    = a->id;
        item.user                  = a->user;
        item.kind                  = a->kind;
        item.time                  = a->time;
        item.device                = a->device;
        item.device_id             = a->device_id;
        item.platform              = a->platform;
        item.title_id              = a->title_id;
        item.homebrew              = a->homebrew;
        item.name                  = a->name;
        item.seq                   = a->seq;
        const lantern_status added = lantern_activity_sink_add(sink, &item);
        if (added != LANTERN_OK)
            return added;
    }
    return LANTERN_OK;
}

static lantern_status activity_purge(void* user, int64_t until, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (state->activity[i].time <= until)
            state->activity[i].used = false;
    return LANTERN_OK;
}

static lantern_status activity_forget(void* user, lantern_str account, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (same(state->activity[i].user, account))
            state->activity[i].used = false;
    return LANTERN_OK;
}

static lantern_activity_callbacks activity_callbacks(app_state* state)
{
    lantern_activity_callbacks callbacks = LANTERN_INIT(lantern_activity_callbacks);
    callbacks.user                       = state;
    callbacks.add                        = activity_add;
    callbacks.activity                   = activity_of;
    callbacks.purge                      = activity_purge;
    callbacks.forget                     = activity_forget;
    callbacks.release                    = released;
    return callbacks;
}

static lantern_status put_message(lantern_message_sink* sink, const kept_message* m)
{
    lantern_message_info info = LANTERN_INIT(lantern_message_info);
    info.id                   = m->id;
    info.from_server          = m->from_server;
    info.by                   = m->by;
    info.user                 = m->user;
    info.client_id            = m->client_id;
    info.created              = m->created;
    info.body                 = m->body;
    info.language             = m->language;
    info.reply_to             = m->reply_to;
    info.subject_kind         = m->subject_kind;
    info.subject_platform     = m->subject_platform;
    info.subject_ident        = m->subject_ident;
    info.level                = m->level;
    info.author               = m->author;
    info.device               = m->device;
    info.seq                  = m->seq;
    return lantern_message_sink_add(sink, &info);
}

static lantern_status message_find(void* user, bool from_server, lantern_str by, lantern_str client_id,
    lantern_message_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        const kept_message* m = &state->messages[i];
        if (m->used && m->from_server == from_server && same(m->by, by) && same(m->client_id, client_id))
            return put_message(sink, m);
    }
    return LANTERN_OK;
}

static lantern_status message_add(void* user, const lantern_message_info* message, const char* const* to,
    size_t to_count, lantern_message_sink* sink, lantern_error* error)
{
    app_state* state = user;
    (void)to;
    (void)to_count;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_message* m = &state->messages[i];
        if (m->used)
            continue;
        memset(m, 0, sizeof(*m));
        m->used        = true;
        m->from_server = message->from_server;
        m->created     = message->created;
        m->seq         = ++state->next;
        COPY(m->id, message->id);
        COPY(m->by, message->by);
        COPY(m->user, message->user);
        COPY(m->client_id, message->client_id);
        COPY(m->body, message->body);
        COPY(m->language, message->language);
        COPY(m->reply_to, message->reply_to);
        COPY(m->subject_kind, message->subject_kind);
        COPY(m->subject_platform, message->subject_platform);
        COPY(m->subject_ident, message->subject_ident);
        COPY(m->level, message->level);
        COPY(m->author, message->author);
        COPY(m->device, message->device);
        return put_message(sink, m);
    }
    return LANTERN_ERROR_LIMIT;
}

static lantern_status put_all(
    app_state* state, lantern_str account, bool own_view, lantern_message_sink* sink, lantern_error* error)
{
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        const kept_message* m = &state->messages[i];
        if (!m->used || (account.size != 0 && !same(m->user, account)) || (own_view && m->hidden))
            continue;
        const lantern_status added = put_message(sink, m);
        if (added != LANTERN_OK)
            return added;
    }
    return LANTERN_OK;
}

static lantern_status message_view(
    void* user, lantern_str account, lantern_message_sink* sink, lantern_error* error)
{
    return put_all(user, account, true, sink, error);
}

static lantern_status message_every(
    void* user, lantern_str account, lantern_message_sink* sink, lantern_error* error)
{
    return put_all(user, account, false, sink, error);
}

static lantern_status message_read_up_to(void* user, lantern_str account, uint64_t* seq, lantern_error* error)
{
    app_state* state = user;
    if (same("lea", account))
        *seq = state->read;
    return fails(state, error);
}

static lantern_status message_mark_read(
    void* user, lantern_str account, uint64_t seq, bool* moved, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    *moved = same("lea", account) && seq > state->read;
    if (*moved)
        state->read = seq;
    return LANTERN_OK;
}

static lantern_status message_hide(void* user, lantern_str account, lantern_str id, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (same(state->messages[i].user, account) && same(state->messages[i].id, id))
            state->messages[i].hidden = true;
    return LANTERN_OK;
}

static lantern_status message_trim(void* user, lantern_str account, size_t kept, lantern_error* error)
{
    (void)account;
    (void)kept;
    return fails(user, error);
}

static lantern_status message_purge(void* user, int64_t until, int64_t now, lantern_error* error)
{
    (void)until;
    (void)now;
    return fails(user, error);
}

static lantern_status message_forget(void* user, lantern_str account, lantern_error* error)
{
    (void)account;
    return fails(user, error);
}

static lantern_message_callbacks message_callbacks(app_state* state)
{
    lantern_message_callbacks callbacks = LANTERN_INIT(lantern_message_callbacks);
    callbacks.user                      = state;
    callbacks.add                       = message_add;
    callbacks.find                      = message_find;
    callbacks.view                      = message_view;
    callbacks.every                     = message_every;
    callbacks.read_up_to                = message_read_up_to;
    callbacks.mark_read                 = message_mark_read;
    callbacks.hide                      = message_hide;
    callbacks.trim                      = message_trim;
    callbacks.purge                     = message_purge;
    callbacks.forget                    = message_forget;
    callbacks.release                   = released;
    return callbacks;
}

static lantern_status blob_read(
    void* user, lantern_str name, size_t max_bytes, lantern_blob_sink* sink, lantern_error* error)
{
    app_state* state = user;
    (void)max_bytes;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < 2; ++i)
        if (state->blobs[i].used && same(state->blobs[i].name, name))
            return lantern_blob_sink_set(sink, state->blobs[i].bytes, state->blobs[i].size);
    return LANTERN_OK;
}

static lantern_status blob_write(
    void* user, lantern_str name, const uint8_t* bytes, size_t size, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    ++state->writes;
    for (size_t i = 0; i < 2; ++i)
    {
        kept_blob* blob = &state->blobs[i];
        if (blob->used && !same(blob->name, name))
            continue;
        uint8_t* copy = malloc(size + 1);
        if (copy == NULL)
            return LANTERN_ERROR_MEMORY;
        memcpy(copy, bytes, size);
        copy[size] = 0;
        free(blob->bytes);
        blob->used  = true;
        blob->bytes = copy;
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
    return callbacks;
}

static void clear_blobs(app_state* state)
{
    for (size_t i = 0; i < 2; ++i)
        free(state->blobs[i].bytes);
    memset(state->blobs, 0, sizeof(state->blobs));
}

/* ------------------------------------------- A server, and clients of it */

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

/* Never the same bytes twice: the ids are drawn from it */
static lantern_status fill_random(void* user, uint8_t* out, size_t size)
{
    uint32_t* state = user;
    for (size_t i = 0; i < size; ++i)
    {
        *state = *state * 1664525U + 1013904223U;
        out[i] = (uint8_t)(*state >> 24);
    }
    return LANTERN_OK;
}

static int64_t fixed_time(void* user)
{
    (void)user;
    return NOW;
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
    uint32_t seed;
    uint8_t* icon;
    size_t icon_size;
    bool last_authorized; /* whether the last request carried a token */
    int cut; /* this many of the next requests never get there */
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_account_store* accounts;
    lantern_request_store* requests;
    lantern_blob_store* blobs;
    lantern_activity_store* activity;
    lantern_message_store* messages;
    lantern_server* server;
    lantern_transport* transport;
    lantern_client* lea;
    lantern_client* ada;
} rig;

/* The transport: the server's own handling, no socket */
static lantern_status loop_send(
    void* user, const lantern_request* request, lantern_response* response, lantern_error* error)
{
    rig* r             = user;
    r->last_authorized = false;
    if (r->cut > 0)
    {
        --r->cut;
        lantern_error_set(error, LANTERN_ERROR_TRANSPORT, "cut");
        return LANTERN_ERROR_TRANSPORT;
    }
    lantern_header headers[24];
    if (request->header_count + 1 > sizeof(headers) / sizeof(headers[0])
        || strncmp(request->url.data, ORIGIN, strlen(ORIGIN)) != 0)
        return LANTERN_ERROR_TRANSPORT;
    for (size_t i = 0; i < request->header_count; ++i)
    {
        headers[i] = request->headers[i];
        if (same("Authorization", headers[i].name))
            r->last_authorized = true;
    }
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
        wanted = lantern_response_body(response, (const uint8_t*)body.data, body.size);
    uint64_t length = 0;
    if (wanted && lantern_server_response_file(answer, &length))
    {
        uint8_t block[256];
        for (uint64_t at = 0; wanted && at < length;)
        {
            size_t read = 0;
            if (lantern_server_response_read_file(answer, at, block, sizeof(block), &read, error)
                    != LANTERN_OK
                || read == 0)
                break;
            wanted = lantern_response_body(response, block, read);
            at += read;
        }
    }
    lantern_server_response_free(answer);
    return LANTERN_OK;
}

static bool open_stores(rig* r, store_kind kind)
{
    lantern_error error                       = LANTERN_INIT(lantern_error);
    const lantern_activity_callbacks activity = activity_callbacks(&r->app);
    const lantern_message_callbacks messages  = message_callbacks(&r->app);
    const lantern_blob_callbacks blobs        = blob_callbacks(&r->app);
    switch (kind)
    {
        case STORE_NONE:
            return true;
        case STORE_CALLBACKS:
            return CHECK_CALL(lantern_activity_store_create(&activity, &r->allocator, &r->activity, &error),
                       LANTERN_OK, &error)
                && CHECK_CALL(lantern_message_store_create(&messages, &r->allocator, &r->messages, &error),
                    LANTERN_OK, &error);
        case STORE_MEMORY:
            return CHECK_CALL(lantern_activity_store_create_memory(&r->allocator, &r->activity, &error),
                       LANTERN_OK, &error)
                && CHECK_CALL(lantern_message_store_create_memory(&r->allocator, &r->messages, &error),
                    LANTERN_OK, &error);
        case STORE_DURABLE:
            return CHECK_CALL(lantern_blob_store_create(&blobs, &r->allocator, &r->blobs, &error), LANTERN_OK,
                       &error)
                && CHECK_CALL(lantern_activity_store_create_durable(
                                  r->blobs, NULL, &r->allocator, &r->activity, &error),
                    LANTERN_OK, &error)
                && CHECK_CALL(
                    lantern_message_store_create_durable(r->blobs, NULL, &r->allocator, &r->messages, &error),
                    LANTERN_OK, &error);
    }
    return false;
}

static void close_stores(rig* r)
{
    lantern_message_store_free(r->messages);
    lantern_activity_store_free(r->activity);
    lantern_blob_store_free(r->blobs);
    r->messages = NULL;
    r->activity = NULL;
    r->blobs    = NULL;
}

static bool open_client(rig* r, const char* token, lantern_client** out)
{
    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = ORIGIN;
    config.user_agent            = "LanternCTests/0.11";
    config.platform              = "switch";
    config.accept_language       = "fr, en;q=0.5";
    config.transport             = r->transport;
    config.random                = r->random;
    config.allocator             = &r->allocator;
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_handshake* shake     = NULL;
    const bool opened            = CHECK_CALL(lantern_client_create(&config, out, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_client_set_bearer_token(*out, token, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_client_handshake(*out, &shake, &error), LANTERN_OK, &error);
    lantern_handshake_free(shake);
    return opened;
}

static const lantern_localized_text about_texts[] = {
    { "en", "A small shelf." },
    { "fr", "Une petite \xC3\xA9tag\xC3\xA8re." },
};
static const lantern_localized_text motds[] = {
    { "en", "Hello." },
    { "fr", "Bonjour." },
};

/* lea holds what an account may, ada administers */
static bool rig_open(rig* r, store_kind kind)
{
    memset(r, 0, sizeof(*r));
    r->seed                                   = 7;
    r->allocator                              = counting_allocator_make(&r->counter);
    lantern_error error                       = LANTERN_INIT(lantern_error);
    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.user                     = &r->seed;
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds              = fixed_time;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.platforms                       = one_platform;
    callbacks.apps                            = no_apps;
    callbacks.file                            = no_file;
    lantern_transport_callbacks transport     = LANTERN_INIT(lantern_transport_callbacks);
    transport.user                            = r;
    transport.send                            = loop_send;
    static const char* const lea_scopes[]     = { "library", "requests", "account", "messages" };
    static const char* const ada_scopes[]     = { "library", "admin", "messages" };
    lantern_account_info lea                  = LANTERN_INIT(lantern_account_info);
    lea.name                                  = "lea";
    lea.scopes                                = lea_scopes;
    lea.scope_count                           = 4;
    lantern_account_info ada                  = LANTERN_INIT(lantern_account_info);
    ada.name                                  = "ada";
    ada.scopes                                = ada_scopes;
    ada.scope_count                           = 3;
    /* The first icon of the vectors is one that every client shows */
    r->icon_size = strlen(icon_cases[0].data) / 2;
    r->icon      = malloc(r->icon_size);
    if (r->icon == NULL || !hex_to_bytes(icon_cases[0].data, r->icon, r->icon_size))
        return false;
    lantern_server_about about     = LANTERN_INIT(lantern_server_about);
    about.provider                 = "Mira";
    about.texts                    = about_texts;
    about.text_count               = 2;
    about.icon                     = r->icon;
    about.icon_size                = r->icon_size;
    about.website                  = "https://shelf.example.org/";
    about.account_url              = "https://shelf.example.org/account";
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                   = "Frostline shelf";
    options.base                   = BASE;
    options.about                  = &about;
    options.motds                  = motds;
    options.motd_count             = 2;
    options.messages_per_minute    = 100;
    if (!CHECK_CALL(
            lantern_random_create(&random_callbacks, &r->allocator, &r->random, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_account_store_create_memory(&r->allocator, &r->accounts, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_request_store_create_memory(&r->allocator, &r->requests, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_account_store_add_account(r->accounts, &lea, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_account_store_add_account(r->accounts, &ada, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_account_store_add_token(r->accounts, str_of(LEA), str_of("lea"),
                           str_of("Phone"), lea_scopes, 4, NULL, NOW - 60, NULL, &error),
            LANTERN_OK, &error)
        || !CHECK_CALL(lantern_account_store_add_token(r->accounts, str_of(ADA), str_of("ada"),
                           str_of("Desk"), ada_scopes, 3, NULL, NOW - 60, NULL, &error),
            LANTERN_OK, &error)
        || !open_stores(r, kind))
        return false;
    options.accounts = r->accounts;
    options.requests = r->requests;
    options.activity = r->activity;
    options.messages = r->messages;
    return CHECK_CALL(lantern_server_create(
                          &options, r->library, r->random, r->clock, &r->allocator, &r->server, &error),
               LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_transport_create(&transport, &r->allocator, &r->transport, &error), LANTERN_OK, &error)
        && open_client(r, LEA, &r->lea) && open_client(r, ADA, &r->ada);
}

static void rig_close(rig* r)
{
    lantern_client_free(r->lea);
    lantern_client_free(r->ada);
    lantern_transport_free(r->transport);
    lantern_server_free(r->server);
    close_stores(r);
    lantern_request_store_free(r->requests);
    lantern_account_store_free(r->accounts);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    free(r->icon);
    clear_blobs(&r->app);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

/* ---------------------------------------------------------- What they do */

static void exercise_the_account(rig* r)
{
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_account_details* me = NULL;
    REQUIRE_CALL(lantern_client_account(r->lea, &me, &error), LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_account_details_get_name(me), "lea"));
    CHECK(STR_EQ(lantern_account_device_get_device(lantern_account_details_get_device(me)), "Phone"));
    lantern_account_details_free(me);

    lantern_client_app_input app         = LANTERN_INIT(lantern_client_app_input);
    app.name                             = "Paper Shelf";
    app.version                          = "2";
    lantern_account_device_update change = LANTERN_INIT(lantern_account_device_update);
    change.device                        = "Den";
    change.app                           = &app;
    lantern_account_device* device       = NULL;
    REQUIRE_CALL(lantern_client_update_current_device(r->lea, &change, &device, &error), LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_account_device_get_device(device), "Den"));
    lantern_account_device_free(device);
    lantern_page_query one         = LANTERN_INIT(lantern_page_query);
    one.page_size                  = 1;
    lantern_account_devices* owned = NULL;
    REQUIRE_CALL(lantern_client_account_devices(r->lea, &one, &owned, &error), LANTERN_OK, &error);
    REQUIRE(lantern_account_devices_get_items_count(owned) == 1);
    const lantern_account_device* den = lantern_account_devices_get_items_at(owned, 0);
    bool current                      = false;
    CHECK(lantern_account_device_get_current(den, &current) && current);
    CHECK(STR_EQ(lantern_client_app_get_name(lantern_account_device_get_app(den)), "Paper Shelf"));
    CHECK(STR_EQ(lantern_client_app_get_version(lantern_account_device_get_app(den)), "2"));
    CHECK(lantern_account_device_get_last_used(den).size > 0);
    lantern_account_devices_free(owned);

    /* What its devices did, then nothing */
    lantern_request_create wish    = LANTERN_INIT(lantern_request_create);
    wish.platform                  = "switch";
    wish.title_id                  = GAME;
    lantern_title_request* request = NULL;
    REQUIRE_CALL(lantern_client_request_title(r->lea, &wish, &request, &error), LANTERN_OK, &error);
    lantern_title_request_free(request);
    lantern_account_activity* did = NULL;
    REQUIRE_CALL(lantern_client_account_activity(r->lea, NULL, &did, &error), LANTERN_OK, &error);
    REQUIRE(lantern_account_activity_get_items_count(did) == 1);
    const lantern_activity_item* item = lantern_account_activity_get_items_at(did, 0);
    CHECK(STR_EQ(lantern_activity_item_get_kind(item), "request"));
    CHECK(STR_EQ(lantern_activity_item_get_title_id(item), GAME));
    CHECK(STR_EQ(lantern_activity_item_get_device(item), "Den"));
    CHECK(lantern_is_activity_kind(lantern_activity_item_get_kind(item).data));
    lantern_account_activity_free(did);
    REQUIRE_CALL(lantern_client_erase_activity(r->lea, &error), LANTERN_OK, &error);
    REQUIRE_CALL(lantern_client_account_activity(r->lea, NULL, &did, &error), LANTERN_OK, &error);
    CHECK(lantern_account_activity_get_items_count(did) == 0);
    lantern_account_activity_free(did);
}

static uint64_t unread_of(rig* r, size_t* count)
{
    lantern_error error     = LANTERN_INIT(lantern_error);
    lantern_messages* page  = NULL;
    uint64_t unread         = UINT64_MAX;
    const lantern_status ok = lantern_client_messages(r->lea, NULL, &page, &error);
    CHECK_CALL(ok, LANTERN_OK, &error);
    if (ok == LANTERN_OK)
    {
        lantern_messages_get_unread(page, &unread);
        *count = lantern_messages_get_items_count(page);
    }
    lantern_messages_free(page);
    return unread;
}

static void exercise_the_messages(rig* r)
{
    lantern_error error                    = LANTERN_INIT(lantern_error);
    char client_id[LANTERN_CLIENT_ID_SIZE] = "";
    REQUIRE_CALL(lantern_client_new_client_id(r->lea, client_id, &error), LANTERN_OK, &error);
    CHECK(lantern_is_client_id(client_id));
    lantern_message_subject_input subject = LANTERN_INIT(lantern_message_subject_input);
    subject.kind                          = "title";
    subject.platform                      = "switch";
    subject.title_id                      = GAME;
    lantern_message_create draft          = LANTERN_INIT(lantern_message_create);
    draft.client_id                       = client_id;
    draft.body                            = "Hello";
    draft.language                        = "en";
    draft.subject                         = &subject;
    lantern_message* sent                 = NULL;
    REQUIRE_CALL(lantern_client_send_message(r->lea, &draft, &sent, &error), LANTERN_OK, &error);
    char first[64] = "";
    snprintf(first, sizeof(first), "%s", lantern_message_get_id(sent).data);
    CHECK(STR_EQ(lantern_message_get_from(sent), "account"));
    CHECK(STR_EQ(lantern_message_subject_get_title_id(lantern_message_get_subject(sent)), GAME));
    lantern_message_free(sent);
    /* L-5.9-8: the same client_id again is the same message; with another text, a conflict */
    REQUIRE_CALL(lantern_client_send_message(r->lea, &draft, &sent, &error), LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_message_get_id(sent), first));
    lantern_message_free(sent);
    draft.body = "Else";
    CHECK_STATUS(lantern_client_send_message(r->lea, &draft, &sent, &error), LANTERN_ERROR_PROTOCOL);
    CHECK(sent == NULL && error.code == LANTERN_CODE_CONFLICT);

    char answer_id[LANTERN_CLIENT_ID_SIZE] = "";
    REQUIRE_CALL(lantern_client_new_client_id(r->ada, answer_id, &error), LANTERN_OK, &error);
    CHECK(strcmp(answer_id, client_id) != 0);
    lantern_admin_message_create answer = LANTERN_INIT(lantern_admin_message_create);
    answer.client_id                    = answer_id;
    answer.body                         = "Hi";
    answer.user                         = "lea";
    answer.reply_to                     = first;
    answer.author                       = "Ada";
    answer.level                        = "important";
    REQUIRE_CALL(lantern_client_send_admin_message(r->ada, &answer, &sent, &error), LANTERN_OK, &error);
    char second[64] = "";
    snprintf(second, sizeof(second), "%s", lantern_message_get_id(sent).data);
    CHECK(STR_EQ(lantern_message_get_author(sent), "Ada"));
    CHECK(STR_EQ(lantern_message_get_level(sent), "important"));
    CHECK(STR_EQ(lantern_message_get_reply_to(sent), first));
    lantern_message_free(sent);

    size_t count = 0;
    CHECK(unread_of(r, &count) == 1 && count == 2);
    REQUIRE_CALL(lantern_client_mark_messages_read(r->lea, second, &error), LANTERN_OK, &error);
    CHECK(unread_of(r, &count) == 0 && count == 2);
    /* L-5.9-15: gone from the account's view, not from the administrators' */
    REQUIRE_CALL(lantern_client_remove_message(r->lea, first, &error), LANTERN_OK, &error);
    CHECK(unread_of(r, &count) == 0 && count == 1);
    lantern_admin_messages* all = NULL;
    REQUIRE_CALL(lantern_client_admin_messages(r->ada, "lea", NULL, &all, &error), LANTERN_OK, &error);
    CHECK(lantern_admin_messages_get_items_count(all) == 2);
    lantern_admin_messages_free(all);
    REQUIRE_CALL(lantern_client_admin_messages(r->ada, NULL, NULL, &all, &error), LANTERN_OK, &error);
    CHECK(lantern_admin_messages_get_items_count(all) == 2);
    lantern_admin_messages_free(all);

    /* The app's own pages write and read the same conversation */
    lantern_server_message page_message = LANTERN_INIT(lantern_server_message);
    page_message.body                   = "Here it is";
    page_message.user                   = "lea";
    page_message.by                     = "ada";
    page_message.author                 = "Ada";
    page_message.subject_kind           = "title";
    page_message.subject_platform       = "switch";
    page_message.subject_ident          = GAME;
    lantern_kept_messages* kept         = NULL;
    lantern_message_info info           = LANTERN_INIT(lantern_message_info);
    REQUIRE_CALL(lantern_server_write_message(r->server, &page_message, &r->allocator, &kept, &error),
        LANTERN_OK, &error);
    REQUIRE(lantern_kept_messages_count(kept) == 1 && lantern_kept_messages_at(kept, 0, &info));
    CHECK(info.from_server && strcmp(info.user, "lea") == 0 && strcmp(info.by, "ada") == 0);
    CHECK(strcmp(info.subject_ident, GAME) == 0 && lantern_is_client_id(info.client_id));
    CHECK(info.created == NOW && info.seq > 0);
    CHECK(!lantern_kept_messages_at(kept, 1, &info));
    lantern_kept_messages_free(kept);
    CHECK(unread_of(r, &count) == 1 && count == 2);
    REQUIRE_CALL(lantern_server_messages(r->server, "lea", &r->allocator, &kept, &error), LANTERN_OK, &error);
    CHECK(lantern_kept_messages_count(kept) == 3);
    CHECK(lantern_kept_messages_at(kept, 0, &info) && strcmp(info.id, first) == 0);
    /* An older app's struct is filled as far as it goes */
    lantern_message_info older = LANTERN_INIT(lantern_message_info);
    older.struct_size          = offsetof(lantern_message_info, body);
    older.body                 = "untouched";
    CHECK(lantern_kept_messages_at(kept, 0, &older) && strcmp(older.body, "untouched") == 0);
    CHECK(strcmp(older.id, first) == 0);
    lantern_kept_messages_free(kept);
}

static void with_the_stores(store_kind kind)
{
    rig r;
    if (rig_open(&r, kind))
    {
        exercise_the_account(&r);
        exercise_the_messages(&r);
    }
    rig_close(&r);
    const int stores = kind == STORE_CALLBACKS ? 2 : kind == STORE_DURABLE ? 1 : 0;
    CHECK(r.app.released == stores);
}

static void stores_of_callbacks(void)
{
    with_the_stores(STORE_CALLBACKS);
}

static void stores_in_memory(void)
{
    with_the_stores(STORE_MEMORY);
}

static void stores_over_blobs(void)
{
    with_the_stores(STORE_DURABLE);
}

/* An announcement reaches the accounts there are (L-5.9-17), and goes with nobody's conversation */
static void an_announcement(void)
{
    rig r;
    if (rig_open(&r, STORE_MEMORY))
    {
        lantern_error error             = LANTERN_INIT(lantern_error);
        lantern_server_message everyone = LANTERN_INIT(lantern_server_message);
        everyone.body                   = "Closed on Sunday";
        everyone.everyone               = true;
        everyone.has_expires            = true;
        everyone.expires                = NOW + 3600;
        CHECK_CALL(lantern_server_write_message(r.server, &everyone, NULL, NULL, &error), LANTERN_OK, &error);
        lantern_messages* page = NULL;
        CHECK_CALL(lantern_client_messages(r.lea, NULL, &page, &error), LANTERN_OK, &error);
        if (lantern_messages_get_items_count(page) == 1)
        {
            const lantern_message* message = lantern_messages_get_items_at(page, 0);
            bool announcement              = false;
            CHECK(lantern_message_get_announcement(message, &announcement) && announcement);
            CHECK(lantern_message_get_expires(message).size > 0);
        }
        else
            CHECK(false);
        lantern_messages_free(page);
        lantern_kept_messages* kept = NULL;
        CHECK_CALL(lantern_server_messages(r.server, "lea", NULL, &kept, &error), LANTERN_OK, &error);
        CHECK(lantern_kept_messages_count(kept) == 0);
        lantern_kept_messages_free(kept);
        CHECK_CALL(lantern_server_messages(r.server, NULL, NULL, &kept, &error), LANTERN_OK, &error);
        lantern_message_info info = LANTERN_INIT(lantern_message_info);
        CHECK(lantern_kept_messages_at(kept, 0, &info) && info.user[0] == '\0' && info.has_expires);
        lantern_kept_messages_free(kept);

        /* What POST /admin/messages refuses */
        everyone.user = "lea";
        CHECK_STATUS(
            lantern_server_write_message(r.server, &everyone, NULL, NULL, &error), LANTERN_ERROR_USAGE);
        everyone.user = NULL;
        everyone.body = " ";
        CHECK_STATUS(
            lantern_server_write_message(r.server, &everyone, NULL, NULL, &error), LANTERN_ERROR_USAGE);
        everyone.body     = "a";
        everyone.everyone = false;
        CHECK_STATUS(
            lantern_server_write_message(r.server, &everyone, NULL, NULL, &error), LANTERN_ERROR_USAGE);
    }
    rig_close(&r);
}

/* Kept across a restart, and never written over when a later version wrote them */
static void the_blobs_come_back(void)
{
    rig r;
    if (rig_open(&r, STORE_DURABLE))
    {
        lantern_error error            = LANTERN_INIT(lantern_error);
        lantern_server_message message = LANTERN_INIT(lantern_server_message);
        message.body                   = "Kept";
        message.user                   = "lea";
        CHECK(lantern_message_store_state(r.messages) == LANTERN_DURABLE_NOTHING);
        CHECK_CALL(lantern_server_write_message(r.server, &message, NULL, NULL, &error), LANTERN_OK, &error);
        CHECK(r.app.writes > 0);
        const kept_blob* blob = &r.app.blobs[0];
        CHECK(strcmp(blob->name, "messages") == 0);

        lantern_message_store* again = NULL;
        CHECK_CALL(lantern_message_store_create_durable(r.blobs, "messages", &r.allocator, &again, &error),
            LANTERN_OK, &error);
        CHECK(lantern_message_store_state(again) == LANTERN_DURABLE_LOADED);
        lantern_message_store_free(again);

        /* A later format is left as it is */
        static const char later[] = "{\"schema\":99,\"messages\":[]}";
        CHECK(
            blob_write(&r.app, str_of("messages"), (const uint8_t*)later, strlen(later), NULL) == LANTERN_OK);
        CHECK_CALL(lantern_message_store_create_durable(r.blobs, NULL, &r.allocator, &again, &error),
            LANTERN_OK, &error);
        CHECK(lantern_message_store_state(again) == LANTERN_DURABLE_NEWER);
        lantern_message_store_free(again);
        CHECK(blob->size == strlen(later) && memcmp(blob->bytes, later, blob->size) == 0);

        lantern_activity_store* did = NULL;
        /* One that is not the library's, a name no blob has, a store that cannot be read */
        CHECK(blob_write(&r.app, str_of("messages"), (const uint8_t*)"no", 2, NULL) == LANTERN_OK);
        CHECK_STATUS(lantern_message_store_create_durable(r.blobs, NULL, &r.allocator, &again, &error),
            LANTERN_ERROR_STORAGE);
        CHECK_STATUS(lantern_activity_store_create_durable(NULL, NULL, &r.allocator, &did, &error),
            LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_message_store_create_durable(r.blobs, "../m", &r.allocator, &again, &error),
            LANTERN_ERROR_USAGE);
        r.app.failing = LANTERN_ERROR_STORAGE;
        CHECK_STATUS(lantern_activity_store_create_durable(r.blobs, NULL, &r.allocator, &did, &error),
            LANTERN_ERROR_STORAGE);
        CHECK(did == NULL && again == NULL);
        r.app.failing = LANTERN_OK;
    }
    rig_close(&r);
}

static void a_failing_store_is_a_500(void)
{
    rig r;
    if (rig_open(&r, STORE_CALLBACKS))
    {
        lantern_error error    = LANTERN_INIT(lantern_error);
        lantern_messages* page = NULL;
        r.app.failing          = LANTERN_ERROR_STORAGE;
        CHECK_STATUS(lantern_client_messages(r.lea, NULL, &page, &error), LANTERN_ERROR_PROTOCOL);
        CHECK(page == NULL && error.http_status == 500);
        CHECK_STATUS(lantern_client_erase_activity(r.lea, &error), LANTERN_ERROR_PROTOCOL);
        CHECK(error.http_status == 500);
        /* An item that could not be kept fails nothing */
        lantern_request_create wish    = LANTERN_INIT(lantern_request_create);
        wish.platform                  = "switch";
        wish.title_id                  = GAME;
        lantern_title_request* request = NULL;
        CHECK_CALL(lantern_client_request_title(r.lea, &wish, &request, &error), LANTERN_OK, &error);
        lantern_title_request_free(request);
        lantern_kept_messages* kept = NULL;
        CHECK_STATUS(lantern_server_messages(r.server, NULL, NULL, &kept, &error), LANTERN_ERROR_STORAGE);
        CHECK(kept == NULL && strstr(error.detail, "the database is down") != NULL);
        r.app.failing = LANTERN_OK;
    }
    rig_close(&r);
}

static void what_a_client_refuses(void)
{
    rig r;
    if (rig_open(&r, STORE_MEMORY))
    {
        lantern_error error          = LANTERN_INIT(lantern_error);
        lantern_message* sent        = NULL;
        lantern_message_create draft = LANTERN_INIT(lantern_message_create);
        draft.client_id              = "0123456789abcdef";
        draft.body                   = " ";
        CHECK_STATUS(lantern_client_send_message(r.lea, &draft, &sent, &error), LANTERN_ERROR_USAGE);
        draft.body = "a\tb";
        CHECK_STATUS(lantern_client_send_message(r.lea, &draft, &sent, &error), LANTERN_ERROR_USAGE);
        draft.body      = "a";
        draft.client_id = "short";
        CHECK_STATUS(lantern_client_send_message(r.lea, &draft, &sent, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_send_message(r.lea, NULL, &sent, &error), LANTERN_ERROR_USAGE);
        lantern_admin_message_create said = LANTERN_INIT(lantern_admin_message_create);
        said.client_id                    = "0123456789abcdef";
        said.body                         = "a";
        CHECK_STATUS(lantern_client_send_admin_message(r.ada, &said, &sent, &error), LANTERN_ERROR_USAGE);
        said.user     = "lea";
        said.everyone = true;
        CHECK_STATUS(lantern_client_send_admin_message(r.ada, &said, &sent, &error), LANTERN_ERROR_USAGE);
        lantern_account_device_update change = LANTERN_INIT(lantern_account_device_update);
        lantern_account_device* device       = NULL;
        CHECK_STATUS(
            lantern_client_update_current_device(r.lea, &change, &device, &error), LANTERN_ERROR_USAGE);
        change.device = "a\nb";
        CHECK_STATUS(
            lantern_client_update_current_device(r.lea, &change, &device, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_mark_messages_read(r.lea, "", &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_mark_messages_read(r.lea, NULL, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_remove_message(r.lea, NULL, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_new_client_id(r.lea, NULL, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_messages(NULL, NULL, NULL, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_account(r.lea, NULL, &error), LANTERN_ERROR_USAGE);
        CHECK(sent == NULL && device == NULL);
        /* lea administers nothing */
        lantern_admin_messages* all = NULL;
        CHECK_STATUS(
            lantern_client_admin_messages(r.lea, NULL, NULL, &all, &error), LANTERN_ERROR_UNSUPPORTED);
        CHECK(all == NULL);
        lantern_kept_messages* kept = NULL;
        CHECK_CALL(lantern_server_messages(r.server, NULL, NULL, &kept, &error), LANTERN_OK, &error);
        CHECK(lantern_kept_messages_count(kept) == 0);
        lantern_kept_messages_free(kept);
    }
    rig_close(&r);
    CHECK(!lantern_is_activity_kind("played") && !lantern_is_activity_kind(NULL));
    CHECK(!lantern_is_client_id(NULL) && !lantern_is_message_text(NULL));
    CHECK(lantern_is_message_text("a\nb") && !lantern_is_message_text(" \n"));
}

/* L-5.8-8, L-5.8-9: the token goes whatever the answer, and only the server says the access is gone */
static void signing_out(void)
{
    rig r;
    if (rig_open(&r, STORE_MEMORY))
    {
        lantern_error error = LANTERN_INIT(lantern_error);
        bool revoked        = false;
        CHECK_CALL(lantern_client_sign_out(r.lea, NULL, &revoked, &error), LANTERN_OK, &error);
        CHECK(revoked && !lantern_client_has_token(r.lea));
        CHECK_CALL(lantern_client_set_bearer_token(r.lea, LEA, &error), LANTERN_OK, &error);
        lantern_account_details* me = NULL;
        CHECK_STATUS(lantern_client_account(r.lea, &me, &error), LANTERN_ERROR_PROTOCOL);
        CHECK(me == NULL && error.http_status == 401);

        r.cut = 10;
        CHECK_CALL(lantern_client_sign_out(r.ada, NULL, &revoked, &error), LANTERN_OK, &error);
        CHECK(!revoked && !lantern_client_has_token(r.ada));
        CHECK_STATUS(lantern_client_sign_out(NULL, NULL, &revoked, &error), LANTERN_ERROR_USAGE);
    }
    rig_close(&r);
}

/* A device revoked from the app's own pages: its next request is a 401 */
static void a_device_is_revoked(void)
{
    rig r;
    if (rig_open(&r, STORE_MEMORY))
    {
        lantern_error error         = LANTERN_INIT(lantern_error);
        lantern_account_details* me = NULL;
        CHECK_CALL(lantern_client_account(r.lea, &me, &error), LANTERN_OK, &error);
        char id[64] = "";
        snprintf(id, sizeof(id), "%s",
            me != NULL ? lantern_account_device_get_id(lantern_account_details_get_device(me)).data : "");
        lantern_account_details_free(me);
        me = NULL;
        CHECK_CALL(lantern_server_revoke_device(r.server, id, &error), LANTERN_OK, &error);
        CHECK_STATUS(lantern_server_revoke_device(r.server, id, &error), LANTERN_ABSENT);
        CHECK_STATUS(lantern_server_revoke_device(r.server, NULL, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_account(r.lea, &me, &error), LANTERN_ERROR_PROTOCOL);
        CHECK(me == NULL && error.http_status == 401);
    }
    rig_close(&r);
}

static void what_a_server_says_of_itself(void)
{
    rig r;
    if (rig_open(&r, STORE_NONE))
    {
        lantern_error error            = LANTERN_INIT(lantern_error);
        const lantern_handshake* shake = lantern_client_server(r.lea);
        const lantern_about* about     = lantern_handshake_get_about(shake);
        CHECK(STR_EQ(lantern_handshake_get_motd(shake), "Bonjour."));
        CHECK(STR_EQ(lantern_about_get_provider(about), "Mira"));
        CHECK(STR_EQ(lantern_about_get_text(about), about_texts[1].text));
        CHECK(STR_EQ(lantern_about_get_account_url(about), "https://shelf.example.org/account"));
        /* Without the token (L-4.2-15) */
        lantern_string* icon = NULL;
        CHECK_CALL(lantern_client_server_icon(r.lea, &icon, &error), LANTERN_OK, &error);
        CHECK(!r.last_authorized);
        const lantern_str bytes = lantern_string_view(icon);
        CHECK(bytes.size == r.icon_size && memcmp(bytes.data, r.icon, bytes.size) == 0);
        lantern_string_free(icon);
        /* Without stores, neither is offered */
        CHECK(lantern_client_offers(r.lea, LANTERN_FAMILY_MESSAGES) == 0);
        CHECK(lantern_client_offers(r.lea, LANTERN_FAMILY_ACCOUNT) == 1);
        lantern_kept_messages* kept = NULL;
        CHECK_STATUS(lantern_server_messages(r.server, NULL, NULL, &kept, &error), LANTERN_ERROR_USAGE);
    }
    rig_close(&r);
}

/* What no client would read is refused when the server is made */
static void what_a_server_may_not_say(void)
{
    rig r;
    if (rig_open(&r, STORE_MEMORY))
    {
        lantern_error error            = LANTERN_INIT(lantern_error);
        lantern_server* made           = NULL;
        lantern_server_about about     = LANTERN_INIT(lantern_server_about);
        lantern_server_options options = LANTERN_INIT(lantern_server_options);
        options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
        options.name                   = "Frostline shelf";
        options.base                   = BASE;
        options.about                  = &about;
        about.website                  = "http://shelf.example.org/";
        CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, NULL, &made, &error),
            LANTERN_ERROR_USAGE);
        about.website   = NULL;
        about.icon      = (const uint8_t*)"GIF89a";
        about.icon_size = 6;
        CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, NULL, &made, &error),
            LANTERN_ERROR_USAGE);
        options.about    = NULL;
        options.messages = r.messages; /* without accounts */
        CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, NULL, &made, &error),
            LANTERN_ERROR_USAGE);
        CHECK(made == NULL);
        /* An app built before these options existed: what lies after its struct is not read */
        options.messages    = (lantern_message_store*)&r;
        options.about       = (const lantern_server_about*)&r;
        options.struct_size = offsetof(lantern_server_options, about);
        CHECK_CALL(lantern_server_create(&options, r.library, r.random, r.clock, NULL, &made, &error),
            LANTERN_OK, &error);
        lantern_server_free(made);
    }
    rig_close(&r);
}

static void the_event_says_no_text(void)
{
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_message_event* event = NULL;
    static const char full[]
        = "{\"schema\":1,\"id\":\"m_1\",\"from\":\"account\",\"unread\":3,\"user\":\"lea\"}";
    REQUIRE_CALL(lantern_read_message_event(full, strlen(full), NULL, &event, &error), LANTERN_OK, &error);
    uint64_t unread = 0;
    CHECK(STR_EQ(lantern_message_event_get_id(event), "m_1"));
    CHECK(STR_EQ(lantern_message_event_get_from(event), "account"));
    CHECK(STR_EQ(lantern_message_event_get_user(event), "lea"));
    CHECK(lantern_message_event_get_unread(event, &unread) && unread == 3);
    lantern_message_event_free(event);
    static const char moved[] = "{\"schema\":1,\"unread\":0}";
    REQUIRE_CALL(lantern_read_message_event(moved, strlen(moved), NULL, &event, &error), LANTERN_OK, &error);
    CHECK(lantern_message_event_get_id(event).size == 0);
    CHECK(lantern_message_event_get_unread(event, &unread) && unread == 0);
    lantern_message_event_free(event);
    static const char later[] = "{\"schema\":2}";
    CHECK_STATUS(lantern_read_message_event(later, strlen(later), NULL, &event, &error), LANTERN_ABSENT);
    CHECK(event == NULL);
    lantern_message_event_free(NULL);
    static const char asked[] = "{\"schema\":1,\"id\":\"r_1\",\"platform\":\"switch\",\"title_id\":\"" GAME
                                "\",\"status\":\"open\",\"user\":\"lea\"}";
    lantern_request_event* request = NULL;
    REQUIRE_CALL(
        lantern_read_request_event(asked, strlen(asked), NULL, &request, &error), LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_request_event_get_user(request), "lea"));
    lantern_request_event_free(request);
}

/* The server's answer to one request, as its HTTP server gets it */
static lantern_server_response* asked_of(
    rig* r, const char* method, const char* target, const char* bearer, const char* body, bool resumed)
{
    lantern_error error          = LANTERN_INIT(lantern_error);
    const lantern_header with[]  = { { str_of("Host"), str_of("shelf.example.org") },
         { str_of("Authorization"), str_of(bearer) }, { str_of("Content-Type"), str_of("application/json") } };
    lantern_server_request asked = LANTERN_INIT(lantern_server_request);
    asked.method                 = str_of(method);
    asked.target                 = str_of(target);
    asked.headers                = with;
    asked.header_count           = 3;
    asked.body                   = (const uint8_t*)body;
    asked.body_size              = strlen(body);
    asked.scheme                 = str_of("https");
    asked.remote                 = str_of("192.0.2.1");
    asked.resumed                = resumed;
    lantern_server_response* got = NULL;
    CHECK_CALL(lantern_server_handle(r->server, &asked, &got, &error), LANTERN_OK, &error);
    return got;
}

static bool says(const lantern_server_response* response, const char* part)
{
    const lantern_str body = lantern_server_response_body(response);
    const size_t size      = strlen(part);
    for (size_t i = 0; i + size <= body.size; ++i)
        if (memcmp(body.data + i, part, size) == 0)
            return true;
    return false;
}

static void one_answer(
    rig* r, const char* method, const char* target, const char* bearer, const char* body, uint16_t status)
{
    lantern_server_response* got = asked_of(r, method, target, bearer, body, false);
    CHECK(lantern_server_response_status(got) == status);
    lantern_server_response_free(got);
}

/* L-5.7-7: what the events said of a deleted account is gone, and what it left waiting is answered */
static void a_deleted_account_leaves_no_event(void)
{
    rig r;
    if (rig_open(&r, STORE_MEMORY))
    {
        lantern_error error            = LANTERN_INIT(lantern_error);
        lantern_server* const own      = r.server;
        lantern_server_options options = LANTERN_INIT(lantern_server_options);
        options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
        options.name                   = "Frostline shelf";
        options.base                   = BASE;
        options.events                 = true;
        options.accounts               = r.accounts;
        options.messages               = r.messages;
        r.server                       = NULL;
        CHECK_CALL(
            lantern_server_create(&options, r.library, r.random, r.clock, &r.allocator, &r.server, &error),
            LANTERN_OK, &error);

        /* Where the events stand: the id a stream begins with */
        char target[320]             = "";
        lantern_server_response* got = asked_of(&r, "GET", BASE "/v1/events", LEA_BEARER, "", false);
        lantern_str said             = { NULL, 0 };
        CHECK(lantern_server_response_step(got, 0, &said, NULL));
        for (size_t i = 0; i + 4 < said.size; ++i)
            if (memcmp(said.data + i, "id: ", 4) == 0)
            {
                const char* from = said.data + i + 4;
                const char* end  = memchr(from, '\n', said.size - i - 4);
                if (end != NULL)
                    snprintf(target, sizeof(target), BASE "/v1/changes?wait=0&since=%.*s", (int)(end - from),
                        from);
                break;
            }
        lantern_server_response_free(got);
        CHECK(target[0] != 0);

        one_answer(&r, "POST", BASE "/v1/messages", LEA_BEARER,
            "{\"schema\":1,\"client_id\":\"client-id-0123456789\",\"body\":\"Hello\"}", 201);
        got = asked_of(&r, "GET", target, ADA_BEARER, "", false);
        CHECK(says(got, "\"user\":\"lea\""));
        lantern_server_response_free(got);

        const uint64_t mark = lantern_server_event_mark(r.server);
        one_answer(&r, "DELETE", BASE "/v1/admin/users/lea?confirm=lea", ADA_BEARER, "", 204);
        CHECK(lantern_server_event_mark(r.server) != mark);
        got = asked_of(&r, "GET", target, LEA_BEARER, "", true);
        CHECK(lantern_server_response_status(got) == 401);
        lantern_server_response_free(got);

        static const char* const scopes[] = { "library", "messages" };
        lantern_account_info lea          = LANTERN_INIT(lantern_account_info);
        lea.name                          = "lea";
        lea.scopes                        = scopes;
        lea.scope_count                   = 2;
        CHECK_CALL(lantern_account_store_add_account(r.accounts, &lea, &error), LANTERN_OK, &error);
        CHECK_CALL(lantern_account_store_add_token(r.accounts, str_of(LEA), str_of("lea"), str_of("Phone"),
                       scopes, 2, NULL, NOW - 60, NULL, &error),
            LANTERN_OK, &error);
        const char* const bearers[] = { LEA_BEARER, ADA_BEARER };
        for (size_t i = 0; i < 2; ++i)
        {
            got = asked_of(&r, "GET", target, bearers[i], "", false);
            CHECK(lantern_server_response_status(got) == 200);
            CHECK(says(got, "\"events\":[]"));
            lantern_server_response_free(got);
        }

        /* Frozen */
        const uint64_t before = lantern_server_event_mark(r.server);
        one_answer(
            &r, "PATCH", BASE "/v1/admin/users/lea", ADA_BEARER, "{\"schema\":1,\"state\":\"frozen\"}", 200);
        CHECK(lantern_server_event_mark(r.server) != before);
        got = asked_of(&r, "GET", target, LEA_BEARER, "", true);
        CHECK(lantern_server_response_status(got) == 403);
        CHECK(says(got, "account_frozen"));
        lantern_server_response_free(got);
        lantern_server_free(r.server);
        r.server = own;
    }
    rig_close(&r);
}

static void what_a_misuse_says(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    app_state state;
    memset(&state, 0, sizeof(state));
    lantern_activity_callbacks activity = activity_callbacks(&state);
    lantern_message_callbacks messages  = message_callbacks(&state);
    lantern_blob_callbacks blobs        = blob_callbacks(&state);
    activity.forget                     = NULL;
    messages.trim                       = NULL;
    blobs.write                         = NULL;
    lantern_activity_store* did         = NULL;
    lantern_message_store* said         = NULL;
    lantern_blob_store* kept            = NULL;
    CHECK_STATUS(lantern_activity_store_create(&activity, NULL, &did, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_store_create(&messages, NULL, &said, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_blob_store_create(&blobs, NULL, &kept, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_activity_store_create_memory(NULL, NULL, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_store_create(NULL, NULL, &said, &error), LANTERN_ERROR_USAGE);
    CHECK(did == NULL && said == NULL && kept == NULL && state.released == 0);
    CHECK_STATUS(lantern_activity_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_blob_sink_set(NULL, NULL, 0), LANTERN_ERROR_USAGE);
    CHECK(lantern_message_store_state(NULL) == LANTERN_DURABLE_NOTHING);
    CHECK(lantern_activity_store_state(NULL) == LANTERN_DURABLE_NOTHING);
    CHECK(lantern_kept_messages_count(NULL) == 0);
    lantern_activity_store_free(NULL);
    lantern_message_store_free(NULL);
    lantern_blob_store_free(NULL);
    lantern_kept_messages_free(NULL);
}

/* The app's own account store renames a device and notes when it came, or does not */
typedef struct device_state
{
    char name[64];
    char app[64];
    int64_t used;
} device_state;

static lantern_status put_device(const device_state* state, lantern_device_sink* sink)
{
    static const char* const scopes[] = { "library", "account" };
    lantern_client_app_input app      = LANTERN_INIT(lantern_client_app_input);
    app.name                          = state->app;
    app.version                       = "2";
    lantern_device_info device        = LANTERN_INIT(lantern_device_info);
    device.id                         = "d_0123456789abcdef";
    device.user                       = "lea";
    device.name                       = state->name;
    device.scopes                     = scopes;
    device.scope_count                = 2;
    device.created                    = NOW - 60;
    device.app                        = state->app[0] != '\0' ? &app : NULL;
    device.has_last_used              = state->used != 0;
    device.last_used                  = state->used;
    return lantern_device_sink_add(sink, &device);
}

static lantern_status cb_account(
    void* user, lantern_str name, lantern_account_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    static const char* const scopes[] = { "library", "account" };
    lantern_account_info lea          = LANTERN_INIT(lantern_account_info);
    lea.name                          = "lea";
    lea.scopes                        = scopes;
    lea.scope_count                   = 2;
    return same("lea", name) ? lantern_account_sink_add(sink, &lea) : LANTERN_OK;
}

static lantern_status cb_device_of(
    void* user, const uint8_t token_sha256[32], int64_t now, lantern_device_sink* sink, lantern_error* error)
{
    (void)token_sha256;
    (void)now;
    (void)error;
    return put_device(user, sink);
}

static lantern_status cb_add_device(
    void* user, const lantern_device_info* device, const uint8_t token_sha256[32], lantern_error* error)
{
    (void)user;
    (void)device;
    (void)token_sha256;
    (void)error;
    return LANTERN_OK;
}

static lantern_status cb_devices(
    void* user, lantern_str account, int64_t now, lantern_device_sink* sink, lantern_error* error)
{
    (void)account;
    (void)now;
    (void)error;
    return put_device(user, sink);
}

static lantern_status cb_by_id(void* user, lantern_str id, bool* found, lantern_error* error)
{
    (void)user;
    (void)id;
    (void)error;
    *found = false;
    return LANTERN_OK;
}

static lantern_status cb_add_pairing(void* user, const lantern_pairing_info* pairing, int64_t now,
    lantern_pairing_added* result, lantern_error* error)
{
    device_state* state = user;
    (void)now;
    (void)result;
    (void)error;
    COPY(state->app, pairing->app != NULL ? pairing->app->name : "");
    return LANTERN_OK;
}

static lantern_status cb_pairing(
    void* user, lantern_str key, int64_t now, lantern_pairing_sink* sink, lantern_error* error)
{
    (void)user;
    (void)key;
    (void)now;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static lantern_status cb_approve(void* user, lantern_str poll, lantern_str account,
    const char* const* granted, size_t granted_count, lantern_str token, bool has_token_lifetime,
    int64_t token_lifetime, int64_t now, bool* done, lantern_error* error)
{
    (void)user;
    (void)poll;
    (void)account;
    (void)granted;
    (void)granted_count;
    (void)token;
    (void)has_token_lifetime;
    (void)token_lifetime;
    (void)now;
    (void)error;
    *done = false;
    return LANTERN_OK;
}

static lantern_status cb_refuse(void* user, lantern_str poll, int64_t now, bool* done, lantern_error* error)
{
    (void)user;
    (void)poll;
    (void)now;
    (void)error;
    *done = false;
    return LANTERN_OK;
}

static lantern_status cb_poll(
    void* user, lantern_str poll, int64_t now, lantern_pairing_poll_sink* sink, lantern_error* error)
{
    (void)user;
    (void)poll;
    (void)now;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static lantern_status cb_forget_user(void* user, lantern_str account, lantern_error* error)
{
    (void)user;
    (void)account;
    (void)error;
    return LANTERN_OK;
}

static lantern_status cb_update_device(void* user, lantern_str id, const char* name,
    const lantern_client_app_input* app, lantern_device_sink* sink, lantern_error* error)
{
    device_state* state = user;
    (void)error;
    if (!same("d_0123456789abcdef", id))
        return LANTERN_OK;
    if (name != NULL)
        COPY(state->name, name);
    if (app != NULL)
        COPY(state->app, app->name);
    return put_device(state, sink);
}

static lantern_status cb_used(void* user, lantern_str id, int64_t when, lantern_error* error)
{
    (void)id;
    (void)error;
    ((device_state*)user)->used = when;
    return LANTERN_OK;
}

static void the_app_s_store_keeps_a_device(void)
{
    for (int with = 0; with < 2; ++with)
    {
        rig r;
        device_state state;
        memset(&state, 0, sizeof(state));
        COPY(state.name, "Phone");
        lantern_error error                 = LANTERN_INIT(lantern_error);
        lantern_account_store* accounts     = NULL;
        lantern_server* server              = NULL;
        lantern_account_callbacks callbacks = LANTERN_INIT(lantern_account_callbacks);
        callbacks.user                      = &state;
        callbacks.account                   = cb_account;
        callbacks.device_of                 = cb_device_of;
        callbacks.add_device                = cb_add_device;
        callbacks.devices                   = cb_devices;
        callbacks.revoke_device             = cb_by_id;
        callbacks.add_pairing               = cb_add_pairing;
        callbacks.pairing                   = cb_pairing;
        callbacks.pairing_by_code           = cb_pairing;
        callbacks.approve_pairing           = cb_approve;
        callbacks.refuse_pairing            = cb_refuse;
        callbacks.poll_pairing              = cb_poll;
        callbacks.forget_user               = cb_forget_user;
        callbacks.update_device             = cb_update_device;
        callbacks.used                      = cb_used;
        /* An app built before they existed has a struct that ends before them */
        if (with == 0)
            callbacks.struct_size = offsetof(lantern_account_callbacks, update_device);
        lantern_server_options options = LANTERN_INIT(lantern_server_options);
        options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
        options.name                   = "Frostline shelf";
        options.base                   = BASE;
        if (rig_open(&r, STORE_NONE)
            && CHECK_CALL(lantern_account_store_create(&callbacks, &r.allocator, &accounts, &error),
                LANTERN_OK, &error))
        {
            options.accounts = accounts;
            CHECK_CALL(
                lantern_server_create(&options, r.library, r.random, r.clock, &r.allocator, &server, &error),
                LANTERN_OK, &error);
            lantern_server* const own            = r.server;
            r.server                             = server;
            lantern_client_app_input app         = LANTERN_INIT(lantern_client_app_input);
            app.name                             = "Paper Shelf";
            app.version                          = "2";
            lantern_account_device_update change = LANTERN_INIT(lantern_account_device_update);
            change.device                        = "Den";
            change.app                           = &app;
            lantern_account_device* device       = NULL;
            CHECK_STATUS(lantern_client_update_current_device(r.lea, &change, &device, &error),
                with == 0 ? LANTERN_ERROR_PROTOCOL : LANTERN_OK);
            if (with == 0)
                CHECK(error.http_status == 500 && state.used == 0);
            else
            {
                CHECK(STR_EQ(lantern_account_device_get_device(device), "Den"));
                CHECK(strcmp(state.app, "Paper Shelf") == 0);
                CHECK(state.used == NOW - NOW % 60);
            }
            lantern_account_device_free(device);

            /* A pairing says its app too */
            app.name                          = "Lamp";
            lantern_pairing_options pairing   = LANTERN_INIT(lantern_pairing_options);
            static const char* const scopes[] = { "library" };
            pairing.device                    = "Tablet";
            pairing.scopes                    = scopes;
            pairing.scope_count               = 1;
            pairing.app                       = &app;
            lantern_pairing* started          = NULL;
            CHECK_CALL(lantern_client_start_pairing(r.lea, &pairing, &started, &error), LANTERN_OK, &error);
            CHECK(strcmp(state.app, "Lamp") == 0);
            lantern_pairing_free(started);
            r.server = own;
        }
        lantern_server_free(server);
        lantern_account_store_free(accounts);
        rig_close(&r);
    }
}

/* SPEC.md § 5.11: suspended, the client reads why, and its messages alone stay open */
static void a_suspended_account_keeps_its_messages(void)
{
    rig r;
    if (rig_open(&r, STORE_MEMORY))
    {
        lantern_error error          = LANTERN_INIT(lantern_error);
        lantern_suspension_input why = LANTERN_INIT(lantern_suspension_input);
        why.reason                   = "Back on Monday.";
        why.language                 = "en";
        why.has_until                = true;
        why.until                    = NOW + 3600;
        CHECK_CALL(
            lantern_account_store_suspend(r.accounts, str_of("lea"), &why, &error), LANTERN_OK, &error);
        CHECK_STATUS(
            lantern_account_store_suspend(r.accounts, str_of("nobody"), &why, &error), LANTERN_ERROR_USAGE);
        why.reason = "a\tb";
        CHECK_STATUS(
            lantern_account_store_suspend(r.accounts, str_of("lea"), &why, &error), LANTERN_ERROR_USAGE);

        lantern_handshake* shake = NULL;
        CHECK_CALL(lantern_client_handshake(r.lea, &shake, &error), LANTERN_OK, &error);
        const lantern_handshake_account* account = lantern_handshake_get_account(shake);
        CHECK(STR_EQ(lantern_handshake_account_get_state(account), "frozen"));
        const lantern_handshake_account_suspension* said = lantern_handshake_account_get_suspension(account);
        CHECK(said != NULL);
        if (said != NULL)
        {
            CHECK(STR_EQ(lantern_handshake_account_suspension_get_of(said), "account"));
            CHECK(STR_EQ(lantern_handshake_account_suspension_get_reason(said), "Back on Monday."));
            CHECK(STR_EQ(lantern_handshake_account_suspension_get_language(said), "en"));
            CHECK(lantern_handshake_account_suspension_get_until(said).size == 20);
        }
        lantern_handshake_free(shake);

        lantern_messages* page = NULL;
        CHECK_CALL(lantern_client_messages(r.lea, NULL, &page, &error), LANTERN_OK, &error);
        lantern_messages_free(page);
        char client_id[LANTERN_CLIENT_ID_SIZE];
        CHECK_CALL(lantern_client_new_client_id(r.lea, client_id, &error), LANTERN_OK, &error);
        lantern_message_create draft = LANTERN_INIT(lantern_message_create);
        draft.client_id              = client_id;
        draft.body                   = "Why?";
        lantern_message* sent        = NULL;
        CHECK_CALL(lantern_client_send_message(r.lea, &draft, &sent, &error), LANTERN_OK, &error);
        lantern_message_free(sent);
        lantern_account_details* me = NULL;
        /* The account family is at 0: the client asks nothing */
        CHECK_STATUS(lantern_client_account(r.lea, &me, &error), LANTERN_ERROR_UNSUPPORTED);
        CHECK(me == NULL);

        CHECK_CALL(lantern_account_store_unsuspend(r.accounts, str_of("lea"), &error), LANTERN_OK, &error);
        shake = NULL;
        CHECK_CALL(lantern_client_handshake(r.lea, &shake, &error), LANTERN_OK, &error);
        account = lantern_handshake_get_account(shake);
        CHECK(STR_EQ(lantern_handshake_account_get_state(account), "active"));
        CHECK(lantern_handshake_account_get_suspension(account) == NULL);
        lantern_handshake_free(shake);
    }
    rig_close(&r);
}

const test_case account_messages_tests[] = {
    { "account and messages: over the app's callbacks", stores_of_callbacks },
    { "account and messages: in memory", stores_in_memory },
    { "account and messages: over blobs", stores_over_blobs },
    { "messages: an announcement from the app's own pages", an_announcement },
    { "messages: blobs come back, and a later format is not written over", the_blobs_come_back },
    { "account and messages: a failing store is a 500", a_failing_store_is_a_500 },
    { "account and messages: what a client refuses before it sends", what_a_client_refuses },
    { "account: signing out forgets the token whatever the answer", signing_out },
    { "account: a device revoked from the app's own pages", a_device_is_revoked },
    { "account: the app's store renames a device, or cannot", the_app_s_store_keeps_a_device },
    { "about: what a server says of itself, and its icon", what_a_server_says_of_itself },
    { "about: what no client would read is refused", what_a_server_may_not_say },
    { "messages: the event says no text", the_event_says_no_text },
    { "events: a deleted account leaves none", a_deleted_account_leaves_no_event },
    { "account and messages: what a misuse says", what_a_misuse_says },
    { "account and messages: a suspended account keeps its messages",
        a_suspended_account_keeps_its_messages },
};
const size_t account_messages_test_count = sizeof(account_messages_tests) / sizeof(account_messages_tests[0]);
