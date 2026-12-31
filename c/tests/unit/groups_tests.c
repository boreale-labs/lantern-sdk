/* One account's devices together (§ 28) through the C API: the vectors, the rules, and a client against the
 * library's own server, over the app's callbacks, in memory and over the app's blobs. Every name here is made
 * up. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"
#include "vectors.h"

#define BASE "/api/lantern"
#define ORIGIN "https://shelf.example.org"
#define SELF "org.example.frostline"
#define MIRA "et_mira-0123456789abcdef0123456789abcdef"
#define COUNT(array) (sizeof(array) / sizeof((array)[0]))
#define KEPT_MAX 24

/* Base64 of `size` bytes, into `out` */
static void base64(const uint8_t* bytes, size_t size, char* out)
{
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t at                 = 0;
    for (size_t i = 0; i < size; i += 3)
    {
        const size_t left = size - i;
        const uint32_t v  = ((uint32_t)bytes[i] << 16) | (left > 1 ? (uint32_t)bytes[i + 1] << 8 : 0U)
            | (left > 2 ? bytes[i + 2] : 0U);
        out[at++] = table[(v >> 18) & 63];
        out[at++] = table[(v >> 12) & 63];
        out[at++] = left > 1 ? table[(v >> 6) & 63] : '=';
        out[at++] = left > 2 ? table[v & 63] : '=';
    }
    out[at] = '\0';
}

static lantern_group_key* key_of(const char* save_key_hex, const char* homebrew)
{
    uint8_t bytes[32]      = { 0 };
    lantern_save_key* key  = NULL;
    lantern_group_key* out = NULL;
    lantern_error error    = LANTERN_INIT(lantern_error);
    CHECK(hex_to_bytes(save_key_hex, bytes, sizeof(bytes)));
    CHECK_CALL(lantern_save_key_from_bytes(bytes, NULL, &key, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_group_key_from_save_key(key, homebrew, NULL, &out, &error), LANTERN_OK, &error);
    lantern_save_key_free(key);
    return out;
}

/* L-28-14, L-28-15 */
static void keys_as_the_vectors(void)
{
    for (size_t i = 0; i < COUNT(group_key_cases); ++i)
    {
        const group_key_case* c = &group_key_cases[i];
        lantern_group_key* key  = key_of(c->save_key, c->homebrew);
        uint8_t got[32]         = { 0 };
        uint8_t want[32]        = { 0 };
        char id[17]             = { 0 };
        CHECK(hex_to_bytes(c->group_key, want, sizeof(want)));
        lantern_group_key_bytes(key, got);
        lantern_group_key_id_text(key, id);
        CHECK(memcmp(got, want, sizeof(got)) == 0);
        CHECK(strcmp(id, c->key_id) == 0);
        CHECK(STR_EQ(lantern_group_key_homebrew(key), c->homebrew));
        /* The key and its id alone are enough */
        lantern_group_key* alone = NULL;
        lantern_error error      = LANTERN_INIT(lantern_error);
        CHECK_CALL(
            lantern_group_key_create(c->homebrew, want, c->key_id, NULL, &alone, &error), LANTERN_OK, &error);
        CHECK(STR_EQ(lantern_group_key_homebrew(alone), c->homebrew));
        lantern_group_key_free(alone);
        lantern_group_key_free(key);
    }
    lantern_group_key* out = NULL;
    lantern_error error    = LANTERN_INIT(lantern_error);
    const uint8_t zero[32] = { 0 };
    CHECK_STATUS(
        lantern_group_key_create("", zero, "0123456789abcdef", NULL, &out, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_group_key_create(SELF, zero, "0123", NULL, &out, &error), LANTERN_ERROR_USAGE);
}

/* L-28-16, L-28-18, L-28-19 */
static void sealed_as_the_vectors(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    for (size_t i = 0; i < COUNT(group_sealed_cases); ++i)
    {
        const group_sealed_case* c = &group_sealed_cases[i];
        lantern_group_key* key     = key_of(c->save_key, c->homebrew);
        uint8_t nonce[24]          = { 0 };
        CHECK(hex_to_bytes(c->nonce, nonce, sizeof(nonce)));
        lantern_string* sealed = NULL;
        CHECK_CALL(lantern_group_seal_with(key, nonce, c->device_id, c->document, c->seq,
                       (const uint8_t*)c->plaintext, strlen(c->plaintext), NULL, &sealed, &error),
            LANTERN_OK, &error);
        const lantern_str bytes = lantern_string_view(sealed);
        char* text              = malloc(bytes.size * 2 + 4);
        REQUIRE(text != NULL);
        base64((const uint8_t*)bytes.data, bytes.size, text);
        CHECK(strcmp(text, c->sealed) == 0);
        free(text);
        char id[17]  = { 0 };
        char own[17] = { 0 };
        lantern_group_key_id_text(key, own);
        CHECK_CALL(lantern_group_sealed_key_id((const uint8_t*)bytes.data, bytes.size, id, &error),
            LANTERN_OK, &error);
        CHECK(strcmp(id, own) == 0);
        lantern_string* plain = NULL;
        CHECK_CALL(lantern_group_open(key, c->device_id, c->document, c->seq, (const uint8_t*)bytes.data,
                       bytes.size, NULL, &plain, &error),
            LANTERN_OK, &error);
        CHECK(STR_EQ(lantern_string_view(plain), c->plaintext));
        lantern_string_free(plain);
        lantern_string_free(sealed);
        lantern_group_key_free(key);
    }
    for (size_t i = 0; i < COUNT(group_refused_cases); ++i)
    {
        const group_refused_case* c = &group_refused_cases[i];
        lantern_group_key* key      = key_of(c->save_key, c->homebrew);
        lantern_string* plain       = NULL;
        CHECK_STATUS(
            lantern_group_open_text(key, c->device_id, c->document, c->seq, c->sealed, NULL, &plain, &error),
            LANTERN_ERROR_INTEGRITY);
        CHECK(plain == NULL);
        lantern_group_key_free(key);
    }
}

/* L-28-20, L-28-23 */
static void plaintext(void)
{
    lantern_error error           = LANTERN_INIT(lantern_error);
    lantern_string* text          = NULL;
    lantern_group_plaintext* said = NULL;
    uint32_t every                = 0;
    CHECK_CALL(lantern_group_presence("mira", 60, NULL, &text, &error), LANTERN_OK, &error);
    lantern_str made = lantern_string_view(text);
    CHECK_CALL(
        lantern_read_group_plaintext("presence", (const uint8_t*)made.data, made.size, NULL, &said, &error),
        LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_group_plaintext_member(said), "mira"));
    CHECK(lantern_group_plaintext_every(said, &every) && every == 60);
    lantern_group_plaintext_free(said);
    lantern_string_free(text);
    CHECK_CALL(lantern_group_document("mira", "{\"schema\":1,\"theme\":\"snow\"}", NULL, &text, &error),
        LANTERN_OK, &error);
    made = lantern_string_view(text);
    CHECK_CALL(
        lantern_read_group_plaintext("state", (const uint8_t*)made.data, made.size, NULL, &said, &error),
        LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_group_plaintext_doc(said), "{\"schema\":1,\"theme\":\"snow\"}"));
    CHECK(!lantern_group_plaintext_every(said, &every));
    lantern_group_plaintext_free(said);
    lantern_string_free(text);
    static const char newer[] = "{\"schema\":2,\"member\":\"mira\",\"doc\":null}";
    CHECK_STATUS(
        lantern_read_group_plaintext("state", (const uint8_t*)newer, sizeof(newer) - 1, NULL, &said, &error),
        LANTERN_ABSENT);
    CHECK(said == NULL);
    CHECK_STATUS(lantern_group_presence("mira", 5, NULL, &text, &error), LANTERN_ERROR_USAGE);
    CHECK(lantern_is_group_name("presence"));
    CHECK(!lantern_is_group_name("Presence"));
}

/* L-28-21, L-28-22, L-28-24, L-28-26 to L-28-28, L-28-31, L-28-33, L-28-34, L-28-40 */
static void rules_as_the_vectors(void)
{
    for (size_t i = 0; i < COUNT(group_takes_cases); ++i)
        CHECK(lantern_group_takes(group_takes_cases[i].highest, group_takes_cases[i].seq)
            == group_takes_cases[i].takes);
    for (size_t i = 0; i < COUNT(group_seq_cases); ++i)
        CHECK(lantern_next_group_seq(group_seq_cases[i].last, group_seq_cases[i].now)
            == group_seq_cases[i].seq);
    for (size_t i = 0; i < COUNT(group_away_cases); ++i)
    {
        const group_away_case* c = &group_away_cases[i];
        CHECK(lantern_group_member_away(c->every, c->has_quiet ? &c->quiet : NULL) == c->away);
    }
    lantern_error error = LANTERN_INIT(lantern_error);
    for (size_t i = 0; i < COUNT(group_resend_cases); ++i)
    {
        const group_resend_case* c = &group_resend_cases[i];
        lantern_str names[4];
        size_t count = 0;
        CHECK_CALL(lantern_group_to_resend(
                       c->sent, c->sent_count, c->listed, c->listed_count, names, 4, &count, &error),
            LANTERN_OK, &error);
        CHECK(count == c->again_count);
        for (size_t n = 0; n < count && n < c->again_count; ++n)
            CHECK(STR_EQ(names[n], c->again[n]));
    }
    static const char* const answers[] = { "ok", "unreachable", "withdrawn" };
    for (size_t i = 0; i < COUNT(group_answer_cases); ++i)
    {
        const group_answer_case* c     = &group_answer_cases[i];
        const lantern_group_answer got = lantern_read_group_answer(
            c->status, c->code, c->took_part, c->has_offered ? &c->offered : NULL);
        CHECK(got >= 0 && got < 3 && strcmp(answers[got], c->is) == 0);
    }
    static const char* const does[] = { "take", "ask", "changed", "ignore" };
    for (size_t i = 0; i < COUNT(group_member_cases); ++i)
    {
        const group_member_case* c     = &group_member_cases[i];
        const lantern_group_member got = lantern_judge_group_member(
            c->confirmed, c->confirmed_count, c->devices, c->device_count, c->own, c->member, c->device_id);
        CHECK(got >= 0 && got < 4 && strcmp(does[got], c->does) == 0);
    }
    for (size_t i = 0; i < COUNT(group_minutes_cases); ++i)
    {
        const group_minutes_case* c = &group_minutes_cases[i];
        const uint64_t* told[4]     = { 0 };
        for (size_t n = 0; n < c->told_count; ++n)
            told[n] = c->has_told[n] ? &c->told[n] : NULL;
        uint64_t keeps = 0;
        const bool has
            = lantern_group_day_count(c->has_taken ? &c->taken : NULL, told, c->told_count, &keeps);
        CHECK(has == c->has_keeps);
        CHECK(!has || keeps == c->keeps);
    }
}

/* ------------------------------------------- The app's own store */

typedef struct kept_document
{
    bool used;
    char user[24];
    char homebrew[48];
    char device[72];
    char name[40];
    char sealed[512];
    uint64_t seq;
    uint64_t change;
} kept_document;

typedef struct app_state
{
    kept_document documents[KEPT_MAX];
    char seen_device[4][72];
    int64_t seen_at[4];
    uint64_t change;
    uint8_t* blob;
    size_t blob_size;
    lantern_status failing;
} app_state;

static bool same(const char* kept, lantern_str given)
{
    return strlen(kept) == given.size && (given.size == 0 || memcmp(kept, given.data, given.size) == 0);
}

static size_t kept_by(const app_state* state)
{
    size_t count = 0;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        count += state->documents[i].used ? 1 : 0;
    return count;
}

static lantern_status cb_documents(
    void* user, lantern_str account, lantern_group_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (state->failing != LANTERN_OK)
    {
        lantern_error_set(error, state->failing, "the disk is gone");
        return state->failing;
    }
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        const kept_document* d = &state->documents[i];
        if (!d->used || !same(d->user, account))
            continue;
        lantern_stored_group_document entry = LANTERN_INIT(lantern_stored_group_document);
        entry.user                          = d->user;
        entry.homebrew                      = d->homebrew;
        entry.device                        = d->device;
        entry.name                          = d->name;
        entry.sealed                        = d->sealed;
        entry.change                        = d->change;
        CHECK_STATUS(lantern_group_sink_add(sink, &entry), LANTERN_ERROR_USAGE); /* no `seq` */
        entry.seq = d->seq;
        if (lantern_group_sink_add(sink, &entry) != LANTERN_OK)
            return LANTERN_ERROR_USAGE;
    }
    return LANTERN_OK;
}

static lantern_status cb_keep(
    void* user, const lantern_stored_group_document* documents, size_t count, lantern_error* error)
{
    app_state* state = user;
    (void)error;
    for (size_t n = 0; n < count; ++n)
    {
        const lantern_stored_group_document* given = &documents[n];
        kept_document* place                       = NULL;
        for (size_t i = 0; i < KEPT_MAX; ++i)
        {
            kept_document* d = &state->documents[i];
            if (d->used && strcmp(d->user, given->user) == 0 && strcmp(d->homebrew, given->homebrew) == 0
                && strcmp(d->device, given->device) == 0 && strcmp(d->name, given->name) == 0)
                place = d;
        }
        for (size_t i = 0; place == NULL && i < KEPT_MAX; ++i)
            if (!state->documents[i].used)
                place = &state->documents[i];
        if (place == NULL)
            return LANTERN_ERROR_LIMIT;
        place->used = true;
        snprintf(place->user, sizeof(place->user), "%s", given->user);
        snprintf(place->homebrew, sizeof(place->homebrew), "%s", given->homebrew);
        snprintf(place->device, sizeof(place->device), "%s", given->device);
        snprintf(place->name, sizeof(place->name), "%s", given->name);
        snprintf(place->sealed, sizeof(place->sealed), "%s", given->sealed);
        place->seq    = given->seq;
        place->change = ++state->change;
    }
    return LANTERN_OK;
}

static lantern_status cb_change(void* user, uint64_t* change, lantern_error* error)
{
    (void)error;
    *change = ((app_state*)user)->change;
    return LANTERN_OK;
}

static lantern_status cb_saw(void* user, lantern_str device, int64_t at, lantern_error* error)
{
    app_state* state = user;
    (void)error;
    for (size_t i = 0; i < 4; ++i)
        if (state->seen_device[i][0] == '\0' || same(state->seen_device[i], device))
        {
            snprintf(
                state->seen_device[i], sizeof(state->seen_device[i]), "%.*s", (int)device.size, device.data);
            state->seen_at[i] = at;
            return LANTERN_OK;
        }
    return LANTERN_ERROR_LIMIT;
}

static lantern_status cb_seen(void* user, lantern_str device, bool* known, int64_t* at, lantern_error* error)
{
    const app_state* state = user;
    (void)error;
    for (size_t i = 0; i < 4; ++i)
        if (state->seen_device[i][0] != '\0' && same(state->seen_device[i], device))
        {
            *known = true;
            *at    = state->seen_at[i];
        }
    return LANTERN_OK;
}

static lantern_status cb_users(void* user, lantern_group_sink* sink, lantern_error* error)
{
    const app_state* state = user;
    (void)error;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        bool first = state->documents[i].used;
        for (size_t j = 0; first && j < i; ++j)
            first = !state->documents[j].used
                || strcmp(state->documents[j].user, state->documents[i].user) != 0;
        if (first && lantern_group_sink_add_user(sink, state->documents[i].user) != LANTERN_OK)
            return LANTERN_ERROR_USAGE;
    }
    return LANTERN_OK;
}

static lantern_status cb_erase(
    void* user, lantern_str account, lantern_str homebrew, lantern_str device, lantern_error* error)
{
    app_state* state = user;
    (void)error;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_document* d = &state->documents[i];
        if (!d->used || (account.size != 0 && !same(d->user, account))
            || (homebrew.size != 0 && !same(d->homebrew, homebrew))
            || (device.size != 0 && !same(d->device, device)))
            continue;
        memset(d, 0, sizeof(*d));
    }
    return LANTERN_OK;
}

static lantern_status cb_clear(void* user, lantern_error* error)
{
    app_state* state = user;
    (void)error;
    memset(state->documents, 0, sizeof(state->documents));
    return LANTERN_OK;
}

static lantern_status blob_read(
    void* user, lantern_str name, size_t max_bytes, lantern_blob_sink* sink, lantern_error* error)
{
    const app_state* state = user;
    (void)name;
    (void)max_bytes;
    (void)error;
    return state->blob == NULL ? LANTERN_OK : lantern_blob_sink_set(sink, state->blob, state->blob_size);
}

static lantern_status blob_write(
    void* user, lantern_str name, const uint8_t* bytes, size_t size, lantern_error* error)
{
    app_state* state = user;
    (void)name;
    (void)error;
    free(state->blob);
    state->blob = malloc(size + 1);
    if (state->blob == NULL)
        abort();
    memcpy(state->blob, bytes, size);
    state->blob[size] = 0;
    state->blob_size  = size;
    return LANTERN_OK;
}

/* ------------------------------------------- A server, and a client over it */

typedef enum store_kind
{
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
    lantern_save_store* saves;
    lantern_blob_store* blobs;
    lantern_group_store* store;
    lantern_server* server;
    lantern_transport* transport;
    lantern_client* client;
    lantern_device_key* device_key;
} rig;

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

/* The client's transport: each request handed to the server */
static lantern_status send_to_server(
    void* user, const lantern_request* request, lantern_response* response, lantern_error* error)
{
    const rig* r                 = user;
    lantern_server_request asked = LANTERN_INIT(lantern_server_request);
    asked.method                 = request->method_name;
    asked.target.data            = request->url.data + strlen(ORIGIN);
    asked.target.size            = request->url.size - strlen(ORIGIN);
    /* The transport's part: Host */
    lantern_header headers[24];
    size_t count = 0;
    for (; count < request->header_count && count < 23; ++count)
        headers[count] = request->headers[count];
    headers[count].name.data        = "Host";
    headers[count].name.size        = 4;
    headers[count].value.data       = "shelf.example.org";
    headers[count].value.size       = strlen("shelf.example.org");
    asked.headers                   = headers;
    asked.header_count              = count + 1;
    asked.body                      = request->body;
    asked.body_size                 = request->body_size;
    asked.scheme.data               = "https";
    asked.scheme.size               = 5;
    asked.remote.data               = "127.0.0.1";
    asked.remote.size               = 9;
    lantern_server_response* answer = NULL;
    const lantern_status status     = lantern_server_handle(r->server, &asked, &answer, error);
    if (status != LANTERN_OK)
        return status;
    (void)lantern_response_status(response, lantern_server_response_status(answer));
    for (size_t i = 0; i < lantern_server_response_header_count(answer); ++i)
    {
        const lantern_header header = lantern_server_response_header(answer, i);
        (void)lantern_response_header(
            response, header.name.data, header.name.size, header.value.data, header.value.size);
    }
    const lantern_str body = lantern_server_response_body(answer);
    if (body.size > 0)
        (void)lantern_response_body(response, (const uint8_t*)body.data, body.size);
    lantern_server_response_free(answer);
    return LANTERN_OK;
}

static bool open_store(rig* r, store_kind kind, lantern_error* error)
{
    lantern_group_callbacks callbacks = LANTERN_INIT(lantern_group_callbacks);
    callbacks.user                    = &r->app;
    callbacks.documents               = cb_documents;
    callbacks.keep                    = cb_keep;
    callbacks.change                  = cb_change;
    callbacks.saw                     = cb_saw;
    callbacks.seen                    = cb_seen;
    callbacks.users                   = cb_users;
    callbacks.erase                   = cb_erase;
    callbacks.clear                   = cb_clear;
    lantern_blob_callbacks blobs      = LANTERN_INIT(lantern_blob_callbacks);
    blobs.user                        = &r->app;
    blobs.read                        = blob_read;
    blobs.write                       = blob_write;
    switch (kind)
    {
        case STORE_CALLBACKS:
            return CHECK_CALL(
                lantern_group_store_create(&callbacks, &r->allocator, &r->store, error), LANTERN_OK, error);
        case STORE_MEMORY:
            return CHECK_CALL(
                lantern_group_store_create_memory(&r->allocator, &r->store, error), LANTERN_OK, error);
        default:
            return CHECK_CALL(
                       lantern_blob_store_create(&blobs, &r->allocator, &r->blobs, error), LANTERN_OK, error)
                && CHECK_CALL(
                    lantern_group_store_create_durable(r->blobs, NULL, &r->allocator, &r->store, error),
                    LANTERN_OK, error);
    }
}

static bool set_credentials(lantern_client* client, const lantern_device_key* key)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    return CHECK_CALL(lantern_client_set_credentials(client, MIRA, key, &error), LANTERN_OK, &error);
}

/* mira holds the scope `groups`, and a token bound to a device */
static bool rig_open(rig* r, store_kind kind)
{
    static const char* const scopes[] = { "library", "groups" };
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
    lantern_account_info account              = LANTERN_INIT(lantern_account_info);
    account.name                              = "mira";
    account.scopes                            = scopes;
    account.scope_count                       = 2;
    const lantern_str token                   = { MIRA, strlen(MIRA) };
    const lantern_str owner                   = { "mira", 4 };
    const lantern_str console                 = { "Console", 7 };
    uint8_t seed[32]                          = { 0 };
    uint8_t public_key[32]                    = { 0 };
    lantern_sha256((const uint8_t*)"Mira's fictional device key", 27, seed);
    if (!CHECK_CALL(
            lantern_random_create(&random_callbacks, &r->allocator, &r->random, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_account_store_create_memory(&r->allocator, &r->accounts, &error), LANTERN_OK, &error)
        || !CHECK_CALL(lantern_account_store_add_account(r->accounts, &account, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_device_key_from_seed(seed, &r->allocator, &r->device_key, &error), LANTERN_OK, &error))
        return false;
    lantern_device_key_public_key(r->device_key, public_key);
    if (!CHECK_CALL(lantern_account_store_add_token(
                        r->accounts, token, owner, console, scopes, 2, public_key, 1789000000, NULL, &error),
            LANTERN_OK, &error)
        || !CHECK_CALL(lantern_save_store_create_memory(&r->allocator, &r->saves, &error), LANTERN_OK, &error)
        || !open_store(r, kind, &error))
        return false;
    lantern_server_options options        = LANTERN_INIT(lantern_server_options);
    options.uid                           = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                          = "Frostline shelf";
    options.base                          = BASE;
    options.accounts                      = r->accounts;
    options.saves                         = r->saves;
    options.groups                        = r->store;
    lantern_transport_callbacks transport = LANTERN_INIT(lantern_transport_callbacks);
    transport.user                        = r;
    transport.send                        = send_to_server;
    lantern_client_config config          = LANTERN_INIT(lantern_client_config);
    config.origin                         = ORIGIN;
    config.user_agent                     = "frostline-tests/1.0";
    config.platform                       = "switch";
    config.random                         = r->random;
    config.clock                          = r->clock;
    lantern_handshake* handshake          = NULL;
    if (!CHECK_CALL(lantern_server_create(
                        &options, r->library, r->random, r->clock, &r->allocator, &r->server, &error),
            LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_transport_create(&transport, &r->allocator, &r->transport, &error), LANTERN_OK, &error))
        return false;
    config.transport = r->transport;
    if (!CHECK_CALL(lantern_client_create(&config, &r->client, &error), LANTERN_OK, &error)
        || !set_credentials(r->client, r->device_key)
        || !CHECK_CALL(lantern_client_handshake(r->client, &handshake, &error), LANTERN_OK, &error))
        return false;
    lantern_handshake_free(handshake);
    return true;
}

static void rig_close(rig* r)
{
    lantern_client_free(r->client);
    lantern_device_key_free(r->device_key);
    lantern_transport_free(r->transport);
    lantern_server_free(r->server);
    lantern_group_store_free(r->store);
    lantern_blob_store_free(r->blobs);
    lantern_save_store_free(r->saves);
    lantern_account_store_free(r->accounts);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    free(r->app.blob);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

/* L-28-1, L-28-2, L-28-5, L-28-9, L-28-12, L-28-37, L-28-38 */
static void client_and_server(store_kind kind)
{
    rig r;
    if (!rig_open(&r, kind))
    {
        rig_close(&r);
        return;
    }
    lantern_error error = LANTERN_INIT(lantern_error);
    CHECK(lantern_client_offers(r.client, LANTERN_FAMILY_GROUPS) > 0);
    CHECK(lantern_client_groups_open(r.client));
    lantern_group_key* key   = key_of(group_key_cases[0].save_key, SELF);
    lantern_string* sealed   = NULL;
    static const char said[] = "{\"schema\":1,\"member\":\"mira\",\"every\":60}";
    CHECK_CALL(lantern_group_seal(key, r.random, "d_4kP9", "presence", 7, (const uint8_t*)said,
                   sizeof(said) - 1, NULL, &sealed, &error),
        LANTERN_OK, &error);
    const lantern_str bytes                = lantern_string_view(sealed);
    lantern_sealed_group_document document = { "presence", 7, (const uint8_t*)bytes.data, bytes.size };
    lantern_group_exchange* exchange       = NULL;
    CHECK_CALL(lantern_client_group_exchange(r.client, SELF, &document, 1, NULL, &exchange, &error),
        LANTERN_OK, &error);
    CHECK(lantern_group_exchange_get_devices_count(exchange) == 1);
    const lantern_group_exchange_device* device = lantern_group_exchange_get_devices_at(exchange, 0);
    bool current                                = false;
    CHECK(lantern_group_exchange_device_get_current(device, &current) && current);
    CHECK(lantern_group_exchange_device_get_documents_count(device) == 1);
    lantern_group_exchange_free(exchange);
    /* Nothing in clear leaves */
    lantern_sealed_group_document clear = { "presence", 8, (const uint8_t*)said, sizeof(said) - 1 };
    exchange                            = NULL;
    CHECK_STATUS(lantern_client_group_exchange(r.client, SELF, &clear, 1, NULL, &exchange, &error),
        LANTERN_ERROR_USAGE);
    CHECK_CALL(lantern_client_group_leave(r.client, SELF, &error), LANTERN_OK, &error);
    CHECK_CALL(
        lantern_client_group_exchange(r.client, SELF, NULL, 0, NULL, &exchange, &error), LANTERN_OK, &error);
    lantern_group_exchange_free(exchange);
    CHECK_CALL(lantern_client_group_exchange(r.client, SELF, &document, 1, NULL, &exchange, &error),
        LANTERN_OK, &error);
    lantern_group_exchange_free(exchange);
    CHECK_CALL(lantern_client_group_erase(r.client, SELF, &error), LANTERN_OK, &error);
    /* A store that fails is a 500 */
    if (kind == STORE_CALLBACKS)
    {
        CHECK(kept_by(&r.app) == 0);
        r.app.failing = LANTERN_ERROR_STORAGE;
        exchange      = NULL;
        CHECK(lantern_client_group_exchange(r.client, SELF, NULL, 0, NULL, &exchange, &error) < 0);
        CHECK(error.http_status == 500);
        CHECK(lantern_group_answer_of(&error, true, NULL) == LANTERN_GROUP_ANSWER_UNREACHABLE);
        r.app.failing = LANTERN_OK;
    }
    /* The levels: proposed, never required; the two others are left as they are */
    CHECK_CALL(lantern_server_set_groups_level(r.server, LANTERN_SERVICE_LEVEL_PROPOSED, &error), LANTERN_OK,
        &error);
    CHECK_STATUS(lantern_server_set_groups_level(r.server, LANTERN_SERVICE_LEVEL_REQUIRED, &error),
        LANTERN_ERROR_USAGE);
    CHECK_CALL(lantern_server_set_service_levels(
                   r.server, LANTERN_SERVICE_LEVEL_OPTIONAL, LANTERN_SERVICE_LEVEL_OPTIONAL, &error),
        LANTERN_OK, &error);
    CHECK(lantern_server_groups_new(r.server));
    CHECK_CALL(lantern_server_set_groups_new(r.server, false, &error), LANTERN_OK, &error);
    CHECK(!lantern_server_groups_new(r.server));
    CHECK(lantern_server_groups_on(r.server));
    CHECK_CALL(lantern_server_set_groups_on(r.server, false, &error), LANTERN_OK, &error);
    CHECK(!lantern_server_groups_on(r.server));
    lantern_group_key_free(key);
    lantern_string_free(sealed);
    rig_close(&r);
}

static void over_callbacks(void)
{
    client_and_server(STORE_CALLBACKS);
}

static void in_memory(void)
{
    client_and_server(STORE_MEMORY);
}

static void over_blobs(void)
{
    client_and_server(STORE_DURABLE);
}

const test_case groups_tests[] = {
    { "groups: keys as the vectors", keys_as_the_vectors },
    { "groups: sealed documents as the vectors", sealed_as_the_vectors },
    { "groups: the plaintext", plaintext },
    { "groups: the rules as the vectors", rules_as_the_vectors },
    { "groups: a client and the server over the app's callbacks", over_callbacks },
    { "groups: a client and the server in memory", in_memory },
    { "groups: a client and the server over blobs", over_blobs },
};
const size_t groups_test_count = COUNT(groups_tests);
