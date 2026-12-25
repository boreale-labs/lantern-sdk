/* What an administrator's message holds beyond its text (§ 5.9), through the C API: the specification's
 * vectors; then a client and an administrator against a server in the same process, its messages kept by the
 * app's callbacks, in memory or over blobs: blocks, an image, buttons, an answer, who saw it; what the
 * server's owner turns off, what a store cannot keep, and what each refuses. No socket. Every name here is
 * made up. */
#include <stddef.h>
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
#define NOW 1790000000
#define MINUTE (NOW - NOW % 60)
#define SOON "2030-01-01T00:00:00Z"
#define COUNT(array) (sizeof(array) / sizeof((array)[0]))
#define CONSOLE "Q7rT2mXv9KpLw4ZsB1nYcE"
#define SHELF "org.example.shelf"
#define PLAIN "Frostline Tales 1.3.0\n\nIt repairs the saves.\n\n- One\n- Two"

static bool same(const char* kept, lantern_str given)
{
    return strlen(kept) == given.size && (given.size == 0 || memcmp(kept, given.data, given.size) == 0);
}

static lantern_str str_of(const char* text)
{
    const lantern_str out = { text, strlen(text) };
    return out;
}

/* ------------------------------------------------------ The specification's vectors */

static lantern_message* message_of(const char* text)
{
    lantern_error error      = LANTERN_INIT(lantern_error);
    lantern_message* message = NULL;
    CHECK_CALL(lantern_read_message(text, strlen(text), NULL, NULL, &message, &error), LANTERN_OK, &error);
    return message;
}

static void the_vectors_of_blocks(void)
{
    for (size_t i = 0; i < COUNT(rich_cases); ++i)
    {
        lantern_message* message = message_of(rich_cases[i].message);
        lantern_string* plain    = NULL;
        lantern_error error      = LANTERN_INIT(lantern_error);
        CHECK_CALL(lantern_message_blocks_text(message, NULL, &plain, &error),
            rich_cases[i].plain != NULL ? LANTERN_OK : LANTERN_ABSENT, &error);
        if (rich_cases[i].plain != NULL)
            CHECK(STR_EQ(lantern_string_view(plain), rich_cases[i].plain));
        else
            CHECK(plain == NULL);
        lantern_string_free(plain);
        lantern_message_free(message);
    }
}

static void the_vectors_of_links(void)
{
    for (size_t i = 0; i < COUNT(link_cases); ++i)
    {
        const bool good                  = link_cases[i].host != NULL;
        lantern_string* host             = NULL;
        lantern_message_content* content = NULL;
        lantern_error error              = LANTERN_INIT(lantern_error);
        CHECK_CALL(lantern_link_host(link_cases[i].url, NULL, &host, &error),
            good ? LANTERN_OK : LANTERN_ABSENT, &error);
        if (good)
            CHECK(STR_EQ(lantern_string_view(host), link_cases[i].host));
        lantern_string_free(host);
        CHECK_CALL(lantern_message_content_create(NULL, &content, &error), LANTERN_OK, &error);
        CHECK_STATUS(lantern_message_content_add_link(content, link_cases[i].url, NULL, NULL),
            good ? LANTERN_OK : LANTERN_ERROR_USAGE);
        lantern_message_content_free(content);
    }
}

static void the_vectors_of_what_is_shown(void)
{
    for (size_t i = 0; i < COUNT(shown_cases); ++i)
    {
        const lantern_shown_message* said = &shown_cases[i].shown;
        lantern_message* message          = message_of(shown_cases[i].message);
        lantern_shown_message shown       = LANTERN_INIT(lantern_shown_message);
        CHECK(lantern_show_message(message, &shown_cases[i].client, &shown));
        CHECK(shown.level != NULL && strcmp(shown.level, said->level) == 0);
        CHECK(shown.badge == said->badge);
        CHECK(shown.display == said->display);
        CHECK(shown.rich == said->rich);
        CHECK(shown.stop == said->stop);
        CHECK(shown.action_count == said->action_count);
        for (size_t a = 0; a < said->action_count; ++a)
            CHECK(shown.actions[a] == said->actions[a]);
        lantern_message_free(message);
    }
    /* What its user did not say allows a banner, never a poster */
    lantern_message* poster
        = message_of("{\"schema\":1,\"id\":\"m_1\",\"from\":\"server\",\"created\":\"" SOON
                     "\",\"body\":\"x\",\"display\":\"poster\",\"expires\":\"" SOON "\"}");
    lantern_message_abilities able = LANTERN_INIT(lantern_message_abilities);
    lantern_shown_message shown    = LANTERN_INIT(lantern_shown_message);
    able.opening                   = true;
    CHECK(lantern_show_message(poster, &able, &shown));
    CHECK(shown.display == LANTERN_MESSAGE_BANNER);
    CHECK(!lantern_show_message(NULL, &able, &shown));
    CHECK(!lantern_show_message(poster, NULL, &shown));
    CHECK(!lantern_show_message(poster, &able, NULL));
    lantern_message_free(poster);
}

static uint8_t* bytes_of(const char* hex, size_t* size)
{
    *size        = strlen(hex) / 2;
    uint8_t* out = malloc(*size);
    if (out == NULL || !hex_to_bytes(hex, out, *size))
        abort();
    return out;
}

static void the_vectors_of_images(void)
{
    for (size_t i = 0; i < COUNT(message_image_cases); ++i)
    {
        size_t size                        = 0;
        uint8_t* bytes                     = bytes_of(message_image_cases[i].data, &size);
        lantern_message* message           = message_of(message_image_cases[i].message);
        const lantern_message_image* image = lantern_message_get_image(message);
        /* One said to be larger than any is left out as the message is read */
        if (image == NULL)
            CHECK(message_image_cases[i].problem == LANTERN_ICON_DIMENSIONS);
        else
            CHECK(lantern_check_message_image(image, bytes, size) == message_image_cases[i].problem);
        CHECK(lantern_check_message_image(image, NULL, 1) == LANTERN_ICON_SIZE);
        lantern_message_free(message);
        free(bytes);
    }
    CHECK(lantern_check_message_image(NULL, NULL, 0) == LANTERN_ICON_SIZE);
}

/* ------------------------------------------------------ The app's own store */

#define KEPT_MAX 4
enum
{
    ACCOUNT_LEA,
    ACCOUNT_ADA,
    ACCOUNTS
};
static const char* const account_names[ACCOUNTS] = { "lea", "ada" };

typedef struct kept_account
{
    bool to; /* the message was written to it */
    bool hidden;
    bool has_seen;
    int64_t seen;
    char choice[32];
    int64_t answered;
} kept_account;

typedef struct kept_message
{
    bool used;
    bool from_server;
    char id[64];
    char by[16];
    char user[16];
    char client_id[LANTERN_CLIENT_ID_SIZE];
    char body[256];
    char level[16];
    char display[16];
    char rich[512];
    char actions[1024];
    bool has_image;
    uint8_t image[32];
    bool has_expires;
    int64_t expires;
    int64_t created;
    uint64_t seq;
    kept_account accounts[ACCOUNTS];
    bool targeted;
    size_t target_count; /* one at most here */
    char console[64];
    char homebrew[64];
    char device[32];
} kept_message;

typedef struct kept_blob
{
    bool used;
    char name[97];
    uint8_t* bytes;
    size_t size;
} kept_blob;

typedef struct app_state
{
    kept_message messages[KEPT_MAX];
    kept_blob blobs[KEPT_MAX];
    /* One image, enough here */
    bool has_image;
    bool image_named;
    int64_t image_came;
    uint8_t image[32];
    char image_type[16];
    uint64_t image_width;
    uint64_t image_height;
    uint8_t* image_bytes;
    size_t image_size;
    bool other_image; /* gives another than asked */
    bool views[ACCOUNTS];
    uint64_t next;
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

static size_t account_of(lantern_str name)
{
    return same("lea", name) ? ACCOUNT_LEA : ACCOUNT_ADA;
}

static void copy_text(char* out, size_t room, const char* text)
{
    const int wrote = snprintf(out, room, "%s", text != NULL ? text : "");
    CHECK(wrote >= 0 && (size_t)wrote < room);
}
#define COPY(to, from) copy_text((to), sizeof(to), (from))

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
    info.level                = m->level;
    info.has_expires          = m->has_expires;
    info.expires              = m->expires;
    info.seq                  = m->seq;
    info.display              = m->display;
    info.rich                 = m->rich;
    info.actions              = m->actions;
    info.has_image            = m->has_image;
    memcpy(info.image, m->image, sizeof(info.image));
    const lantern_kept_target target = { m->console, m->homebrew, m->device };
    info.targeted                    = m->targeted;
    info.targets                     = &target;
    info.target_count                = m->target_count;
    return lantern_message_sink_add(sink, &info);
}

static lantern_status cb_add(void* user, const lantern_message_info* message, const char* const* to,
    size_t to_count, lantern_message_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    if (message->has_image && (!state->has_image || memcmp(message->image, state->image, 32) != 0))
        return LANTERN_ERROR_USAGE;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_message* m = &state->messages[i];
        if (m->used)
            continue;
        memset(m, 0, sizeof(*m));
        m->used        = true;
        m->from_server = message->from_server;
        m->has_expires = message->has_expires;
        m->expires     = message->expires;
        m->created     = message->created;
        m->has_image   = message->has_image;
        m->seq         = ++state->next;
        memcpy(m->image, message->image, sizeof(m->image));
        COPY(m->id, message->id);
        COPY(m->by, message->by);
        COPY(m->user, message->user);
        COPY(m->client_id, message->client_id);
        COPY(m->body, message->body);
        COPY(m->level, message->level);
        COPY(m->display, message->display);
        COPY(m->rich, message->rich);
        COPY(m->actions, message->actions);
        CHECK(message->target_count <= 1);
        m->targeted     = message->targeted;
        m->target_count = message->target_count;
        if (message->target_count > 0)
        {
            COPY(m->console, message->targets[0].console);
            COPY(m->homebrew, message->targets[0].homebrew);
            COPY(m->device, message->targets[0].device);
        }
        if (message->user[0] != '\0')
            m->accounts[account_of(str_of(message->user))].to = true;
        for (size_t n = 0; n < to_count; ++n)
            m->accounts[account_of(str_of(to[n]))].to = true;
        state->image_named = state->image_named || message->has_image;
        return put_message(sink, m);
    }
    return LANTERN_ERROR_LIMIT;
}

static lantern_status cb_find(void* user, bool from_server, lantern_str by, lantern_str client_id,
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

static lantern_status cb_view(
    void* user, lantern_str account, lantern_message_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        const kept_message* m = &state->messages[i];
        const kept_account* a = &m->accounts[account_of(account)];
        if (m->used && a->to && !a->hidden && put_message(sink, m) != LANTERN_OK)
            return LANTERN_ERROR_USAGE;
    }
    return LANTERN_OK;
}

static lantern_status cb_every(
    void* user, lantern_str account, lantern_message_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        const kept_message* m = &state->messages[i];
        if (m->used && (account.size == 0 || same(m->user, account)) && put_message(sink, m) != LANTERN_OK)
            return LANTERN_ERROR_USAGE;
    }
    return LANTERN_OK;
}

static lantern_status cb_read_up_to(void* user, lantern_str account, uint64_t* seq, lantern_error* error)
{
    (void)account;
    *seq = 0;
    return fails(user, error);
}

static lantern_status cb_mark_read(
    void* user, lantern_str account, uint64_t seq, bool* moved, lantern_error* error)
{
    (void)account;
    (void)seq;
    *moved = false;
    return fails(user, error);
}

static kept_message* message_named(app_state* state, lantern_str id)
{
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (state->messages[i].used && same(state->messages[i].id, id))
            return &state->messages[i];
    return NULL;
}

static lantern_status cb_hide(void* user, lantern_str account, lantern_str id, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    kept_message* m = message_named(state, id);
    if (m != NULL)
        m->accounts[account_of(account)].hidden = true;
    return LANTERN_OK;
}

static lantern_status cb_trim(void* user, lantern_str account, size_t kept, lantern_error* error)
{
    (void)account;
    (void)kept;
    return fails(user, error);
}

static lantern_status cb_purge(void* user, int64_t until, int64_t now, lantern_error* error)
{
    (void)until;
    (void)now;
    return fails(user, error);
}

static lantern_status cb_forget(void* user, lantern_str account, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        memset(&state->messages[i].accounts[account_of(account)], 0, sizeof(kept_account));
    state->views[account_of(account)] = false;
    return LANTERN_OK;
}

static lantern_status cb_answer(void* user, lantern_str account, lantern_str id, lantern_str choice,
    int64_t time, bool* changed, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    kept_message* m = message_named(state, id);
    *changed        = m != NULL && !same(m->accounts[account_of(account)].choice, choice);
    if (*changed)
    {
        kept_account* a = &m->accounts[account_of(account)];
        COPY(a->choice, choice.data);
        a->answered = time;
    }
    return LANTERN_OK;
}

static lantern_status cb_answers(
    void* user, lantern_str account, lantern_answer_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        const kept_message* m = &state->messages[i];
        const kept_account* a = &m->accounts[account_of(account)];
        if (m->used && a->choice[0] != '\0')
            CHECK_STATUS(lantern_answer_sink_add(sink, m->id, a->choice), LANTERN_OK);
    }
    CHECK_STATUS(lantern_answer_sink_add(sink, "", "yes"), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_answer_sink_add(sink, "m_1", NULL), LANTERN_ERROR_USAGE);
    return LANTERN_OK;
}

static lantern_status cb_share_views(void* user, lantern_str account, bool share, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    state->views[account_of(account)] = share;
    for (size_t i = 0; !share && i < KEPT_MAX; ++i)
        state->messages[i].accounts[account_of(account)].has_seen = false;
    return LANTERN_OK;
}

static lantern_status cb_shares_views(void* user, lantern_str account, bool* shares, lantern_error* error)
{
    app_state* state = user;
    *shares          = state->views[account_of(account)];
    return fails(state, error);
}

static lantern_status cb_stop_views(void* user, lantern_error* error)
{
    for (size_t n = 0; n < ACCOUNTS; ++n)
        if (cb_share_views(user, str_of(account_names[n]), false, error) != LANTERN_OK)
            return ((app_state*)user)->failing;
    return LANTERN_OK;
}

static lantern_status cb_saw(
    void* user, lantern_str account, const char* const* ids, size_t count, int64_t time, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t n = 0; state->views[account_of(account)] && n < count; ++n)
    {
        kept_message* m = message_named(state, str_of(ids[n]));
        if (m == NULL || m->accounts[account_of(account)].has_seen)
            continue;
        m->accounts[account_of(account)].has_seen = true;
        m->accounts[account_of(account)].seen     = time;
    }
    return LANTERN_OK;
}

static lantern_status cb_recipients(
    void* user, lantern_str id, lantern_recipient_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    const kept_message* m = message_named(state, id);
    for (size_t n = ACCOUNTS; m != NULL && n-- > 0;)
    {
        const kept_account* a = &m->accounts[n];
        if (!a->to)
            continue;
        lantern_recipient_info info = LANTERN_INIT(lantern_recipient_info);
        info.user                   = account_names[n];
        info.views                  = state->views[n];
        info.has_seen               = a->has_seen;
        info.seen                   = a->seen;
        info.choice                 = a->choice;
        info.answered               = a->answered;
        CHECK_STATUS(lantern_recipient_sink_add(sink, &info), LANTERN_OK);
    }
    const lantern_recipient_info nobody = LANTERN_INIT(lantern_recipient_info);
    CHECK_STATUS(lantern_recipient_sink_add(sink, &nobody), LANTERN_ERROR_USAGE);
    return LANTERN_OK;
}

static uint8_t* copy_of(const uint8_t* bytes, size_t size)
{
    uint8_t* out = malloc(size + 1);
    if (out == NULL)
        abort();
    memcpy(out, bytes, size);
    return out;
}

static lantern_status cb_keep_image(void* user, const lantern_message_image_info* image, const uint8_t* bytes,
    size_t size, int64_t time, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    CHECK(image->size == size);
    free(state->image_bytes);
    state->has_image    = true;
    state->image_came   = time;
    state->image_width  = image->width;
    state->image_height = image->height;
    state->image_bytes  = copy_of(bytes, size);
    state->image_size   = size;
    memcpy(state->image, image->sha256, 32);
    COPY(state->image_type, image->type);
    return LANTERN_OK;
}

static lantern_status cb_image(
    void* user, const uint8_t* sha256, lantern_message_image_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    lantern_message_image_info info = LANTERN_INIT(lantern_message_image_info);
    CHECK_STATUS(lantern_message_image_sink_set(sink, &info), LANTERN_ERROR_USAGE);
    if (!state->has_image || memcmp(sha256, state->image, 32) != 0)
        return LANTERN_OK;
    memcpy(info.sha256, state->image, 32);
    info.sha256[0] ^= state->other_image ? 1 : 0;
    info.type   = state->image_type;
    info.width  = state->image_width;
    info.height = state->image_height;
    info.size   = state->image_size;
    CHECK_STATUS(lantern_message_image_sink_set(sink, &info), LANTERN_OK);
    CHECK_STATUS(lantern_message_image_sink_set(sink, &info), LANTERN_ERROR_USAGE);
    return LANTERN_OK;
}

static lantern_status cb_image_data(
    void* user, const uint8_t* sha256, lantern_blob_sink* sink, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    if (!state->has_image || memcmp(sha256, state->image, 32) != 0)
        return LANTERN_OK;
    return lantern_blob_sink_set(sink, state->image_bytes, state->image_size);
}

static lantern_status cb_sweep_images(void* user, int64_t before, lantern_error* error)
{
    app_state* state = user;
    if (!state->image_named && state->image_came < before)
        state->has_image = false;
    return fails(state, error);
}

static lantern_status cb_untarget(
    void* user, lantern_str account, lantern_str console, lantern_str homebrew, lantern_error* error)
{
    app_state* state = user;
    if (fails(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_message* m = &state->messages[i];
        if (account.size == 0
            || (same(m->user, account) && same(m->console, console) && same(m->homebrew, homebrew)))
            m->target_count = 0;
    }
    return LANTERN_OK;
}

static lantern_message_callbacks message_callbacks(app_state* state)
{
    lantern_message_callbacks callbacks = LANTERN_INIT(lantern_message_callbacks);
    callbacks.user                      = state;
    callbacks.add                       = cb_add;
    callbacks.find                      = cb_find;
    callbacks.view                      = cb_view;
    callbacks.every                     = cb_every;
    callbacks.read_up_to                = cb_read_up_to;
    callbacks.mark_read                 = cb_mark_read;
    callbacks.hide                      = cb_hide;
    callbacks.trim                      = cb_trim;
    callbacks.purge                     = cb_purge;
    callbacks.forget                    = cb_forget;
    callbacks.release                   = released;
    callbacks.answer                    = cb_answer;
    callbacks.answers                   = cb_answers;
    callbacks.share_views               = cb_share_views;
    callbacks.shares_views              = cb_shares_views;
    callbacks.stop_views                = cb_stop_views;
    callbacks.saw                       = cb_saw;
    callbacks.recipients                = cb_recipients;
    callbacks.keep_image                = cb_keep_image;
    callbacks.image                     = cb_image;
    callbacks.image_data                = cb_image_data;
    callbacks.sweep_images              = cb_sweep_images;
    callbacks.untarget                  = cb_untarget;
    return callbacks;
}

/* ------------------------------------------------------ The app's blobs */

static lantern_status blob_read(
    void* user, lantern_str name, size_t max_bytes, lantern_blob_sink* sink, lantern_error* error)
{
    app_state* state = user;
    (void)max_bytes;
    (void)error;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (state->blobs[i].used && same(state->blobs[i].name, name))
            return lantern_blob_sink_set(sink, state->blobs[i].bytes, state->blobs[i].size);
    return LANTERN_OK;
}

static lantern_status blob_remove(void* user, lantern_str name, lantern_error* error)
{
    app_state* state = user;
    (void)error;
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
    blob_remove(user, name, error);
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
    STORE_CALLBACKS,
    STORE_OLD_CALLBACKS, /* of an app of before API 33 */
    STORE_MEMORY,
    STORE_DURABLE,
    STORE_DURABLE_NO_REMOVE
} store_kind;

typedef struct rig
{
    counting_allocator counter;
    lantern_allocator allocator;
    app_state app;
    uint32_t seed;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_account_store* accounts;
    lantern_blob_store* blobs;
    lantern_message_store* messages;
    lantern_telemetry_store* telemetry; /* of the servers that choose whom to write to */
    lantern_server_options options;
    lantern_server* server;
    lantern_transport* transport;
    lantern_client* lea;
    lantern_client* ada;
} rig;

/* The transport: the server's own handling, no socket */
static lantern_status loop_send(
    void* user, const lantern_request* request, lantern_response* response, lantern_error* error)
{
    rig* r = user;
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

static bool open_store(rig* r, store_kind kind, lantern_error* error)
{
    lantern_message_callbacks callbacks = message_callbacks(&r->app);
    lantern_blob_callbacks blobs        = LANTERN_INIT(lantern_blob_callbacks);
    blobs.user                          = &r->app;
    blobs.read                          = blob_read;
    blobs.write                         = blob_write;
    blobs.release                       = released;
    blobs.remove                        = kind == STORE_DURABLE ? blob_remove : NULL;
    if (kind == STORE_OLD_CALLBACKS)
        callbacks.struct_size = offsetof(lantern_message_callbacks, answer);
    switch (kind)
    {
        case STORE_CALLBACKS:
        case STORE_OLD_CALLBACKS:
            return CHECK_CALL(lantern_message_store_create(&callbacks, &r->allocator, &r->messages, error),
                LANTERN_OK, error);
        case STORE_MEMORY:
            return CHECK_CALL(
                lantern_message_store_create_memory(&r->allocator, &r->messages, error), LANTERN_OK, error);
        case STORE_DURABLE:
        case STORE_DURABLE_NO_REMOVE:
            return CHECK_CALL(
                       lantern_blob_store_create(&blobs, &r->allocator, &r->blobs, error), LANTERN_OK, error)
                && CHECK_CALL(
                    lantern_message_store_create_durable(r->blobs, NULL, &r->allocator, &r->messages, error),
                    LANTERN_OK, error);
    }
    return false;
}

static bool open_client(rig* r, const char* token, lantern_client** out)
{
    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = ORIGIN;
    config.user_agent            = "LanternCTests/0.13";
    config.platform              = "switch";
    config.transport             = r->transport;
    config.random                = r->random;
    config.allocator             = &r->allocator;
    lantern_error error          = LANTERN_INIT(lantern_error);
    return CHECK_CALL(lantern_client_create(&config, out, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_client_set_bearer_token(*out, token, &error), LANTERN_OK, &error);
}

static bool add_account(rig* r, const char* name, const char* token, const char* const* scopes, size_t count,
    lantern_error* error)
{
    lantern_account_info account = LANTERN_INIT(lantern_account_info);
    account.name                 = name;
    account.scopes               = scopes;
    account.scope_count          = count;
    return CHECK_CALL(lantern_account_store_add_account(r->accounts, &account, error), LANTERN_OK, error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, str_of(token), str_of(name),
                          str_of("Phone"), scopes, count, NULL, NOW - 60, NULL, error),
            LANTERN_OK, error);
}

/* Everything but the server: lea holds what an account may, ada administers */
static bool rig_prepare(rig* r, store_kind kind)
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
    static const char* const lea_scopes[]     = { "library", "account", "messages" };
    static const char* const ada_scopes[]     = { "library", "admin", "messages" };
    const bool opened
        = CHECK_CALL(
              lantern_random_create(&random_callbacks, &r->allocator, &r->random, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_account_store_create_memory(&r->allocator, &r->accounts, &error), LANTERN_OK, &error)
        && add_account(r, "lea", LEA, lea_scopes, 3, &error)
        && add_account(r, "ada", ADA, ada_scopes, 3, &error) && open_store(r, kind, &error)
        && CHECK_CALL(
            lantern_transport_create(&transport, &r->allocator, &r->transport, &error), LANTERN_OK, &error)
        && open_client(r, LEA, &r->lea) && open_client(r, ADA, &r->ada);
    r->options          = LANTERN_INIT(lantern_server_options);
    r->options.uid      = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    r->options.name     = "Frostline shelf";
    r->options.base     = BASE;
    r->options.accounts = r->accounts;
    r->options.messages = r->messages;
    return opened;
}

static lantern_status rig_serve(rig* r, const lantern_message_parts* parts, lantern_error* error)
{
    r->options.message_parts = parts;
    return lantern_server_create(
        &r->options, r->library, r->random, r->clock, &r->allocator, &r->server, error);
}

static void greet(lantern_client* client)
{
    lantern_error error      = LANTERN_INIT(lantern_error);
    lantern_handshake* shake = NULL;
    CHECK_CALL(lantern_client_handshake(client, &shake, &error), LANTERN_OK, &error);
    lantern_handshake_free(shake);
}

static bool rig_open(rig* r, store_kind kind)
{
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_message_parts parts = LANTERN_INIT(lantern_message_parts);
    lantern_message_parts_all(&parts);
    if (!rig_prepare(r, kind) || !CHECK_CALL(rig_serve(r, &parts, &error), LANTERN_OK, &error))
        return false;
    greet(r->lea);
    greet(r->ada);
    return true;
}

static void rig_close(rig* r)
{
    lantern_client_free(r->lea);
    lantern_client_free(r->ada);
    lantern_transport_free(r->transport);
    lantern_server_free(r->server);
    lantern_message_store_free(r->messages);
    lantern_telemetry_store_free(r->telemetry);
    lantern_blob_store_free(r->blobs);
    lantern_account_store_free(r->accounts);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    for (size_t i = 0; i < KEPT_MAX; ++i)
        free(r->app.blobs[i].bytes);
    free(r->app.image_bytes);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

/* ---------------------------------------------------------- What they do */

static const lantern_text_run title_runs[] = { { "Frostline Tales 1.3.0", false } };
static const lantern_text_run body_runs[]
    = { { "It repairs ", false }, { "the saves", true }, { ".", false } };
static const lantern_text_run one_runs[]     = { { "One", false } };
static const lantern_text_run two_runs[]     = { { "Two", true } };
static const lantern_text_item list_items[]  = { { one_runs, 1 }, { two_runs, 1 } };
static const lantern_text_choice yes_or_no[] = { { "yes", "It works" }, { "no", "Still broken" } };

/* Blocks, a banner, an image when there is one, and three buttons */
static lantern_message_content* full_content(const rig* r, const uint8_t* image)
{
    lantern_error error              = LANTERN_INIT(lantern_error);
    lantern_message_content* content = NULL;
    CHECK_CALL(lantern_message_content_create(&r->allocator, &content, &error), LANTERN_OK, &error);
    CHECK(lantern_message_content_text(content).size == 0);
    CHECK_CALL(lantern_message_content_add_heading(content, title_runs, 1, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_message_content_add_paragraph(content, body_runs, 3, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_message_content_add_list(content, list_items, 2, &error), LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_message_content_text(content), PLAIN));
    CHECK_CALL(
        lantern_message_content_set_display(content, LANTERN_MESSAGE_BANNER, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_message_content_set_image(content, image, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_message_content_add_get_title(content, "switch", "0100AB1200010000", NULL, &error),
        LANTERN_OK, &error);
    CHECK_CALL(lantern_message_content_add_answer(content, yes_or_no, 2, &error), LANTERN_OK, &error);
    CHECK_CALL(
        lantern_message_content_add_link(content, "https://games.example.org/frostline", "The notes", &error),
        LANTERN_OK, &error);
    return content;
}

static void check_recipient(rig* r, const char* id, bool views, bool seen, const char* choice)
{
    lantern_error error            = LANTERN_INIT(lantern_error);
    lantern_kept_recipients* to    = NULL;
    lantern_recipient_info account = LANTERN_INIT(lantern_recipient_info);
    REQUIRE_CALL(
        lantern_server_message_recipients(r->server, id, &r->allocator, &to, &error), LANTERN_OK, &error);
    CHECK(lantern_kept_recipients_count(to) == 2);
    CHECK(lantern_kept_recipients_at(to, 0, &account) && strcmp(account.user, "ada") == 0);
    CHECK(!account.views && !account.has_seen && account.choice[0] == '\0');
    CHECK(lantern_kept_recipients_at(to, 1, &account) && strcmp(account.user, "lea") == 0);
    CHECK(account.views == views && account.has_seen == seen);
    CHECK(!seen || account.seen == MINUTE);
    CHECK(strcmp(account.choice, choice) == 0);
    CHECK(choice[0] == '\0' || account.answered == MINUTE);
    CHECK(!lantern_kept_recipients_at(to, 2, &account));
    lantern_kept_recipients_free(to);
}

/* The one message lea sees, as an app shows it */
static void read_it(rig* r, const char* id, const char* chosen, const uint8_t* image, size_t image_size)
{
    lantern_error error    = LANTERN_INIT(lantern_error);
    lantern_messages* page = NULL;
    REQUIRE_CALL(lantern_client_messages(r->lea, NULL, &page, &error), LANTERN_OK, &error);
    CHECK(lantern_messages_get_items_count(page) == 1);
    const lantern_message* message = lantern_messages_get_items_at(page, 0);
    CHECK(STR_EQ(lantern_message_get_id(message), id));
    CHECK(STR_EQ(lantern_message_get_body(message), PLAIN));
    lantern_string* plain = NULL;
    CHECK_CALL(lantern_message_blocks_text(message, &r->allocator, &plain, &error), LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_string_view(plain), PLAIN));
    lantern_string_free(plain);

    lantern_message_abilities able = LANTERN_INIT(lantern_message_abilities);
    able.actions                   = LANTERN_MESSAGE_ANSWER | LANTERN_MESSAGE_LINK;
    lantern_shown_message shown    = LANTERN_INIT(lantern_shown_message);
    CHECK(lantern_show_message(message, &able, &shown));
    CHECK(shown.rich && shown.badge && shown.display == LANTERN_MESSAGE_BANNER);
    CHECK(shown.action_count == 2 && shown.actions[0] == 1 && shown.actions[1] == 2);
    const lantern_message_action* asks = lantern_message_get_actions_at(message, 1);
    CHECK(lantern_message_action_get_choices_count(asks) == 2);
    CHECK(STR_EQ(lantern_message_action_get_chosen(asks), chosen));

    lantern_string* bytes = NULL;
    CHECK_CALL(lantern_client_message_image(r->lea, lantern_message_get_image(message), &bytes, &error),
        LANTERN_OK, &error);
    const lantern_str got = lantern_string_view(bytes);
    CHECK(got.size == image_size && memcmp(got.data, image, image_size) == 0);
    lantern_string_free(bytes);
    lantern_messages_free(page);
}

static void a_whole_message(store_kind kind)
{
    rig r;
    if (!rig_open(&r, kind))
    {
        CHECK(false);
        rig_close(&r);
        return;
    }
    lantern_error error = LANTERN_INIT(lantern_error);
    size_t size         = 0;
    uint8_t* picture    = bytes_of(message_image_cases[0].data, &size);
    uint8_t sha256[32]  = { 0 };

    /* An image the server does not have names nothing */
    lantern_message_content* content  = full_content(&r, sha256);
    lantern_admin_message_create post = LANTERN_INIT(lantern_admin_message_create);
    post.client_id                    = "abcdefghijklmnop";
    post.everyone                     = true;
    post.expires                      = SOON;
    post.content                      = content;
    lantern_message* sent             = NULL;
    CHECK(lantern_client_send_admin_message(r.ada, &post, &sent, &error) < 0);
    CHECK(sent == NULL);

    CHECK_CALL(lantern_client_keep_message_image(r.ada, picture, size, sha256, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_message_content_set_image(content, sha256, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_client_send_admin_message(r.ada, &post, &sent, &error), LANTERN_OK, &error);
    lantern_message_content_free(content);
    char id[64] = "";
    snprintf(id, sizeof(id), "%s", lantern_message_get_id(sent).data);
    lantern_message_free(sent);
    if (kind == STORE_DURABLE)
        CHECK(blobs_of(&r.app) == 2); /* the messages, and the image */

    read_it(&r, id, "", picture, size);
    check_recipient(&r, id, false, false, "");

    /* Its answer, the last one kept */
    CHECK_CALL(lantern_client_answer_message(r.lea, id, "no", &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_client_answer_message(r.lea, id, "yes", &error), LANTERN_OK, &error);
    CHECK_STATUS(lantern_client_answer_message(r.lea, id, "maybe", NULL), LANTERN_ERROR_PROTOCOL);
    read_it(&r, id, "yes", picture, size);

    /* What it saw, once it agreed; no view before that */
    const char* const seen[]    = { id };
    bool shared                 = true;
    lantern_account_details* me = NULL;
    CHECK_CALL(lantern_client_say_seen(r.lea, seen, 1, &shared, &error), LANTERN_OK, &error);
    CHECK(!shared);
    CHECK_CALL(lantern_client_share_views(r.lea, true, &me, &error), LANTERN_OK, &error);
    bool views = false;
    CHECK(lantern_account_details_get_views(me, &views) && views);
    lantern_account_details_free(me);
    CHECK_CALL(lantern_client_say_seen(r.lea, seen, 1, &shared, &error), LANTERN_OK, &error);
    CHECK(shared);
    CHECK_CALL(lantern_client_say_seen(r.lea, seen, 1, NULL, &error), LANTERN_OK, &error);
    check_recipient(&r, id, true, true, "yes");
    lantern_admin_message_recipients* to = NULL;
    lantern_page_query one               = LANTERN_INIT(lantern_page_query);
    one.page_size                        = 1;
    CHECK_CALL(lantern_client_admin_message_recipients(r.ada, id, &one, &to, &error), LANTERN_OK, &error);
    uint64_t total = 0;
    CHECK(lantern_admin_message_recipients_get_items_count(to) == 1);
    CHECK(lantern_admin_message_recipients_get_total(to, &total) && total == 2);
    lantern_admin_message_recipients_free(to);
    CHECK_CALL(lantern_client_share_views(r.lea, false, &me, &error), LANTERN_OK, &error);
    lantern_account_details_free(me);
    check_recipient(&r, id, false, false, "yes");

    /* The app's own page reads the parts too, and turning the views off stops every one */
    lantern_kept_messages* kept = NULL;
    lantern_message_info info   = LANTERN_INIT(lantern_message_info);
    CHECK_CALL(lantern_server_messages(r.server, NULL, &r.allocator, &kept, &error), LANTERN_OK, &error);
    CHECK(lantern_kept_messages_count(kept) == 1 && lantern_kept_messages_at(kept, 0, &info));
    CHECK(strcmp(info.display, "banner") == 0);
    CHECK(strncmp(info.rich, "[{\"kind\":\"heading\",\"runs\":[{\"text\":\"Frost", 41) == 0);
    CHECK(strstr(info.actions, "\"choices\":[{\"id\":\"yes\"") != NULL);
    CHECK(info.has_image && memcmp(info.image, sha256, 32) == 0);
    lantern_kept_messages_free(kept);
    CHECK_CALL(lantern_client_share_views(r.lea, true, &me, &error), LANTERN_OK, &error);
    lantern_account_details_free(me);
    CHECK_CALL(lantern_client_say_seen(r.lea, seen, 1, NULL, &error), LANTERN_OK, &error);
    lantern_message_parts parts = LANTERN_INIT(lantern_message_parts);
    lantern_server_message_parts(r.server, &parts);
    CHECK(parts.quiet && parts.views && parts.rich == 32 && parts.image == LANTERN_MESSAGE_IMAGE_MAX);
    CHECK(parts.displays == 15 && parts.actions == 63);
    parts.views = false;
    CHECK_CALL(lantern_server_set_message_parts(r.server, &parts, &error), LANTERN_OK, &error);
    parts.views = true;
    CHECK_CALL(lantern_server_set_message_parts(r.server, &parts, &error), LANTERN_OK, &error);
    check_recipient(&r, id, false, false, "yes");

    /* An account deleted leaves neither its answer nor its place */
    CHECK_CALL(lantern_server_delete_account(r.server, "lea", &error), LANTERN_OK, &error);
    lantern_kept_recipients* left = NULL;
    CHECK_CALL(
        lantern_server_message_recipients(r.server, id, &r.allocator, &left, &error), LANTERN_OK, &error);
    CHECK(lantern_kept_recipients_count(left) == 1);
    lantern_kept_recipients_free(left);
    free(picture);
    rig_close(&r);
}

static void over_callbacks(void)
{
    a_whole_message(STORE_CALLBACKS);
}

static void in_memory(void)
{
    a_whole_message(STORE_MEMORY);
}

static void over_blobs(void)
{
    a_whole_message(STORE_DURABLE);
}

static void from_the_app_s_own_page(void)
{
    rig r;
    if (rig_open(&r, STORE_MEMORY))
    {
        lantern_error error = LANTERN_INIT(lantern_error);
        size_t size         = 0;
        uint8_t* picture    = bytes_of(message_image_cases[2].data, &size);
        uint8_t sha256[32]  = { 0 };
        CHECK_CALL(
            lantern_server_keep_message_image(r.server, picture, size, sha256, &error), LANTERN_OK, &error);
        CHECK_STATUS(lantern_server_keep_message_image(r.server, picture, size - 1, sha256, NULL),
            LANTERN_ERROR_USAGE);
        lantern_message_content* content = full_content(&r, sha256);
        lantern_server_message message   = LANTERN_INIT(lantern_server_message);
        message.user                     = "lea";
        message.level                    = "important";
        message.has_expires              = true;
        message.expires                  = NOW + 86400;
        message.content                  = content;
        lantern_kept_messages* kept      = NULL;
        CHECK_CALL(lantern_server_write_message(r.server, &message, &r.allocator, &kept, &error), LANTERN_OK,
            &error);
        lantern_message_info info = LANTERN_INIT(lantern_message_info);
        CHECK(lantern_kept_messages_at(kept, 0, &info));
        CHECK(strcmp(info.body, PLAIN) == 0);
        read_it(&r, info.id, "", picture, size);
        lantern_kept_messages_free(kept);
        /* A body that is not the blocks' text, a banner without an end */
        message.body = "Another";
        CHECK_STATUS(lantern_server_write_message(r.server, &message, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
        message.body        = NULL;
        message.has_expires = false;
        CHECK_STATUS(lantern_server_write_message(r.server, &message, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
        lantern_message_content_free(content);

        /* An app of before API 33 reads no more than it knows */
        CHECK_CALL(lantern_server_messages(r.server, "lea", NULL, &kept, &error), LANTERN_OK, &error);
        lantern_message_info old;
        memset(&old, 0x5A, sizeof(old));
        const char* const untouched = old.display;
        old.struct_size             = offsetof(lantern_message_info, display);
        CHECK(lantern_kept_messages_at(kept, 0, &old) && strcmp(old.body, PLAIN) == 0);
        CHECK(memcmp(&old.display, &untouched, sizeof(untouched)) == 0);
        lantern_kept_messages_free(kept);
        free(picture);
    }
    rig_close(&r);
}

/* L-5.9-24, L-5.9-27: what the owner turned off is not announced, and a client sends none of it */
static void what_the_owner_turns_off(void)
{
    rig r;
    lantern_error error = LANTERN_INIT(lantern_error);
    if (rig_prepare(&r, STORE_MEMORY) && CHECK_CALL(rig_serve(&r, NULL, &error), LANTERN_OK, &error))
    {
        lantern_message_parts parts = LANTERN_INIT(lantern_message_parts);
        lantern_server_message_parts(r.server, &parts);
        CHECK(!parts.quiet && !parts.views && parts.displays == 0 && parts.rich == 0 && parts.image == 0
            && parts.actions == 0);
        greet(r.lea);
        greet(r.ada);
        lantern_message_content* content  = full_content(&r, NULL);
        lantern_admin_message_create post = LANTERN_INIT(lantern_admin_message_create);
        post.client_id                    = "abcdefghijklmnop";
        post.user                         = "lea";
        post.expires                      = SOON;
        post.content                      = content;
        lantern_message* sent             = NULL;
        CHECK_STATUS(lantern_client_send_admin_message(r.ada, &post, &sent, NULL), LANTERN_ERROR_USAGE);
        uint8_t sha256[32];
        CHECK_STATUS(lantern_client_keep_message_image(r.ada, sha256, 32, sha256, NULL), LANTERN_ERROR_USAGE);

        /* Turned on while the server runs, but for the images */
        lantern_message_parts_all(&parts);
        parts.image = 0;
        CHECK_CALL(lantern_server_set_message_parts(r.server, &parts, &error), LANTERN_OK, &error);
        greet(r.ada);
        CHECK_CALL(lantern_client_send_admin_message(r.ada, &post, &sent, &error), LANTERN_OK, &error);
        lantern_message_free(sent);
        lantern_message_content_free(content);

        /* What § 5.9 does not know */
        const lantern_message_parts all = parts;
        parts.displays                  = 16;
        CHECK_STATUS(lantern_server_set_message_parts(r.server, &parts, NULL), LANTERN_ERROR_USAGE);
        parts         = all;
        parts.actions = 64;
        CHECK_STATUS(lantern_server_set_message_parts(r.server, &parts, NULL), LANTERN_ERROR_USAGE);
        parts      = all;
        parts.rich = 65;
        CHECK_STATUS(lantern_server_set_message_parts(r.server, &parts, NULL), LANTERN_ERROR_USAGE);
        parts       = all;
        parts.image = 1000;
        CHECK_STATUS(lantern_server_set_message_parts(r.server, &parts, NULL), LANTERN_ERROR_USAGE);
    }
    rig_close(&r);
}

/* A store that cannot keep a part, or erase an image, offers none */
static void what_a_store_cannot_keep(void)
{
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_message_parts parts = LANTERN_INIT(lantern_message_parts);
    lantern_message_parts_all(&parts);
    rig r;
    if (rig_prepare(&r, STORE_OLD_CALLBACKS))
    {
        CHECK_STATUS(rig_serve(&r, &parts, NULL), LANTERN_ERROR_USAGE);
        CHECK_CALL(rig_serve(&r, NULL, &error), LANTERN_OK, &error);
        CHECK_STATUS(lantern_server_set_message_parts(r.server, &parts, NULL), LANTERN_ERROR_USAGE);
        lantern_server_message message = LANTERN_INIT(lantern_server_message);
        message.user                   = "lea";
        message.body                   = "Hello";
        CHECK_CALL(lantern_server_write_message(r.server, &message, NULL, NULL, &error), LANTERN_OK, &error);
    }
    rig_close(&r);
    if (rig_prepare(&r, STORE_DURABLE_NO_REMOVE))
    {
        CHECK_STATUS(rig_serve(&r, &parts, NULL), LANTERN_ERROR_USAGE);
        parts.image = 0;
        CHECK_CALL(rig_serve(&r, &parts, &error), LANTERN_OK, &error);
        parts.image = LANTERN_MESSAGE_IMAGE_MAX;
        CHECK_STATUS(lantern_server_set_message_parts(r.server, &parts, NULL), LANTERN_ERROR_USAGE);
    }
    rig_close(&r);
}

static void a_failing_store(void)
{
    rig r;
    if (rig_open(&r, STORE_CALLBACKS))
    {
        lantern_error error = LANTERN_INIT(lantern_error);
        size_t size         = 0;
        uint8_t* picture    = bytes_of(message_image_cases[0].data, &size);
        uint8_t sha256[32]  = { 0 };
        CHECK_CALL(
            lantern_server_keep_message_image(r.server, picture, size, sha256, &error), LANTERN_OK, &error);
        lantern_message_content* content = full_content(&r, sha256);
        lantern_server_message message   = LANTERN_INIT(lantern_server_message);
        message.user                     = "lea";
        message.has_expires              = true;
        message.expires                  = NOW + 86400;
        message.content                  = content;
        CHECK_CALL(lantern_server_write_message(r.server, &message, NULL, NULL, &error), LANTERN_OK, &error);
        lantern_message_content_free(content);
        const char* const id        = r.app.messages[0].id;
        lantern_account_details* me = NULL;
        lantern_kept_recipients* to = NULL;

        r.app.failing = LANTERN_ERROR_STORAGE;
        CHECK_STATUS(lantern_client_answer_message(r.lea, id, "yes", NULL), LANTERN_ERROR_PROTOCOL);
        CHECK_STATUS(lantern_client_share_views(r.lea, true, &me, NULL), LANTERN_ERROR_PROTOCOL);
        CHECK_STATUS(lantern_server_message_recipients(r.server, id, NULL, &to, NULL), LANTERN_ERROR_STORAGE);
        CHECK_STATUS(
            lantern_server_keep_message_image(r.server, picture, size, sha256, NULL), LANTERN_ERROR_STORAGE);
        r.app.failing = LANTERN_OK;

        /* The image of another digest, and blocks that are no more what the store was given */
        lantern_kept_messages* kept = NULL;
        lantern_messages* page      = NULL;
        r.app.other_image           = true;
        CHECK_STATUS(lantern_client_messages(r.lea, NULL, &page, NULL), LANTERN_ERROR_PROTOCOL);
        r.app.other_image       = false;
        const char* const bad[] = { "[", "{}", "[1]", "[] []", "[{\"kind\":3}]" };
        char* const texts[]     = { r.app.messages[0].rich, r.app.messages[0].actions };
        for (size_t t = 0; t < COUNT(texts); ++t)
        {
            const char first = texts[t][0];
            char was[sizeof(r.app.messages[0].actions)];
            snprintf(was, sizeof(was), "%s", texts[t]);
            CHECK(first == '[');
            for (size_t i = 0; i < COUNT(bad); ++i)
            {
                snprintf(texts[t], sizeof(r.app.messages[0].rich), "%s", bad[i]);
                CHECK_STATUS(lantern_server_messages(r.server, NULL, NULL, &kept, NULL), LANTERN_ERROR_USAGE);
                CHECK(kept == NULL);
            }
            memcpy(texts[t], was, strlen(was) + 1);
        }
        CHECK_CALL(lantern_server_messages(r.server, NULL, NULL, &kept, &error), LANTERN_OK, &error);
        lantern_kept_messages_free(kept);
        free(picture);
    }
    rig_close(&r);
    CHECK(r.app.released == 1);
}

/* lea agrees to be written to, or to be only seen */
static lantern_telemetry_agreement* agree(rig* r, uint32_t uses)
{
    lantern_telemetry_agreement* agreed = NULL;
    lantern_error error                 = LANTERN_INIT(lantern_error);
    const telemetry_sample sample       = { CONSOLE, SHELF, "23.0.1", NULL, 0 };
    CHECK_CALL(
        telemetry_agree_and_send(r->lea, r->random, &sample, uses, &agreed, &error), LANTERN_OK, &error);
    return agreed;
}

static lantern_kept_telemetry* chosen_for_messages(const rig* r)
{
    lantern_kept_telemetry* out = NULL;
    lantern_error error         = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_server_telemetry(
                   r->server, LANTERN_TELEMETRY_USE_MESSAGES, NULL, &r->allocator, &out, &error),
        LANTERN_OK, &error);
    return out;
}

/* What lea reads of her one message: that it was chosen, and for how many consoles */
static void check_targets(const rig* r, size_t count)
{
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_messages* page      = NULL;
    lantern_kept_messages* kept = NULL;
    CHECK_CALL(lantern_client_messages(r->lea, NULL, &page, &error), LANTERN_OK, &error);
    CHECK(lantern_messages_get_items_count(page) == 1);
    const lantern_message* first = lantern_messages_get_items_at(page, 0);
    bool targeted                = false;
    CHECK(lantern_message_get_targeted(first, &targeted) && targeted);
    CHECK(lantern_message_get_targets_count(first) == count);
    if (count > 0)
    {
        const lantern_message_target* target = lantern_message_get_targets_at(first, 0);
        CHECK(STR_EQ(lantern_message_target_get_console(target), CONSOLE));
        CHECK(STR_EQ(lantern_message_target_get_device(target), "Phone"));
    }
    lantern_messages_free(page);
    CHECK_CALL(lantern_server_messages(r->server, "lea", &r->allocator, &kept, &error), LANTERN_OK, &error);
    lantern_message_info info = LANTERN_INIT(lantern_message_info);
    CHECK(lantern_kept_messages_at(kept, 0, &info) && info.targeted && info.target_count == count);
    if (count > 0 && info.target_count == count)
        CHECK(strcmp(info.targets[0].console, CONSOLE) == 0 && strcmp(info.targets[0].homebrew, SHELF) == 0
            && strcmp(info.targets[0].device, "Phone") == 0);
    lantern_kept_messages_free(kept);
}

/* L-5.9-48, L-5.9-51 */
static void chosen_by_telemetry(store_kind kind)
{
    rig r;
    lantern_error error                 = LANTERN_INIT(lantern_error);
    lantern_telemetry_settings settings = LANTERN_INIT(lantern_telemetry_settings);
    settings.uses                       = LANTERN_TELEMETRY_USE_VIEW | LANTERN_TELEMETRY_USE_MESSAGES;
    if (rig_prepare(&r, kind)
        && CHECK_CALL(
            lantern_telemetry_store_create_memory(&r.allocator, &r.telemetry, &error), LANTERN_OK, &error))
    {
        r.options.telemetry          = r.telemetry;
        r.options.telemetry_settings = &settings;
        CHECK_CALL(rig_serve(&r, NULL, &error), LANTERN_OK, &error);
        greet(r.lea);
        lantern_telemetry_agreement* agreed = agree(&r, LANTERN_TELEMETRY_USE_MESSAGES);
        lantern_kept_telemetry* entries     = chosen_for_messages(&r);
        CHECK(lantern_kept_telemetry_count(entries) == 1);
        lantern_server_message message = LANTERN_INIT(lantern_server_message);
        message.client_id              = "abcdefghijklmnop";
        message.body                   = "Frostline Tales 1.3.0 repairs the saves.";
        lantern_kept_messages* kept    = NULL;
        const size_t none[]            = { 0, 1 };

        /* One that there is not, and what it does not take */
        CHECK_STATUS(
            lantern_server_write_to_consoles(r.server, &message, entries, none, 2, NULL, &kept, NULL),
            LANTERN_ERROR_USAGE);
        CHECK_STATUS(
            lantern_server_write_to_consoles(r.server, &message, entries, NULL, 1, NULL, &kept, NULL),
            LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_write_to_consoles(r.server, &message, NULL, NULL, 0, NULL, &kept, NULL),
            LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_write_to_consoles(r.server, NULL, entries, NULL, 0, NULL, &kept, NULL),
            LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_server_write_to_consoles(NULL, &message, entries, NULL, 0, NULL, &kept, NULL),
            LANTERN_ERROR_USAGE);
        message.user = "lea";
        CHECK_STATUS(
            lantern_server_write_to_consoles(r.server, &message, entries, NULL, 0, NULL, &kept, NULL),
            LANTERN_ERROR_USAGE);
        message.user = NULL;
        CHECK(kept == NULL);

        if (kind == STORE_OLD_CALLBACKS)
            CHECK_STATUS(
                lantern_server_write_to_consoles(r.server, &message, entries, NULL, 0, NULL, &kept, NULL),
                LANTERN_ERROR_USAGE);
        else
        {
            /* None of them is nobody; twice the same is one message */
            CHECK_CALL(lantern_server_write_to_consoles(
                           r.server, &message, entries, none, 0, &r.allocator, &kept, &error),
                LANTERN_OK, &error);
            CHECK(lantern_kept_messages_count(kept) == 0);
            lantern_kept_messages_free(kept);
            for (int i = 0; i < 2; ++i)
            {
                CHECK_CALL(lantern_server_write_to_consoles(
                               r.server, &message, entries, none, 1, &r.allocator, &kept, &error),
                    LANTERN_OK, &error);
                CHECK(lantern_kept_messages_count(kept) == 1);
                lantern_kept_messages_free(kept);
            }
            check_targets(&r, 1);
            /* Stopped: the message stays, its console goes, and it is chosen no more */
            CHECK_CALL(
                lantern_client_stop_telemetry(r.lea, CONSOLE, SHELF, NULL, &error), LANTERN_OK, &error);
            check_targets(&r, 0);
            message.client_id = NULL;
            CHECK_CALL(
                lantern_server_write_to_consoles(r.server, &message, entries, NULL, 0, NULL, &kept, &error),
                LANTERN_OK, &error);
            CHECK(lantern_kept_messages_count(kept) == 0);
            lantern_kept_messages_free(kept);
        }
        lantern_kept_telemetry_free(entries);
        lantern_telemetry_agreement_free(agreed);
    }
    rig_close(&r);
}

static void chosen_over_callbacks(void)
{
    chosen_by_telemetry(STORE_CALLBACKS);
    chosen_by_telemetry(STORE_OLD_CALLBACKS);
}

static void chosen_over_the_library_s_own(void)
{
    chosen_by_telemetry(STORE_MEMORY);
    chosen_by_telemetry(STORE_DURABLE);
}

static void what_a_content_refuses(void)
{
    lantern_error error              = LANTERN_INIT(lantern_error);
    lantern_message_content* content = NULL;
    CHECK_STATUS(lantern_message_content_create(NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    REQUIRE_CALL(lantern_message_content_create(NULL, &content, &error), LANTERN_OK, &error);
    const lantern_text_run no_text[]     = { { NULL, false } };
    const lantern_text_item no_runs[]    = { { one_runs, 1 }, { NULL, 0 } };
    const lantern_text_choice no_label[] = { { "yes", "Yes" }, { "no", NULL } };
    CHECK_STATUS(lantern_message_content_add_heading(NULL, one_runs, 1, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_heading(content, NULL, 1, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_heading(content, one_runs, 0, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_paragraph(content, no_text, 1, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_list(NULL, list_items, 2, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_list(content, NULL, 0, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_list(content, no_runs, 2, NULL), LANTERN_ERROR_USAGE);
    CHECK(lantern_message_content_text(content).size == 0);
    CHECK(lantern_message_content_text(NULL).size == 0);
    CHECK_STATUS(lantern_message_content_set_display(NULL, 1, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_set_display(content, 3, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_set_display(content, 16, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_set_display(content, 0, NULL), LANTERN_OK);
    CHECK_STATUS(lantern_message_content_set_image(NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_open_title(content, "switch", "", NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_message_content_add_open_homebrew(content, NULL, "org.example.x", NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_get_title(NULL, "switch", "1", NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_open_screen(content, 32, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_answer(content, yes_or_no, 1, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_answer(content, no_label, 2, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_content_add_link(content, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    /* Three buttons, no more */
    CHECK_STATUS(
        lantern_message_content_add_open_title(content, "switch", "0100AB1200010000", NULL), LANTERN_OK);
    CHECK_STATUS(
        lantern_message_content_add_open_homebrew(content, "switch", "org.example.x", NULL), LANTERN_OK);
    CHECK_STATUS(
        lantern_message_content_add_open_screen(content, LANTERN_MESSAGE_SCREEN_ACCOUNT, NULL), LANTERN_OK);
    CHECK_STATUS(lantern_message_content_add_answer(content, yes_or_no, 2, NULL), LANTERN_ERROR_USAGE);
    lantern_message_content_free(content);
    lantern_message_content_free(NULL);

    bool shared        = true;
    uint8_t sha256[32] = { 0 };
    CHECK_STATUS(lantern_client_share_views(NULL, true, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_client_answer_message(NULL, "m_1", "yes", NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_client_message_image(NULL, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_client_say_seen(NULL, NULL, 0, &shared, NULL), LANTERN_ERROR_USAGE);
    CHECK(!shared);
    CHECK_STATUS(lantern_client_keep_message_image(NULL, sha256, 32, sha256, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_client_admin_message_recipients(NULL, "m_1", NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_server_keep_message_image(NULL, sha256, 32, sha256, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_server_message_recipients(NULL, "m_1", NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_server_set_message_parts(NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    lantern_message_parts parts = LANTERN_INIT(lantern_message_parts);
    parts.rich                  = 9;
    lantern_server_message_parts(NULL, &parts);
    CHECK(parts.rich == 0);
    CHECK(lantern_kept_recipients_count(NULL) == 0);
    lantern_kept_recipients_free(NULL);
    CHECK_STATUS(lantern_link_host("https://example.org", NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_message_blocks_text(NULL, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
}

const test_case rich_messages_tests[] = {
    { "rich messages: the vectors of blocks", the_vectors_of_blocks },
    { "rich messages: the vectors of links", the_vectors_of_links },
    { "rich messages: the vectors of what is shown", the_vectors_of_what_is_shown },
    { "rich messages: the vectors of images", the_vectors_of_images },
    { "rich messages: over the app's callbacks", over_callbacks },
    { "rich messages: in memory", in_memory },
    { "rich messages: over blobs", over_blobs },
    { "rich messages: from the app's own page", from_the_app_s_own_page },
    { "rich messages: what the owner turns off", what_the_owner_turns_off },
    { "rich messages: what a store cannot keep", what_a_store_cannot_keep },
    { "rich messages: a failing store", a_failing_store },
    { "messages: to the consoles that telemetry chose, over the app's callbacks", chosen_over_callbacks },
    { "messages: to the consoles that telemetry chose, over the library's own",
        chosen_over_the_library_s_own },
    { "rich messages: what a content refuses", what_a_content_refuses },
};
const size_t rich_messages_test_count = sizeof(rich_messages_tests) / sizeof(rich_messages_tests[0]);
