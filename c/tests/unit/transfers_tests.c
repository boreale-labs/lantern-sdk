/* What slows a download (SPEC.md § 5.10, § 6.7) through the C API: the vectors of
 * spec/vectors/transfers.json, a server that says later to a client that waits or not, and the section
 * `transfers` of telemetry (a mirror's pace: sources_tests.c). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"
#include "vectors.h"

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))
#define ORIGIN "https://shelf.example.org"
#define HELLO                                                                                                \
    "{\"schema\":1,\"uid\":\"6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14\",\"name\":\"Living room shelf\","         \
    "\"base\":\"/api/lantern\",\"versions\":[1],\"platforms\":[\"switch\"],\"account\":{\"state\":"          \
    "\"active\",\"scopes\":[\"library\",\"account\"],\"bound\":false},\"features\":{\"library\":1,"          \
    "\"account\":1,\"telemetry\":1},\"telemetry\":{\"sections\":[\"apps\",\"transfers\"],"                   \
    "\"uses\":[\"view\"]}}"

/* L-6.7-7 */
static void the_vectors_of_pace(void)
{
    for (size_t i = 0; i < COUNT(pace_cases); ++i)
    {
        const pace_case* c = &pace_cases[i];
        lantern_pace pace  = { 9, 9, 9 };
        const bool read    = lantern_read_pace(c->header, c->header == NULL ? 0 : strlen(c->header), &pace);
        if (read != (c->reads.word != LANTERN_PACE_NONE) || pace.word != c->reads.word
            || pace.on != c->reads.on || pace.ends_in != c->reads.ends_in)
            test_fail(__FILE__, __LINE__, c->name);
    }
    CHECK(lantern_read_pace("busy", 4, NULL));
}

/* L-5.10-60, L-5.10-62 */
static void the_vectors_of_causes(void)
{
    for (size_t i = 0; i < COUNT(cause_cases); ++i)
    {
        const cause_case* c      = &cause_cases[i];
        lantern_slow_cause cause = -1;
        const bool slowed        = lantern_download_slowed_by(&c->download, &cause);
        if (slowed != (c->cause >= 0) || cause != c->cause)
            test_fail(__FILE__, __LINE__, c->name);
    }
    lantern_measured_download one = { 0 };
    one.bytes                     = 200000000;
    one.lasted_ms                 = 60000;
    CHECK(lantern_download_counts(&one));
    --one.lasted_ms;
    CHECK(!lantern_download_counts(&one));
    one.lasted_ms = UINT64_MAX; /* a clock that went wrong */
    --one.bytes;
    CHECK(!lantern_download_counts(&one));
    one.spent_ms[LANTERN_SLOW_STORAGE] = UINT64_MAX;
    lantern_slow_cause cause           = -1;
    CHECK(lantern_download_slowed_by(&one, &cause) && cause == LANTERN_SLOW_STORAGE);
    CHECK(!lantern_download_counts(NULL) && !lantern_download_slowed_by(NULL, &cause));

    CHECK(strcmp(lantern_slow_cause_word(LANTERN_SLOW_NETWORK), "network") == 0);
    CHECK(strcmp(lantern_slow_cause_word(LANTERN_SLOW_STORAGE), "storage") == 0);
    CHECK(strcmp(lantern_slow_cause_word(LANTERN_SLOW_CAUSES), "") == 0);
    CHECK(strcmp(lantern_slow_cause_word(-1), "") == 0);
    lantern_pace pace = { LANTERN_PACE_NONE, LANTERN_PACE_ON_UNSAID, 0 };
    CHECK(lantern_slow_cause_of(NULL) == LANTERN_SLOW_NETWORK);
    CHECK(lantern_slow_cause_of(&pace) == LANTERN_SLOW_NETWORK);
    pace.word = LANTERN_PACE_LIMITED;
    CHECK(lantern_slow_cause_of(&pace) == LANTERN_SLOW_LIMITED);
    pace.word = LANTERN_PACE_COLD;
    CHECK(lantern_slow_cause_of(&pace) == LANTERN_SLOW_COLD);
}

static lantern_telemetry_draft* new_draft(const lantern_allocator* allocator)
{
    lantern_client_app_input app   = LANTERN_INIT(lantern_client_app_input);
    app.name                       = "Shelf";
    app.version                    = "1.4.2";
    lantern_telemetry_draft* draft = NULL;
    lantern_error error            = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_telemetry_draft_create(&app, allocator, &draft, &error), LANTERN_OK, &error);
    return draft;
}

static const lantern_telemetry_transfers* transfers_of(const lantern_telemetry_draft* draft)
{
    return lantern_telemetry_get_transfers(lantern_telemetry_draft_document(draft));
}

static bool same_causes(const lantern_telemetry_slowed_by* got, const uint64_t* want)
{
    uint64_t counts[LANTERN_SLOW_CAUSES] = { 0 };
    lantern_telemetry_slowed_by_get_network(got, &counts[LANTERN_SLOW_NETWORK]);
    lantern_telemetry_slowed_by_get_limited(got, &counts[LANTERN_SLOW_LIMITED]);
    lantern_telemetry_slowed_by_get_busy(got, &counts[LANTERN_SLOW_BUSY]);
    lantern_telemetry_slowed_by_get_cold(got, &counts[LANTERN_SLOW_COLD]);
    lantern_telemetry_slowed_by_get_processing(got, &counts[LANTERN_SLOW_PROCESSING]);
    lantern_telemetry_slowed_by_get_storage(got, &counts[LANTERN_SLOW_STORAGE]);
    return memcmp(counts, want, sizeof(counts)) == 0;
}

static bool same_group(const lantern_telemetry_transfer_group* got, const transfer_group* want)
{
    const lantern_str link    = lantern_telemetry_transfer_group_get_link(got);
    const lantern_str storage = lantern_telemetry_transfer_group_get_storage(got);
    uint64_t number           = 0;
    bool same                 = test_str_eq(link, want->link) && test_str_eq(storage, want->storage)
        && lantern_telemetry_transfer_group_get_bars(got, &number) == (want->bars >= 0)
        && (want->bars < 0 || number == (uint64_t)want->bars);
    same = lantern_telemetry_transfer_group_get_downloads(got, &number) && number == want->downloads && same;
    same = lantern_telemetry_transfer_group_get_rate(got, &number) && number == want->rate && same;
    return same_causes(lantern_telemetry_transfer_group_get_slowed_by(got), want->slowed_by) && same;
}

/* L-5.10-60, L-5.10-61 and L-5.10-62 */
static void the_vectors_of_sections(void)
{
    counting_allocator counter        = { 0 };
    const lantern_allocator allocator = counting_allocator_make(&counter);
    lantern_telemetry_draft* draft    = new_draft(&allocator);
    lantern_error error               = LANTERN_INIT(lantern_error);
    CHECK(transfers_of(draft) == NULL);
    for (size_t i = 0; i < COUNT(transfers_cases); ++i)
    {
        const transfers_case* c = &transfers_cases[i];
        CHECK_CALL(
            lantern_telemetry_draft_set_transfers(draft, "2026-W52", c->downloads, c->download_count, &error),
            LANTERN_OK, &error);
        const lantern_telemetry_transfers* made = transfers_of(draft);
        CHECK(test_str_eq(lantern_telemetry_transfers_get_first_week(made), "2026-W49"));
        CHECK(test_str_eq(lantern_telemetry_transfers_get_last_week(made), "2026-W52"));
        bool same = lantern_telemetry_transfers_get_groups_count(made) == c->group_count;
        for (size_t g = 0; same && g < c->group_count; ++g)
            same = same_group(lantern_telemetry_transfers_get_groups_at(made, g), &c->groups[g]);
        if (!same)
            test_fail(__FILE__, __LINE__, c->name);
    }
    lantern_telemetry_draft_free(draft);
    CHECK(counter.live == 0);
}

static void a_section_covers_four_weeks(void)
{
    lantern_error error                  = LANTERN_INIT(lantern_error);
    lantern_telemetry_draft* draft       = new_draft(NULL);
    const lantern_measured_download good = { 1000000000, 100000, { 90000 }, "2026-W53",
        LANTERN_TRANSFER_LINK_WIFI, LANTERN_TRANSFER_STORAGE_CARD, true, 2 };
    lantern_measured_download kept[]     = { good, good, good, good };
    kept[1].week                         = "2026-W51";
    kept[2].week                         = "2026-W50"; /* before */
    kept[3].week                         = "2027-W03"; /* after */
    CHECK_CALL(lantern_telemetry_draft_set_transfers(draft, "2027-W01", kept, COUNT(kept), &error),
        LANTERN_OK, &error);
    const lantern_telemetry_transfers* made = transfers_of(draft);
    CHECK(test_str_eq(lantern_telemetry_transfers_get_first_week(made), "2026-W51"));
    CHECK(test_str_eq(lantern_telemetry_transfers_get_last_week(made), "2027-W01"));
    REQUIRE(lantern_telemetry_transfers_get_groups_count(made) == 1);
    uint64_t downloads = 0;
    lantern_telemetry_transfer_group_get_downloads(
        lantern_telemetry_transfers_get_groups_at(made, 0), &downloads);
    CHECK(downloads == 2);

    /* What is wrong is said, and leaves the section as it was */
    kept[1].week = "2026-W60";
    CHECK_STATUS(
        lantern_telemetry_draft_set_transfers(draft, "2027-W01", kept, 2, &error), LANTERN_ERROR_USAGE);
    kept[1]      = good;
    kept[1].bars = 4;
    CHECK_STATUS(
        lantern_telemetry_draft_set_transfers(draft, "2027-W01", kept, 2, &error), LANTERN_ERROR_USAGE);
    kept[1]      = good;
    kept[1].link = 3;
    CHECK_STATUS(
        lantern_telemetry_draft_set_transfers(draft, "2027-W01", kept, 2, &error), LANTERN_ERROR_USAGE);
    kept[1]         = good;
    kept[1].storage = -1;
    CHECK_STATUS(
        lantern_telemetry_draft_set_transfers(draft, "2027-W01", kept, 2, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_telemetry_draft_set_transfers(draft, NULL, kept, 1, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_telemetry_draft_set_transfers(draft, "2027-W01", NULL, 1, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_telemetry_draft_set_transfers(NULL, "2027-W01", kept, 1, &error), LANTERN_ERROR_USAGE);
    CHECK(lantern_telemetry_transfers_get_groups_count(transfers_of(draft)) == 1);
    lantern_telemetry_draft_free(draft);
}

static void it_leaves_for_a_user_who_agreed_to_it(void)
{
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_handshake* handshake = NULL;
    lantern_random* random       = NULL;
    lantern_telemetry_plan* plan = NULL;
    CHECK_CALL(
        lantern_read_handshake(HELLO, strlen(HELLO), NULL, NULL, &handshake, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_random_create_system(NULL, &random, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_plan_telemetry(handshake, NULL, NULL, &plan, &error), LANTERN_OK, &error);
    lantern_telemetry_choice ask = LANTERN_INIT(lantern_telemetry_choice);
    CHECK(lantern_telemetry_plan_ask(plan, &ask));
    CHECK(ask.sections == (LANTERN_TELEMETRY_SECTION_APPS | LANTERN_TELEMETRY_SECTION_TRANSFERS));
    const uint32_t ticked[] = { LANTERN_TELEMETRY_SECTION_TRANSFERS, LANTERN_TELEMETRY_SECTION_APPS };
    for (size_t i = 0; i < COUNT(ticked); ++i)
    {
        lantern_telemetry_agreement* agreed = NULL;
        lantern_telemetry_plan* then        = NULL;
        CHECK_CALL(lantern_telemetry_plan_answer(
                       plan, ticked[i], LANTERN_TELEMETRY_USE_VIEW, random, NULL, &agreed, &error),
            LANTERN_OK, &error);
        CHECK_CALL(lantern_plan_telemetry(handshake, agreed, NULL, &then, &error), LANTERN_OK, &error);
        lantern_telemetry_draft* draft = new_draft(NULL);
        CHECK_STATUS(lantern_telemetry_draft_set_apps(draft, NULL, 0, &error), LANTERN_OK);
        CHECK_STATUS(lantern_telemetry_draft_set_transfers(draft, "2026-W52", NULL, 0, &error), LANTERN_OK);
        bool may_send = false;
        CHECK_CALL(lantern_telemetry_plan_prepare(then, draft, &may_send, &error), LANTERN_OK, &error);
        CHECK(may_send);
        CHECK((transfers_of(draft) != NULL) == (ticked[i] == LANTERN_TELEMETRY_SECTION_TRANSFERS));
        lantern_telemetry_draft_free(draft);
        lantern_telemetry_plan_free(then);
        lantern_telemetry_agreement_free(agreed);
    }
    lantern_telemetry_plan_free(plan);
    lantern_random_free(random);
    lantern_handshake_free(handshake);
}

/* A server of one file, and what the client's watch hears */
typedef struct shelf
{
    fake_server server;
    counting_allocator counter;
    lantern_allocator allocator;
    lantern_transport* transport;
    lantern_pace_watch* watch;
    lantern_client* client;
    lantern_pace_heard first;
    lantern_pace_heard last;
    int heard;
    uint64_t waited;
    uint32_t longest; /* of one pause */
    uint64_t gives_up; /* once it waited this long; 0: never */
    bool released;
    lantern_server_maintenance* shared; /* what its clients share; NULL: nothing */
    bool waits; /* for the end of a maintenance */
    int asked; /* whether it does */
    char said[64];
    uint64_t retry;
    lantern_server_line* line; /* the line its files wait in; NULL: none */
    bool leaves; /* the line, once asked */
    bool silent; /* the app's watch has nothing of a line */
    int places; /* how many were heard */
    uint64_t position;
    uint64_t wait;
} shelf;

static const char frost[] = "the bytes of Frostline Tales";

static void shelf_heard(void* user, const lantern_pace_heard* said)
{
    shelf* s = user;
    if (s->heard++ == 0)
        s->first = *said;
    s->last = *said;
}

static bool shelf_pause(void* user, uint32_t milliseconds)
{
    shelf* s = user;
    s->waited += milliseconds;
    if (milliseconds > s->longest)
        s->longest = milliseconds;
    return s->gives_up == 0 || s->waited < s->gives_up;
}

static bool shelf_maintenance(void* user, const lantern_maintenance* said)
{
    shelf* s = user;
    ++s->asked;
    (void)snprintf(s->said, sizeof(s->said), "%s", lantern_maintenance_get_text(said).data);
    (void)lantern_maintenance_get_retry(said, &s->retry);
    return s->waits;
}

static bool shelf_queued(void* user, const lantern_queue_place* place)
{
    shelf* s = user;
    ++s->places;
    (void)snprintf(s->said, sizeof(s->said), "%s", lantern_queue_place_get_state(place).data);
    (void)lantern_queue_place_get_position(place, &s->position);
    (void)lantern_queue_place_get_wait(place, &s->wait);
    return !s->leaves;
}

static void shelf_released(void* user)
{
    ((shelf*)user)->released = true;
}

static bool shelf_open(shelf* s, bool watched, bool pauses, uint32_t longest_wait_s)
{
    memset(s, 0, sizeof(*s));
    fake_init(&s->server, ORIGIN);
    s->allocator                     = counting_allocator_make(&s->counter);
    s->transport                     = fake_transport(&s->server, &s->allocator);
    lantern_error error              = LANTERN_INIT(lantern_error);
    lantern_pace_callbacks callbacks = LANTERN_INIT(lantern_pace_callbacks);
    callbacks.user                   = s;
    callbacks.heard                  = shelf_heard;
    callbacks.pause                  = pauses ? shelf_pause : NULL;
    callbacks.release                = shelf_released;
    callbacks.maintenance            = shelf_maintenance;
    lantern_client_config config     = LANTERN_INIT(lantern_client_config);
    config.origin                    = ORIGIN;
    config.user_agent                = "LanternCTests/0.6";
    config.transport                 = s->transport;
    config.allocator                 = &s->allocator;
    config.longest_wait_s            = longest_wait_s;
    if (!CHECK_CALL(
            lantern_pace_watch_create(&callbacks, &s->allocator, &s->watch, &error), LANTERN_OK, &error))
        return false;
    config.pace = watched ? s->watch : NULL;
    return CHECK_CALL(lantern_client_create(&config, &s->client, &error), LANTERN_OK, &error);
}

static void shelf_close(shelf* s)
{
    lantern_client_free(s->client);
    lantern_pace_watch_free(s->watch);
    lantern_transport_free(s->transport);
    CHECK(s->released && s->counter.live == 0);
}

/* A 429 (or a 503) once, before the file */
static void later(shelf* s, uint16_t status, const char* seconds)
{
    fake_route* route = fake_add(&s->server, "GET", "/f_frost", status, "");
    route->times      = 1;
    fake_header(route, "Lantern-Pace", "busy");
    fake_header(route, "Retry-After", seconds);
}

static lantern_status take(shelf* s, lantern_error* error)
{
    fake_route* route = fake_add(&s->server, "GET", "/f_frost", 200, frost);
    fake_header(route, "Lantern-Pace", "limited;on=account;for=12600");
    lantern_download_target target = LANTERN_INIT(lantern_download_target);
    target.url                     = "/f_frost";
    target.size                    = strlen(frost);
    lantern_sha256((const uint8_t*)frost, strlen(frost), target.sha256);
    lantern_download_state* state = NULL;
    CHECK_CALL(lantern_download_state_create(&s->allocator, &state, error), LANTERN_OK, error);
    memory_sink sink;
    lantern_download_sink* out  = memory_sink_make(&sink);
    const lantern_status status = lantern_client_download(s->client, &target, state, out, error);
    if (status == LANTERN_OK)
        CHECK(sink.size == strlen(frost) && memcmp(sink.bytes, frost, sink.size) == 0);
    lantern_download_sink_free(out);
    memory_sink_clear(&sink);
    lantern_download_state_free(state);
    return status;
}

/* Annex B.2 */
static void a_server_that_says_later_is_waited_for(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    shelf s;
    if (shelf_open(&s, true, true, 0))
    {
        later(&s, 429, "7");
        later(&s, 503, "7");
        CHECK_CALL(take(&s, &error), LANTERN_OK, &error);
        CHECK(s.waited >= 14000 && s.waited < 20000 && s.longest <= 200);
        CHECK(s.first.struct_size == sizeof(s.first));
        CHECK(s.first.from == LANTERN_BYTES_FROM_SERVER && s.first.wait_ms >= 7000);
        CHECK(s.first.pace.word == LANTERN_PACE_BUSY);
        /* Then its bytes begin */
        uint8_t digest[32];
        lantern_sha256((const uint8_t*)frost, strlen(frost), digest);
        CHECK(memcmp(s.last.file, digest, 32) == 0 && s.last.wait_ms == 0);
        CHECK(s.last.pace.word == LANTERN_PACE_LIMITED && s.last.pace.on == LANTERN_PACE_ON_ACCOUNT);
        CHECK(s.last.pace.ends_in == 12600);
    }
    shelf_close(&s);
    /* It sleeps by itself */
    if (shelf_open(&s, true, false, 0))
    {
        later(&s, 429, "1");
        CHECK_CALL(take(&s, &error), LANTERN_OK, &error);
        CHECK(s.heard >= 2 && s.waited == 0);
    }
    shelf_close(&s);
}

static void a_wait_ends_with_its_user_or_its_time(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    shelf s;
    if (shelf_open(&s, true, true, 0))
    {
        s.gives_up = 1000;
        later(&s, 429, "7");
        CHECK_STATUS(take(&s, &error), LANTERN_ERROR_USAGE);
        CHECK(s.waited == 1000);
    }
    shelf_close(&s);
    /* Longer than the app allows, or with nobody to cancel it: its error, at once */
    for (int watched = 0; watched < 2; ++watched)
    {
        if (shelf_open(&s, watched != 0, true, 5))
        {
            later(&s, 429, "7");
            CHECK(take(&s, &error) < 0);
            CHECK(error.http_status == 429 && error.retry_after == 7);
            CHECK(s.waited == 0 && s.heard == 0);
        }
        shelf_close(&s);
    }
    lantern_pace_callbacks nothing = LANTERN_INIT(lantern_pace_callbacks);
    lantern_pace_watch* watch      = NULL;
    CHECK_STATUS(lantern_pace_watch_create(&nothing, NULL, &watch, &error), LANTERN_ERROR_USAGE);
    CHECK(watch == NULL);
    lantern_pace_watch_free(NULL);
}

#define CLOSED                                                                                               \
    "\"maintenance\":{\"active\":true,\"text\":\"The shelf moves to a larger disk.\",\"retry\":1,"           \
    "\"open\":[\"events\"]}"
#define OPEN_SHELF                                                                                           \
    "{\"schema\":1,\"uid\":\"3f6c1a52-8d0e-4b7a-9c21-5e4d7a1b2c3d\",\"name\":\"Harbour shelf\","             \
    "\"base\":\"/api/lantern\",\"versions\":[1],\"platforms\":[\"switch\"],"                                 \
    "\"account\":{\"state\":\"active\",\"scopes\":[\"library\"],\"bound\":false},"                           \
    "\"features\":{\"library\":1,\"titles\":1,\"changes\":1,\"events\":1,\"queue\":1},"                      \
    "\"auth\":{\"bearer_only\":true,\"skew\":300}"

/* The handshake, then the file refused once: its maintenance is over when the handshake is read again */
static void closed_for_a_second(shelf* s)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    fake_add(&s->server, "GET", "/.well-known/lantern", 200, OPEN_SHELF "}");
    lantern_handshake* handshake = NULL;
    CHECK_CALL(lantern_client_handshake(s->client, &handshake, &error), LANTERN_OK, &error);
    lantern_handshake_free(handshake);
    fake_route* route = fake_problem(&s->server, "GET", "/f_frost", 503,
        "{\"schema\":1,\"title\":\"Maintenance\",\"status\":503,\"code\":\"maintenance\"," CLOSED "}");
    route->times      = 1;
    fake_header(route, "Retry-After", "1");
}

/* L-4.4-18 */
static void a_maintenance_is_waited_for_when_the_app_says_so(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    shelf s;
    /* The library sleeps, and longest_wait_s does not count */
    if (shelf_open(&s, true, false, 1))
    {
        closed_for_a_second(&s);
        s.waits = true;
        CHECK_CALL(take(&s, &error), LANTERN_OK, &error);
        CHECK(s.asked >= 1 && s.retry == 1);
        CHECK(strcmp(s.said, "The shelf moves to a larger disk.") == 0);
        CHECK(s.first.from == LANTERN_BYTES_FROM_SERVER && s.first.wait_ms > 0);
        CHECK(s.last.wait_ms == 0);
        CHECK(!lantern_client_handshake_due(s.client, NULL));
    }
    shelf_close(&s);
    /* Its user cancels */
    if (shelf_open(&s, true, true, 0))
    {
        closed_for_a_second(&s);
        s.waits    = true;
        s.gives_up = 400;
        CHECK_STATUS(take(&s, &error), LANTERN_ERROR_USAGE);
        CHECK(s.waited == 400);
    }
    shelf_close(&s);
}

/* L-4.4-16, L-4.4-17 */
static void a_maintenance_is_an_error_otherwise(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    for (int watched = 0; watched < 2; ++watched)
    {
        shelf s;
        if (shelf_open(&s, watched != 0, true, 0))
        {
            lantern_maintenance* said = NULL;
            uint64_t due              = 7;
            CHECK_STATUS(lantern_client_maintenance(s.client, &said, &error), LANTERN_ABSENT);
            CHECK(said == NULL);
            CHECK(!lantern_client_handshake_due(s.client, &due) && due == 7);
            closed_for_a_second(&s);
            const int before = s.server.requests;
            for (int i = 0; i < 3; ++i)
            {
                CHECK(take(&s, &error) < 0);
                CHECK(error.code == LANTERN_CODE_MAINTENANCE && error.retry_after == 1);
            }
            CHECK(s.server.requests == before + 1); /* it is not asked again before it is time */
            CHECK(s.waited == 0 && s.asked == (watched != 0 ? 3 : 0));
            CHECK_CALL(lantern_client_maintenance(s.client, &said, &error), LANTERN_OK, &error);
            bool active = false;
            CHECK(lantern_maintenance_get_active(said, &active) && active);
            CHECK(strcmp(lantern_maintenance_get_text(said).data, "The shelf moves to a larger disk.") == 0);
            CHECK(lantern_maintenance_get_open_count(said) == 1);
            CHECK(lantern_client_handshake_due(s.client, &due) && due <= 1000);
            lantern_maintenance_free(said);
        }
        shelf_close(&s);
    }
    lantern_maintenance* said = NULL;
    CHECK_STATUS(lantern_client_maintenance(NULL, &said, &error), LANTERN_ERROR_USAGE);
    CHECK(!lantern_client_handshake_due(NULL, NULL));
    lantern_maintenance_free(NULL);
}

static void the_clients_of_a_server_share_its_maintenance(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    shelf s;
    if (shelf_open(&s, true, true, 0))
    {
        CHECK_CALL(lantern_server_maintenance_create(&s.allocator, &s.shared, &error), LANTERN_OK, &error);
        lantern_client* clients[2]   = { NULL, NULL };
        lantern_client_config config = LANTERN_INIT(lantern_client_config);
        config.origin                = ORIGIN;
        config.user_agent            = "LanternCTests/0.6";
        config.transport             = s.transport;
        config.allocator             = &s.allocator;
        config.maintenance           = s.shared;
        for (size_t i = 0; i < 2; ++i)
            CHECK_CALL(lantern_client_create(&config, &clients[i], &error), LANTERN_OK, &error);
        fake_add(&s.server, "GET", "/.well-known/lantern", 200, OPEN_SHELF "," CLOSED "}");
        lantern_handshake* handshake = NULL;
        CHECK_CALL(lantern_client_handshake(clients[0], &handshake, &error), LANTERN_OK, &error);
        lantern_handshake_free(handshake);
        /* The other one read nothing, and knows */
        lantern_maintenance* said = NULL;
        CHECK_CALL(lantern_client_maintenance(clients[1], &said, &error), LANTERN_OK, &error);
        lantern_maintenance_free(said);
        CHECK(lantern_client_handshake_due(clients[1], NULL));
        /* One that has its own does not */
        CHECK_STATUS(lantern_client_maintenance(s.client, &said, &error), LANTERN_ABSENT);
        lantern_client_free(clients[0]);
        lantern_client_free(clients[1]);
        lantern_server_maintenance_free(s.shared);
    }
    shelf_close(&s);
    CHECK_STATUS(lantern_server_maintenance_create(NULL, NULL, &error), LANTERN_ERROR_USAGE);
    lantern_server_maintenance_free(NULL);
}

#define PLACE "\"state\":\"waiting\",\"position\":4,\"wait\":380,\"retry\":1,\"keep\":120,\"passes\":2"

/* A shelf whose files wait in a line, its handshake read; the place is given back in the end */
static bool shelf_lined(shelf* s, bool silent)
{
    if (!shelf_open(s, true, true, 1))
        return false;
    lantern_error error = LANTERN_INIT(lantern_error);
    lantern_client_free(s->client);
    lantern_pace_watch_free(s->watch);
    s->client                        = NULL;
    s->watch                         = NULL;
    lantern_pace_callbacks callbacks = LANTERN_INIT(lantern_pace_callbacks);
    callbacks.user                   = s;
    callbacks.heard                  = shelf_heard;
    callbacks.pause                  = shelf_pause;
    callbacks.queued                 = silent ? NULL : shelf_queued;
    lantern_client_config config     = LANTERN_INIT(lantern_client_config);
    config.origin                    = ORIGIN;
    config.user_agent                = "LanternCTests/0.6";
    config.transport                 = s->transport;
    config.allocator                 = &s->allocator;
    config.longest_wait_s            = 1;
    CHECK_CALL(lantern_server_line_create(&s->allocator, &s->line, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_pace_watch_create(&callbacks, &s->allocator, &s->watch, &error), LANTERN_OK, &error);
    config.pace = s->watch;
    config.line = s->line;
    if (!CHECK_CALL(lantern_client_create(&config, &s->client, &error), LANTERN_OK, &error))
        return false;
    fake_add(&s->server, "GET", "/.well-known/lantern", 200, OPEN_SHELF "}");
    lantern_handshake* handshake = NULL;
    CHECK_CALL(lantern_client_handshake(s->client, &handshake, &error), LANTERN_OK, &error);
    lantern_handshake_free(handshake);
    fake_add(&s->server, "DELETE", "/api/lantern/v1/queue", 204, "");
    CHECK(lantern_client_offers(s->client, LANTERN_FAMILY_QUEUE) == 1);
    return true;
}

static void shelf_unlined(shelf* s)
{
    lantern_client_free(s->client);
    s->client = NULL;
    lantern_server_line_free(s->line);
    shelf_close(s);
}

static void queued_once(shelf* s)
{
    fake_route* route = fake_problem(&s->server, "GET", "/f_frost", 503,
        "{\"schema\":1,\"title\":\"Wait\",\"status\":503,\"code\":\"queued\",\"queue\":{" PLACE "}}");
    route->times      = 1;
    fake_header(route, "Retry-After", "1");
    fake_add(&s->server, "GET", "/api/lantern/v1/queue", 200, "{\"schema\":1,\"state\":\"turn\"}");
}

/* L-25.5-1, L-25.5-2 */
static void a_file_waits_for_its_turn(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    for (int silent = 0; silent < 2; ++silent)
    {
        shelf s;
        if (shelf_lined(&s, silent != 0))
        {
            queued_once(&s);
            CHECK_CALL(take(&s, &error), LANTERN_OK, &error);
            CHECK(s.waited >= 800); /* `retry`, and never sooner */
            CHECK(s.places >= 1 - silent && s.last.wait_ms == 0);
            if (silent == 0)
                CHECK(strcmp(s.said, "waiting") == 0 && s.position == 4 && s.wait == 380);
        }
        shelf_unlined(&s);
    }
}

/* L-25.5-6 */
static void a_file_that_no_longer_waits_gives_its_place_back(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    shelf s;
    if (shelf_lined(&s, false))
    {
        queued_once(&s);
        s.leaves         = true;
        const int before = s.server.requests;
        CHECK(take(&s, &error) < 0);
        CHECK(error.code == LANTERN_CODE_QUEUED && error.http_status == 503);
        CHECK(s.places == 1 && s.waited == 0);
        CHECK(s.server.requests == before + 2); /* the file, then DELETE */
    }
    shelf_unlined(&s);
}

static void a_place_is_read_and_moved(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    shelf s;
    if (shelf_lined(&s, false))
    {
        lantern_queue_place* place                                                                  = NULL;
        uint64_t passes                                                                             = 0;
        fake_add(&s.server, "GET", "/api/lantern/v1/queue", 200, "{\"schema\":1," PLACE "}")->times = 1;
        CHECK_CALL(lantern_client_queue_place(s.client, &place, &error), LANTERN_OK, &error);
        CHECK(strcmp(lantern_queue_place_get_state(place).data, "waiting") == 0);
        CHECK(lantern_queue_place_get_passes(place, &passes) && passes == 2);
        lantern_queue_place_free(place);
        fake_add(&s.server, "GET", "/api/lantern/v1/queue", 200, "{\"schema\":1,\"state\":\"asleep\"}");
        CHECK_STATUS(lantern_client_queue_place(s.client, &place, &error), LANTERN_ABSENT);
        CHECK(place == NULL);

        fake_add(
            &s.server, "PUT", "/api/lantern/v1/queue/pass", 200, "{\"schema\":1," PLACE ",\"priority\":true}")
            ->times
            = 1;
        CHECK_CALL(lantern_client_use_queue_pass(s.client, &place, &error), LANTERN_OK, &error);
        bool priority = false;
        CHECK(lantern_queue_place_get_priority(place, &priority) && priority);
        lantern_queue_place_free(place);
        fake_problem(&s.server, "PUT", "/api/lantern/v1/queue/pass", 409,
            "{\"schema\":1,\"title\":\"No pass left\",\"status\":409,\"code\":\"conflict\"}");
        CHECK(lantern_client_use_queue_pass(s.client, &place, &error) < 0);
        CHECK(place == NULL && error.code == LANTERN_CODE_CONFLICT);
        CHECK_CALL(lantern_client_leave_queue(s.client, &error), LANTERN_OK, &error);

        CHECK_STATUS(lantern_client_queue_place(s.client, NULL, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_use_queue_pass(NULL, &place, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_client_leave_queue(NULL, &error), LANTERN_ERROR_USAGE);
    }
    shelf_unlined(&s);
    CHECK_STATUS(lantern_server_line_create(NULL, NULL, &error), LANTERN_ERROR_USAGE);
    lantern_server_line_free(NULL);
}

const test_case transfers_tests[] = {
    { "transfers: what a client reads of Lantern-Pace, by the vectors", the_vectors_of_pace },
    { "transfers: the cause of a download, by the vectors", the_vectors_of_causes },
    { "transfers: the groups of a section, by the vectors", the_vectors_of_sections },
    { "transfers: a section covers this week and the three before", a_section_covers_four_weeks },
    { "transfers: the section leaves for a user who agreed to it", it_leaves_for_a_user_who_agreed_to_it },
    { "client: a server that says later is waited for (Annex B.2)", a_server_that_says_later_is_waited_for },
    { "client: a wait ends with its user or its time", a_wait_ends_with_its_user_or_its_time },
    { "client: a maintenance is waited for when the app says so (L-4.4-18)",
        a_maintenance_is_waited_for_when_the_app_says_so },
    { "client: a maintenance is an error otherwise (L-4.4-16)", a_maintenance_is_an_error_otherwise },
    { "client: the clients of a server share its maintenance",
        the_clients_of_a_server_share_its_maintenance },
    { "client: a file waits for its turn (L-25.5-2)", a_file_waits_for_its_turn },
    { "client: a file that no longer waits gives its place back (L-25.5-6)",
        a_file_that_no_longer_waits_gives_its_place_back },
    { "client: a place in the line is read and moved", a_place_is_read_and_moved },
};
const size_t transfers_test_count = COUNT(transfers_tests);
