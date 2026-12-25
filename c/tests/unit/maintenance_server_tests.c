/* A maintenance (§ 4.4) of a server of the C API (lantern_server_*): what its owner plans, what it says and
 * closes, whom it tells, and the app's own routes. Every name here is made up (Frostline). What it does is
 * tested by the C++ library (cpp/tests/unit/server_maintenance_tests.cpp). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"
#define HELLO "/.well-known/lantern"
#define NOON INT64_C(1798100000)

static lantern_str str_of(const char* text)
{
    const lantern_str out = { text, strlen(text) };
    return out;
}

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
    memset(out, 0x5a, size);
    return LANTERN_OK;
}

typedef struct rig
{
    counting_allocator counter;
    lantern_allocator allocator;
    int64_t now;
    int told;
    bool active;
    uint32_t spread;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_server* server;
} rig;

static int64_t rig_time(void* user)
{
    return ((const rig*)user)->now;
}

static void maintenance_told(void* user, bool active, uint32_t spread)
{
    rig* r = user;
    ++r->told;
    r->active = active;
    r->spread = spread;
}

static bool rig_open(rig* r)
{
    memset(r, 0, sizeof(*r));
    r->now                                    = NOON;
    r->allocator                              = counting_allocator_make(&r->counter);
    lantern_error error                       = LANTERN_INIT(lantern_error);
    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.user                      = r;
    clock_callbacks.unix_seconds              = rig_time;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.platforms                       = one_platform;
    callbacks.apps                            = no_apps;
    callbacks.file                            = no_file;
    lantern_server_options options            = LANTERN_INIT(lantern_server_options);
    options.uid                               = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                              = "Frostline shelf";
    options.base                              = BASE;
    options.events                            = true;
    options.maintenance_told                  = maintenance_told;
    options.maintenance_user                  = r;
    return CHECK_CALL(lantern_random_create(&random_callbacks, &r->allocator, &r->random, &error), LANTERN_OK,
               &error)
        && CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_server_create(
                          &options, r->library, r->random, r->clock, &r->allocator, &r->server, &error),
            LANTERN_OK, &error);
}

static void rig_close(rig* r)
{
    lantern_server_free(r->server);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

static lantern_server_request request_of(const char* target)
{
    lantern_server_request request = LANTERN_INIT(lantern_server_request);
    request.method                 = str_of("GET");
    request.target                 = str_of(target);
    request.scheme                 = str_of("https");
    request.remote                 = str_of("192.0.2.10");
    return request;
}

static lantern_server_response* get(const rig* r, const char* target)
{
    const lantern_server_request request = request_of(target);
    lantern_server_response* response    = NULL;
    lantern_error error                  = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_server_handle(r->server, &request, &response, &error), LANTERN_OK, &error);
    return response;
}

static bool says(const lantern_server_response* response, const char* part)
{
    const lantern_str body = lantern_server_response_body(response);
    char text[8192];
    if (body.size >= sizeof(text))
        return false;
    memcpy(text, body.data, body.size);
    text[body.size] = '\0';
    return strstr(text, part) != NULL;
}

/* The status of `target`, whose body says `part` (NULL: anything). */
static uint16_t status_of(const rig* r, const char* target, const char* part)
{
    lantern_server_response* response = get(r, target);
    const uint16_t status             = lantern_server_response_status(response);
    CHECK(part == NULL || says(response, part));
    lantern_server_response_free(response);
    return status;
}

static void it_is_planned_begins_and_ends(void)
{
    rig r;
    if (!rig_open(&r))
        return;
    lantern_error error = LANTERN_INIT(lantern_error);
    bool active         = true;
    int64_t start       = -1;
    int64_t end         = -1;
    CHECK(!lantern_server_planned_maintenance(r.server, &active, &start, &end));
    CHECK(!active && start == 0 && end == 0);

    const lantern_localized_text texts[] = { { "en", "A larger disk." }, { "fr", "Un disque." } };
    lantern_planned_maintenance plan     = LANTERN_INIT(lantern_planned_maintenance);
    plan.start                           = NOON + 60;
    plan.end                             = NOON + 1200;
    plan.texts                           = texts;
    plan.text_count                      = 2;
    plan.spread                          = 300;
    CHECK_CALL(lantern_server_plan_maintenance(r.server, &plan, &start, &error), LANTERN_OK, &error);
    CHECK(start == NOON + 60);
    CHECK(r.told == 1 && !r.active && r.spread == 300);
    CHECK(status_of(&r, BASE "/v1/apps", NULL) == 200);
    CHECK(status_of(&r, HELLO, "\"maintenance\":{\"active\":false,") == 200);

    r.now += 60;
    lantern_server_follow_maintenance(r.server);
    CHECK(r.told == 2 && r.active);
    CHECK(lantern_server_planned_maintenance(r.server, &active, &start, &end));
    CHECK(active && start == NOON + 60 && end == NOON + 1200);
    CHECK(lantern_server_planned_maintenance(r.server, NULL, NULL, NULL));
    CHECK(status_of(&r, HELLO, "\"open\":[\"events\"],\"text\":\"A larger disk.\"") == 200);
    CHECK(status_of(&r, BASE "/v1/apps", "\"code\":\"maintenance\"") == 503);

    r.now = NOON + 1200;
    CHECK(status_of(&r, BASE "/v1/apps", NULL) == 200);
    CHECK(r.told == 3 && !r.active);
    CHECK(!lantern_server_planned_maintenance(r.server, NULL, NULL, NULL));

    /* Now, for a day, and nothing open; then called off */
    const char* none[1]             = { NULL };
    lantern_planned_maintenance now = LANTERN_INIT(lantern_planned_maintenance);
    now.open                        = none;
    now.text                        = "Back soon.";
    CHECK_CALL(lantern_server_plan_maintenance(r.server, &now, &start, &error), LANTERN_OK, &error);
    CHECK(start == NOON + 1200);
    CHECK(r.active && r.spread == 60);
    CHECK(status_of(&r, HELLO, "\"open\":[],\"text\":\"Back soon.\"") == 200);
    lantern_server_stop_maintenance(r.server);
    CHECK(!r.active);
    CHECK(status_of(&r, BASE "/v1/apps", NULL) == 200);
    rig_close(&r);
}

static void what_an_owner_may_not_plan(void)
{
    rig r;
    if (!rig_open(&r))
        return;
    lantern_error error              = LANTERN_INIT(lantern_error);
    lantern_planned_maintenance plan = LANTERN_INIT(lantern_planned_maintenance);
    CHECK(lantern_server_plan_maintenance(NULL, &plan, NULL, &error) == LANTERN_ERROR_USAGE);
    CHECK(lantern_server_plan_maintenance(r.server, NULL, NULL, &error) == LANTERN_ERROR_USAGE);
    plan.spread = 59;
    CHECK(lantern_server_plan_maintenance(r.server, &plan, NULL, &error) == LANTERN_ERROR_USAGE);
    plan.spread     = 0;
    plan.open_count = 1;
    CHECK(lantern_server_plan_maintenance(r.server, &plan, NULL, &error) == LANTERN_ERROR_USAGE);
    const char* unknown[] = { "holograms", NULL };
    plan.open             = unknown;
    CHECK(lantern_server_plan_maintenance(r.server, &plan, NULL, &error) == LANTERN_ERROR_USAGE);
    plan.open_count = 0;
    plan.text_count = 1;
    CHECK(lantern_server_plan_maintenance(r.server, &plan, NULL, &error) == LANTERN_ERROR_USAGE);
    CHECK(!lantern_server_planned_maintenance(r.server, NULL, NULL, NULL));
    lantern_server_stop_maintenance(NULL);
    lantern_server_follow_maintenance(NULL);
    CHECK(!lantern_server_planned_maintenance(NULL, NULL, NULL, NULL));
    CHECK(r.told == 0);
    rig_close(&r);
}

/* What `lantern_server_check_open()` gives for a file of the app's own: 0 when it may be sent. */
static uint16_t check_open(const rig* r, const char* file)
{
    const lantern_server_request request = request_of("/ours/readme");
    lantern_server_response* response    = NULL;
    lantern_error error                  = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_server_check_open(
                   r->server, &request, str_of("library"), str_of(file), 10, &response, &error),
        LANTERN_OK, &error);
    const uint16_t status = response == NULL ? 0 : lantern_server_response_status(response);
    CHECK(response == NULL || says(response, "\"maintenance\":{\"active\":true"));
    lantern_server_response_free(response);
    return status;
}

static void an_app_closes_its_own_routes(void)
{
    rig r;
    if (!rig_open(&r))
        return;
    CHECK(check_open(&r, "readme") == 0);
    lantern_error error              = LANTERN_INIT(lantern_error);
    lantern_planned_maintenance plan = LANTERN_INIT(lantern_planned_maintenance);
    CHECK_CALL(lantern_server_plan_maintenance(r.server, &plan, NULL, &error), LANTERN_OK, &error);
    CHECK(check_open(&r, "readme") == 0); /* begun before */
    CHECK(check_open(&r, "manual") == 503);
    CHECK(check_open(&r, "") == 503);
    plan.no_grace = true;
    CHECK_CALL(lantern_server_plan_maintenance(r.server, &plan, NULL, &error), LANTERN_OK, &error);
    CHECK(check_open(&r, "readme") == 503);
    rig_close(&r);
}

/* A stream outlives the server that gave it, which it no longer tells of anything. */
static void a_stream_says_it(void)
{
    rig r;
    if (!rig_open(&r))
        return;
    lantern_error error               = LANTERN_INIT(lantern_error);
    lantern_server_response* response = get(&r, BASE "/v1/events");
    lantern_str said                  = { NULL, 0 };
    CHECK(lantern_server_response_is_stream(response));
    CHECK(lantern_server_response_step(response, 0, &said, &error));
    lantern_planned_maintenance plan = LANTERN_INIT(lantern_planned_maintenance);
    plan.start                       = NOON;
    plan.end                         = NOON + 5;
    CHECK_CALL(lantern_server_plan_maintenance(r.server, &plan, NULL, &error), LANTERN_OK, &error);
    CHECK(lantern_server_response_step(response, 10, &said, &error));
    const char wanted[] = "event: maintenance\ndata: {\"active\":true,\"schema\":1,\"spread\":60}\n\n";
    CHECK(said.size > sizeof(wanted)
        && memcmp(said.data + said.size - (sizeof(wanted) - 1), wanted, sizeof(wanted) - 1) == 0);
    lantern_server_free(r.server);
    r.server = NULL;
    r.now += 5;
    CHECK(lantern_server_response_step(response, 5010, &said, &error));
    CHECK(said.size > 0 && r.told == 2);
    lantern_server_response_free(response);
    rig_close(&r);
}

const test_case maintenance_server_tests[] = {
    { "maintenance: it is planned, begins and ends (L-4.4-2, L-4.4-3, L-4.4-7, L-4.4-13)",
        it_is_planned_begins_and_ends },
    { "maintenance: what an owner may not plan", what_an_owner_may_not_plan },
    { "maintenance: an app closes its own routes (L-4.4-10)", an_app_closes_its_own_routes },
    { "maintenance: a stream says it, even once the server is freed", a_stream_says_it },
};
const size_t maintenance_server_test_count
    = sizeof(maintenance_server_tests) / sizeof(maintenance_server_tests[0]);
