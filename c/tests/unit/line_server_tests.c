/* The line for the files (§ 25) of a server of the C API (lantern_file_line): what the app's callbacks are
 * asked, and what is said of it. What a server makes of a line is tested by the C++ library
 * (cpp/tests/unit/server_line_tests.cpp). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"
#define HELLO "/.well-known/lantern"
#define FILE_ROUTE BASE "/v1/files/f_tide"
#define FILE_SIZE 1000u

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

static lantern_status zeros(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)user;
    (void)error;
    const uint64_t left = offset < FILE_SIZE ? FILE_SIZE - offset : 0;
    *read               = size < left ? size : (size_t)left;
    memset(out, 0, *read);
    return LANTERN_OK;
}

static lantern_status one_file(void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    if (strcmp(name.data, "f_tide") != 0)
        return LANTERN_OK;
    lantern_file_info info = LANTERN_INIT(lantern_file_info);
    info.size              = FILE_SIZE;
    memset(info.sha256, 7, sizeof(info.sha256));
    lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
    reader.read                          = zeros;
    return lantern_file_sink_set(sink, &info, &reader);
}

static lantern_status fill_random(void* user, uint8_t* out, size_t size)
{
    (void)user;
    memset(out, 0x5a, size);
    return LANTERN_OK;
}

static int64_t noon(void* user)
{
    (void)user;
    return INT64_C(1798100000);
}

/* The line of the tests: one device in it at most. */
typedef struct line_state
{
    lantern_status answer; /* what its callbacks give */
    uint16_t http_status;
    uint32_t retry_after;
    lantern_line_place place; /* where it says the device is */
    char key[80]; /* who asked last */
    char address[64];
    bool anonymous;
    uint8_t sha256[32];
    uint64_t size;
    uint64_t length;
    bool can_wait;
    int asked;
    int left;
    int released;
} line_state;

static lantern_status said(
    line_state* line, const lantern_line_caller* caller, lantern_line_place* place, lantern_error* error)
{
    snprintf(line->key, sizeof(line->key), "%s", caller->key.data);
    snprintf(line->address, sizeof(line->address), "%s", caller->address.data);
    line->anonymous = caller->account.size == 0 && caller->device_id.size == 0;
    if (line->answer < 0)
    {
        snprintf(error->detail, sizeof(error->detail), "Later.");
        error->http_status = line->http_status;
        error->retry_after = line->retry_after;
    }
    else if (place != NULL)
    {
        CHECK(place->struct_size == sizeof(*place) && place->state == LANTERN_PLACE_FREE);
        *place = line->place;
    }
    return line->answer;
}

static lantern_status on_place(void* user, const lantern_line_caller* caller, const lantern_line_file* file,
    lantern_line_place* place, lantern_error* error)
{
    line_state* line = user;
    ++line->asked;
    memcpy(line->sha256, file->sha256, sizeof(line->sha256));
    line->size     = file->size;
    line->length   = file->length;
    line->can_wait = file->can_wait;
    return said(line, caller, place, error);
}

static lantern_status on_look(
    void* user, const lantern_line_caller* caller, lantern_line_place* place, lantern_error* error)
{
    return said(user, caller, place, error);
}

static lantern_status on_leave(void* user, const lantern_line_caller* caller, lantern_error* error)
{
    ++((line_state*)user)->left;
    return said(user, caller, NULL, error);
}

static void on_release(void* user)
{
    ++((line_state*)user)->released;
}

static lantern_file_line_callbacks callbacks_of(line_state* line)
{
    lantern_file_line_callbacks callbacks = LANTERN_INIT(lantern_file_line_callbacks);
    callbacks.user                        = line;
    callbacks.place                       = on_place;
    callbacks.look                        = on_look;
    callbacks.leave                       = on_leave;
    callbacks.use_pass                    = on_look;
    callbacks.release                     = on_release;
    return callbacks;
}

typedef struct rig
{
    counting_allocator counter;
    lantern_allocator allocator;
    line_state state;
    lantern_file_line* line;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_server* server;
} rig;

static bool rig_open(rig* r)
{
    memset(r, 0, sizeof(*r));
    r->state.place                             = LANTERN_INIT(lantern_line_place);
    r->allocator                               = counting_allocator_make(&r->counter);
    lantern_error error                        = LANTERN_INIT(lantern_error);
    lantern_random_callbacks random_callbacks  = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                      = fill_random;
    lantern_clock_callbacks clock_callbacks    = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds               = noon;
    lantern_library_callbacks callbacks        = LANTERN_INIT(lantern_library_callbacks);
    callbacks.platforms                        = one_platform;
    callbacks.apps                             = no_apps;
    callbacks.file                             = one_file;
    const lantern_file_line_callbacks the_line = callbacks_of(&r->state);
    if (!CHECK_CALL(
            lantern_random_create(&random_callbacks, &r->allocator, &r->random, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_file_line_create(&the_line, &r->allocator, &r->line, &error), LANTERN_OK, &error))
        return false;
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                   = "Frostline shelf";
    options.base                   = BASE;
    options.events                 = true;
    options.line                   = r->line;
    return CHECK_CALL(
        lantern_server_create(&options, r->library, r->random, r->clock, &r->allocator, &r->server, &error),
        LANTERN_OK, &error);
}

static void rig_close(rig* r)
{
    lantern_server_free(r->server);
    CHECK(r->state.released == 0);
    lantern_file_line_free(r->line);
    CHECK(r->state.released == 1);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

/* The answer to a client that can wait, from `remote`. */
static lantern_server_response* ask_from(
    const rig* r, const char* method, const char* target, bool waits, const char* remote)
{
    lantern_server_request request    = LANTERN_INIT(lantern_server_request);
    const lantern_header header       = { str_of("Lantern-Queue"), str_of("?1") };
    request.method                    = str_of(method);
    request.target                    = str_of(target);
    request.scheme                    = str_of("https");
    request.remote                    = str_of(remote);
    request.headers                   = &header;
    request.header_count              = waits ? 1 : 0;
    lantern_server_response* response = NULL;
    lantern_error error               = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_server_handle(r->server, &request, &response, &error), LANTERN_OK, &error);
    return response;
}

static bool contains(lantern_str text, const char* part)
{
    char copy[8192];
    if (text.size >= sizeof(copy))
        return false;
    if (text.size != 0)
        memcpy(copy, text.data, text.size);
    copy[text.size] = '\0';
    return strstr(copy, part) != NULL;
}

/* The status of an answer whose body says `part` (NULL: anything). */
static uint16_t status_of(const rig* r, const char* method, const char* target, bool waits, const char* part)
{
    lantern_server_response* response = ask_from(r, method, target, waits, "192.0.2.10");
    const uint16_t status             = lantern_server_response_status(response);
    CHECK(part == NULL || contains(lantern_server_response_body(response), part));
    lantern_server_response_free(response);
    return status;
}

static void who_waits_is_told_its_place(void)
{
    rig r;
    if (!rig_open(&r))
        return;
    CHECK(status_of(&r, "GET", HELLO, false, "\"queue\":1") == 200);
    CHECK(status_of(&r, "GET", FILE_ROUTE, true, NULL) == 200);
    CHECK(r.state.asked == 1 && r.state.can_wait && r.state.anonymous);
    CHECK(r.state.size == FILE_SIZE && r.state.length == FILE_SIZE);
    CHECK(r.state.sha256[0] == 7 && r.state.sha256[31] == 7);
    CHECK(strncmp(r.state.key, "h:", 2) == 0 && strcmp(r.state.address, "192.0.2.10") == 0);

    r.state.place.state      = LANTERN_PLACE_WAITING;
    r.state.place.position   = 3;
    r.state.place.has_wait   = true;
    r.state.place.wait       = 0;
    r.state.place.retry      = 20;
    r.state.place.keep       = 900;
    r.state.place.priority   = true;
    r.state.place.has_passes = true;
    CHECK(status_of(&r, "GET", FILE_ROUTE, true,
              "\"queue\":{\"state\":\"waiting\",\"position\":3,\"wait\":0,\"retry\":20,\"keep\":900,"
              "\"priority\":true,\"passes\":0}")
        == 503);
    /* One that cannot wait gets the bytes, and the app knows */
    CHECK(status_of(&r, "GET", FILE_ROUTE, false, NULL) == 200);
    CHECK(r.state.asked == 3 && !r.state.can_wait);

    /* Only its state: what is not said is left out, but how to wait */
    r.state.place       = LANTERN_INIT(lantern_line_place);
    r.state.place.state = LANTERN_PLACE_WAITING;
    CHECK(
        status_of(&r, "GET", FILE_ROUTE, true, "\"queue\":{\"state\":\"waiting\",\"retry\":60,\"keep\":120}")
        == 503);
    rig_close(&r);
}

static void where_a_device_stands(void)
{
    rig r;
    if (!rig_open(&r))
        return;
    CHECK(status_of(&r, "GET", BASE "/v1/queue", false, "{\"schema\":1,\"state\":\"free\"}") == 200);
    r.state.place.state = LANTERN_PLACE_FULL;
    CHECK(status_of(&r, "GET", BASE "/v1/queue", false, "\"state\":\"full\"") == 200);
    r.state.place.state = LANTERN_PLACE_TURN;
    CHECK(status_of(&r, "GET", BASE "/v1/queue", false, "\"state\":\"turn\"") == 200);
    CHECK(r.state.asked == 0);
    CHECK(status_of(&r, "PUT", BASE "/v1/queue/pass", false, "\"state\":\"turn\"") == 200);
    r.state.answer = LANTERN_ABSENT;
    CHECK(status_of(&r, "PUT", BASE "/v1/queue/pass", false, "\"code\":\"conflict\"") == 409);
    r.state.answer = LANTERN_OK;
    CHECK(status_of(&r, "DELETE", BASE "/v1/queue", false, NULL) == 204);
    CHECK(r.state.left == 1);

    /* Another line, without passes, then none */
    line_state other                      = { .place = LANTERN_INIT(lantern_line_place) };
    lantern_file_line_callbacks no_passes = callbacks_of(&other);
    no_passes.use_pass                    = NULL;
    lantern_file_line* line               = NULL;
    lantern_error error                   = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_file_line_create(&no_passes, &r.allocator, &line, &error), LANTERN_OK, &error);
    lantern_server_set_line(r.server, line);
    CHECK(status_of(&r, "PUT", BASE "/v1/queue/pass", false, NULL) == 409);
    lantern_server_set_line(r.server, NULL);
    CHECK(status_of(&r, "GET", BASE "/v1/queue", false, NULL) == 404);
    CHECK(status_of(&r, "GET", HELLO, false, "\"queue\":0") == 200);
    lantern_file_line_free(line);
    CHECK(other.released == 1);
    rig_close(&r);
}

static void a_line_that_fails(void)
{
    rig r;
    if (!rig_open(&r))
        return;
    r.state.answer = LANTERN_ERROR_STORAGE;
    CHECK(status_of(&r, "GET", FILE_ROUTE, true, NULL) == 200); /* it costs nobody its file */
    CHECK(status_of(&r, "GET", BASE "/v1/queue", false, NULL) == 500);
    CHECK(status_of(&r, "DELETE", BASE "/v1/queue", false, NULL) == 500);
    CHECK(status_of(&r, "PUT", BASE "/v1/queue/pass", false, NULL) == 500);
    r.state.http_status               = 429;
    r.state.retry_after               = 30;
    lantern_server_response* response = ask_from(&r, "GET", FILE_ROUTE, true, "192.0.2.10");
    CHECK(lantern_server_response_status(response) == 429);
    CHECK(contains(lantern_server_response_body(response), "\"code\":\"slow_down\",\"detail\":\"Later.\""));
    lantern_server_response_free(response);

    lantern_error error                    = LANTERN_INIT(lantern_error);
    lantern_file_line_callbacks incomplete = callbacks_of(&r.state);
    incomplete.look                        = NULL;
    lantern_file_line* line                = NULL;
    CHECK(lantern_file_line_create(&incomplete, NULL, &line, &error) == LANTERN_ERROR_USAGE);
    CHECK(line == NULL);
    CHECK(lantern_file_line_create(NULL, NULL, &line, &error) == LANTERN_ERROR_USAGE);
    lantern_file_line_free(NULL);
    lantern_server_set_line(NULL, NULL);
    r.state.released = 0;
    rig_close(&r);
}

static void a_turn_is_told_to_its_device(void)
{
    rig r;
    if (!rig_open(&r))
        return;
    lantern_error error             = LANTERN_INIT(lantern_error);
    lantern_server_response* mine   = ask_from(&r, "GET", BASE "/v1/events", false, "192.0.2.10");
    lantern_server_response* others = ask_from(&r, "GET", BASE "/v1/events", false, "192.0.2.99");
    lantern_str heard               = { NULL, 0 };
    CHECK(lantern_server_response_step(mine, 0, &heard, &error));
    CHECK(lantern_server_response_step(others, 0, &heard, &error));
    CHECK(status_of(&r, "GET", BASE "/v1/queue", false, NULL) == 200);
    CHECK(lantern_server_turn_came(r.server, str_of(r.state.key), 9, &error) == LANTERN_ERROR_USAGE);
    CHECK(lantern_server_turn_came(NULL, str_of(r.state.key), 60, &error) == LANTERN_ERROR_USAGE);
    CHECK_CALL(lantern_server_turn_came(r.server, str_of(r.state.key), 60, &error), LANTERN_OK, &error);
    CHECK(lantern_server_response_step(mine, 10, &heard, &error));
    CHECK(contains(heard, "event: turn\ndata: {\"schema\":1,\"hold\":60}\n\n"));
    CHECK(lantern_server_response_step(others, 10, &heard, &error));
    CHECK(!contains(heard, "turn"));
    lantern_server_response_free(mine);
    lantern_server_response_free(others);
    rig_close(&r);
}

const test_case line_server_tests[] = {
    { "line: who waits is told its place (L-25.1-2, L-25.1-5)", who_waits_is_told_its_place },
    { "line: where a device stands (L-25.2-1, L-25.2-3, L-25.4-2)", where_a_device_stands },
    { "line: one that fails costs nobody its file", a_line_that_fails },
    { "line: a turn is told to its device alone (L-25.2-5)", a_turn_is_told_to_its_device },
};
const size_t line_server_test_count = sizeof(line_server_tests) / sizeof(line_server_tests[0]);
