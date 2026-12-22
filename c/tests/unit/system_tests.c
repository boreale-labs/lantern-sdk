/* An app's `min_system` through the C API (§ 6.1, Annex A.1): the decision,
 * and what the client says before a download; spec/vectors' min-system. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"
#include "vectors.h"

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))
#define ORIGIN "https://shelf.example.org"
static const char file_bytes[] = "Moss and Ember, a package made up for the tests";

static void decisions_of_the_vectors(void)
{
    REQUIRE(COUNT(system_cases) >= 10);
    for (size_t i = 0; i < COUNT(system_cases); ++i)
    {
        const system_case* v    = &system_cases[i];
        lantern_error error     = LANTERN_INIT(lantern_error);
        lantern_apps_page* page = NULL;
        fprintf(stderr, "  vector: %s\n", v->name);
        REQUIRE_CALL(
            lantern_read_apps_page(v->app, strlen(v->app), NULL, NULL, &page, &error), LANTERN_OK, &error);
        const lantern_app* app           = lantern_apps_page_get_items_at(page, 0);
        lantern_system_decision decision = -1;
        lantern_string* says             = NULL;
        CHECK_CALL(lantern_check_min_system(
                       lantern_app_get_min_system(app), v->device, NULL, &decision, &says, &error),
            LANTERN_OK, &error);
        CHECK(decision == v->decision);
        CHECK(STR_EQ(lantern_string_view(says), v->says));
        lantern_string_free(says);
        lantern_apps_page_free(page);
    }
    for (size_t i = 0; i < COUNT(packing_cases); ++i)
    {
        lantern_string* version = NULL;
        REQUIRE_STATUS(
            lantern_system_version_from_packed(packing_cases[i].value, NULL, &version, NULL), LANTERN_OK);
        CHECK(STR_EQ(lantern_string_view(version), packing_cases[i].version));
        lantern_string_free(version);
    }
    CHECK_STATUS(lantern_check_min_system(NULL, NULL, NULL, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_system_version_from_packed(0, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
}

typedef struct user_says
{
    bool go;
    int told;
    lantern_system_decision decision;
    bool exact;
    char says[128];
    char version[32];
    bool released;
} user_says;

static bool proceed(void* user, const lantern_system_check* check)
{
    user_says* u = user;
    ++u->told;
    u->decision = check->decision;
    u->exact    = check->exact;
    snprintf(u->says, sizeof(u->says), "%s", check->says.data);
    snprintf(u->version, sizeof(u->version), "%s", check->version.data);
    return u->go;
}

static void released(void* user)
{
    ((user_says*)user)->released = true;
}

/* One download of an app that asks for 18.1.0. */
static void download(const char* device, bool exact, user_says* user, bool with_min_system,
    lantern_status expected, int expected_told)
{
    fake_server server;
    fake_init(&server, ORIGIN);
    fake_header(
        fake_add(&server, "GET", "/file", 200, file_bytes), "Content-Type", "application/octet-stream");
    lantern_transport* transport    = fake_transport(&server, NULL);
    lantern_system_decider* decider = NULL;
    if (user != NULL)
    {
        lantern_system_callbacks callbacks = LANTERN_INIT(lantern_system_callbacks);
        callbacks.user                     = user;
        callbacks.proceed                  = proceed;
        callbacks.release                  = released;
        REQUIRE_STATUS(lantern_system_decider_create(&callbacks, NULL, &decider, NULL), LANTERN_OK);
    }
    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = ORIGIN;
    config.user_agent            = "LanternCTests/0.6";
    config.transport             = transport;
    config.system                = device;
    config.system_decide         = decider;
    lantern_client* client       = NULL;
    REQUIRE_STATUS(lantern_client_create(&config, &client, NULL), LANTERN_OK);

    lantern_apps_page* page = NULL;
    const char* json        = system_cases[exact ? 2 : 3].app;
    REQUIRE_STATUS(lantern_read_apps_page(json, strlen(json), NULL, NULL, &page, NULL), LANTERN_OK);
    lantern_download_target target = LANTERN_INIT(lantern_download_target);
    target.url                     = "/file";
    target.size                    = sizeof(file_bytes) - 1;
    lantern_sha256((const uint8_t*)file_bytes, sizeof(file_bytes) - 1, target.sha256);
    if (with_min_system)
        target.min_system = lantern_app_get_min_system(lantern_apps_page_get_items_at(page, 0));

    memory_sink sink;
    lantern_download_sink* out    = memory_sink_make(&sink);
    lantern_download_state* state = NULL;
    REQUIRE_STATUS(lantern_download_state_create(NULL, &state, NULL), LANTERN_OK);
    CHECK_STATUS(lantern_client_download(client, &target, state, out, NULL), expected);
    /* Refused before a byte is asked for */
    CHECK(server.requests == (expected == LANTERN_OK ? 1 : 0));
    CHECK(sink.size == (expected == LANTERN_OK ? sizeof(file_bytes) - 1 : 0));
    if (user != NULL)
        CHECK(user->told == expected_told);

    lantern_download_state_free(state);
    lantern_download_sink_free(out);
    memory_sink_clear(&sink);
    lantern_apps_page_free(page);
    lantern_client_free(client);
    lantern_system_decider_free(decider);
    if (user != NULL)
        CHECK(user->released);
    lantern_transport_free(transport);
}

/* L-6.1-8, L-6.1-9 */
static void said_before_a_download(void)
{
    /* Nobody told: an exact version is refused, a floor goes on */
    download("17.0.2", true, NULL, true, LANTERN_ERROR_REFUSED, 0);
    download("17.0.2", false, NULL, true, LANTERN_OK, 0);
    /* Nothing to compare: the device unknown, or the app's wish not given */
    download(NULL, true, NULL, true, LANTERN_OK, 0);
    download("17.0.2", true, NULL, false, LANTERN_OK, 0);

    user_says yes = { 0 };
    yes.go        = true;
    download("17.0.2", true, &yes, true, LANTERN_OK, 1);
    CHECK(yes.decision == LANTERN_SYSTEM_REFUSABLE && yes.exact);
    CHECK(strcmp(yes.says, "system 18.1.0 or later; this device has 17.0.2") == 0);
    CHECK(strcmp(yes.version, "18.1.0") == 0);
    user_says no = { 0 };
    download("17.0.2", false, &no, true, LANTERN_ERROR_REFUSED, 1);
    CHECK(no.decision == LANTERN_SYSTEM_WARN && !no.exact);
    user_says silent = { 0 };
    download("18.1.0", true, &silent, true, LANTERN_OK, 0);

    lantern_system_callbacks empty  = LANTERN_INIT(lantern_system_callbacks);
    lantern_system_decider* decider = NULL;
    CHECK_STATUS(lantern_system_decider_create(&empty, NULL, &decider, NULL), LANTERN_ERROR_USAGE);
    lantern_system_decider_free(NULL);
}

const test_case system_tests[] = {
    { "min_system: the decisions of the vectors", decisions_of_the_vectors },
    { "min_system: said before a download", said_before_a_download },
};
const size_t system_test_count = COUNT(system_tests);
