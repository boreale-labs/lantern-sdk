/* The console a package is made for (§ 6.1, § 8.2, Annex A.1) and a server's icon (§ 4.2), through the C API:
 * the cases of spec/vectors/consoles.json and server-icon.json, and what a library may say of its packages.
 * Every name here is made up. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"
#include "vectors.h"

/* The bytes of a hex text, malloc'd */
static uint8_t* bytes_of(const char* hex, size_t* size)
{
    *size          = strlen(hex) / 2;
    uint8_t* bytes = malloc(*size + 1);
    if (bytes != NULL && !hex_to_bytes(hex, bytes, *size))
    {
        free(bytes);
        return NULL;
    }
    return bytes;
}

static void a_program_states_its_console(void)
{
    for (size_t i = 0; i < sizeof(program_cases) / sizeof(program_cases[0]); ++i)
    {
        size_t size   = 0;
        uint8_t* head = bytes_of(program_cases[i].head, &size);
        REQUIRE(head != NULL);
        const lantern_str console = lantern_program_console(head, size);
        if (!STR_EQ(console, program_cases[i].console))
            test_fail(__FILE__, __LINE__, program_cases[i].name);

        counting_allocator counter        = { 0 };
        const lantern_allocator allocator = counting_allocator_make(&counter);
        lantern_error error               = LANTERN_INIT(lantern_error);
        lantern_strings* names            = NULL;
        CHECK_CALL(lantern_package_consoles("switch", "nro", head, size, &allocator, &names, &error),
            LANTERN_OK, &error);
        const size_t expected = program_cases[i].console[0] != '\0' ? 1 : 0;
        CHECK(lantern_strings_count(names) == expected);
        CHECK(STR_EQ(lantern_strings_at(names, 0), program_cases[i].console));
        lantern_strings_free(names);
        /* A platform whose profile names no console */
        CHECK_CALL(lantern_package_consoles("android", "apk", head, size, &allocator, &names, &error),
            LANTERN_OK, &error);
        CHECK(lantern_strings_count(names) == 0);
        lantern_strings_free(names);
        CHECK(counter.live == 0);
        free(head);
    }
    CHECK(lantern_program_console(NULL, 0).size == 0);
    static const uint8_t not_a_zip[] = { 'P', 'K', 3, 4, 0 };
    CHECK(lantern_archive_console(not_a_zip, sizeof(not_a_zip), NULL).size == 0);
    CHECK(lantern_archive_console(NULL, 0, NULL).size == 0);
    lantern_error error = LANTERN_INIT(lantern_error);
    CHECK_STATUS(lantern_package_consoles("switch", "nro", not_a_zip, sizeof(not_a_zip), NULL, NULL, &error),
        LANTERN_ERROR_USAGE);
    CHECK(lantern_is_console_name("switch2"));
    CHECK(!lantern_is_console_name("Switch2"));
    CHECK(!lantern_is_console_name("-switch"));
    CHECK(!lantern_is_console_name(""));
    CHECK(!lantern_is_console_name(NULL));
}

/* L-6.1-12, L-6.1-14, L-6.1-15 */
static void a_package_against_a_console(void)
{
    for (size_t i = 0; i < sizeof(console_cases) / sizeof(console_cases[0]); ++i)
    {
        const console_case* c  = &console_cases[i];
        lantern_error error    = LANTERN_INIT(lantern_error);
        lantern_homebrew* brew = NULL;
        REQUIRE_CALL(
            lantern_read_homebrew(c->entry, strlen(c->entry), NULL, NULL, &brew, &error), LANTERN_OK, &error);
        const lantern_package* package = lantern_homebrew_get_package(brew);
        if (lantern_package_console_check(package, c->device, NULL) != c->before
            || lantern_package_console_check(package, c->device, c->file) != c->after)
            test_fail(__FILE__, __LINE__, c->name);
        if (c->device[0] == '\0')
            CHECK(lantern_package_console_check(package, NULL, c->file) == c->after);
        lantern_homebrew_free(brew);
    }
    CHECK(lantern_package_console_check(NULL, "switch1", NULL) == LANTERN_CONSOLE_UNSAID);
    CHECK(lantern_app_console_check(NULL, "switch1", NULL) == LANTERN_CONSOLE_UNSAID);
}

/* L-8.2-13 */
static void the_package_a_console_takes(void)
{
    for (size_t i = 0; i < sizeof(pick_cases) / sizeof(pick_cases[0]); ++i)
    {
        const pick_case* c     = &pick_cases[i];
        lantern_error error    = LANTERN_INIT(lantern_error);
        lantern_homebrew* brew = NULL;
        REQUIRE_CALL(
            lantern_read_homebrew(c->entry, strlen(c->entry), NULL, NULL, &brew, &error), LANTERN_OK, &error);
        const lantern_package* taken = lantern_pick_for_console(brew, c->device);
        uint8_t digest[32]           = { 0 };
        char hex[65]                 = "";
        CHECK(taken != NULL && lantern_package_get_sha256(taken, digest));
        lantern_digest_to_hex(digest, hex);
        if (strcmp(hex, c->takes) != 0 || lantern_package_console_check(taken, c->device, NULL) != c->says)
            test_fail(__FILE__, __LINE__, c->name);
        lantern_homebrew_free(brew);
    }
    CHECK(lantern_pick_for_console(NULL, "switch1") == NULL);
}

/* L-4.2-15 */
static void an_icon_is_checked(void)
{
    for (size_t i = 0; i < sizeof(icon_cases) / sizeof(icon_cases[0]); ++i)
    {
        const icon_case* c       = &icon_cases[i];
        lantern_error error      = LANTERN_INIT(lantern_error);
        lantern_handshake* shake = NULL;
        size_t size              = 0;
        uint8_t* data            = bytes_of(c->data, &size);
        REQUIRE(data != NULL);
        const lantern_status status
            = lantern_read_handshake(c->handshake, strlen(c->handshake), NULL, NULL, &shake, &error);
        const lantern_server_icon* icon
            = status == LANTERN_OK ? lantern_about_get_icon(lantern_handshake_get_about(shake)) : NULL;
        /* An icon whose document says what no icon may is dropped with the document's reading */
        if (icon != NULL && lantern_check_icon(icon, data, size) != c->problem)
            test_fail(__FILE__, __LINE__, c->name);
        if (icon == NULL && c->problem == LANTERN_ICON_OK)
            test_fail(__FILE__, __LINE__, c->name);
        lantern_handshake_free(shake);
        free(data);
    }
    CHECK(lantern_check_icon(NULL, NULL, 0) == LANTERN_ICON_SIZE);
}

/* What the library of the last test says */
typedef struct shelf_state
{
    const char* const* consoles; /* of the apps' packages */
    size_t console_count;
    const char* other; /* the console of the homebrew's other package */
    bool without_consoles; /* console_packages_consoles left out */
    lantern_status app_status;
    lantern_status brew_status;
} shelf_state;

static lantern_status one_platform(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    return lantern_platform_sink_add(sink, "switch");
}

static lantern_status shelf_apps(
    void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error)
{
    (void)filter;
    (void)error;
    shelf_state* state         = user;
    static const char* names[] = { "f_plain", "f_second" };
    for (size_t i = 0; i < 2; ++i)
    {
        lantern_app_entry app = LANTERN_INIT(lantern_app_entry);
        app.id                = names[i];
        app.platform          = "switch";
        app.title_id          = "0100AB1200010000";
        app.app_id            = "0100AB1200010000";
        app.type              = "base";
        app.name              = "Frostline Tales";
        app.size              = 16;
        app.format            = "nsp";
        app.added             = "2026-10-10T12:00:00Z";
        app.file_name         = "frostline.nsp";
        memset(app.sha256, (int)i + 1, sizeof(app.sha256));
        if (i == 1)
        {
            app.consoles      = state->consoles;
            app.console_count = state->console_count;
        }
        state->app_status = lantern_app_sink_add(sink, &app);
        if (state->app_status != LANTERN_OK)
            return state->app_status;
    }
    return LANTERN_OK;
}

static lantern_status shelf_homebrew(
    void* user, lantern_str languages, lantern_homebrew_sink* sink, lantern_error* error)
{
    (void)languages;
    (void)error;
    shelf_state* state         = user;
    lantern_package_entry main = LANTERN_INIT(lantern_package_entry);
    main.format                = "nro";
    main.file_name             = "lamp.nro";
    main.size                  = 16;
    memset(main.sha256, 0x11, sizeof(main.sha256));
    main.path                          = "lamp.nro";
    lantern_package_entry other        = main;
    static const char* const first[]   = { "switch1" };
    const char* const second[]         = { state->other };
    const lantern_consoles main_names  = { first, 1 };
    const lantern_consoles other_names = { second, 1 };
    memset(other.sha256, 0x22, sizeof(other.sha256));
    lantern_homebrew_entry entry    = LANTERN_INIT(lantern_homebrew_entry);
    entry.id                        = "org.example.lamp";
    entry.platform                  = "switch";
    entry.kind                      = "app";
    entry.name                      = "Lamp";
    entry.version                   = "1.0.0";
    entry.build                     = 1;
    entry.updated                   = "2026-10-29T08:00:00Z";
    entry.package                   = &main;
    entry.package_consoles          = &main_names;
    entry.console_packages          = &other;
    entry.console_package_count     = 1;
    entry.console_packages_consoles = state->without_consoles ? NULL : &other_names;
    state->brew_status              = lantern_homebrew_sink_add(sink, &entry);
    return state->brew_status;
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
    for (size_t i = 0; i < size; ++i)
        out[i] = (uint8_t)(i * 37U + 11U);
    return LANTERN_OK;
}

static int64_t fixed_time(void* user)
{
    (void)user;
    return 1790000000;
}

/* The answer to a GET of a server over the library; NULL when there was none */
static lantern_server_response* got(shelf_state* state, const char* target)
{
    lantern_error error                       = LANTERN_INIT(lantern_error);
    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds              = fixed_time;
    lantern_clock* clock                      = NULL;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.user                            = state;
    callbacks.platforms                       = one_platform;
    callbacks.apps                            = shelf_apps;
    callbacks.file                            = no_file;
    callbacks.homebrew                        = shelf_homebrew;
    lantern_server_options options            = LANTERN_INIT(lantern_server_options);
    options.uid                               = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                              = "Frostline shelf";
    options.base                              = "/api/lantern";
    lantern_random* random                    = NULL;
    lantern_library* library                  = NULL;
    lantern_server* server                    = NULL;
    lantern_server_response* response         = NULL;
    const lantern_header host                 = { { "Host", 4 }, { "shelf.example.org", 17 } };
    lantern_server_request request            = LANTERN_INIT(lantern_server_request);
    request.method                            = (lantern_str) { "GET", 3 };
    request.target                            = (lantern_str) { target, strlen(target) };
    request.headers                           = &host;
    request.header_count                      = 1;
    request.scheme                            = (lantern_str) { "https", 5 };
    request.remote                            = (lantern_str) { "192.0.2.1", 9 };
    if (CHECK_CALL(lantern_random_create(&random_callbacks, NULL, &random, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_clock_create(&clock_callbacks, NULL, &clock, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_library_create(&callbacks, NULL, &library, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_server_create(&options, library, random, clock, NULL, &server, &error),
            LANTERN_OK, &error))
        CHECK_CALL(lantern_server_handle(server, &request, &response, &error), LANTERN_OK, &error);
    lantern_server_free(server);
    lantern_library_free(library);
    lantern_clock_free(clock);
    lantern_random_free(random);
    return response;
}

/* L-6.1-10, L-8.2-11 */
static void a_library_says_the_consoles(void)
{
    static const char* const second[]  = { "switch2" };
    static const char* const both[]    = { "switch1", "switch2" };
    static const char* const twice[]   = { "switch2", "switch2" };
    static const char* const unnamed[] = { "Switch 2" };
    shelf_state state;
    memset(&state, 0, sizeof(state));
    state.consoles                    = second;
    state.console_count               = 1;
    state.other                       = "switch2";
    lantern_server_response* response = got(&state, "/api/lantern/v1/apps?platform=switch");
    REQUIRE(response != NULL);
    CHECK(lantern_server_response_status(response) == 200);
    const lantern_str body  = lantern_server_response_body(response);
    lantern_error error     = LANTERN_INIT(lantern_error);
    lantern_apps_page* page = NULL;
    REQUIRE_CALL(lantern_read_apps_page(body.data, body.size, NULL, NULL, &page, &error), LANTERN_OK, &error);
    REQUIRE(lantern_apps_page_get_items_count(page) == 2);
    const lantern_app* variants[2];
    size_t known = 2;
    for (size_t i = 0; i < 2; ++i)
    {
        variants[i] = lantern_apps_page_get_items_at(page, i);
        if (lantern_app_get_consoles_count(variants[i]) == 1)
            known = i;
    }
    REQUIRE(known < 2);
    CHECK(STR_EQ(lantern_app_get_consoles_at(variants[known], 0), "switch2"));
    CHECK(lantern_app_console_check(variants[known], "switch2", NULL) == LANTERN_CONSOLE_LISTED);
    CHECK(lantern_app_console_check(variants[known], "switch1", NULL) == LANTERN_CONSOLE_OTHER);
    CHECK(lantern_app_console_check(variants[1 - known], "switch1", NULL) == LANTERN_CONSOLE_UNSAID);
    /* The variant that lists the console first, then the one that names none */
    CHECK(lantern_prefer_variant_for_console(variants, 2, "switch2") == variants[known]);
    CHECK(lantern_prefer_variant_for_console(variants, 2, "switch1") == variants[1 - known]);
    CHECK(lantern_prefer_variant_for_console(variants, 2, NULL) == lantern_prefer_variant(variants, 2));
    CHECK(lantern_prefer_variant_for_console(NULL, 0, "switch1") == NULL);
    lantern_apps_page_free(page);
    lantern_server_response_free(response);

    response = got(&state, "/api/lantern/v1/homebrew/org.example.lamp?platform=switch");
    REQUIRE(response != NULL);
    CHECK(lantern_server_response_status(response) == 200);
    const lantern_str entry = lantern_server_response_body(response);
    lantern_homebrew* brew  = NULL;
    REQUIRE_CALL(
        lantern_read_homebrew(entry.data, entry.size, NULL, NULL, &brew, &error), LANTERN_OK, &error);
    CHECK(lantern_homebrew_get_console_packages_count(brew) == 1);
    CHECK(lantern_pick_for_console(brew, "switch1") == lantern_homebrew_get_package(brew));
    CHECK(lantern_pick_for_console(brew, "switch2") == lantern_homebrew_get_console_packages_at(brew, 0));
    lantern_homebrew_free(brew);
    lantern_server_response_free(response);

    /* What no client would read is refused where it is said */
    state.consoles      = both;
    state.console_count = 2;
    lantern_server_response_free(got(&state, "/api/lantern/v1/apps?platform=switch"));
    CHECK(state.app_status == LANTERN_OK);
    state.consoles = twice;
    lantern_server_response_free(got(&state, "/api/lantern/v1/apps?platform=switch"));
    CHECK(state.app_status == LANTERN_ERROR_USAGE);
    state.consoles      = unnamed;
    state.console_count = 1;
    lantern_server_response_free(got(&state, "/api/lantern/v1/apps?platform=switch"));
    CHECK(state.app_status == LANTERN_ERROR_USAGE);
    state.other = "Switch 2";
    lantern_server_response_free(got(&state, "/api/lantern/v1/homebrew?platform=switch"));
    CHECK(state.brew_status == LANTERN_ERROR_USAGE);
    state.without_consoles = true;
    lantern_server_response_free(got(&state, "/api/lantern/v1/homebrew?platform=switch"));
    CHECK(state.brew_status == LANTERN_ERROR_USAGE);
}

const test_case consoles_icon_tests[] = {
    { "consoles: what a program states", a_program_states_its_console },
    { "consoles: a package against the console that asks", a_package_against_a_console },
    { "consoles: the package of a homebrew that a console takes", the_package_a_console_takes },
    { "consoles: what a library says of its packages", a_library_says_the_consoles },
    { "icon: what a client may show", an_icon_is_checked },
};
const size_t consoles_icon_test_count = sizeof(consoles_icon_tests) / sizeof(consoles_icon_tests[0]);
