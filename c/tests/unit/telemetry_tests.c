/* Telemetry (SPEC.md § 5.10) through the C API: the vectors of spec/vectors/telemetry.json, what an app asks
 * its user, the agreement it keeps, the document it fills, and the client against a scripted server. Every
 * name here is made up. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"
#include "vectors.h"

#define ORIGIN "https://shelf.example.org"
#define TELEMETRY "/api/lantern/v1/telemetry"
#define CONSOLE "Q7rT2mXv9KpLw4ZsB1nYcE"
#define SHELF "org.example.shelf"
#define ONE TELEMETRY "/" CONSOLE "/" SHELF
#define GAME "0100ABCD00010000"
#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

#define SYSTEM LANTERN_TELEMETRY_SECTION_SYSTEM
#define APPS LANTERN_TELEMETRY_SECTION_APPS
#define HOMEBREW LANTERN_TELEMETRY_SECTION_HOMEBREW
#define PLAY LANTERN_TELEMETRY_SECTION_PLAY
#define VIEW LANTERN_TELEMETRY_USE_VIEW
#define STATISTICS LANTERN_TELEMETRY_USE_STATISTICS
#define MESSAGES LANTERN_TELEMETRY_USE_MESSAGES
#define RANKINGS LANTERN_TELEMETRY_USE_RANKINGS
#define HISTORY LANTERN_TELEMETRY_USE_HISTORY

/* The members of a server's handshake, after its features */
#define SECTIONS_ALL "[\"system\",\"apps\",\"homebrew\",\"play\"]"
#define OFFERED(sections, uses) ",\"telemetry\":{\"sections\":" sections ",\"uses\":" uses "}"
#define OFFER_30                                                                                             \
    OFFERED(SECTIONS_ALL, "[\"view\",\"statistics\",\"history\"]")                                           \
    ",\"limits\":{\"page_size\":500,\"telemetry_size\":65536,\"telemetry_history_days\":30}"
#define OFFER_UNLIMITED OFFERED(SECTIONS_ALL, "[\"view\",\"statistics\",\"history\"]")

static lantern_handshake* handshake_of(const char* text)
{
    lantern_handshake* out = NULL;
    lantern_error error    = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_read_handshake(text, strlen(text), NULL, NULL, &out, &error), LANTERN_OK, &error);
    return out;
}

static void hello(char* out, size_t size, int offered, const char* more)
{
    snprintf(out, size,
        "{\"schema\":1,\"uid\":\"6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14\",\"name\":\"Living room shelf\","
        "\"base\":\"/api/lantern\",\"versions\":[1],\"platforms\":[\"switch\"],\"account\":{\"state\":"
        "\"active\",\"scopes\":[\"library\",\"account\"],\"bound\":false},\"features\":{\"library\":1,"
        "\"account\":1,\"telemetry\":%d}%s}",
        offered, more);
}

/* What `more` offers, with the agreement kept */
static lantern_telemetry_plan* plan_of(const char* more, const lantern_telemetry_agreement* agreed)
{
    char text[1024];
    hello(text, sizeof(text), 1, more);
    lantern_handshake* handshake = handshake_of(text);
    lantern_telemetry_plan* plan = NULL;
    lantern_error error          = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_plan_telemetry(handshake, agreed, NULL, &plan, &error), LANTERN_OK, &error);
    lantern_handshake_free(handshake);
    return plan;
}

static bool same_choice(const lantern_telemetry_choice* a, const lantern_telemetry_choice* b)
{
    return a->sections == b->sections && a->uses == b->uses
        && a->history_without_limit == b->history_without_limit && a->history_days == b->history_days
        && a->rankings_accounts == b->rankings_accounts;
}

/* What a plan asks (or sends) is `sections`, `uses` and a history of `days`; 0 and 0: nothing */
static bool plans(const lantern_telemetry_plan* plan, bool ask, uint32_t sections, uint32_t uses,
    uint64_t days, bool without_limit)
{
    lantern_telemetry_choice found    = LANTERN_INIT(lantern_telemetry_choice);
    lantern_telemetry_choice expected = LANTERN_INIT(lantern_telemetry_choice);
    const bool given
        = ask ? lantern_telemetry_plan_ask(plan, &found) : lantern_telemetry_plan_send(plan, &found);
    expected.sections              = sections;
    expected.uses                  = uses;
    expected.history_days          = days;
    expected.history_without_limit = without_limit;
    return given == (sections != 0 || uses != 0) && (!given || same_choice(&found, &expected));
}
#define ASKS(plan, sections, uses, days, without_limit)                                                      \
    plans((plan), true, (sections), (uses), (days), (without_limit))
#define SENDS(plan, sections, uses, days, without_limit)                                                     \
    plans((plan), false, (sections), (uses), (days), (without_limit))

static lantern_random* system_random(void)
{
    lantern_random* out = NULL;
    if (lantern_random_create_system(NULL, &out, NULL) != LANTERN_OK)
        abort();
    return out;
}

static lantern_telemetry_agreement* answer(
    const lantern_telemetry_plan* plan, uint32_t sections, uint32_t uses)
{
    lantern_random* random              = system_random();
    lantern_telemetry_agreement* agreed = NULL;
    lantern_error error                 = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_telemetry_plan_answer(plan, sections, uses, random, NULL, &agreed, &error), LANTERN_OK,
        &error);
    lantern_random_free(random);
    return agreed;
}

/* The agreement of a user who answers what `more` asks */
static lantern_telemetry_agreement* agree(const char* more, uint32_t sections, uint32_t uses)
{
    lantern_telemetry_plan* plan        = plan_of(more, NULL);
    lantern_telemetry_agreement* agreed = answer(plan, sections, uses);
    lantern_telemetry_plan_free(plan);
    return agreed;
}

static lantern_telemetry_agreement* agreement_of(const char* text)
{
    lantern_telemetry_agreement* out = NULL;
    lantern_error error              = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_telemetry_agreement_read(text, strlen(text), NULL, &out, &error), LANTERN_OK, &error);
    return out;
}

static lantern_telemetry_draft* sample(void)
{
    lantern_client_app_input app = LANTERN_INIT(lantern_client_app_input);
    app.name                     = "Paper Shelf";
    app.version                  = "2.7.0";
    lantern_telemetry_draft* out = NULL;
    lantern_error error          = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_telemetry_draft_create(&app, NULL, &out, &error), LANTERN_OK, &error);

    const lantern_telemetry_module_input modules[] = { { NULL, "sys-lamp", NULL } };
    lantern_telemetry_system_input system          = LANTERN_INIT(lantern_telemetry_system_input);
    system.model                                   = "switch-oled";
    system.version                                 = "23.0.1";
    system.custom_name                             = "example-custom";
    system.custom_version                          = "1.9";
    system.has_modules                             = true;
    system.modules                                 = modules;
    system.module_count                            = COUNT(modules);
    CHECK_CALL(lantern_telemetry_draft_set_system(out, &system, &error), LANTERN_OK, &error);
    const lantern_telemetry_app_input apps[] = { { GAME, GAME, "base", 65536, "1.3.0" } };
    CHECK_CALL(lantern_telemetry_draft_set_apps(out, apps, COUNT(apps), &error), LANTERN_OK, &error);
    const lantern_telemetry_homebrew_input homebrew[] = { { NULL, "Pocket Radio", NULL, true, 12, "manual" },
        { SHELF, "Paper Shelf", "2.7.0", false, 0, NULL } };
    CHECK_CALL(
        lantern_telemetry_draft_set_homebrew(out, homebrew, COUNT(homebrew), &error), LANTERN_OK, &error);
    const char* const partial[] = { "2026-W52" };
    const lantern_telemetry_minutes played[]
        = { { GAME, "2026-W51", 340 }, { "0100ABCD00020000", "2026-W51", 5 }, { GAME, "2026-W52", 20 } };
    CHECK_CALL(lantern_telemetry_draft_set_play(
                   out, "2026-W51", "2026-W52", partial, 1, played, COUNT(played), &error),
        LANTERN_OK, &error);
    return out;
}

static bool has_text(const lantern_telemetry_draft* draft, const char* part)
{
    lantern_string* text = NULL;
    lantern_error error  = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_write_telemetry(lantern_telemetry_draft_document(draft), NULL, &text, &error),
        LANTERN_OK, &error);
    const bool found = text != NULL && strstr(lantern_string_view(text).data, part) != NULL;
    lantern_string_free(text);
    return found;
}

/* ------------------------------------------------------ The specification's vectors */

/* L-5.10-17 */
static void the_vectors_of_minutes(void)
{
    for (size_t i = 0; i < COUNT(minutes_cases); ++i)
    {
        lantern_telemetry* document = NULL;
        lantern_error error         = LANTERN_INIT(lantern_error);
        CHECK_CALL(lantern_read_telemetry(minutes_cases[i].document, strlen(minutes_cases[i].document), NULL,
                       NULL, &document, &error),
            LANTERN_OK, &error);
        uint64_t minutes = 0;
        bool whole       = !minutes_cases[i].whole;
        CHECK(lantern_minutes_played(
                  document, minutes_cases[i].title_id, minutes_cases[i].week, &minutes, &whole)
            == minutes_cases[i].known);
        CHECK(minutes == minutes_cases[i].minutes);
        CHECK(whole == minutes_cases[i].whole);
        CHECK(
            lantern_minutes_played(document, minutes_cases[i].title_id, minutes_cases[i].week, &minutes, NULL)
            == minutes_cases[i].known);
        lantern_telemetry_free(document);
    }
    uint64_t minutes = 0;
    CHECK(!lantern_minutes_played(NULL, GAME, "2026-W51", &minutes, NULL));
}

/* L-5.10-4, L-5.10-6, L-5.10-10, L-5.10-45, L-5.10-47, L-5.10-50 */
static void the_vectors_of_plans(void)
{
    for (size_t i = 0; i < COUNT(telemetry_plan_cases); ++i)
    {
        const telemetry_plan_case* item     = &telemetry_plan_cases[i];
        lantern_handshake* handshake        = handshake_of(item->handshake);
        lantern_telemetry_agreement* agreed = item->agreed == NULL ? NULL : agreement_of(item->agreed);
        lantern_telemetry_plan* plan        = NULL;
        lantern_error error                 = LANTERN_INIT(lantern_error);
        CHECK_CALL(lantern_plan_telemetry(handshake, agreed, NULL, &plan, &error), LANTERN_OK, &error);
        lantern_telemetry_choice ask  = LANTERN_INIT(lantern_telemetry_choice);
        lantern_telemetry_choice send = LANTERN_INIT(lantern_telemetry_choice);
        const bool asks               = lantern_telemetry_plan_ask(plan, &ask);
        const bool sends              = lantern_telemetry_plan_send(plan, &send);
        if (asks != (item->ask.struct_size != 0) || sends != (item->send.struct_size != 0)
            || (asks && !same_choice(&ask, &item->ask)) || (sends && !same_choice(&send, &item->send)))
        {
            fprintf(stderr, "    %s\n", item->name);
            CHECK(false);
        }
        lantern_telemetry_plan_free(plan);
        lantern_telemetry_agreement_free(agreed);
        lantern_handshake_free(handshake);
    }
}

/* L-5.10-15, L-5.10-20, L-5.10-21, L-5.10-48 */
static void the_vectors_of_documents(void)
{
    for (size_t i = 0; i < COUNT(telemetry_document_cases); ++i)
    {
        const telemetry_document_case* item = &telemetry_document_cases[i];
        lantern_telemetry* document         = NULL;
        const bool read
            = lantern_read_telemetry(item->document, strlen(item->document), NULL, NULL, &document, NULL)
            == LANTERN_OK;
        const bool good = read && lantern_telemetry_problem(document)[0] == '\0';
        if (good != item->good)
        {
            fprintf(stderr, "    %s\n", item->name);
            CHECK(false);
        }
        lantern_telemetry_free(document);
    }
    CHECK(lantern_telemetry_problem(NULL)[0] != '\0');
}

/* L-5.10-43: one with no use left is read as another */
static void the_vectors_of_entries(void)
{
    for (size_t i = 0; i < COUNT(telemetry_entry_cases); ++i)
    {
        const telemetry_entry_case* item = &telemetry_entry_cases[i];
        lantern_telemetry_entry* entry   = NULL;
        lantern_error error              = LANTERN_INIT(lantern_error);
        CHECK_CALL(lantern_read_telemetry_entry(item->entry, strlen(item->entry), NULL, NULL, &entry, &error),
            LANTERN_OK, &error);
        const lantern_telemetry* document = lantern_telemetry_entry_get_telemetry(entry);
        CHECK(document != NULL);
        CHECK(lantern_telemetry_entry_get_uses_count(entry) == item->uses);
        CHECK(lantern_telemetry_entry_get_sections_count(entry) == item->sections);
        CHECK(lantern_telemetry_get_uses_count(document) == item->uses);
        CHECK(STR_EQ(lantern_client_app_get_name(lantern_telemetry_get_app(document)), "ExampleShelf"));
        CHECK((lantern_telemetry_problem(document)[0] == '\0') == (item->uses != 0));
        lantern_telemetry_entry_free(entry);
    }
}

/* ------------------------------------------------------ Words, weeks and ids */

static void words_weeks_and_ids(void)
{
    static const char* const sections[] = { "system", "apps", "homebrew", "play" };
    static const char* const uses[]
        = { "view", "statistics", "messages", "rankings", "downloads", "history" };
    for (uint32_t i = 0; i < COUNT(sections); ++i)
    {
        CHECK(strcmp(lantern_telemetry_section_word(1U << i), sections[i]) == 0);
        CHECK(lantern_find_telemetry_section(sections[i]) == 1U << i);
    }
    for (uint32_t i = 0; i < COUNT(uses); ++i)
    {
        CHECK(strcmp(lantern_telemetry_use_word(1U << i), uses[i]) == 0);
        CHECK(lantern_find_telemetry_use(uses[i]) == 1U << i);
    }
    CHECK(strcmp(lantern_telemetry_section_word(3), "") == 0);
    CHECK(strcmp(lantern_telemetry_use_word(64), "") == 0);
    CHECK(lantern_find_telemetry_section("view") == 0 && lantern_find_telemetry_use(NULL) == 0);

    char week[LANTERN_WEEK_SIZE];
    CHECK(lantern_iso_week(2026, 12, 21, week) && strcmp(week, "2026-W52") == 0);
    CHECK(lantern_iso_week(2027, 1, 3, week) && strcmp(week, "2026-W53") == 0);
    CHECK(lantern_iso_week(2024, 12, 30, week) && strcmp(week, "2025-W01") == 0);
    CHECK(!lantern_iso_week(2026, 2, 29, week) && week[0] == '\0');
    CHECK(!lantern_iso_week(2026, 256 + 1, 1, week));
    CHECK(!lantern_iso_week(70000, 1, 1, week));
    CHECK(!lantern_iso_week(2026, 1, 1, NULL));
    int32_t year   = 0;
    uint32_t month = 0;
    uint32_t day   = 0;
    CHECK(lantern_iso_week_start("2026-W53", &year, &month, &day));
    CHECK(year == 2026 && month == 12 && day == 28);
    CHECK(lantern_iso_week_start("2026-W01", NULL, NULL, NULL));
    CHECK(!lantern_iso_week_start("2027-W53", &year, &month, &day));
    CHECK(!lantern_iso_week_start(NULL, &year, &month, &day));

    lantern_random* random = system_random();
    char one[LANTERN_CONSOLE_ID_SIZE];
    char other[LANTERN_CONSOLE_ID_SIZE];
    CHECK_STATUS(lantern_new_console_id(random, one, NULL), LANTERN_OK);
    CHECK_STATUS(lantern_new_console_id(random, other, NULL), LANTERN_OK);
    CHECK(lantern_is_console_id(one) && lantern_is_console_id(other) && strcmp(one, other) != 0);
    CHECK_STATUS(lantern_new_console_id(NULL, one, NULL), LANTERN_ERROR_USAGE);
    CHECK(!lantern_is_console_id("too-short") && !lantern_is_console_id(NULL));
    lantern_random_free(random);
}

/* § 6.5: the lists among the sections */
static void the_lists_among_the_sections(void)
{
    static const struct
    {
        const char* kind;
        lantern_ranking ranking;
    } kinds[] = { { "most-played", LANTERN_RANKING_MOST_PLAYED }, { "rising", LANTERN_RANKING_RISING },
        { "most-installed", LANTERN_RANKING_MOST_INSTALLED },
        { "most-downloaded", LANTERN_RANKING_MOST_DOWNLOADED }, { "new", LANTERN_RANKING_NONE },
        { "most-loved", LANTERN_RANKING_NONE } };
    for (size_t i = 0; i < COUNT(kinds); ++i)
    {
        char text[512];
        snprintf(text, sizeof(text),
            "{\"schema\":1,\"revision\":\"r1\",\"sections\":[{\"id\":\"one\",\"title\":\"One\","
            "\"kind\":\"%s\",\"apps\":[\"" GAME "\"]}]}",
            kinds[i].kind);
        lantern_sections* read = NULL;
        lantern_error error    = LANTERN_INIT(lantern_error);
        CHECK_CALL(lantern_read_sections(text, strlen(text), NULL, NULL, &read, &error), LANTERN_OK, &error);
        const lantern_section* section = lantern_sections_get_sections_at(read, 0);
        CHECK(section != NULL && lantern_section_ranking(section) == kinds[i].ranking);
        lantern_sections_free(read);
    }
    CHECK(lantern_section_ranking(NULL) == LANTERN_RANKING_NONE);
}

/* ------------------------------------------------------ The agreement */

/* L-5.10-9, L-5.10-10, L-5.10-14: what was refused is not asked again; a new consent only for a yes. */
static void from_the_first_question_to_the_last(void)
{
    const uint32_t all           = SYSTEM | APPS | HOMEBREW | PLAY;
    lantern_random* random       = system_random();
    lantern_telemetry_plan* plan = plan_of(OFFER_30, NULL);
    CHECK(ASKS(plan, all, VIEW | STATISTICS | HISTORY, 30, false));
    CHECK(SENDS(plan, 0, 0, 0, false));

    lantern_telemetry_agreement* none = answer(plan, 0, 0);
    lantern_telemetry_plan* after     = plan_of(OFFER_30, none);
    CHECK(ASKS(after, 0, 0, 0, false) && SENDS(after, 0, 0, 0, false));
    lantern_telemetry_plan_free(after);

    lantern_telemetry_agreement* some = answer(plan, SYSTEM, VIEW | HISTORY);
    after                             = plan_of(OFFER_30, some);
    CHECK(ASKS(after, 0, 0, 0, false));
    CHECK(SENDS(after, SYSTEM, VIEW | HISTORY, 30, false));
    lantern_telemetry_agreement* wrong = NULL;
    CHECK_STATUS(
        lantern_telemetry_plan_answer(after, 0, VIEW, random, NULL, &wrong, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_telemetry_plan_answer(plan, 0, MESSAGES, random, NULL, &wrong, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_telemetry_plan_answer(plan, 16, VIEW, random, NULL, &wrong, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_telemetry_plan_answer(plan, SYSTEM, VIEW, NULL, NULL, &wrong, NULL), LANTERN_ERROR_USAGE);
    CHECK(wrong == NULL);
    lantern_telemetry_plan_free(after);

    /* The history is now kept without a limit: asked again, and until they answer, as it was */
    after = plan_of(OFFER_UNLIMITED, some);
    CHECK(ASKS(after, 0, HISTORY, 0, true));
    CHECK(SENDS(after, SYSTEM, VIEW | HISTORY, 30, false));
    lantern_telemetry_agreement* longer = answer(after, 0, HISTORY);
    lantern_telemetry_plan_free(after);
    after = plan_of(OFFER_UNLIMITED, longer);
    CHECK(SENDS(after, SYSTEM, VIEW | HISTORY, 0, true));
    lantern_telemetry_plan_free(after);

    lantern_telemetry_choice told     = LANTERN_INIT(lantern_telemetry_choice);
    lantern_telemetry_choice accepted = LANTERN_INIT(lantern_telemetry_choice);
    CHECK(lantern_telemetry_agreement_told(some, &told) && told.sections == all);
    CHECK(lantern_telemetry_agreement_accepted(some, &accepted));
    CHECK(accepted.sections == SYSTEM && accepted.uses == (VIEW | HISTORY) && accepted.history_days == 30);
    CHECK(
        !lantern_telemetry_agreement_told(NULL, &told) && !lantern_telemetry_agreement_accepted(some, NULL));

    /* L-5.10-11, L-5.10-32: what is stopped, here or elsewhere, is not asked again */
    lantern_telemetry_agreement_stop(some, 0, HISTORY);
    CHECK(lantern_telemetry_agreement_accepted(some, &accepted));
    CHECK(accepted.uses == VIEW && accepted.history_days == 0 && !accepted.history_without_limit);
    static const char stopped[]
        = "{\"schema\":1,\"platform\":\"switch\",\"console\":\"" CONSOLE "\",\"homebrew\":\"" SHELF
          "\",\"received\":\"2026-12-22T19:30:00Z\",\"size\":1184,\"device\":\"Living room\","
          "\"device_id\":\"d_1\",\"uses\":[],\"sections\":[],\"refused\":[],\"stopped\":[\"system\","
          "\"later\"]}";
    lantern_telemetry_entry* entry = NULL;
    CHECK_STATUS(
        lantern_read_telemetry_entry(stopped, strlen(stopped), NULL, NULL, &entry, NULL), LANTERN_OK);
    lantern_telemetry_agreement_take(some, entry);
    CHECK(lantern_telemetry_agreement_accepted(some, &accepted));
    CHECK(accepted.sections == 0 && accepted.uses == VIEW);
    lantern_telemetry_agreement_stop_all(longer);
    after = plan_of(OFFER_UNLIMITED, longer);
    CHECK(ASKS(after, 0, 0, 0, false) && SENDS(after, 0, 0, 0, false));
    lantern_telemetry_plan_free(after);
    lantern_telemetry_agreement_stop(NULL, SYSTEM, VIEW);
    lantern_telemetry_agreement_stop_all(NULL);
    lantern_telemetry_agreement_take(some, NULL);

    lantern_telemetry_entry_free(entry);
    lantern_telemetry_agreement_free(longer);
    lantern_telemetry_agreement_free(some);
    lantern_telemetry_agreement_free(none);
    lantern_telemetry_plan_free(plan);
    lantern_random_free(random);
}

static void an_agreement_is_kept_as_json(void)
{
    lantern_error error                 = LANTERN_INIT(lantern_error);
    lantern_telemetry_agreement* agreed = agree(OFFER_UNLIMITED, SYSTEM | PLAY, VIEW | HISTORY);
    lantern_string* text                = NULL;
    lantern_string* again               = NULL;
    CHECK_CALL(lantern_telemetry_agreement_write(agreed, NULL, &text, &error), LANTERN_OK, &error);
    lantern_telemetry_agreement* read = agreement_of(lantern_string_view(text).data);
    CHECK_CALL(lantern_telemetry_agreement_write(read, NULL, &again, &error), LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_string_view(text), lantern_string_view(again).data));
    lantern_telemetry_plan* plan = plan_of(OFFER_UNLIMITED, read);
    CHECK(SENDS(plan, SYSTEM | PLAY, VIEW | HISTORY, 0, true));

    /* A newer one is absent, and left as it is */
    static const char newer[]          = "{\"schema\":2,\"told\":{\"sections\":[],\"uses\":[]}}";
    static const char bad[]            = "{\"schema\":1}";
    lantern_telemetry_agreement* other = NULL;
    CHECK_STATUS(
        lantern_telemetry_agreement_read(newer, strlen(newer), NULL, &other, &error), LANTERN_ABSENT);
    CHECK(other == NULL);
    CHECK(lantern_telemetry_agreement_read(bad, strlen(bad), NULL, &other, &error) < 0 && other == NULL);
    CHECK_STATUS(lantern_telemetry_agreement_read(NULL, 4, NULL, &other, &error), LANTERN_ERROR_USAGE);
    lantern_string_free(again);
    CHECK_STATUS(lantern_telemetry_agreement_write(NULL, NULL, &again, &error), LANTERN_ERROR_USAGE);
    CHECK(again == NULL);

    lantern_telemetry_plan_free(plan);
    lantern_telemetry_agreement_free(read);
    lantern_string_free(text);
    lantern_telemetry_agreement_free(agreed);
}

/* ------------------------------------------------------ The document */

/* L-5.10-4, L-5.10-16 */
static void a_document_holds_what_was_agreed_to_alone(void)
{
    lantern_error error                 = LANTERN_INIT(lantern_error);
    lantern_telemetry_agreement* agreed = agree(OFFER_30, SYSTEM | APPS | HOMEBREW, VIEW | HISTORY);
    lantern_telemetry_plan* plan        = plan_of(OFFER_30, agreed);
    lantern_telemetry_draft* draft      = sample();

    /* As it was filled: a game's weeks are under one title, whatever their order */
    const lantern_telemetry* document  = lantern_telemetry_draft_document(draft);
    const lantern_telemetry_play* play = lantern_telemetry_get_play(document);
    REQUIRE(play != NULL && lantern_telemetry_play_get_titles_count(play) == 2);
    const lantern_telemetry_play_title* title = lantern_telemetry_play_get_titles_at(play, 0);
    lantern_str week                          = { NULL, 0 };
    uint64_t minutes                          = 0;
    CHECK(lantern_telemetry_play_title_get_weeks_count(title) == 2);
    CHECK(lantern_telemetry_play_title_get_weeks_at(title, 1, &week, &minutes));
    CHECK(STR_EQ(week, "2026-W52") && minutes == 20);
    CHECK(!lantern_telemetry_play_title_get_weeks_at(title, 2, &week, &minutes));

    bool may_send = false;
    CHECK_STATUS(lantern_telemetry_draft_set_apps(draft, NULL, 0, &error), LANTERN_OK);
    CHECK_CALL(lantern_telemetry_plan_prepare(plan, draft, &may_send, &error), LANTERN_OK, &error);
    CHECK(may_send);
    document = lantern_telemetry_draft_document(draft);
    CHECK(lantern_telemetry_problem(document)[0] == '\0');
    /* Nothing installed is not the same as not known */
    CHECK(lantern_telemetry_has_apps(document) && lantern_telemetry_get_apps_count(document) == 0);
    CHECK(lantern_telemetry_has_homebrew(document) && lantern_telemetry_get_homebrew_count(document) == 2);
    uint64_t build = 0;
    CHECK(lantern_telemetry_homebrew_get_build(lantern_telemetry_get_homebrew_at(document, 0), &build)
        && build == 12);
    CHECK(!lantern_telemetry_homebrew_get_build(lantern_telemetry_get_homebrew_at(document, 1), &build));
    CHECK(lantern_telemetry_get_play(document) == NULL);
    const lantern_telemetry_system* system = lantern_telemetry_get_system(document);
    CHECK(system != NULL && lantern_telemetry_system_has_modules(system));
    CHECK(STR_EQ(lantern_telemetry_system_custom_get_name(lantern_telemetry_system_get_custom(system)),
        "example-custom"));
    CHECK(lantern_telemetry_get_refused_count(document) == 1
        && STR_EQ(lantern_telemetry_get_refused_at(document, 0), "play"));
    bool without_limit = true;
    uint64_t days      = 0;
    CHECK(
        lantern_telemetry_get_history_days(document, &without_limit, &days) && !without_limit && days == 30);
    CHECK(has_text(draft, "\"apps\":[]") && !has_text(draft, "\"play\":{"));
    lantern_telemetry_draft_free(draft);

    /* Without an answer nothing may leave, and nothing is left in it */
    lantern_telemetry_plan* unasked = plan_of(OFFER_30, NULL);
    draft                           = sample();
    may_send                        = true;
    CHECK_CALL(lantern_telemetry_plan_prepare(unasked, draft, &may_send, &error), LANTERN_OK, &error);
    CHECK(!may_send);
    document = lantern_telemetry_draft_document(draft);
    CHECK(lantern_telemetry_get_system(document) == NULL && !lantern_telemetry_has_apps(document)
        && !lantern_telemetry_has_homebrew(document) && lantern_telemetry_get_play(document) == NULL);
    lantern_telemetry_plan_free(unasked);

    /* What a server would refuse is said here */
    lantern_telemetry_system_input wrong = LANTERN_INIT(lantern_telemetry_system_input);
    wrong.model                          = "OLED";
    wrong.version                        = "23.0.1";
    CHECK_STATUS(lantern_telemetry_draft_set_system(draft, &wrong, &error), LANTERN_OK);
    CHECK(!lantern_telemetry_system_has_modules(
        lantern_telemetry_get_system(lantern_telemetry_draft_document(draft))));
    CHECK_STATUS(lantern_telemetry_plan_prepare(plan, draft, &may_send, &error), LANTERN_ERROR_USAGE);
    CHECK(!may_send);

    wrong.module_count = 1;
    CHECK_STATUS(lantern_telemetry_draft_set_system(draft, &wrong, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_telemetry_draft_set_apps(draft, NULL, 1, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_telemetry_draft_set_homebrew(NULL, NULL, 0, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_telemetry_draft_set_play(draft, "2026-W51", "2026-W51", NULL, 1, NULL, 0, &error),
        LANTERN_ERROR_USAGE);
    CHECK(lantern_telemetry_draft_document(NULL) == NULL);

    lantern_telemetry_draft_free(draft);
    lantern_telemetry_plan_free(plan);
    lantern_telemetry_agreement_free(agreed);
}

/* ------------------------------------------------------ The client */

/* A client of a scripted server, with an allocator that counts. */
typedef struct setup
{
    fake_server server;
    counting_allocator counter;
    lantern_allocator allocator;
    char handshake[1024];
    lantern_transport* transport;
    lantern_client* client;
} setup;

static bool setup_open(setup* s, int offered, const char* more)
{
    memset(s, 0, sizeof(*s));
    fake_init(&s->server, ORIGIN);
    s->allocator = counting_allocator_make(&s->counter);
    hello(s->handshake, sizeof(s->handshake), offered, more);
    fake_add(&s->server, "GET", "/.well-known/lantern", 200, s->handshake);
    s->transport                 = fake_transport(&s->server, &s->allocator);
    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = ORIGIN;
    config.user_agent            = "LanternCTests/0.6";
    config.platform              = "switch";
    config.transport             = s->transport;
    config.allocator             = &s->allocator;
    lantern_handshake* shake     = NULL;
    lantern_error error          = LANTERN_INIT(lantern_error);
    const bool open              = lantern_client_create(&config, &s->client, &error) == LANTERN_OK
        && lantern_client_handshake(s->client, &shake, &error) == LANTERN_OK
        && lantern_client_set_bearer_token(s->client, "lt_lea-0123456789", &error) == LANTERN_OK;
    if (!open)
        fprintf(stderr, "    %s\n", error.detail);
    lantern_handshake_free(shake);
    s->server.requests = 0;
    return open;
}

static void setup_close(setup* s)
{
    lantern_client_free(s->client);
    lantern_transport_free(s->transport);
    CHECK(s->counter.live == 0);
}

#define OPEN(s, offered, more)                                                                               \
    do                                                                                                       \
    {                                                                                                        \
        if (!setup_open(&(s), (offered), (more)))                                                            \
        {                                                                                                    \
            setup_close(&(s));                                                                               \
            REQUIRE(false);                                                                                  \
        }                                                                                                    \
    } while (0)

/* The sample, completed for what the client's server offers */
static lantern_telemetry_draft* prepared(setup* s, const lantern_telemetry_agreement* agreed)
{
    lantern_telemetry_draft* draft = sample();
    lantern_telemetry_plan* plan   = NULL;
    lantern_error error            = LANTERN_INIT(lantern_error);
    bool may_send                  = false;
    CHECK_CALL(lantern_client_plan_telemetry(s->client, agreed, &plan, &error), LANTERN_OK, &error);
    CHECK_CALL(lantern_telemetry_plan_prepare(plan, draft, &may_send, &error), LANTERN_OK, &error);
    CHECK(may_send);
    lantern_telemetry_plan_free(plan);
    return draft;
}

static lantern_status send_it(setup* s, const char* console, const char* homebrew,
    const lantern_telemetry_draft* draft, const lantern_telemetry_agreement* agreed, lantern_error* error)
{
    lantern_telemetry_entry* entry = NULL;
    const lantern_status status    = lantern_client_send_telemetry(
        s->client, console, homebrew, lantern_telemetry_draft_document(draft), agreed, NULL, &entry, error);
    CHECK((status == LANTERN_OK) == (entry != NULL));
    lantern_telemetry_entry_free(entry);
    return status;
}

static bool last_was(const setup* s, const char* method, const char* path)
{
    return strcmp(s->server.last_method, method) == 0
        && strncmp(s->server.last_url, ORIGIN, strlen(ORIGIN)) == 0
        && strcmp(s->server.last_url + strlen(ORIGIN), path) == 0;
}

#define ENTRY                                                                                                \
    "{\"schema\":1,\"platform\":\"switch\",\"console\":\"" CONSOLE "\",\"homebrew\":\"" SHELF                \
    "\",\"received\":\"2026-12-22T19:30:00Z\",\"size\":1184,\"device\":\"Living room\","                     \
    "\"device_id\":\"d_1\",\"uses\":[\"view\",\"history\"],\"sections\":[\"system\"],\"refused\":[],"        \
    "\"stopped\":[\"apps\"],\"history\":{\"since\":\"2026-12-01\",\"days\":null}}"

static void sent_read_and_stopped(void)
{
    setup s;
    OPEN(s, 1, OFFER_30);
    CHECK(lantern_client_offers(s.client, LANTERN_FAMILY_TELEMETRY) == 1);
    CHECK(lantern_client_offers(s.client, LANTERN_FAMILY_TELEMETRY + 1) == 0);
    CHECK(lantern_client_offers(s.client, LANTERN_FAMILY_OFFLINE + 1) == 0);
    fake_add(&s.server, "PUT", ONE, 200, ENTRY);
    fake_add(&s.server, "GET", ONE, 200, ENTRY);
    fake_add(&s.server, "GET", TELEMETRY "?*", 200,
        "{\"schema\":1,\"items\":[" ENTRY "],\"total\":1,\"next\":null}");
    fake_add(&s.server, "DELETE", TELEMETRY "*", 204, "");
    lantern_error error                 = LANTERN_INIT(lantern_error);
    lantern_telemetry_agreement* agreed = agree(OFFER_30, SYSTEM | APPS, VIEW | HISTORY);
    lantern_telemetry_draft* draft      = prepared(&s, agreed);
    lantern_telemetry_entry* entry      = NULL;
    CHECK_CALL(lantern_client_send_telemetry(s.client, CONSOLE, SHELF,
                   lantern_telemetry_draft_document(draft), agreed, NULL, &entry, &error),
        LANTERN_OK, &error);
    CHECK(s.server.requests == 1 && last_was(&s, "PUT", ONE));
    lantern_string* text = NULL;
    CHECK_STATUS(
        lantern_write_telemetry(lantern_telemetry_draft_document(draft), NULL, &text, &error), LANTERN_OK);
    CHECK(s.server.last_body_size == lantern_string_view(text).size
        && memcmp(s.server.last_body, lantern_string_view(text).data, s.server.last_body_size) == 0);
    lantern_string_free(text);
    bool without_limit = false;
    uint64_t days      = 1;
    CHECK(lantern_telemetry_entry_history_get_days(
        lantern_telemetry_entry_get_history(entry), &without_limit, &days));
    CHECK(without_limit);
    lantern_telemetry_agreement_take(agreed, entry);
    lantern_telemetry_choice accepted = LANTERN_INIT(lantern_telemetry_choice);
    CHECK(lantern_telemetry_agreement_accepted(agreed, &accepted) && accepted.sections == SYSTEM);
    lantern_telemetry_entry_free(entry);
    entry = NULL;

    CHECK_CALL(lantern_client_telemetry_entry(s.client, CONSOLE, SHELF, &entry, &error), LANTERN_OK, &error);
    CHECK(last_was(&s, "GET", ONE));
    CHECK(STR_EQ(lantern_telemetry_entry_get_device(entry), "Living room"));
    lantern_telemetry_entry_free(entry);
    lantern_page_query page            = LANTERN_INIT(lantern_page_query);
    page.page_size                     = 5;
    page.cursor                        = "c2";
    lantern_telemetry_entries* entries = NULL;
    CHECK_CALL(lantern_client_telemetry(s.client, &page, &entries, &error), LANTERN_OK, &error);
    CHECK(last_was(&s, "GET", TELEMETRY "?page_size=5&cursor=c2"));
    CHECK(lantern_telemetry_entries_get_items_count(entries) == 1);
    lantern_telemetry_entries_free(entries);

    /* L-5.10-11: one use, one section, all of it, and every console */
    CHECK_CALL(
        lantern_client_stop_telemetry(s.client, CONSOLE, SHELF, "history", &error), LANTERN_OK, &error);
    CHECK(last_was(&s, "DELETE", ONE "/history"));
    CHECK_CALL(lantern_client_stop_telemetry(s.client, CONSOLE, SHELF, "play", &error), LANTERN_OK, &error);
    CHECK(last_was(&s, "DELETE", ONE "/play"));
    CHECK_CALL(lantern_client_stop_telemetry(s.client, CONSOLE, SHELF, NULL, &error), LANTERN_OK, &error);
    CHECK(last_was(&s, "DELETE", ONE));
    CHECK_CALL(lantern_client_stop_all_telemetry(s.client, &error), LANTERN_OK, &error);
    CHECK(last_was(&s, "DELETE", TELEMETRY));
    /* A word that names nothing never becomes "all of it" */
    const int before = s.server.requests;
    CHECK_STATUS(lantern_client_stop_telemetry(s.client, CONSOLE, SHELF, "", &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_client_stop_telemetry(s.client, CONSOLE, SHELF, "saves", &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_client_stop_telemetry(s.client, NULL, SHELF, NULL, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_client_stop_telemetry(s.client, CONSOLE, "../account", NULL, &error), LANTERN_ERROR_USAGE);
    CHECK(s.server.requests == before);

    lantern_telemetry_draft_free(draft);
    lantern_telemetry_agreement_free(agreed);
    setup_close(&s);
}

/* L-5.10-31, L-5.10-32 */
static void a_410_says_that_it_was_stopped(void)
{
    setup s;
    OPEN(s, 1, OFFER_30);
    fake_problem(
        &s.server, "PUT", ONE, 410, "{\"schema\":1,\"title\":\"Gone\",\"status\":410,\"code\":\"gone\"}");
    lantern_error error                 = LANTERN_INIT(lantern_error);
    lantern_telemetry_agreement* agreed = agree(OFFER_30, SYSTEM, VIEW);
    lantern_telemetry_draft* draft      = prepared(&s, agreed);
    CHECK(send_it(&s, CONSOLE, SHELF, draft, agreed, &error) < 0);
    CHECK(error.code == LANTERN_CODE_GONE);
    lantern_telemetry_draft_free(draft);
    lantern_telemetry_agreement_free(agreed);
    setup_close(&s);
}

/* L-5.10-1, L-5.10-4, L-5.10-6, L-5.10-10 */
static void nothing_leaves_when_it_should_not(void)
{
    setup s;
    OPEN(s, 1, OFFER_30);
    lantern_error error                 = LANTERN_INIT(lantern_error);
    lantern_telemetry_agreement* agreed = agree(OFFER_30, SYSTEM | APPS, VIEW | HISTORY);
    lantern_telemetry_agreement* none   = agree(OFFER_30, 0, 0);
    lantern_telemetry_draft* good       = prepared(&s, agreed);
    CHECK_STATUS(send_it(&s, CONSOLE, SHELF, good, none, &error), LANTERN_ERROR_REFUSED);
    CHECK_STATUS(send_it(&s, CONSOLE, SHELF, good, NULL, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(send_it(&s, "short", SHELF, good, agreed, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(send_it(&s, CONSOLE, "Shelf", good, agreed, &error), LANTERN_ERROR_USAGE);

    /* A section filled after it was prepared, which they refused */
    lantern_telemetry_draft* more = prepared(&s, agreed);
    CHECK_STATUS(lantern_telemetry_draft_set_homebrew(more, NULL, 0, &error), LANTERN_OK);
    CHECK_STATUS(send_it(&s, CONSOLE, SHELF, more, agreed, &error), LANTERN_ERROR_REFUSED);
    lantern_telemetry_draft_free(more);

    /* Above `limits.telemetry_size` */
    enum
    {
        MANY = 1000
    };
    static lantern_telemetry_app_input apps[MANY];
    static char ids[MANY][16];
    for (size_t i = 0; i < MANY; ++i)
    {
        snprintf(ids[i], sizeof(ids[i]), "app-%u", (unsigned)i);
        const lantern_telemetry_app_input app = { GAME, ids[i], "base", 0, NULL };
        apps[i]                               = app;
    }
    more = prepared(&s, agreed);
    CHECK_STATUS(lantern_telemetry_draft_set_apps(more, apps, MANY, &error), LANTERN_OK);
    CHECK_STATUS(send_it(&s, CONSOLE, SHELF, more, agreed, &error), LANTERN_ERROR_LIMIT);
    lantern_telemetry_draft_free(more);

    /* The user stopped one use since: the document made before does not leave */
    lantern_telemetry_agreement_stop(agreed, 0, HISTORY);
    CHECK_STATUS(send_it(&s, CONSOLE, SHELF, good, agreed, &error), LANTERN_ERROR_REFUSED);
    CHECK(s.server.requests == 0);
    setup_close(&s);

    /* Not offered, or turned off with some still kept (L-5.10-5) */
    static const char* const offers[] = { "", OFFERED("[]", "[]") };
    for (size_t i = 0; i < COUNT(offers); ++i)
    {
        setup off;
        OPEN(off, (int)i, offers[i]);
        lantern_telemetry_plan* plan = NULL;
        CHECK_CALL(lantern_client_plan_telemetry(off.client, agreed, &plan, &error), LANTERN_OK, &error);
        CHECK(ASKS(plan, 0, 0, 0, false) && SENDS(plan, 0, 0, 0, false));
        CHECK(send_it(&off, CONSOLE, SHELF, good, agreed, &error) < 0);
        CHECK(off.server.requests == 0);
        lantern_telemetry_plan_free(plan);
        setup_close(&off);
    }
    lantern_telemetry_draft_free(good);
    lantern_telemetry_agreement_free(none);
    lantern_telemetry_agreement_free(agreed);
}

/* L-5.10-45, L-5.10-48, L-5.10-58 */
static void for_the_rankings_alone(void)
{
#define OFFER_RANKINGS                                                                                       \
    OFFERED("[\"system\",\"apps\",\"play\"]", "[\"view\",\"rankings\"]")                                     \
    ",\"limits\":{\"page_size\":500,\"rankings_accounts\":5}"
    setup s;
    OPEN(s, 1, OFFER_RANKINGS);
    fake_add(&s.server, "PUT", ONE, 200, ENTRY);
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_telemetry_plan* plan = NULL;
    lantern_telemetry_choice ask = LANTERN_INIT(lantern_telemetry_choice);
    CHECK_CALL(lantern_client_plan_telemetry(s.client, NULL, &plan, &error), LANTERN_OK, &error);
    CHECK(lantern_telemetry_plan_ask(plan, &ask) && ask.rankings_accounts == 5);
    lantern_telemetry_agreement* agreed = answer(plan, SYSTEM | APPS, RANKINGS);
    lantern_telemetry_plan_free(plan);
    lantern_telemetry_draft* draft    = prepared(&s, agreed);
    const lantern_telemetry* document = lantern_telemetry_draft_document(draft);
    uint64_t accounts                 = 0;
    CHECK(lantern_telemetry_get_system(document) == NULL && lantern_telemetry_has_apps(document));
    CHECK(lantern_telemetry_get_rankings_accounts(document, &accounts) && accounts == 5);
    CHECK_CALL(send_it(&s, CONSOLE, SHELF, draft, agreed, &error), LANTERN_OK, &error);
    lantern_telemetry_draft_free(draft);
    lantern_telemetry_agreement_free(agreed);
    setup_close(&s);
}

const test_case telemetry_tests[] = {
    { "telemetry: the minutes of a week, and those that are not known", the_vectors_of_minutes },
    { "telemetry: what to ask and what may leave, by the vectors", the_vectors_of_plans },
    { "telemetry: the documents a server takes, and those it refuses", the_vectors_of_documents },
    { "telemetry: the entries a server gives", the_vectors_of_entries },
    { "telemetry: words, weeks and ids", words_weeks_and_ids },
    { "telemetry: the lists among the sections", the_lists_among_the_sections },
    { "telemetry: an agreement from the first question to the last", from_the_first_question_to_the_last },
    { "telemetry: an agreement is kept as JSON", an_agreement_is_kept_as_json },
    { "telemetry: a document holds what was agreed to alone", a_document_holds_what_was_agreed_to_alone },
    { "telemetry client: a document sent, read and stopped", sent_read_and_stopped },
    { "telemetry client: a 410 says that its user stopped it all", a_410_says_that_it_was_stopped },
    { "telemetry client: nothing leaves when it should not", nothing_leaves_when_it_should_not },
    { "telemetry client: for the rankings alone, only what they read leaves", for_the_rankings_alone },
};
const size_t telemetry_test_count = COUNT(telemetry_tests);
