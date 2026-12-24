/*
 * The JNI side of Telemetry.kt (SPEC.md § 5.10). The agreement of the user
 * crosses as the JSON that the app keeps; what a console says of itself, as
 * arrays of texts, one a section.
 */
#include "lantern_jni.h"

#include <stdlib.h>
#include <string.h>

JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_newConsoleId(JNIEnv* env, jobject self);
JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_isoWeek(
    JNIEnv* env, jobject self, jint year, jint month, jint day);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientPlanTelemetry(
    JNIEnv* env, jobject self, jlong handle, jbyteArray agreed);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_clientAnswerTelemetry(
    JNIEnv* env, jobject self, jlong handle, jbyteArray agreed, jint sections, jint uses);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientSendTelemetry(JNIEnv* env, jobject self,
    jlong handle, jbyteArray agreed, jstring console, jstring homebrew, jobjectArray app, jobjectArray system,
    jobjectArray apps, jobjectArray homebrews, jobjectArray play, jobjectArray transfers);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientStopTelemetry(JNIEnv* env, jobject self,
    jlong handle, jbyteArray agreed, jstring console, jstring homebrew, jint section, jint use);

static native_client* client_of(jlong handle)
{
    return (native_client*)(intptr_t)handle;
}

JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_newConsoleId(JNIEnv* env, jobject self)
{
    (void)self;
    lantern_error error    = LANTERN_INIT(lantern_error);
    lantern_random* random = NULL;
    char out[LANTERN_CONSOLE_ID_SIZE];
    lantern_status status = lantern_random_create_system(NULL, &random, &error);
    if (status == LANTERN_OK)
        status = lantern_new_console_id(random, out, &error);
    lantern_random_free(random);
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    return (*env)->NewStringUTF(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_isoWeek(
    JNIEnv* env, jobject self, jint year, jint month, jint day)
{
    (void)self;
    char out[LANTERN_WEEK_SIZE];
    return month > 0 && day > 0 && lantern_iso_week(year, (uint32_t)month, (uint32_t)day, out)
        ? (*env)->NewStringUTF(env, out)
        : NULL;
}

/* The agreement kept, NULL for none. LANTERN_ABSENT for one of a newer version of the app */
static lantern_status read_agreement(
    JNIEnv* env, jbyteArray text, lantern_telemetry_agreement** out, lantern_error* error)
{
    *out = NULL;
    if (text == NULL)
        return LANTERN_OK;
    jbyte* bytes = (*env)->GetByteArrayElements(env, text, NULL);
    if (bytes == NULL)
    {
        (*env)->ExceptionClear(env); /* told as an error, as the rest is */
        lantern_error_set(error, LANTERN_ERROR_MEMORY, "no memory for the agreement");
        return LANTERN_ERROR_MEMORY;
    }
    const lantern_status status = lantern_telemetry_agreement_read(
        (const char*)bytes, (size_t)(*env)->GetArrayLength(env, text), NULL, out, error);
    (*env)->ReleaseByteArrayElements(env, text, bytes, JNI_ABORT);
    return status;
}

static void add_choice(const field_list* out, bool given, const lantern_telemetry_choice* choice)
{
    add_flag(out, given);
    add_count(out, choice->sections);
    add_count(out, choice->uses);
    add_flag(out, choice->history_without_limit);
    add_count(out, choice->history_days);
    add_count(out, choice->rankings_accounts);
}

/* What to ask, then what may leave. NULL for an agreement of a newer version: neither */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientPlanTelemetry(
    JNIEnv* env, jobject self, jlong handle, jbyteArray agreed)
{
    (void)self;
    lantern_error error               = LANTERN_INIT(lantern_error);
    lantern_telemetry_agreement* kept = NULL;
    lantern_telemetry_plan* plan      = NULL;
    lantern_status status             = read_agreement(env, agreed, &kept, &error);
    if (status == LANTERN_OK)
        status = lantern_client_plan_telemetry(client_of(handle)->client, kept, &plan, &error);
    lantern_telemetry_agreement_free(kept);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    lantern_telemetry_choice ask  = LANTERN_INIT(lantern_telemetry_choice);
    lantern_telemetry_choice send = LANTERN_INIT(lantern_telemetry_choice);
    const bool asks               = lantern_telemetry_plan_ask(plan, &ask);
    const bool sends              = lantern_telemetry_plan_send(plan, &send);
    lantern_telemetry_plan_free(plan);
    const field_list out = new_fields(env);
    add_choice(&out, asks, &ask);
    add_choice(&out, sends, &send);
    return out.list;
}

/* An agreement as the JSON the app keeps; NULL, thrown, when it cannot be written */
static jbyteArray agreement_text(JNIEnv* env, const lantern_telemetry_agreement* agreed)
{
    lantern_error error  = LANTERN_INIT(lantern_error);
    lantern_string* text = NULL;
    jbyteArray out       = NULL;
    if (lantern_telemetry_agreement_write(agreed, NULL, &text, &error) == LANTERN_OK)
        out = new_bytes(env, lantern_string_view(text));
    else
        throw_error(env, &error);
    lantern_string_free(text);
    return out;
}

static void throw_unless_pending(JNIEnv* env, lantern_status status, const lantern_error* error)
{
    if ((*env)->ExceptionCheck(env))
        return;
    if (status == LANTERN_ABSENT)
        throw_status(env, LANTERN_ERROR_UNSUPPORTED, "an agreement kept by a newer version of the app");
    else
        throw_error(env, error);
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_clientAnswerTelemetry(
    JNIEnv* env, jobject self, jlong handle, jbyteArray agreed, jint sections, jint uses)
{
    (void)self;
    native_client* native              = client_of(handle);
    lantern_error error                = LANTERN_INIT(lantern_error);
    lantern_telemetry_agreement* kept  = NULL;
    lantern_telemetry_agreement* given = NULL;
    lantern_telemetry_plan* plan       = NULL;
    lantern_status status              = read_agreement(env, agreed, &kept, &error);
    if (status == LANTERN_OK)
        status = lantern_client_plan_telemetry(native->client, kept, &plan, &error);
    if (status == LANTERN_OK)
        status = lantern_telemetry_plan_answer(
            plan, (uint32_t)sections, (uint32_t)uses, native->random, NULL, &given, &error);
    jbyteArray out = NULL;
    if (status == LANTERN_OK)
        out = agreement_text(env, given);
    else
        throw_unless_pending(env, status, &error);
    lantern_telemetry_plan_free(plan);
    lantern_telemetry_agreement_free(given);
    lantern_telemetry_agreement_free(kept);
    return out;
}

/* What the console says, section by section; one whose array is null is not known, and stays out */
typedef struct console_texts
{
    text_list app; /* name, version */
    text_list system; /* model, version, the modified system's name and version, "true" when its modules are
                     known, then id, name and version of each */
    text_list apps; /* title, app, type, version code, version name */
    text_list homebrews; /* id, name, version, build, source */
    text_list play; /* first week, last week, how many are partial, those, then title, week, minutes */
    text_list transfers; /* set_transfers() */
} console_texts;

#define SYSTEM_TEXTS 5
#define MODULE_TEXTS 3
#define APP_TEXTS 5
#define HOMEBREW_TEXTS 5
#define PLAY_TEXTS 3
#define MINUTES_TEXTS 3
#define DOWNLOAD_TEXTS (6 + LANTERN_SLOW_CAUSES)

static uint64_t number(const char* text)
{
    return text == NULL ? 0 : strtoull(text, NULL, 10);
}

static lantern_status no_memory(lantern_error* error)
{
    lantern_error_set(error, LANTERN_ERROR_MEMORY, "no memory for the telemetry");
    return LANTERN_ERROR_MEMORY;
}

static lantern_status set_system(lantern_telemetry_draft* draft, const text_list* from, lantern_error* error)
{
    const size_t count                      = (from->count - SYSTEM_TEXTS) / MODULE_TEXTS;
    lantern_telemetry_module_input* modules = calloc(count + 1, sizeof *modules);
    if (modules == NULL)
        return no_memory(error);
    for (size_t i = 0; i < count; ++i)
    {
        char* const* one   = from->items + SYSTEM_TEXTS + MODULE_TEXTS * i;
        modules[i].id      = one[0];
        modules[i].name    = one[1];
        modules[i].version = one[2];
    }
    lantern_telemetry_system_input system = LANTERN_INIT(lantern_telemetry_system_input);
    system.model                          = from->items[0];
    system.version                        = from->items[1];
    system.custom_name                    = from->items[2];
    system.custom_version                 = from->items[3];
    system.has_modules                    = from->items[4] != NULL;
    system.modules                        = modules;
    system.module_count                   = count;
    const lantern_status status           = lantern_telemetry_draft_set_system(draft, &system, error);
    free(modules);
    return status;
}

static lantern_status set_apps(lantern_telemetry_draft* draft, const text_list* from, lantern_error* error)
{
    const size_t count                = from->count / APP_TEXTS;
    lantern_telemetry_app_input* apps = calloc(count + 1, sizeof *apps);
    if (apps == NULL)
        return no_memory(error);
    for (size_t i = 0; i < count; ++i)
    {
        char* const* one     = from->items + APP_TEXTS * i;
        apps[i].title_id     = one[0];
        apps[i].app_id       = one[1];
        apps[i].type         = one[2];
        apps[i].version_code = number(one[3]);
        apps[i].version_name = one[4];
    }
    const lantern_status status = lantern_telemetry_draft_set_apps(draft, apps, count, error);
    free(apps);
    return status;
}

static lantern_status set_homebrew(
    lantern_telemetry_draft* draft, const text_list* from, lantern_error* error)
{
    const size_t count                     = from->count / HOMEBREW_TEXTS;
    lantern_telemetry_homebrew_input* list = calloc(count + 1, sizeof *list);
    if (list == NULL)
        return no_memory(error);
    for (size_t i = 0; i < count; ++i)
    {
        char* const* one  = from->items + HOMEBREW_TEXTS * i;
        list[i].id        = one[0];
        list[i].name      = one[1];
        list[i].version   = one[2];
        list[i].has_build = one[3] != NULL;
        list[i].build     = number(one[3]);
        list[i].source    = one[4];
    }
    const lantern_status status = lantern_telemetry_draft_set_homebrew(draft, list, count, error);
    free(list);
    return status;
}

static lantern_status set_play(lantern_telemetry_draft* draft, const text_list* from, lantern_error* error)
{
    const size_t partial              = (size_t)number(from->items[2]);
    const size_t first                = PLAY_TEXTS + partial;
    const size_t count                = (from->count - first) / MINUTES_TEXTS;
    lantern_telemetry_minutes* played = calloc(count + 1, sizeof *played);
    if (played == NULL)
        return no_memory(error);
    for (size_t i = 0; i < count; ++i)
    {
        char* const* one   = from->items + first + MINUTES_TEXTS * i;
        played[i].title_id = one[0];
        played[i].week     = one[1];
        played[i].minutes  = number(one[2]);
    }
    const lantern_status status = lantern_telemetry_draft_set_play(draft, from->items[0], from->items[1],
        (const char* const*)from->items + PLAY_TEXTS, partial, played, count, error);
    free(played);
    return status;
}

/* The week, then for each download: bytes, how long it lasted, what it spent on each cause, its week, link,
 * storage and bars */
static lantern_status set_transfers(
    lantern_telemetry_draft* draft, const text_list* from, lantern_error* error)
{
    const size_t count             = (from->count - 1) / DOWNLOAD_TEXTS;
    lantern_measured_download* all = calloc(count + 1, sizeof *all);
    if (all == NULL)
        return no_memory(error);
    for (size_t i = 0; i < count; ++i)
    {
        char* const* one = from->items + 1 + DOWNLOAD_TEXTS * i;
        all[i].bytes     = number(one[0]);
        all[i].lasted_ms = number(one[1]);
        for (size_t cause = 0; cause < LANTERN_SLOW_CAUSES; ++cause)
            all[i].spent_ms[cause] = number(one[2 + cause]);
        char* const* rest   = one + 2 + LANTERN_SLOW_CAUSES;
        const uint64_t bars = number(rest[3]);
        all[i].week         = rest[0];
        all[i].link         = (lantern_transfer_link)number(rest[1]);
        all[i].storage      = (lantern_transfer_storage)number(rest[2]);
        all[i].has_bars     = rest[3] != NULL;
        all[i].bars         = bars > UINT8_MAX ? UINT8_MAX : (uint8_t)bars;
    }
    const lantern_status status
        = lantern_telemetry_draft_set_transfers(draft, from->items[0], all, count, error);
    free(all);
    return status;
}

/* `known` says which sections the app gave: an array with nothing in it is a section with nothing in it */
static lantern_status fill(
    const console_texts* from, uint32_t known, lantern_telemetry_draft** out, lantern_error* error)
{
    if (from->app.failed || from->system.failed || from->apps.failed || from->homebrews.failed
        || from->play.failed || from->transfers.failed)
        return no_memory(error);
    lantern_client_app_input app = LANTERN_INIT(lantern_client_app_input);
    app.name                     = from->app.items[0];
    app.version                  = from->app.items[1];
    lantern_status status        = lantern_telemetry_draft_create(&app, NULL, out, error);
    if (status == LANTERN_OK && (known & LANTERN_TELEMETRY_SECTION_SYSTEM) != 0)
        status = set_system(*out, &from->system, error);
    if (status == LANTERN_OK && (known & LANTERN_TELEMETRY_SECTION_APPS) != 0)
        status = set_apps(*out, &from->apps, error);
    if (status == LANTERN_OK && (known & LANTERN_TELEMETRY_SECTION_HOMEBREW) != 0)
        status = set_homebrew(*out, &from->homebrews, error);
    if (status == LANTERN_OK && (known & LANTERN_TELEMETRY_SECTION_PLAY) != 0)
        status = set_play(*out, &from->play, error);
    if (status == LANTERN_OK && (known & LANTERN_TELEMETRY_SECTION_TRANSFERS) != 0)
        status = set_transfers(*out, &from->transfers, error);
    return status;
}

/* Plans again, keeps what the user agreed to, sends it, and takes into `kept` what they stopped elsewhere */
static lantern_status send_draft(lantern_client* client, const char* console, const char* homebrew,
    lantern_telemetry_draft* draft, lantern_telemetry_agreement* kept, bool* sent, lantern_error* error)
{
    lantern_telemetry_plan* plan   = NULL;
    lantern_telemetry_entry* entry = NULL;
    bool may_send                  = false;
    lantern_status status          = lantern_client_plan_telemetry(client, kept, &plan, error);
    if (status == LANTERN_OK)
        status = lantern_telemetry_plan_prepare(plan, draft, &may_send, error);
    lantern_telemetry_plan_free(plan);
    if (status != LANTERN_OK || !may_send)
        return status;
    status = lantern_client_send_telemetry(
        client, console, homebrew, lantern_telemetry_draft_document(draft), kept, NULL, &entry, error);
    *sent = status >= 0;
    if (status == LANTERN_OK)
        lantern_telemetry_agreement_take(kept, entry);
    lantern_telemetry_entry_free(entry);
    if (status < 0 && error->effective_code == LANTERN_CODE_GONE)
    {
        lantern_telemetry_agreement_stop_all(kept); /* they stopped it all: nothing asks again (L-5.10-32) */
        return LANTERN_OK;
    }
    return status < 0 ? status : LANTERN_OK;
}

/* [whether something was sent, the agreement to keep] */
static jobject give_agreement(JNIEnv* env, bool done, const lantern_telemetry_agreement* agreed)
{
    jbyteArray text = agreement_text(env, agreed);
    if (text == NULL)
        return NULL;
    const field_list out = new_fields(env);
    add_flag(&out, done);
    (void)(*env)->CallBooleanMethod(env, out.list, out.add, text);
    return out.list;
}

JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientSendTelemetry(JNIEnv* env, jobject self,
    jlong handle, jbyteArray agreed, jstring console, jstring homebrew, jobjectArray app, jobjectArray system,
    jobjectArray apps, jobjectArray homebrews, jobjectArray play, jobjectArray transfers)
{
    (void)self;
    lantern_error error               = LANTERN_INIT(lantern_error);
    lantern_telemetry_agreement* kept = NULL;
    lantern_telemetry_draft* draft    = NULL;
    bool sent                         = false;
    const uint32_t known              = (system != NULL ? LANTERN_TELEMETRY_SECTION_SYSTEM : 0U)
        | (apps != NULL ? LANTERN_TELEMETRY_SECTION_APPS : 0U)
        | (homebrews != NULL ? LANTERN_TELEMETRY_SECTION_HOMEBREW : 0U)
        | (play != NULL ? LANTERN_TELEMETRY_SECTION_PLAY : 0U)
        | (transfers != NULL ? LANTERN_TELEMETRY_SECTION_TRANSFERS : 0U);
    console_texts from    = { read_texts(env, app), read_texts(env, system), read_texts(env, apps),
           read_texts(env, homebrews), read_texts(env, play), read_texts(env, transfers) };
    const char* c         = text_of(env, console);
    const char* h         = text_of(env, homebrew);
    lantern_status status = read_agreement(env, agreed, &kept, &error);
    if (status == LANTERN_OK)
        status = fill(&from, known, &draft, &error);
    if (status == LANTERN_OK)
        status = send_draft(client_of(handle)->client, c, h, draft, kept, &sent, &error);
    release_text(env, console, c);
    release_text(env, homebrew, h);
    free_texts(&from.app);
    free_texts(&from.system);
    free_texts(&from.apps);
    free_texts(&from.homebrews);
    free_texts(&from.play);
    free_texts(&from.transfers);
    jobject out = NULL;
    if (status == LANTERN_OK)
        out = give_agreement(env, sent, kept);
    else
        throw_unless_pending(env, status, &error);
    lantern_telemetry_draft_free(draft);
    lantern_telemetry_agreement_free(kept);
    return out;
}

/* `section` or `use`, a bit of its set, or 0 and 0 for all of it. The device keeps the stop whatever the
 * server answers: [whether the server was told, the agreement to keep] */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientStopTelemetry(JNIEnv* env, jobject self,
    jlong handle, jbyteArray agreed, jstring console, jstring homebrew, jint section, jint use)
{
    (void)self;
    lantern_error error               = LANTERN_INIT(lantern_error);
    lantern_telemetry_agreement* kept = NULL;
    lantern_status status             = read_agreement(env, agreed, &kept, &error);
    if (status != LANTERN_OK)
    {
        throw_unless_pending(env, status, &error);
        return NULL;
    }
    const char* word = section != 0 ? lantern_telemetry_section_word((uint32_t)section)
        : use != 0                  ? lantern_telemetry_use_word((uint32_t)use)
                                    : NULL;
    if (word == NULL)
        lantern_telemetry_agreement_stop_all(kept);
    else
        lantern_telemetry_agreement_stop(kept, (uint32_t)section, (uint32_t)use);
    const char* c = text_of(env, console);
    const char* h = text_of(env, homebrew);
    status        = lantern_client_stop_telemetry(client_of(handle)->client, c, h, word, &error);
    release_text(env, console, c);
    release_text(env, homebrew, h);
    jobject out = NULL;
    if (status == LANTERN_ERROR_USAGE)
        throw_error(env, &error); /* the caller's mistake, never the server's answer */
    else
        out = give_agreement(env, status == LANTERN_OK, kept);
    lantern_telemetry_agreement_free(kept);
    return out;
}
