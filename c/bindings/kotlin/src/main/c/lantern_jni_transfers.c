/*
 * The JNI side of Transfers.kt: the app's PaceWatch, called back on the thread
 * that downloads, a server's maintenance, the line for its files, and what the
 * library says of a measured download.
 */
#include "lantern_jni.h"

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_downloadCounts(
    JNIEnv* env, jobject self, jlong bytes, jlong lasted);
JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_downloadSlowedBy(
    JNIEnv* env, jobject self, jlong lasted, jlongArray spent);
JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_slowCauseOf(JNIEnv* env, jobject self, jint word);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientMaintenance(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_clientHandshakeDue(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_serverLineCreate(JNIEnv* env, jobject self);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_serverLineFree(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientQueuePlace(
    JNIEnv* env, jobject self, jlong handle, jboolean pass);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientLeaveQueue(
    JNIEnv* env, jobject self, jlong handle);

/* NULL once the app's watch threw, or on a thread that the JVM does not know */
static JNIEnv* env_of(const native_client* native)
{
    JNIEnv* env = NULL;
    if (native->pace_thrown != NULL
        || (*native->vm)->GetEnv(native->vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK)
        return NULL;
    return env;
}

/* An exception ends the download, and is kept for its caller: false then */
static bool pace_said(JNIEnv* env, native_client* native)
{
    const jthrowable thrown = (*env)->ExceptionOccurred(env);
    if (thrown == NULL)
        return true;
    (*env)->ExceptionClear(env);
    native->pace_thrown = (jthrowable)(*env)->NewGlobalRef(env, thrown);
    (*env)->DeleteLocalRef(env, thrown);
    return false;
}

static void pace_heard(void* user, const lantern_pace_heard* said)
{
    native_client* native = user;
    JNIEnv* env           = env_of(native);
    if (env == NULL)
        return;
    char hex[65];
    lantern_digest_to_hex(said->file, hex);
    jstring file = (*env)->NewStringUTF(env, hex);
    if (file != NULL)
        (*env)->CallVoidMethod(env, native->pace, native->pace_heard, file, (jint)said->from,
            (jint)said->pace.word, (jint)said->pace.on, (jlong)said->pace.ends_in, (jlong)said->wait_ms);
    (void)pace_said(env, native);
    if (file != NULL)
        (*env)->DeleteLocalRef(env, file);
}

static bool pace_pause(void* user, uint32_t milliseconds)
{
    native_client* native = user;
    JNIEnv* env           = env_of(native);
    if (env == NULL)
        return false;
    const jboolean go_on
        = (*env)->CallBooleanMethod(env, native->pace, native->pace_pause, (jlong)milliseconds);
    return pace_said(env, native) && go_on == JNI_TRUE;
}

/* As Fields.maintenance() reads it */
static jobject maintenance_fields(JNIEnv* env, const lantern_maintenance* said)
{
    const field_list out = new_fields(env);
    if (out.list == NULL)
        return NULL;
    bool active    = false;
    uint64_t retry = 0;
    (void)lantern_maintenance_get_active(said, &active);
    add_flag(&out, active);
    add_text(&out, lantern_maintenance_get_start(said));
    add_text(&out, lantern_maintenance_get_end(said));
    add_text(&out, lantern_maintenance_get_text(said));
    if (lantern_maintenance_get_retry(said, &retry))
        add_count(&out, retry);
    else
        add_chars(&out, "");
    for (size_t i = 0; i < lantern_maintenance_get_open_count(said); ++i)
        add_text(&out, lantern_maintenance_get_open_at(said, i));
    return out.list;
}

static bool pace_maintenance(void* user, const lantern_maintenance* said)
{
    native_client* native = user;
    JNIEnv* env           = env_of(native);
    if (env == NULL)
        return false;
    jobject fields = maintenance_fields(env, said);
    jboolean waits = JNI_FALSE;
    if (!(*env)->ExceptionCheck(env))
        waits = (*env)->CallBooleanMethod(env, native->pace, native->pace_maintenance, fields);
    const bool went_well = pace_said(env, native);
    if (fields != NULL)
        (*env)->DeleteLocalRef(env, fields);
    return went_well && waits == JNI_TRUE;
}

static void add_optional(const field_list* out, bool said, uint64_t value)
{
    if (said)
        add_count(out, value);
    else
        add_chars(out, "");
}

/* As Fields.queuePlace() reads it */
static jobject place_fields(JNIEnv* env, const lantern_queue_place* place)
{
    const field_list out = new_fields(env);
    if (out.list == NULL)
        return NULL;
    bool priority  = false;
    uint64_t value = 0;
    bool said      = false;
    add_text(&out, lantern_queue_place_get_state(place));
    said = lantern_queue_place_get_position(place, &value);
    add_optional(&out, said, value);
    said = lantern_queue_place_get_wait(place, &value);
    add_optional(&out, said, value);
    (void)lantern_queue_place_get_priority(place, &priority);
    add_flag(&out, priority);
    said = lantern_queue_place_get_passes(place, &value);
    add_optional(&out, said, value);
    return out.list;
}

static bool pace_queued(void* user, const lantern_queue_place* place)
{
    native_client* native = user;
    JNIEnv* env           = env_of(native);
    if (env == NULL)
        return false;
    jobject fields = place_fields(env, place);
    jboolean waits = JNI_FALSE;
    if (!(*env)->ExceptionCheck(env))
        waits = (*env)->CallBooleanMethod(env, native->pace, native->pace_queued, fields);
    const bool went_well = pace_said(env, native);
    if (fields != NULL)
        (*env)->DeleteLocalRef(env, fields);
    return went_well && waits == JNI_TRUE;
}

lantern_status make_pace_watch(JNIEnv* env, native_client* native, jobject pace, lantern_error* error)
{
    jclass type              = (*env)->GetObjectClass(env, pace);
    native->pace             = (*env)->NewGlobalRef(env, pace);
    native->pace_heard       = (*env)->GetMethodID(env, type, "heard", "(Ljava/lang/String;IIIJJ)V");
    native->pace_pause       = (*env)->GetMethodID(env, type, "pause", "(J)Z");
    native->pace_maintenance = (*env)->GetMethodID(env, type, "maintenance", "(Ljava/util/ArrayList;)Z");
    native->pace_queued      = (*env)->GetMethodID(env, type, "queued", "(Ljava/util/ArrayList;)Z");

    lantern_pace_callbacks callbacks = LANTERN_INIT(lantern_pace_callbacks);
    callbacks.user                   = native;
    callbacks.heard                  = pace_heard;
    callbacks.pause                  = pace_pause;
    callbacks.maintenance            = pace_maintenance;
    callbacks.queued                 = pace_queued;
    return lantern_pace_watch_create(&callbacks, NULL, &native->lantern_pace, error);
}

JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientMaintenance(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)self;
    const native_client* native = (const native_client*)(intptr_t)handle;
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_maintenance* said   = NULL;
    const lantern_status status = lantern_client_maintenance(native->client, &said, &error);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    jobject out = maintenance_fields(env, said);
    lantern_maintenance_free(said);
    return out;
}

/* -1: nothing asks for it */
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_clientHandshakeDue(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    const native_client* native = (const native_client*)(intptr_t)handle;
    uint64_t due                = 0;
    return lantern_client_handshake_due(native->client, &due) ? (jlong)due : -1;
}

JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_serverLineCreate(JNIEnv* env, jobject self)
{
    (void)self;
    lantern_error error       = LANTERN_INIT(lantern_error);
    lantern_server_line* line = NULL;
    if (lantern_server_line_create(NULL, &line, &error) != LANTERN_OK)
        throw_error(env, &error);
    return (jlong)(intptr_t)line;
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_serverLineFree(JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    lantern_server_line_free((lantern_server_line*)(intptr_t)handle);
}

/* Where the device stands, once it used a pass when `pass` says so */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientQueuePlace(
    JNIEnv* env, jobject self, jlong handle, jboolean pass)
{
    (void)self;
    const native_client* native = (const native_client*)(intptr_t)handle;
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_queue_place* place  = NULL;
    const lantern_status status = pass == JNI_TRUE
        ? lantern_client_use_queue_pass(native->client, &place, &error)
        : lantern_client_queue_place(native->client, &place, &error);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    jobject out = place_fields(env, place);
    lantern_queue_place_free(place);
    return out;
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientLeaveQueue(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)self;
    const native_client* native = (const native_client*)(intptr_t)handle;
    lantern_error error         = LANTERN_INIT(lantern_error);
    if (lantern_client_leave_queue(native->client, &error) != LANTERN_OK)
        throw_error(env, &error);
}

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_downloadCounts(
    JNIEnv* env, jobject self, jlong bytes, jlong lasted)
{
    (void)env;
    (void)self;
    lantern_measured_download download = { 0 };
    download.bytes                     = (uint64_t)bytes;
    download.lasted_ms                 = (uint64_t)lasted;
    return lantern_download_counts(&download) ? JNI_TRUE : JNI_FALSE;
}

/* The cause's place, -1 for none */
JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_downloadSlowedBy(
    JNIEnv* env, jobject self, jlong lasted, jlongArray spent)
{
    (void)self;
    lantern_measured_download download = { 0 };
    download.lasted_ms                 = (uint64_t)lasted;
    jlong times[LANTERN_SLOW_CAUSES]   = { 0 };
    (*env)->GetLongArrayRegion(env, spent, 0, LANTERN_SLOW_CAUSES, times);
    for (size_t i = 0; i < LANTERN_SLOW_CAUSES; ++i)
        download.spent_ms[i] = (uint64_t)times[i];
    lantern_slow_cause cause = -1;
    return lantern_download_slowed_by(&download, &cause) ? (jint)cause : -1;
}

JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_slowCauseOf(JNIEnv* env, jobject self, jint word)
{
    (void)env;
    (void)self;
    const lantern_pace pace = { word, LANTERN_PACE_ON_UNSAID, 0 };
    return (jint)lantern_slow_cause_of(&pace);
}
