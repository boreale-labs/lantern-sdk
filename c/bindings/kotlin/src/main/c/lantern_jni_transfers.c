/*
 * The JNI side of Transfers.kt: the app's PaceWatch, called back on the thread
 * that downloads, and what the library says of a measured download.
 */
#include "lantern_jni.h"

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_downloadCounts(
    JNIEnv* env, jobject self, jlong bytes, jlong lasted);
JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_downloadSlowedBy(
    JNIEnv* env, jobject self, jlong lasted, jlongArray spent);
JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_slowCauseOf(JNIEnv* env, jobject self, jint word);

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

lantern_status make_pace_watch(JNIEnv* env, native_client* native, jobject pace, lantern_error* error)
{
    jclass type        = (*env)->GetObjectClass(env, pace);
    native->pace       = (*env)->NewGlobalRef(env, pace);
    native->pace_heard = (*env)->GetMethodID(env, type, "heard", "(Ljava/lang/String;IIIJJ)V");
    native->pace_pause = (*env)->GetMethodID(env, type, "pause", "(J)Z");

    lantern_pace_callbacks callbacks = LANTERN_INIT(lantern_pace_callbacks);
    callbacks.user                   = native;
    callbacks.heard                  = pace_heard;
    callbacks.pause                  = pace_pause;
    return lantern_pace_watch_create(&callbacks, NULL, &native->lantern_pace, error);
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
