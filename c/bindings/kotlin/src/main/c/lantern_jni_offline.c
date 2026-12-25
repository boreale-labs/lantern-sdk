/*
 * The JNI side of Offline.kt: the key a token is bound to, and the permit kept
 * for when the server is away (SPEC.md § 27). The files read on it are in
 * lantern_jni_sources.c.
 */
#include "lantern_jni.h"

#include <stdio.h>

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_deviceKeyPublic(
    JNIEnv* env, jobject self, jbyteArray seed);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientSetBoundToken(
    JNIEnv* env, jobject self, jlong handle, jstring token, jbyteArray seed);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_clientPermit(
    JNIEnv* env, jobject self, jlong handle, jlong kept, jstring platform);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_permitRead(
    JNIEnv* env, jobject self, jbyteArray json);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_permitWrite(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_permitLists(
    JNIEnv* env, jobject self, jlong handle, jstring sha256, jlong now);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_permitEnds(JNIEnv* env, jobject self, jlong handle);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_permitFree(JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_offlineErases(
    JNIEnv* env, jobject self, jint http_status, jstring code);

static const lantern_kept_permit* permit_of(jlong handle)
{
    return (const lantern_kept_permit*)(intptr_t)handle;
}

/* The key of a seed of 32 bytes; NULL with an exception */
static lantern_device_key* key_of(JNIEnv* env, jbyteArray seed)
{
    uint8_t bytes[32]       = { 0 };
    lantern_error error     = LANTERN_INIT(lantern_error);
    lantern_device_key* key = NULL;
    (*env)->GetByteArrayRegion(env, seed, 0, 32, (jbyte*)bytes);
    if (!(*env)->ExceptionCheck(env) && lantern_device_key_from_seed(bytes, NULL, &key, &error) != LANTERN_OK)
        throw_error(env, &error);
    return key;
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_deviceKeyPublic(
    JNIEnv* env, jobject self, jbyteArray seed)
{
    (void)self;
    lantern_device_key* key = key_of(env, seed);
    if (key == NULL)
        return NULL;
    uint8_t bytes[32];
    lantern_device_key_public_key(key, bytes);
    lantern_device_key_free(key);
    const lantern_str view = { (const char*)bytes, sizeof(bytes) };
    return new_bytes(env, view);
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientSetBoundToken(
    JNIEnv* env, jobject self, jlong handle, jstring token, jbyteArray seed)
{
    (void)self;
    lantern_device_key* key = key_of(env, seed);
    if (key == NULL)
        return;
    lantern_error error = LANTERN_INIT(lantern_error);
    const char* text    = text_of(env, token);
    const lantern_status status
        = lantern_client_set_credentials(((native_client*)(intptr_t)handle)->client, text, key, &error);
    release_text(env, token, text);
    lantern_device_key_free(key);
    if (status != LANTERN_OK)
        throw_error(env, &error);
}

/* 0: the server gives none */
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_clientPermit(
    JNIEnv* env, jobject self, jlong handle, jlong kept, jstring platform)
{
    (void)self;
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_kept_permit* now    = NULL;
    const char* text            = text_of(env, platform);
    const lantern_status status = lantern_client_permit(
        ((native_client*)(intptr_t)handle)->client, permit_of(kept), text, NULL, &now, &error);
    release_text(env, platform, text);
    if (status != LANTERN_OK)
        throw_error(env, &error);
    return (jlong)(intptr_t)now;
}

/* 0: it is not one, or of a newer version */
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_permitRead(JNIEnv* env, jobject self, jbyteArray json)
{
    (void)self;
    lantern_error error       = LANTERN_INIT(lantern_error);
    lantern_kept_permit* kept = NULL;
    jbyte* text               = (*env)->GetByteArrayElements(env, json, NULL);
    if (text == NULL)
        return 0;
    (void)lantern_kept_permit_read(
        (const char*)text, (size_t)(*env)->GetArrayLength(env, json), NULL, &kept, &error);
    (*env)->ReleaseByteArrayElements(env, json, text, JNI_ABORT);
    return (jlong)(intptr_t)kept;
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_permitWrite(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)self;
    lantern_error error  = LANTERN_INIT(lantern_error);
    lantern_string* json = NULL;
    if (lantern_kept_permit_write(permit_of(handle), NULL, &json, &error) != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    jbyteArray out = new_bytes(env, lantern_string_view(json));
    lantern_string_free(json);
    return out;
}

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_permitLists(
    JNIEnv* env, jobject self, jlong handle, jstring sha256, jlong now)
{
    (void)self;
    uint8_t digest[32];
    const char* hex = text_of(env, sha256);
    const bool good = hex != NULL && lantern_digest_from_hex(hex, digest);
    release_text(env, sha256, hex);
    return good && lantern_kept_permit_lists(permit_of(handle), digest, now) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_permitEnds(JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    return lantern_kept_permit_ends(permit_of(handle));
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_permitFree(JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    lantern_kept_permit_free((lantern_kept_permit*)(intptr_t)handle);
}

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_offlineErases(
    JNIEnv* env, jobject self, jint http_status, jstring code)
{
    (void)self;
    lantern_error error = LANTERN_INIT(lantern_error);
    error.http_status   = (uint16_t)http_status;
    const char* text    = text_of(env, code);
    snprintf(error.code_text, sizeof(error.code_text), "%s", text == NULL ? "" : text);
    release_text(env, code, text);
    return lantern_offline_erases(&error) ? JNI_TRUE : JNI_FALSE;
}
