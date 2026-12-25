/*
 * What the files of the JNI side share: a client and what it holds, an error
 * thrown as a LanternException, and texts across the border as UTF-8 bytes.
 */
#ifndef LANTERN_JNI_H
#define LANTERN_JNI_H

#include <jni.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <lantern/lantern.h>

/* A client and what it holds. */
typedef struct native_client
{
    JavaVM* vm;
    jobject transport; /* a global reference */
    jobject mirrors; /* the app's MirrorTransport, another one; NULL: none */
    lantern_transport* lantern_transport;
    lantern_random* random;
    lantern_client* client;
    /* Transfers.kt's PaceBox over the app's PaceWatch, another global
     * reference; NULL: none. What it threw ends the download, and is thrown
     * again once the call returned. */
    jobject pace;
    lantern_pace_watch* lantern_pace;
    jmethodID pace_heard;
    jmethodID pace_pause;
    jmethodID pace_maintenance;
    jmethodID pace_queued;
    jthrowable pace_thrown;
    /* The pages of messages read since the first one, and the saves of the
     * last list: what is asked of one of them by its id needs the document */
    lantern_messages** pages;
    size_t page_count;
    lantern_saves* saves;
} native_client;

void throw_error(JNIEnv* env, const lantern_error* error);
/* Throws an error of the binding's own. */
void throw_status(JNIEnv* env, lantern_status status, const char* detail);
void forget_messages(native_client* native);
/* The client's lantern_pace_watch, over `pace` (lantern_jni_transfers.c) */
lantern_status make_pace_watch(JNIEnv* env, native_client* native, jobject pace, lantern_error* error);

/* A Java string as UTF-8, NULL for null; released with release_text */
const char* text_of(JNIEnv* env, jstring text);
void release_text(JNIEnv* env, jstring text, const char* chars);
jbyteArray new_bytes(JNIEnv* env, lantern_str bytes);

/* An ArrayList<ByteArray> that a document is flattened into, read back in the
 * same order by Fields (Fields.kt). Its texts are UTF-8 bytes: NewStringUTF()
 * takes modified UTF-8, where an emoji is written another way. Once an
 * exception is pending, adding does nothing. */
typedef struct field_list
{
    JNIEnv* env;
    jobject list;
    jmethodID add;
} field_list;
field_list new_fields(JNIEnv* env);
void add_text(const field_list* out, lantern_str text);
void add_chars(const field_list* out, const char* chars);
void add_count(const field_list* out, uint64_t count);
void add_flag(const field_list* out, bool flag);
/* Where an app's file is, for appFile() (Sources.kt) */
void add_app_file(const field_list* out, const lantern_app* app);

/* The other way: a byte[][] of UTF-8 texts as C strings, NULL for null. */
typedef struct text_list
{
    char** items;
    size_t count;
    bool failed; /* no memory */
} text_list;
text_list read_texts(JNIEnv* env, jobjectArray array);
void free_texts(text_list* texts);

#endif
