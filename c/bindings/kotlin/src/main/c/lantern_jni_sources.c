/*
 * The JNI side of Sources.kt: a file read from the mirrors its grant names
 * (SPEC.md § 19.7), whole or by chunks (§ 22.5). A file's native side may be
 * used by several clients, each on its thread: Kotlin frees it once none does.
 */
#include "lantern_jni.h"

#include <stdlib.h>
#include <string.h>

typedef struct native_file
{
    lantern_app_chunks* chunks; /* NULL: the document names no index */
    lantern_file_sources* sources;
    lantern_download_state* state;
    lantern_stop* stop;
} native_file;

/* The app's DownloadSink during one call, on one thread */
typedef struct native_sink
{
    JNIEnv* env;
    native_client* client;
    jobject sink;
    jmethodID write;
    jmethodID restart;
    jthrowable thrown; /* by the app, thrown again once the call returned */
} native_sink;

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_checkAccepts(
    JNIEnv* env, jobject self, jlong check, jbyteArray certificate);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_sourceMemoryCreate(JNIEnv* env, jobject self);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_sourceMemoryFree(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_clientOpenFile(JNIEnv* env, jobject self,
    jlong handle, jlong memory, jobjectArray places, jlong size, jlong chunks_size, jobjectArray mirrors,
    jbyteArray resume);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_fileFree(JNIEnv* env, jobject self, jlong handle);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_fileCancel(JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_fileChunkCount(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_fileOffsetOf(
    JNIEnv* env, jobject self, jlong handle, jint chunk);
JNIEXPORT jintArray JNICALL Java_dev_boreale_lantern_Native_fileChunksOf(
    JNIEnv* env, jobject self, jlong handle, jlong first_byte, jlong last_byte);
JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_fileSourcesLeft(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jlongArray JNICALL Java_dev_boreale_lantern_Native_fileRead(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_fileReceived(JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_fileSaveState(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientDownload(
    JNIEnv* env, jobject self, jlong handle, jlong file, jobject sink);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientReadChunks(
    JNIEnv* env, jobject self, jlong handle, jlong file, jint first, jint count, jobject sink);

static native_file* file_of(jlong handle)
{
    return (native_file*)(intptr_t)handle;
}

static void add_digest(const field_list* out, bool given, const uint8_t digest[32])
{
    char hex[65] = "";
    if (given)
        lantern_digest_to_hex(digest, hex);
    add_chars(out, hex);
}

/* url, size, sha256, the index's url ("": none), size and sha256, then the mirrors with their count before */
void add_app_file(const field_list* out, const lantern_app* app)
{
    const lantern_app_chunks* chunks = lantern_app_get_chunks(app);
    uint64_t size                    = 0;
    uint8_t digest[32];
    bool given = lantern_app_get_sha256(app, digest);
    (void)lantern_app_get_size(app, &size);
    add_text(out, lantern_app_get_file(app));
    add_count(out, size);
    add_digest(out, given, digest);
    size  = 0;
    given = lantern_app_chunks_get_sha256(chunks, digest);
    (void)lantern_app_chunks_get_size(chunks, &size);
    add_text(out, lantern_app_chunks_get_url(chunks));
    add_count(out, size);
    add_digest(out, given, digest);
    const size_t mirrors = lantern_app_get_mirrors_count(app);
    add_count(out, mirrors);
    for (size_t i = 0; i < mirrors; ++i)
        add_text(out, lantern_mirror_get_url(lantern_app_get_mirrors_at(app, i)));
}

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_checkAccepts(
    JNIEnv* env, jobject self, jlong check, jbyteArray certificate)
{
    (void)self;
    jbyte* der = (*env)->GetByteArrayElements(env, certificate, NULL);
    if (der == NULL)
        return JNI_FALSE;
    const bool accepted
        = lantern_connection_check_accept_certificate((lantern_connection_check*)(intptr_t)check,
            (const uint8_t*)der, (size_t)(*env)->GetArrayLength(env, certificate));
    (*env)->ReleaseByteArrayElements(env, certificate, der, JNI_ABORT);
    return accepted ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_sourceMemoryCreate(JNIEnv* env, jobject self)
{
    (void)self;
    lantern_error error           = LANTERN_INIT(lantern_error);
    lantern_source_memory* memory = NULL;
    if (lantern_source_memory_create(NULL, &memory, &error) != LANTERN_OK)
        throw_error(env, &error);
    return (jlong)(intptr_t)memory;
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_sourceMemoryFree(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    lantern_source_memory_free((lantern_source_memory*)(intptr_t)handle);
}

static void free_file(native_file* file)
{
    lantern_file_sources_free(file->sources);
    lantern_app_chunks_free(file->chunks);
    lantern_download_state_free(file->state);
    lantern_stop_free(file->stop);
    free(file);
}

/* `places`: the file's url and SHA-256, its index's (NULL: none) */
static lantern_status open_file(native_file* file, lantern_client* client, lantern_source_memory* memory,
    char* const* places, uint64_t size, uint64_t chunks_size, const text_list* mirrors, lantern_error* error)
{
    lantern_download_target target = LANTERN_INIT(lantern_download_target);
    target.url                     = places[0];
    target.size                    = size;
    uint8_t index[32];
    if (!lantern_digest_from_hex(places[1], target.sha256)
        || (places[2] != NULL && !lantern_digest_from_hex(places[3], index)))
    {
        lantern_error_set(error, LANTERN_ERROR_USAGE, "a SHA-256 is 64 hexadecimal digits");
        return LANTERN_ERROR_USAGE;
    }
    lantern_status status = lantern_file_sources_create(memory, &target, NULL, &file->sources, error);
    if (status == LANTERN_OK && places[2] != NULL)
        status = lantern_app_chunks_create(places[2], chunks_size, index, NULL, &file->chunks, error);
    if (status == LANTERN_OK)
        status = lantern_download_state_create(NULL, &file->state, error);
    if (status == LANTERN_OK)
        status = lantern_stop_create(NULL, &file->stop, error);
    if (status == LANTERN_OK)
        status = lantern_client_find_sources(client, file->sources, file->chunks, error);
    if (status == LANTERN_OK)
        status = lantern_file_sources_add_mirrors(
            file->sources, (const char* const*)mirrors->items, mirrors->count, error);
    return status;
}

JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_clientOpenFile(JNIEnv* env, jobject self,
    jlong handle, jlong memory, jobjectArray places, jlong size, jlong chunks_size, jobjectArray mirrors,
    jbyteArray resume)
{
    (void)self;
    lantern_error error   = LANTERN_INIT(lantern_error);
    text_list texts       = read_texts(env, places);
    text_list urls        = read_texts(env, mirrors);
    native_file* file     = calloc(1, sizeof(native_file));
    lantern_status status = LANTERN_ERROR_STORAGE;
    lantern_error_set(&error, status, "no memory left");
    if (file != NULL && !texts.failed && !urls.failed)
        status = open_file(file, ((native_client*)(intptr_t)handle)->client,
            (lantern_source_memory*)(intptr_t)memory, texts.items, (uint64_t)size, (uint64_t)chunks_size,
            &urls, &error);
    free_texts(&texts);
    free_texts(&urls);
    if (status == LANTERN_OK && resume != NULL)
    {
        jbyte* json = (*env)->GetByteArrayElements(env, resume, NULL);
        status      = json == NULL ? LANTERN_ERROR_STORAGE
                                   : lantern_download_state_load(file->state, (const char*)json,
                                         (size_t)(*env)->GetArrayLength(env, resume), &error);
        if (json != NULL)
            (*env)->ReleaseByteArrayElements(env, resume, json, JNI_ABORT);
    }
    if (status < LANTERN_OK)
    {
        if (file != NULL)
            free_file(file);
        if (!(*env)->ExceptionCheck(env))
            throw_error(env, &error);
        return 0;
    }
    /* LANTERN_ABSENT: a state of a newer version of the app; the file starts over, and that state is kept */
    return (jlong)(intptr_t)file;
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_fileFree(JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    free_file(file_of(handle));
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_fileCancel(JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    lantern_stop_set(file_of(handle)->stop, true);
}

JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_fileChunkCount(JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    const lantern_chunk_index* index = lantern_file_sources_index(file_of(handle)->sources);
    return index == NULL ? 0 : (jint)lantern_chunk_index_count(index);
}

JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_fileOffsetOf(
    JNIEnv* env, jobject self, jlong handle, jint chunk)
{
    (void)env;
    (void)self;
    return (jlong)lantern_file_sources_offset_of(file_of(handle)->sources, (size_t)chunk);
}

/* [the first, how many], NULL for none */
JNIEXPORT jintArray JNICALL Java_dev_boreale_lantern_Native_fileChunksOf(
    JNIEnv* env, jobject self, jlong handle, jlong first_byte, jlong last_byte)
{
    (void)self;
    size_t first = 0;
    size_t count = 0;
    if (!lantern_file_sources_chunks_of(
            file_of(handle)->sources, (uint64_t)first_byte, (uint64_t)last_byte, &first, &count))
        return NULL;
    const jint found[] = { (jint)first, (jint)count };
    jintArray out      = (*env)->NewIntArray(env, 2);
    if (out != NULL)
        (*env)->SetIntArrayRegion(env, out, 0, 2, found);
    return out;
}

JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_fileSourcesLeft(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    return (jint)lantern_file_sources_left(file_of(handle)->sources);
}

/* [from the sources, from the server] */
JNIEXPORT jlongArray JNICALL Java_dev_boreale_lantern_Native_fileRead(JNIEnv* env, jobject self, jlong handle)
{
    (void)self;
    uint64_t from_sources = 0;
    uint64_t from_server  = 0;
    lantern_file_sources_read(file_of(handle)->sources, &from_sources, &from_server);
    const jlong read[] = { (jlong)from_sources, (jlong)from_server };
    jlongArray out     = (*env)->NewLongArray(env, 2);
    if (out != NULL)
        (*env)->SetLongArrayRegion(env, out, 0, 2, read);
    return out;
}

JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_fileReceived(JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    return (jlong)lantern_download_state_received(file_of(handle)->state);
}

/* NULL: what was loaded is of a newer version, never to be written over */
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_fileSaveState(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)self;
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_string* json        = NULL;
    const lantern_status status = lantern_download_state_save(file_of(handle)->state, &json, &error);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    jbyteArray out = new_bytes(env, lantern_string_view(json));
    lantern_string_free(json);
    return out;
}

/* An exception of the app's sink ends the call, and is kept for its caller */
static lantern_status sink_said(native_sink* native)
{
    JNIEnv* env             = native->env;
    const jthrowable thrown = (*env)->ExceptionOccurred(env);
    if (thrown == NULL)
        return LANTERN_OK;
    (*env)->ExceptionClear(env);
    if (native->thrown == NULL)
        native->thrown = (jthrowable)(*env)->NewGlobalRef(env, thrown);
    (*env)->DeleteLocalRef(env, thrown);
    return LANTERN_ERROR_STORAGE;
}

static lantern_status sink_write(void* user, const uint8_t* bytes, size_t size)
{
    native_sink* native = user;
    JNIEnv* env         = native->env;
    if (native->client->pace_thrown != NULL)
        return LANTERN_ERROR_STORAGE; /* the app's PaceWatch threw: no more of it */
    if (size == 0)
        return LANTERN_OK;
    const lantern_str piece = { (const char*)bytes, size };
    jbyteArray out          = new_bytes(env, piece);
    if (out != NULL)
        (*env)->CallVoidMethod(env, native->sink, native->write, out);
    const lantern_status status = sink_said(native);
    if (out != NULL)
        (*env)->DeleteLocalRef(env, out);
    return status;
}

static lantern_status sink_restart(void* user)
{
    native_sink* native = user;
    (*native->env)->CallVoidMethod(native->env, native->sink, native->restart);
    return sink_said(native);
}

/* `count` chunks from `first` on, or the whole file when `count` is negative */
static void read_into(
    JNIEnv* env, jlong handle, const native_file* file, jint first, jint count, jobject app_sink)
{
    native_client* owner        = (native_client*)(intptr_t)handle;
    lantern_client* client      = owner->client;
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_download_sink* sink = NULL;
    jclass type                 = (*env)->GetObjectClass(env, app_sink);
    native_sink native          = {
        env,
        owner,
        app_sink,
        (*env)->GetMethodID(env, type, "write", "([B)V"),
        (*env)->GetMethodID(env, type, "restart", "()V"),
        NULL,
    };
    lantern_download_callbacks callbacks = LANTERN_INIT(lantern_download_callbacks);
    callbacks.user                       = &native;
    callbacks.write                      = sink_write;
    callbacks.restart                    = sink_restart;
    lantern_status status                = lantern_download_sink_create(&callbacks, NULL, &sink, &error);
    if (status == LANTERN_OK && count < 0)
        status = lantern_client_download_with_sources(
            client, file->sources, file->state, sink, file->stop, &error);
    else if (status == LANTERN_OK)
        status = lantern_client_read_chunks(
            client, file->sources, (size_t)first, (size_t)count, sink, file->stop, &error);
    lantern_download_sink_free(sink);
    const jthrowable pace_thrown = owner->pace_thrown;
    owner->pace_thrown           = NULL;
    if (native.thrown == NULL)
        native.thrown = pace_thrown;
    else if (pace_thrown != NULL)
        (*env)->DeleteGlobalRef(env, pace_thrown);
    if (native.thrown != NULL)
    {
        (*env)->Throw(env, native.thrown);
        (*env)->DeleteGlobalRef(env, native.thrown);
    }
    else if (status != LANTERN_OK)
        throw_error(env, &error);
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientDownload(
    JNIEnv* env, jobject self, jlong handle, jlong file, jobject sink)
{
    (void)self;
    read_into(env, handle, file_of(file), 0, -1, sink);
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientReadChunks(
    JNIEnv* env, jobject self, jlong handle, jlong file, jint first, jint count, jobject sink)
{
    (void)self;
    read_into(env, handle, file_of(file), first, count, sink);
}
