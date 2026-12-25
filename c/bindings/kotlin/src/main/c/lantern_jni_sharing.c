/*
 * The JNI side of Sharing.kt: a device that gives its files to the consoles
 * nearby (SPEC.md § 27.4, § 27.5), its gate and its holder in one object, and
 * what it says of itself (§ 19.5). Sharing.kt has one thread at a time in the
 * gate, and one at a time in the client.
 */
#include "lantern_jni.h"

#include <stdlib.h>

/* The texts of a request, in the order sharingHandle() reads them */
enum
{
    REQUEST_METHOD,
    REQUEST_TARGET,
    REQUEST_REMOTE,
    REQUEST_GRANT,
    REQUEST_RANGE,
    REQUEST_IF_RANGE,
    REQUEST_HOST,
    REQUEST_PERMIT,
    REQUEST_PROOF,
    REQUEST_HOLDER,
    REQUEST_SIGNATURE_INPUT,
    REQUEST_SIGNATURE,
    REQUEST_TEXTS
};

typedef struct native_sharing
{
    JavaVM* vm;
    /* Sharing.kt's SharingBox, a global reference: it throws nothing, and
     * keeps what the app threw for the call under way */
    jobject box;
    jmethodID size_of;
    jmethodID index_size_of;
    jmethodID ask_withdrawn;
    jmethodID keep;
    lantern_peer_gate* gate;
    lantern_offline_holder* holder;
} native_sharing;

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_permitPeers(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_spkiOf(
    JNIEnv* env, jobject self, jbyteArray certificate);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_sharingCreate(JNIEnv* env, jobject self, jobject box,
    jlong permit, jbyteArray spki, jboolean everyone, jint slots, jstring base, jstring kept);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_sharingFree(JNIEnv* env, jobject self, jlong handle);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_sharingSetEnabled(
    JNIEnv* env, jobject self, jlong handle, jboolean enabled);
JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_sharingFollow(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_sharingSetCard(
    JNIEnv* env, jobject self, jlong handle, jbyteArray card);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_sharingHandle(
    JNIEnv* env, jobject self, jlong handle, jobjectArray texts, jboolean tls, jboolean on);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_sharingRelease(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientAskWithdrawn(
    JNIEnv* env, jobject self, jlong handle, jlong answer);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_clientShareCard(
    JNIEnv* env, jobject self, jlong handle, jstring uid, jbyteArray spki);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientDropCard(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_announcementCreate(JNIEnv* env, jobject self,
    jlong permit, jobjectArray texts, jint port, jint slots, jbyteArray spki, jobject txt);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_announcementFree(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_announcementReply(
    JNIEnv* env, jobject self, jlong handle, jbyteArray datagram, jstring from);

static native_sharing* sharing_of(jlong handle)
{
    return (native_sharing*)(intptr_t)handle;
}

static JNIEnv* env_of(const native_sharing* native)
{
    JNIEnv* env = NULL;
    return (*native->vm)->GetEnv(native->vm, (void**)&env, JNI_VERSION_1_6) == JNI_OK ? env : NULL;
}

/* What the app has of that file, by `method`; false when it has nothing */
static bool ask_size(void* user, jmethodID method, const uint8_t sha256[32], uint64_t* size)
{
    const native_sharing* native = user;
    JNIEnv* env                  = env_of(native);
    if (env == NULL || (*env)->ExceptionCheck(env))
        return false;
    char hex[65];
    lantern_digest_to_hex(sha256, hex);
    jstring text = (*env)->NewStringUTF(env, hex);
    if (text == NULL)
        return false;
    const jlong found = (*env)->CallLongMethod(env, native->box, method, text);
    (*env)->DeleteLocalRef(env, text);
    if ((*env)->ExceptionCheck(env) || found < 0)
        return false;
    *size = (uint64_t)found;
    return true;
}

static bool size_of(void* user, const uint8_t sha256[32], uint64_t* size)
{
    return ask_size(user, ((const native_sharing*)user)->size_of, sha256, size);
}

static bool index_size_of(void* user, const uint8_t sha256[32], uint64_t* size)
{
    return ask_size(user, ((const native_sharing*)user)->index_size_of, sha256, size);
}

static void ask_withdrawn(void* user, lantern_withdrawn_answer* answer)
{
    const native_sharing* native = user;
    JNIEnv* env                  = env_of(native);
    if (env != NULL && !(*env)->ExceptionCheck(env))
        (*env)->CallVoidMethod(env, native->box, native->ask_withdrawn, (jlong)(intptr_t)answer);
}

static void keep(void* user, lantern_str kept)
{
    const native_sharing* native = user;
    JNIEnv* env                  = env_of(native);
    if (env == NULL || (*env)->ExceptionCheck(env))
        return;
    jbyteArray bytes = new_bytes(env, kept);
    if (bytes == NULL)
        return;
    (*env)->CallVoidMethod(env, native->box, native->keep, bytes);
    (*env)->DeleteLocalRef(env, bytes);
}

/* 32 bytes, which Sharing.kt had from spkiOf() */
static void read_digest(JNIEnv* env, jbyteArray from, uint8_t out[32])
{
    (*env)->GetByteArrayRegion(env, from, 0, 32, (jbyte*)out);
}

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_permitPeers(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    return lantern_kept_permit_peers((const lantern_kept_permit*)(intptr_t)handle) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_spkiOf(
    JNIEnv* env, jobject self, jbyteArray certificate)
{
    (void)self;
    lantern_error error = LANTERN_INIT(lantern_error);
    uint8_t spki[32];
    jbyte* der = (*env)->GetByteArrayElements(env, certificate, NULL);
    if (der == NULL)
        return NULL;
    const lantern_status status = lantern_spki_sha256(
        (const uint8_t*)der, (size_t)(*env)->GetArrayLength(env, certificate), spki, &error);
    (*env)->ReleaseByteArrayElements(env, certificate, der, JNI_ABORT);
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    const lantern_str view = { (const char*)spki, sizeof(spki) };
    return new_bytes(env, view);
}

static void sharing_free(JNIEnv* env, native_sharing* native)
{
    lantern_peer_gate_free(native->gate); /* it asks the holder */
    lantern_offline_holder_free(native->holder);
    if (native->box != NULL)
        (*env)->DeleteGlobalRef(env, native->box);
    free(native);
}

/* `everyone`: the grants of the server too, which do not say whose device asks */
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_sharingCreate(JNIEnv* env, jobject self, jobject box,
    jlong permit, jbyteArray spki, jboolean everyone, jint slots, jstring base, jstring kept)
{
    (void)self;
    const lantern_kept_permit* from = (const lantern_kept_permit*)(intptr_t)permit;
    lantern_error error             = LANTERN_INIT(lantern_error);
    lantern_grant_key server;
    native_sharing* native = calloc(1, sizeof(*native));
    if (native == NULL || !lantern_kept_permit_server(from, &server))
    {
        free(native);
        throw_status(env, LANTERN_ERROR_MEMORY, "no memory");
        return 0;
    }
    jclass type           = (*env)->GetObjectClass(env, box);
    native->box           = (*env)->NewGlobalRef(env, box);
    native->size_of       = (*env)->GetMethodID(env, type, "sizeOf", "(Ljava/lang/String;)J");
    native->index_size_of = (*env)->GetMethodID(env, type, "indexSizeOf", "(Ljava/lang/String;)J");
    native->ask_withdrawn = (*env)->GetMethodID(env, type, "askWithdrawn", "(J)V");
    native->keep          = (*env)->GetMethodID(env, type, "keep", "([B)V");

    lantern_offline_holder_options options = LANTERN_INIT(lantern_offline_holder_options);
    options.server                         = &server;
    options.has_spki                       = true;
    read_digest(env, spki, options.spki);
    options.account  = lantern_kept_permit_account(from).data;
    options.everyone = everyone == JNI_TRUE;
    if ((*env)->ExceptionCheck(env) || native->box == NULL || (*env)->GetJavaVM(env, &native->vm) != JNI_OK)
    {
        sharing_free(env, native);
        return 0;
    }

    lantern_offline_home_callbacks home = LANTERN_INIT(lantern_offline_home_callbacks);
    home.user                           = native;
    home.ask_withdrawn                  = ask_withdrawn;
    home.keep                           = keep;
    lantern_held_files_callbacks files  = LANTERN_INIT(lantern_held_files_callbacks);
    files.user                          = native;
    files.size_of                       = size_of;
    files.index_size_of                 = index_size_of;
    lantern_peer_limits limits          = LANTERN_INIT(lantern_peer_limits);
    limits.slots                        = (uint32_t)slots;
    limits.base                         = text_of(env, base);
    options.kept                        = text_of(env, kept);
    lantern_status status
        = lantern_offline_holder_create(&options, &home, NULL, NULL, &native->holder, &error);
    if (status == LANTERN_OK)
        status = lantern_peer_gate_create(
            &server, options.everyone ? 1 : 0, &files, NULL, &limits, NULL, &native->gate, &error);
    release_text(env, kept, options.kept);
    release_text(env, base, limits.base);
    if (status != LANTERN_OK)
    {
        sharing_free(env, native);
        throw_error(env, &error);
        return 0;
    }
    /* Off when made (L-27.5-5). The gate's own switch is not for another thread
     * than its requests': sharingHandle() sets it */
    lantern_offline_holder_set_enabled(native->holder, false);
    lantern_peer_gate_set_offline(native->gate, native->holder);
    return (jlong)(intptr_t)native;
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_sharingFree(JNIEnv* env, jobject self, jlong handle)
{
    (void)self;
    sharing_free(env, sharing_of(handle));
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_sharingSetEnabled(
    JNIEnv* env, jobject self, jlong handle, jboolean enabled)
{
    (void)env;
    (void)self;
    lantern_offline_holder_set_enabled(sharing_of(handle)->holder, enabled == JNI_TRUE);
}

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_sharingFollow(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    return lantern_offline_holder_follow(sharing_of(handle)->holder) ? JNI_TRUE : JNI_FALSE;
}

/* NULL: none. What to keep now that it changed */
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_sharingSetCard(
    JNIEnv* env, jobject self, jlong handle, jbyteArray card)
{
    (void)self;
    lantern_offline_holder* holder = sharing_of(handle)->holder;
    const jsize size               = card == NULL ? 0 : (*env)->GetArrayLength(env, card);
    char* text                     = calloc((size_t)size + 1, 1);
    if (text == NULL)
    {
        throw_status(env, LANTERN_ERROR_MEMORY, "no memory");
        return NULL;
    }
    if (size != 0)
        (*env)->GetByteArrayRegion(env, card, 0, size, (jbyte*)text);
    lantern_offline_holder_set_card(holder, text);
    free(text);
    lantern_error error  = LANTERN_INIT(lantern_error);
    lantern_string* kept = NULL;
    if (lantern_offline_holder_kept(holder, NULL, &kept, &error) != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    jbyteArray out = new_bytes(env, lantern_string_view(kept));
    lantern_string_free(kept);
    return out;
}

/* As Sharing.answer() reads it */
static jobject answer_fields(JNIEnv* env, const lantern_peer_answer* answer)
{
    const field_list out = new_fields(env);
    if (out.list == NULL)
        return NULL;
    uint8_t sha256[32] = { 0 };
    char hex[65];
    lantern_peer_answer_sha256(answer, sha256);
    lantern_digest_to_hex(sha256, hex);
    add_count(&out, lantern_peer_answer_status(answer));
    add_flag(&out, lantern_peer_answer_slot(answer));
    add_flag(&out, lantern_peer_answer_serve(answer));
    add_flag(&out, lantern_peer_answer_index(answer));
    add_chars(&out, hex);
    add_count(&out, lantern_peer_answer_offset(answer));
    add_count(&out, lantern_peer_answer_length(answer));
    add_text(&out, lantern_peer_answer_body(answer));
    for (size_t i = 0; i < lantern_peer_answer_header_count(answer); ++i)
    {
        lantern_header header;
        if (!lantern_peer_answer_header_at(answer, i, &header))
            continue;
        add_text(&out, header.name);
        add_text(&out, header.value);
    }
    return out.list;
}

JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_sharingHandle(
    JNIEnv* env, jobject self, jlong handle, jobjectArray texts, jboolean tls, jboolean on)
{
    (void)self;
    native_sharing* native = sharing_of(handle);
    lantern_error error    = LANTERN_INIT(lantern_error);
    text_list read         = read_texts(env, texts);
    if (read.failed || read.count != REQUEST_TEXTS)
    {
        free_texts(&read);
        throw_status(env, LANTERN_ERROR_MEMORY, "no memory");
        return NULL;
    }
    lantern_peer_request request = LANTERN_INIT(lantern_peer_request);
    request.method               = read.items[REQUEST_METHOD];
    request.target               = read.items[REQUEST_TARGET];
    request.remote_address       = read.items[REQUEST_REMOTE];
    request.grant                = read.items[REQUEST_GRANT];
    request.range                = read.items[REQUEST_RANGE];
    request.if_range             = read.items[REQUEST_IF_RANGE];
    request.host                 = read.items[REQUEST_HOST];
    request.permit               = read.items[REQUEST_PERMIT];
    request.proof                = read.items[REQUEST_PROOF];
    request.holder               = read.items[REQUEST_HOLDER];
    request.signature_input      = read.items[REQUEST_SIGNATURE_INPUT];
    request.signature            = read.items[REQUEST_SIGNATURE];
    request.tls                  = tls == JNI_TRUE;
    lantern_peer_answer* answer  = NULL;
    lantern_peer_gate_set_enabled(native->gate, on == JNI_TRUE);
    const lantern_status status = lantern_peer_gate_handle(native->gate, &request, &answer, &error);
    free_texts(&read);
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    jobject out = (*env)->ExceptionCheck(env) ? NULL : answer_fields(env, answer);
    /* Nobody would give that slot back */
    if ((*env)->ExceptionCheck(env) && lantern_peer_answer_slot(answer))
        lantern_peer_gate_release(native->gate);
    lantern_peer_answer_free(answer);
    return out;
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_sharingRelease(JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    lantern_peer_gate_release(sharing_of(handle)->gate);
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientAskWithdrawn(
    JNIEnv* env, jobject self, jlong handle, jlong answer)
{
    (void)env;
    (void)self;
    lantern_client_ask_withdrawn(
        ((native_client*)(intptr_t)handle)->client, (lantern_withdrawn_answer*)(intptr_t)answer);
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_clientShareCard(
    JNIEnv* env, jobject self, jlong handle, jstring uid, jbyteArray spki)
{
    (void)self;
    lantern_error error  = LANTERN_INIT(lantern_error);
    lantern_string* card = NULL;
    uint8_t digest[32]   = { 0 };
    read_digest(env, spki, digest);
    const char* peer            = text_of(env, uid);
    const lantern_status status = lantern_client_share_card(
        ((native_client*)(intptr_t)handle)->client, peer, digest, NULL, &card, &error);
    release_text(env, uid, peer);
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    jbyteArray out = new_bytes(env, lantern_string_view(card));
    lantern_string_free(card);
    return out;
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientDropCard(JNIEnv* env, jobject self, jlong handle)
{
    (void)self;
    lantern_error error = LANTERN_INIT(lantern_error);
    if (lantern_client_drop_card(((native_client*)(intptr_t)handle)->client, &error) != LANTERN_OK)
        throw_error(env, &error);
}

/* `texts`: its uid, its name, its base. `txt`, an ArrayList, is given the pairs. */
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_announcementCreate(JNIEnv* env, jobject self,
    jlong permit, jobjectArray texts, jint port, jint slots, jbyteArray spki, jobject txt)
{
    (void)self;
    lantern_error error               = LANTERN_INIT(lantern_error);
    lantern_strings* pairs            = NULL;
    lantern_peer_responder* responder = NULL;
    lantern_grant_key server;
    text_list read = read_texts(env, texts);
    if (read.failed || read.count != 3
        || !lantern_kept_permit_server((const lantern_kept_permit*)(intptr_t)permit, &server))
    {
        free_texts(&read);
        throw_status(env, LANTERN_ERROR_MEMORY, "no memory");
        return 0;
    }
    lantern_peer_announcement says = LANTERN_INIT(lantern_peer_announcement);
    says.uid                       = read.items[0];
    says.name                      = read.items[1];
    says.base                      = read.items[2];
    says.port                      = (uint16_t)port;
    says.slots                     = (uint32_t)slots;
    says.has_spki                  = true;
    read_digest(env, spki, says.spki);
    says.servers          = &server.uid;
    says.server_count     = 1;
    lantern_status status = lantern_peer_txt(&says, NULL, &pairs, &error);
    if (status == LANTERN_OK)
        status = lantern_peer_responder_create(&says, NULL, &responder, &error);
    free_texts(&read);
    if (status != LANTERN_OK)
        throw_error(env, &error);
    else
    {
        const field_list out = { env, txt,
            (*env)->GetMethodID(env, (*env)->GetObjectClass(env, txt), "add", "(Ljava/lang/Object;)Z") };
        for (size_t i = 0; i < lantern_strings_count(pairs); ++i)
            add_text(&out, lantern_strings_at(pairs, i));
    }
    lantern_strings_free(pairs);
    return (jlong)(intptr_t)responder;
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_announcementFree(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    lantern_peer_responder_free((lantern_peer_responder*)(intptr_t)handle);
}

/* NULL: stay silent */
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_announcementReply(
    JNIEnv* env, jobject self, jlong handle, jbyteArray datagram, jstring from)
{
    (void)self;
    lantern_str reply = { NULL, 0 };
    jbyte* bytes      = (*env)->GetByteArrayElements(env, datagram, NULL);
    if (bytes == NULL)
        return NULL;
    const char* address = text_of(env, from);
    const bool said     = address != NULL
        && lantern_peer_responder_reply((lantern_peer_responder*)(intptr_t)handle, (const uint8_t*)bytes,
            (size_t)(*env)->GetArrayLength(env, datagram), address, &reply);
    release_text(env, from, address);
    (*env)->ReleaseByteArrayElements(env, datagram, bytes, JNI_ABORT);
    return said ? new_bytes(env, reply) : NULL;
}
