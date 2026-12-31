/*
 * One account's devices together (SPEC.md 28): Groups.kt over the C API. The
 * group key crosses as its bytes, with its homebrew and its key id: a process
 * that only exchanges needs nothing else.
 */
#include "lantern_jni.h"

#include <stdlib.h>
#include <string.h>

#define KEY_SIZE 32

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_groupKeyFromSaveKey(
    JNIEnv* env, jobject self, jbyteArray save_key, jstring homebrew);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_groupSeal(JNIEnv* env, jobject self,
    jbyteArray key, jstring homebrew, jstring key_id, jstring device_id, jstring name, jlong seq,
    jbyteArray plaintext);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_groupOpen(JNIEnv* env, jobject self,
    jbyteArray key, jstring homebrew, jstring key_id, jstring device_id, jstring name, jlong seq,
    jstring sealed);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_groupPresence(
    JNIEnv* env, jobject self, jstring member, jint every);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_groupDocument(
    JNIEnv* env, jobject self, jstring member, jbyteArray doc);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_groupRead(
    JNIEnv* env, jobject self, jstring name, jbyteArray plaintext);
JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_groupAnswer(
    JNIEnv* env, jobject self, jint status, jstring code, jboolean took_part, jlong offered);
JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_groupMember(JNIEnv* env, jobject self,
    jobjectArray confirmed, jobjectArray members, jobjectArray devices, jstring own, jstring member,
    jstring device_id);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientGroupExchange(JNIEnv* env, jobject self,
    jlong handle, jstring homebrew, jobjectArray names, jlongArray seqs, jobjectArray sealed, jstring since);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientGroupErase(
    JNIEnv* env, jobject self, jlong handle, jstring homebrew, jboolean every_device);
JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_clientGroupsOpen(
    JNIEnv* env, jobject self, jlong handle);

/* The group key, NULL with an exception pending; the caller frees it */
static lantern_group_key* group_key_of(JNIEnv* env, jbyteArray key, jstring homebrew, jstring key_id)
{
    uint8_t bytes[KEY_SIZE] = { 0 };
    lantern_group_key* out  = NULL;
    lantern_error error     = LANTERN_INIT(lantern_error);
    if ((*env)->GetArrayLength(env, key) != KEY_SIZE)
    {
        throw_status(env, LANTERN_ERROR_USAGE, "a group key is 32 bytes");
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, key, 0, KEY_SIZE, (jbyte*)bytes);
    const char* named = text_of(env, homebrew);
    const char* id    = text_of(env, key_id);
    if (lantern_group_key_create(named, bytes, id, NULL, &out, &error) != LANTERN_OK)
        throw_error(env, &error);
    release_text(env, homebrew, named);
    release_text(env, key_id, id);
    return out;
}

/* A library's string as a byte[], freed; NULL with an exception pending */
static jbyteArray give_bytes(
    JNIEnv* env, lantern_string* made, lantern_status status, const lantern_error* error)
{
    jbyteArray out = NULL;
    if (status != LANTERN_OK)
        throw_error(env, error);
    else
        out = new_bytes(env, lantern_string_view(made));
    lantern_string_free(made);
    return out;
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_groupKeyFromSaveKey(
    JNIEnv* env, jobject self, jbyteArray save_key, jstring homebrew)
{
    (void)self;
    uint8_t bytes[KEY_SIZE]  = { 0 };
    lantern_save_key* from   = NULL;
    lantern_group_key* group = NULL;
    lantern_error error      = LANTERN_INIT(lantern_error);
    if ((*env)->GetArrayLength(env, save_key) != KEY_SIZE)
    {
        throw_status(env, LANTERN_ERROR_USAGE, "a save key is 32 bytes");
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, save_key, 0, KEY_SIZE, (jbyte*)bytes);
    const char* named     = text_of(env, homebrew);
    lantern_status status = lantern_save_key_from_bytes(bytes, NULL, &from, &error);
    if (status == LANTERN_OK)
        status = lantern_group_key_from_save_key(from, named, NULL, &group, &error);
    release_text(env, homebrew, named);
    jbyteArray out = NULL;
    if (status == LANTERN_OK)
    {
        lantern_group_key_bytes(group, bytes);
        out = new_bytes(env, (lantern_str) { (const char*)bytes, KEY_SIZE });
    }
    else
        throw_error(env, &error);
    lantern_group_key_free(group);
    lantern_save_key_free(from);
    return out;
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_groupSeal(JNIEnv* env, jobject self,
    jbyteArray key, jstring homebrew, jstring key_id, jstring device_id, jstring name, jlong seq,
    jbyteArray plaintext)
{
    (void)self;
    lantern_group_key* group = group_key_of(env, key, homebrew, key_id);
    if (group == NULL)
        return NULL;
    lantern_error error    = LANTERN_INIT(lantern_error);
    lantern_random* random = NULL;
    lantern_string* sealed = NULL;
    lantern_status status  = lantern_random_create_system(NULL, &random, &error);
    jbyte* clear           = (*env)->GetByteArrayElements(env, plaintext, NULL);
    jbyteArray out         = NULL;
    if (clear != NULL)
    {
        const char* device = text_of(env, device_id);
        const char* named  = text_of(env, name);
        if (status == LANTERN_OK)
            status = lantern_group_seal(group, random, device, named, (uint64_t)seq, (const uint8_t*)clear,
                (size_t)(*env)->GetArrayLength(env, plaintext), NULL, &sealed, &error);
        release_text(env, device_id, device);
        release_text(env, name, named);
        (*env)->ReleaseByteArrayElements(env, plaintext, clear, JNI_ABORT);
        out = give_bytes(env, sealed, status, &error);
    }
    lantern_random_free(random);
    lantern_group_key_free(group);
    return out;
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_groupOpen(JNIEnv* env, jobject self,
    jbyteArray key, jstring homebrew, jstring key_id, jstring device_id, jstring name, jlong seq,
    jstring sealed)
{
    (void)self;
    lantern_group_key* group = group_key_of(env, key, homebrew, key_id);
    if (group == NULL)
        return NULL;
    lantern_error error   = LANTERN_INIT(lantern_error);
    lantern_string* plain = NULL;
    const char* device    = text_of(env, device_id);
    const char* named     = text_of(env, name);
    const char* from      = text_of(env, sealed);
    const lantern_status status
        = lantern_group_open_text(group, device, named, (uint64_t)seq, from, NULL, &plain, &error);
    release_text(env, device_id, device);
    release_text(env, name, named);
    release_text(env, sealed, from);
    lantern_group_key_free(group);
    return give_bytes(env, plain, status, &error);
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_groupPresence(
    JNIEnv* env, jobject self, jstring member, jint every)
{
    (void)self;
    lantern_error error  = LANTERN_INIT(lantern_error);
    lantern_string* made = NULL;
    const char* named    = text_of(env, member);
    const lantern_status status
        = lantern_group_presence(named, every < 0 ? 0 : (uint32_t)every, NULL, &made, &error);
    release_text(env, member, named);
    return give_bytes(env, made, status, &error);
}

/* A byte[] of UTF-8 as a C string, to free; NULL for null, or with no memory */
static char* utf8_of(JNIEnv* env, jbyteArray bytes)
{
    if (bytes == NULL)
        return NULL;
    const jsize size = (*env)->GetArrayLength(env, bytes);
    char* out        = calloc((size_t)size + 1, 1);
    if (out != NULL)
        (*env)->GetByteArrayRegion(env, bytes, 0, size, (jbyte*)out);
    return out;
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_groupDocument(
    JNIEnv* env, jobject self, jstring member, jbyteArray doc)
{
    (void)self;
    lantern_error error  = LANTERN_INIT(lantern_error);
    lantern_string* made = NULL;
    char* said           = utf8_of(env, doc);
    if (doc != NULL && said == NULL)
    {
        throw_status(env, LANTERN_ERROR_STORAGE, "no memory");
        return NULL;
    }
    const char* named           = text_of(env, member);
    const lantern_status status = lantern_group_document(named, said, NULL, &made, &error);
    release_text(env, member, named);
    free(said);
    return give_bytes(env, made, status, &error);
}

/* [member, the seconds to the next exchange ("" for none), its document ("" for none)] */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_groupRead(
    JNIEnv* env, jobject self, jstring name, jbyteArray plaintext)
{
    (void)self;
    lantern_error error           = LANTERN_INIT(lantern_error);
    lantern_group_plaintext* said = NULL;
    jbyte* clear                  = (*env)->GetByteArrayElements(env, plaintext, NULL);
    if (clear == NULL)
        return NULL;
    const char* named           = text_of(env, name);
    const lantern_status status = lantern_read_group_plaintext(
        named, (const uint8_t*)clear, (size_t)(*env)->GetArrayLength(env, plaintext), NULL, &said, &error);
    release_text(env, name, named);
    (*env)->ReleaseByteArrayElements(env, plaintext, clear, JNI_ABORT);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    const field_list out = new_fields(env);
    add_text(&out, lantern_group_plaintext_member(said));
    uint32_t every = 0;
    if (lantern_group_plaintext_every(said, &every))
        add_count(&out, every);
    else
        add_chars(&out, "");
    add_text(&out, lantern_group_plaintext_doc(said));
    lantern_group_plaintext_free(said);
    return out.list;
}

JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_groupAnswer(
    JNIEnv* env, jobject self, jint status, jstring code, jboolean took_part, jlong offered)
{
    (void)self;
    const uint64_t taken              = offered < 0 ? 0 : (uint64_t)offered;
    const char* named                 = text_of(env, code);
    const lantern_group_answer answer = lantern_read_group_answer(
        (uint16_t)status, named, took_part == JNI_TRUE, offered < 0 ? NULL : &taken);
    release_text(env, code, named);
    return answer;
}

JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_groupMember(JNIEnv* env, jobject self,
    jobjectArray confirmed, jobjectArray members, jobjectArray devices, jstring own, jstring member,
    jstring device_id)
{
    (void)self;
    text_list known = read_texts(env, confirmed);
    text_list bound = read_texts(env, members);
    text_list ids   = read_texts(env, devices);
    /* What is not to be applied, should anything fail */
    lantern_group_member judged = LANTERN_GROUP_MEMBER_ASK;
    lantern_group_binding* list = calloc(bound.count + 1, sizeof(*list));
    if (!known.failed && !bound.failed && !ids.failed && bound.count == ids.count && list != NULL)
    {
        for (size_t i = 0; i < bound.count; ++i)
        {
            list[i].member    = bound.items[i];
            list[i].device_id = ids.items[i];
        }
        const char* mine  = text_of(env, own);
        const char* whose = text_of(env, member);
        const char* from  = text_of(env, device_id);
        judged            = lantern_judge_group_member(
            (const char* const*)known.items, known.count, list, bound.count, mine, whose, from);
        release_text(env, own, mine);
        release_text(env, member, whose);
        release_text(env, device_id, from);
    }
    else
        throw_status(env, LANTERN_ERROR_STORAGE, "no memory");
    free(list);
    free_texts(&known);
    free_texts(&bound);
    free_texts(&ids);
    return judged;
}

/* [since, how many devices, then each: its id, whether it is this one, when it
 * passed, how many documents, each: name, seq, sealed]; null for a newer schema */
static jobject exchange_fields(JNIEnv* env, const lantern_group_exchange* exchange)
{
    const field_list out = new_fields(env);
    add_text(&out, lantern_group_exchange_get_since(exchange));
    const size_t devices = lantern_group_exchange_get_devices_count(exchange);
    add_count(&out, devices);
    for (size_t i = 0; i < devices; ++i)
    {
        const lantern_group_exchange_device* device = lantern_group_exchange_get_devices_at(exchange, i);
        bool current                                = false;
        (void)lantern_group_exchange_device_get_current(device, &current);
        add_text(&out, lantern_group_exchange_device_get_device_id(device));
        add_flag(&out, current);
        add_text(&out, lantern_group_exchange_device_get_seen(device));
        const size_t documents = lantern_group_exchange_device_get_documents_count(device);
        add_count(&out, documents);
        for (size_t j = 0; j < documents; ++j)
        {
            const lantern_group_exchange_device_document* document
                = lantern_group_exchange_device_get_documents_at(device, j);
            uint64_t seq = 0;
            (void)lantern_group_exchange_device_document_get_seq(document, &seq);
            add_text(&out, lantern_group_exchange_device_document_get_name(document));
            add_count(&out, seq);
            add_text(&out, lantern_group_exchange_device_document_get_sealed(document));
        }
    }
    return out.list;
}

JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientGroupExchange(JNIEnv* env, jobject self,
    jlong handle, jstring homebrew, jobjectArray names, jlongArray seqs, jobjectArray sealed, jstring since)
{
    (void)self;
    native_client* native = (native_client*)(intptr_t)handle;
    lantern_error error   = LANTERN_INIT(lantern_error);
    const jsize count     = (*env)->GetArrayLength(env, names);
    if (count > LANTERN_GROUP_NAMES_MAX || (*env)->GetArrayLength(env, seqs) != count
        || (*env)->GetArrayLength(env, sealed) != count)
    {
        throw_status(env, LANTERN_ERROR_USAGE, "an exchange sends 16 documents at most");
        return NULL;
    }
    lantern_sealed_group_document documents[LANTERN_GROUP_NAMES_MAX] = { { 0 } };
    jbyteArray arrays[LANTERN_GROUP_NAMES_MAX]                       = { 0 };
    jbyte* bytes[LANTERN_GROUP_NAMES_MAX]                            = { 0 };
    text_list named                                                  = read_texts(env, names);
    jlong turns[LANTERN_GROUP_NAMES_MAX]                             = { 0 };
    (*env)->GetLongArrayRegion(env, seqs, 0, count, turns);
    bool ready = !named.failed;
    for (jsize i = 0; ready && i < count; ++i)
    {
        arrays[i] = (jbyteArray)(*env)->GetObjectArrayElement(env, sealed, i);
        bytes[i]  = (*env)->GetByteArrayElements(env, arrays[i], NULL);
        ready     = bytes[i] != NULL;
        if (!ready)
            break;
        documents[i].name   = named.items[i];
        documents[i].seq    = (uint64_t)turns[i];
        documents[i].sealed = (const uint8_t*)bytes[i];
        documents[i].size   = (size_t)(*env)->GetArrayLength(env, arrays[i]);
    }
    jobject out = NULL;
    if (ready)
    {
        lantern_group_exchange* exchange = NULL;
        const char* whose                = text_of(env, homebrew);
        const char* from                 = text_of(env, since);
        const lantern_status status      = lantern_client_group_exchange(
            native->client, whose, documents, (size_t)count, from, &exchange, &error);
        release_text(env, homebrew, whose);
        release_text(env, since, from);
        if (status == LANTERN_OK)
            out = exchange_fields(env, exchange);
        else if (status != LANTERN_ABSENT)
            throw_error(env, &error);
        lantern_group_exchange_free(exchange);
    }
    for (jsize i = 0; i < count; ++i)
    {
        if (bytes[i] != NULL)
            (*env)->ReleaseByteArrayElements(env, arrays[i], bytes[i], JNI_ABORT);
    }
    free_texts(&named);
    return out;
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientGroupErase(
    JNIEnv* env, jobject self, jlong handle, jstring homebrew, jboolean every_device)
{
    (void)self;
    native_client* native       = (native_client*)(intptr_t)handle;
    lantern_error error         = LANTERN_INIT(lantern_error);
    const char* whose           = text_of(env, homebrew);
    const lantern_status status = every_device == JNI_TRUE
        ? lantern_client_group_erase(native->client, whose, &error)
        : lantern_client_group_leave(native->client, whose, &error);
    release_text(env, homebrew, whose);
    if (status != LANTERN_OK)
        throw_error(env, &error);
}

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_clientGroupsOpen(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    return lantern_client_groups_open(((native_client*)(intptr_t)handle)->client) ? JNI_TRUE : JNI_FALSE;
}
