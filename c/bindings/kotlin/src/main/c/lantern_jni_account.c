/*
 * The JNI side of Messages.kt, Saves.kt and Sections.kt: messages with what
 * they hold beyond their text, saves encrypted on the device, and the lists of
 * games among the sections. A document crosses flattened, in the order that
 * the Kotlin file of the same subject reads.
 */
#include "lantern_jni.h"

#include <stdlib.h>
#include <string.h>

JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientMessages(
    JNIEnv* env, jobject self, jlong handle, jstring cursor);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientSendMessage(
    JNIEnv* env, jobject self, jlong handle, jstring client_id, jbyteArray body, jstring reply_to);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientShowMessage(JNIEnv* env, jobject self,
    jlong handle, jstring id, jint actions, jint screens, jint most, jboolean opening, jboolean playing);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_clientMessageImage(
    JNIEnv* env, jobject self, jlong handle, jstring id);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientAnswerMessage(
    JNIEnv* env, jobject self, jlong handle, jstring id, jstring choice);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientShareViews(
    JNIEnv* env, jobject self, jlong handle, jboolean share);
JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_clientSaySeen(
    JNIEnv* env, jobject self, jlong handle, jobjectArray ids);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_saveKeyGenerate(JNIEnv* env, jobject self);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_saveKeyFromPhrase(
    JNIEnv* env, jobject self, jstring phrase);
JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_saveKeyPhrase(
    JNIEnv* env, jobject self, jbyteArray key);
JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_saveKeyId(
    JNIEnv* env, jobject self, jbyteArray key);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_saveKeySeal(
    JNIEnv* env, jobject self, jbyteArray key, jbyteArray archive);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientSaves(
    JNIEnv* env, jobject self, jlong handle, jstring title_id);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientUploadSave(JNIEnv* env, jobject self,
    jlong handle, jstring title_id, jbyteArray sealed, jobjectArray parents, jbyteArray block);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_clientOpenSave(
    JNIEnv* env, jobject self, jlong handle, jstring id, jbyteArray key);
JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_saveKeySealBlock(JNIEnv* env, jobject self,
    jbyteArray key, jstring platform, jstring title_id, jbyteArray sha256, jobjectArray parents,
    jstring person, jstring name, jbyteArray content, jstring copy, jobjectArray copy_parents);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientSaveBlock(
    JNIEnv* env, jobject self, jlong handle, jstring id, jbyteArray key);
JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_newPersonId(JNIEnv* env, jobject self);
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_saveContentSha256(
    JNIEnv* env, jobject self, jobjectArray paths, jlongArray sizes, jobjectArray digests);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientConcludeSaves(
    JNIEnv* env, jobject self, jlong handle, jobjectArray ids, jstring base);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientSections(
    JNIEnv* env, jobject self, jlong handle);

static native_client* client_of(jlong handle)
{
    return (native_client*)(intptr_t)handle;
}

/* ------------------------------------------------------------ Messages (§ 5.9) */

void forget_messages(native_client* native)
{
    for (size_t i = 0; i < native->page_count; ++i)
        lantern_messages_free(native->pages[i]);
    free(native->pages);
    native->pages      = NULL;
    native->page_count = 0;
}

static bool keep_page(native_client* native, lantern_messages* page)
{
    lantern_messages** pages = realloc(native->pages, (native->page_count + 1) * sizeof(lantern_messages*));
    if (pages == NULL)
        return false;
    native->pages                       = pages;
    native->pages[native->page_count++] = page;
    return true;
}

static bool is_text(lantern_str text, const char* chars)
{
    return strlen(chars) == text.size && memcmp(chars, text.data, text.size) == 0;
}

/* One of the pages kept; a USAGE error thrown, and NULL, for another */
static const lantern_message* message_of(JNIEnv* env, const native_client* native, jstring id)
{
    const lantern_message* found = NULL;
    const char* chars            = text_of(env, id);
    for (size_t p = native->page_count; chars != NULL && found == NULL && p > 0; --p)
    {
        const lantern_messages* page = native->pages[p - 1];
        const size_t count           = lantern_messages_get_items_count(page);
        for (size_t i = 0; found == NULL && i < count; ++i)
        {
            const lantern_message* message = lantern_messages_get_items_at(page, i);
            if (is_text(lantern_message_get_id(message), chars))
                found = message;
        }
    }
    release_text(env, id, chars);
    if (found == NULL)
        throw_status(env, LANTERN_ERROR_USAGE, "not a message of the pages read");
    return found;
}

static void add_run(const field_list* out, const lantern_message_run* run)
{
    bool bold = false;
    (void)lantern_message_run_get_bold(run, &bold);
    add_text(out, lantern_message_run_get_text(run));
    add_flag(out, bold);
}

/* Its kind, then its items, each its runs: a heading and a paragraph have one item */
static void add_block(const field_list* out, const lantern_message_rich* block)
{
    const size_t items = lantern_message_rich_get_items_count(block);
    const size_t runs  = lantern_message_rich_get_runs_count(block);
    add_text(out, lantern_message_rich_get_kind(block));
    add_count(out, items + (runs > 0 ? 1 : 0));
    if (runs > 0)
        add_count(out, runs);
    for (size_t i = 0; i < runs; ++i)
        add_run(out, lantern_message_rich_get_runs_at(block, i));
    for (size_t i = 0; i < items; ++i)
    {
        const lantern_message_block_item* item = lantern_message_rich_get_items_at(block, i);
        const size_t count                     = lantern_message_block_item_get_runs_count(item);
        add_count(out, count);
        for (size_t r = 0; r < count; ++r)
            add_run(out, lantern_message_block_item_get_runs_at(item, r));
    }
}

static void add_action(const field_list* out, const lantern_message_action* action)
{
    add_text(out, lantern_message_action_get_kind(action));
    add_text(out, lantern_message_action_get_name(action));
    add_text(out, lantern_message_action_get_platform(action));
    add_text(out, lantern_message_action_get_title_id(action));
    add_text(out, lantern_message_action_get_homebrew(action));
    add_text(out, lantern_message_action_get_app_id(action));
    add_text(out, lantern_message_action_get_screen(action));
    add_text(out, lantern_message_action_get_label(action));
    add_text(out, lantern_message_action_get_url(action));
    /* The host shown beside a link, "" for an address that is not to be opened */
    lantern_string* host = NULL;
    if (lantern_link_host(lantern_message_action_get_url(action).data, NULL, &host, NULL) == LANTERN_OK)
        add_text(out, lantern_string_view(host));
    else
        add_chars(out, "");
    lantern_string_free(host);
    add_text(out, lantern_message_action_get_chosen(action));
    const size_t choices = lantern_message_action_get_choices_count(action);
    add_count(out, choices);
    for (size_t i = 0; i < choices; ++i)
    {
        const lantern_message_choice* choice = lantern_message_action_get_choices_at(action, i);
        add_text(out, lantern_message_choice_get_id(choice));
        add_text(out, lantern_message_choice_get_label(choice));
    }
}

static void add_message(const field_list* out, const lantern_message* message)
{
    bool announcement = false;
    bool read         = false;
    bool targeted     = false;
    (void)lantern_message_get_announcement(message, &announcement);
    (void)lantern_message_get_targeted(message, &targeted);
    const bool has_read = lantern_message_get_read(message, &read);
    add_text(out, lantern_message_get_id(message));
    add_text(out, lantern_message_get_from(message));
    add_text(out, lantern_message_get_author(message));
    add_text(out, lantern_message_get_body(message));
    add_text(out, lantern_message_get_created(message));
    add_flag(out, announcement);
    add_chars(out, !has_read ? "" : read ? "true" : "false");
    add_flag(out, targeted);
    add_flag(out, lantern_message_get_image(message) != NULL);
    const size_t blocks = lantern_message_get_rich_count(message);
    add_count(out, blocks);
    for (size_t i = 0; i < blocks; ++i)
        add_block(out, lantern_message_get_rich_at(message, i));
    const size_t actions = lantern_message_get_actions_count(message);
    add_count(out, actions);
    for (size_t i = 0; i < actions; ++i)
        add_action(out, lantern_message_get_actions_at(message, i));
}

/* [next, the unread ones, how many messages, then each] */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientMessages(
    JNIEnv* env, jobject self, jlong handle, jstring cursor)
{
    (void)self;
    native_client* native       = client_of(handle);
    lantern_error error         = LANTERN_INIT(lantern_error);
    const char* chars           = text_of(env, cursor);
    lantern_page_query query    = LANTERN_INIT(lantern_page_query);
    query.cursor                = chars;
    lantern_messages* page      = NULL;
    const lantern_status status = lantern_client_messages(native->client, &query, &page, &error);
    release_text(env, cursor, chars);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    if (cursor == NULL)
        forget_messages(native); /* the first page: read again from the start */
    if (!keep_page(native, page))
    {
        lantern_messages_free(page);
        throw_status(env, LANTERN_ERROR_MEMORY, "no memory for the messages");
        return NULL;
    }
    const field_list out = new_fields(env);
    uint64_t unread      = 0;
    (void)lantern_messages_get_unread(page, &unread);
    add_text(&out, lantern_messages_get_next(page));
    add_count(&out, unread);
    const size_t count = lantern_messages_get_items_count(page);
    add_count(&out, count);
    for (size_t i = 0; i < count; ++i)
        add_message(&out, lantern_messages_get_items_at(page, i));
    return out.list;
}

/* `body` is UTF-8, without a NUL. The message as the server keeps it */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientSendMessage(
    JNIEnv* env, jobject self, jlong handle, jstring client_id, jbyteArray body, jstring reply_to)
{
    (void)self;
    lantern_error error = LANTERN_INIT(lantern_error);
    const jsize size    = (*env)->GetArrayLength(env, body);
    char* text          = calloc((size_t)size + 1, 1);
    if (text == NULL)
    {
        throw_status(env, LANTERN_ERROR_MEMORY, "no memory for the message");
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, body, 0, size, (jbyte*)text);
    lantern_message_create draft = LANTERN_INIT(lantern_message_create);
    draft.client_id              = text_of(env, client_id);
    draft.body                   = text;
    draft.reply_to               = text_of(env, reply_to);
    lantern_message* sent        = NULL;
    const lantern_status status
        = lantern_client_send_message(client_of(handle)->client, &draft, &sent, &error);
    release_text(env, client_id, draft.client_id);
    release_text(env, reply_to, draft.reply_to);
    free(text);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    const field_list out = new_fields(env);
    add_message(&out, sent);
    lantern_message_free(sent);
    return out.list;
}

/* [level, badge, display, rich, stop, then the place of each button to show] */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientShowMessage(JNIEnv* env, jobject self,
    jlong handle, jstring id, jint actions, jint screens, jint most, jboolean opening, jboolean playing)
{
    (void)self;
    const lantern_message* message = message_of(env, client_of(handle), id);
    if (message == NULL)
        return NULL;
    lantern_message_abilities able = LANTERN_INIT(lantern_message_abilities);
    able.actions                   = (uint32_t)actions;
    able.screens                   = (uint32_t)screens;
    able.most                      = (uint32_t)most;
    able.opening                   = opening == JNI_TRUE;
    able.playing                   = playing == JNI_TRUE;
    lantern_shown_message shown    = LANTERN_INIT(lantern_shown_message);
    (void)lantern_show_message(message, &able, &shown);
    const field_list out = new_fields(env);
    add_chars(&out, shown.level);
    add_flag(&out, shown.badge);
    add_count(&out, shown.display);
    add_flag(&out, shown.rich);
    add_flag(&out, shown.stop);
    for (size_t i = 0; i < shown.action_count; ++i)
        add_count(&out, shown.actions[i]);
    return out.list;
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_clientMessageImage(
    JNIEnv* env, jobject self, jlong handle, jstring id)
{
    (void)self;
    native_client* native          = client_of(handle);
    const lantern_message* message = message_of(env, native, id);
    if (message == NULL || lantern_message_get_image(message) == NULL)
        return NULL;
    lantern_error error   = LANTERN_INIT(lantern_error);
    lantern_string* bytes = NULL;
    const lantern_status status
        = lantern_client_message_image(native->client, lantern_message_get_image(message), &bytes, &error);
    jbyteArray out = NULL;
    if (status == LANTERN_OK)
        out = new_bytes(env, lantern_string_view(bytes));
    else if (status != LANTERN_ABSENT)
        throw_error(env, &error);
    lantern_string_free(bytes);
    return out;
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientAnswerMessage(
    JNIEnv* env, jobject self, jlong handle, jstring id, jstring choice)
{
    (void)self;
    lantern_error error         = LANTERN_INIT(lantern_error);
    const char* i               = text_of(env, id);
    const char* c               = text_of(env, choice);
    const lantern_status status = lantern_client_answer_message(client_of(handle)->client, i, c, &error);
    release_text(env, id, i);
    release_text(env, choice, c);
    if (status != LANTERN_OK)
        throw_error(env, &error);
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientShareViews(
    JNIEnv* env, jobject self, jlong handle, jboolean share)
{
    (void)self;
    lantern_error error              = LANTERN_INIT(lantern_error);
    lantern_account_details* account = NULL;
    const lantern_status status
        = lantern_client_share_views(client_of(handle)->client, share == JNI_TRUE, &account, &error);
    lantern_account_details_free(account);
    if (status < 0)
        throw_error(env, &error);
}

JNIEXPORT jboolean JNICALL Java_dev_boreale_lantern_Native_clientSaySeen(
    JNIEnv* env, jobject self, jlong handle, jobjectArray ids)
{
    (void)self;
    lantern_error error   = LANTERN_INIT(lantern_error);
    text_list seen        = read_texts(env, ids);
    bool shared           = false;
    lantern_status status = LANTERN_ERROR_MEMORY;
    if (seen.failed)
        lantern_error_set(&error, status, "no memory for the ids");
    else
        status = lantern_client_say_seen(
            client_of(handle)->client, (const char* const*)seen.items, seen.count, &shared, &error);
    free_texts(&seen);
    if (status != LANTERN_OK)
        throw_error(env, &error);
    return shared ? JNI_TRUE : JNI_FALSE;
}

/* ------------------------------------------- Saves encrypted on the device (§ 9.4) */

#define KEY_SIZE 32

/* The key of 32 bytes that the Kotlin side keeps, freed by the caller; NULL, thrown, for another size */
static lantern_save_key* key_of(JNIEnv* env, jbyteArray key)
{
    uint8_t bytes[KEY_SIZE] = { 0 };
    lantern_save_key* out   = NULL;
    lantern_error error     = LANTERN_INIT(lantern_error);
    if ((*env)->GetArrayLength(env, key) != KEY_SIZE)
    {
        throw_status(env, LANTERN_ERROR_USAGE, "a save key is 32 bytes");
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, key, 0, KEY_SIZE, (jbyte*)bytes);
    if (lantern_save_key_from_bytes(bytes, NULL, &out, &error) != LANTERN_OK)
        throw_error(env, &error);
    return out;
}

/* The bytes of `key`, which is freed */
static jbyteArray give_key(
    JNIEnv* env, lantern_save_key* key, lantern_status status, const lantern_error* error)
{
    if (status != LANTERN_OK)
    {
        throw_error(env, error);
        return NULL;
    }
    uint8_t bytes[KEY_SIZE];
    lantern_save_key_bytes(key, bytes);
    lantern_save_key_free(key);
    const lantern_str view = { (const char*)bytes, sizeof bytes };
    return new_bytes(env, view);
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_saveKeyGenerate(JNIEnv* env, jobject self)
{
    (void)self;
    lantern_error error    = LANTERN_INIT(lantern_error);
    lantern_random* random = NULL;
    lantern_save_key* key  = NULL;
    lantern_status status  = lantern_random_create_system(NULL, &random, &error);
    if (status == LANTERN_OK)
        status = lantern_save_key_generate(random, NULL, &key, &error);
    lantern_random_free(random);
    return give_key(env, key, status, &error);
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_saveKeyFromPhrase(
    JNIEnv* env, jobject self, jstring phrase)
{
    (void)self;
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_save_key* key       = NULL;
    const char* chars           = text_of(env, phrase);
    const lantern_status status = lantern_save_key_from_phrase(chars, NULL, &key, &error);
    release_text(env, phrase, chars);
    return give_key(env, key, status, &error);
}

JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_saveKeyPhrase(
    JNIEnv* env, jobject self, jbyteArray key)
{
    (void)self;
    lantern_save_key* read = key_of(env, key);
    if (read == NULL)
        return NULL;
    char out[70];
    lantern_save_key_phrase(read, out);
    lantern_save_key_free(read);
    return (*env)->NewStringUTF(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_saveKeyId(JNIEnv* env, jobject self, jbyteArray key)
{
    (void)self;
    lantern_save_key* read = key_of(env, key);
    if (read == NULL)
        return NULL;
    char out[17];
    lantern_save_key_id_text(read, out);
    lantern_save_key_free(read);
    return (*env)->NewStringUTF(env, out);
}

/* A whole backup in memory, with a header (and so a file key) of its own */
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_saveKeySeal(
    JNIEnv* env, jobject self, jbyteArray key, jbyteArray archive)
{
    (void)self;
    lantern_save_key* read = key_of(env, key);
    if (read == NULL)
        return NULL;
    lantern_error error    = LANTERN_INIT(lantern_error);
    lantern_random* random = NULL;
    lantern_string* sealed = NULL;
    uint8_t header[LANTERN_SAVE_HEADER_SIZE];
    lantern_status status = lantern_random_create_system(NULL, &random, &error);
    if (status == LANTERN_OK)
        status = lantern_make_save_header(read, random, header, &error);
    jbyte* clear = status == LANTERN_OK ? (*env)->GetByteArrayElements(env, archive, NULL) : NULL;
    if (clear != NULL)
    {
        const size_t size = (size_t)(*env)->GetArrayLength(env, archive);
        status = lantern_encrypt_save(read, header, (const uint8_t*)clear, size, NULL, &sealed, &error);
        (*env)->ReleaseByteArrayElements(env, archive, clear, JNI_ABORT);
    }
    lantern_random_free(random);
    lantern_save_key_free(read);
    jbyteArray out = NULL;
    if (status != LANTERN_OK)
        throw_error(env, &error);
    else if (sealed != NULL) /* without the archive's bytes, an OutOfMemoryError is pending */
        out = new_bytes(env, lantern_string_view(sealed));
    lantern_string_free(sealed);
    return out;
}

/* [id, title, created, size, the device's name, the id of its key ("" for one in clear),
 * whether it has parents, how many, each, its sealed block] */
static void add_save(const field_list* out, const lantern_save* save)
{
    uint64_t size                             = 0;
    const lantern_save_encryption* encryption = lantern_save_get_encryption(save);
    (void)lantern_save_get_size(save, &size);
    add_text(out, lantern_save_get_save_id(save));
    add_text(out, lantern_save_get_title_id(save));
    add_text(out, lantern_save_get_created(save));
    add_count(out, size);
    add_text(out, lantern_save_get_device(save));
    if (encryption != NULL)
        add_text(out, lantern_save_encryption_get_key_id(encryption));
    else
        add_chars(out, "");
    const size_t parents = lantern_save_get_parents_count(save);
    add_flag(out, lantern_save_has_parents(save));
    add_count(out, parents);
    for (size_t i = 0; i < parents; ++i)
        add_text(out, lantern_save_get_parents_at(save, i));
    add_text(out, lantern_save_get_sealed(save));
}

/* [how many, then each] */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientSaves(
    JNIEnv* env, jobject self, jlong handle, jstring title_id)
{
    (void)self;
    native_client* native       = client_of(handle);
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_saves* saves        = NULL;
    const char* chars           = text_of(env, title_id);
    const lantern_status status = lantern_client_saves(native->client, chars, NULL, &saves, &error);
    release_text(env, title_id, chars);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    lantern_saves_free(native->saves);
    native->saves        = saves;
    const field_list out = new_fields(env);
    const size_t count   = lantern_saves_get_saves_count(saves);
    add_count(&out, count);
    for (size_t i = 0; i < count; ++i)
        add_save(&out, lantern_saves_get_saves_at(saves, i));
    return out.list;
}

/* § 9.2, in one request: what is not an encrypted backup never leaves */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientUploadSave(JNIEnv* env, jobject self,
    jlong handle, jstring title_id, jbyteArray sealed, jobjectArray parents, jbyteArray block)
{
    (void)self;
    lantern_error error = LANTERN_INIT(lantern_error);
    const size_t size   = (size_t)(*env)->GetArrayLength(env, sealed);
    jbyte* bytes        = (*env)->GetByteArrayElements(env, sealed, NULL);
    if (bytes == NULL)
        return NULL;
    char key_id[17]       = "";
    lantern_save* kept    = NULL;
    lantern_status status = lantern_save_backup_key_id((const uint8_t*)bytes, size, key_id, &error);
    if (status == LANTERN_OK)
    {
        const char* chars                      = text_of(env, title_id);
        lantern_save_info info                 = LANTERN_INIT(lantern_save_info);
        info.encryption_key_id                 = key_id;
        text_list lined                        = read_texts(env, parents);
        info.has_parents                       = parents != NULL;
        info.parents                           = (const char* const*)lined.items;
        info.parent_count                      = lined.count;
        char text[LANTERN_SAVE_SEALED_MAX + 2] = ""; /* one past the bound, to be refused */
        const jsize length                     = block == NULL ? 0 : (*env)->GetArrayLength(env, block);
        if (length > 0)
            (*env)->GetByteArrayRegion(env, block, 0,
                length < (jsize)sizeof text - 1 ? length : (jsize)sizeof text - 1, (jbyte*)text);
        info.sealed = text;
        status      = lined.failed ? LANTERN_ERROR_MEMORY
                                   : lantern_client_upload_save(client_of(handle)->client, chars,
                                         (const uint8_t*)bytes, size, &info, &kept, &error);
        if (lined.failed)
            lantern_error_set(&error, status, "no memory");
        free_texts(&lined);
        release_text(env, title_id, chars);
    }
    (*env)->ReleaseByteArrayElements(env, sealed, bytes, JNI_ABORT);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    const field_list out = new_fields(env);
    add_save(&out, kept);
    lantern_save_free(kept);
    return out.list;
}

/* What a sink receives, in memory */
typedef struct memory
{
    uint8_t* bytes;
    size_t size;
    size_t room;
} memory;

static lantern_status memory_write(void* user, const uint8_t* bytes, size_t size)
{
    memory* into = user;
    if (size > into->room - into->size)
    {
        const size_t room = 2 * into->room + size;
        uint8_t* grown    = realloc(into->bytes, room);
        if (grown == NULL)
            return LANTERN_ERROR_MEMORY;
        into->bytes = grown;
        into->room  = room;
    }
    if (size > 0)
        memcpy(into->bytes + into->size, bytes, size);
    into->size += size;
    return LANTERN_OK;
}

static lantern_status memory_restart(void* user)
{
    ((memory*)user)->size = 0;
    return LANTERN_OK;
}

/* Downloads `save` through the key: `into` holds the archive on LANTERN_OK alone */
static lantern_status open_save(lantern_client* client, const lantern_save* save, const lantern_save_key* key,
    memory* into, lantern_error* error)
{
    char key_id[17];
    lantern_save_key_id_text(key, key_id);
    const lantern_save_encryption* encryption = lantern_save_get_encryption(save);
    if (encryption == NULL || !is_text(lantern_save_encryption_get_key_id(encryption), key_id))
    {
        lantern_error_set(error, LANTERN_ERROR_REFUSED, "this save is not encrypted with this key");
        return LANTERN_ERROR_REFUSED; /* said before anything is downloaded (L-9.4-7) */
    }
    lantern_download_callbacks callbacks = LANTERN_INIT(lantern_download_callbacks);
    callbacks.user                       = into;
    callbacks.write                      = memory_write;
    callbacks.restart                    = memory_restart;
    lantern_download_state* state        = NULL;
    lantern_download_sink* clear         = NULL;
    lantern_download_sink* sink          = NULL;
    lantern_status status                = lantern_download_state_create(NULL, &state, error);
    if (status == LANTERN_OK)
        status = lantern_download_sink_create(&callbacks, NULL, &clear, error);
    if (status == LANTERN_OK)
        status = lantern_decrypting_sink_create(key, clear, NULL, &sink, error);
    if (status == LANTERN_OK)
        status = lantern_client_download_save(client, save, state, sink, error);
    if (status == LANTERN_OK)
        status = lantern_decrypting_sink_finish(sink, error);
    lantern_download_sink_free(sink);
    lantern_download_sink_free(clear);
    lantern_download_state_free(state);
    return status;
}

JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_clientOpenSave(
    JNIEnv* env, jobject self, jlong handle, jstring id, jbyteArray key)
{
    (void)self;
    native_client* native    = client_of(handle);
    const lantern_save* save = NULL;
    const char* chars        = text_of(env, id);
    const size_t count       = native->saves == NULL ? 0 : lantern_saves_get_saves_count(native->saves);
    for (size_t i = 0; chars != NULL && save == NULL && i < count; ++i)
    {
        const lantern_save* one = lantern_saves_get_saves_at(native->saves, i);
        if (is_text(lantern_save_get_save_id(one), chars))
            save = one;
    }
    release_text(env, id, chars);
    if (save == NULL)
    {
        throw_status(env, LANTERN_ERROR_USAGE, "not a save of the last list");
        return NULL;
    }
    lantern_save_key* read = key_of(env, key);
    if (read == NULL)
        return NULL;
    lantern_error error         = LANTERN_INIT(lantern_error);
    memory into                 = { NULL, 0, 0 };
    const lantern_status status = open_save(native->client, save, read, &into, &error);
    lantern_save_key_free(read);
    jbyteArray out = NULL;
    if (status == LANTERN_OK)
    {
        const lantern_str archive = { (const char*)into.bytes, into.size };
        out                       = new_bytes(env, archive);
    }
    else
        throw_error(env, &error);
    free(into.bytes);
    return out;
}

/* -------------------------------------------------- Saves between consoles (§ 9.6) */

/* A save of the last list, by its id, or NULL */
static const lantern_save* listed_save(const native_client* native, const char* id)
{
    const size_t count = native->saves == NULL ? 0 : lantern_saves_get_saves_count(native->saves);
    for (size_t i = 0; id != NULL && i < count; ++i)
    {
        const lantern_save* one = lantern_saves_get_saves_at(native->saves, i);
        if (is_text(lantern_save_get_save_id(one), id))
            return one;
    }
    return NULL;
}

/* 32 bytes of a byte[]; false when it is not of that size */
static bool digest_of_array(JNIEnv* env, jbyteArray array, uint8_t out[32])
{
    if (array == NULL || (*env)->GetArrayLength(env, array) != 32)
        return false;
    (*env)->GetByteArrayRegion(env, array, 0, 32, (jbyte*)out);
    return true;
}

JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_saveKeySealBlock(JNIEnv* env, jobject self,
    jbyteArray key, jstring platform, jstring title_id, jbyteArray sha256, jobjectArray parents,
    jstring person, jstring name, jbyteArray content, jstring copy, jobjectArray copy_parents)
{
    (void)self;
    lantern_save_key* read = key_of(env, key);
    if (read == NULL)
        return NULL;
    lantern_error error           = LANTERN_INIT(lantern_error);
    lantern_save_block_info block = LANTERN_INIT(lantern_save_block_info);
    (void)digest_of_array(env, sha256, block.sha256);
    text_list lined                       = read_texts(env, parents);
    block.has_parents                     = parents != NULL;
    block.parents                         = (const char* const*)lined.items;
    block.parent_count                    = lined.count;
    block.has_content_sha256              = digest_of_array(env, content, block.content_sha256);
    block.person                          = text_of(env, person);
    block.name                            = text_of(env, name);
    text_list copied                      = read_texts(env, copy_parents);
    block.has_copy_parents                = copy_parents != NULL;
    block.copy_parents                    = (const char* const*)copied.items;
    block.copy_parent_count               = copied.count;
    block.copy                            = text_of(env, copy);
    const char* on                        = text_of(env, platform);
    const char* of                        = text_of(env, title_id);
    lantern_random* random                = NULL;
    char out[LANTERN_SAVE_SEALED_MAX + 1] = "";
    lantern_status status                 = lined.failed || copied.failed ? LANTERN_ERROR_MEMORY : LANTERN_OK;
    if (status != LANTERN_OK)
        lantern_error_set(&error, status, "no memory");
    else
        status = lantern_random_create_system(NULL, &random, &error);
    if (status == LANTERN_OK)
        status = lantern_seal_save_block(read, random, on, of, &block, out, &error);
    release_text(env, title_id, of);
    release_text(env, platform, on);
    release_text(env, copy, block.copy);
    release_text(env, name, block.name);
    release_text(env, person, block.person);
    free_texts(&lined);
    free_texts(&copied);
    lantern_random_free(random);
    lantern_save_key_free(read);
    if (status == LANTERN_OK)
        return (*env)->NewStringUTF(env, out);
    throw_error(env, &error);
    return NULL;
}

/* [sha256, whether it has parents, how many, each, person, name, content_sha256 (empty without one), copy,
 * whether it has copy_parents, how many, each], or null for a block to ignore */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientSaveBlock(
    JNIEnv* env, jobject self, jlong handle, jstring id, jbyteArray key)
{
    (void)self;
    const char* chars        = text_of(env, id);
    const lantern_save* save = listed_save(client_of(handle), chars);
    release_text(env, id, chars);
    if (save == NULL)
    {
        throw_status(env, LANTERN_ERROR_USAGE, "not a save of the last list");
        return NULL;
    }
    lantern_save_key* read = key_of(env, key);
    if (read == NULL)
        return NULL;
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_save_block* block   = NULL;
    const lantern_status status = lantern_read_save_block(read, save, NULL, &block, &error);
    lantern_save_key_free(read);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    const lantern_save_block_info* info = lantern_save_block_get(block);
    const field_list out                = new_fields(env);
    const lantern_str sha256            = { (const char*)info->sha256, 32 };
    add_text(&out, sha256);
    add_flag(&out, info->has_parents);
    add_count(&out, info->parent_count);
    for (size_t i = 0; i < info->parent_count; ++i)
        add_chars(&out, info->parents[i]);
    add_chars(&out, info->person);
    add_chars(&out, info->name);
    const lantern_str content = { (const char*)info->content_sha256, info->has_content_sha256 ? 32U : 0U };
    add_text(&out, content);
    add_chars(&out, info->copy);
    add_flag(&out, info->has_copy_parents);
    add_count(&out, info->copy_parent_count);
    for (size_t i = 0; i < info->copy_parent_count; ++i)
        add_chars(&out, info->copy_parents[i]);
    lantern_save_block_free(block);
    return out.list;
}

JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_newPersonId(JNIEnv* env, jobject self)
{
    (void)self;
    lantern_error error    = LANTERN_INIT(lantern_error);
    lantern_random* random = NULL;
    char out[33]           = "";
    lantern_status status  = lantern_random_create_system(NULL, &random, &error);
    if (status == LANTERN_OK)
        status = lantern_new_person_id(random, out, &error);
    lantern_random_free(random);
    if (status == LANTERN_OK)
        return (*env)->NewStringUTF(env, out);
    throw_error(env, &error);
    return NULL;
}

/* The arrays are of one length: Saves.kt makes them from one list */
JNIEXPORT jbyteArray JNICALL Java_dev_boreale_lantern_Native_saveContentSha256(
    JNIEnv* env, jobject self, jobjectArray paths, jlongArray sizes, jobjectArray digests)
{
    (void)self;
    text_list names          = read_texts(env, paths);
    lantern_save_file* files = names.failed ? NULL : calloc(names.count + 1, sizeof *files);
    if (files == NULL)
    {
        free_texts(&names);
        throw_status(env, LANTERN_ERROR_MEMORY, "no memory");
        return NULL;
    }
    for (size_t i = 0; i < names.count; ++i)
    {
        jlong size = 0;
        (*env)->GetLongArrayRegion(env, sizes, (jsize)i, 1, &size);
        jbyteArray digest = (jbyteArray)(*env)->GetObjectArrayElement(env, digests, (jsize)i);
        files[i].path     = names.items[i];
        files[i].size     = (uint64_t)size;
        (void)digest_of_array(env, digest, files[i].sha256);
        (*env)->DeleteLocalRef(env, digest);
    }
    lantern_error error = LANTERN_INIT(lantern_error);
    uint8_t out[32];
    const lantern_status status = lantern_save_content_sha256(files, names.count, out, &error);
    free(files);
    free_texts(&names);
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    const lantern_str view = { (const char*)out, sizeof out };
    return new_bytes(env, view);
}

/* [the state, how many ids, each] */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientConcludeSaves(
    JNIEnv* env, jobject self, jlong handle, jobjectArray ids, jstring base)
{
    (void)self;
    text_list wanted             = read_texts(env, ids);
    const size_t room            = wanted.count + 1;
    const lantern_save** entries = calloc(room, sizeof *entries);
    lantern_str* out_ids         = calloc(room, sizeof *out_ids);
    bool known                   = !wanted.failed && entries != NULL && out_ids != NULL;
    for (size_t i = 0; known && i < wanted.count; ++i)
        known = (entries[i] = listed_save(client_of(handle), wanted.items[i])) != NULL;
    jobject result = NULL;
    if (!known)
        throw_status(env, LANTERN_ERROR_USAGE, "not saves of the last list");
    else
    {
        lantern_error error         = LANTERN_INIT(lantern_error);
        lantern_save_state state    = LANTERN_SAVE_ASK;
        size_t count                = 0;
        const char* from            = text_of(env, base);
        const lantern_status status = lantern_conclude_saves(
            entries, wanted.count, from, &state, out_ids, wanted.count, &count, &error);
        release_text(env, base, from);
        if (status == LANTERN_OK)
        {
            const field_list out = new_fields(env);
            add_count(&out, (uint64_t)state);
            add_count(&out, count);
            for (size_t i = 0; i < count; ++i)
                add_text(&out, out_ids[i]);
            result = out.list;
        }
        else
            throw_error(env, &error);
    }
    free(out_ids);
    free(entries);
    free_texts(&wanted);
    return result;
}

/* ------------------------------------- Sections, and the lists of games (§ 6.5) */

/* [how many, then id, title, the ranking, its first and last weeks, the day it was calculated, how many
 * apps, and each] */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_clientSections(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)self;
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_sections* sections  = NULL;
    const lantern_status status = lantern_client_sections(client_of(handle)->client, &sections, &error);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    const field_list out = new_fields(env);
    const size_t count   = lantern_sections_get_sections_count(sections);
    add_count(&out, count);
    for (size_t i = 0; i < count; ++i)
    {
        const lantern_section* section      = lantern_sections_get_sections_at(sections, i);
        const lantern_section_period* weeks = lantern_section_get_period(section);
        const lantern_str none              = { "", 0 };
        add_text(&out, lantern_section_get_id(section));
        add_text(&out, lantern_section_get_title(section));
        add_count(&out, lantern_section_ranking(section));
        add_text(&out, weeks == NULL ? none : lantern_section_period_get_first_week(weeks));
        add_text(&out, weeks == NULL ? none : lantern_section_period_get_last_week(weeks));
        add_text(&out, lantern_section_get_calculated(section));
        const size_t apps = lantern_section_get_apps_count(section);
        add_count(&out, apps);
        for (size_t a = 0; a < apps; ++a)
            add_text(&out, lantern_section_get_apps_at(section, a));
    }
    lantern_sections_free(sections);
    return out.list;
}
