/* An app's own encrypted backups (SPEC.md § 9.5) through the C API: the
 * vectors of spec/vectors/app-backups.json, and the client against a scripted
 * server. Every name is made up. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"
#include "vectors.h"

#define ORIGIN "https://shelf.example.org"
#define BACKUPS "/api/lantern/v1/app-backups"
#define SELF "org.example.frostline"
#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

static const char content[] = "{\"schema\":1,\"played\":\"Frostline Tales\"}";

static uint8_t* from_hex(const char* hex, size_t* size)
{
    *size          = strlen(hex) / 2;
    uint8_t* bytes = malloc(*size == 0 ? 1 : *size);
    if (bytes == NULL || !hex_to_bytes(hex, bytes, *size))
        abort();
    return bytes;
}

static void to_hex(const uint8_t* bytes, size_t size, char* out)
{
    for (size_t i = 0; i < size; ++i)
        snprintf(out + 2 * i, 3, "%02x", bytes[i]);
}

static bool equals_hex(const uint8_t* bytes, size_t size, const char* hex)
{
    size_t expected_size = 0;
    uint8_t* expected    = from_hex(hex, &expected_size);
    const bool same      = expected_size == size && memcmp(bytes, expected, size) == 0;
    free(expected);
    return same;
}

static lantern_save_key* key_of(const char* hex)
{
    uint8_t bytes[32];
    lantern_save_key* key = NULL;
    if (!hex_to_bytes(hex, bytes, 32) || lantern_save_key_from_bytes(bytes, NULL, &key, NULL) != LANTERN_OK)
        abort();
    return key;
}

static lantern_save_key* lea_key(void)
{
    return key_of(app_backup_cases[0].sealed.save_key);
}

typedef struct plain_content
{
    const uint8_t* bytes;
    size_t size;
    size_t largest;
} plain_content;

static lantern_status read_plain(void* user, uint64_t offset, uint8_t* out, size_t size)
{
    plain_content* plain = user;
    if (offset + size > plain->size)
        return LANTERN_ERROR_STORAGE;
    if (size > plain->largest)
        plain->largest = size;
    memcpy(out, plain->bytes + offset, size);
    return LANTERN_OK;
}

static lantern_upload_source* source_of(plain_content* plain)
{
    lantern_upload_callbacks callbacks = LANTERN_INIT(lantern_upload_callbacks);
    callbacks.user                     = plain;
    callbacks.read                     = read_plain;
    lantern_upload_source* out         = NULL;
    if (lantern_upload_source_create(&callbacks, NULL, &out, NULL) != LANTERN_OK)
        abort();
    return out;
}

static const uint8_t* data_of(const lantern_string* string)
{
    return (const uint8_t*)lantern_string_view(string).data;
}

/* `text` sealed for `homebrew`, as Lea's. */
static lantern_string* seal(const lantern_save_key* key, const char* homebrew, const char* text)
{
    static const uint8_t file_key[32] = { 1, 2, 3 };
    static const uint8_t nonce[24]    = { 4, 5, 6 };
    uint8_t header[LANTERN_SAVE_HEADER_SIZE];
    lantern_string* out = NULL;
    if (lantern_make_app_backup_header_with(key, file_key, nonce, homebrew, header, NULL) != LANTERN_OK
        || lantern_encrypt_app_backup(
               key, header, homebrew, (const uint8_t*)text, strlen(text), NULL, &out, NULL)
            != LANTERN_OK)
        abort();
    return out;
}

/* L-9.4-1, L-9.5-2: the vectors, byte for byte, and back */
static void each_backup_of_the_vectors(void)
{
    CHECK(COUNT(app_backup_cases) == 3);
    for (size_t i = 0; i < COUNT(app_backup_cases); ++i)
    {
        const char* homebrew = app_backup_cases[i].homebrew;
        const backup_case* v = &app_backup_cases[i].sealed;
        size_t size          = v->archive_size;
        uint8_t* plain       = NULL;
        if (v->archive != NULL)
            plain = from_hex(v->archive, &size);
        else
        {
            plain = malloc(size);
            REQUIRE(plain != NULL);
            for (size_t at = 0; at < size; ++at)
                plain[at] = (uint8_t)(at % 251);
        }
        lantern_save_key* key = key_of(v->save_key);
        uint8_t file_key[32];
        uint8_t nonce[24];
        REQUIRE(hex_to_bytes(v->file_key, file_key, 32) && hex_to_bytes(v->wrap_nonce, nonce, 24));
        uint8_t header[LANTERN_SAVE_HEADER_SIZE];
        lantern_error error = LANTERN_INIT(lantern_error);
        REQUIRE_CALL(lantern_make_app_backup_header_with(key, file_key, nonce, homebrew, header, &error),
            LANTERN_OK, &error);
        CHECK(equals_hex(header, sizeof(header), v->header));
        lantern_string* sealed = NULL;
        REQUIRE_CALL(lantern_encrypt_app_backup(key, header, homebrew, plain, size, NULL, &sealed, &error),
            LANTERN_OK, &error);
        const size_t sealed_size = lantern_string_view(sealed).size;
        CHECK(sealed_size == v->size && lantern_encrypted_save_size(size) == v->size);
        uint8_t digest[32];
        lantern_sha256(data_of(sealed), sealed_size, digest);
        CHECK(equals_hex(digest, 32, v->sha256));
        if (v->encrypted[0] != '\0')
            CHECK(equals_hex(data_of(sealed), sealed_size, v->encrypted));

        /* Whose key opens it, and that it is no save's */
        char id[17];
        char own[17];
        lantern_save_key_id_text(key, own);
        REQUIRE_CALL(lantern_app_backup_key_id(data_of(sealed), sealed_size, id, &error), LANTERN_OK, &error);
        CHECK(strcmp(id, own) == 0);
        CHECK(lantern_save_backup_key_id(data_of(sealed), sealed_size, id, &error) < 0);

        memory_sink opened;
        lantern_download_sink* out = memory_sink_make(&opened);
        REQUIRE_CALL(lantern_decrypt_app_backup(key, homebrew, data_of(sealed), sealed_size, out, &error),
            LANTERN_OK, &error);
        CHECK(opened.size == size && (size == 0 || memcmp(opened.bytes, plain, size) == 0));

        lantern_download_sink_free(out);
        memory_sink_clear(&opened);
        lantern_string_free(sealed);
        lantern_save_key_free(key);
        free(plain);
    }
}

static void every_refused_one_of_the_vectors(void)
{
    CHECK(COUNT(refused_app_backups) == 8);
    for (size_t i = 0; i < COUNT(refused_app_backups); ++i)
    {
        const refused_app_backup* v = &refused_app_backups[i];
        size_t size                 = 0;
        uint8_t* data               = from_hex(v->data, &size);
        lantern_save_key* key       = key_of(v->save_key);
        memory_sink opened;
        lantern_download_sink* out  = memory_sink_make(&opened);
        const lantern_status status = lantern_decrypt_app_backup(key, v->homebrew, data, size, out, NULL);
        if (status >= 0)
            fprintf(stderr, "    \"%s\" opened\n", v->name);
        CHECK(status < 0);
        CHECK(opened.size == 0);
        lantern_download_sink_free(out);
        memory_sink_clear(&opened);
        lantern_save_key_free(key);
        free(data);
    }
}

/* A homebrew's id is needed: without one, never sealed or opened as a save's */
static void a_homebrew_is_needed(void)
{
    lantern_save_key* key   = lea_key();
    lantern_random* random  = NULL;
    lantern_error error     = LANTERN_INIT(lantern_error);
    const uint8_t zeros[32] = { 0 };
    uint8_t header[LANTERN_SAVE_HEADER_SIZE];
    uint8_t save_header[LANTERN_SAVE_HEADER_SIZE];
    REQUIRE_STATUS(lantern_random_create_system(NULL, &random, NULL), LANTERN_OK);
    REQUIRE_STATUS(lantern_make_app_backup_header(key, random, SELF, header, NULL), LANTERN_OK);
    REQUIRE_STATUS(lantern_make_save_header(key, random, save_header, NULL), LANTERN_OK);
    lantern_string* save = NULL;
    REQUIRE_STATUS(
        lantern_encrypt_save(key, save_header, (const uint8_t*)content, strlen(content), NULL, &save, NULL),
        LANTERN_OK);
    plain_content plain          = { (const uint8_t*)content, strlen(content), 0 };
    lantern_upload_source* clear = source_of(&plain);
    const char* const bad[] = { NULL, "", "frostline", "org.example.Frostline", "org.example.frost line" };
    for (size_t i = 0; i < COUNT(bad); ++i)
    {
        uint8_t made[LANTERN_SAVE_HEADER_SIZE];
        CHECK_STATUS(lantern_make_app_backup_header(key, random, bad[i], made, &error), LANTERN_ERROR_USAGE);
        CHECK_STATUS(lantern_make_app_backup_header_with(key, zeros, zeros, bad[i], made, &error),
            LANTERN_ERROR_USAGE);
        lantern_string* sealed = NULL;
        CHECK_STATUS(lantern_encrypt_app_backup(key, save_header, bad[i], (const uint8_t*)content,
                         strlen(content), NULL, &sealed, &error),
            LANTERN_ERROR_USAGE);
        CHECK(sealed == NULL);
        lantern_upload_source* source = NULL;
        CHECK_STATUS(lantern_app_backup_source_create(
                         key, save_header, bad[i], clear, plain.size, NULL, &source, &error),
            LANTERN_ERROR_USAGE);
        CHECK(source == NULL);
        memory_sink opened;
        lantern_download_sink* out = memory_sink_make(&opened);
        CHECK_STATUS(lantern_decrypt_app_backup(
                         key, bad[i], data_of(save), lantern_string_view(save).size, out, &error),
            LANTERN_ERROR_USAGE);
        CHECK(opened.size == 0);
        lantern_download_sink_free(out);
        memory_sink_clear(&opened);
    }

    /* Its header is of another homebrew's, or a save's: refused where it is given */
    lantern_upload_source* source = NULL;
    CHECK(lantern_app_backup_source_create(
              key, header, "org.example.frostline-notes", clear, plain.size, NULL, &source, &error)
        < 0);
    CHECK(lantern_app_backup_source_create(key, save_header, SELF, clear, plain.size, NULL, &source, &error)
        < 0);
    CHECK(source == NULL);
    CHECK_STATUS(
        lantern_app_backup_source_create(NULL, header, SELF, clear, plain.size, NULL, &source, &error),
        LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_decrypt_app_backup(key, SELF, NULL, 4, NULL, &error), LANTERN_ERROR_USAGE);

    lantern_upload_source_free(clear);
    lantern_string_free(save);
    lantern_random_free(random);
    lantern_save_key_free(key);
}

/* A client of a scripted server that takes apps' backups, with an allocator that counts. */
typedef struct setup
{
    fake_server server;
    counting_allocator counter;
    lantern_allocator allocator;
    char handshake[1024];
    lantern_transport* transport;
    lantern_client* client;
} setup;

static bool setup_open(setup* s, int offered, const char* limits)
{
    memset(s, 0, sizeof(*s));
    fake_init(&s->server, ORIGIN);
    s->allocator = counting_allocator_make(&s->counter);
    snprintf(s->handshake, sizeof(s->handshake),
        "{\"schema\":1,\"uid\":\"6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14\",\"name\":\"Living room shelf\","
        "\"base\":\"/api/"
        "lantern\",\"versions\":[1],\"platforms\":[\"switch\"],\"account\":{\"state\":\"active\","
        "\"scopes\":[\"library\",\"app_backups\"],\"bound\":false},\"features\":{\"library\":1,\"app_"
        "backups\":%d},"
        "\"limits\":{\"page_size\":500%s}}",
        offered, limits);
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

#define OPEN(s, offered, limits)                                                                             \
    do                                                                                                       \
    {                                                                                                        \
        if (!setup_open(&(s), (offered), (limits)))                                                          \
        {                                                                                                    \
            setup_close(&(s));                                                                               \
            REQUIRE(false);                                                                                  \
        }                                                                                                    \
    } while (0)
#define LIMITS ",\"app_backup_size\":8388608,\"app_backups_kept\":10"

/* The members of the entry a server gives of `sealed`. */
static void entry_of(char* out, size_t size, const lantern_string* sealed, const lantern_save_key* key,
    const char* homebrew, const char* scheme, const char* backup_id)
{
    uint8_t digest[32];
    char sha256[65];
    char id[17];
    const lantern_str bytes = lantern_string_view(sealed);
    lantern_sha256((const uint8_t*)bytes.data, bytes.size, digest);
    to_hex(digest, 32, sha256);
    lantern_save_key_id_text(key, id);
    snprintf(out, size,
        "\"platform\":\"switch\",\"homebrew\":\"%s\",\"backup_id\":\"%s\",\"created\":\"2026-12-22T19:30:"
        "00Z\","
        "\"size\":%zu,\"sha256\":\"%s\",\"device\":\"Living room Switch\",\"device_id\":\"d_4kP9\","
        "\"encryption\":{\"scheme\":\"%s\",\"key_id\":\"%s\"}",
        homebrew, backup_id, bytes.size, sha256, scheme, id);
}

static lantern_app_backup* read_entry(const char* members)
{
    char json[1024];
    snprintf(json, sizeof(json), "{\"schema\":1,%s}", members);
    lantern_app_backup* entry = NULL;
    if (lantern_read_app_backup(json, strlen(json), NULL, NULL, &entry, NULL) != LANTERN_OK)
        abort();
    return entry;
}

/* L-9.5-3, L-9.5-6 */
static void one_sent_sealed_as_it_is_read(void)
{
    setup s;
    OPEN(s, 1, LIMITS);
    CHECK(lantern_client_offers(s.client, LANTERN_FAMILY_APP_BACKUPS) == 1);
    CHECK(lantern_client_app_backups_open(s.client));
    CHECK(!lantern_client_app_backups_open(NULL));

    lantern_error error    = LANTERN_INIT(lantern_error);
    lantern_save_key* key  = lea_key();
    lantern_string* sealed = seal(key, SELF, content);
    uint8_t header[LANTERN_SAVE_HEADER_SIZE];
    memcpy(header, data_of(sealed), sizeof(header));
    plain_content plain           = { (const uint8_t*)content, strlen(content), 0 };
    lantern_upload_source* clear  = source_of(&plain);
    lantern_upload_source* source = NULL;
    REQUIRE_CALL(
        lantern_app_backup_source_create(key, header, SELF, clear, plain.size, &s.allocator, &source, &error),
        LANTERN_OK, &error);
    /* It has no save's document to describe */
    lantern_upload_request request = LANTERN_INIT(lantern_upload_request);
    CHECK_STATUS(lantern_encrypting_source_describe(source, &request, &error), LANTERN_ERROR_USAGE);

    char members[768];
    char answer[1024];
    entry_of(members, sizeof(members), sealed, key, SELF, LANTERN_APP_BACKUP_SCHEME, "b_07");
    snprintf(answer, sizeof(answer), "{\"schema\":1,%s}", members);
    fake_add(&s.server, "POST", BACKUPS "/" SELF "*", 201, answer);
    const uint64_t size      = lantern_encrypted_save_size(plain.size);
    lantern_app_backup* kept = NULL;
    REQUIRE_CALL(lantern_client_send_app_backup(s.client, SELF, source, size, NULL, &kept, &error),
        LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_app_backup_get_backup_id(kept), "b_07"));
    CHECK(strcmp(s.server.last_url, ORIGIN BACKUPS "/" SELF) == 0);
    CHECK(s.server.last_body_size == size && memcmp(s.server.last_body, data_of(sealed), (size_t)size) == 0);
    char value[128];
    char expected[128];
    char id[17];
    lantern_save_key_id_text(key, id);
    snprintf(expected, sizeof(expected), "%s; key_id=%s", LANTERN_APP_BACKUP_SCHEME, id);
    CHECK(fake_last_header(&s.server, "Lantern-Save-Encryption", value, sizeof(value)) != NULL
        && strcmp(value, expected) == 0);
    lantern_app_backup_free(kept);

    /* Again after a cut, on another platform: the same bytes */
    REQUIRE_CALL(lantern_client_send_app_backup(s.client, SELF, source, size, "android", &kept, &error),
        LANTERN_OK, &error);
    CHECK(strcmp(s.server.last_url, ORIGIN BACKUPS "/" SELF "?platform=android") == 0);
    CHECK(memcmp(s.server.last_body, data_of(sealed), (size_t)size) == 0);
    lantern_app_backup_free(kept);

    lantern_upload_source_free(source);
    lantern_upload_source_free(clear);
    lantern_string_free(sealed);
    lantern_save_key_free(key);
    setup_close(&s);
}

static lantern_status send_bytes(setup* s, const char* homebrew, const uint8_t* bytes, size_t size)
{
    plain_content plain           = { bytes, size, 0 };
    lantern_upload_source* source = source_of(&plain);
    lantern_app_backup* kept      = NULL;
    const lantern_status status
        = lantern_client_send_app_backup(s->client, homebrew, source, size, NULL, &kept, NULL);
    CHECK(kept == NULL);
    CHECK(s->server.requests == 0);
    lantern_upload_source_free(source);
    return status;
}

/* L-9.5-2, L-9.5-5, L-9.5-7 */
static void nothing_leaves_when_it_should_not(void)
{
    lantern_save_key* key  = lea_key();
    lantern_string* sealed = seal(key, SELF, content);
    const uint8_t* bytes   = data_of(sealed);
    const size_t size      = lantern_string_view(sealed).size;

    setup off;
    OPEN(off, 0, "");
    CHECK(!lantern_client_app_backups_open(off.client));
    CHECK_STATUS(send_bytes(&off, SELF, bytes, size), LANTERN_ERROR_UNSUPPORTED);
    lantern_app_backups* page = NULL;
    CHECK_STATUS(lantern_client_app_backups(off.client, NULL, &page, NULL), LANTERN_ERROR_UNSUPPORTED);
    CHECK_STATUS(lantern_client_delete_app_backups(off.client, SELF, NULL, NULL), LANTERN_ERROR_UNSUPPORTED);
    CHECK(off.server.requests == 0);
    setup_close(&off);

    /* Closed to new ones: what it has is still offered */
    setup closed;
    OPEN(closed, 1, LIMITS ",\"app_backups_new\":false");
    CHECK(lantern_client_offers(closed.client, LANTERN_FAMILY_APP_BACKUPS) == 1);
    CHECK(!lantern_client_app_backups_open(closed.client));
    CHECK_STATUS(send_bytes(&closed, SELF, bytes, size), LANTERN_ERROR_UNSUPPORTED);
    setup_close(&closed);

    setup s;
    OPEN(s, 1, LIMITS);
    CHECK_STATUS(send_bytes(&s, SELF, (const uint8_t*)content, strlen(content)), LANTERN_ERROR_UNSUPPORTED);
    CHECK_STATUS(send_bytes(&s, SELF, bytes, 103), LANTERN_ERROR_UNSUPPORTED);
    CHECK_STATUS(send_bytes(&s, "frostline", bytes, size), LANTERN_ERROR_USAGE);
    CHECK_STATUS(send_bytes(&s, NULL, bytes, size), LANTERN_ERROR_USAGE);
    plain_content plain           = { bytes, size, 0 };
    lantern_upload_source* source = source_of(&plain);
    lantern_app_backup* kept      = NULL;
    CHECK_STATUS(lantern_client_send_app_backup(
                     s.client, SELF, source, LANTERN_MAX_APP_BACKUP_SIZE + 1U, NULL, &kept, NULL),
        LANTERN_ERROR_LIMIT);
    CHECK(plain.largest <= 16);
    CHECK_STATUS(
        lantern_client_send_app_backup(s.client, SELF, NULL, size, NULL, &kept, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_client_send_app_backup(s.client, SELF, source, size, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_client_delete_app_backups(s.client, NULL, NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK(s.server.requests == 0);
    lantern_upload_source_free(source);
    setup_close(&s);
    lantern_string_free(sealed);
    lantern_save_key_free(key);
}

static void listed_and_erased(void)
{
    setup s;
    OPEN(s, 1, LIMITS);
    lantern_error error    = LANTERN_INIT(lantern_error);
    lantern_save_key* key  = lea_key();
    lantern_string* sealed = seal(key, SELF, content);
    char members[768];
    char answer[1024];
    entry_of(members, sizeof(members), sealed, key, SELF, LANTERN_APP_BACKUP_SCHEME, "b_07");
    snprintf(answer, sizeof(answer), "{\"schema\":1,\"items\":[{%s}],\"total\":3,\"next\":\"c2\"}", members);
    fake_add(&s.server, "GET", BACKUPS "?*", 200, answer);
    lantern_app_backups_query query = LANTERN_INIT(lantern_app_backups_query);
    query.homebrew                  = SELF;
    query.platform                  = "switch";
    query.page_size                 = 1;
    query.cursor                    = "c1";
    lantern_app_backups* page       = NULL;
    REQUIRE_CALL(lantern_client_app_backups(s.client, &query, &page, &error), LANTERN_OK, &error);
    CHECK(strcmp(s.server.last_url, ORIGIN BACKUPS "?homebrew=" SELF "&platform=switch&page_size=1&cursor=c1")
        == 0);
    REQUIRE(lantern_app_backups_get_items_count(page) == 1);
    const lantern_app_backup* entry = lantern_app_backups_get_items_at(page, 0);
    CHECK(STR_EQ(lantern_app_backup_get_device(entry), "Living room Switch"));
    query.homebrew             = "frostline";
    lantern_app_backups* wrong = NULL;
    CHECK_STATUS(lantern_client_app_backups(s.client, &query, &wrong, &error), LANTERN_ERROR_USAGE);

    fake_add(&s.server, "DELETE", BACKUPS "/*", 204, "");
    REQUIRE_CALL(lantern_client_delete_app_backup(s.client, entry, &error), LANTERN_OK, &error);
    CHECK(strcmp(s.server.last_url, ORIGIN BACKUPS "/" SELF "/b_07?platform=switch") == 0);
    REQUIRE_CALL(lantern_client_delete_app_backups(s.client, SELF, "android", &error), LANTERN_OK, &error);
    CHECK(strcmp(s.server.last_url, ORIGIN BACKUPS "/" SELF "?platform=android") == 0);
    CHECK_STATUS(lantern_client_delete_app_backup(s.client, NULL, &error), LANTERN_ERROR_USAGE);
    /* An id that would name another route */
    char bad[768];
    entry_of(bad, sizeof(bad), sealed, key, SELF, LANTERN_APP_BACKUP_SCHEME, "..");
    char json[1024];
    snprintf(json, sizeof(json), "{\"schema\":1,%s}", bad);
    const int before             = s.server.requests;
    lantern_app_backup* climbing = NULL;
    if (lantern_read_app_backup(json, strlen(json), NULL, NULL, &climbing, NULL) == LANTERN_OK)
        CHECK(lantern_client_delete_app_backup(s.client, climbing, &error) < 0);
    CHECK(s.server.requests == before);
    lantern_app_backup_free(climbing);

    lantern_app_backups_free(page);
    lantern_string_free(sealed);
    lantern_save_key_free(key);
    setup_close(&s);
}

/* L-9.4-1, L-9.5-15 */
static void one_opened_whole_or_not_at_all(void)
{
    setup s;
    OPEN(s, 1, LIMITS);
    lantern_error error    = LANTERN_INIT(lantern_error);
    lantern_save_key* key  = lea_key();
    lantern_string* sealed = seal(key, SELF, content);
    /* Another homebrew's, that a server gives under this one's name */
    lantern_string* theirs = seal(key, "org.example.frostline-notes", content);
    char members[768];
    entry_of(members, sizeof(members), sealed, key, SELF, LANTERN_APP_BACKUP_SCHEME, "b_07");
    lantern_app_backup* entry = read_entry(members);
    entry_of(members, sizeof(members), theirs, key, SELF, LANTERN_APP_BACKUP_SCHEME, "b_08");
    lantern_app_backup* swapped = read_entry(members);
    entry_of(members, sizeof(members), sealed, key, SELF, "lantern-app-e2e-2", "b_09");
    lantern_app_backup* later = read_entry(members);
    fake_route* own           = fake_add(&s.server, "GET", BACKUPS "/" SELF "/b_07*", 200, "");
    own->body                 = (const char*)data_of(sealed);
    own->body_size            = lantern_string_view(sealed).size;
    fake_route* other         = fake_add(&s.server, "GET", BACKUPS "/" SELF "/b_08*", 200, "");
    other->body               = (const char*)data_of(theirs);
    other->body_size          = lantern_string_view(theirs).size;

    memory_sink opened;
    lantern_download_sink* out = memory_sink_make(&opened);
    REQUIRE_CALL(lantern_client_open_app_backup(s.client, SELF, entry, key, out, &error), LANTERN_OK, &error);
    CHECK(opened.size == strlen(content) && memcmp(opened.bytes, content, opened.size) == 0);
    lantern_download_sink_free(out);
    memory_sink_clear(&opened);

    /* Refused by its entry alone: nothing is asked */
    const int before        = s.server.requests;
    lantern_save_key* wrong = key_of(refused_app_backups[3].save_key);
    out                     = memory_sink_make(&opened);
    CHECK_STATUS(
        lantern_client_open_app_backup(s.client, SELF, entry, wrong, out, &error), LANTERN_ERROR_REFUSED);
    CHECK_STATUS(
        lantern_client_open_app_backup(s.client, "org.example.frostline-notes", entry, key, out, &error),
        LANTERN_ERROR_REFUSED);
    CHECK_STATUS(
        lantern_client_open_app_backup(s.client, SELF, later, key, out, &error), LANTERN_ERROR_REFUSED);
    CHECK_STATUS(
        lantern_client_open_app_backup(s.client, NULL, entry, key, out, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_client_open_app_backup(s.client, SELF, entry, NULL, out, &error), LANTERN_ERROR_USAGE);
    CHECK(s.server.requests == before);

    /* The digest is right and the content is not this homebrew's */
    CHECK(lantern_client_open_app_backup(s.client, SELF, swapped, key, out, &error) < 0);
    CHECK(s.server.requests == before + 1);
    CHECK(opened.size == 0 && opened.restarts >= 1);

    lantern_download_sink_free(out);
    memory_sink_clear(&opened);
    lantern_save_key_free(wrong);
    lantern_app_backup_free(later);
    lantern_app_backup_free(swapped);
    lantern_app_backup_free(entry);
    lantern_string_free(theirs);
    lantern_string_free(sealed);
    lantern_save_key_free(key);
    setup_close(&s);
}

/* The bytes of the vectors' backup `index`, sealed. */
static lantern_string* sealed_case(size_t index, lantern_save_key** key)
{
    const char* homebrew = app_backup_cases[index].homebrew;
    const backup_case* v = &app_backup_cases[index].sealed;
    uint8_t* plain       = malloc(v->archive_size == 0 ? 1 : v->archive_size);
    if (plain == NULL)
        abort();
    for (size_t at = 0; at < v->archive_size; ++at)
        plain[at] = (uint8_t)(at % 251);
    uint8_t file_key[32];
    uint8_t nonce[24];
    uint8_t header[LANTERN_SAVE_HEADER_SIZE];
    lantern_string* out = NULL;
    *key                = key_of(v->save_key);
    if (!hex_to_bytes(v->file_key, file_key, 32) || !hex_to_bytes(v->wrap_nonce, nonce, 24)
        || lantern_make_app_backup_header_with(*key, file_key, nonce, homebrew, header, NULL) != LANTERN_OK
        || lantern_encrypt_app_backup(*key, header, homebrew, plain, v->archive_size, NULL, &out, NULL)
            != LANTERN_OK)
        abort();
    free(plain);
    return out;
}

/* L-9.5-24: the header and some chunks, and whether they open */
static void the_partial_reads_of_the_vectors(void)
{
    CHECK(COUNT(partial_app_backups) == 6);
    uint8_t* opened = malloc(LANTERN_SAVE_CHUNK_SIZE);
    REQUIRE(opened != NULL);
    for (size_t i = 0; i < COUNT(partial_app_backups); ++i)
    {
        const partial_app_backup* v = &partial_app_backups[i];
        lantern_save_key* key       = NULL;
        lantern_string* sealed      = sealed_case(v->backup, &key);
        const size_t real           = lantern_string_view(sealed).size;
        const size_t room           = v->size > real ? (size_t)v->size : real;
        uint8_t* data               = calloc(room, 1);
        REQUIRE(data != NULL);
        memcpy(data, data_of(sealed), real);
        if (strcmp(v->name, "A chunk given for another") == 0)
        {
            /* The last chunk's bytes at the first's place, padded with zeros */
            const size_t one = LANTERN_SAVE_HEADER_SIZE + LANTERN_SAVE_CHUNK_SIZE + 16;
            memset(data + LANTERN_SAVE_HEADER_SIZE, 0, one - LANTERN_SAVE_HEADER_SIZE);
            memcpy(data + LANTERN_SAVE_HEADER_SIZE, data_of(sealed) + one, real - one);
        }
        uint64_t count      = 0;
        lantern_error error = LANTERN_INIT(lantern_error);
        REQUIRE_CALL(lantern_app_backup_chunk_count(v->size, &count, &error), LANTERN_OK, &error);
        bool all                          = false;
        lantern_app_backup_chunks* chunks = NULL;
        for (size_t c = 0; c < v->count; ++c)
            if (v->chunks[c].index == count - 1)
                all = lantern_app_backup_chunks_create(key, data, LANTERN_SAVE_HEADER_SIZE, v->size,
                          data + v->chunks[c].first, (size_t)(v->chunks[c].last - v->chunks[c].first + 1),
                          app_backup_cases[v->backup].homebrew, NULL, &chunks, &error)
                    == LANTERN_OK;
        for (size_t c = 0; all && c < v->count; ++c)
        {
            uint64_t first = 0;
            uint64_t last  = 0;
            CHECK_STATUS(lantern_app_backup_chunk_range(v->size, v->chunks[c].index, &first, &last, &error),
                LANTERN_OK);
            CHECK(first == v->chunks[c].first && last == v->chunks[c].last);
            size_t written = 0;
            all            = lantern_app_backup_chunks_open(chunks, v->chunks[c].index, data + first,
                                 (size_t)(last - first + 1), opened, LANTERN_SAVE_CHUNK_SIZE, &written, &error)
                == LANTERN_OK;
            if (all && v->opens)
            {
                uint8_t digest[32];
                lantern_sha256(opened, written, digest);
                CHECK(equals_hex(digest, 32, v->chunks[c].sha256));
            }
        }
        if (all != v->opens)
            fprintf(stderr, "    %s\n", v->name);
        CHECK(all == v->opens);
        lantern_app_backup_chunks_free(chunks);
        free(data);
        lantern_string_free(sealed);
        lantern_save_key_free(key);
    }
    free(opened);
}

/* L-9.5-24: what opens the chunks, and its refusals */
static void chunks_are_opened_one_by_one(void)
{
    lantern_save_key* key  = NULL;
    lantern_string* sealed = sealed_case(2, &key);
    const uint8_t* data    = data_of(sealed);
    const size_t size      = lantern_string_view(sealed).size;
    const char* homebrew   = app_backup_cases[2].homebrew;
    lantern_error error    = LANTERN_INIT(lantern_error);
    uint64_t count         = 0;
    uint64_t first         = 0;
    uint64_t last          = 0;
    CHECK_STATUS(lantern_app_backup_chunk_count(size, &count, &error), LANTERN_OK);
    CHECK(count == 2);
    CHECK(lantern_app_backup_chunk_count(10, &count, &error) < 0);
    CHECK_STATUS(lantern_app_backup_chunk_count(size, NULL, &error), LANTERN_ERROR_USAGE);
    CHECK(lantern_app_backup_chunk_range(size, 2, &first, &last, &error) < 0);
    CHECK_STATUS(lantern_app_backup_chunk_range(size, 1, &first, &last, &error), LANTERN_OK);

    lantern_app_backup_chunks* chunks = NULL;
    CHECK_STATUS(lantern_app_backup_chunks_create(NULL, data, size, size, data + first,
                     (size_t)(last - first + 1), homebrew, NULL, &chunks, &error),
        LANTERN_ERROR_USAGE);
    CHECK(chunks == NULL);
    counting_allocator counter        = { 0 };
    const lantern_allocator allocator = counting_allocator_make(&counter);
    REQUIRE_CALL(lantern_app_backup_chunks_create(key, data, size, size, data + first,
                     (size_t)(last - first + 1), homebrew, &allocator, &chunks, &error),
        LANTERN_OK, &error);
    CHECK(lantern_app_backup_chunks_content_size(chunks) == LANTERN_SAVE_CHUNK_SIZE + 100);
    size_t tail = 0;
    CHECK(lantern_app_backup_chunks_last(chunks, &tail) != NULL && tail == 100);
    uint8_t* opened = malloc(LANTERN_SAVE_CHUNK_SIZE);
    REQUIRE(opened != NULL);
    size_t written = 7;
    CHECK(lantern_app_backup_chunks_open(
              chunks, 0, data + 88, LANTERN_SAVE_CHUNK_SIZE + 16, opened, 4, &written, &error)
        < 0);
    CHECK(written == 0);
    CHECK_STATUS(lantern_app_backup_chunks_open(chunks, 0, data + 88, LANTERN_SAVE_CHUNK_SIZE + 16, opened,
                     LANTERN_SAVE_CHUNK_SIZE, &written, &error),
        LANTERN_OK);
    CHECK(written == LANTERN_SAVE_CHUNK_SIZE && opened[251] == 0 && opened[252] == 1);
    /* One that does not open ends it: not even a good one opens after */
    CHECK_STATUS(lantern_app_backup_chunks_open(chunks, 0, data + first, (size_t)(last - first + 1), opened,
                     LANTERN_SAVE_CHUNK_SIZE, &written, &error),
        LANTERN_ERROR_INTEGRITY);
    CHECK_STATUS(lantern_app_backup_chunks_open(chunks, 0, data + 88, LANTERN_SAVE_CHUNK_SIZE + 16, opened,
                     LANTERN_SAVE_CHUNK_SIZE, &written, &error),
        LANTERN_ERROR_INTEGRITY);
    lantern_app_backup_chunks_free(chunks);
    lantern_app_backup_chunks_free(NULL);
    CHECK(counter.live == 0);
    free(opened);
    lantern_string_free(sealed);
    lantern_save_key_free(key);
}

/* A route that answers `first`-`last` of `data`, once */
static void a_range(fake_server* server, const uint8_t* data, size_t size, size_t first, size_t last,
    char* content_range, size_t capacity)
{
    snprintf(content_range, capacity, "bytes %zu-%zu/%zu", first, last, size);
    fake_route* route = fake_add(server, "GET", BACKUPS "/" SELF "/b_07*", 206, "");
    route->body       = (const char*)data + first;
    route->body_size  = last - first + 1;
    route->times      = 1;
    fake_header(route, "Content-Range", content_range);
}

/* L-9.5-24: one part restored, by ranges */
static void a_part_is_read_by_ranges(void)
{
    setup s;
    OPEN(s, 1, LIMITS);
    lantern_error error   = LANTERN_INIT(lantern_error);
    lantern_save_key* key = lea_key();
    const size_t length   = 2 * LANTERN_SAVE_CHUNK_SIZE + 100;
    char* text            = malloc(length + 1);
    REQUIRE(text != NULL);
    for (size_t i = 0; i < length; ++i)
        text[i] = (char)('a' + i % 26);
    text[length]           = '\0';
    lantern_string* sealed = seal(key, SELF, text);
    const uint8_t* data    = data_of(sealed);
    const size_t size      = lantern_string_view(sealed).size;
    char members[768];
    entry_of(members, sizeof(members), sealed, key, SELF, LANTERN_APP_BACKUP_SCHEME, "b_07");
    lantern_app_backup* entry = read_entry(members);

    const size_t one = LANTERN_SAVE_CHUNK_SIZE + 16;
    char ranges[3][64];
    a_range(&s.server, data, size, 0, 87, ranges[0], sizeof(ranges[0]));
    a_range(&s.server, data, size, 88 + 2 * one, size - 1, ranges[1], sizeof(ranges[1]));
    a_range(&s.server, data, size, 88, 88 + 2 * one - 1, ranges[2], sizeof(ranges[2]));

    lantern_app_backup_reader* reader = NULL;
    CHECK_STATUS(lantern_client_app_backup_reader(
                     s.client, "org.example.frostline-notes", entry, key, &reader, &error),
        LANTERN_ERROR_REFUSED);
    CHECK_STATUS(
        lantern_client_app_backup_reader(s.client, SELF, entry, NULL, &reader, &error), LANTERN_ERROR_USAGE);
    CHECK(reader == NULL && s.server.requests == 0);
    REQUIRE_CALL(
        lantern_client_app_backup_reader(s.client, SELF, entry, key, &reader, &error), LANTERN_OK, &error);
    CHECK(s.server.requests == 2);
    CHECK(lantern_app_backup_reader_size(reader) == length);

    /* Across the first two chunks: one request, and none the second time */
    uint8_t part[64];
    size_t read = 0;
    char value[64];
    for (int again = 0; again < 2; ++again)
    {
        REQUIRE_CALL(
            lantern_app_backup_reader_read(reader, LANTERN_SAVE_CHUNK_SIZE - 8, part, 16, &read, &error),
            LANTERN_OK, &error);
        CHECK(read == 16 && memcmp(part, text + LANTERN_SAVE_CHUNK_SIZE - 8, 16) == 0);
        CHECK(s.server.requests == 3);
    }
    CHECK(fake_last_header(&s.server, "Range", value, sizeof(value)) != NULL
        && strcmp(value, "bytes=88-131191") == 0);
    /* The last chunk is held already, and the end cuts what is read */
    REQUIRE_CALL(lantern_app_backup_reader_read(reader, length - 10, part, sizeof(part), &read, &error),
        LANTERN_OK, &error);
    CHECK(read == 10 && memcmp(part, text + length - 10, 10) == 0);
    REQUIRE_CALL(lantern_app_backup_reader_read(reader, length + 5, part, sizeof(part), &read, &error),
        LANTERN_OK, &error);
    CHECK(read == 0 && s.server.requests == 3);
    CHECK_STATUS(lantern_app_backup_reader_read(reader, 0, NULL, 4, &read, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_app_backup_reader_read(NULL, 0, part, 4, &read, &error), LANTERN_ERROR_USAGE);
    lantern_app_backup_reader_free(reader);
    lantern_app_backup_reader_free(NULL);

    lantern_app_backup_free(entry);
    lantern_string_free(sealed);
    free(text);
    lantern_save_key_free(key);
    setup_close(&s);
}

static lantern_status send_told(setup* s, const uint8_t* bytes, size_t size,
    const lantern_app_backup_told* told, lantern_app_backup** kept)
{
    plain_content plain           = { bytes, size, 0 };
    lantern_upload_source* source = source_of(&plain);
    lantern_error error           = LANTERN_INIT(lantern_error);
    const lantern_status status
        = lantern_client_send_app_backup_told(s->client, SELF, source, size, NULL, told, kept, &error);
    lantern_upload_source_free(source);
    return status;
}

/* L-9.5-26, L-9.5-28, L-9.5-31: said only where the server asks */
static void what_a_backup_holds_is_said_when_asked(void)
{
    static const char* const parts[]     = { "activity", "settings" };
    static const char* const wrong[]     = { "Activity" };
    static const char* const twice[]     = { "activity", "activity" };
    const lantern_app_backup_told told   = { sizeof(told), parts, 2, "1.5.0" };
    const lantern_app_backup_told half[] = { { sizeof(told), parts, 2, NULL },
        { sizeof(told), NULL, 0, "1.5.0" }, { sizeof(told), wrong, 1, "1.5.0" },
        { sizeof(told), twice, 2, "1.5.0" }, { sizeof(told), parts, 2, " 1.5.0" } };
    lantern_save_key* key                = lea_key();
    lantern_string* sealed               = seal(key, SELF, content);
    const uint8_t* bytes                 = data_of(sealed);
    const size_t size                    = lantern_string_view(sealed).size;
    char members[768];
    char answer[1024];
    entry_of(members, sizeof(members), sealed, key, SELF, LANTERN_APP_BACKUP_SCHEME, "b_07");
    snprintf(answer, sizeof(answer),
        "{\"schema\":1,%s,\"parts\":[\"activity\",\"settings\"],\"app_version\":\"1.5.0\"}", members);
    char value[128];

    static const struct
    {
        const char* limits;
        lantern_app_backup_parts asks;
    } levels[] = { { LIMITS, LANTERN_APP_BACKUP_PARTS_NONE },
        { LIMITS ",\"app_backup_parts\":\"later\"", LANTERN_APP_BACKUP_PARTS_NONE },
        { LIMITS ",\"app_backup_parts\":\"optional\"", LANTERN_APP_BACKUP_PARTS_OPTIONAL },
        { LIMITS ",\"app_backup_parts\":\"proposed\"", LANTERN_APP_BACKUP_PARTS_PROPOSED },
        { LIMITS ",\"app_backup_parts\":\"required\"", LANTERN_APP_BACKUP_PARTS_REQUIRED } };
    for (size_t i = 0; i < COUNT(levels); ++i)
    {
        setup s;
        OPEN(s, 1, levels[i].limits);
        CHECK(lantern_client_app_backup_parts(s.client) == levels[i].asks);
        fake_add(&s.server, "POST", BACKUPS "/" SELF "*", 201, answer);
        lantern_app_backup* kept = NULL;
        CHECK_STATUS(send_told(&s, bytes, size, &told, &kept), LANTERN_OK);
        const bool sent
            = fake_last_header(&s.server, "Lantern-App-Backup-Parts", value, sizeof(value)) != NULL;
        CHECK(sent == (levels[i].asks != LANTERN_APP_BACKUP_PARTS_NONE));
        CHECK(!sent || strcmp(value, "activity, settings") == 0);
        CHECK((fake_last_header(&s.server, "Lantern-App-Version", value, sizeof(value)) != NULL) == sent);
        if (kept != NULL)
        {
            CHECK(lantern_app_backup_get_parts_count(kept) == 2);
            CHECK(STR_EQ(lantern_app_backup_get_parts_at(kept, 1), "settings"));
            CHECK(STR_EQ(lantern_app_backup_get_app_version(kept), "1.5.0"));
        }
        lantern_app_backup_free(kept);
        kept             = NULL;
        const int before = s.server.requests;
        for (size_t h = 0; h < COUNT(half); ++h)
            CHECK_STATUS(send_told(&s, bytes, size, &half[h], &kept), LANTERN_ERROR_USAGE);
        CHECK(s.server.requests == before && kept == NULL);
        CHECK_STATUS(send_told(&s, bytes, size, NULL, &kept),
            levels[i].asks == LANTERN_APP_BACKUP_PARTS_REQUIRED ? LANTERN_ERROR_UNSUPPORTED : LANTERN_OK);
        CHECK(s.server.requests == before + (levels[i].asks == LANTERN_APP_BACKUP_PARTS_REQUIRED ? 0 : 1));
        lantern_app_backup_free(kept);
        setup_close(&s);
    }

    /* Asking more since: a 403, and the handshake is read again */
    setup s;
    OPEN(s, 1, LIMITS);
    fake_problem(&s.server, "POST", BACKUPS "/" SELF "*", 403,
        "{\"schema\":1,\"type\":\"about:blank\",\"title\":\"Forbidden\",\"status\":403,\"code\":"
        "\"forbidden\","
        "\"detail\":\"Say what it holds.\"}");
    char now[1024];
    snprintf(now, sizeof(now), "%s", s.handshake);
    char* limits = strstr(now, "\"page_size\":500");
    REQUIRE(limits != NULL);
    snprintf(limits, sizeof(now) - (size_t)(limits - now), "\"page_size\":500%s}}",
        LIMITS ",\"app_backup_parts\":\"required\"");
    s.server.routes[0].body  = now;
    lantern_app_backup* kept = NULL;
    CHECK(send_told(&s, bytes, size, NULL, &kept) < 0);
    CHECK(kept == NULL && s.server.requests == 2);
    CHECK(lantern_client_app_backup_parts(s.client) == LANTERN_APP_BACKUP_PARTS_REQUIRED);
    CHECK(lantern_client_app_backup_parts(NULL) == LANTERN_APP_BACKUP_PARTS_NONE);
    setup_close(&s);
    lantern_string_free(sealed);
    lantern_save_key_free(key);
}

const test_case app_backups_tests[] = {
    { "app backups: each one of the vectors, and back (app-backups.json)", each_backup_of_the_vectors },
    { "app backups: every one the vectors refuse", every_refused_one_of_the_vectors },
    { "app backups: a homebrew's id is needed", a_homebrew_is_needed },
    { "app backups: one sent, sealed as it is read", one_sent_sealed_as_it_is_read },
    { "app backups: nothing leaves when it should not", nothing_leaves_when_it_should_not },
    { "app backups: listed and erased", listed_and_erased },
    { "app backups: one opened, whole or not at all", one_opened_whole_or_not_at_all },
    { "app backups: partial reads of the vectors (app-backups.json)", the_partial_reads_of_the_vectors },
    { "app backups: chunks opened one by one", chunks_are_opened_one_by_one },
    { "app backups: a part is read by ranges", a_part_is_read_by_ranges },
    { "app backups: what one holds is said when asked", what_a_backup_holds_is_said_when_asked },
};
const size_t app_backups_test_count = COUNT(app_backups_tests);
