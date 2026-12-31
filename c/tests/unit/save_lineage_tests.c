/* Saves between consoles (§ 9.6) through the C API: spec/vectors' save-lineage, the client's headers and
 * fields, and the helpers' arguments. Every name is made up. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"
#include "vectors.h"

#define ORIGIN "https://shelf.example.org"
#define SAVES "/api/lantern/v1/saves*"
#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

typedef struct console
{
    fake_server server;
    char* handshake;
    lantern_transport* transport;
    lantern_random* random;
    lantern_client* client;
    lantern_handshake* shake;
    lantern_save_key* key;
} console;

static bool console_open(console* c)
{
    memset(c, 0, sizeof(*c));
    fake_init(&c->server, ORIGIN);
    c->handshake = spec_file("examples/v1/handshake.json", NULL);
    if (c->handshake == NULL)
        return false;
    fake_add(&c->server, "GET", "/.well-known/lantern", 200, c->handshake);
    c->transport = fake_transport(&c->server, NULL);
    uint8_t key[32];
    if (c->transport == NULL || lantern_random_create_system(NULL, &c->random, NULL) != LANTERN_OK
        || !hex_to_bytes(lineage_key, key, sizeof(key))
        || lantern_save_key_from_bytes(key, NULL, &c->key, NULL) != LANTERN_OK)
        return false;
    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = ORIGIN;
    config.user_agent            = "LanternCTests/0.5";
    config.platform              = "switch";
    config.transport             = c->transport;
    config.random                = c->random;
    return lantern_client_create(&config, &c->client, NULL) == LANTERN_OK
        && lantern_client_handshake(c->client, &c->shake, NULL) == LANTERN_OK;
}

static void console_close(console* c)
{
    lantern_handshake_free(c->shake);
    lantern_client_free(c->client);
    lantern_save_key_free(c->key);
    lantern_transport_free(c->transport);
    lantern_random_free(c->random);
    free(c->handshake);
}

/* The listing the server gives now. */
static lantern_saves* list(console* c, const char* listing)
{
    c->server.route_count = 1; /* the discovery alone */
    fake_add(&c->server, "GET", SAVES, 200, listing);
    lantern_saves* saves = NULL;
    CHECK_STATUS(lantern_client_saves(c->client, NULL, NULL, &saves, NULL), LANTERN_OK);
    return saves;
}

static void contents(void)
{
    for (size_t i = 0; i < COUNT(save_contents_cases); ++i)
    {
        const save_contents_case* v = &save_contents_cases[i];
        lantern_save_file files[4];
        for (size_t at = 0; at < v->count; ++at)
        {
            uint8_t bytes[256];
            const size_t size = strlen(v->files[at].bytes) / 2;
            REQUIRE(size <= sizeof(bytes) && hex_to_bytes(v->files[at].bytes, bytes, size));
            files[at].path = v->files[at].path;
            files[at].size = size;
            lantern_sha256(bytes, size, files[at].sha256);
        }
        uint8_t got[32];
        uint8_t expected[32];
        REQUIRE_STATUS(lantern_save_content_sha256(files, v->count, got, NULL), LANTERN_OK);
        REQUIRE(hex_to_bytes(v->content_sha256, expected, 32));
        CHECK(memcmp(got, expected, 32) == 0);
    }
}

static void blocks(void)
{
    console c;
    if (!console_open(&c))
    {
        console_close(&c);
        REQUIRE(false);
    }
    lantern_saves* saves      = list(&c, sealed_listing);
    const lantern_save* entry = lantern_saves_get_saves_at(saves, 0);
    lantern_save_block* block = NULL;
    CHECK_STATUS(lantern_read_save_block(c.key, entry, NULL, &block, NULL), LANTERN_OK);
    const lantern_save_block_info* info = lantern_save_block_get(block);
    CHECK(info != NULL && strcmp(info->person, sealed_person) == 0 && strcmp(info->name, sealed_name) == 0);
    CHECK(info != NULL && info->has_parents && info->parent_count == 1 && info->has_content_sha256);
    if (info != NULL)
    {
        /* Sealed again from what was read: the same bytes */
        uint8_t file_key[32];
        uint8_t nonce[24];
        char out[LANTERN_SAVE_SEALED_MAX + 1];
        CHECK(hex_to_bytes(sealed_file_key, file_key, 32) && hex_to_bytes(sealed_wrap_nonce, nonce, 24));
        CHECK_STATUS(lantern_seal_save_block_with(
                         c.key, file_key, nonce, "switch", "0100ABCD00010000", info, out, NULL),
            LANTERN_OK);
        CHECK(strcmp(out, sealed_text) == 0);
        CHECK_STATUS(lantern_seal_save_block(c.key, c.random, "switch", "0100ABCD00010000", info, out, NULL),
            LANTERN_OK);
        CHECK(strcmp(out, sealed_text) != 0);
        lantern_save_block_info large = *info;
        char name[1100];
        memset(name, 'x', sizeof(name) - 1);
        name[sizeof(name) - 1] = '\0';
        large.name             = name;
        CHECK_STATUS(
            lantern_seal_save_block(c.key, c.random, "switch", "0100ABCD00010000", &large, out, NULL),
            LANTERN_ERROR_LIMIT);
    }
    lantern_save_block_free(block);
    lantern_saves_free(saves);
    for (size_t i = 0; i < COUNT(refused_blocks); ++i)
    {
        saves = list(&c, refused_blocks[i].listing);
        block = NULL;
        CHECK_STATUS(lantern_read_save_block(c.key, lantern_saves_get_saves_at(saves, 0), NULL, &block, NULL),
            LANTERN_ABSENT);
        CHECK(block == NULL);
        lantern_saves_free(saves);
    }
    char person[33];
    CHECK_STATUS(lantern_new_person_id(c.random, person, NULL), LANTERN_OK);
    CHECK(strlen(person) == 32 && strspn(person, "0123456789abcdef") == 32);
    console_close(&c);
}

/* The copy a backup is (L-9.6-11 to L-9.6-13) */
static void copies(void)
{
    console c;
    if (!console_open(&c))
    {
        console_close(&c);
        REQUIRE(false);
    }
    uint8_t file_key[32];
    uint8_t nonce[24];
    CHECK(hex_to_bytes(sealed_file_key, file_key, 32) && hex_to_bytes(sealed_wrap_nonce, nonce, 24));
    for (size_t i = 0; i < COUNT(copy_blocks); ++i)
    {
        const copy_block* v       = &copy_blocks[i];
        lantern_saves* saves      = list(&c, v->listing);
        lantern_save_block* block = NULL;
        CHECK_STATUS(lantern_read_save_block(c.key, lantern_saves_get_saves_at(saves, 0), NULL, &block, NULL),
            LANTERN_OK);
        const lantern_save_block_info* info = lantern_save_block_get(block);
        if (info != NULL)
        {
            CHECK(strcmp(info->copy, v->copy == NULL ? "" : v->copy) == 0);
            CHECK(info->has_copy_parents == (v->copy_parents != NULL));
            char joined[512] = "";
            for (size_t at = 0; at < info->copy_parent_count; ++at)
            {
                const size_t used = strlen(joined);
                snprintf(
                    joined + used, sizeof(joined) - used, "%s%s", at == 0 ? "" : ",", info->copy_parents[at]);
            }
            CHECK(strcmp(joined, v->copy_parents == NULL ? "" : v->copy_parents) == 0);
            if (v->copy != NULL && info->copy_parent_count != 0)
            {
                char out[LANTERN_SAVE_SEALED_MAX + 1];
                CHECK_STATUS(lantern_seal_save_block_with(
                                 c.key, file_key, nonce, "switch", "0100ABCD00010000", info, out, NULL),
                    LANTERN_OK);
                CHECK(strcmp(out, v->sealed) == 0);
                lantern_save_block_info bad = *info;
                bad.copy                    = "no";
                CHECK_STATUS(
                    lantern_seal_save_block(c.key, c.random, "switch", "0100ABCD00010000", &bad, out, NULL),
                    LANTERN_ERROR_USAGE);
                bad.copy         = NULL;
                bad.copy_parents = NULL;
                CHECK_STATUS(
                    lantern_seal_save_block(c.key, c.random, "switch", "0100ABCD00010000", &bad, out, NULL),
                    LANTERN_ERROR_USAGE);
            }
        }
        lantern_save_block_free(block);
        lantern_saves_free(saves);
    }
    console_close(&c);
}

static void conclusions(void)
{
    console c;
    if (!console_open(&c))
    {
        console_close(&c);
        REQUIRE(false);
    }
    for (size_t i = 0; i < COUNT(conclude_cases); ++i)
    {
        const conclude_case* v = &conclude_cases[i];
        lantern_saves* saves   = list(&c, v->listing);
        const lantern_save* entries[16];
        const size_t count = lantern_saves_get_saves_count(saves);
        REQUIRE(count <= COUNT(entries));
        for (size_t at = 0; at < count; ++at)
            entries[at] = lantern_saves_get_saves_at(saves, at);
        lantern_save_state state = -1;
        lantern_str ids[16];
        size_t id_count = 0;
        CHECK_STATUS(
            lantern_conclude_saves(entries, count, v->base, &state, ids, COUNT(ids), &id_count, NULL),
            LANTERN_OK);
        CHECK(state
            == (strcmp(v->concludes, "same") == 0        ? LANTERN_SAVE_SAME
                    : strcmp(v->concludes, "newer") == 0 ? LANTERN_SAVE_NEWER
                                                         : LANTERN_SAVE_ASK));
        char joined[512] = "";
        for (size_t at = 0; at < id_count; ++at)
        {
            const size_t used = strlen(joined);
            snprintf(joined + used, sizeof(joined) - used, "%s%.*s", at == 0 ? "" : ",", (int)ids[at].size,
                ids[at].data);
        }
        CHECK(strcmp(joined, v->of) == 0);
        lantern_saves_free(saves);
    }
    console_close(&c);
}

/* L-9.6-1 */
static void the_client_sends_both(void)
{
    console c;
    if (!console_open(&c))
    {
        console_close(&c);
        REQUIRE(false);
    }
    const uint8_t archive[] = "PK fictional archive";
    char value[2048];
    lantern_save* save     = NULL;
    lantern_save_info info = LANTERN_INIT(lantern_save_info);
    fake_add(&c.server, "POST", SAVES, 201, "{\"schema\":2}");
#define SEND() lantern_client_upload_save(c.client, "0100ABCD00010000", archive, 20, &info, &save, NULL)
    (void)SEND();
    CHECK(fake_last_header(&c.server, "Lantern-Save-Parents", value, sizeof(value)) == NULL);
    info.has_parents = true;
    (void)SEND();
    CHECK(fake_last_header(&c.server, "Lantern-Save-Parents", value, sizeof(value)) != NULL
        && strcmp(value, "none") == 0);
    const char* const parents[] = { "s_03", "s_02" };
    info.parents                = parents;
    info.parent_count           = 2;
    info.encryption_key_id      = "15d65cfba86a1bce";
    info.sealed                 = sealed_text;
    (void)SEND();
    CHECK(fake_last_header(&c.server, "Lantern-Save-Parents", value, sizeof(value)) != NULL
        && strcmp(value, "s_03,s_02") == 0);
    CHECK(fake_last_header(&c.server, "Lantern-Save-Sealed", value, sizeof(value)) != NULL
        && strcmp(value, sealed_text) == 0);
#undef SEND

    fake_add(&c.server, "POST", SAVES, 201, "{\"schema\":2}");
    lantern_upload_request request  = LANTERN_INIT(lantern_upload_request);
    request.size                    = 20;
    request.has_parents             = true;
    request.parents                 = parents;
    request.parent_count            = 2;
    lantern_upload_session* session = NULL;
    (void)lantern_client_open_upload(c.client, "0100ABCD00010000", &request, NULL, &session, NULL);
    CHECK(strstr(c.server.last_body, "\"parents\":[\"s_03\",\"s_02\"]") != NULL);
    lantern_upload_session_free(session);
    lantern_save_free(save);
    console_close(&c);
}

const test_case save_lineage_tests[] = {
    { "save lineage: the vectors' content digests", contents },
    { "save lineage: the vectors' sealed blocks", blocks },
    { "save lineage: the vectors' copies", copies },
    { "save lineage: the vectors' conclusions", conclusions },
    { "save lineage: the client sends parents and sealed", the_client_sends_both },
};
const size_t save_lineage_test_count = sizeof(save_lineage_tests) / sizeof(save_lineage_tests[0]);
