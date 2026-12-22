/* Downloads a server's first app from another console of the network (SPEC.md
 * § 19), over libcurl: the grant asked of the server, the peer's connection
 * trusted by its pin or by the user (§ 19.6), and the app's `min_system` said
 * before anything is read (§ 6.1).
 *   download_from_peer https://shelf.example.org SYSTEM http|https HOST PORT [UID [SPKI_HEX]]
 * HOST, PORT, UID and SPKI_HEX are what discovery gives (lantern_discovered_peer);
 * SYSTEM is the device's version, "18.1.0". */
#include <lantern/lantern.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The pins, one file a peer: "tls <fingerprint>" or "plain" */
static FILE* pin_file(lantern_str uid, const char* mode)
{
    char path[64];
    snprintf(path, sizeof(path), "%s.pin", uid.data); /* the library only gives a UUID */
    return fopen(path, mode);
}

static lantern_status load_pin(void* user, lantern_str uid, lantern_peer_pin* out, bool* found)
{
    (void)user;
    FILE* file = pin_file(uid, "r");
    *found     = file != NULL;
    if (file == NULL)
        return LANTERN_OK;
    char line[80] = "";
    char* read    = fgets(line, sizeof(line), file);
    fclose(file);
    if (read == NULL)
        return LANTERN_ERROR_STORAGE;
    line[strcspn(line, "\n")] = '\0';
    out->mode                 = LANTERN_PEER_PIN_PLAIN;
    if (strcmp(line, "plain") == 0)
        return LANTERN_OK;
    out->mode = LANTERN_PEER_PIN_TLS;
    /* A pin that cannot be read is an error, never "no pin" */
    return strncmp(line, "tls ", 4) == 0 && lantern_digest_from_hex(line + 4, out->spki)
        ? LANTERN_OK
        : LANTERN_ERROR_STORAGE;
}

static lantern_status store_pin(void* user, lantern_str uid, const lantern_peer_pin* pin)
{
    (void)user;
    char hex[65] = "";
    if (pin->mode == LANTERN_PEER_PIN_TLS)
        lantern_digest_to_hex(pin->spki, hex);
    FILE* file = pin_file(uid, "w");
    if (file == NULL)
        return LANTERN_ERROR_STORAGE;
    const bool written = pin->mode == LANTERN_PEER_PIN_TLS ? fprintf(file, "tls %s\n", hex) > 0
                                                           : fputs("plain\n", file) >= 0;
    return fclose(file) == 0 && written ? LANTERN_OK : LANTERN_ERROR_STORAGE;
}

/* The app's screen: what is wrong, the key to compare, and the choices given */
static lantern_peer_choice ask_user(void* user, const lantern_peer_prompt* prompt)
{
    (void)user;
    printf("%s\n", prompt->words.data);
    if (prompt->has_presented)
    {
        char fingerprint[20];
        lantern_short_form(prompt->presented, fingerprint);
        printf("Its fingerprint: %s\n", fingerprint);
    }
    bool can_pin = false;
    for (size_t i = 0; i < prompt->choice_count; ++i)
        can_pin = can_pin || prompt->choices[i] == LANTERN_PEER_PIN;
    printf("Trust it [o]nce%s, or refuse (default)? ", can_pin ? ", [a]lways" : "");
    fflush(stdout);
    char answer[8] = "";
    if (fgets(answer, sizeof(answer), stdin) == NULL)
        return LANTERN_PEER_REFUSE;
    return answer[0] == 'o' ? LANTERN_PEER_TRUST_ONCE
        : answer[0] == 'a'  ? LANTERN_PEER_PIN
                            : LANTERN_PEER_REFUSE;
}

/* The app wants a newer system: said, and the user decides */
static bool too_old(void* user, const lantern_system_check* check)
{
    (void)user;
    printf("This app needs %s. Download it anyway [y/N]? ", check->says.data);
    fflush(stdout);
    char answer[8] = "";
    return fgets(answer, sizeof(answer), stdin) != NULL && answer[0] == 'y';
}

static lantern_status write_file(void* user, const uint8_t* bytes, size_t size)
{
    return fwrite(bytes, 1, size, (FILE*)user) == size ? LANTERN_OK : LANTERN_ERROR_STORAGE;
}

static lantern_status restart_file(void* user)
{
    return fseek((FILE*)user, 0, SEEK_SET) == 0 ? LANTERN_OK : LANTERN_ERROR_STORAGE;
}

int main(int argc, char** argv)
{
    if (argc < 6 || argc > 8)
    {
        fprintf(stderr, "usage: %s ORIGIN SYSTEM http|https HOST PORT [UID [SPKI_HEX]]\n", argv[0]);
        return EXIT_FAILURE;
    }
    lantern_error error             = LANTERN_INIT(lantern_error);
    lantern_transport* transport    = NULL;
    lantern_system_decider* decider = NULL;
    lantern_peer_trust* trust       = NULL;
    lantern_client* client          = NULL;
    lantern_handshake* server       = NULL;
    lantern_apps_page* page         = NULL;
    lantern_grant* grant            = NULL;
    lantern_download_sink* sink     = NULL;
    lantern_download_state* state   = NULL;
    FILE* file                      = NULL;
    int status                      = EXIT_FAILURE;

    /* What another console says it is: its uid, never its name nor its address */
    lantern_peer_endpoint peer = LANTERN_INIT(lantern_peer_endpoint);
    peer.tls                   = strcmp(argv[3], "https") == 0;
    peer.host                  = argv[4];
    peer.port                  = (uint16_t)strtoul(argv[5], NULL, 10);
    peer.base                  = "/lantern";

    lantern_peer_identity identity = LANTERN_INIT(lantern_peer_identity);
    identity.uid                   = argc > 6 ? argv[6] : NULL;
    identity.has_spki              = argc > 7 && lantern_digest_from_hex(argv[7], identity.spki);

    lantern_curl_options options       = LANTERN_INIT(lantern_curl_options);
    lantern_system_callbacks on_system = LANTERN_INIT(lantern_system_callbacks);
    on_system.proceed                  = too_old;

    lantern_peer_trust_callbacks on_peer = LANTERN_INIT(lantern_peer_trust_callbacks);
    on_peer.load                         = load_pin;
    on_peer.store                        = store_pin;
    on_peer.choose                       = ask_user; /* NULL in the background: refused */
    if (lantern_curl_global_init(&error) != LANTERN_OK
        || lantern_transport_create_curl(&options, NULL, &transport, &error) != LANTERN_OK
        || lantern_system_decider_create(&on_system, NULL, &decider, &error) != LANTERN_OK
        || lantern_peer_trust_create(&on_peer, NULL, &trust, &error) != LANTERN_OK)
        goto done;

    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = argv[1];
    config.user_agent            = "DownloadFromPeer/1.0";
    config.platform              = "switch";
    config.transport             = transport;
    config.system                = argv[2];
    config.system_decide         = decider;
    if (lantern_client_create(&config, &client, &error) != LANTERN_OK
        || lantern_client_handshake(client, &server, &error) != LANTERN_OK
        || lantern_client_apps(client, NULL, &page, &error) != LANTERN_OK)
        goto done;
    const lantern_app* app = lantern_apps_page_get_items_at(page, 0);
    if (app == NULL)
        goto done;

    lantern_download_target target = LANTERN_INIT(lantern_download_target);
    target.url                     = lantern_app_get_file(app).data;
    target.min_system              = lantern_app_get_min_system(app);
    lantern_app_get_size(app, &target.size);
    lantern_app_get_sha256(app, target.sha256);
    if (lantern_client_grant(client, target.sha256, &grant, &error) != LANTERN_OK)
        goto done;

    file                                 = fopen("from-peer.part", "wb");
    lantern_download_callbacks callbacks = LANTERN_INIT(lantern_download_callbacks);
    callbacks.user                       = file;
    callbacks.write                      = write_file;
    callbacks.restart                    = restart_file;
    if (file == NULL || lantern_download_sink_create(&callbacks, NULL, &sink, &error) != LANTERN_OK
        || lantern_download_state_create(NULL, &state, &error) != LANTERN_OK
        || lantern_client_download_from_peer_with_trust(
               client, &peer, &identity, grant, &target, state, sink, trust, &error)
            != LANTERN_OK)
        goto done;
    printf("%s: %llu bytes, checked\n", lantern_app_get_name(app).data, (unsigned long long)target.size);
    status = EXIT_SUCCESS;

done:
    if (status != EXIT_SUCCESS && error.status != LANTERN_OK)
        fprintf(stderr, "lantern: %s (%s)\n", error.detail, lantern_status_name(error.status));
    if (file != NULL)
        fclose(file);
    lantern_download_state_free(state);
    lantern_download_sink_free(sink);
    lantern_grant_free(grant);
    lantern_apps_page_free(page);
    lantern_handshake_free(server);
    lantern_client_free(client);
    lantern_peer_trust_free(trust);
    lantern_system_decider_free(decider);
    lantern_transport_free(transport);
    return status;
}
