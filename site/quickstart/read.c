#include <stdio.h>

#include <lantern/lantern.h>

int main(void)
{
    lantern_error error = LANTERN_INIT(lantern_error);
    lantern_curl_options options = LANTERN_INIT(lantern_curl_options);
    lantern_transport* transport = NULL;
    lantern_static_files* files = NULL;
    lantern_static_library* library = NULL;

    if (lantern_curl_global_init(&error) != LANTERN_OK
        || lantern_transport_create_curl(&options, NULL, &transport, &error) != LANTERN_OK
        || lantern_static_files_create_http(transport, "https://lantern.boreale.dev/demo/", "Hello/1.0", NULL, &files, &error) != LANTERN_OK
        || lantern_static_library_open(files, NULL, NULL, &library, &error) != LANTERN_OK)
    {
        fprintf(stderr, "%s\n", error.detail);
        return 1;
    }
    puts(lantern_handshake_get_name(lantern_static_library_handshake(library)).data);

    char cursor[512] = "";
    do
    {
        lantern_apps_page* page = NULL;
        if (lantern_static_library_apps(library, "switch", cursor, &page, &error) != LANTERN_OK)
            return 1;
        for (size_t i = 0; i < lantern_apps_page_get_items_count(page); ++i)
        {
            const lantern_app* app = lantern_apps_page_get_items_at(page, i);
            printf("%s %s\n", lantern_app_get_type(app).data, lantern_app_get_name(app).data);
        }
        snprintf(cursor, sizeof(cursor), "%s", lantern_apps_page_get_next(page).data);
        lantern_apps_page_free(page);
    } while (cursor[0] != '\0');

    lantern_static_library_free(library);
    lantern_static_files_free(files);
    lantern_transport_free(transport);
    return 0;
}
