/* The C API's unit tests: no network, the specification's files only. */
#include "tests.h"

int main(int argc, char** argv)
{
    const test_case* const lists[]
        = { basics_tests, documents_tests, client_tests, crypto_tests, homebrew_tests, discovery_tests,
              v05_tests, v07_tests, v09_tests, peer_trust_tests, system_tests, server_tests, accounts_tests,
              catalog_tests, homebrew_server_tests, cheats_server_tests, requests_server_tests,
              saves_server_tests, deltas_server_tests, events_server_tests, maintenance_server_tests,
              line_server_tests, sync_server_tests, static_export_tests, account_messages_tests,
              consoles_icon_tests, app_backups_tests, app_backups_server_tests, rich_messages_tests,
              telemetry_tests, telemetry_server_tests, durable_server_tests, offline_server_tests,
              offline_tests, sources_tests, transfers_tests, peer_links_tests, save_lineage_tests };
    const size_t counts[] = { basics_test_count, documents_test_count, client_test_count, crypto_test_count,
        homebrew_test_count, discovery_test_count, v05_test_count, v07_test_count, v09_test_count,
        peer_trust_test_count, system_test_count, server_test_count, accounts_test_count, catalog_test_count,
        homebrew_server_test_count, cheats_server_test_count, requests_server_test_count,
        saves_server_test_count, deltas_server_test_count, events_server_test_count,
        maintenance_server_test_count, line_server_test_count, sync_server_test_count,
        static_export_test_count, account_messages_test_count, consoles_icon_test_count,
        app_backups_test_count, app_backups_server_test_count, rich_messages_test_count, telemetry_test_count,
        telemetry_server_test_count, durable_server_test_count, offline_server_test_count, offline_test_count,
        sources_test_count, transfers_test_count, peer_links_test_count, save_lineage_test_count };
    return test_main(argc, argv, lists, counts, sizeof(lists) / sizeof(lists[0]));
}
