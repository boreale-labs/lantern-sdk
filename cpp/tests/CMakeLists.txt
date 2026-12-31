# The tests (doctest, third_party/doctest): unit tests with no network, and
# integration tests against the specification's reference server.
set(LANTERN_SPEC_DIR "${PROJECT_SOURCE_DIR}/../spec" CACHE PATH "The specification (the submodule spec/)")
# The repository's malicious test server, shared between languages: the
# integration tests run each of its scenarios when it is there (a sparse
# checkout of cpp/ alone has none)
set(LANTERN_HOSTILE_SERVER "${PROJECT_SOURCE_DIR}/../python/tools/hostile_server.py" CACHE FILEPATH
    "python/tools/hostile_server.py, or empty for none")
if (LANTERN_HOSTILE_SERVER AND EXISTS "${LANTERN_HOSTILE_SERVER}")
    set(LANTERN_HOSTILE_ARGS --hostile-server ${LANTERN_HOSTILE_SERVER})
else ()
    set(LANTERN_HOSTILE_ARGS)
endif ()

add_library(lantern_doctest INTERFACE)
target_include_directories(lantern_doctest SYSTEM INTERFACE ${PROJECT_SOURCE_DIR}/third_party/doctest)
# The real <ostream> rather than doctest's own declarations, which Microsoft's
# standard library does not accept when a std::string_view is printed. On
# Windows only: elsewhere it pulls in <ciso646>, which libstdc++ 15 warns
# about in C++20.
target_compile_definitions(lantern_doctest INTERFACE $<$<BOOL:${WIN32}>:DOCTEST_CONFIG_USE_STD_HEADERS>)
# doctest names its test cases with __COUNTER__, which recent clang reports as
# a C2y extension; an older clang does not know the warning, hence the first
# flag. Under clang it also includes <ciso646>, whose #warning libstdc++ 15
# raises in C++20.
target_compile_options(lantern_doctest INTERFACE
    $<$<CXX_COMPILER_ID:Clang,AppleClang>:-Wno-unknown-warning-option;-Wno-c2y-extensions;-Wno-\#warnings>)
if (LANTERN_NO_EXCEPTIONS)
    # REQUIRE ends the run instead of throwing
    target_compile_definitions(lantern_doctest INTERFACE DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS)
endif ()

if (LANTERN_BUILD_TESTS)
    add_executable(lantern_unit_tests
        unit/main.cpp
        unit/account_messages_tests.cpp
        unit/announce_tests.cpp
        unit/app_backups_tests.cpp
        unit/consoles_icon_tests.cpp
        unit/caseless_tests.cpp
        unit/client_tests.cpp
        unit/coding_tests.cpp
        unit/compression_cache_tests.cpp
        unit/crypto_tests.cpp
        unit/deflate_tests.cpp
        unit/dnssd_tests.cpp
        unit/document_tests.cpp
        unit/encrypted_save_tests.cpp
        unit/homebrew_tests.cpp
        unit/inflate_tests.cpp
        unit/json_tests.cpp
        unit/mirrors_tests.cpp
        unit/nearby_tests.cpp
        unit/offline_tests.cpp
        unit/paths_tests.cpp
        unit/peer_links_tests.cpp
        unit/peer_trust_tests.cpp
        unit/plain_http_tests.cpp
        unit/persist_tests.cpp
        unit/pickups_tests.cpp
        unit/groups_tests.cpp
        unit/companions_tests.cpp
        unit/profiles_tests.cpp
        unit/requires_tests.cpp
        unit/rich_messages_tests.cpp
        unit/system_tests.cpp
        unit/server_app_backups_tests.cpp
        unit/asks_tests.cpp
        unit/telemetry_tests.cpp
        unit/transfers_tests.cpp
        unit/line_tests.cpp
        unit/maintenance_tests.cpp
        unit/server_asks_tests.cpp
        unit/server_auth_tests.cpp
        unit/server_catalog_tests.cpp
        unit/server_deltas_tests.cpp
        unit/server_events_tests.cpp
        unit/server_homebrew_tests.cpp
        unit/server_line_tests.cpp
        unit/server_maintenance_tests.cpp
        unit/server_message_parts_tests.cpp
        unit/server_message_targets_tests.cpp
        unit/server_offline_tests.cpp
        unit/server_pace_tests.cpp
        unit/server_rankings_tests.cpp
        unit/server_requests_tests.cpp
        unit/server_saves_tests.cpp
        unit/server_sync_tests.cpp
        unit/server_telemetry_tests.cpp
        unit/server_tests.cpp
        unit/server_underway_tests.cpp
        unit/signing_tests.cpp
        unit/sources_tests.cpp
        unit/suspension_tests.cpp
        unit/url_tests.cpp
        unit/static_export_tests.cpp
        unit/v04_client_tests.cpp
        unit/save_lineage_tests.cpp
        unit/v05_client_tests.cpp
        unit/v05_vectors_tests.cpp
        unit/v07_tests.cpp
        unit/v09_tests.cpp
        unit/v11_tests.cpp)
    find_package(Threads REQUIRED)
    target_link_libraries(lantern_unit_tests PRIVATE Lantern::lantern lantern_doctest Threads::Threads)
    target_compile_definitions(lantern_unit_tests PRIVATE LANTERN_SPEC_DIR="${LANTERN_SPEC_DIR}"
        $<$<BOOL:${WIN32}>:_CRT_SECURE_NO_WARNINGS>)
    # The decoders that check what the server's zstd and br write (LanternCompression.cmake)
    if (LANTERN_HAS_ZSTD)
        target_include_directories(lantern_unit_tests PRIVATE ${LANTERN_ZSTD_INCLUDE_DIR})
        target_link_libraries(lantern_unit_tests PRIVATE ${LANTERN_ZSTD_LIBRARY})
        target_compile_definitions(lantern_unit_tests PRIVATE LANTERN_HAS_ZSTD)
    endif ()
    if (LANTERN_HAS_BROTLI)
        find_library(LANTERN_BROTLI_DEC_LIBRARY brotlidec REQUIRED)
        target_include_directories(lantern_unit_tests PRIVATE ${LANTERN_BROTLI_INCLUDE_DIR})
        target_link_libraries(lantern_unit_tests PRIVATE ${LANTERN_BROTLI_DEC_LIBRARY}
            ${LANTERN_BROTLI_COMMON_LIBRARY})
        target_compile_definitions(lantern_unit_tests PRIVATE LANTERN_HAS_BROTLI)
    endif ()
    lantern_warnings(lantern_unit_tests)
    if (LANTERN_NO_EXCEPTIONS)
        lantern_no_exceptions(lantern_unit_tests)
    endif ()
    # One ctest test per group of source files, run side by side (ctest
    # --parallel): the sanitizers' unit run is one process of ten minutes, the
    # longest test of a job. A group is doctest's --source-file filter (its
    # files, comma-separated); the last one takes every file the others do not
    # name, so no case is left out.
    set(LANTERN_UNIT_GROUPS
        "persist=persist_tests"
        "crypto=crypto_tests,signing_tests,encrypted_save_tests"
        "codecs=deflate_tests,inflate_tests,compression_cache_tests,coding_tests"
        "server=server_app_backups_tests,server_asks_tests,server_auth_tests,server_catalog_tests,server_deltas_tests,server_events_tests,server_homebrew_tests,server_line_tests,server_maintenance_tests,mirrors_tests,server_message_parts_tests,server_message_targets_tests,server_offline_tests,server_pace_tests,server_rankings_tests,server_requests_tests,server_saves_tests,server_sync_tests,server_telemetry_tests,server_tests,server_underway_tests,static_export_tests"
        "client=client_tests,app_backups_tests,v04_client_tests,v05_client_tests,v05_vectors_tests,peer_links_tests,peer_trust_tests,plain_http_tests,pickups_tests,companions_tests,asks_tests,telemetry_tests,transfers_tests,maintenance_tests,line_tests,v07_tests,v09_tests,v11_tests")
    set(LANTERN_UNIT_NAMED "")
    foreach (entry IN LISTS LANTERN_UNIT_GROUPS)
        string(REGEX MATCH "^([a-z]+)=(.*)$" unused "${entry}")
        set(group "${CMAKE_MATCH_1}")
        string(REPLACE "," ".cpp,*" filter "*${CMAKE_MATCH_2}.cpp")
        add_test(NAME unit_${group} COMMAND lantern_unit_tests --source-file=${filter})
        list(APPEND LANTERN_UNIT_NAMED "${filter}")
    endforeach ()
    string(REPLACE ";" "," LANTERN_UNIT_EXCLUDE "${LANTERN_UNIT_NAMED}")
    add_test(NAME unit_rest COMMAND lantern_unit_tests --source-file-exclude=${LANTERN_UNIT_EXCLUDE})

    # The server core behind the POSIX listener, read by this library's
    # own client on loopback; and the conformance suite against the demo
    # server (python3 spec/conformance/run.py)
    if (TARGET lantern_posix_server)
        add_executable(lantern_server_tests integration/main.cpp integration/server_tests.cpp integration/blobs_tests.cpp
            integration/announce_tests.cpp integration/http1_tests.cpp)
        target_include_directories(lantern_server_tests PRIVATE ${PROJECT_SOURCE_DIR}/examples)
        target_link_libraries(lantern_server_tests PRIVATE Lantern::lantern Lantern::posix_http Lantern::posix_server
            lantern_doctest Threads::Threads)
        lantern_warnings(lantern_server_tests)
        if (LANTERN_NO_EXCEPTIONS)
            lantern_no_exceptions(lantern_server_tests)
        endif ()
        add_test(NAME server COMMAND lantern_server_tests)
        set_tests_properties(server PROPERTIES TIMEOUT 120)
    endif ()

    # Against the reference server (spec/server), on loopback: Python 3 and
    # the POSIX adapter
    find_package(Python3 COMPONENTS Interpreter)
    if (Python3_FOUND AND TARGET lantern_posix_http)
        add_executable(lantern_integration_tests integration/main.cpp integration/client_tests.cpp
            integration/app_backups_tests.cpp integration/v04_tests.cpp integration/v05_tests.cpp integration/v07_tests.cpp integration/v09_tests.cpp integration/messages_tests.cpp
            integration/pickups_tests.cpp integration/telemetry_tests.cpp integration/hostile_tests.cpp)
        target_link_libraries(lantern_integration_tests PRIVATE Lantern::lantern Lantern::posix_http lantern_doctest)
        target_compile_definitions(lantern_integration_tests PRIVATE LANTERN_SPEC_DIR="${LANTERN_SPEC_DIR}")
        lantern_warnings(lantern_integration_tests)
        if (LANTERN_NO_EXCEPTIONS)
            lantern_no_exceptions(lantern_integration_tests)
        endif ()
        add_test(NAME integration
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/integration/run_server.py
                --spec ${LANTERN_SPEC_DIR} --swap ${LANTERN_HOSTILE_ARGS}
                -- $<TARGET_FILE:lantern_integration_tests>)
        set_tests_properties(integration PROPERTIES TIMEOUT 600)

        # Each TLS adapter against the reference server over HTTPS
        # (run_server.py --tls, which needs openssl)
        find_program(LANTERN_OPENSSL openssl)
        foreach (adapter curl mbedtls)
            if (TARGET lantern_${adapter} AND LANTERN_OPENSSL)
                add_executable(lantern_tls_${adapter}_tests integration/main.cpp integration/tls_tests.cpp
                    integration/tls_${adapter}.cpp integration/tls_drip_tests.cpp integration/tls_offline_tests.cpp
                    integration/hostile_tests.cpp)
                target_compile_definitions(lantern_tls_${adapter}_tests PRIVATE LANTERN_HOSTILE_TLS
                    "LANTERN_TEST_KEEP_SERVER=\"${CMAKE_CURRENT_SOURCE_DIR}/integration/tls_keep_server.py\"")
                if (adapter STREQUAL "mbedtls")
                    # A server that stops reading: the send's timeout (tls_stall_server.py); the
                    # connections kept between requests (tls_keep_server.py)
                    target_sources(lantern_tls_mbedtls_tests PRIVATE integration/tls_stall_tests.cpp
                        integration/tls_keep_tests.cpp)
                    target_compile_definitions(lantern_tls_mbedtls_tests PRIVATE
                        "LANTERN_TEST_STALL_SERVER=\"${CMAKE_CURRENT_SOURCE_DIR}/integration/tls_stall_server.py\"")
                    target_link_libraries(lantern_tls_mbedtls_tests PRIVATE Threads::Threads)
                endif ()
                target_link_libraries(lantern_tls_${adapter}_tests PRIVATE
                    Lantern::lantern Lantern::${adapter} Lantern::posix_http lantern_doctest)
                if (adapter STREQUAL "curl")
                    target_link_libraries(lantern_tls_${adapter}_tests PRIVATE CURL::libcurl)
                elseif (TARGET MbedTLS::mbedtls)
                    target_link_libraries(lantern_tls_${adapter}_tests PRIVATE MbedTLS::mbedtls)
                else ()
                    target_include_directories(lantern_tls_${adapter}_tests SYSTEM PRIVATE ${LANTERN_MBEDTLS_INCLUDE_DIR})
                endif ()
                lantern_warnings(lantern_tls_${adapter}_tests)
                if (LANTERN_NO_EXCEPTIONS)
                    lantern_no_exceptions(lantern_tls_${adapter}_tests)
                endif ()
                add_test(NAME tls_${adapter}
                    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/integration/run_server.py
                        --spec ${LANTERN_SPEC_DIR} --tls ${LANTERN_HOSTILE_ARGS} -- $<TARGET_FILE:lantern_tls_${adapter}_tests>)
                set_tests_properties(tls_${adapter} PROPERTIES TIMEOUT 600)
            endif ()
        endforeach ()
    endif ()
endif ()

if (LANTERN_BUILD_FUZZERS)
    add_subdirectory(fuzz)
endif ()
