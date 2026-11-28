cmake_minimum_required(VERSION 3.16)

project(specus_server_c C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
find_package(ZLIB REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(CURL REQUIRED)
find_path(HIREDIS_INCLUDE_DIR hiredis/hiredis.h REQUIRED)
find_library(HIREDIS_LIBRARY hiredis REQUIRED)
find_path(UTF8PROC_INCLUDE_DIR utf8proc.h REQUIRED)
find_library(UTF8PROC_LIBRARY utf8proc REQUIRED)

add_library(specus_c_core
    src/admin_http.c
    src/client_address.c
    src/client_auth_nonce.c
    src/client_package.c
    src/connectivity_check.c
    src/control_lifecycle.c
    src/control_outbox.c
    src/control_presence.c
    src/crypto.c
    src/decompression_limits.c
    src/elasticsearch_traffic.c
    src/github_release.c
    src/http_client.c
    src/http_share.c
    src/json.c
    src/login_rate_limiter.c
    src/media_capture.c
    src/object_storage.c
    src/owner_transfer.c
    src/oidc.c
    src/password_hash.c
    src/peer_egress.c
    src/peer_mesh.c
    src/product_metrics.c
    src/protocol.c
    src/public_coordination.c
    src/public_discovery.c
    src/public_room.c
    src/registration.c
    src/security.c
    src/security_baseline.c
    src/storage.c
    src/stream_tombstones.c
    src/stun_turn.c
    src/tls_transport.c
    src/traffic_capture.c
    src/turn_auth.c
    src/upstream_browser_headers.c
    src/workbench.c
)
target_include_directories(specus_c_core PUBLIC src PRIVATE ${HIREDIS_INCLUDE_DIR} ${UTF8PROC_INCLUDE_DIR})
target_link_libraries(specus_c_core PUBLIC ZLIB::ZLIB SQLite::SQLite3 OpenSSL::SSL OpenSSL::Crypto CURL::libcurl ${HIREDIS_LIBRARY} ${UTF8PROC_LIBRARY})
target_compile_options(specus_c_core PRIVATE -Wall -Wextra -Wpedantic)

# libbrotlidec is optional: with it, Content-Encoding br is decoded as Java's org.brotli:dec does
# (traffic detail previews and display, media manifests); without it a br body stays as stored.
# libbrotlienc, when present too, lets the tests compress their own br fixtures.
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(BROTLIDEC QUIET libbrotlidec)
    pkg_check_modules(BROTLIENC QUIET libbrotlienc)
endif()
if(BROTLIDEC_FOUND)
    message(STATUS "libbrotlidec found: Content-Encoding br is decoded")
    target_compile_definitions(specus_c_core PUBLIC ST_HAVE_BROTLI)
    target_include_directories(specus_c_core PUBLIC ${BROTLIDEC_INCLUDE_DIRS})
    target_link_libraries(specus_c_core PUBLIC ${BROTLIDEC_LINK_LIBRARIES})
else()
    message(STATUS "libbrotlidec not found: Content-Encoding br is not decoded")
endif()

add_executable(specus-server-c src/main.c)
target_link_libraries(specus-server-c PRIVATE specus_c_core)
target_compile_options(specus-server-c PRIVATE -Wall -Wextra -Wpedantic)

enable_testing()
add_executable(specus_c_peer_output_tests tests/peer_output_tests.c)
target_link_libraries(specus_c_peer_output_tests PRIVATE specus_c_core pthread)
target_link_options(specus_c_peer_output_tests PRIVATE "-Wl,--wrap=malloc" "-Wl,--wrap=calloc" "-Wl,--wrap=realloc")
target_compile_options(specus_c_peer_output_tests PRIVATE -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration)
add_test(NAME peer_output_tests COMMAND specus_c_peer_output_tests)
set_tests_properties(peer_output_tests PROPERTIES TIMEOUT 30)
add_executable(specus_c_control_outbox_tests tests/control_outbox_tests.c)
target_link_libraries(specus_c_control_outbox_tests PRIVATE specus_c_core pthread)
target_link_options(specus_c_control_outbox_tests PRIVATE "-Wl,--wrap=malloc" "-Wl,--wrap=calloc")
target_compile_options(specus_c_control_outbox_tests PRIVATE -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration)
add_test(NAME control_outbox_tests COMMAND specus_c_control_outbox_tests)
set_tests_properties(control_outbox_tests PROPERTIES TIMEOUT 30)
add_executable(specus_c_catalog_acceptance_tests tests/catalog_acceptance_tests.c)
target_link_libraries(specus_c_catalog_acceptance_tests PRIVATE specus_c_core pthread)
target_link_options(specus_c_catalog_acceptance_tests PRIVATE "-Wl,--wrap=sqlite3_exec")
target_compile_options(specus_c_catalog_acceptance_tests PRIVATE -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration)
add_test(NAME catalog_acceptance_tests COMMAND specus_c_catalog_acceptance_tests)
set_tests_properties(catalog_acceptance_tests PROPERTIES TIMEOUT 60)
add_executable(specus_c_catalog_binding_tests tests/catalog_binding_tests.c)
target_link_libraries(specus_c_catalog_binding_tests PRIVATE specus_c_core pthread)
target_link_options(specus_c_catalog_binding_tests PRIVATE "-Wl,--wrap=malloc" "-Wl,--wrap=calloc" "-Wl,--wrap=realloc")
target_compile_options(specus_c_catalog_binding_tests PRIVATE -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration)
add_test(NAME catalog_binding_tests COMMAND specus_c_catalog_binding_tests)
set_tests_properties(catalog_binding_tests PROPERTIES TIMEOUT 60)
add_executable(specus_c_catalog_read_tests tests/catalog_read_tests.c)
target_link_libraries(specus_c_catalog_read_tests PRIVATE specus_c_core pthread)
target_compile_options(specus_c_catalog_read_tests PRIVATE -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration)
add_test(NAME catalog_read_tests COMMAND specus_c_catalog_read_tests)
set_tests_properties(catalog_read_tests PROPERTIES TIMEOUT 60)
add_executable(specus_c_catalog_source_tests tests/catalog_source_tests.c)
target_link_libraries(specus_c_catalog_source_tests PRIVATE specus_c_core pthread)
target_compile_options(specus_c_catalog_source_tests PRIVATE -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration)
add_test(NAME catalog_source_tests COMMAND specus_c_catalog_source_tests)
set_tests_properties(catalog_source_tests PROPERTIES TIMEOUT 30)
add_library(specus_c_catalog_source_barrier SHARED tests/catalog_source_barrier.c)
target_link_libraries(specus_c_catalog_source_barrier PRIVATE SQLite::SQLite3 pthread dl)
target_compile_options(specus_c_catalog_source_barrier PRIVATE -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration)
add_executable(specus_c_catalog_source_e2e_tests tests/catalog_source_e2e_tests.c tests/server_harness.c)
target_link_libraries(specus_c_catalog_source_e2e_tests PRIVATE specus_c_core pthread dl)
target_compile_options(specus_c_catalog_source_e2e_tests PRIVATE -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration)
add_test(NAME catalog_source_e2e_tests COMMAND specus_c_catalog_source_e2e_tests
    $<TARGET_FILE:specus-server-c> $<TARGET_FILE:specus_c_catalog_source_barrier>)
set_tests_properties(catalog_source_e2e_tests PROPERTIES TIMEOUT 90)
add_executable(specus_c_disconnect_reasons_vector_tests tests/disconnect_reasons_vector_tests.c)
target_link_libraries(specus_c_disconnect_reasons_vector_tests PRIVATE specus_c_core)
target_compile_options(specus_c_disconnect_reasons_vector_tests PRIVATE -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration)
target_compile_definitions(specus_c_disconnect_reasons_vector_tests PRIVATE
    ST_DISCONNECT_REASONS_FIXTURE_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/disconnect-reasons-v1.json")
add_test(NAME disconnect_reasons_vector_tests COMMAND specus_c_disconnect_reasons_vector_tests)
set_tests_properties(disconnect_reasons_vector_tests PROPERTIES TIMEOUT 30)
add_executable(specus_c_control_lifecycle_tests tests/control_lifecycle_tests.c)
target_link_libraries(specus_c_control_lifecycle_tests PRIVATE specus_c_core pthread)
target_compile_options(specus_c_control_lifecycle_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME control_lifecycle_tests COMMAND specus_c_control_lifecycle_tests)
add_executable(specus_c_control_queue_tests tests/control_queue_tests.c)
target_link_libraries(specus_c_control_queue_tests PRIVATE specus_c_core pthread)
target_compile_options(specus_c_control_queue_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME control_queue_tests COMMAND specus_c_control_queue_tests)
set_tests_properties(control_queue_tests PROPERTIES TIMEOUT 30)
add_executable(specus_c_control_source_watch_tests tests/control_source_watch_tests.c)
target_link_libraries(specus_c_control_source_watch_tests PRIVATE specus_c_core pthread)
target_compile_options(specus_c_control_source_watch_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME control_source_watch_tests COMMAND specus_c_control_source_watch_tests)
set_tests_properties(control_source_watch_tests PROPERTIES TIMEOUT 30)
add_executable(specus_c_control_presence_tests tests/control_presence_tests.c)
target_link_libraries(specus_c_control_presence_tests PRIVATE specus_c_core pthread)
target_compile_options(specus_c_control_presence_tests PRIVATE -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration)
add_test(NAME control_presence_tests COMMAND specus_c_control_presence_tests)
set_tests_properties(control_presence_tests PROPERTIES TIMEOUT 30)
add_library(specus_c_control_source_watch_barrier SHARED tests/control_source_watch_barrier.c)
target_link_libraries(specus_c_control_source_watch_barrier PRIVATE SQLite::SQLite3 pthread dl)
add_executable(specus_c_control_source_watch_e2e_tests tests/control_source_watch_e2e_tests.c tests/server_harness.c)
target_link_libraries(specus_c_control_source_watch_e2e_tests PRIVATE specus_c_core pthread dl)
target_compile_options(specus_c_control_source_watch_e2e_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME control_source_watch_e2e_tests COMMAND specus_c_control_source_watch_e2e_tests
    $<TARGET_FILE:specus-server-c> $<TARGET_FILE:specus_c_control_source_watch_barrier>)
set_tests_properties(control_source_watch_e2e_tests PROPERTIES TIMEOUT 60)
add_executable(specus_c_catalog_reconnect_tests tests/catalog_reconnect_tests.c)
add_executable(specus_c_control_source_storage_tests tests/control_source_storage_tests.c)
target_link_libraries(specus_c_control_source_storage_tests PRIVATE specus_c_core pthread)
target_compile_options(specus_c_control_source_storage_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME control_source_storage_tests COMMAND specus_c_control_source_storage_tests)
set_tests_properties(control_source_storage_tests PROPERTIES TIMEOUT 60)
target_link_libraries(specus_c_catalog_reconnect_tests PRIVATE specus_c_core pthread)
target_compile_options(specus_c_catalog_reconnect_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME catalog_reconnect_tests COMMAND specus_c_catalog_reconnect_tests)
set_tests_properties(catalog_reconnect_tests PROPERTIES TIMEOUT 60)
add_library(specus_c_control_business_barrier SHARED tests/control_business_barrier.c)
target_link_libraries(specus_c_control_business_barrier PRIVATE SQLite::SQLite3 pthread dl)
add_executable(specus_c_control_business_tests tests/control_business_tests.c tests/server_harness.c)
target_link_libraries(specus_c_control_business_tests PRIVATE specus_c_core pthread dl)
target_compile_options(specus_c_control_business_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME control_business_tests COMMAND specus_c_control_business_tests
    $<TARGET_FILE:specus-server-c> $<TARGET_FILE:specus_c_control_business_barrier>)
set_tests_properties(control_business_tests PROPERTIES TIMEOUT 90)
add_executable(specus_c_catalog_reconnect_e2e_tests tests/catalog_reconnect_e2e_tests.c tests/server_harness.c)
target_link_libraries(specus_c_catalog_reconnect_e2e_tests PRIVATE specus_c_core pthread dl)
target_compile_options(specus_c_catalog_reconnect_e2e_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME catalog_reconnect_e2e_tests COMMAND specus_c_catalog_reconnect_e2e_tests
    $<TARGET_FILE:specus-server-c> $<TARGET_FILE:specus_c_control_business_barrier>)
set_tests_properties(catalog_reconnect_e2e_tests PROPERTIES TIMEOUT 90)
add_executable(specus_c_admin_http_tests tests/admin_http_tests.c)
target_link_libraries(specus_c_admin_http_tests PRIVATE specus_c_core)
target_compile_options(specus_c_admin_http_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME admin_http_tests COMMAND specus_c_admin_http_tests)

add_executable(specus_c_direct_websocket_tests tests/direct_websocket_tests.c)
target_link_libraries(specus_c_direct_websocket_tests PRIVATE specus_c_core)
target_compile_options(specus_c_direct_websocket_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_direct_websocket_tests PRIVATE
    ST_APPLICATION_FIXTURE_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/application-protocol-v2.json")
add_test(NAME direct_websocket_tests COMMAND specus_c_direct_websocket_tests)
set_tests_properties(direct_websocket_tests PROPERTIES TIMEOUT 120)

add_executable(specus_c_github_release_tests tests/github_release_tests.c)
target_link_libraries(specus_c_github_release_tests PRIVATE specus_c_core)
target_compile_options(specus_c_github_release_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME github_release_tests COMMAND specus_c_github_release_tests)

# The client catalogue and hosted packages against the Java ClientDownloadLink*/ClientPackage* tests.
add_executable(specus_c_client_package_tests tests/client_package_tests.c)
target_link_libraries(specus_c_client_package_tests PRIVATE specus_c_core)
target_compile_options(specus_c_client_package_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME client_package_tests COMMAND specus_c_client_package_tests)

add_executable(specus_c_client_address_tests tests/client_address_tests.c)
target_link_libraries(specus_c_client_address_tests PRIVATE specus_c_core)
target_compile_options(specus_c_client_address_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME client_address_tests COMMAND specus_c_client_address_tests)

add_executable(specus_c_semantic_version_tests tests/semantic_version_tests.c)
target_link_libraries(specus_c_semantic_version_tests PRIVATE specus_c_core)
target_compile_options(specus_c_semantic_version_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME semantic_version_tests COMMAND specus_c_semantic_version_tests)

add_executable(specus_c_traffic_capture_tests tests/traffic_capture_tests.c)
target_link_libraries(specus_c_traffic_capture_tests PRIVATE specus_c_core)
target_compile_options(specus_c_traffic_capture_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME traffic_capture_tests COMMAND specus_c_traffic_capture_tests)

add_executable(specus_c_turnstile_verifier_tests tests/turnstile_verifier_tests.c)
target_link_libraries(specus_c_turnstile_verifier_tests PRIVATE specus_c_core)
target_compile_options(specus_c_turnstile_verifier_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME turnstile_verifier_tests COMMAND specus_c_turnstile_verifier_tests)

add_executable(specus_c_upstream_browser_headers_tests tests/upstream_browser_headers_tests.c)
target_link_libraries(specus_c_upstream_browser_headers_tests PRIVATE specus_c_core)
target_compile_options(specus_c_upstream_browser_headers_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME upstream_browser_headers_tests COMMAND specus_c_upstream_browser_headers_tests)

add_executable(specus_c_client_auth_nonce_tests tests/client_auth_nonce_tests.c)
target_link_libraries(specus_c_client_auth_nonce_tests PRIVATE specus_c_core)
target_compile_options(specus_c_client_auth_nonce_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME client_auth_nonce_tests COMMAND specus_c_client_auth_nonce_tests)

add_executable(specus_c_connectivity_check_tests tests/connectivity_check_tests.c)
target_link_libraries(specus_c_connectivity_check_tests PRIVATE specus_c_core)
target_compile_options(specus_c_connectivity_check_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_connectivity_check_tests PRIVATE
    ST_CONNECTIVITY_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/")
add_test(NAME connectivity_check_tests COMMAND specus_c_connectivity_check_tests)

add_executable(specus_c_crypto_tests tests/crypto_tests.c)
target_link_libraries(specus_c_crypto_tests PRIVATE specus_c_core)
target_compile_options(specus_c_crypto_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME crypto_tests COMMAND specus_c_crypto_tests)

add_executable(specus_c_decompression_limits_tests tests/decompression_limits_tests.c)
target_link_libraries(specus_c_decompression_limits_tests PRIVATE specus_c_core)
if(BROTLIDEC_FOUND AND BROTLIENC_FOUND)
    target_compile_definitions(specus_c_decompression_limits_tests PRIVATE ST_HAVE_BROTLI_ENCODER)
    target_include_directories(specus_c_decompression_limits_tests PRIVATE ${BROTLIENC_INCLUDE_DIRS})
    target_link_libraries(specus_c_decompression_limits_tests PRIVATE ${BROTLIENC_LINK_LIBRARIES})
endif()
target_compile_options(specus_c_decompression_limits_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME decompression_limits_tests COMMAND specus_c_decompression_limits_tests)

add_executable(specus_c_elasticsearch_traffic_tests tests/elasticsearch_traffic_tests.c)
target_link_libraries(specus_c_elasticsearch_traffic_tests PRIVATE specus_c_core)
target_compile_options(specus_c_elasticsearch_traffic_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME elasticsearch_traffic_tests
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/elasticsearch_traffic_test.sh
                 $<TARGET_FILE:specus_c_elasticsearch_traffic_tests>)
set_tests_properties(elasticsearch_traffic_tests PROPERTIES TIMEOUT 45)

# The traffic detail API against Java's semantics: search over Elasticsearch through an in-process
# admin listener, TCP capture from a real server process through the write queue, and the stream
# contract and large pages on SQLite. Runs against the same fake Elasticsearch.
add_executable(specus_c_traffic_detail_api_tests tests/traffic_detail_api_tests.c tests/server_harness.c)
target_link_libraries(specus_c_traffic_detail_api_tests PRIVATE specus_c_core)
target_compile_options(specus_c_traffic_detail_api_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME traffic_detail_api_tests
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/elasticsearch_traffic_test.sh
                 $<TARGET_FILE:specus_c_traffic_detail_api_tests> $<TARGET_FILE:specus-server-c>)
set_tests_properties(traffic_detail_api_tests PROPERTIES TIMEOUT 180)

# protocol/spec/client-messages.md on a real server process (admin to client, client to every
# session of an administrator, a disabled sender) and a failed write on an in-process listener.
add_executable(specus_c_client_messages_tests tests/client_messages_tests.c tests/server_harness.c)
target_link_libraries(specus_c_client_messages_tests PRIVATE specus_c_core)
target_compile_options(specus_c_client_messages_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_client_messages_tests PRIVATE
    ST_MANAGEMENT_ACCOUNTS_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/management-accounts-v1.json")
add_test(NAME client_messages_tests
    COMMAND specus_c_client_messages_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(client_messages_tests PROPERTIES TIMEOUT 120)

# Management lists with more rows than the arrays C used to read them into, over real HTTP.
add_executable(specus_c_management_lists_tests tests/management_lists_tests.c tests/server_harness.c)
target_link_libraries(specus_c_management_lists_tests PRIVATE specus_c_core)
target_compile_options(specus_c_management_lists_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME management_lists_tests COMMAND specus_c_management_lists_tests)
set_tests_properties(management_lists_tests PROPERTIES TIMEOUT 180)

# Registration, /me, credentials, mappings, name availability, initialize and traffic usage against Java.
add_executable(specus_c_management_crud_tests tests/management_crud_tests.c tests/server_harness.c)
target_link_libraries(specus_c_management_crud_tests PRIVATE specus_c_core)
target_compile_options(specus_c_management_crud_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME management_crud_tests COMMAND specus_c_management_crud_tests)

# The Peer Mesh / Egress management endpoints, Spring-converted parameters, mapping create, times.
add_executable(specus_c_peer_mesh_api_tests tests/peer_mesh_api_tests.c tests/server_harness.c)
target_link_libraries(specus_c_peer_mesh_api_tests PRIVATE specus_c_core)
target_compile_options(specus_c_peer_mesh_api_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME peer_mesh_api_tests COMMAND specus_c_peer_mesh_api_tests)
set_tests_properties(peer_mesh_api_tests PROPERTIES TIMEOUT 120)
set_tests_properties(management_crud_tests PROPERTIES TIMEOUT 120)

# Java OverviewService on a real server process: clients, logins and public connection counters.
add_executable(specus_c_management_overview_tests tests/management_overview_tests.c tests/server_harness.c)
target_link_libraries(specus_c_management_overview_tests PRIVATE specus_c_core)
target_compile_options(specus_c_management_overview_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME management_overview_tests
    COMMAND specus_c_management_overview_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(management_overview_tests PROPERTIES TIMEOUT 120)

add_executable(specus_c_http_share_tests tests/http_share_tests.c)
target_link_libraries(specus_c_http_share_tests PRIVATE specus_c_core)
target_compile_options(specus_c_http_share_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_http_share_tests PRIVATE
    ST_SHARE_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/temporary-http-share-v1.json")
add_test(NAME http_share_tests COMMAND specus_c_http_share_tests)
set_tests_properties(http_share_tests PROPERTIES TIMEOUT 120)

add_executable(specus_c_json_tests tests/json_tests.c)
target_link_libraries(specus_c_json_tests PRIVATE specus_c_core)
target_compile_options(specus_c_json_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME json_tests COMMAND specus_c_json_tests)

add_executable(specus_c_http_client_tests tests/http_client_tests.c)
target_link_libraries(specus_c_http_client_tests PRIVATE specus_c_core)
target_compile_options(specus_c_http_client_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME http_client_tests COMMAND specus_c_http_client_tests)

add_executable(specus_c_login_rate_limiter_tests tests/login_rate_limiter_tests.c)
target_link_libraries(specus_c_login_rate_limiter_tests PRIVATE specus_c_core)
target_compile_options(specus_c_login_rate_limiter_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME login_rate_limiter_tests COMMAND specus_c_login_rate_limiter_tests)

add_executable(specus_c_object_storage_tests tests/object_storage_tests.c)
target_link_libraries(specus_c_object_storage_tests PRIVATE specus_c_core)
target_compile_options(specus_c_object_storage_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_object_storage_tests PRIVATE
    ST_TRANSFER_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/")
add_test(NAME object_storage_tests COMMAND specus_c_object_storage_tests)
add_test(NAME object_storage_e2e
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/object_storage_e2e.sh
                 $<TARGET_FILE:specus-server-c>)
set_tests_properties(object_storage_e2e PROPERTIES TIMEOUT 45
    ENVIRONMENT "SPECUS_TEST_OSS_START_DELAY_SECONDS=0.5")

add_executable(specus_c_media_capture_tests tests/media_capture_tests.c)
target_link_libraries(specus_c_media_capture_tests PRIVATE specus_c_core)
target_compile_options(specus_c_media_capture_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME media_capture_tests
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/media_capture_test.sh
                 $<TARGET_FILE:specus_c_media_capture_tests>)
set_tests_properties(media_capture_tests PROPERTIES TIMEOUT 45)

add_executable(specus_c_oidc_tests tests/oidc_tests.c)
target_link_libraries(specus_c_oidc_tests PRIVATE specus_c_core)
target_compile_options(specus_c_oidc_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME oidc_tests COMMAND specus_c_oidc_tests)
set_tests_properties(oidc_tests PROPERTIES TIMEOUT 120)

add_executable(specus_c_password_hash_tests tests/password_hash_tests.c)
target_link_libraries(specus_c_password_hash_tests PRIVATE specus_c_core)
target_compile_options(specus_c_password_hash_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME password_hash_tests COMMAND specus_c_password_hash_tests)

add_executable(specus_c_peer_egress_tests tests/peer_egress_tests.c)
target_link_libraries(specus_c_peer_egress_tests PRIVATE specus_c_core)
target_compile_options(specus_c_peer_egress_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_peer_egress_tests PRIVATE
    ST_EGRESS_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/")
add_test(NAME peer_egress_tests COMMAND specus_c_peer_egress_tests)

add_executable(specus_c_peer_mesh_tests tests/peer_mesh_tests.c)
target_link_libraries(specus_c_peer_mesh_tests PRIVATE specus_c_core)
target_compile_options(specus_c_peer_mesh_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_peer_mesh_tests PRIVATE
    ST_EGRESS_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/")
add_test(NAME peer_mesh_tests COMMAND specus_c_peer_mesh_tests)

# Peer Mesh control messages (egress-report) over a real control connection of a real server process.
add_executable(specus_c_peer_mesh_e2e_tests tests/peer_mesh_e2e_tests.c tests/server_harness.c)
target_link_libraries(specus_c_peer_mesh_e2e_tests PRIVATE specus_c_core)
target_compile_options(specus_c_peer_mesh_e2e_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME peer_mesh_e2e_tests
    COMMAND specus_c_peer_mesh_e2e_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(peer_mesh_e2e_tests PROPERTIES TIMEOUT 120)

add_executable(specus_c_public_coordination_tests tests/public_coordination_tests.c)
target_link_libraries(specus_c_public_coordination_tests PRIVATE specus_c_core)
target_compile_options(specus_c_public_coordination_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME public_coordination_tests
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/public_coordination_test.sh
                 $<TARGET_FILE:specus_c_public_coordination_tests>)
add_test(NAME fixture_isolation_tests
    COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixture_isolation_tests.py)
set_tests_properties(fixture_isolation_tests PROPERTIES TIMEOUT 30)
add_test(NAME smoke_build_tests COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/smoke_build_tests.py)
set_tests_properties(smoke_build_tests PROPERTIES TIMEOUT 30)
add_test(NAME smoke_server_selection_tests COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/smoke_server_selection_tests.py)
set_tests_properties(smoke_server_selection_tests PROPERTIES TIMEOUT 30)
add_test(NAME public_discovery_cluster_e2e
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/public_discovery_cluster_e2e.sh
                 $<TARGET_FILE:specus-server-c>)
set_tests_properties(public_discovery_cluster_e2e PROPERTIES TIMEOUT 45)
add_test(NAME management_cluster_e2e
    COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/scripts/management_cluster_e2e.py
                    $<TARGET_FILE:specus-server-c>)
set_tests_properties(management_cluster_e2e PROPERTIES TIMEOUT 90)
# The STCE envelope and the cluster identifiers against protocol/test-vectors/public-transfer-cluster-v2.json
# (Java PublicTransferClusterFrameTests and PublicTransferCoordinationServiceTests).
add_executable(specus_c_public_cluster_codec_tests tests/public_cluster_codec_tests.c)
target_link_libraries(specus_c_public_cluster_codec_tests PRIVATE specus_c_core)
target_compile_options(specus_c_public_cluster_codec_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_public_cluster_codec_tests PRIVATE
    ST_CLUSTER_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/public-transfer-cluster-v2.json")
add_test(NAME public_cluster_codec_tests COMMAND specus_c_public_cluster_codec_tests)
# Discovery, the STWR2 relay, WebSocket tickets and public rooms over loopback HTTP and WebSocket
# (Java PublicTransferDiscoveryWebSocketHandlerTests, PublicTransferRelayFrameTests,
# WebSocketTicketServiceTests, PublicTransferRoomResourceTests, PublicTransferRoomServiceTests).
add_executable(specus_c_public_transfer_tests tests/public_transfer_tests.c)
target_link_libraries(specus_c_public_transfer_tests PRIVATE specus_c_core)
target_compile_options(specus_c_public_transfer_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME public_transfer_tests COMMAND specus_c_public_transfer_tests)
set_tests_properties(public_transfer_tests PROPERTIES TIMEOUT 120)
add_test(NAME public_transfer_environment_guard_tests
    COMMAND specus_c_public_transfer_tests --check-environment-guard)

# The shared product metrics vector through the real request handling, the write-path hooks, and a
# real server process (client_online on a control login, the HTTP layer's body hand-over).
add_executable(specus_c_product_metrics_tests tests/product_metrics_tests.c tests/server_harness.c)
target_link_libraries(specus_c_product_metrics_tests PRIVATE specus_c_core)
target_compile_options(specus_c_product_metrics_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_product_metrics_tests PRIVATE
    ST_PRODUCT_METRICS_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/product-metrics-v1.json")
add_test(NAME product_metrics_tests
    COMMAND specus_c_product_metrics_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(product_metrics_tests PROPERTIES TIMEOUT 180)

add_executable(specus_c_protocol_fixture_tests tests/protocol_fixture_tests.c)
target_link_libraries(specus_c_protocol_fixture_tests PRIVATE specus_c_core)
target_compile_options(specus_c_protocol_fixture_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_protocol_fixture_tests PRIVATE
    ST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/control-v2/frames/")
add_test(NAME protocol_fixture_tests COMMAND specus_c_protocol_fixture_tests)

add_executable(specus_c_security_tests tests/security_tests.c)
target_link_libraries(specus_c_security_tests PRIVATE specus_c_core)
target_compile_options(specus_c_security_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME security_tests COMMAND specus_c_security_tests)

add_executable(specus_c_security_baseline_tests tests/security_baseline_tests.c)
target_link_libraries(specus_c_security_baseline_tests PRIVATE specus_c_core)
target_compile_options(specus_c_security_baseline_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME security_baseline_tests COMMAND specus_c_security_baseline_tests)

add_executable(specus_c_session_lifecycle_tests tests/session_lifecycle_tests.c tests/server_harness.c)
target_link_libraries(specus_c_session_lifecycle_tests PRIVATE specus_c_core)
target_compile_options(specus_c_session_lifecycle_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_session_lifecycle_tests PRIVATE
    ST_NAT_CONTROL_SIZE_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/nat-control-size-v1.json")
add_test(NAME session_lifecycle_tests
    COMMAND specus_c_session_lifecycle_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(session_lifecycle_tests PROPERTIES TIMEOUT 120)

# Java SecurityRulesTests on a real server process: public transfer grants and callbacks, the public
# HTTP entry against foreign tokens and portal headers, the portal policy and the cloud diagram API.
add_executable(specus_c_security_rules_tests tests/security_rules_tests.c tests/server_harness.c)
target_link_libraries(specus_c_security_rules_tests PRIVATE specus_c_core)
target_compile_options(specus_c_security_rules_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME security_rules_tests
    COMMAND specus_c_security_rules_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(security_rules_tests PROPERTIES TIMEOUT 120)

# Java HttpWebSocketRoutingTests on a real server process: how /http/** splits WebSocket upgrades
# from plain requests, raw query characters, and the public route runtime asset.
add_executable(specus_c_http_websocket_routing_tests tests/http_websocket_routing_tests.c tests/server_harness.c)
target_link_libraries(specus_c_http_websocket_routing_tests PRIVATE specus_c_core)
target_compile_options(specus_c_http_websocket_routing_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_http_websocket_routing_tests PRIVATE
    ST_ADMIN_WEB_PUBLIC_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../../apps/admin-web/public")
add_test(NAME http_websocket_routing_tests
    COMMAND specus_c_http_websocket_routing_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(http_websocket_routing_tests PROPERTIES TIMEOUT 120)

# Java ConnectionArchiveServiceTests on a real server process: the scheduled monthly archive.
add_executable(specus_c_connection_archive_tests tests/connection_archive_tests.c tests/server_harness.c)
target_link_libraries(specus_c_connection_archive_tests PRIVATE specus_c_core)
target_compile_options(specus_c_connection_archive_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME connection_archive_tests
    COMMAND specus_c_connection_archive_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(connection_archive_tests PROPERTIES TIMEOUT 120)

add_executable(specus_c_http_route_lifecycle_tests tests/http_route_lifecycle_tests.c tests/server_harness.c)
target_link_libraries(specus_c_http_route_lifecycle_tests PRIVATE specus_c_core)
target_compile_options(specus_c_http_route_lifecycle_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_http_route_lifecycle_tests PRIVATE
    ST_ROUTE_LIFECYCLE_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/http-route-lifecycle-v1.json")
add_test(NAME http_route_lifecycle_tests
    COMMAND specus_c_http_route_lifecycle_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(http_route_lifecycle_tests PROPERTIES TIMEOUT 180)

# More than 64 TCP mappings and HTTP routes on one client, and the NAT_CONTROL message limit, on a
# real server process: login answer, NAT_CONTROL, runtime push, client detail and lists; and a
# configuration already past the limit (nat-control-size-v1.json existingOversize).
add_executable(specus_c_client_route_scale_tests tests/client_route_scale_tests.c tests/server_harness.c)
target_link_libraries(specus_c_client_route_scale_tests PRIVATE specus_c_core)
target_compile_options(specus_c_client_route_scale_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_client_route_scale_tests PRIVATE
    ST_NAT_CONTROL_SIZE_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/nat-control-size-v1.json")
add_test(NAME client_route_scale_tests
    COMMAND specus_c_client_route_scale_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(client_route_scale_tests PROPERTIES TIMEOUT 180)

add_executable(specus_c_nat_stream_tests tests/nat_stream_tests.c tests/server_harness.c)
target_link_libraries(specus_c_nat_stream_tests PRIVATE specus_c_core)
target_compile_options(specus_c_nat_stream_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME nat_stream_tests
    COMMAND specus_c_nat_stream_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(nat_stream_tests PROPERTIES TIMEOUT 420)

add_executable(specus_c_storage_tests tests/storage_tests.c)
target_link_libraries(specus_c_storage_tests PRIVATE specus_c_core)
target_compile_options(specus_c_storage_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME storage_tests COMMAND specus_c_storage_tests)

add_executable(specus_c_session_order_tests tests/session_order_tests.c)
target_link_libraries(specus_c_session_order_tests PRIVATE specus_c_core)
target_compile_options(specus_c_session_order_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_session_order_tests PRIVATE
    ST_SESSION_ORDER_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/peer-egress-session-order-v1.json")
add_test(NAME session_order_tests COMMAND specus_c_session_order_tests)

add_executable(specus_c_session_scope_tests tests/session_order_tests.c)
target_link_libraries(specus_c_session_scope_tests PRIVATE specus_c_core)
target_compile_options(specus_c_session_scope_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_session_scope_tests PRIVATE
    ST_SESSION_ORDER_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/peer-egress-session-scope-v1.json"
    ST_SESSION_ORDER_EXPECTED_CASES=8U ST_SESSION_SCOPE_NOCASE=1)
add_test(NAME session_scope_tests COMMAND specus_c_session_scope_tests)

add_executable(specus_c_stun_turn_tests tests/stun_turn_tests.c)
target_link_libraries(specus_c_stun_turn_tests PRIVATE specus_c_core)
target_compile_options(specus_c_stun_turn_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME stun_turn_tests COMMAND specus_c_stun_turn_tests)

add_executable(specus_c_workbench_tests tests/workbench_tests.c)
target_link_libraries(specus_c_workbench_tests PRIVATE specus_c_core)
target_compile_options(specus_c_workbench_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_workbench_tests PRIVATE
    ST_WORKBENCH_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/service-workbench-v1.json")
add_test(NAME workbench_tests COMMAND specus_c_workbench_tests)

add_executable(specus_c_management_accounts_tests tests/management_accounts_tests.c)
target_link_libraries(specus_c_management_accounts_tests PRIVATE specus_c_core)
target_compile_options(specus_c_management_accounts_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_management_accounts_tests PRIVATE
    ST_MANAGEMENT_ACCOUNTS_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/management-accounts-v1.json"
    ST_CLIENT_PEER_DELETION_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/client-peer-deletion-v1.json")
add_test(NAME management_accounts_tests COMMAND specus_c_management_accounts_tests)

add_executable(specus_c_owner_transfer_tests tests/owner_transfer_tests.c tests/server_harness.c)
target_link_libraries(specus_c_owner_transfer_tests PRIVATE specus_c_core)
target_compile_options(specus_c_owner_transfer_tests PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(specus_c_owner_transfer_tests PRIVATE
    ST_OWNER_TRANSFER_VECTOR_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../../../protocol/test-vectors/client-owner-transfer-plan-v1.json")
add_test(NAME owner_transfer_tests COMMAND specus_c_owner_transfer_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(owner_transfer_tests PROPERTIES TIMEOUT 120)

add_executable(specus_c_owner_transfer_runtime_tests tests/owner_transfer_runtime_tests.c tests/server_harness.c)
target_link_libraries(specus_c_owner_transfer_runtime_tests PRIVATE specus_c_core)
target_compile_options(specus_c_owner_transfer_runtime_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME owner_transfer_runtime_tests COMMAND specus_c_owner_transfer_runtime_tests $<TARGET_FILE:specus-server-c>)
set_tests_properties(owner_transfer_runtime_tests PROPERTIES TIMEOUT 60)

add_library(specus_c_auth_read_barrier SHARED tests/auth_read_barrier.c)
target_link_libraries(specus_c_auth_read_barrier PRIVATE SQLite::SQLite3 ${CMAKE_DL_LIBS})
target_compile_options(specus_c_auth_read_barrier PRIVATE -Wall -Wextra -Wpedantic)
add_executable(specus_c_client_identity_coordination_tests tests/client_identity_coordination_tests.c tests/server_harness.c)
target_link_libraries(specus_c_client_identity_coordination_tests PRIVATE specus_c_core ${CMAKE_DL_LIBS})
target_compile_options(specus_c_client_identity_coordination_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME client_identity_coordination_tests COMMAND specus_c_client_identity_coordination_tests
    $<TARGET_FILE:specus-server-c> $<TARGET_FILE:specus_c_auth_read_barrier>)
set_tests_properties(client_identity_coordination_tests PROPERTIES TIMEOUT 120)

add_library(specus_c_nat_lifecycle_barrier SHARED tests/nat_lifecycle_barrier.c)
target_link_libraries(specus_c_nat_lifecycle_barrier PRIVATE ${CMAKE_DL_LIBS} pthread)
target_compile_options(specus_c_nat_lifecycle_barrier PRIVATE -Wall -Wextra -Wpedantic)
add_executable(specus_c_nat_lifecycle_tests tests/nat_lifecycle_tests.c tests/server_harness.c)
target_link_libraries(specus_c_nat_lifecycle_tests PRIVATE specus_c_core ${CMAKE_DL_LIBS})
target_compile_options(specus_c_nat_lifecycle_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME nat_lifecycle_tests COMMAND specus_c_nat_lifecycle_tests
    $<TARGET_FILE:specus-server-c> $<TARGET_FILE:specus_c_nat_lifecycle_barrier>)
set_tests_properties(nat_lifecycle_tests PROPERTIES TIMEOUT 60)

add_executable(specus_c_stream_retirement_tests tests/stream_retirement_tests.c tests/server_harness.c)
target_link_libraries(specus_c_stream_retirement_tests PRIVATE specus_c_core ${CMAKE_DL_LIBS})
target_compile_options(specus_c_stream_retirement_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME stream_retirement_tests COMMAND specus_c_stream_retirement_tests
    $<TARGET_FILE:specus-server-c> $<TARGET_FILE:specus_c_nat_lifecycle_barrier>)
set_tests_properties(stream_retirement_tests PROPERTIES TIMEOUT 60)

add_executable(specus_c_tls_transport_tests tests/tls_transport_tests.c)
target_link_libraries(specus_c_tls_transport_tests PRIVATE specus_c_core)
target_compile_options(specus_c_tls_transport_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME tls_transport_tests COMMAND specus_c_tls_transport_tests)
# The production TLS rule on the real binary: refusal of a public plaintext control listener, PEM
# file TLS verified with openssl s_client.
add_test(NAME tls_deployment_e2e
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/tls_deployment_e2e.sh
                 $<TARGET_FILE:specus-server-c>)
set_tests_properties(tls_deployment_e2e PROPERTIES TIMEOUT 90)
