cmake_minimum_required(VERSION 3.28)

project(kasumi VERSION 0.2.1 LANGUAGES C CXX)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

include(CTest)

option(KASUMI_BUILD_JOURNAL_FAULT_TESTS
    "Enable isolated journal crash/error injection (never for production)" OFF)
if(KASUMI_BUILD_JOURNAL_FAULT_TESTS AND NOT BUILD_TESTING)
    message(FATAL_ERROR "Journal fault injection requires BUILD_TESTING=ON")
endif()

option(
    KASUMI_BUILD_SYSTEM_TESTS
    "Build Kasumi system tests that require external executables"
    OFF
)

option(
    KASUMI_BUILD_FUZZERS
    "Build standalone Clang libFuzzer targets under tests/fuzz"
    OFF
)

option(
    KASUMI_ENABLE_IPO
    "Enable interprocedural optimization (LTO/LTCG) for release builds"
    ON
)

option(
    KASUMI_ENABLE_WEBUI
    "Embed built Web UI static assets from web/dist into the daemon binary"
    ON
)

add_library(kasumi_warnings INTERFACE)
if(WIN32)
    add_compile_definitions(NOMINMAX _CRT_SECURE_NO_WARNINGS)
    if(CMAKE_CXX_COMPILER_ID MATCHES "MSVC")
        add_compile_options($<$<COMPILE_LANGUAGE:CXX>:/bigobj>)
        if(CMAKE_GENERATOR MATCHES "Visual Studio")
            add_compile_options(/MP)
        endif()
    endif()
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "MSVC")
    target_compile_options(kasumi_warnings INTERFACE
        $<$<COMPILE_LANGUAGE:CXX>:/W4>
        $<$<COMPILE_LANGUAGE:CXX>:/permissive->
        $<$<COMPILE_LANGUAGE:CXX>:/utf-8>
    )
else()
    target_compile_options(kasumi_warnings INTERFACE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wsign-conversion
        -Wshadow
        -Wno-missing-field-initializers
    )
endif()

add_library(kasumi_release_optimizations INTERFACE)
if(CMAKE_CXX_COMPILER_ID MATCHES "MSVC")
    target_compile_options(kasumi_release_optimizations INTERFACE
        $<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:/O2 /Gy /Gw>
    )
    target_link_options(kasumi_release_optimizations INTERFACE
        $<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:/OPT:REF /OPT:ICF>
    )
else()
    target_compile_options(kasumi_release_optimizations INTERFACE
        $<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:-O2 -ffunction-sections -fdata-sections>
    )
    target_link_options(kasumi_release_optimizations INTERFACE
        $<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:-Wl,--gc-sections -s>
    )
endif()

add_library(kasumi_hardening INTERFACE)
if(CMAKE_CXX_COMPILER_ID MATCHES "MSVC")
    target_compile_options(kasumi_hardening INTERFACE
        /GS
        /guard:cf
    )
    target_link_options(kasumi_hardening INTERFACE
        /DYNAMICBASE
        /NXCOMPAT
        /HIGHENTROPYVA
        /guard:cf
        /CETCOMPAT
    )
else()
    include(CheckCXXCompilerFlag)
    include(CheckLinkerFlag)
    include(CheckCXXSourceCompiles)

    check_cxx_compiler_flag("-fstack-protector-strong" KASUMI_HAS_STACK_PROTECTOR_STRONG)
    if(KASUMI_HAS_STACK_PROTECTOR_STRONG)
        target_compile_options(kasumi_hardening INTERFACE -fstack-protector-strong)
    endif()

    if(NOT (WIN32 AND CMAKE_CXX_COMPILER_ID MATCHES "Clang"))
        check_cxx_compiler_flag("-fstack-clash-protection" KASUMI_HAS_STACK_CLASH_PROTECTION)
        if(KASUMI_HAS_STACK_CLASH_PROTECTION)
            target_compile_options(kasumi_hardening INTERFACE -fstack-clash-protection)
        endif()
    endif()

    if(NOT WIN32 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|i.86)$")
        check_cxx_compiler_flag("-fcf-protection=full" KASUMI_HAS_CF_PROTECTION)
        if(KASUMI_HAS_CF_PROTECTION)
            target_compile_options(kasumi_hardening INTERFACE -fcf-protection=full)
        endif()
    endif()

    if(WIN32)
        # Windows MinGW PE hardening
        check_linker_flag(CXX "-Wl,--dynamicbase" KASUMI_HAS_DYNAMICBASE)
        if(KASUMI_HAS_DYNAMICBASE)
            target_link_options(kasumi_hardening INTERFACE
                -Wl,--dynamicbase
                -Wl,--nxcompat
                -Wl,--high-entropy-va
            )
        endif()
    else()
        # Linux ELF hardening
        set(CMAKE_REQUIRED_FLAGS_SAVE "${CMAKE_REQUIRED_FLAGS}")
        set(CMAKE_REQUIRED_FLAGS "-O2")
        check_cxx_source_compiles("
            #define _FORTIFY_SOURCE 3
            #include <string.h>
            int main() { return 0; }
        " KASUMI_HAS_FORTIFY_SOURCE_3)
        if(KASUMI_HAS_FORTIFY_SOURCE_3)
            target_compile_definitions(kasumi_hardening INTERFACE
                $<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:_FORTIFY_SOURCE=3>
            )
        else()
            check_cxx_source_compiles("
                #define _FORTIFY_SOURCE 2
                #include <string.h>
                int main() { return 0; }
            " KASUMI_HAS_FORTIFY_SOURCE_2)
            if(KASUMI_HAS_FORTIFY_SOURCE_2)
                target_compile_definitions(kasumi_hardening INTERFACE
                    $<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:_FORTIFY_SOURCE=2>
                )
            endif()
        endif()
        set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS_SAVE}")

        check_linker_flag(CXX "-Wl,-z,relro" KASUMI_HAS_RELRO)
        if(KASUMI_HAS_RELRO)
            target_link_options(kasumi_hardening INTERFACE -Wl,-z,relro)
        endif()

        check_linker_flag(CXX "-Wl,-z,now" KASUMI_HAS_BIND_NOW)
        if(KASUMI_HAS_BIND_NOW)
            target_link_options(kasumi_hardening INTERFACE -Wl,-z,now)
        endif()
    endif()
endif()

add_library(kasumi_core STATIC
    src/core/hasher.cpp
    src/core/node.cpp
    src/core/operation.cpp
    src/core/diff.cpp
    src/core/ignore.cpp
    src/core/history.cpp
    src/core/wire.cpp
    src/core/reconciliation/plan.cpp
    src/core/maintenance.cpp
    src/core/transaction/types.cpp
    src/core/transaction/codec.cpp
)

target_include_directories(
    kasumi_core
    PUBLIC
    include
)

target_link_libraries(
    kasumi_core
    PRIVATE
    blake3
    utf8proc
    kasumi_warnings
    kasumi_release_optimizations
    kasumi_hardening
)

add_library(kasumi_transport STATIC
    src/transport/types.cpp
    src/transport/transport.cpp
    src/transport/local/storage.cpp
    src/transport/rclone/storage.cpp
    src/transport/rclone/session.cpp
    src/transport/rclone/rc_client.cpp
)

target_include_directories(
    kasumi_transport
    PUBLIC
    include
    PRIVATE
    ${PROJECT_SOURCE_DIR}/src
)

if(WIN32 AND CMAKE_CXX_COMPILER_ID MATCHES "GNU")
    set_source_files_properties(
        src/transport/rclone/rc_client.cpp
        PROPERTIES COMPILE_OPTIONS "-Wa,-mbig-obj"
    )
endif()

set(KASUMI_EXTRA_SOURCES)
if(WIN32)
    configure_file(src/platform/windows/kasumi.rc.in
                   "${CMAKE_CURRENT_BINARY_DIR}/kasumi.rc" @ONLY)
    configure_file(src/platform/windows/long_path_aware.manifest
                   "${CMAKE_CURRENT_BINARY_DIR}/long_path_aware.manifest" COPYONLY)
    configure_file(src/platform/windows/long_path_aware.rc.in
                   "${CMAKE_CURRENT_BINARY_DIR}/long_path_aware.rc" COPYONLY)
    list(APPEND KASUMI_EXTRA_SOURCES "${CMAKE_CURRENT_BINARY_DIR}/kasumi.rc")
endif()

add_executable(kasumi src/main.cpp ${KASUMI_EXTRA_SOURCES})
if(MINGW)
    target_link_options(kasumi PRIVATE -municode)
endif()

if(POLICY CMP0218)
    cmake_policy(SET CMP0218 OLD)
endif()
set(CMAKE_WARN_DEPRECATED OFF)

include(FetchContent)

set(KASUMI_FETCHCONTENT_CACHE_DIR "" CACHE PATH
    "Optional directory storing pre-fetched FetchContent *-src trees")
if(KASUMI_FETCHCONTENT_CACHE_DIR)
    foreach(_fc_dep IN ITEMS
        reproc cpp_httplib nlohmann_json googletest utf8proc
        blake3 zstd sqlite_amalgamation monocypher tomlplusplus)
        set(_fc_src "${KASUMI_FETCHCONTENT_CACHE_DIR}/${_fc_dep}-src")
        if(EXISTS "${_fc_src}")
            string(TOUPPER "${_fc_dep}" _fc_upper)
            set(FETCHCONTENT_SOURCE_DIR_${_fc_upper} "${_fc_src}" CACHE PATH "" FORCE)
        endif()
    endforeach()
endif()

set(REPROC++ ON CACHE BOOL "" FORCE)
set(REPROC_TEST OFF CACHE BOOL "" FORCE)
set(REPROC_EXAMPLES OFF CACHE BOOL "" FORCE)
set(REPROC_INSTALL OFF CACHE BOOL "" FORCE)

set(HTTPLIB_USE_OPENSSL_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_USE_ZLIB_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_USE_BROTLI_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_USE_ZSTD_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_INSTALL OFF CACHE BOOL "" FORCE)
set(JSON_Install OFF CACHE BOOL "" FORCE)
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)

if(WIN32)
    set(HTTPLIB_USE_NON_BLOCKING_GETADDRINFO OFF CACHE BOOL "" FORCE)
endif()

include(CheckPIESupported)
check_pie_supported(OUTPUT_VARIABLE pie_check_output LANGUAGES C CXX)
set(CMAKE_POSITION_INDEPENDENT_CODE TRUE)

set(kasumi_ipo_enabled FALSE)
if(KASUMI_ENABLE_IPO AND NOT (CMAKE_CXX_COMPILER_ID MATCHES "GNU" AND WIN32))
    include(CheckIPOSupported)
    check_ipo_supported(RESULT ipo_supported)
    if(ipo_supported)
        set(kasumi_ipo_enabled TRUE)
        set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
        set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_DEBUG FALSE)
    endif()
endif()

FetchContent_Declare(
    reproc
    GIT_REPOSITORY https://github.com/DaanDeMeyer/reproc.git
    GIT_TAG 3179928ae7b085e41dfb846d987519fa7c12ffb3
    SYSTEM
)

FetchContent_Declare(
    cpp_httplib
    GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
    GIT_TAG d66d9a95997d51a8ba9822a611d1267757741535
    SYSTEM
)

FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG 55f93686c01528224f448c19128836e7df245f72
    SYSTEM
)

FetchContent_MakeAvailable(
    reproc
    cpp_httplib
    nlohmann_json
)

if(BUILD_TESTING)
    fetchcontent_declare(
        googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG f8d7d77c06936315286eb55f8de22cd23c188571
        SYSTEM
    )
    fetchcontent_makeavailable(googletest)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND TARGET gtest)
        check_cxx_compiler_flag("-Wno-character-conversion" KASUMI_HAS_NO_CHARACTER_CONVERSION)
        if(KASUMI_HAS_NO_CHARACTER_CONVERSION)
            target_compile_options(gtest PRIVATE -Wno-character-conversion)
        endif()
    endif()
endif()

set(UTF8PROC_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(UTF8PROC_INSTALL OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
    utf8proc
    URL https://github.com/JuliaStrings/utf8proc/archive/refs/tags/v2.11.3.tar.gz
    URL_HASH SHA256=abfed50b6d4da51345713661370290f4f4747263ee73dc90356299dfc7990c78
    DOWNLOAD_EXTRACT_TIMESTAMP true
    SYSTEM
)
FetchContent_MakeAvailable(utf8proc)

fetchcontent_declare(
    blake3
    GIT_REPOSITORY https://github.com/BLAKE3-team/BLAKE3.git
    GIT_TAG f3149ec5bb5449af877ba20377a11008ff499fa2
    SOURCE_SUBDIR c
    EXCLUDE_FROM_ALL
    SYSTEM
)
fetchcontent_makeavailable(blake3)

set(ZSTD_BUILD_STATIC ON CACHE BOOL "" FORCE)
set(ZSTD_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(ZSTD_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ZSTD_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(ZSTD_BUILD_CONTRIB OFF CACHE BOOL "" FORCE)
set(ZSTD_LEGACY_SUPPORT OFF CACHE BOOL "" FORCE)
set(ZSTD_MULTITHREAD_SUPPORT OFF CACHE BOOL "" FORCE)
fetchcontent_declare(
    zstd
    GIT_REPOSITORY https://github.com/facebook/zstd.git
    GIT_TAG f8745da6ff1ad1e7bab384bd1f9d742439278e99
    GIT_SHALLOW TRUE
    SOURCE_SUBDIR build/cmake
    EXCLUDE_FROM_ALL
    SYSTEM
)
fetchcontent_makeavailable(zstd)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "GNU")
    # Preserve zstd's assembler hardening flags outside GCC's LTO flag merge.
    set_property(TARGET libzstd_static PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
endif()

fetchcontent_declare(
    sqlite_amalgamation
    URL https://www.sqlite.org/2026/sqlite-amalgamation-3530400.zip
    URL_HASH SHA256=1e71ddf93849c6a6ecf58b827c0692073d2dd7ee40196158068f7b29f422e87d
    DOWNLOAD_EXTRACT_TIMESTAMP true
)
fetchcontent_makeavailable(sqlite_amalgamation)
add_library(kasumi_sqlite3 STATIC
    ${sqlite_amalgamation_SOURCE_DIR}/sqlite3.c
)
target_include_directories(kasumi_sqlite3 PUBLIC
    ${sqlite_amalgamation_SOURCE_DIR}
)
target_compile_definitions(kasumi_sqlite3 PRIVATE
    SQLITE_DQS=0
    SQLITE_DEFAULT_MEMSTATUS=0
    SQLITE_OMIT_LOAD_EXTENSION=1
    SQLITE_LIKE_DOESNT_MATCH_BLOBS=1
    SQLITE_MAX_EXPR_DEPTH=64
)
target_link_libraries(kasumi_sqlite3 PRIVATE kasumi_hardening)
if(CMAKE_C_COMPILER_ID MATCHES "GNU")
    target_compile_options(kasumi_sqlite3 PRIVATE -Wno-stringop-overread $<$<CONFIG:Release>:-O2>)
endif()

add_library(kasumi_state_storage STATIC
    src/state_storage/database.cpp
)

target_include_directories(
    kasumi_state_storage
    PUBLIC
    include
    PRIVATE
    ${PROJECT_SOURCE_DIR}/src
)

target_link_libraries(
    kasumi_state_storage
    PUBLIC
    kasumi_core
    kasumi_platform
    PRIVATE
    kasumi_sqlite3
    kasumi_warnings
    kasumi_release_optimizations
    kasumi_hardening
)

fetchcontent_declare(
    monocypher
    URL https://github.com/LoupVaillant/Monocypher/archive/ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f.zip
    URL_HASH SHA256=3f2a78032686ae8f085bd7892a890e932cf4f6ce42328214ce7aaf14d58b6c18
    DOWNLOAD_EXTRACT_TIMESTAMP true
    SYSTEM
)
fetchcontent_makeavailable(monocypher)

add_library(monocypher STATIC ${monocypher_SOURCE_DIR}/src/monocypher.c)
target_include_directories(monocypher PUBLIC ${monocypher_SOURCE_DIR}/src)
target_link_libraries(monocypher PRIVATE kasumi_hardening)

add_library(kasumi_platform STATIC
    src/platform/autostart.cpp
    src/platform/cancellation.cpp
    src/platform/clock.cpp
    src/platform/directory_watcher.cpp
    src/platform/durability.cpp
    src/platform/ffmpeg_thumbnail.cpp
    src/platform/file_fingerprint.cpp
    src/platform/folder_icon.cpp
    src/platform/machine.cpp
    src/platform/metadata.cpp
    src/platform/perf_trace.cpp
    src/platform/private_storage.cpp
    src/platform/profile_lock.cpp
    src/platform/random.cpp
    src/platform/secure_page.cpp
    src/platform/terminal.cpp
    src/platform/workspace.cpp
)

target_include_directories(
    kasumi_platform
    PUBLIC
    include
)

target_link_libraries(
    kasumi_platform
    PRIVATE
    monocypher
    utf8proc
    kasumi_warnings
    kasumi_release_optimizations
    kasumi_hardening
)

if(WIN32)
    target_sources(kasumi_platform PRIVATE src/platform/system_tray_win.cpp)
    target_link_libraries(
        kasumi_platform
        PRIVATE
        advapi32
        bcrypt
        gdi32
        ole32
        shell32
        user32
        windowscodecs
    )
else()
    target_sources(kasumi_platform PRIVATE src/platform/system_tray_linux.cpp)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_libraries(kasumi_platform PRIVATE ${CMAKE_DL_LIBS})
    endif()
endif()

target_link_libraries(
    kasumi_transport
    PRIVATE
    kasumi_crypto
    httplib::httplib
    nlohmann_json::nlohmann_json
    reproc++
    kasumi_platform
    kasumi_warnings
    kasumi_release_optimizations
    kasumi_hardening
)

add_library(kasumi_crypto STATIC
    src/crypto/content.cpp
    src/crypto/file_crypto.cpp
    src/crypto/key_derivation.cpp
    src/crypto/pack.cpp
    src/crypto/physical_hash.cpp
    src/crypto/secure_memory.cpp
)

target_include_directories(
    kasumi_crypto
    PUBLIC
    include
    PRIVATE
    ${zstd_SOURCE_DIR}/lib
)

target_link_libraries(
    kasumi_crypto
    PUBLIC
    kasumi_core
    PRIVATE
    kasumi_platform
    blake3
    libzstd_static
    monocypher
    kasumi_warnings
    kasumi_release_optimizations
    kasumi_hardening
)

fetchcontent_declare(
    tomlplusplus
    GIT_REPOSITORY https://github.com/marzer/tomlplusplus.git
    GIT_TAG 30172438cee64926dc41fdd9c11fb3ba5b2ba9de
    SYSTEM
)
fetchcontent_makeavailable(tomlplusplus)
if(KASUMI_FETCHCONTENT_CACHE_DIR)
    file(MAKE_DIRECTORY "${KASUMI_FETCHCONTENT_CACHE_DIR}")
    foreach(_fc_dep IN ITEMS
        reproc cpp_httplib nlohmann_json googletest utf8proc
        blake3 zstd sqlite_amalgamation monocypher tomlplusplus)
        set(_fc_cached "${KASUMI_FETCHCONTENT_CACHE_DIR}/${_fc_dep}-src")
        set(_fc_local "${CMAKE_BINARY_DIR}/_deps/${_fc_dep}-src")
        if(NOT EXISTS "${_fc_cached}" AND EXISTS "${_fc_local}")
            file(COPY "${_fc_local}" DESTINATION "${KASUMI_FETCHCONTENT_CACHE_DIR}")
        endif()
    endforeach()
endif()
set(CMAKE_WARN_DEPRECATED ON)

find_package(Python3 COMPONENTS Interpreter QUIET)
if(NOT Python3_Interpreter_FOUND)
    find_program(Python3_EXECUTABLE NAMES python3 python py REQUIRED)
endif()

set(WEBUI_GENERATOR "${PROJECT_SOURCE_DIR}/scripts/generate_webui_embedded.py")
set(WEBUI_DIST_DIR "${PROJECT_SOURCE_DIR}/web/dist")
set(WEBUI_EMBEDDED_HEADER "${PROJECT_BINARY_DIR}/generated/application/webui_embedded.hpp")
set(WEBUI_ENABLED_FLAG "0")
if(KASUMI_ENABLE_WEBUI)
    set(WEBUI_ENABLED_FLAG "1")
endif()

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${WEBUI_GENERATOR}"
)
if(EXISTS "${WEBUI_DIST_DIR}/index.html")
    file(GLOB_RECURSE WEBUI_DIST_FILES CONFIGURE_DEPENDS "${WEBUI_DIST_DIR}/*")
else()
    set(WEBUI_DIST_FILES "")
endif()

execute_process(
    COMMAND "${Python3_EXECUTABLE}" "${WEBUI_GENERATOR}"
            "--dist" "${WEBUI_DIST_DIR}"
            "--output" "${WEBUI_EMBEDDED_HEADER}"
            "--enabled" "${WEBUI_ENABLED_FLAG}"
    RESULT_VARIABLE WEBUI_GEN_RESULT
)
if(NOT WEBUI_GEN_RESULT EQUAL 0)
    message(FATAL_ERROR "Failed to generate ${WEBUI_EMBEDDED_HEADER}")
endif()

add_custom_command(
    OUTPUT "${WEBUI_EMBEDDED_HEADER}"
    COMMAND "${Python3_EXECUTABLE}" "${WEBUI_GENERATOR}"
            "--dist" "${WEBUI_DIST_DIR}"
            "--output" "${WEBUI_EMBEDDED_HEADER}"
            "--enabled" "${WEBUI_ENABLED_FLAG}"
    DEPENDS
        "${WEBUI_GENERATOR}"
        ${WEBUI_DIST_FILES}
    COMMENT "Generating embedded Web UI header"
    VERBATIM
)

add_library(kasumi_history_storage STATIC
    src/history_storage/activity.cpp
    src/history_storage/retention.cpp
    src/history_storage/history_storage.cpp
    src/history_storage/inventory.cpp
    src/history_storage/commit_cache.cpp
    src/history_storage/loading.cpp
    src/history_storage/reachability.cpp
    src/history_storage/content_reachability.cpp
    src/history_storage/maintenance_protocol.cpp
    src/history_storage/publication.cpp
    src/history_storage/cleanup.cpp
    src/history_storage/remote_layout.cpp
)

target_include_directories(kasumi_history_storage
    PUBLIC
    include
    PRIVATE
    ${PROJECT_SOURCE_DIR}/src
)

target_link_libraries(kasumi_history_storage
    PUBLIC
    kasumi_core
    kasumi_crypto
    kasumi_transport
    PRIVATE
    kasumi_platform
    monocypher
    kasumi_warnings
    kasumi_release_optimizations
    kasumi_hardening
)

add_library(kasumi_application STATIC
    src/application/local_roots.cpp
    src/application/observation/cache_contract.cpp
    src/application/observation/file_metadata.cpp
    src/application/observation/scanner.cpp
    src/application/observation/state.cpp
    src/application/observation/history.cpp
    src/application/sync/journal.cpp
    src/application/sync/mutation/mutation.cpp
    src/application/sync/mutation/detail.cpp
    src/application/sync/mutation/batch.cpp
    src/application/sync/mutation/transaction.cpp
    src/application/sync/metadata.cpp
    src/application/sync/publication.cpp
    src/application/sync/reobservation.cpp
    src/application/sync/coordinator/execute.cpp
    src/application/sync/coordinator/content_recovery.cpp
    src/application/sync/coordinator/download_execution.cpp
    src/application/sync/coordinator/downloads.cpp
    src/application/sync/coordinator/retention.cpp
    src/application/sync/coordinator/finalization.cpp
    src/application/sync/coordinator/materialization.cpp
    src/application/sync/coordinator/preparation.cpp
    src/application/sync/coordinator/publication.cpp
    src/application/sync/coordinator/publication_recovery.cpp
    src/application/sync/coordinator/recovery.cpp
    src/application/sync/coordinator/state.cpp
    src/application/sync/coordinator/upload_execution.cpp
    src/application/sync/coordinator/uploads.cpp
    src/application/sync/coordinator/workspace.cpp
    src/application/integrity/maintenance/maintenance.cpp
    src/application/integrity/maintenance/unknown_objects.cpp
    src/application/integrity/maintenance/garbage_collection.cpp
    src/application/integrity/repack/planner.cpp
    src/application/integrity/repack/repack.cpp
    src/application/inspection/content.cpp
    src/application/inspection/context.cpp
    src/application/inspection/destination.cpp
    src/application/inspection/inspect.cpp
    src/application/inspection/inventory_reports.cpp
    src/application/inspection/offline_recovery.cpp
    src/application/inspection/restore.cpp
    src/application/credentials.cpp
    src/application/concurrency.cpp
    src/application/remote_access.cpp
    src/application/conflicts.cpp
    src/application/environment.cpp
    src/application/execute.cpp
    src/application/ignore_tools.cpp
    src/application/profile.cpp
    src/application/profile/file_entry.cpp
    src/application/profile/local_inspection.cpp
    src/application/profile/connection.cpp
    src/application/use_cases/context/bootstrap.cpp
    src/application/use_cases/context/local_root.cpp
    src/application/use_cases/context/request.cpp
    src/application/use_cases/context/session.cpp
    src/application/use_cases/execution_result.cpp
    src/application/use_cases/maintenance.cpp
    src/application/use_cases/plan.cpp
    src/application/use_cases/sync.cpp
    src/application/use_cases/resolve_missing.cpp
)

target_include_directories(
    kasumi_application
    PUBLIC
    include
    PRIVATE
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src>
)

if(KASUMI_BUILD_JOURNAL_FAULT_TESTS)
    target_compile_definitions(kasumi_application PRIVATE KASUMI_JOURNAL_FAULT_TESTS)
endif()

target_link_libraries(kasumi_application
    PRIVATE
    kasumi_history_storage
    kasumi_runtime
    kasumi_core
    kasumi_transport
    kasumi_platform
    kasumi_crypto
    kasumi_state_storage
    blake3
    monocypher
    kasumi_warnings
    kasumi_release_optimizations
    kasumi_hardening
)

add_library(kasumi_daemon STATIC
    src/daemon/web/remote/routes.cpp
    src/daemon/web/local.cpp
    src/daemon/web/thumbnails.cpp
    src/daemon/web/jobs/jobs.cpp
    src/daemon/web/icons.cpp
    src/daemon/web/profiles.cpp
    src/daemon/web/auth.cpp
    src/daemon/web/settings.cpp
    src/daemon/web/static.cpp
    src/daemon/client/commands.cpp
    src/daemon/engine/engine.cpp
    src/daemon/error_classification.cpp
    src/daemon/event_log.cpp
    src/daemon/engine/profile_state.cpp
    src/daemon/engine/scheduler.cpp
    src/daemon/server.cpp
    src/daemon/engine/fast_poll.cpp
    src/daemon/ipc_security.cpp
    src/daemon/client/diagnostics.cpp
    src/daemon/client/profile_key.cpp
    "${WEBUI_EMBEDDED_HEADER}"
)

target_include_directories(kasumi_daemon
    PUBLIC include
    PRIVATE src "${PROJECT_BINARY_DIR}/generated"
)

target_compile_definitions(kasumi_daemon PRIVATE "KASUMI_VERSION=\"${PROJECT_VERSION}\"")

target_link_libraries(kasumi_daemon
    PUBLIC kasumi_application
    PRIVATE
    kasumi_core
    kasumi_crypto
    kasumi_history_storage
    kasumi_platform
    kasumi_runtime
    kasumi_state_storage
    kasumi_transport
    blake3
    httplib::httplib
    monocypher
    nlohmann_json::nlohmann_json
    reproc++
    kasumi_warnings
    kasumi_release_optimizations
    kasumi_hardening
)

add_library(kasumi_runtime STATIC
    src/runtime/machine.cpp
    src/runtime/paths.cpp
    src/runtime/profile.cpp
    src/runtime/resolver.cpp
    src/runtime/vault.cpp
)

target_include_directories(kasumi_runtime PUBLIC include)

target_link_libraries(kasumi_runtime
    PRIVATE
    kasumi_platform
    tomlplusplus::tomlplusplus
    monocypher
    kasumi_warnings
    kasumi_release_optimizations
    kasumi_hardening
)
if(WIN32)
    target_sources(kasumi_runtime PRIVATE src/runtime/vault_windows.cpp)
    target_link_libraries(kasumi_runtime PRIVATE advapi32)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(kasumi_runtime PRIVATE src/runtime/vault_linux.cpp)
    target_link_libraries(kasumi_runtime PRIVATE ${CMAKE_DL_LIBS})
endif()

set(I18N_GENERATOR "${PROJECT_SOURCE_DIR}/scripts/generate_i18n_embedded.py")
set(I18N_EMBEDDED_HEADER "${PROJECT_BINARY_DIR}/generated/cli/i18n_embedded.hpp")

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${PROJECT_SOURCE_DIR}/locales/en.json"
    "${PROJECT_SOURCE_DIR}/locales/pt-BR.json"
    "${PROJECT_SOURCE_DIR}/src/cli/i18n.hpp"
    "${I18N_GENERATOR}"
)

execute_process(
    COMMAND "${Python3_EXECUTABLE}" "${I18N_GENERATOR}"
            "--en" "${PROJECT_SOURCE_DIR}/locales/en.json"
            "--pt" "${PROJECT_SOURCE_DIR}/locales/pt-BR.json"
            "--header" "${PROJECT_SOURCE_DIR}/src/cli/i18n.hpp"
            "--output" "${I18N_EMBEDDED_HEADER}"
    RESULT_VARIABLE I18N_GEN_RESULT
)
if(NOT I18N_GEN_RESULT EQUAL 0)
    message(FATAL_ERROR "Failed to generate ${I18N_EMBEDDED_HEADER}")
endif()

add_custom_command(
    OUTPUT "${I18N_EMBEDDED_HEADER}"
    COMMAND "${Python3_EXECUTABLE}" "${I18N_GENERATOR}"
            "--en" "${PROJECT_SOURCE_DIR}/locales/en.json"
            "--pt" "${PROJECT_SOURCE_DIR}/locales/pt-BR.json"
            "--header" "${PROJECT_SOURCE_DIR}/src/cli/i18n.hpp"
            "--output" "${I18N_EMBEDDED_HEADER}"
    DEPENDS
        "${I18N_GENERATOR}"
        "${PROJECT_SOURCE_DIR}/locales/en.json"
        "${PROJECT_SOURCE_DIR}/locales/pt-BR.json"
        "${PROJECT_SOURCE_DIR}/src/cli/i18n.hpp"
    COMMENT "Generating embedded locale header"
    VERBATIM
)

add_library(kasumi_cli STATIC
    src/cli/app.cpp
    src/cli/completion.cpp
    src/cli/credentials.cpp
    src/cli/i18n.cpp
    src/cli/json_presenter.cpp
    src/cli/log_file.cpp
    src/cli/parser.cpp
    src/cli/presentation/inspection.cpp
    src/cli/presenter.cpp
    src/cli/wizard.cpp
    "${I18N_EMBEDDED_HEADER}"
)

target_include_directories(
    kasumi_cli
    PUBLIC
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_BINARY_DIR}/generated
    PRIVATE
    ${PROJECT_SOURCE_DIR}/src
)

target_link_libraries(
    kasumi_cli
    PUBLIC
    kasumi_application
    PRIVATE
    kasumi_crypto
    kasumi_daemon
    kasumi_history_storage
    kasumi_platform
    nlohmann_json::nlohmann_json
    kasumi_warnings
    kasumi_release_optimizations
    kasumi_hardening
)
if(WIN32)
    target_link_libraries(kasumi_cli PRIVATE shell32)
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND WIN32)
    target_link_libraries(kasumi_cli PRIVATE stdc++exp)
endif()

target_compile_definitions(kasumi_cli PRIVATE "KASUMI_VERSION=\"${PROJECT_VERSION}\"")

target_link_libraries(
    kasumi
    PRIVATE
    kasumi_cli
    kasumi_warnings
    kasumi_release_optimizations
    kasumi_hardening
)
if(MSVC)
    target_link_options(kasumi PRIVATE /MANIFEST:NO)
endif()

if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND WIN32)
    target_link_options(kasumi PRIVATE
        $<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:-static>
    )
endif()

set(KASUMI_FIRST_PARTY_TARGETS
    kasumi_core
    kasumi_transport
    kasumi_state_storage
    kasumi_history_storage
    kasumi_platform
    kasumi_crypto
    kasumi_application
    kasumi_daemon
    kasumi_runtime
    kasumi_cli
    kasumi
)

set_target_properties(${KASUMI_FIRST_PARTY_TARGETS} PROPERTIES POSITION_INDEPENDENT_CODE TRUE)

if(kasumi_ipo_enabled)
    set_target_properties(${KASUMI_FIRST_PARTY_TARGETS} PROPERTIES
        INTERPROCEDURAL_OPTIMIZATION TRUE
        INTERPROCEDURAL_OPTIMIZATION_DEBUG FALSE
    )
endif()

include(GNUInstallDirs)
install(
    TARGETS kasumi
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    COMPONENT kasumi
)
install(
    FILES
        ${PROJECT_SOURCE_DIR}/LICENSE
        ${PROJECT_SOURCE_DIR}/THIRD_PARTY_NOTICES.md
    DESTINATION ${CMAKE_INSTALL_DOCDIR}
    COMPONENT kasumi
)
if(UNIX AND NOT APPLE)
    install(
        FILES ${PROJECT_SOURCE_DIR}/packaging/linux/kasumi.desktop
        DESTINATION ${CMAKE_INSTALL_DATADIR}/applications
        COMPONENT kasumi
    )
endif()

set(CPACK_PACKAGE_NAME "kasumi")
set(CPACK_PACKAGE_VENDOR "auanK")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
    "Multi-device encrypted bidirectional file synchronization without a dedicated server")
set(CPACK_PACKAGE_HOMEPAGE_URL "https://github.com/auanK/kasumi")
set(CPACK_PACKAGE_CONTACT "auanK <https://github.com/auanK/kasumi>")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_RESOURCE_FILE_LICENSE "${PROJECT_SOURCE_DIR}/LICENSE")
set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")
set(CPACK_COMPONENTS_ALL kasumi)
set(CPACK_STRIP_FILES FALSE)

set(CPACK_DEB_COMPONENT_INSTALL ON)
set(CPACK_DEBIAN_PACKAGE_NAME "kasumi")
set(CPACK_DEBIAN_KASUMI_PACKAGE_NAME "kasumi")
set(CPACK_DEBIAN_PACKAGE_ARCHITECTURE "amd64")
set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_SUGGESTS "rclone, gnome-keyring, libsecret-1-0, ffmpeg")
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${PROJECT_SOURCE_DIR}/packaging/linux/deb/postinst")
set(CPACK_DEBIAN_KASUMI_FILE_NAME "kasumi-v${PROJECT_VERSION}-linux-x86_64.deb")

set(CPACK_RPM_COMPONENT_INSTALL ON)
set(CPACK_RPM_PACKAGE_NAME "kasumi")
set(CPACK_RPM_KASUMI_PACKAGE_NAME "kasumi")
set(CPACK_RPM_PACKAGE_ARCHITECTURE "x86_64")
set(CPACK_RPM_PACKAGE_LICENSE "GPL-3.0-only")
set(CPACK_RPM_PACKAGE_GROUP "Applications/Archiving")
set(CPACK_RPM_PACKAGE_URL "https://github.com/auanK/kasumi")
set(CPACK_RPM_PACKAGE_AUTOREQPROV "yes")
set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION
    "/usr"
    "/usr/bin"
    "/usr/share"
    "/usr/share/applications"
    "/usr/share/doc"
)
set(CPACK_RPM_POST_INSTALL_SCRIPT_FILE
    "${PROJECT_SOURCE_DIR}/packaging/linux/rpm/post.sh")
set(CPACK_RPM_KASUMI_FILE_NAME "kasumi-v${PROJECT_VERSION}-linux-x86_64.rpm")

include(CPack)

if(BUILD_TESTING)
    if(KASUMI_BUILD_SYSTEM_TESTS)
        find_program(KASUMI_RCLONE_EXECUTABLE NAMES rclone)
        if(NOT KASUMI_RCLONE_EXECUTABLE)
            message(FATAL_ERROR
                "KASUMI_BUILD_SYSTEM_TESTS=ON requires the rclone executable")
        endif()
    endif()
    add_subdirectory(tests)
endif()
