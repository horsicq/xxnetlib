cmake_minimum_required(VERSION 3.20)

project(xxnetlib
    VERSION 0.1.0
    DESCRIPTION "Pure C network library: HTTP/HTTPS client, URLs, sockets, multipart"
    LANGUAGES C
)

include(GNUInstallDirs)

set(_xxnetlib_top_level OFF)
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    set(_xxnetlib_top_level ON)
endif()

if(WIN32)
    set(_xxnetlib_default_winhttp ON)
    set(_xxnetlib_default_curl OFF)
else()
    set(_xxnetlib_default_winhttp OFF)
    set(_xxnetlib_default_curl ON)
endif()

option(BUILD_SHARED_LIBS "Build xxnetlib as a shared library" OFF)
option(XXNETLIB_WITH_WINHTTP "Build the WinHTTP backend (Windows)" ${_xxnetlib_default_winhttp})
option(XXNETLIB_WITH_CURL "Build the libcurl backend; libcurl is loaded at run time, not linked" ${_xxnetlib_default_curl})
option(XXNETLIB_BUILD_TESTS "Build the xxnetlib tests" ${_xxnetlib_top_level})
option(XXNETLIB_BUILD_TESTKIT "Build the local HTTP test server even when xxnetlib's own tests are disabled" ${XXNETLIB_BUILD_TESTS})
option(XXNETLIB_BUILD_CLI "Build the xxnet command-line client" ${_xxnetlib_top_level})
option(XXNETLIB_ONLINE_TESTS "Also register tests that need internet access" OFF)
option(XXNETLIB_INSTALL "Generate install rules" ${_xxnetlib_top_level})

if(XXNETLIB_WITH_WINHTTP AND NOT WIN32)
    message(FATAL_ERROR "XXNETLIB_WITH_WINHTTP needs Windows")
endif()

# --- xxfclib -----------------------------------------------------------------
# A parent that already defines xxfclib::xxfclib (another xx* library, or an
# application) shares it; otherwise the sibling source tree is added here.
set(XXNETLIB_XXFCLIB_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xxfclib" CACHE PATH "Path to the xxfclib source tree")

# The xxfclib target to link. A parent that links a narrower xxfclib archive
# (for example xxfclib::die_engine, which already holds every module this
# library uses: buf, data, io, json, list, memory, pd, rt, strings) names it
# here, so its programs do not end up with two archives built from the same
# sources. It must exist before this directory is added.
set(XXNETLIB_XXFCLIB_TARGET "xxfclib::xxfclib" CACHE STRING "xxfclib target that xxnetlib links")

if(NOT XXNETLIB_XXFCLIB_TARGET STREQUAL "xxfclib::xxfclib")
    if(NOT TARGET ${XXNETLIB_XXFCLIB_TARGET})
        message(FATAL_ERROR "XXNETLIB_XXFCLIB_TARGET names '${XXNETLIB_XXFCLIB_TARGET}', which is not a target")
    endif()
elseif(NOT TARGET xxfclib::xxfclib)
    if(NOT EXISTS "${XXNETLIB_XXFCLIB_SOURCE_DIR}/CMakeLists.txt")
        message(FATAL_ERROR "xxfclib was not found at ${XXNETLIB_XXFCLIB_SOURCE_DIR}")
    endif()
    set(XXFC_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(XXFC_BUILD_SAMPLES OFF CACHE BOOL "" FORCE)
    add_subdirectory("${XXNETLIB_XXFCLIB_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/_deps/xxfclib" EXCLUDE_FROM_ALL)
endif()

# --- Library -----------------------------------------------------------------
set(XXNETLIB_PUBLIC_HEADERS
    include/xxnetlib/xxnetlib.h
    include/xxnetlib/xx_net_defs.h
    include/xxnetlib/xx_net_encode.h
    include/xxnetlib/xx_net_headers.h
    include/xxnetlib/xx_net_http.h
    include/xxnetlib/xx_net_json.h
    include/xxnetlib/xx_net_multipart.h
    include/xxnetlib/xx_net_socket.h
    include/xxnetlib/xx_net_url.h
)

add_library(xxnetlib
    ${XXNETLIB_PUBLIC_HEADERS}
    src/xx_net_internal.h
    src/xx_net.c
    src/xx_net_encode.c
    src/xx_net_headers.c
    src/xx_net_http.c
    src/xx_net_json.c
    src/xx_net_multipart.c
    src/xx_net_socket.c
    src/xx_net_url.c
    src/platforms/xx_net_native.c
)
add_library(xxnetlib::xxnetlib ALIAS xxnetlib)

if(XXNETLIB_WITH_WINHTTP)
    target_sources(xxnetlib PRIVATE src/platforms/xx_net_winhttp.c)
    target_compile_definitions(xxnetlib PRIVATE XXNETLIB_WITH_WINHTTP)
endif()

if(XXNETLIB_WITH_CURL)
    target_sources(xxnetlib PRIVATE src/platforms/xx_net_curl.c)
    target_compile_definitions(xxnetlib PRIVATE XXNETLIB_WITH_CURL)
endif()

target_include_directories(xxnetlib PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
# The public headers expose xxfclib types (xx_buf_t, xx_io_device, xx_pd_struct).
target_link_libraries(xxnetlib PUBLIC ${XXNETLIB_XXFCLIB_TARGET})
target_compile_definitions(xxnetlib PRIVATE XXNETLIB_BUILDING_LIBRARY)
target_compile_features(xxnetlib PUBLIC c_std_11)
set_target_properties(xxnetlib PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
)

get_target_property(_xxnetlib_type xxnetlib TYPE)
if(_xxnetlib_type STREQUAL "STATIC_LIBRARY")
    target_compile_definitions(xxnetlib PUBLIC XXNETLIB_STATIC)
else()
    set_target_properties(xxnetlib PROPERTIES C_VISIBILITY_PRESET hidden)
endif()

if(WIN32)
    target_link_libraries(xxnetlib PRIVATE ws2_32 bcrypt)
    if(XXNETLIB_WITH_WINHTTP)
        target_link_libraries(xxnetlib PRIVATE winhttp)
    endif()
else()
    find_package(Threads REQUIRED)
    target_link_libraries(xxnetlib PRIVATE Threads::Threads)
    if(XXNETLIB_WITH_CURL AND CMAKE_DL_LIBS)
        target_link_libraries(xxnetlib PRIVATE ${CMAKE_DL_LIBS})
    endif()
endif()

if(MSVC)
    target_compile_options(xxnetlib PRIVATE /W4 /utf-8)
    target_compile_definitions(xxnetlib PRIVATE _CRT_SECURE_NO_WARNINGS _WINSOCK_DEPRECATED_NO_WARNINGS)
else()
    target_compile_options(xxnetlib PRIVATE -Wall -Wextra -Wpedantic)
    # POSIX names (getaddrinfo, nanosleep) under -std=c11.
    target_compile_definitions(xxnetlib PRIVATE _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE _DARWIN_C_SOURCE)
endif()

# --- Test kit: a local HTTP server for offline tests -------------------------
if(XXNETLIB_BUILD_TESTKIT OR XXNETLIB_BUILD_TESTS)
    add_library(xxnetlib_testkit STATIC
        tests/support/xx_net_test_server.c
        tests/support/xx_net_test_server.h
        tests/support/xx_net_check.h
    )
    add_library(xxnetlib::testkit ALIAS xxnetlib_testkit)
    target_include_directories(xxnetlib_testkit PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/tests/support")
    target_link_libraries(xxnetlib_testkit PUBLIC xxnetlib::xxnetlib)
    set_target_properties(xxnetlib_testkit PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    if(WIN32)
        target_compile_definitions(xxnetlib_testkit PRIVATE _CRT_SECURE_NO_WARNINGS)
    else()
        target_link_libraries(xxnetlib_testkit PUBLIC Threads::Threads)
        target_compile_definitions(xxnetlib_testkit PRIVATE _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE _DARWIN_C_SOURCE)
    endif()
endif()

# --- Tests -------------------------------------------------------------------
if(XXNETLIB_BUILD_TESTS)
    enable_testing()
    foreach(_suite url encode json multipart http)
        add_executable(xxnetlib_test_${_suite} tests/test_${_suite}.c)
        target_link_libraries(xxnetlib_test_${_suite} PRIVATE xxnetlib::testkit)
        set_target_properties(xxnetlib_test_${_suite} PROPERTIES C_STANDARD 11)
        if(MSVC)
            target_compile_definitions(xxnetlib_test_${_suite} PRIVATE _CRT_SECURE_NO_WARNINGS)
        endif()
        add_test(NAME xxnetlib_${_suite} COMMAND xxnetlib_test_${_suite})
    endforeach()
    set_tests_properties(xxnetlib_http PROPERTIES TIMEOUT 300)

    if(XXNETLIB_ONLINE_TESTS)
        add_executable(xxnetlib_test_online tests/test_online.c)
        target_link_libraries(xxnetlib_test_online PRIVATE xxnetlib::testkit)
        add_test(NAME xxnetlib_online COMMAND xxnetlib_test_online)
        set_tests_properties(xxnetlib_online PROPERTIES TIMEOUT 300 LABELS online)
    endif()
endif()

# --- Command-line client -----------------------------------------------------
if(XXNETLIB_BUILD_CLI AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/xxnet_cli.c")
    add_executable(xxnet tools/xxnet_cli.c)
    target_link_libraries(xxnet PRIVATE xxnetlib::xxnetlib)
    if(MSVC)
        target_compile_definitions(xxnet PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
    if(XXNETLIB_INSTALL)
        install(TARGETS xxnet RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    endif()
    if(XXNETLIB_BUILD_TESTS)
        add_test(NAME xxnetlib_cli COMMAND ${CMAKE_COMMAND}
            "-DXXNET=$<TARGET_FILE:xxnet>" -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli.cmake")
    endif()
endif()

# --- Install -----------------------------------------------------------------
if(XXNETLIB_INSTALL)
    install(TARGETS xxnetlib
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
    install(DIRECTORY include/xxnetlib DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    install(FILES LICENSE README.md DESTINATION ${CMAKE_INSTALL_DOCDIR} OPTIONAL)
    install(FILES docs/BUILD.md DESTINATION ${CMAKE_INSTALL_DOCDIR}/docs)
endif()
