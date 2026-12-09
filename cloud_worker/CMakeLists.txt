include(FetchContent)

find_package(liboqs CONFIG QUIET)
if(TARGET OQS::oqs)
    set(PQC_OQS_TARGET OQS::oqs)
elseif(TARGET oqs)
    set(PQC_OQS_TARGET oqs)
else()
    find_library(OQS_LIBRARY NAMES oqs REQUIRED)
    find_path(OQS_INCLUDE_DIR NAMES oqs/oqs.h REQUIRED)
    add_library(pqc_oqs_imported UNKNOWN IMPORTED)
    set_target_properties(pqc_oqs_imported PROPERTIES
        IMPORTED_LOCATION "${OQS_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${OQS_INCLUDE_DIR}"
    )
    set(PQC_OQS_TARGET pqc_oqs_imported)
endif()

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

set(HTTPLIB_USE_OPENSSL_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_USE_ZLIB_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_USE_BROTLI_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_USE_ZSTD_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_COMPILE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_INSTALL OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
    cpp_httplib
    URL https://github.com/yhirose/cpp-httplib/archive/refs/tags/v0.70.0.tar.gz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
FetchContent_MakeAvailable(cpp_httplib)

add_library(pqc_worker_lib STATIC
    src/oqs_verifier.cpp
    src/classifier.cpp
    src/server.cpp
)

target_include_directories(pqc_worker_lib
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_include_directories(pqc_worker_lib
    SYSTEM PRIVATE
        ${cpp_httplib_SOURCE_DIR}
)

target_compile_definitions(pqc_worker_lib PRIVATE
    CPPHTTPLIB_THREAD_POOL_COUNT=8
    CPPHTTPLIB_ZLIB_SUPPORT
)

target_link_libraries(pqc_worker_lib
    PUBLIC
        pqc_shared
        ${PQC_OQS_TARGET}
        OpenSSL::Crypto
        Threads::Threads
)

pqc_enable_strict_warnings(pqc_worker_lib)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    # GCC 13/15 libstdc++ <regex> inside cpp-httplib emits false-positive -Wmaybe-uninitialized under ASan
    set_source_files_properties(src/server.cpp PROPERTIES COMPILE_OPTIONS "-Wno-maybe-uninitialized")
endif()

add_executable(pqc_worker src/main.cpp)
target_link_libraries(pqc_worker PRIVATE pqc_worker_lib)
pqc_enable_strict_warnings(pqc_worker)
