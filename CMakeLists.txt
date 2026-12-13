cmake_minimum_required(VERSION 3.20)
project(pqc_scanner VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(PQC_BUILD_EDGE "Build C++20 passive edge sensor" ON)
option(PQC_BUILD_WORKER "Build C++20 Cloud Run OQS verification worker" ON)
option(PQC_ENABLE_LIBPCAP "Enable libpcap live NIC capture in edge sensor" OFF)
option(PQC_BUILD_TESTS "Build GoogleTest suite" ON)
option(PQC_BUILD_FUZZERS "Build libFuzzer harnesses (Clang only)" OFF)

include(FetchContent)

find_package(nlohmann_json 3.11 QUIET)
if(NOT nlohmann_json_FOUND)
    FetchContent_Declare(
        nlohmann_json
        URL https://github.com/nlohmann/json/archive/refs/tags/v3.12.0.tar.gz
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    FetchContent_MakeAvailable(nlohmann_json)
endif()

find_package(ZLIB REQUIRED)

function(pqc_enable_strict_warnings target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /WX)
    else()
        target_compile_options(${target_name} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
endfunction()

add_subdirectory(shared)

if(PQC_BUILD_EDGE)
    add_subdirectory(edge_sensor)
endif()

if(PQC_BUILD_WORKER)
    add_subdirectory(cloud_worker)
endif()

if(PQC_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(PQC_BUILD_FUZZERS AND PQC_BUILD_EDGE)
    add_subdirectory(fuzz)
endif()
