include(FetchContent)

find_package(GTest QUIET)
if(NOT GTest_FOUND)
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    FetchContent_MakeAvailable(googletest)
endif()

set(PQC_TEST_SOURCES
    test_classifier.cpp
)

if(PQC_BUILD_EDGE)
    list(APPEND PQC_TEST_SOURCES
        test_tls_parser.cpp
        test_batcher.cpp
    )
endif()

if(PQC_BUILD_WORKER)
    list(APPEND PQC_TEST_SOURCES
        test_oqs_verifier.cpp
    )
endif()

if(PQC_BUILD_EDGE AND PQC_BUILD_WORKER)
    list(APPEND PQC_TEST_SOURCES
        test_e2e_loopback.cpp
    )
endif()

add_executable(pqc_tests ${PQC_TEST_SOURCES})

target_link_libraries(pqc_tests
    PRIVATE
        GTest::gtest_main
        pqc_shared
)

if(PQC_BUILD_EDGE)
    target_link_libraries(pqc_tests PRIVATE pqc_edge_lib)
endif()

if(PQC_BUILD_WORKER)
    target_link_libraries(pqc_tests PRIVATE pqc_worker_lib)
endif()

pqc_enable_strict_warnings(pqc_tests)
add_test(NAME pqc_tests COMMAND pqc_tests)
