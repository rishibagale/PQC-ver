add_library(pqc_edge_lib STATIC
    src/tls_parser.cpp
    src/tcp_reassembler.cpp
    src/pcap_reader.cpp
    src/async_batcher.cpp
)

target_include_directories(pqc_edge_lib
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

find_package(CURL REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(Threads REQUIRED)

target_link_libraries(pqc_edge_lib
    PUBLIC
        pqc_shared
        CURL::libcurl
        SQLite::SQLite3
        Threads::Threads
)

if(PQC_ENABLE_LIBPCAP)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(PCAP REQUIRED libpcap)
    target_compile_definitions(pqc_edge_lib PUBLIC PQC_HAS_LIBPCAP=1)
    target_include_directories(pqc_edge_lib PRIVATE ${PCAP_INCLUDE_DIRS})
    target_link_libraries(pqc_edge_lib PRIVATE ${PCAP_LIBRARIES})
endif()

pqc_enable_strict_warnings(pqc_edge_lib)

add_executable(pqc_edge src/main.cpp)
target_link_libraries(pqc_edge PRIVATE pqc_edge_lib)
pqc_enable_strict_warnings(pqc_edge)
