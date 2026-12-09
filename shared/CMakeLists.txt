add_library(pqc_shared STATIC
    src/constants.cpp
    src/wire_models.cpp
    src/gzip.cpp
)

target_include_directories(pqc_shared
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(pqc_shared
    PUBLIC
        nlohmann_json::nlohmann_json
        ZLIB::ZLIB
)

pqc_enable_strict_warnings(pqc_shared)
