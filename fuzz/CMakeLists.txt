add_library(pqc_fuzz_config INTERFACE)
target_link_options(pqc_fuzz_config INTERFACE -fsanitize=fuzzer,address,undefined)

foreach(target fuzz_tls_parser fuzz_der_cert fuzz_gzip_json)
    add_executable(${target} ${target}.cpp)
    target_link_libraries(${target}
        PRIVATE
            pqc_edge_lib
            pqc_shared
            pqc_fuzz_config
    )
    pqc_enable_strict_warnings(${target})
endforeach()
