cmake_minimum_required(VERSION 3.16)
project(uds_iso_tp_server VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(UDS_BUILD_TESTS "Build the host tests, fuzz drivers and tools" ON)
option(UDS_SANITIZE "Build with address and undefined-behaviour sanitizers" OFF)
option(UDS_LIBFUZZER "Build the libFuzzer targets (clang only)" OFF)

if(UDS_LIBFUZZER)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "UDS_LIBFUZZER needs clang")
    endif()
    add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

function(uds_warnings target)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wcast-qual
            -Wstrict-prototypes -Wmissing-prototypes -Werror)
    elseif(MSVC)
        target_compile_options(${target} PRIVATE /W4 /WX)
    endif()
    if(UDS_SANITIZE AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(${target} PRIVATE -fsanitize=address,undefined)
    endif()
endfunction()

add_library(uds src/isotp.c src/uds_server.c src/uds_node.c src/uds_key.c src/sha256.c src/crc32.c)
target_include_directories(uds PUBLIC include PRIVATE src)
uds_warnings(uds)

if(UDS_BUILD_TESTS)
    enable_testing()

    add_executable(uds_keycalc tools/uds_keycalc.c)
    target_link_libraries(uds_keycalc PRIVATE uds)
    uds_warnings(uds_keycalc)

    add_library(uds_sim STATIC tests/sim.c)
    target_include_directories(uds_sim PUBLIC tests src)
    target_link_libraries(uds_sim PUBLIC uds)
    uds_warnings(uds_sim)

    foreach(name isotp uds e2e crypto)
        add_executable(test_${name} tests/test_${name}.c)
        target_link_libraries(test_${name} PRIVATE uds_sim)
        uds_warnings(test_${name})
        add_test(NAME ${name} COMMAND test_${name})
    endforeach()

    # The libFuzzer targets also run under ctest with seeded random inputs.
    foreach(name uds isotp)
        add_executable(fuzz_${name}_random tests/fuzz_driver.c fuzz/fuzz_${name}.c)
        target_link_libraries(fuzz_${name}_random PRIVATE uds_sim)
        uds_warnings(fuzz_${name}_random)
        add_test(NAME fuzz_${name} COMMAND fuzz_${name}_random 20000)
        if(UDS_LIBFUZZER)
            add_executable(fuzz_${name} fuzz/fuzz_${name}.c)
            target_link_libraries(fuzz_${name} PRIVATE uds_sim)
            target_link_options(fuzz_${name} PRIVATE -fsanitize=fuzzer)
        endif()
    endforeach()

    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_FOUND)
        add_test(NAME key_python
                 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e_key.py $<TARGET_FILE:uds_keycalc>)
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(uds_ecu_socketcan examples/socketcan/uds_ecu_socketcan.c)
        target_link_libraries(uds_ecu_socketcan PRIVATE uds)
        uds_warnings(uds_ecu_socketcan)
    endif()
endif()
