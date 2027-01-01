cmake_minimum_required(VERSION 3.20)

project(civ6_xp2_abi
    VERSION 0.1.0
    DESCRIPTION "Clean-room C++20 ABI definitions for Civilization VI: Gathering Storm single-player modding interoperability"
    LANGUAGES CXX
)

if(DEFINED CMAKE_CXX_STANDARD AND NOT CMAKE_CXX_STANDARD STREQUAL "")
    if(CMAKE_CXX_STANDARD LESS 20)
        message(FATAL_ERROR "civ6_xp2_abi requires CMAKE_CXX_STANDARD >= 20 (got ${CMAKE_CXX_STANDARD})")
    endif()
else()
    set(CMAKE_CXX_STANDARD 20)
endif()
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(civ6_xp2_abi INTERFACE)
add_library(civ6_xp2_abi::civ6_xp2_abi ALIAS civ6_xp2_abi)

target_compile_features(civ6_xp2_abi INTERFACE cxx_std_20)
target_include_directories(civ6_xp2_abi INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

option(CIV6_XP2_ABI_BUILD_TESTS "Build civ6-xp2-abi standalone tests" OFF)

if(CIV6_XP2_ABI_BUILD_TESTS)
    enable_testing()

    function(civ6_xp2_abi_configure_test_target target_name)
        target_link_libraries(${target_name} PRIVATE civ6_xp2_abi)
        set_target_properties(${target_name} PROPERTIES
            CXX_STANDARD_REQUIRED ON
            CXX_EXTENSIONS OFF
        )
        if(MSVC)
            target_compile_options(${target_name} PRIVATE /W4 /WX /permissive- /EHs-c-)
        else()
            target_compile_options(${target_name} PRIVATE -Wall -Wextra -Werror -Wpedantic -fno-exceptions)
        endif()
    endfunction()

    # Core layout, constant, and CRC-32 unit test suite.
    add_executable(test_civ6_xp2_abi tests/test_abi.cpp)
    civ6_xp2_abi_configure_test_target(test_civ6_xp2_abi)
    add_test(NAME civ6_xp2_abi_tests COMMAND test_civ6_xp2_abi)

    # Per-header standalone compilation hygiene targets.
    add_library(civ6_xp2_abi_standalone_civ_hash OBJECT tests/standalone_civ_hash.cpp)
    civ6_xp2_abi_configure_test_target(civ6_xp2_abi_standalone_civ_hash)

    add_library(civ6_xp2_abi_standalone_abi OBJECT tests/standalone_abi.cpp)
    civ6_xp2_abi_configure_test_target(civ6_xp2_abi_standalone_abi)

    add_library(civ6_xp2_abi_standalone_offsets OBJECT tests/standalone_offsets.cpp)
    civ6_xp2_abi_configure_test_target(civ6_xp2_abi_standalone_offsets)

    add_library(civ6_xp2_abi_standalone_host_abi OBJECT tests/standalone_host_abi.cpp)
    civ6_xp2_abi_configure_test_target(civ6_xp2_abi_standalone_host_abi)

    add_library(civ6_xp2_abi_standalone_rvas OBJECT tests/standalone_rvas.cpp)
    civ6_xp2_abi_configure_test_target(civ6_xp2_abi_standalone_rvas)

    # Multi-TU ODR test (two TUs including all 5 headers in opposite orders).
    add_library(civ6_xp2_abi_odr_tu1 OBJECT tests/odr_tu1.cpp)
    civ6_xp2_abi_configure_test_target(civ6_xp2_abi_odr_tu1)

    add_library(civ6_xp2_abi_odr_tu2 OBJECT tests/odr_tu2.cpp)
    civ6_xp2_abi_configure_test_target(civ6_xp2_abi_odr_tu2)

    add_executable(test_civ6_xp2_abi_odr
        $<TARGET_OBJECTS:civ6_xp2_abi_odr_tu1>
        $<TARGET_OBJECTS:civ6_xp2_abi_odr_tu2>
    )
    civ6_xp2_abi_configure_test_target(test_civ6_xp2_abi_odr)
    add_test(NAME civ6_xp2_abi_odr COMMAND test_civ6_xp2_abi_odr)

    # Zero-static-initializer / zero-TLS check on compiled object files.
    find_package(Python3 COMPONENTS Interpreter QUIET)
    set(_civ6_inspect_tool "")
    if(MSVC)
        get_filename_component(_civ6_msvc_dir "${CMAKE_CXX_COMPILER}" DIRECTORY)
        find_program(CIV6_XP2_ABI_DUMPBIN NAMES dumpbin HINTS "${_civ6_msvc_dir}")
        if(CIV6_XP2_ABI_DUMPBIN)
            set(_civ6_inspect_tool "${CIV6_XP2_ABI_DUMPBIN}")
        else()
            find_program(CIV6_XP2_ABI_OBJDUMP NAMES objdump llvm-objdump)
            if(CIV6_XP2_ABI_OBJDUMP)
                set(_civ6_inspect_tool "${CIV6_XP2_ABI_OBJDUMP}")
            endif()
        endif()
    elseif(WIN32 OR MINGW)
        if(CMAKE_OBJDUMP AND EXISTS "${CMAKE_OBJDUMP}")
            set(_civ6_inspect_tool "${CMAKE_OBJDUMP}")
        else()
            find_program(CIV6_XP2_ABI_OBJDUMP NAMES x86_64-w64-mingw32-objdump objdump llvm-objdump)
            if(CIV6_XP2_ABI_OBJDUMP)
                set(_civ6_inspect_tool "${CIV6_XP2_ABI_OBJDUMP}")
            endif()
        endif()
    else()
        find_program(CIV6_XP2_ABI_READELF NAMES readelf llvm-readelf)
        if(CIV6_XP2_ABI_READELF)
            set(_civ6_inspect_tool "${CIV6_XP2_ABI_READELF}")
        elseif(CMAKE_OBJDUMP AND EXISTS "${CMAKE_OBJDUMP}")
            set(_civ6_inspect_tool "${CMAKE_OBJDUMP}")
        else()
            find_program(CIV6_XP2_ABI_OBJDUMP NAMES objdump llvm-objdump)
            if(CIV6_XP2_ABI_OBJDUMP)
                set(_civ6_inspect_tool "${CIV6_XP2_ABI_OBJDUMP}")
            endif()
        endif()
    endif()

    if(Python3_Interpreter_FOUND AND _civ6_inspect_tool)
        add_test(
            NAME civ6_xp2_abi_zero_init
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_zero_init.py"
                --tool "${_civ6_inspect_tool}"
                --verbose
                $<TARGET_OBJECTS:civ6_xp2_abi_standalone_civ_hash>
                $<TARGET_OBJECTS:civ6_xp2_abi_standalone_abi>
                $<TARGET_OBJECTS:civ6_xp2_abi_standalone_offsets>
                $<TARGET_OBJECTS:civ6_xp2_abi_standalone_host_abi>
                $<TARGET_OBJECTS:civ6_xp2_abi_standalone_rvas>
                $<TARGET_OBJECTS:civ6_xp2_abi_odr_tu1>
                $<TARGET_OBJECTS:civ6_xp2_abi_odr_tu2>
        )
    endif()
endif()
