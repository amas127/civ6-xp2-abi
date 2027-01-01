cmake_minimum_required(VERSION 3.20)

project(civ6_xp2_abi
    VERSION 0.1.0
    DESCRIPTION "Clean-room C++20 ABI definitions for Civilization VI: Gathering Storm single-player modding interoperability"
    LANGUAGES CXX
)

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
    add_executable(test_civ6_xp2_abi tests/test_abi.cpp)
    target_link_libraries(test_civ6_xp2_abi PRIVATE civ6_xp2_abi)
    if(MSVC)
        target_compile_options(test_civ6_xp2_abi PRIVATE /W4 /WX /EHs-c-)
    else()
        target_compile_options(test_civ6_xp2_abi PRIVATE -Wall -Wextra -Werror -fno-exceptions)
    endif()
    add_test(NAME civ6_xp2_abi_tests COMMAND test_civ6_xp2_abi)
endif()
