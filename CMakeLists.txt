cmake_minimum_required(VERSION 3.20)
project(WinCompat LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(WINCOMPAT_ENABLE_SANITIZERS
    "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

if(WINCOMPAT_ENABLE_SANITIZERS)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        add_compile_options(
            -fsanitize=address,undefined
            -fno-omit-frame-pointer
            -fno-sanitize-recover=all
        )
        add_link_options(
            -fsanitize=address,undefined
            -fno-omit-frame-pointer
            -fno-sanitize-recover=all
        )
    else()
        message(FATAL_ERROR
            "WINCOMPAT_ENABLE_SANITIZERS requires Clang or GCC")
    endif()
endif()

add_library(wincompat_core
    src/pe/PEParser.cpp
    src/pe/PEImage.cpp
)
target_include_directories(wincompat_core PUBLIC include)

if(MSVC)
    target_compile_options(wincompat_core PRIVATE /W4 /WX)
else()
    target_compile_options(wincompat_core PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(wincompat_tests tests/PEParserTests.cpp)
    target_link_libraries(wincompat_tests PRIVATE wincompat_core)
    add_test(NAME wincompat_tests COMMAND wincompat_tests)
endif()
