cmake_minimum_required(VERSION 3.20)
project(WinCompat LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ============================================================================
# Core library
# ============================================================================
add_library(wincompat_core)

target_include_directories(wincompat_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(wincompat_core PUBLIC cxx_std_20)

target_sources(wincompat_core PRIVATE
    # --- CPU / runtime core (existing) ---
    src/cpu/Memory32.cpp
    src/cpu/Interpreter.cpp
    src/cpu/Registers.cpp
    src/runtime/ApiRegistry.cpp
    src/runtime/GuestApiDispatcher.cpp
    src/runtime/Win32Api.cpp
    src/runtime/PeLoader.cpp
    src/runtime/ThreadScheduler.cpp
    src/runtime/Tls.cpp
    src/runtime/ApcQueue.cpp
    src/runtime/SyncPrimitives.cpp
    src/runtime/VirtualFileSystem.cpp

    # --- Win32 API modules (wc-016 .. wc-026) ---
    src/runtime/Win32SystemApi.cpp
    src/runtime/Win32ThreadApi.cpp
    src/runtime/Win32FileApi.cpp
    src/runtime/Win32MemoryApi.cpp
    src/runtime/Win32TimeApi.cpp
    src/runtime/Win32ModuleApi.cpp
    src/runtime/Win32ProcessApi.cpp
    src/runtime/Win32ErrorApi.cpp
    src/runtime/Win32LocalApi.cpp
    src/runtime/Win32HeapApi.cpp
    src/runtime/Win32DebugApi.cpp
    src/runtime/Win32ProfileApi.cpp
    src/runtime/Win32NlsApi.cpp

    # --- wc-027: String / Console / Environment APIs ---
    src/runtime/InternalEncoding.cpp
    src/runtime/Win32StringApi.cpp
    src/runtime/Win32ConsoleApi.cpp
    src/runtime/Win32EnvironmentApi.cpp
)

target_compile_options(wincompat_core PRIVATE
    $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra -Wpedantic -Wconversion -Wshadow>
    $<$<CXX_COMPILER_ID:MSVC>:/W4 /permissive->
)

# ============================================================================
# Tests
# ============================================================================
include(CTest)
enable_testing()

# --- Existing tests (wc-016 .. wc-026) ---
add_executable(wincompat_cpu_tests tests/CpuTests.cpp)
target_link_libraries(wincompat_cpu_tests PRIVATE wincompat_core)
add_test(NAME wincompat_cpu_tests COMMAND wincompat_cpu_tests)

add_executable(wincompat_memory32_tests tests/Memory32Tests.cpp)
target_link_libraries(wincompat_memory32_tests PRIVATE wincompat_core)
add_test(NAME wincompat_memory32_tests COMMAND wincompat_memory32_tests)

add_executable(wincompat_pe_loader_tests tests/PeLoaderTests.cpp)
target_link_libraries(wincompat_pe_loader_tests PRIVATE wincompat_core)
add_test(NAME wincompat_pe_loader_tests COMMAND wincompat_pe_loader_tests)

add_executable(wincompat_thread_scheduler_tests tests/ThreadSchedulerTests.cpp)
target_link_libraries(wincompat_thread_scheduler_tests PRIVATE wincompat_core)
add_test(NAME wincompat_thread_scheduler_tests COMMAND wincompat_thread_scheduler_tests)

add_executable(wincompat_tls_tests tests/TlsTests.cpp)
target_link_libraries(wincompat_tls_tests PRIVATE wincompat_core)
add_test(NAME wincompat_tls_tests COMMAND wincompat_tls_tests)

add_executable(wincompat_apc_queue_tests tests/ApcQueueTests.cpp)
target_link_libraries(wincompat_apc_queue_tests PRIVATE wincompat_core)
add_test(NAME wincompat_apc_queue_tests COMMAND wincompat_apc_queue_tests)

add_executable(wincompat_sync_primitives_tests tests/SyncPrimitivesTests.cpp)
target_link_libraries(wincompat_sync_primitives_tests PRIVATE wincompat_core)
add_test(NAME wincompat_sync_primitives_tests COMMAND wincompat_sync_primitives_tests)

add_executable(wincompat_virtual_file_system_tests tests/VirtualFileSystemTests.cpp)
target_link_libraries(wincompat_virtual_file_system_tests PRIVATE wincompat_core)
add_test(NAME wincompat_virtual_file_system_tests COMMAND wincompat_virtual_file_system_tests)

add_executable(wincompat_win32_system_api_tests tests/Win32SystemApiTests.cpp)
target_link_libraries(wincompat_win32_system_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_system_api_tests COMMAND wincompat_win32_system_api_tests)

add_executable(wincompat_win32_thread_api_tests tests/Win32ThreadApiTests.cpp)
target_link_libraries(wincompat_win32_thread_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_thread_api_tests COMMAND wincompat_win32_thread_api_tests)

add_executable(wincompat_win32_file_api_tests tests/Win32FileApiTests.cpp)
target_link_libraries(wincompat_win32_file_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_file_api_tests COMMAND wincompat_win32_file_api_tests)

add_executable(wincompat_win32_memory_api_tests tests/Win32MemoryApiTests.cpp)
target_link_libraries(wincompat_win32_memory_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_memory_api_tests COMMAND wincompat_win32_memory_api_tests)

add_executable(wincompat_win32_time_api_tests tests/Win32TimeApiTests.cpp)
target_link_libraries(wincompat_win32_time_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_time_api_tests COMMAND wincompat_win32_time_api_tests)

add_executable(wincompat_win32_module_api_tests tests/Win32ModuleApiTests.cpp)
target_link_libraries(wincompat_win32_module_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_module_api_tests COMMAND wincompat_win32_module_api_tests)

add_executable(wincompat_win32_process_api_tests tests/Win32ProcessApiTests.cpp)
target_link_libraries(wincompat_win32_process_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_process_api_tests COMMAND wincompat_win32_process_api_tests)

add_executable(wincompat_win32_error_api_tests tests/Win32ErrorApiTests.cpp)
target_link_libraries(wincompat_win32_error_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_error_api_tests COMMAND wincompat_win32_error_api_tests)

add_executable(wincompat_win32_local_api_tests tests/Win32LocalApiTests.cpp)
target_link_libraries(wincompat_win32_local_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_local_api_tests COMMAND wincompat_win32_local_api_tests)

add_executable(wincompat_win32_heap_api_tests tests/Win32HeapApiTests.cpp)
target_link_libraries(wincompat_win32_heap_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_heap_api_tests COMMAND wincompat_win32_heap_api_tests)

add_executable(wincompat_win32_debug_api_tests tests/Win32DebugApiTests.cpp)
target_link_libraries(wincompat_win32_debug_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_debug_api_tests COMMAND wincompat_win32_debug_api_tests)

add_executable(wincompat_win32_profile_api_tests tests/Win32ProfileApiTests.cpp)
target_link_libraries(wincompat_win32_profile_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_profile_api_tests COMMAND wincompat_win32_profile_api_tests)

add_executable(wincompat_win32_nls_api_tests tests/Win32NlsApiTests.cpp)
target_link_libraries(wincompat_win32_nls_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_nls_api_tests COMMAND wincompat_win32_nls_api_tests)

# --- wc-027: String / Console / Environment API tests ---
add_executable(wincompat_encoding_standalone_tests
    tests/standalone/EncodingStandaloneTests.cpp
    src/runtime/InternalEncoding.cpp
)
target_include_directories(wincompat_encoding_standalone_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_features(wincompat_encoding_standalone_tests PRIVATE cxx_std_20)
add_test(NAME wincompat_encoding_standalone_tests
         COMMAND wincompat_encoding_standalone_tests)

add_executable(wincompat_win32_string_api_tests tests/Win32StringApiTests.cpp)
target_link_libraries(wincompat_win32_string_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_string_api_tests
         COMMAND wincompat_win32_string_api_tests)

add_executable(wincompat_win32_console_api_tests tests/Win32ConsoleApiTests.cpp)
target_link_libraries(wincompat_win32_console_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_console_api_tests
         COMMAND wincompat_win32_console_api_tests)

add_executable(wincompat_win32_environment_api_tests
    tests/Win32EnvironmentApiTests.cpp)
target_link_libraries(wincompat_win32_environment_api_tests PRIVATE wincompat_core)
add_test(NAME wincompat_win32_environment_api_tests
         COMMAND wincompat_win32_environment_api_tests)

# --- Warning settings for all test targets ---
set(wc027_test_targets
    wincompat_encoding_standalone_tests
    wincompat_win32_string_api_tests
    wincompat_win32_console_api_tests
    wincompat_win32_environment_api_tests
)

foreach(target IN ITEMS ${wc027_test_targets})
    target_compile_options(${target} PRIVATE
        $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra -Wpedantic -Wconversion -Wshadow>
        $<$<CXX_COMPILER_ID:MSVC>:/W4 /permissive->
    )
endforeach()
