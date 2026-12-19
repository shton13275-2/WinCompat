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
    src/platform/GuiBridge.cpp
    src/platform/WinCompatCAPI.cpp
    src/pe/PEParser.cpp
    src/pe/PEImage.cpp
    src/pe/PELoader.cpp
    src/pe/PELoader64.cpp
    src/runtime/ApiRegistry.cpp
    src/runtime/ImportBinder.cpp
    src/runtime/ImportBinder64.cpp
    src/runtime/GuestModuleManager64.cpp
    src/runtime/GuestPebLoaderLists64.cpp
    src/runtime/GuestApiDispatcher.cpp
    src/runtime/GuestApiDispatcher64.cpp
    src/runtime/GuestProcessBootstrap64.cpp
    src/runtime/GuestProcessStartup64.cpp
    src/runtime/GuestProcessExecution64.cpp
    src/runtime/GuestProcessTeardown64.cpp
    src/runtime/GuestProcessLifecycle64.cpp
    src/runtime/GuestProcessRuntime64.cpp
    src/runtime/GuestTls64.cpp
    src/runtime/GuestTlsVector64.cpp
    src/runtime/GuestTlsThread64.cpp
    src/runtime/GuestThreadTls64.cpp
    src/runtime/GuestTlsStorage64.cpp
    src/runtime/GuestTlsCallbackRunner64.cpp
    src/runtime/GuestDllMainRunner64.cpp
    src/runtime/GuestDllInitialization64.cpp
    src/runtime/GuestThreadScheduler.cpp
    src/runtime/GuestThreadScheduler64.cpp
    src/runtime/GuestThreadTlsSchedulerAdapter64.cpp
    src/runtime/Win32ThreadApi.cpp
    src/runtime/Win32ThreadApi64.cpp
    src/runtime/Win32FileApi64.cpp
    src/runtime/Win32SyncObjects.cpp
    src/runtime/Win32Api.cpp
    src/runtime/Win32Api64.cpp
    src/runtime/Win32ModuleApi64.cpp
    src/runtime/Win32GuiApi64.cpp
    src/runtime/Win32MemoryApi64.cpp
    src/runtime/Win32CrtApi64.cpp
    src/runtime/Win32ConsoleApi64.cpp
    src/runtime/Win32MemoryApi.cpp
    src/runtime/Win32FileApi.cpp
    src/runtime/Win32ModuleApi.cpp
    src/runtime/Win32ProcessApi.cpp
    src/runtime/GuestProcessAddressSpace.cpp
    src/runtime/GuestProcessEnvironment.cpp
    src/runtime/GuestProcessRuntime.cpp
    src/cpu/X86Interpreter.cpp
    src/cpu/Memory32.cpp
    src/cpu/Memory64.cpp
    src/cpu/X64Interpreter.cpp
)
target_include_directories(wincompat_core PUBLIC include)

include(CTest)
if(BUILD_TESTING)
    add_executable(wincompat_gui_bridge_tests tests/GuiBridgeTests.cpp)
    target_link_libraries(wincompat_gui_bridge_tests PRIVATE wincompat_core)

    add_executable(wincompat_c_api_tests tests/WinCompatCapiTests.cpp)
    target_link_libraries(wincompat_c_api_tests PRIVATE wincompat_core)

    add_executable(wincompat_tests tests/PEParserTests.cpp)
    target_link_libraries(wincompat_tests PRIVATE wincompat_core)

    add_executable(wincompat_pe_loader_tests tests/PELoaderTests.cpp)
    target_link_libraries(wincompat_pe_loader_tests PRIVATE wincompat_core)

    add_executable(wincompat_pe64_loader_tests tests/PELoader64Tests.cpp)
    target_link_libraries(wincompat_pe64_loader_tests PRIVATE wincompat_core)

    add_executable(wincompat_pe_import_tests tests/PEImportsTests.cpp)
    target_link_libraries(wincompat_pe_import_tests PRIVATE wincompat_core)

    add_executable(wincompat_import_binding_tests tests/ImportBindingTests.cpp)
    target_link_libraries(wincompat_import_binding_tests PRIVATE wincompat_core)

    add_executable(wincompat_import_binding64_tests tests/ImportBinder64Tests.cpp)
    target_link_libraries(wincompat_import_binding64_tests PRIVATE wincompat_core)

    add_executable(wincompat_guest_module_manager64_tests
        tests/GuestModuleManager64Tests.cpp)
    target_link_libraries(wincompat_guest_module_manager64_tests PRIVATE wincompat_core)

    add_executable(wincompat_guest_peb_loader_lists64_tests
        tests/GuestPebLoaderLists64Tests.cpp)
    target_link_libraries(wincompat_guest_peb_loader_lists64_tests PRIVATE wincompat_core)

    add_executable(wincompat_api_dispatch_tests tests/ApiDispatchTests.cpp)
    target_link_libraries(wincompat_api_dispatch_tests PRIVATE wincompat_core)

    add_executable(wincompat_api_dispatch64_tests tests/GuestApiDispatcher64Tests.cpp)
    target_link_libraries(wincompat_api_dispatch64_tests PRIVATE wincompat_core)

    add_executable(wincompat_win32_api64_tests tests/Win32Api64Tests.cpp)
    target_link_libraries(wincompat_win32_api64_tests PRIVATE wincompat_core)

    add_executable(wincompat_win32_crt_api64_tests tests/Win32CrtApi64Tests.cpp)
    target_link_libraries(wincompat_win32_crt_api64_tests PRIVATE wincompat_core)

    add_executable(wincompat_win32_console_api64_tests tests/Win32ConsoleApi64Tests.cpp)
    target_link_libraries(wincompat_win32_console_api64_tests PRIVATE wincompat_core)

    add_executable(wincompat_win32_module_api64_tests tests/Win32ModuleApi64Tests.cpp)
    target_link_libraries(wincompat_win32_module_api64_tests PRIVATE wincompat_core)

    add_executable(wincompat_win32_gui_api64_tests tests/Win32GuiApi64Tests.cpp)
    target_link_libraries(wincompat_win32_gui_api64_tests PRIVATE wincompat_core)

    add_executable(wincompat_guest_tls64_tests tests/GuestTls64Tests.cpp)
    target_link_libraries(wincompat_guest_tls64_tests PRIVATE wincompat_core)

    add_executable(wincompat_guest_tls_vector64_tests tests/GuestTlsVector64Tests.cpp)
    target_link_libraries(wincompat_guest_tls_vector64_tests PRIVATE wincompat_core)

    add_executable(wincompat_guest_tls_thread64_tests tests/GuestTlsThread64Tests.cpp)
    target_link_libraries(wincompat_guest_tls_thread64_tests PRIVATE wincompat_core)

    add_executable(wincompat_guest_thread_tls64_tests tests/GuestThreadTls64Tests.cpp)
    target_link_libraries(wincompat_guest_thread_tls64_tests PRIVATE wincompat_core)

    add_executable(wincompat_guest_tls_storage64_tests tests/GuestTlsStorage64Tests.cpp)
    target_link_libraries(wincompat_guest_tls_storage64_tests PRIVATE wincompat_core)

    add_executable(wincompat_guest_tls_callback_runner64_tests tests/GuestTlsCallbackRunner64Tests.cpp)
    target_link_libraries(wincompat_guest_tls_callback_runner64_tests PRIVATE wincompat_core)

    add_executable(wincompat_guest_dll_main_runner64_tests tests/GuestDllMainRunner64Tests.cpp)
    target_link_libraries(wincompat_guest_dll_main_runner64_tests PRIVATE wincompat_core)

    add_executable(wincompat_guest_dll_initialization64_tests tests/GuestDllInitialization64Tests.cpp)
    target_link_libraries(wincompat_guest_dll_initialization64_tests PRIVATE wincompat_core)

    add_executable(wincompat_process_execution64_tests
        tests/GuestProcessExecution64Tests.cpp)
    target_link_libraries(wincompat_process_execution64_tests PRIVATE wincompat_core)

    add_executable(wincompat_process_teardown64_tests
        tests/GuestProcessTeardown64Tests.cpp)
    target_link_libraries(wincompat_process_teardown64_tests PRIVATE wincompat_core)

    add_executable(wincompat_process_lifecycle64_tests
        tests/GuestProcessLifecycle64Tests.cpp)
    target_link_libraries(wincompat_process_lifecycle64_tests PRIVATE wincompat_core)

    add_executable(wincompat_process_runtime64_tests
        tests/GuestProcessRuntime64Tests.cpp)
    target_link_libraries(wincompat_process_runtime64_tests PRIVATE wincompat_core)

    add_executable(wincompat_exe_smoke_runner tests/ExeSmokeRunner.cpp)
    target_link_libraries(wincompat_exe_smoke_runner PRIVATE wincompat_core)

    add_executable(wincompat_process_startup64_tests
        tests/GuestProcessStartup64Tests.cpp)
    target_link_libraries(wincompat_process_startup64_tests PRIVATE wincompat_core)

    add_executable(wincompat_process_bootstrap64_tests
        tests/GuestProcessBootstrap64Tests.cpp)
    target_link_libraries(wincompat_process_bootstrap64_tests PRIVATE wincompat_core)

    add_executable(wincompat_thread_scheduler_tests tests/GuestThreadSchedulerTests.cpp)
    target_link_libraries(wincompat_thread_scheduler_tests PRIVATE wincompat_core)

    add_executable(wincompat_thread_scheduler64_tests tests/GuestThreadScheduler64Tests.cpp)
    target_link_libraries(wincompat_thread_scheduler64_tests PRIVATE wincompat_core)

    add_executable(wincompat_thread_tls_scheduler_adapter64_tests tests/GuestThreadTlsSchedulerAdapter64Tests.cpp)
    target_link_libraries(wincompat_thread_tls_scheduler_adapter64_tests PRIVATE wincompat_core)

    add_executable(wincompat_thread_api_tests tests/Win32ThreadApiTests.cpp)
    add_executable(wincompat_thread_api64_tests tests/Win32ThreadApi64Tests.cpp)
    target_link_libraries(wincompat_thread_api64_tests PRIVATE wincompat_core)
    target_link_libraries(wincompat_thread_api_tests PRIVATE wincompat_core)

    add_executable(wincompat_sync_object_tests tests/Win32SyncObjectTests.cpp)
    target_link_libraries(wincompat_sync_object_tests PRIVATE wincompat_core)

    add_executable(wincompat_win32_api_tests tests/Win32ApiTests.cpp)
    target_link_libraries(wincompat_win32_api_tests PRIVATE wincompat_core)

    add_executable(wincompat_win32_memory_api_tests tests/Win32MemoryApiTests.cpp)
    target_link_libraries(wincompat_win32_memory_api_tests PRIVATE wincompat_core)

    add_executable(wincompat_win32_file_api_tests tests/Win32FileApiTests.cpp)
    target_link_libraries(wincompat_win32_file_api_tests PRIVATE wincompat_core)

    add_executable(wincompat_win32_file_api64_tests tests/Win32FileApi64Tests.cpp)
    target_link_libraries(wincompat_win32_file_api64_tests PRIVATE wincompat_core)

    add_executable(wincompat_win32_module_api_tests tests/Win32ModuleApiTests.cpp)
    target_link_libraries(wincompat_win32_module_api_tests PRIVATE wincompat_core)

    add_executable(wincompat_win32_process_api_tests tests/Win32ProcessApiTests.cpp)
    target_link_libraries(wincompat_win32_process_api_tests PRIVATE wincompat_core)

    add_executable(wincompat_process_address_space_tests
        tests/GuestProcessAddressSpaceTests.cpp)
    target_link_libraries(wincompat_process_address_space_tests PRIVATE wincompat_core)

    add_executable(wincompat_process_runtime_tests
        tests/GuestProcessRuntimeTests.cpp)
    target_link_libraries(wincompat_process_runtime_tests PRIVATE wincompat_core)

    add_executable(wincompat_process_execution_tests
        tests/GuestProcessExecutionTests.cpp)
    target_link_libraries(wincompat_process_execution_tests PRIVATE wincompat_core)

    add_executable(wincompat_process_environment_tests
        tests/GuestProcessEnvironmentTests.cpp)
    target_link_libraries(wincompat_process_environment_tests PRIVATE wincompat_core)

    add_executable(wincompat_cpu_tests tests/CpuInterpreterTests.cpp)
    target_link_libraries(wincompat_cpu_tests PRIVATE wincompat_core)

    add_executable(wincompat_x64_cpu_state_tests tests/X64CpuStateTests.cpp)
    target_link_libraries(wincompat_x64_cpu_state_tests PRIVATE wincompat_core)

    add_executable(wincompat_memory_tests tests/Memory32Tests.cpp)
    target_link_libraries(wincompat_memory_tests PRIVATE wincompat_core)

    add_executable(wincompat_memory64_tests tests/Memory64Tests.cpp)
    target_link_libraries(wincompat_memory64_tests PRIVATE wincompat_core)

    add_executable(wincompat_x64_cpu_tests tests/X64InterpreterTests.cpp)
    target_link_libraries(wincompat_x64_cpu_tests PRIVATE wincompat_core)

    add_executable(wincompat_cpu_memory_tests
        tests/CpuMemoryIntegrationTests.cpp)
    target_link_libraries(wincompat_cpu_memory_tests PRIVATE wincompat_core)

    if(MSVC)
        foreach(target wincompat_core wincompat_exe_smoke_runner wincompat_gui_bridge_tests wincompat_tests wincompat_pe_loader_tests wincompat_pe64_loader_tests
                       wincompat_pe_import_tests wincompat_import_binding_tests wincompat_import_binding64_tests wincompat_guest_module_manager64_tests wincompat_guest_peb_loader_lists64_tests
                       wincompat_api_dispatch_tests wincompat_api_dispatch64_tests wincompat_win32_api64_tests wincompat_win32_crt_api64_tests wincompat_win32_console_api64_tests wincompat_win32_module_api64_tests wincompat_win32_gui_api64_tests wincompat_guest_tls64_tests wincompat_guest_tls_vector64_tests wincompat_guest_tls_thread64_tests wincompat_guest_thread_tls64_tests wincompat_guest_tls_storage64_tests wincompat_guest_tls_callback_runner64_tests wincompat_guest_dll_main_runner64_tests wincompat_guest_dll_initialization64_tests wincompat_process_execution64_tests wincompat_process_teardown64_tests wincompat_process_lifecycle64_tests wincompat_process_runtime64_tests wincompat_process_startup64_tests wincompat_process_bootstrap64_tests wincompat_thread_scheduler_tests wincompat_thread_scheduler64_tests wincompat_thread_tls_scheduler_adapter64_tests wincompat_thread_api_tests wincompat_thread_api64_tests wincompat_sync_object_tests wincompat_win32_api_tests
                       wincompat_win32_memory_api_tests wincompat_win32_file_api_tests wincompat_win32_file_api64_tests wincompat_win32_module_api_tests wincompat_win32_process_api_tests wincompat_process_address_space_tests wincompat_process_runtime_tests wincompat_process_execution_tests wincompat_process_environment_tests wincompat_cpu_tests wincompat_x64_cpu_state_tests wincompat_memory_tests wincompat_memory64_tests wincompat_x64_cpu_tests
                       wincompat_cpu_memory_tests)
            target_compile_options(${target} PRIVATE /W4 /WX)
        endforeach()
    else()
        foreach(target wincompat_core wincompat_gui_bridge_tests wincompat_tests wincompat_pe_loader_tests wincompat_pe64_loader_tests
                       wincompat_pe_import_tests wincompat_import_binding_tests wincompat_import_binding64_tests wincompat_guest_module_manager64_tests
                       wincompat_api_dispatch_tests wincompat_api_dispatch64_tests wincompat_win32_api64_tests wincompat_win32_crt_api64_tests wincompat_win32_console_api64_tests wincompat_win32_module_api64_tests wincompat_win32_gui_api64_tests wincompat_guest_tls64_tests wincompat_guest_tls_vector64_tests wincompat_guest_tls_thread64_tests wincompat_guest_tls_callback_runner64_tests wincompat_guest_dll_main_runner64_tests wincompat_guest_dll_initialization64_tests wincompat_process_bootstrap64_tests wincompat_thread_scheduler_tests wincompat_thread_api_tests wincompat_thread_api64_tests wincompat_sync_object_tests wincompat_win32_api_tests
                       wincompat_win32_memory_api_tests wincompat_win32_file_api_tests
                       wincompat_win32_file_api64_tests wincompat_win32_module_api_tests wincompat_win32_process_api_tests
                       wincompat_process_address_space_tests wincompat_process_runtime_tests wincompat_process_execution_tests wincompat_process_environment_tests wincompat_cpu_tests wincompat_x64_cpu_state_tests
                       wincompat_memory_tests wincompat_memory64_tests wincompat_x64_cpu_tests
                       wincompat_cpu_memory_tests
                       wincompat_process_runtime64_tests)
            target_compile_options(${target} PRIVATE
                -Wall -Wextra -Wpedantic -Werror)
        endforeach()
    endif()

    add_test(NAME wincompat_gui_bridge_tests COMMAND wincompat_gui_bridge_tests)
    add_test(NAME wincompat_c_api_tests COMMAND wincompat_c_api_tests)
    add_test(NAME wincompat_tests COMMAND wincompat_tests)
    add_test(NAME wincompat_pe_loader_tests COMMAND wincompat_pe_loader_tests)
    add_test(NAME wincompat_pe64_loader_tests COMMAND wincompat_pe64_loader_tests)
    add_test(NAME wincompat_pe_import_tests COMMAND wincompat_pe_import_tests)
    add_test(NAME wincompat_import_binding_tests
             COMMAND wincompat_import_binding_tests)
    add_test(NAME wincompat_import_binding64_tests
             COMMAND wincompat_import_binding64_tests)
    add_test(NAME wincompat_guest_module_manager64_tests
             COMMAND wincompat_guest_module_manager64_tests)
    add_test(NAME wincompat_guest_peb_loader_lists64_tests
             COMMAND wincompat_guest_peb_loader_lists64_tests)
    add_test(NAME wincompat_api_dispatch_tests
             COMMAND wincompat_api_dispatch_tests)
    add_test(NAME wincompat_api_dispatch64_tests
             COMMAND wincompat_api_dispatch64_tests)
    add_test(NAME wincompat_win32_api64_tests
             COMMAND wincompat_win32_api64_tests)
    add_test(NAME wincompat_win32_crt_api64_tests
             COMMAND wincompat_win32_crt_api64_tests)
    add_test(NAME wincompat_win32_console_api64_tests
             COMMAND wincompat_win32_console_api64_tests)
    add_test(NAME wincompat_win32_module_api64_tests
             COMMAND wincompat_win32_module_api64_tests)
    add_test(NAME wincompat_win32_gui_api64_tests
             COMMAND wincompat_win32_gui_api64_tests)
    add_test(NAME wincompat_guest_tls64_tests COMMAND wincompat_guest_tls64_tests)
    add_test(NAME wincompat_guest_tls_vector64_tests COMMAND wincompat_guest_tls_vector64_tests)
    add_test(NAME wincompat_guest_tls_thread64_tests COMMAND wincompat_guest_tls_thread64_tests)
    add_test(NAME wincompat_guest_thread_tls64_tests COMMAND wincompat_guest_thread_tls64_tests)
    add_test(NAME wincompat_guest_tls_storage64_tests COMMAND wincompat_guest_tls_storage64_tests)
    add_test(NAME wincompat_guest_tls_callback_runner64_tests COMMAND wincompat_guest_tls_callback_runner64_tests)
    add_test(NAME wincompat_guest_dll_main_runner64_tests COMMAND wincompat_guest_dll_main_runner64_tests)
    add_test(NAME wincompat_guest_dll_initialization64_tests COMMAND wincompat_guest_dll_initialization64_tests)
    add_test(NAME wincompat_process_execution64_tests COMMAND wincompat_process_execution64_tests)
    add_test(NAME wincompat_process_teardown64_tests COMMAND wincompat_process_teardown64_tests)
    add_test(NAME wincompat_process_lifecycle64_tests COMMAND wincompat_process_lifecycle64_tests)
    add_test(NAME wincompat_process_runtime64_tests COMMAND wincompat_process_runtime64_tests)
    add_test(NAME wincompat_process_startup64_tests COMMAND wincompat_process_startup64_tests)
    add_test(NAME wincompat_process_bootstrap64_tests
             COMMAND wincompat_process_bootstrap64_tests)
    add_test(NAME wincompat_thread_scheduler_tests
             COMMAND wincompat_thread_scheduler_tests)
    add_test(NAME wincompat_thread_scheduler64_tests
             COMMAND wincompat_thread_scheduler64_tests)
    add_test(NAME wincompat_thread_tls_scheduler_adapter64_tests
             COMMAND wincompat_thread_tls_scheduler_adapter64_tests)
    add_test(NAME wincompat_thread_api_tests
             COMMAND wincompat_thread_api_tests)
    add_test(NAME wincompat_thread_api64_tests
             COMMAND wincompat_thread_api64_tests)
    add_test(NAME wincompat_sync_object_tests
             COMMAND wincompat_sync_object_tests)
    add_test(NAME wincompat_win32_api_tests
             COMMAND wincompat_win32_api_tests)
    add_test(NAME wincompat_win32_memory_api_tests
             COMMAND wincompat_win32_memory_api_tests)
    add_test(NAME wincompat_win32_file_api_tests
             COMMAND wincompat_win32_file_api_tests)
    add_test(NAME wincompat_win32_file_api64_tests
             COMMAND wincompat_win32_file_api64_tests)
    add_test(NAME wincompat_win32_module_api_tests
             COMMAND wincompat_win32_module_api_tests)
    add_test(NAME wincompat_win32_process_api_tests
             COMMAND wincompat_win32_process_api_tests)
    add_test(NAME wincompat_process_address_space_tests
             COMMAND wincompat_process_address_space_tests)
    add_test(NAME wincompat_process_runtime_tests
             COMMAND wincompat_process_runtime_tests)
    add_test(NAME wincompat_process_execution_tests
             COMMAND wincompat_process_execution_tests)
    add_test(NAME wincompat_process_environment_tests
             COMMAND wincompat_process_environment_tests)
    add_test(NAME wincompat_cpu_tests COMMAND wincompat_cpu_tests)
    add_test(NAME wincompat_x64_cpu_state_tests COMMAND wincompat_x64_cpu_state_tests)
    add_test(NAME wincompat_memory_tests COMMAND wincompat_memory_tests)
    add_test(NAME wincompat_memory64_tests COMMAND wincompat_memory64_tests)
    add_test(NAME wincompat_x64_cpu_tests COMMAND wincompat_x64_cpu_tests)
    add_test(NAME wincompat_cpu_memory_tests COMMAND wincompat_cpu_memory_tests)
endif()
