#include "wincompat/runtime/GuestProcessRuntime.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using wincompat::cpu::Memory32;
using wincompat::cpu::MemoryPermissions;
using wincompat::cpu::Stack32;
using wincompat::runtime::ApiLookupStatus;
using wincompat::runtime::GuestCodeRegion32;
using wincompat::runtime::GuestProcessRuntime32;
using wincompat::runtime::GuestProcessRuntimeOptions32;
using wincompat::runtime::VirtualFileSystem;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

bool installCode(Memory32& memory, std::uint32_t base) {
    constexpr std::array<std::uint8_t, 7> code{
        0xFFU, 0x15U, 0x00U, 0x30U, 0x00U, 0x00U, // call [0x3000]
        0x90U                                      // nop
    };
    if (!memory.map(0x3000U, 4U, MemoryPermissions{true, true, false}) ||
        !memory.map(
            base, static_cast<std::uint32_t>(code.size()),
            MemoryPermissions{true, true, false}) ||
        !memory.writeBytes(base, code)) {
        return false;
    }
    return memory.protect(
        base, static_cast<std::uint32_t>(code.size()),
        MemoryPermissions{true, false, true});
}

bool hasRegisteredApi(
    const GuestProcessRuntime32& runtime,
    std::string_view name) {
    wincompat::pe::ImportedSymbol symbol{};
    symbol.name = std::string(name);
    const auto resolution =
        runtime.apiRegistry().resolve("kernel32.dll", symbol);
    return resolution.status == ApiLookupStatus::found &&
        runtime.dispatcher().hasHandler(resolution.guestAddress);
}

} // namespace

int main() {
    bool ok = true;

    Memory32 firstMemory(1024U * 1024U);
    Stack32 firstStack(firstMemory, 0x20000U, 0x10000U);
    VirtualFileSystem firstFileSystem;
    constexpr std::uint32_t firstCodeBase = 0x4000U;
    const GuestCodeRegion32 firstCodeRegion{firstCodeBase, 7U};
    ok &= expect(installCode(firstMemory, firstCodeBase),
                 "maps executable code for the first process");
    ok &= expect(firstStack.valid() && firstStack.usesMemory(firstMemory),
                 "creates the first process primary stack");

    GuestProcessRuntimeOptions32 firstOptions{};
    firstOptions.processId = 4242U;
    firstOptions.primaryThreadId = 77U;
    firstOptions.firstApiThunkBase = 0x6F000000U;
    bool childLauncherCalled = false;
    firstOptions.childProcessLauncher =
        [&childLauncherCalled](
            const wincompat::runtime::GuestChildProcessRequest32&,
            Memory32&,
            wincompat::runtime::GuestChildProcessOperations32& operations,
            std::uint32_t& error) {
            childLauncherCalled = true;
            error = 0U;
            operations.processId = 4243U;
            operations.threadId = 4244U;
            operations.wait = [](
                bool, std::uint32_t, bool& signaled, std::uint32_t& waitError) {
                signaled = false; waitError = 0U; return true;
            };
            operations.terminate = [](
                std::uint32_t, std::uint32_t& terminateError) {
                terminateError = 0U; return true;
            };
            operations.processExitCode = [](
                std::uint32_t& exitCode, std::uint32_t& exitError) {
                exitCode = wincompat::runtime::kProcessStillActive;
                exitError = 0U; return true;
            };
            operations.threadExitCode = [](
                std::uint32_t& exitCode, std::uint32_t& exitError) {
                exitCode = 0U; exitError = 0U; return true;
            };
            return true;
        };
    GuestProcessRuntime32 firstRuntime(
        firstMemory, firstStack, firstFileSystem,
        std::span<const GuestCodeRegion32>(&firstCodeRegion, 1U),
        firstOptions);

    ok &= expect(firstRuntime.initialize(),
                 "installs the complete Win32 API runtime");
    ok &= expect(firstRuntime.initialized(),
                 "marks the process runtime initialized");
    ok &= expect(firstRuntime.registeredApiCount() ==
                     wincompat::runtime::kProcessRuntimeApiCount32 &&
                     firstRuntime.registeredApiCount() == 128U,
                 "registers all currently implemented Win32 APIs");
    ok &= expect(firstRuntime.threadScheduler().valid(),
                 "creates a process-local child-thread scheduler");
    ok &= expect(firstRuntime.moduleManager().loadedModuleCount() == 0U,
                 "starts with an empty process-local module table");
    ok &= expect(firstRuntime.environment().processId() == 4242U &&
                     firstRuntime.environment().threadId() == 77U,
                 "initializes the process and primary-thread identity");

    ok &= expect(firstMemory.map(0x50000U, 16U,
                                  MemoryPermissions{true, true, false}),
                 "maps child PROCESS_INFORMATION output");
    wincompat::runtime::GuestChildProcessRequest32 childRequest{};
    childRequest.applicationName = "child.exe";
    childRequest.processInformationAddress = 0x50000U;
    std::uint32_t childError = 0U;
    ok &= expect(firstRuntime.processManager().launchChild(
                     childRequest, firstMemory, childError) &&
                     childLauncherCalled && childError == 0U,
                 "routes child process creation through runtime options");
    std::uint32_t childProcessHandle = 0U, childThreadHandle = 0U;
    std::uint32_t childProcessId = 0U, childThreadId = 0U;
    ok &= expect(firstMemory.read32(0x50000U, childProcessHandle) &&
                     firstMemory.read32(0x50004U, childThreadHandle) &&
                     firstMemory.read32(0x50008U, childProcessId) &&
                     firstMemory.read32(0x5000CU, childThreadId) &&
                     childProcessHandle != 0U && childThreadHandle != 0U &&
                     childProcessId == 4243U && childThreadId == 4244U,
                 "writes child process and thread information to guest memory");

    constexpr std::array<std::string_view, 19> representativeApis{
        "GetLastError", "VirtualAlloc", "CreateEventA",
        "GetCurrentProcess", "CreateFileA", "LoadLibraryA", "CreateThread",
        "GetModuleHandleExA", "GetModuleHandleExW", "GetCommandLineA",
        "SetCurrentDirectoryA", "GetFullPathNameA", "GetFullPathNameW",
        "GetEnvironmentVariableA", "GetEnvironmentVariableW",
        "SetEnvironmentVariableA", "SetEnvironmentVariableW",
        "ExpandEnvironmentStringsA", "ExpandEnvironmentStringsW"
    };
    for (const auto name : representativeApis) {
        ok &= expect(hasRegisteredApi(firstRuntime, name),
                     "registers a representative API from each API family");
    }

    ok &= expect(firstRuntime.initialize() &&
                     firstRuntime.registeredApiCount() == 128U,
                 "makes successful initialization idempotent");
    firstRuntime.environment().setLastError(1234U);
    ok &= expect(firstRuntime.environment().lastError() == 1234U,
                 "keeps last-error state in the process runtime");

    wincompat::pe::ImportedSymbol setLastErrorSymbol{};
    setLastErrorSymbol.name = "SetLastError";
    const auto setLastError = firstRuntime.apiRegistry().resolve(
        "kernel32.dll", setLastErrorSymbol);
    ok &= expect(setLastError.status == ApiLookupStatus::found &&
                     firstMemory.write32(0x3000U, setLastError.guestAddress) &&
                     firstStack.setStackPointer(0x30000U) &&
                     firstStack.push32(5678U),
                 "prepares a guest call to the process SetLastError thunk");
    const auto setErrorExecution = wincompat::runtime::run32WithApiDispatch(
        firstMemory, firstStack, firstCodeBase, 7U, {},
        firstRuntime.dispatcher());
    ok &= expect(setErrorExecution.completed() &&
                     firstRuntime.environment().lastError() == 5678U,
                 "dispatches SetLastError into this process environment");

    wincompat::pe::ImportedSymbol getLastErrorSymbol{};
    getLastErrorSymbol.name = "GetLastError";
    const auto getLastError = firstRuntime.apiRegistry().resolve(
        "kernel32.dll", getLastErrorSymbol);
    ok &= expect(getLastError.status == ApiLookupStatus::found &&
                     firstMemory.write32(0x3000U, getLastError.guestAddress) &&
                     firstStack.setStackPointer(0x30000U),
                 "prepares a guest call to the process GetLastError thunk");
    const auto getErrorExecution = wincompat::runtime::run32WithApiDispatch(
        firstMemory, firstStack, firstCodeBase, 7U, {},
        firstRuntime.dispatcher());
    ok &= expect(getErrorExecution.completed() &&
                     getErrorExecution.state.registers[
                         static_cast<std::size_t>(
                             wincompat::cpu::Register32::eax)] == 5678U,
                 "returns the process-local last-error value through the dispatcher");

    Memory32 secondMemory(1024U * 1024U);
    Stack32 secondStack(secondMemory, 0x20000U, 0x10000U);
    VirtualFileSystem secondFileSystem;
    constexpr std::uint32_t secondCodeBase = 0x4000U;
    const GuestCodeRegion32 secondCodeRegion{secondCodeBase, 7U};
    ok &= expect(installCode(secondMemory, secondCodeBase),
                 "maps executable code for the second process");

    GuestProcessRuntimeOptions32 secondOptions{};
    secondOptions.processId = 9001U;
    secondOptions.primaryThreadId = 91U;
    secondOptions.firstApiThunkBase = 0x6F000000U;
    GuestProcessRuntime32 secondRuntime(
        secondMemory, secondStack, secondFileSystem,
        std::span<const GuestCodeRegion32>(&secondCodeRegion, 1U),
        secondOptions);

    ok &= expect(secondRuntime.initialize(),
                 "initializes another process with the same guest thunk addresses");
    secondRuntime.environment().setLastError(4321U);
    ok &= expect(firstRuntime.environment().processId() == 4242U &&
                     secondRuntime.environment().processId() == 9001U &&
                     firstRuntime.environment().lastError() == 5678U &&
                     secondRuntime.environment().lastError() == 4321U,
                 "isolates process IDs and last-error state between runtimes");
    ok &= expect(firstRuntime.apiRegistry().resolve(
                     "kernel32.dll",
                     wincompat::pe::ImportedSymbol{.name = "CreateThread"})
                         .guestAddress ==
                     secondRuntime.apiRegistry().resolve(
                         "kernel32.dll",
                         wincompat::pe::ImportedSymbol{.name = "CreateThread"})
                         .guestAddress,
                 "allows identical guest thunk addresses in separate processes");

    Memory32 invalidMemory(1024U * 1024U);
    Stack32 invalidStack(invalidMemory, 0x20000U, 0x10000U);
    VirtualFileSystem invalidFileSystem;
    const GuestCodeRegion32 invalidRegion{0x5000U, 0x100U};
    GuestProcessRuntime32 invalidRuntime(
        invalidMemory, invalidStack, invalidFileSystem,
        std::span<const GuestCodeRegion32>(&invalidRegion, 1U));
    ok &= expect(!invalidRuntime.initialize() &&
                     !invalidRuntime.initializationError().empty() &&
                     invalidRuntime.registeredApiCount() == 0U,
                 "rejects invalid executable regions before installing APIs");

    if (!ok) {
        return EXIT_FAILURE;
    }
    std::cout << "All per-process Win32 runtime tests passed.\n";
    return EXIT_SUCCESS;
}
