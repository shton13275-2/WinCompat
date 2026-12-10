#include "wincompat/runtime/Win32FileApi.hpp"
#include "wincompat/runtime/Win32ProcessApi.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string_view>
#include <vector>

namespace {
using namespace wincompat;
using cpu::CpuState32;
using cpu::Memory32;
using cpu::MemoryPermissions;
using cpu::Register32;
using cpu::Stack32;
using pe::ImportedSymbol;
using runtime::ApiLookupStatus;
using runtime::ApiRegistry;
using runtime::GuestApiDispatcher;
using runtime::GuestProcessManager32;
using runtime::VirtualFileSystem;
using runtime::Win32ApiEnvironment;

constexpr std::uint32_t kIatAddress = 0x3000U;
constexpr std::uint32_t kCodeAddress = 0x4000U;
constexpr std::uint32_t kOutputAddress = 0x5000U;
constexpr std::uint32_t kProcessThunkBase = 0x7000U;
constexpr std::uint32_t kFileThunkBase = 0x7200U;
constexpr std::uint32_t kStackBase = 0x8000U;
constexpr std::uint32_t kStackSize = 4096U;
constexpr std::uint32_t kStackTop = kStackBase + kStackSize;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

std::uint32_t reg(const CpuState32& state, Register32 value) {
    return state.registers[static_cast<std::size_t>(value)];
}

std::uint32_t resolve(
    const ApiRegistry& registry,
    std::string_view module,
    std::string_view name) {
    ImportedSymbol symbol{};
    symbol.name = std::string(name);
    const auto result = registry.resolve(module, symbol);
    return result.status == ApiLookupStatus::found
        ? result.guestAddress
        : 0U;
}

CpuState32 invoke(
    Memory32& memory,
    Stack32& stack,
    const GuestApiDispatcher& dispatcher,
    std::uint32_t thunk,
    const std::vector<std::uint32_t>& arguments = {}) {
    if (!memory.write32(kIatAddress, thunk) ||
        !stack.setStackPointer(kStackTop)) {
        CpuState32 state{};
        state.eip = 0xFFFFFFFFU;
        return state;
    }
    for (auto iterator = arguments.rbegin(); iterator != arguments.rend(); ++iterator) {
        if (!stack.push32(*iterator)) {
            CpuState32 state{};
            state.eip = 0xFFFFFFFFU;
            return state;
        }
    }
    const auto result = runtime::run32WithApiDispatch(
        memory, stack, 0x4000U, 7U, {}, dispatcher);
    if (!result.completed()) {
        CpuState32 state{};
        state.eip = 0xFFFFFFFFU;
        return state;
    }
    return result.state;
}

} // namespace

int main() {
    bool ok = true;
    Memory32 memory(4U * 1024U * 1024U);
    Stack32 stack(memory, kStackBase, kStackSize);
    ApiRegistry registry;
    GuestApiDispatcher dispatcher;
    Win32ApiEnvironment environment(4242U, 77U);
    GuestProcessManager32 processes(environment.processId());
    VirtualFileSystem fileSystem(1024U * 1024U);

    const std::array<std::uint8_t, 7U> callerCode{
        0xFFU, 0x15U, 0x00U, 0x30U, 0x00U, 0x00U, 0x90U
    };
    ok &= expect(stack.valid(), "creates guest stack");
    ok &= expect(memory.map(kIatAddress, 4U, {true, true, false}) &&
                     memory.map(kCodeAddress,
                                static_cast<std::uint32_t>(callerCode.size()),
                                {true, true, false}) &&
                     memory.map(kOutputAddress, 16U, {true, true, false}) &&
                     memory.writeBytes(kCodeAddress, callerCode) &&
                     memory.protect(
                         kCodeAddress,
                         static_cast<std::uint32_t>(callerCode.size()),
                         {true, false, true}),
                 "maps API caller, IAT and output memory");

    const auto processApis = runtime::registerProcessWin32Apis(
        registry, dispatcher, memory, environment, processes, kProcessThunkBase);
    ok &= expect(processApis.success &&
                     processApis.apiCount == runtime::kProcessWin32ApiCount,
                 "registers process APIs");
    const auto fileApis = runtime::registerFileWin32Apis(
        registry, dispatcher, memory, environment, fileSystem, kFileThunkBase,
        nullptr, nullptr, &processes);
    ok &= expect(fileApis.success, "registers CloseHandle with process manager");

    const auto getCurrentProcess = resolve(registry, "kernel32.dll", "GetCurrentProcess");
    const auto openProcess = resolve(registry, "kernel32.dll", "OpenProcess");
    const auto getProcessId = resolve(registry, "kernel32.dll", "GetProcessId");
    const auto getExitCodeProcess = resolve(registry, "kernel32.dll", "GetExitCodeProcess");
    const auto terminateProcess = resolve(registry, "kernel32.dll", "TerminateProcess");
    const auto exitProcess = resolve(registry, "kernel32.dll", "ExitProcess");
    const auto closeHandle = resolve(registry, "kernel32.dll", "CloseHandle");
    ok &= expect(getCurrentProcess && openProcess && getProcessId &&
                     getExitCodeProcess && terminateProcess && exitProcess && closeHandle,
                 "resolves process APIs and CloseHandle");

    auto state = invoke(memory, stack, dispatcher, getCurrentProcess);
    ok &= expect(reg(state, Register32::eax) ==
                     runtime::kCurrentProcessPseudoHandle,
                 "GetCurrentProcess returns the pseudo handle");

    state = invoke(memory, stack, dispatcher, getProcessId,
                   {runtime::kCurrentProcessPseudoHandle});
    ok &= expect(reg(state, Register32::eax) == 4242U,
                 "GetProcessId resolves the current-process pseudo handle");

    constexpr std::uint32_t desired =
        runtime::kProcessAccessQueryLimitedInformation |
        runtime::kProcessAccessTerminate;
    state = invoke(memory, stack, dispatcher, openProcess,
                   {desired, 0U, 4242U});
    const auto processHandle = reg(state, Register32::eax);
    ok &= expect(processHandle != 0U &&
                     processHandle != runtime::kCurrentProcessPseudoHandle,
                 "OpenProcess opens the current process with bounded rights");
    ok &= expect(processes.openHandleCount() == 1U,
                 "tracks the open process handle");

    state = invoke(memory, stack, dispatcher, getProcessId, {processHandle});
    ok &= expect(reg(state, Register32::eax) == 4242U,
                 "GetProcessId accepts an opened process handle");

    state = invoke(memory, stack, dispatcher, getExitCodeProcess,
                   {processHandle, kOutputAddress});
    std::uint32_t exitCode = 0U;
    ok &= expect(reg(state, Register32::eax) == 1U &&
                     memory.read32(kOutputAddress, exitCode) &&
                     exitCode == runtime::kProcessStillActive,
                 "GetExitCodeProcess reports STILL_ACTIVE for a live process");

    state = invoke(memory, stack, dispatcher, openProcess,
                   {runtime::kProcessAccessQueryLimitedInformation, 0U, 4242U});
    const auto queryOnlyHandle = reg(state, Register32::eax);
    state = invoke(memory, stack, dispatcher, terminateProcess,
                   {queryOnlyHandle, 123U});
    ok &= expect(reg(state, Register32::eax) == 0U &&
                     environment.lastError() == runtime::kProcessErrorAccessDenied,
                 "TerminateProcess requires PROCESS_TERMINATE access");
    state = invoke(memory, stack, dispatcher, closeHandle, {queryOnlyHandle});
    ok &= expect(reg(state, Register32::eax) == 1U,
                 "CloseHandle closes a process handle");

    state = invoke(memory, stack, dispatcher, openProcess,
                   {runtime::kProcessAccessQueryLimitedInformation, 0U, 9999U});
    ok &= expect(reg(state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         runtime::kProcessErrorInvalidParameter,
                 "OpenProcess rejects an unknown process ID");

    constexpr std::uint32_t kExitCode = 0xC0FFEEU;
    state = invoke(memory, stack, dispatcher, terminateProcess,
                   {processHandle, kExitCode});
    ok &= expect(reg(state, Register32::eax) == 1U &&
                     processes.terminationRequested() &&
                     processes.exitCode() == kExitCode &&
                     state.eip == runtime::kGuestApiProcessExitAddress,
                 "TerminateProcess ends the active guest process execution");

    state = invoke(memory, stack, dispatcher, getExitCodeProcess,
                   {processHandle, kOutputAddress});
    ok &= expect(reg(state, Register32::eax) == 1U &&
                     memory.read32(kOutputAddress, exitCode) &&
                     exitCode == kExitCode,
                 "GetExitCodeProcess reports the recorded exit code");

    state = invoke(memory, stack, dispatcher, closeHandle, {processHandle});
    ok &= expect(reg(state, Register32::eax) == 1U &&
                     processes.openHandleCount() == 0U,
                 "CloseHandle releases the process handle");
    state = invoke(memory, stack, dispatcher, getProcessId, {processHandle});
    ok &= expect(reg(state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         runtime::kProcessErrorInvalidHandle,
                 "closed process handles are rejected");

    state = invoke(memory, stack, dispatcher, closeHandle,
                   {runtime::kCurrentProcessPseudoHandle});
    ok &= expect(reg(state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         runtime::kProcessErrorInvalidHandle,
                 "CloseHandle rejects pseudo handles");

    state = invoke(memory, stack, dispatcher, exitProcess, {0xDEADBEEFU});
    ok &= expect(state.eip == runtime::kGuestApiProcessExitAddress &&
                     processes.terminationRequested() &&
                     processes.exitCode() == 0xDEADBEEFU,
                 "ExitProcess ends execution with the requested exit code");

    ok &= expect(resolve(registry, "kernelbase.dll", "GetCurrentProcess") != 0U &&
                     resolve(registry, "kernelbase.dll", "TerminateProcess") != 0U &&
                     resolve(registry, "kernelbase.dll", "ExitProcess") != 0U,
                 "registers process APIs for kernelbase.dll");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
