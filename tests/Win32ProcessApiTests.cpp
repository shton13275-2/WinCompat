#include "wincompat/runtime/Win32FileApi.hpp"
#include "wincompat/runtime/Win32ProcessApi.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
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
    std::uint32_t launcherCalls = 0U;
    bool launcherShouldFail = false;
    bool childTerminationCalled = false;
    std::uint32_t childTerminationExitCode = 0U;
    bool childWaitSignaled = false;
    std::uint32_t childWaitCalls = 0U;
    bool lastWaitWasThread = false;
    std::uint32_t lastWaitTimeout = 0U;
    runtime::GuestChildProcessRequest32 lastChildRequest{};
    processes.setChildProcessLauncher(
        [&launcherCalls, &launcherShouldFail, &childTerminationCalled,
         &childTerminationExitCode, &childWaitSignaled, &childWaitCalls,
         &lastWaitWasThread, &lastWaitTimeout, &lastChildRequest](
            const runtime::GuestChildProcessRequest32& request,
            Memory32&,
            runtime::GuestChildProcessOperations32& operations,
            std::uint32_t& error) {
            ++launcherCalls;
            lastChildRequest = request;
            if (launcherShouldFail) {
                error = 123U;
                return false;
            }
            operations.processId = 5000U + launcherCalls;
            operations.threadId = 6000U + launcherCalls;
            operations.wait = [&childWaitSignaled, &childWaitCalls,
                               &lastWaitWasThread, &lastWaitTimeout](
                bool threadHandle, std::uint32_t timeout, bool& signaled,
                std::uint32_t& waitError) {
                ++childWaitCalls;
                lastWaitWasThread = threadHandle;
                lastWaitTimeout = timeout;
                signaled = childWaitSignaled;
                waitError = 0U;
                return true;
            };
            operations.terminate = [&childTerminationCalled, &childTerminationExitCode](
                std::uint32_t exitCode, std::uint32_t& terminateError) {
                childTerminationCalled = true;
                childTerminationExitCode = exitCode;
                terminateError = 0U;
                return true;
            };
            operations.processExitCode = [](
                std::uint32_t& code, std::uint32_t& exitError) {
                code = runtime::kProcessStillActive;
                exitError = 0U;
                return true;
            };
            operations.threadExitCode = [](
                std::uint32_t& code, std::uint32_t& exitError) {
                code = 0U;
                exitError = 0U;
                return true;
            };
            error = 0U;
            return true;
        });

    const std::array<std::uint8_t, 7U> callerCode{
        0xFFU, 0x15U, 0x00U, 0x30U, 0x00U, 0x00U, 0x90U
    };
    ok &= expect(stack.valid(), "creates guest stack");
    ok &= expect(memory.map(kIatAddress, 4U, {true, true, false}) &&
                     memory.map(kCodeAddress,
                                static_cast<std::uint32_t>(callerCode.size()),
                                {true, true, false}) &&
                     memory.map(kOutputAddress, 16U, {true, true, false}) &&
                     memory.map(0x6000U, 0x500U, {true, true, false}) &&
                     memory.writeBytes(kCodeAddress, callerCode) &&
                     memory.write32(0x6200U, 68U) &&
                     memory.writeBytes(0x6000U, std::array<std::uint8_t, 10U>{
                         'c', 'h', 'i', 'l', 'd', '.', 'e', 'x', 'e', 0U}) &&
                     memory.writeBytes(0x6100U, std::array<std::uint8_t, 20U>{
                         'c', 0U, 'h', 0U, 'i', 0U, 'l', 0U, 'd', 0U,
                         'w', 0U, '.', 0U, 'e', 0U, 'x', 0U, 'e', 0U}) &&
                     memory.writeBytes(0x6120U, std::array<std::uint8_t, 2U>{0U, 0U}) &&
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
    const auto waitForSingleObject = resolve(registry, "kernel32.dll", "WaitForSingleObject");
    const auto exitProcess = resolve(registry, "kernel32.dll", "ExitProcess");
    const auto closeHandle = resolve(registry, "kernel32.dll", "CloseHandle");
    const auto createProcessA = resolve(registry, "kernel32.dll", "CreateProcessA");
    const auto createProcessW = resolve(registry, "kernel32.dll", "CreateProcessW");
    ok &= expect(getCurrentProcess && openProcess && getProcessId &&
                     getExitCodeProcess && terminateProcess && exitProcess && closeHandle &&
                     waitForSingleObject && createProcessA && createProcessW,
                 "resolves process APIs and CloseHandle");

    auto state = invoke(
        memory, stack, dispatcher, createProcessA,
        {0x6000U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x6200U, kOutputAddress});
    std::uint32_t childProcessHandle = 0U;
    std::uint32_t childThreadHandle = 0U;
    std::uint32_t childProcessId = 0U;
    std::uint32_t childThreadId = 0U;
    ok &= expect(reg(state, Register32::eax) == 1U && launcherCalls == 1U &&
                     !lastChildRequest.wide &&
                     lastChildRequest.applicationName == "child.exe" &&
                     memory.read32(kOutputAddress, childProcessHandle) &&
                     memory.read32(kOutputAddress + 4U, childThreadHandle) &&
                     memory.read32(kOutputAddress + 8U, childProcessId) &&
                     memory.read32(kOutputAddress + 12U, childThreadId) &&
                     childProcessHandle != 0U && childThreadHandle != 0U &&
                     childProcessId == 5001U && childThreadId == 6001U,
                 "CreateProcessA dispatches to the configured launcher and writes PROCESS_INFORMATION");

    state = invoke(memory, stack, dispatcher, waitForSingleObject,
                   {childProcessHandle, 0U});
    ok &= expect(reg(state, Register32::eax) == 0x00000102U &&
                     childWaitCalls == 1U && !lastWaitWasThread &&
                     lastWaitTimeout == 0U,
                 "WaitForSingleObject reports WAIT_TIMEOUT for an active child");

    childWaitSignaled = true;
    state = invoke(memory, stack, dispatcher, waitForSingleObject,
                   {childThreadHandle, 250U});
    ok &= expect(reg(state, Register32::eax) == 0U &&
                     childWaitCalls == 2U && lastWaitWasThread &&
                     lastWaitTimeout == 250U,
                 "WaitForSingleObject waits on the child primary thread");

    state = invoke(memory, stack, dispatcher, waitForSingleObject,
                   {0xDEAD0000U, 0U});
    ok &= expect(reg(state, Register32::eax) == 0xFFFFFFFFU &&
                     environment.lastError() == runtime::kProcessErrorInvalidHandle,
                 "WaitForSingleObject rejects an invalid child handle");

    constexpr std::uint32_t kChildExitCode = 0x1234ABCDU;
    state = invoke(memory, stack, dispatcher, terminateProcess,
                   {childProcessHandle, kChildExitCode});
    ok &= expect(reg(state, Register32::eax) == 1U &&
                     state.eip != runtime::kGuestApiProcessExitAddress &&
                     !processes.terminationRequested() &&
                     childTerminationCalled &&
                     childTerminationExitCode == kChildExitCode,
                 "TerminateProcess ends a child without terminating the parent guest");

    state = invoke(
        memory, stack, dispatcher, createProcessW,
        {0x6100U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x6200U, kOutputAddress});
    ok &= expect(reg(state, Register32::eax) == 1U && launcherCalls == 2U &&
                     lastChildRequest.wide &&
                     lastChildRequest.applicationName == "childw.exe",
                 "CreateProcessW decodes UTF-16 input and dispatches to the configured launcher");

    launcherShouldFail = true;
    state = invoke(
        memory, stack, dispatcher, createProcessA,
        {0x6000U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x6200U, kOutputAddress});
    ok &= expect(reg(state, Register32::eax) == 0U &&
                     environment.lastError() == 123U,
                 "CreateProcessA propagates child-launcher errors");
    launcherShouldFail = false;

    ok &= expect(memory.write32(0x6200U, 4U),
                 "prepares invalid STARTUPINFO size");
    state = invoke(
        memory, stack, dispatcher, createProcessA,
        {0x6000U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x6200U, kOutputAddress});
    ok &= expect(reg(state, Register32::eax) == 0U &&
                     environment.lastError() == runtime::kProcessErrorNoAccess &&
                     launcherCalls == 3U,
                 "CreateProcessA rejects undersized STARTUPINFO before launching");
    ok &= expect(memory.write32(0x6200U, 68U),
                 "restores valid STARTUPINFO size");

    state = invoke(memory, stack, dispatcher, getCurrentProcess);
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
