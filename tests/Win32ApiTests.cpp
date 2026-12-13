#include "wincompat/runtime/Win32Api.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using wincompat::cpu::CpuState32;
using wincompat::cpu::Memory32;
using wincompat::cpu::MemoryPermissions;
using wincompat::cpu::Register32;
using wincompat::cpu::Stack32;
using wincompat::cpu::StopReason;
using wincompat::pe::ImportedSymbol;
using wincompat::runtime::ApiLookupStatus;
using wincompat::runtime::ApiRegistry;
using wincompat::runtime::GuestApiDispatcher;
using wincompat::runtime::Win32ApiEnvironment;

constexpr std::uint32_t kIatAddress = 0x3000U;
constexpr std::uint32_t kCodeAddress = 0x4000U;
constexpr std::uint32_t kOutputAddress = 0x5000U;
constexpr std::uint32_t kSystemInfoAddress = 0x9000U;
constexpr std::uint32_t kThunkBase = 0x7000U;
constexpr std::uint32_t kStackBase = 0x8000U;
constexpr std::uint32_t kStackSize = 512U;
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

std::uint64_t readU64(const Memory32& memory, std::uint32_t address) {
    std::uint32_t low = 0U;
    std::uint32_t high = 0U;
    if (!memory.read32(address, low) ||
        !memory.read32(address + 4U, high)) {
        return 0U;
    }
    return static_cast<std::uint64_t>(low) |
           (static_cast<std::uint64_t>(high) << 32U);
}

bool prepareGuest(Memory32& memory) {
    const std::array<std::uint8_t, 7> code{
        0xFFU, 0x15U, 0x00U, 0x30U, 0x00U, 0x00U, // call [0x3000]
        0x90U                                      // nop
    };
    if (!memory.map(kIatAddress, 4U, MemoryPermissions{true, true, false}) ||
        !memory.map(kCodeAddress, static_cast<std::uint32_t>(code.size()),
                    MemoryPermissions{true, true, false}) ||
        !memory.map(kOutputAddress, 16U,
                    MemoryPermissions{true, true, false}) ||
        !memory.map(kSystemInfoAddress, 36U,
                    MemoryPermissions{true, true, false})) {
        return false;
    }
    if (!memory.writeBytes(kCodeAddress, code)) {
        return false;
    }
    return memory.protect(
        kCodeAddress, static_cast<std::uint32_t>(code.size()),
        MemoryPermissions{true, false, true});
}

std::uint32_t resolveAddress(const ApiRegistry& registry,
                             std::string_view module,
                             std::string_view name) {
    ImportedSymbol symbol{};
    symbol.name = std::string(name);
    const auto resolution = registry.resolve(module, symbol);
    return resolution.status == ApiLookupStatus::found
        ? resolution.guestAddress
        : 0U;
}

bool setIatTarget(Memory32& memory, std::uint32_t target) {
    if (!memory.protect(
            kIatAddress, 4U, MemoryPermissions{true, true, false})) {
        return false;
    }
    if (!memory.write32(kIatAddress, target)) {
        return false;
    }
    return memory.protect(
        kIatAddress, 4U, MemoryPermissions{true, false, false});
}

wincompat::cpu::ExecutionResult invoke(
    Memory32& memory,
    Stack32& stack,
    const GuestApiDispatcher& dispatcher,
    std::uint32_t thunkAddress,
    const std::vector<std::uint32_t>& arguments = {},
    CpuState32 initialState = {}) {
    if (!setIatTarget(memory, thunkAddress) ||
        !stack.setStackPointer(kStackTop)) {
        wincompat::cpu::ExecutionResult result{};
        result.reason = StopReason::invalidState;
        result.error = "Could not prepare the API call";
        return result;
    }
    for (auto argument = arguments.rbegin();
         argument != arguments.rend(); ++argument) {
        if (!stack.push32(*argument)) {
            wincompat::cpu::ExecutionResult result{};
            result.reason = StopReason::stackFault;
            result.error = "Could not push an API argument";
            return result;
        }
    }
    return wincompat::runtime::run32WithApiDispatch(
        memory, stack, kCodeAddress, 7U, initialState, dispatcher);
}

} // namespace

int main() {
    bool ok = true;

    Memory32 memory(4096U);
    Stack32 stack(memory, kStackBase, kStackSize);
    ApiRegistry registry;
    GuestApiDispatcher dispatcher;
    Win32ApiEnvironment environment(4242U, 77U);

    ok &= expect(stack.valid(), "creates the guest stack");
    ok &= expect(prepareGuest(memory), "maps the guest IAT, code and output data");

    const auto installed = wincompat::runtime::registerCoreWin32Apis(
        registry, dispatcher, memory, environment, kThunkBase);
    ok &= expect(installed.success, "installs the core Win32 API set");
    ok &= expect(installed.apiCount == 12U,
                 "registers twelve core Win32 APIs");

    const auto setLastErrorAddress =
        resolveAddress(registry, "KERNEL32.DLL", "SetLastError");
    const auto getLastErrorAddress =
        resolveAddress(registry, "kernelbase.dll", "GetLastError");
    ok &= expect(setLastErrorAddress != 0U && getLastErrorAddress != 0U,
                 "registers API names in kernel32 and kernelbase");

    auto result = invoke(
        memory, stack, dispatcher, setLastErrorAddress, {1234U});
    ok &= expect(result.completed(), "dispatches SetLastError");
    ok &= expect(environment.lastError() == 1234U,
                 "SetLastError updates the guest error state");
    ok &= expect(stack.stackPointer() == kStackTop,
                 "SetLastError uses stdcall argument cleanup");

    result = invoke(memory, stack, dispatcher, getLastErrorAddress);
    ok &= expect(result.completed(), "dispatches GetLastError");
    ok &= expect(reg(result.state, Register32::eax) == 1234U,
                 "GetLastError returns the stored value in EAX");

    const auto processIdAddress =
        resolveAddress(registry, "kernel32.dll", "GetCurrentProcessId");
    result = invoke(memory, stack, dispatcher, processIdAddress);
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 4242U,
                 "GetCurrentProcessId returns the configured guest process ID");

    const auto threadIdAddress =
        resolveAddress(registry, "kernel32.dll", "GetCurrentThreadId");
    result = invoke(memory, stack, dispatcher, threadIdAddress);
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 77U,
                 "GetCurrentThreadId returns the configured guest thread ID");

    const auto debuggerAddress =
        resolveAddress(registry, "kernel32.dll", "IsDebuggerPresent");
    result = invoke(memory, stack, dispatcher, debuggerAddress);
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U,
                 "IsDebuggerPresent reports no guest debugger");

    const auto tickCountAddress =
        resolveAddress(registry, "kernel32.dll", "GetTickCount");
    result = invoke(memory, stack, dispatcher, tickCountAddress);
    ok &= expect(result.completed(), "dispatches GetTickCount");

    const auto tickCount64Address =
        resolveAddress(registry, "kernelbase.dll", "GetTickCount64");
    result = invoke(memory, stack, dispatcher, tickCount64Address);
    const auto tickCount64 =
        static_cast<std::uint64_t>(reg(result.state, Register32::eax)) |
        (static_cast<std::uint64_t>(reg(result.state, Register32::edx)) << 32U);
    ok &= expect(result.completed() && tickCount64 < 60000ULL,
                 "GetTickCount64 returns a monotonic guest uptime");

    const auto frequencyAddress =
        resolveAddress(registry, "kernel32.dll", "QueryPerformanceFrequency");
    result = invoke(memory, stack, dispatcher, frequencyAddress,
                    {kOutputAddress});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 1U,
                 "QueryPerformanceFrequency succeeds for writable guest memory");
    ok &= expect(readU64(memory, kOutputAddress) == 1000000000ULL,
                 "QueryPerformanceFrequency writes the advertised frequency");

    const auto counterAddress =
        resolveAddress(registry, "kernel32.dll", "QueryPerformanceCounter");
    result = invoke(memory, stack, dispatcher, counterAddress,
                    {kOutputAddress});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 1U,
                 "QueryPerformanceCounter writes guest memory");
    ok &= expect(readU64(memory, kOutputAddress) > 0ULL,
                 "QueryPerformanceCounter returns elapsed high-resolution ticks");

    const auto fileTimeAddress =
        resolveAddress(registry, "kernel32.dll", "GetSystemTimeAsFileTime");
    result = invoke(memory, stack, dispatcher, fileTimeAddress,
                    {kOutputAddress});
    ok &= expect(result.completed(),
                 "dispatches GetSystemTimeAsFileTime");
    ok &= expect(readU64(memory, kOutputAddress) > 130000000000000000ULL,
                 "GetSystemTimeAsFileTime writes Windows-epoch time");

    result = invoke(memory, stack, dispatcher, counterAddress, {0x6000U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U,
                 "QueryPerformanceCounter safely rejects an invalid output pointer");
    ok &= expect(environment.lastError() ==
                     wincompat::runtime::kWin32ErrorInvalidParameter,
                 "invalid Win32 output pointers set ERROR_INVALID_PARAMETER");

    result = invoke(memory, stack, dispatcher, frequencyAddress, {0x6000U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         wincompat::runtime::kWin32ErrorInvalidParameter,
                 "QueryPerformanceFrequency rejects invalid output pointers");

    const auto systemInfoAddress =
        resolveAddress(registry, "kernel32.dll", "GetSystemInfo");
    result = invoke(memory, stack, dispatcher, systemInfoAddress,
                    {kSystemInfoAddress});
    std::uint32_t pageSize = 0U;
    std::uint32_t processorCount = 0U;
    std::uint32_t allocationGranularity = 0U;
    ok &= expect(result.completed() &&
                     memory.read32(kSystemInfoAddress + 4U, pageSize) &&
                     memory.read32(kSystemInfoAddress + 20U, processorCount) &&
                     memory.read32(kSystemInfoAddress + 28U, allocationGranularity) &&
                     pageSize == 4096U && processorCount == 1U &&
                     allocationGranularity == 65536U,
                 "GetSystemInfo reports the emulated x86 guest system");

    const auto nativeSystemInfoAddress =
        resolveAddress(registry, "kernelbase.dll", "GetNativeSystemInfo");
    result = invoke(memory, stack, dispatcher, nativeSystemInfoAddress,
                    {kSystemInfoAddress});
    std::uint32_t architecture = 0U;
    ok &= expect(result.completed() &&
                     memory.read32(kSystemInfoAddress + 4U, pageSize) &&
                     memory.read32(kSystemInfoAddress + 20U, processorCount) &&
                     memory.read32(kSystemInfoAddress, architecture) &&
                     architecture == 0U && pageSize == 4096U &&
                     processorCount == 1U,
                 "GetNativeSystemInfo reports the guest-visible architecture");

    result = invoke(memory, stack, dispatcher, systemInfoAddress, {0x6000U});
    ok &= expect(result.completed() &&
                     environment.lastError() ==
                         wincompat::runtime::kWin32ErrorInvalidParameter,
                 "GetSystemInfo rejects an invalid output pointer");

    const auto originalHandlerCount = dispatcher.hasHandler(kThunkBase);
    const auto duplicateInstall = wincompat::runtime::registerCoreWin32Apis(
        registry, dispatcher, memory, environment, kThunkBase);
    ok &= expect(!duplicateInstall.success && originalHandlerCount,
                 "rejects duplicate API installation without replacing handlers");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
