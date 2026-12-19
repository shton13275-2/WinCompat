#include "wincompat/runtime/Win32CrtApi64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAIL: " << message << '\n';
    return condition;
}
} // namespace

int main() {
    using namespace wincompat;
    bool ok = true;
    cpu::Memory64 memory(0x40000U);
    runtime::ApiRegistry registry;
    runtime::GuestApiDispatcher64 dispatcher;
    runtime::Win32ApiEnvironment64 environment(1U, 1U);
    runtime::GuestMemoryManager64 manager(memory);
    std::uint32_t heapError = 0U;
    ok &= expect(manager.initialize(heapError), "initializes the process heap");
    ok &= expect(memory.map(0x70000000ULL, 0x1000U), "maps the guest call stack");
    constexpr std::uint64_t initializerCode = 0x60000000ULL;
    constexpr std::uint64_t initializerTeb = 0x60001000ULL;
    constexpr std::uint64_t initializerStack = 0x60002000ULL;
    constexpr std::uint64_t initializerExit = 0x60003000ULL;
    constexpr std::uint64_t initializerCounter = 0x60004000ULL;
    constexpr std::uint64_t initializerTable = 0x60005000ULL;
    ok &= expect(memory.map(initializerCode, 0x1000U, {true, true, true}) &&
                     memory.map(initializerTeb, 0x1000U) &&
                     memory.map(initializerCounter, 0x1000U) &&
                     memory.map(initializerTable, 0x1000U) &&
                     memory.map(0x60006000ULL, 0x1000U),
                 "maps guest CRT initializer fixtures");
    const std::array<std::uint8_t, 17U> initializerBytes{
        0x48U, 0xB8U, 0x00U, 0x40U, 0x00U, 0x60U, 0x00U, 0x00U, 0x00U, 0x00U,
        0xC7U, 0x00U, 0x2AU, 0x00U, 0x00U, 0x00U, 0xC3U};
    ok &= expect(memory.writeBytes(initializerCode, initializerBytes) &&
                     memory.write64(initializerTable, initializerCode),
                 "writes a guest initializer and its function pointer");
    const std::vector<runtime::GuestCodeRegion64> initializerRegions{
        {initializerCode, initializerBytes.size()}};
    runtime::GuestCrtExecutionContext64 crtContext{
        &initializerRegions, initializerTeb, initializerStack, 0x1000U,
        initializerExit, 10000U, {}, {}};
    crtContext.executablePath = "C:\\7-Zip\\7za.exe";
    crtContext.commandLineArguments = {"l", "archive.7z"};

    const auto installed = runtime::registerCrtWin32Apis64(
        registry, dispatcher, memory, environment, manager, 0x50003000ULL,
        &crtContext);
    ok &= expect(installed.success && installed.apiCount == runtime::kCrtWin32Api64Count,
                 "registers the supported MSVCRT base functions");

    pe::ImportedSymbol commandLineSymbol{};
    commandLineSymbol.name = "_acmdln";
    pe::ImportedSymbol fileModeSymbol{};
    fileModeSymbol.name = "_fmode";
    pe::ImportedSymbol commitModeSymbol{};
    commitModeSymbol.name = "_commode";
    const auto commandLine = registry.resolve("msvcrt.dll", commandLineSymbol);
    const auto fileMode = registry.resolve("msvcrt.dll", fileModeSymbol);
    const auto commitMode = registry.resolve("msvcrt.dll", commitModeSymbol);
    ok &= expect(commandLine.status == runtime::ApiLookupStatus::found &&
                     !commandLine.executable &&
                     fileMode.status == runtime::ApiLookupStatus::found &&
                     !fileMode.executable &&
                     commitMode.status == runtime::ApiLookupStatus::found &&
                     !commitMode.executable,
                 "registers MSVCRT data imports as readable data, not executable thunks");
    std::uint64_t commandLinePointer = 0U;
    std::array<std::uint8_t, 1U> commandTerminator{};
    ok &= expect(memory.read64(commandLine.guestAddress, commandLinePointer) &&
                     commandLinePointer == 0x50004100ULL &&
                     memory.readBytes(commandLinePointer, commandTerminator) &&
                     commandTerminator[0] == 0U,
                 "initializes the MSVCRT command-line data pointer");

    const auto invoke = [&](const char* name, std::uint64_t first,
                            std::uint64_t second, std::uint64_t third) {
        pe::ImportedSymbol symbol{};
        symbol.name = name;
        const auto resolved = registry.resolve("msvcrt.dll", symbol);
        if (resolved.status != runtime::ApiLookupStatus::found) {
            return std::pair<bool, std::uint64_t>{false, 0U};
        }
        constexpr std::uint64_t rsp = 0x70000100ULL;
        constexpr std::uint64_t returnAddress = 0x70000200ULL;
        if (!memory.write64(rsp, returnAddress)) {
            return std::pair<bool, std::uint64_t>{false, 0U};
        }
        cpu::CpuState64 state{};
        state.registers[cpu::registerIndex(cpu::Register64::rsp)] = rsp;
        state.registers[cpu::registerIndex(cpu::Register64::rcx)] = first;
        state.registers[cpu::registerIndex(cpu::Register64::rdx)] = second;
        state.registers[cpu::registerIndex(cpu::Register64::r8)] = third;
        const auto dispatched = dispatcher.dispatch(
            resolved.guestAddress, state, memory, returnAddress);
        return std::pair<bool, std::uint64_t>{
            dispatched.success,
            state.registers[cpu::registerIndex(cpu::Register64::rax)]};
    };

    const auto initializer = invoke(
        "_initterm", initializerTable, initializerTable + sizeof(std::uint64_t), 0U);
    std::array<std::uint8_t, 4U> initializerResult{};
    ok &= expect(initializer.first && initializer.second == 0U &&
                     memory.readBytes(initializerCounter, initializerResult) &&
                     initializerResult == std::array<std::uint8_t, 4U>{42U, 0U, 0U, 0U} &&
                     !memory.canRead(initializerStack, 1U),
                 "_initterm executes guest initializer functions and releases its isolated stack");

    const auto mainArgs = invoke("__getmainargs",
        0x60006000ULL, 0x60006008ULL, 0x60006010ULL);
    std::array<std::uint8_t, 4U> argcBytes{};
    std::uint64_t argv = 0U, envp = 0U, argv0 = 0U, argv1 = 0U, argv2 = 0U;
    std::uint64_t argvEnd = 1U, envp0 = 1U;
    std::array<std::uint8_t, 17U> executableName{};
    std::array<std::uint8_t, 2U> listArgument{};
    std::array<std::uint8_t, 11U> archiveArgument{};
    ok &= expect(mainArgs.first && mainArgs.second == 0U &&
                     memory.readBytes(0x60006000ULL, argcBytes) &&
                     argcBytes == std::array<std::uint8_t, 4U>{3U, 0U, 0U, 0U} &&
                     memory.read64(0x60006008ULL, argv) &&
                     memory.read64(0x60006010ULL, envp) &&
                     memory.read64(argv, argv0) &&
                     memory.read64(argv + 8U, argv1) &&
                     memory.read64(argv + 16U, argv2) &&
                     memory.read64(argv + 24U, argvEnd) && argvEnd == 0U &&
                     memory.read64(envp, envp0) && envp0 == 0U &&
                     memory.readBytes(argv0, executableName) &&
                     executableName.back() == 0U &&
                     std::string(executableName.begin(), executableName.end() - 1) ==
                         "C:\\7-Zip\\7za.exe" &&
                     memory.readBytes(argv1, listArgument) &&
                     listArgument == std::array<std::uint8_t, 2U>{'l', 0U} &&
                     memory.readBytes(argv2, archiveArgument) &&
                     std::string(archiveArgument.begin(), archiveArgument.end() - 1) ==
                         "archive.7z",
                 "__getmainargs builds argv[0] plus supplied command-line arguments and an empty environment");

    const auto allocation = invoke("malloc", 96U, 0U, 0U);
    ok &= expect(allocation.first && allocation.second != 0U,
                 "malloc returns a guest heap allocation");
    const auto fill = invoke("memset", allocation.second, 0x41U, 5U);
    ok &= expect(fill.first && fill.second == allocation.second,
                 "memset fills guest memory and returns the destination");
    std::array<std::uint8_t, 5U> bytes{};
    ok &= expect(memory.readBytes(allocation.second, bytes) &&
                     bytes == std::array<std::uint8_t, 5U>{
                         0x41U, 0x41U, 0x41U, 0x41U, 0x41U},
                 "memset writes the expected bytes");
    const std::array<std::uint8_t, 2U> terminator{0U, 0U};
    ok &= expect(memory.writeBytes(allocation.second + 5U, terminator),
                 "writes a string terminator");
    const auto length = invoke("strlen", allocation.second, 0U, 0U);
    ok &= expect(length.first && length.second == 5U,
                 "strlen reads a bounded guest C string");

    const std::array<std::uint8_t, 2U> aEnd{'a', 0U};
    const std::array<std::uint8_t, 2U> bEnd{'b', 0U};
    ok &= expect(memory.writeBytes(allocation.second + 16U, aEnd) &&
                     memory.writeBytes(allocation.second + 20U, bEnd),
                 "writes narrow strings for strcmp");
    const auto equalText = invoke("strcmp", allocation.second + 16U,
                                  allocation.second + 16U, 0U);
    const auto orderedText = invoke("strcmp", allocation.second + 16U,
                                    allocation.second + 20U, 0U);
    ok &= expect(equalText.first && static_cast<std::int64_t>(equalText.second) == 0 &&
                     orderedText.first && static_cast<std::int64_t>(orderedText.second) < 0,
                 "strcmp compares guest strings with C ordering");

    const std::array<std::uint8_t, 6U> wideA{'A', 0U, 'B', 0U, 0U, 0U};
    const std::array<std::uint8_t, 4U> wideB{'A', 0U, 0U, 0U};
    ok &= expect(memory.writeBytes(allocation.second + 32U, wideA) &&
                     memory.writeBytes(allocation.second + 40U, wideB),
                 "writes UTF-16 strings for wide CRT APIs");
    const auto wideLength = invoke("wcslen", allocation.second + 32U, 0U, 0U);
    const auto wideOrder = invoke("wcscmp", allocation.second + 32U,
                                  allocation.second + 40U, 0U);
    const std::array<std::uint8_t, 4U> wideNeedle{'B', 0U, 0U, 0U};
    ok &= expect(memory.writeBytes(allocation.second + 48U, wideNeedle),
                 "writes a UTF-16 substring needle");
    const auto wideSearch = invoke("wcsstr", allocation.second + 32U,
                                   allocation.second + 48U, 0U);
    ok &= expect(wideLength.first && wideLength.second == 2U &&
                     wideOrder.first && static_cast<std::int64_t>(wideOrder.second) > 0 &&
                     wideSearch.first && wideSearch.second == allocation.second + 34U,
                 "wide string length, comparison, and substring search work");
    const auto seed = invoke("srand", 1U, 0U, 0U);
    const auto random = invoke("rand", 0U, 0U, 0U);
    ok &= expect(seed.first && random.first && random.second == 41U,
                 "MSVCRT rand follows the seeded 15-bit sequence");
    const auto freed = invoke("free", allocation.second, 0U, 0U);
    ok &= expect(freed.first && freed.second == 0U,
                 "free releases the guest heap allocation");

    std::string cleanupError;
    ok &= expect(manager.release(cleanupError), "releases the guest heap");
    ok &= expect(memory.unmap(0x50004000ULL, runtime::kCrtWin32Api64DataBytes),
                 "unmaps the C runtime data range");
    ok &= expect(memory.unmap(0x50003000ULL,
                     runtime::kCrtWin32Api64Count * 16U),
                 "unmaps the C runtime thunk range");
    for (std::size_t index = 0U; index < runtime::kCrtWin32Api64Count; ++index) {
        static_cast<void>(dispatcher.unregisterHandler(
            0x50003000ULL + index * 16U));
    }
    ok &= expect(registry.unregisterModule("msvcrt.dll"),
                 "unregisters the MSVCRT namespace");
    ok &= expect(memory.unmap(0x60006000ULL, 0x1000U),
                 "unmaps the CRT argument fixture");
    ok &= expect(memory.unmap(0x70000000ULL, 0x1000U),
                 "unmaps the guest call stack");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
