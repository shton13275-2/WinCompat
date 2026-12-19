#include "wincompat/runtime/Win32Api64.hpp"
#include "wincompat/runtime/Win32FileApi64.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>

namespace {

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

std::uint64_t reg(const wincompat::cpu::CpuState64& state,
                  wincompat::cpu::Register64 index) {
    return state.registers[wincompat::cpu::registerIndex(index)];
}

void setReg(wincompat::cpu::CpuState64& state,
            wincompat::cpu::Register64 index, std::uint64_t value) {
    state.registers[wincompat::cpu::registerIndex(index)] = value;
}

bool read32(wincompat::cpu::Memory64& memory, std::uint64_t address,
            std::uint32_t& value) {
    std::array<std::uint8_t, 4U> bytes{};
    if (!memory.readBytes(address, bytes)) return false;
    value = static_cast<std::uint32_t>(bytes[0U]) |
        (static_cast<std::uint32_t>(bytes[1U]) << 8U) |
        (static_cast<std::uint32_t>(bytes[2U]) << 16U) |
        (static_cast<std::uint32_t>(bytes[3U]) << 24U);
    return true;
}

} // namespace

int main() {
    using namespace wincompat;
    bool ok = true;

    cpu::Memory64 memory(0x10000U);
    runtime::ApiRegistry registry;
    runtime::GuestApiDispatcher64 dispatcher;
    runtime::Win32ApiEnvironment64 environment(42U, 7U);
    constexpr std::uint64_t kCommandLine = 0x0000000060000800ULL;
    constexpr std::uint64_t kThunkBase = 0x0000000050000000ULL;
    constexpr std::uint64_t kFileThunkBase = 0x0000000050002800ULL;
    constexpr std::uint64_t kStackBase = 0x0000000060000000ULL;
    constexpr std::uint64_t kExitAddress = 0x0000000070000000ULL;
    constexpr std::uint64_t kTebBase = 0x0000000072000000ULL;

    ok &= expect(memory.map(kStackBase, 0x1000U,
                            cpu::MemoryPermissions64{true, true, false}),
                 "maps a guest stack for API dispatch");
    ok &= expect(memory.map(kTebBase, 0x1000U,
                            cpu::MemoryPermissions64{true, true, false}) &&
                     environment.bindThreadTebLastErrorSlot(memory, kTebBase),
                 "binds the API environment to the current thread's TEB LastErrorValue");
    const auto installed = runtime::registerCoreWin32Apis64(
        registry, dispatcher, memory, environment, kThunkBase);
    ok &= expect(installed.success &&
                     installed.apiCount == runtime::kCoreWin32Api64Count &&
                     dispatcher.hasHandler(kThunkBase),
                 "installs the initial x64 kernel32 API thunk set");

    runtime::VirtualFileSystem fileSystem(0x10000U);
    const auto fileApis = runtime::registerFileWin32Apis64(
        registry, dispatcher, memory, environment, fileSystem, kFileThunkBase);
    ok &= expect(fileApis.success &&
                     fileApis.apiCount == runtime::kFileWin32Api64Count,
                 "installs the x64 file APIs used by 7za");

    pe::ImportedSymbol tickSymbol{};
    tickSymbol.name = "GetTickCount64";
    const auto tick = registry.resolve("kernel32.dll", tickSymbol);
    const auto tickBase = registry.resolve("kernelbase.dll", tickSymbol);
    ok &= expect(tick.status == runtime::ApiLookupStatus::found &&
                     tick.guestAddress == kThunkBase + 3U * 16U &&
                     tickBase.guestAddress == tick.guestAddress,
                 "publishes the same API address through kernel32 and kernelbase");

    runtime::Win32ApiInstallResult64 duplicate{};
    duplicate = runtime::registerCoreWin32Apis64(
        registry, dispatcher, memory, environment, kThunkBase);
    ok &= expect(!duplicate.success,
                 "rejects duplicate x64 API thunk registration");

    cpu::CpuState64 state{};
    constexpr std::uint64_t kRsp = kStackBase + 0x100U;
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes an API return sentinel");
    setReg(state, cpu::Register64::rsp, kRsp);
    pe::ImportedSymbol setLastErrorSymbol{};
    setLastErrorSymbol.name = "SetLastError";
    const auto setLastError = registry.resolve(
        "kernel32.dll", setLastErrorSymbol);
    setReg(state, cpu::Register64::rcx, 123U);
    const auto setResult = dispatcher.dispatch(
        setLastError.guestAddress, state, memory, kExitAddress);
    std::array<std::uint8_t, 4U> tebErrorBytes{};
    const bool tebErrorRead = memory.readBytes(kTebBase + 0x68U, tebErrorBytes);
    const std::uint32_t tebErrorValue =
        static_cast<std::uint32_t>(tebErrorBytes[0U]) |
        (static_cast<std::uint32_t>(tebErrorBytes[1U]) << 8U) |
        (static_cast<std::uint32_t>(tebErrorBytes[2U]) << 16U) |
        (static_cast<std::uint32_t>(tebErrorBytes[3U]) << 24U);
    ok &= expect(setResult.success && environment.lastError() == 123U &&
                     tebErrorRead && tebErrorValue == 123U &&
                     state.rip == kExitAddress &&
                     reg(state, cpu::Register64::rsp) == kRsp + 8U,
                 "dispatches SetLastError and writes the TEB LastErrorValue");

    constexpr std::uint64_t kSecondTebBase = 0x0000000073000000ULL;
    ok &= expect(memory.map(kSecondTebBase, 0x1000U,
                            cpu::MemoryPermissions64{true, true, false}) &&
                     environment.bindThreadTebLastErrorSlot(
                         99U, memory, kSecondTebBase),
                 "binds an independent LastErrorValue slot for another thread");
    ok &= expect(!environment.bindThreadTebLastErrorSlot(
                         100U, memory,
                         std::numeric_limits<std::uint64_t>::max() - 0x20U),
                 "rejects a TEB base whose LastErrorValue address would overflow");
    environment.setThreadId(99U);
    environment.setLastError(789U);
    ok &= expect(environment.lastError() == 789U,
                 "reads the second thread's independent LastError value");
    environment.setThreadId(7U);
    ok &= expect(environment.lastError() == 123U,
                 "restores the first thread's LastError without cross-thread leakage");
    environment.setThreadId(99U);
    ok &= expect(environment.lastError() == 789U,
                 "preserves the second thread's LastError after switching back");
    environment.setThreadId(7U);

    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "restores the API return sentinel");
    setReg(state, cpu::Register64::rsp, kRsp);
    pe::ImportedSymbol getLastErrorSymbol{};
    getLastErrorSymbol.name = "GetLastError";
    const auto getLastError = registry.resolve(
        "kernel32.dll", getLastErrorSymbol);
    const std::array<std::uint8_t, 4U> externalError{
        0xC8U, 0x01U, 0x00U, 0x00U
    };
    ok &= expect(memory.writeBytes(kTebBase + 0x68U, externalError),
                 "updates the current TEB LastErrorValue directly");
    const auto getResult = dispatcher.dispatch(
        getLastError.guestAddress, state, memory, kExitAddress);
    ok &= expect(getResult.success && reg(state, cpu::Register64::rax) == 456U,
                 "reads GetLastError from the current TEB slot");

    constexpr std::uint64_t kOutput = kStackBase + 0x300U;
    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "restores the API return sentinel for counter query");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, kOutput);
    pe::ImportedSymbol queryCounterSymbol{};
    queryCounterSymbol.name = "QueryPerformanceCounter";
    const auto queryCounter = registry.resolve(
        "kernel32.dll", queryCounterSymbol);
    const auto counterResult = dispatcher.dispatch(
        queryCounter.guestAddress, state, memory, kExitAddress);
    std::uint64_t counter = 0U;
    ok &= expect(counterResult.success &&
                     reg(state, cpu::Register64::rax) == 1U &&
                     memory.read64(kOutput, counter) && counter > 0U,
                 "writes QueryPerformanceCounter output through the guest pointer");

    const std::array<std::uint8_t, 12U> commandLineBytes{'7', 0U, 'z', 0U, 'a', 0U, '.', 0U, 'e', 0U, 0U, 0U};
    ok &= expect(memory.writeBytes(kCommandLine, commandLineBytes),
                 "writes a UTF-16 command line buffer for GetCommandLineW");
    environment.setCommandLineAddress(kCommandLine);
    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for GetCommandLineW");
    setReg(state, cpu::Register64::rsp, kRsp);
    pe::ImportedSymbol commandLineSymbol{};
    commandLineSymbol.name = "GetCommandLineW";
    const auto getCommandLine = registry.resolve("kernel32.dll", commandLineSymbol);
    const auto commandLineResult = dispatcher.dispatch(
        getCommandLine.guestAddress, state, memory, kExitAddress);
    ok &= expect(commandLineResult.success &&
                     reg(state, cpu::Register64::rax) == kCommandLine,
                 "returns the process-owned UTF-16 command line from GetCommandLineW");

    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for GetCurrentProcess");
    setReg(state, cpu::Register64::rsp, kRsp);
    pe::ImportedSymbol currentProcessSymbol{};
    currentProcessSymbol.name = "GetCurrentProcess";
    const auto getCurrentProcess = registry.resolve("kernel32.dll", currentProcessSymbol);
    const auto currentProcessResult = dispatcher.dispatch(
        getCurrentProcess.guestAddress, state, memory, kExitAddress);
    ok &= expect(currentProcessResult.success &&
                     reg(state, cpu::Register64::rax) == 0xFFFFFFFFFFFFFFFFULL,
                 "returns the documented current-process pseudo handle");

    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for GetSystemTimeAsFileTime");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, kOutput);
    pe::ImportedSymbol systemTimeSymbol{};
    systemTimeSymbol.name = "GetSystemTimeAsFileTime";
    const auto getSystemTime = registry.resolve("kernel32.dll", systemTimeSymbol);
    const auto systemTimeResult = dispatcher.dispatch(
        getSystemTime.guestAddress, state, memory, kExitAddress);
    std::uint64_t fileTime = 0U;
    ok &= expect(systemTimeResult.success &&
                     memory.read64(kOutput, fileTime) &&
                     fileTime > 116444736000000000ULL,
                 "writes a Windows FILETIME value for the current system time");

    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for FileTimeToSystemTime");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, kOutput);
    setReg(state, cpu::Register64::rdx, kOutput + 0x20U);
    pe::ImportedSymbol fileTimeToSystemTimeSymbol{};
    fileTimeToSystemTimeSymbol.name = "FileTimeToSystemTime";
    const auto fileTimeToSystemTime = registry.resolve(
        "kernel32.dll", fileTimeToSystemTimeSymbol);
    const auto fileTimeToSystemTimeResult = dispatcher.dispatch(
        fileTimeToSystemTime.guestAddress, state, memory, kExitAddress);
    std::array<std::uint8_t, 2U> systemYearBytes{};
    ok &= expect(fileTimeToSystemTimeResult.success &&
                     memory.readBytes(kOutput + 0x20U, systemYearBytes) &&
                     static_cast<std::uint16_t>(
                         static_cast<std::uint16_t>(systemYearBytes[0U]) |
                         (static_cast<std::uint16_t>(systemYearBytes[1U]) << 8U)) >=
                         static_cast<std::uint16_t>(2026U),
                 "converts FILETIME into a Windows SYSTEMTIME structure");

    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for DosDateTimeToFileTime");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, static_cast<std::uint64_t>((2026U - 1980U) << 9U | (12U << 5U) | 19U));
    setReg(state, cpu::Register64::rdx, static_cast<std::uint64_t>((20U << 11U) | (30U << 5U) | 14U));
    setReg(state, cpu::Register64::r8, kOutput + 0x40U);
    pe::ImportedSymbol dosDateTimeSymbol{};
    dosDateTimeSymbol.name = "DosDateTimeToFileTime";
    const auto dosDateTime = registry.resolve("kernel32.dll", dosDateTimeSymbol);
    const auto dosDateTimeResult = dispatcher.dispatch(
        dosDateTime.guestAddress, state, memory, kExitAddress);
    std::uint64_t dosFileTime = 0U;
    ok &= expect(dosDateTimeResult.success &&
                     reg(state, cpu::Register64::rax) == 1U &&
                     memory.read64(kOutput + 0x40U, dosFileTime) &&
                     dosFileTime > 116444736000000000ULL,
                 "converts DOS date/time values into FILETIME");

    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for CompareFileTime");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, kOutput);
    setReg(state, cpu::Register64::rdx, kOutput);
    pe::ImportedSymbol compareFileTimeSymbol{};
    compareFileTimeSymbol.name = "CompareFileTime";
    const auto compareFileTime = registry.resolve("kernel32.dll", compareFileTimeSymbol);
    const auto compareFileTimeResult = dispatcher.dispatch(
        compareFileTime.guestAddress, state, memory, kExitAddress);
    ok &= expect(compareFileTimeResult.success &&
                     static_cast<std::int64_t>(reg(state, cpu::Register64::rax)) == 0,
                 "returns equality when comparing identical FILETIME values");

    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for GetOEMCP");
    setReg(state, cpu::Register64::rsp, kRsp);
    pe::ImportedSymbol oemCodePageSymbol{};
    oemCodePageSymbol.name = "GetOEMCP";
    const auto getOemCodePage = registry.resolve("kernel32.dll", oemCodePageSymbol);
    const auto oemCodePageResult = dispatcher.dispatch(
        getOemCodePage.guestAddress, state, memory, kExitAddress);
    ok &= expect(oemCodePageResult.success &&
                     reg(state, cpu::Register64::rax) == 437U,
                 "reports the configured Windows OEM code page");

    std::uint32_t fileHandle = 0U, fileError = 0U, bytesWritten = 0U;
    ok &= expect(fileSystem.createFile(
                     "C:/archive.7z", runtime::kGenericWrite,
                     runtime::kCreateAlways, fileHandle, fileError),
                 "creates an archive fixture in the guest VFS");
    const std::array<std::uint8_t, 3U> archiveBytes{0x37U, 0x7AU, 0xBCU};
    ok &= expect(fileSystem.writeFile(fileHandle, archiveBytes, bytesWritten, fileError) &&
                     bytesWritten == archiveBytes.size(),
                 "writes the archive fixture to the guest VFS");
    std::uint32_t closeError = 0U;
    ok &= expect(fileSystem.closeHandle(fileHandle, closeError),
                 "closes the archive fixture handle");

    constexpr std::uint64_t kFindPattern = kStackBase + 0x800U;
    constexpr std::uint64_t kFindData = kStackBase + 0x300U;
    const std::array<std::uint8_t, 28U> findPatternBytes{
        'C',0U,':',0U,'/',0U,'a',0U,'r',0U,'c',0U,'h',0U,'i',0U,
        'v',0U,'e',0U,'.',0U,'7',0U,'z',0U,0U,0U};
    ok &= expect(memory.writeBytes(kFindPattern, findPatternBytes),
                 "writes the UTF-16 archive search pattern");
    pe::ImportedSymbol findFirstSymbol{};
    findFirstSymbol.name = "FindFirstFileW";
    pe::ImportedSymbol findNextSymbol{};
    findNextSymbol.name = "FindNextFileW";
    pe::ImportedSymbol findCloseSymbol{};
    findCloseSymbol.name = "FindClose";
    const auto findFirst = registry.resolve("kernel32.dll", findFirstSymbol);
    const auto findNext = registry.resolve("kernelbase.dll", findNextSymbol);
    const auto findClose = registry.resolve("kernel32.dll", findCloseSymbol);
    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for FindFirstFileW");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, kFindPattern);
    setReg(state, cpu::Register64::rdx, kFindData);
    const auto findFirstResult = dispatcher.dispatch(
        findFirst.guestAddress, state, memory, kExitAddress);
    const auto searchHandle = reg(state, cpu::Register64::rax);
    std::uint32_t foundAttributes = 0U, foundSize = 0U;
    ok &= expect(findFirstResult.success && searchHandle != 0xFFFFFFFFU &&
                     read32(memory, kFindData, foundAttributes) &&
                     read32(memory, kFindData + 32U, foundSize) &&
                     foundSize == archiveBytes.size(),
                 "FindFirstFileW returns archive metadata and a search handle");

    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for FindNextFileW");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, searchHandle);
    setReg(state, cpu::Register64::rdx, kFindData);
    const auto findNextResult = dispatcher.dispatch(
        findNext.guestAddress, state, memory, kExitAddress);
    ok &= expect(findNextResult.success && reg(state, cpu::Register64::rax) == 0U &&
                     environment.lastError() == runtime::kErrorNoMoreFiles,
                 "FindNextFileW reports the end of the search");

    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for FindClose");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, searchHandle);
    const auto findCloseResult = dispatcher.dispatch(
        findClose.guestAddress, state, memory, kExitAddress);
    ok &= expect(findCloseResult.success && reg(state, cpu::Register64::rax) == 1U,
                 "FindClose releases the VFS search handle");

    pe::ImportedSymbol findFirstStreamSymbol{};
    findFirstStreamSymbol.name = "FindFirstStreamW";
    pe::ImportedSymbol findNextStreamSymbol{};
    findNextStreamSymbol.name = "FindNextStreamW";
    const auto findFirstStream = registry.resolve("kernel32.dll", findFirstStreamSymbol);
    const auto findNextStream = registry.resolve("kernelbase.dll", findNextStreamSymbol);
    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for FindFirstStreamW");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, kFindPattern);
    setReg(state, cpu::Register64::rdx, 0U);
    setReg(state, cpu::Register64::r8, kFindData);
    setReg(state, cpu::Register64::r9, 0U);
    const auto findFirstStreamResult = dispatcher.dispatch(
        findFirstStream.guestAddress, state, memory, kExitAddress);
    const auto streamHandle = reg(state, cpu::Register64::rax);
    std::uint64_t streamSize = 0U;
    ok &= expect(findFirstStreamResult.success && streamHandle != 0xFFFFFFFFU &&
                     memory.read64(kFindData, streamSize) &&
                     streamSize == archiveBytes.size(),
                 "FindFirstStreamW exposes the default data stream and its size");

    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for FindNextStreamW");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, streamHandle);
    setReg(state, cpu::Register64::rdx, kFindData);
    const auto findNextStreamResult = dispatcher.dispatch(
        findNextStream.guestAddress, state, memory, kExitAddress);
    ok &= expect(findNextStreamResult.success && reg(state, cpu::Register64::rax) == 0U &&
                     environment.lastError() == 38U,
                 "FindNextStreamW reports that the file has no additional streams");

    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for stream FindClose");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, streamHandle);
    const auto closeStreamResult = dispatcher.dispatch(
        findClose.guestAddress, state, memory, kExitAddress);
    ok &= expect(closeStreamResult.success && reg(state, cpu::Register64::rax) == 1U,
                 "FindClose releases the stream enumeration handle");

    pe::ImportedSymbol diskSpaceExSymbol{};
    diskSpaceExSymbol.name = "GetDiskFreeSpaceExW";
    pe::ImportedSymbol tempPathSymbol{};
    tempPathSymbol.name = "GetTempPathW";
    pe::ImportedSymbol driveStringsSymbol{};
    driveStringsSymbol.name = "GetLogicalDriveStringsW";
    const auto diskSpaceEx = registry.resolve("kernel32.dll", diskSpaceExSymbol);
    const auto tempPath = registry.resolve("kernelbase.dll", tempPathSymbol);
    const auto driveStrings = registry.resolve("kernel32.dll", driveStringsSymbol);
    constexpr std::uint64_t kDiskSpaceOutput = kStackBase + 0x600U;
    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for GetDiskFreeSpaceExW");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rdx, kDiskSpaceOutput);
    setReg(state, cpu::Register64::r8, kDiskSpaceOutput + 8U);
    setReg(state, cpu::Register64::r9, kDiskSpaceOutput + 16U);
    const auto diskSpaceResult = dispatcher.dispatch(
        diskSpaceEx.guestAddress, state, memory, kExitAddress);
    std::uint64_t freeAvailable = 0U, totalBytes = 0U, totalFree = 0U;
    ok &= expect(diskSpaceResult.success &&
                     memory.read64(kDiskSpaceOutput, freeAvailable) &&
                     memory.read64(kDiskSpaceOutput + 8U, totalBytes) &&
                     memory.read64(kDiskSpaceOutput + 16U, totalFree) &&
                     totalBytes == 0x10000U && freeAvailable == totalFree &&
                     totalFree == 0x10000U - archiveBytes.size(),
                 "GetDiskFreeSpaceExW reports bounded VFS capacity and remaining space");

    constexpr std::uint64_t kTempPathOutput = kStackBase + 0x700U;
    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for GetTempPathW");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, 16U);
    setReg(state, cpu::Register64::rdx, kTempPathOutput);
    const auto tempPathResult = dispatcher.dispatch(
        tempPath.guestAddress, state, memory, kExitAddress);
    const std::array<std::uint8_t, 18U> expectedTempPath{
        'C',0U,':',0U,'\\',0U,'T',0U,'e',0U,'m',0U,'p',0U,'\\',0U,0U,0U};
    std::array<std::uint8_t, 18U> actualTempPath{};
    ok &= expect(tempPathResult.success && reg(state, cpu::Register64::rax) == 8U &&
                     memory.readBytes(kTempPathOutput, actualTempPath) &&
                     actualTempPath == expectedTempPath,
                 "GetTempPathW returns a real directory in the guest VFS");

    constexpr std::uint64_t kDriveStringsOutput = kStackBase + 0x780U;
    state = {};
    ok &= expect(memory.write64(kRsp, kExitAddress),
                 "writes a return sentinel for GetLogicalDriveStringsW");
    setReg(state, cpu::Register64::rsp, kRsp);
    setReg(state, cpu::Register64::rcx, 5U);
    setReg(state, cpu::Register64::rdx, kDriveStringsOutput);
    const auto driveStringsResult = dispatcher.dispatch(
        driveStrings.guestAddress, state, memory, kExitAddress);
    const std::array<std::uint8_t, 10U> expectedDriveStrings{
        'C',0U,':',0U,'\\',0U,0U,0U,0U,0U};
    std::array<std::uint8_t, 10U> actualDriveStrings{};
    ok &= expect(driveStringsResult.success && reg(state, cpu::Register64::rax) == 4U &&
                     memory.readBytes(kDriveStringsOutput, actualDriveStrings) &&
                     actualDriveStrings == expectedDriveStrings,
                 "GetLogicalDriveStringsW exposes the guest C: drive");

    // Exercise every partial-registration boundary. Each injected failure must
    // leave no thunk mapping, dispatcher handler, or newly-created module.
    for (std::size_t failAt = 0U; failAt < runtime::kCoreWin32Api64Count * 3U; ++failAt) {
        cpu::Memory64 failureMemory(0x10000U);
        runtime::ApiRegistry failureRegistry;
        runtime::GuestApiDispatcher64 failureDispatcher;
        runtime::Win32ApiEnvironment64 failureEnvironment(1U, 1U);
        constexpr std::uint64_t failureThunk = 0x0000000052000000ULL;
        const auto failure = runtime::registerCoreWin32Apis64(
            failureRegistry, failureDispatcher, failureMemory, failureEnvironment,
            failureThunk, failAt);
        ok &= expect(!failure.success && failureMemory.regionCount() == 0U &&
                         failureMemory.mappedBytes() == 0U &&
                         failureRegistry.moduleCount() == 0U,
                     "core API registration failure rolls back memory and modules");
        for (std::size_t i = 0U; i < runtime::kCoreWin32Api64Count; ++i) {
            ok &= expect(!failureDispatcher.hasHandler(
                             failureThunk + static_cast<std::uint64_t>(i) * 16U),
                         "core API registration failure removes every dispatcher handler");
        }
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
