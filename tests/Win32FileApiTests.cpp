#include "wincompat/runtime/Win32FileApi.hpp"
#include "wincompat/runtime/GuestProcessEnvironment.hpp"
#include "wincompat/runtime/Win32MemoryApi.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <string_view>
#include <vector>

namespace {
using namespace wincompat;

constexpr std::uint32_t kIat = 0x3000U;
constexpr std::uint32_t kCode = 0x4000U;
constexpr std::uint32_t kData = 0x5000U;
constexpr std::uint32_t kPath = 0x5100U;
constexpr std::uint32_t kUnicodePath = 0x5600U;
constexpr std::uint32_t kDirectoryPath = 0x5700U;
constexpr std::uint32_t kSearchPattern = 0x5800U;
constexpr std::uint32_t kFindDataA = 0x5900U;
constexpr std::uint32_t kFindDataW = 0x5B00U;
constexpr std::uint32_t kWriteBuffer = 0x5300U;
constexpr std::uint32_t kReadBuffer = 0x5400U;
constexpr std::uint32_t kBytesRead = 0x5500U;
constexpr std::uint32_t kBytesHigh = 0x5504U;
constexpr std::uint32_t kCoreThunk = 0x7000U;
constexpr std::uint32_t kMemoryThunk = 0x7200U;
constexpr std::uint32_t kFileThunk = 0x7400U;
constexpr std::uint32_t kStackBase = 0x8000U;
constexpr std::uint32_t kStackSize = 512U;
constexpr std::uint32_t kStackTop = kStackBase + kStackSize;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

std::uint32_t reg(const cpu::CpuState32& state, cpu::Register32 value) {
    return state.registers[static_cast<std::size_t>(value)];
}

bool prepareGuest(cpu::Memory32& memory) {
    const std::array<std::uint8_t, 7> code{
        0xFFU, 0x15U, 0x00U, 0x30U, 0x00U, 0x00U, 0x90U
    };
    return memory.map(kIat, 4U, {true, true, false}) &&
        memory.map(kCode, static_cast<std::uint32_t>(code.size()),
                   {true, true, false}) &&
        memory.map(kData, 0x1000U, {true, true, false}) &&
        memory.writeBytes(kCode, code) &&
        memory.protect(kCode, static_cast<std::uint32_t>(code.size()),
                       {true, false, true});
}

std::uint32_t resolve(const runtime::ApiRegistry& registry,
                      std::string_view module,
                      std::string_view name) {
    pe::ImportedSymbol symbol{};
    symbol.name = std::string(name);
    const auto result = registry.resolve(module, symbol);
    return result.status == runtime::ApiLookupStatus::found
        ? result.guestAddress : 0U;
}

bool setIat(cpu::Memory32& memory, std::uint32_t target) {
    return memory.protect(kIat, 4U, {true, true, false}) &&
        memory.write32(kIat, target) &&
        memory.protect(kIat, 4U, {true, false, false});
}

cpu::ExecutionResult invoke(
    cpu::Memory32& memory,
    cpu::Stack32& stack,
    const runtime::GuestApiDispatcher& dispatcher,
    std::uint32_t thunk,
    const std::vector<std::uint32_t>& arguments = {}) {
    if (!setIat(memory, thunk) || !stack.setStackPointer(kStackTop)) {
        cpu::ExecutionResult result{};
        result.reason = cpu::StopReason::invalidState;
        return result;
    }
    for (auto argument = arguments.rbegin();
         argument != arguments.rend(); ++argument) {
        if (!stack.push32(*argument)) {
            cpu::ExecutionResult result{};
            result.reason = cpu::StopReason::stackFault;
            return result;
        }
    }
    return runtime::run32WithApiDispatch(
        memory, stack, kCode, 7U, {}, dispatcher);
}

} // namespace

int main() {
    bool ok = true;
    cpu::Memory32 memory(65536U);
    cpu::Stack32 stack(memory, kStackBase, kStackSize);
    runtime::ApiRegistry registry;
    runtime::GuestApiDispatcher dispatcher;
    runtime::Win32ApiEnvironment environment(11U, 22U);
    runtime::GuestMemoryManager memoryManager(memory);
    runtime::VirtualFileSystem fileSystem(1024U * 1024U);
    runtime::GuestProcessEnvironment32 processEnvironment(memory, {});
    std::uint32_t processEnvironmentError = 0U;
    ok &= expect(processEnvironment.initialize(
                     0x4000U, 11U, 22U, stack,
                     "C:\\app\\demo.exe", "C:\\app\\demo.exe",
                     "C:\\app", processEnvironmentError),
                 "initializes guest process paths for directory APIs");

    ok &= expect(stack.valid(), "creates the guest stack");
    ok &= expect(prepareGuest(memory), "maps guest code, IAT and file buffers");

    const auto core = runtime::registerCoreWin32Apis(
        registry, dispatcher, memory, environment, kCoreThunk);
    const auto memoryApis = runtime::registerMemoryWin32Apis(
        registry, dispatcher, memory, environment, memoryManager, kMemoryThunk);
    const auto fileApis = runtime::registerFileWin32Apis(
        registry, dispatcher, memory, environment, fileSystem, kFileThunk,
        nullptr, nullptr, nullptr, &processEnvironment);
    ok &= expect(core.success && core.apiCount == 12U,
                 "installs core Win32 APIs");
    ok &= expect(memoryApis.success && memoryApis.apiCount == 10U,
                 "installs memory and heap APIs");
    ok &= expect(fileApis.success && fileApis.apiCount == 50U,
                 "installs file, directory, environment, search, copy/move and handle APIs");

    const auto getCurrentDirectoryA =
        resolve(registry, "kernel32.dll", "GetCurrentDirectoryA");
    ok &= expect(getCurrentDirectoryA != 0U,
                 "registers GetCurrentDirectoryA");
    auto currentDirectoryResult = invoke(
        memory, stack, dispatcher, getCurrentDirectoryA, {32U, kData});
    std::array<std::uint8_t, 8U> currentDirectoryBytes{};
    ok &= expect(currentDirectoryResult.completed() &&
                     reg(currentDirectoryResult.state, cpu::Register32::eax) == 6U &&
                     memory.readBytes(kData, currentDirectoryBytes) &&
                     std::string(currentDirectoryBytes.begin(),
                                 currentDirectoryBytes.begin() + 6) == "C:\\app",
                 "returns the guest current directory in an ANSI buffer");
    currentDirectoryResult = invoke(
        memory, stack, dispatcher, getCurrentDirectoryA, {3U, kData});
    ok &= expect(currentDirectoryResult.completed() &&
                     reg(currentDirectoryResult.state, cpu::Register32::eax) == 7U,
                 "reports required ANSI buffer size including terminator");

    const auto getCurrentDirectoryW =
        resolve(registry, "kernel32.dll", "GetCurrentDirectoryW");
    ok &= expect(getCurrentDirectoryW != 0U,
                 "registers GetCurrentDirectoryW");
    currentDirectoryResult = invoke(
        memory, stack, dispatcher, getCurrentDirectoryW, {32U, kData + 0x100U});
    std::array<std::uint8_t, 14U> currentDirectoryWideBytes{};
    ok &= expect(currentDirectoryResult.completed() &&
                     reg(currentDirectoryResult.state, cpu::Register32::eax) == 6U &&
                     memory.readBytes(kData + 0x100U, currentDirectoryWideBytes) &&
                     currentDirectoryWideBytes[0] == 'C' &&
                     currentDirectoryWideBytes[2] == ':' &&
                     currentDirectoryWideBytes[4] == 0x5CU &&
                     currentDirectoryWideBytes[12] == 0U &&
                     currentDirectoryWideBytes[13] == 0U,
                 "returns the guest current directory as UTF-16");
    currentDirectoryResult = invoke(
        memory, stack, dispatcher, getCurrentDirectoryW, {6U, kData + 0x100U});
    ok &= expect(currentDirectoryResult.completed() &&
                     reg(currentDirectoryResult.state, cpu::Register32::eax) == 7U,
                 "reports required UTF-16 buffer size including terminator");

    const auto getCommandLineW =
        resolve(registry, "kernel32.dll", "GetCommandLineW");
    const auto commandLineResult = invoke(
        memory, stack, dispatcher, getCommandLineW);
    std::uint8_t commandLineFirstByte = 0U;
    std::uint8_t commandLineSecondByte = 0xFFU;
    ok &= expect(getCommandLineW != 0U &&
                     commandLineResult.completed() &&
                     reg(commandLineResult.state, cpu::Register32::eax) != 0U &&
                     memory.read8(reg(commandLineResult.state, cpu::Register32::eax),
                                  commandLineFirstByte) &&
                     memory.read8(reg(commandLineResult.state, cpu::Register32::eax) + 1U,
                                  commandLineSecondByte) &&
                     commandLineFirstByte == static_cast<std::uint8_t>('C') &&
                     commandLineSecondByte == 0U,
                 "returns the process command line buffer as UTF-16");

    const auto getCommandLineA =
        resolve(registry, "kernel32.dll", "GetCommandLineA");
    const auto commandLineAResult = invoke(
        memory, stack, dispatcher, getCommandLineA);
    std::array<std::uint8_t, 16U> commandLineABytes{};
    ok &= expect(getCommandLineA != 0U &&
                     commandLineAResult.completed() &&
                     reg(commandLineAResult.state, cpu::Register32::eax) != 0U &&
                     memory.readBytes(
                         reg(commandLineAResult.state, cpu::Register32::eax),
                         commandLineABytes) &&
                     std::string(
                         commandLineABytes.begin(),
                         commandLineABytes.end() - 1) == "C:\\app\\demo.exe" &&
                     commandLineABytes.back() == 0U,
                 "returns the process command line buffer as ANSI");

    const auto setCurrentDirectoryA =
        resolve(registry, "kernel32.dll", "SetCurrentDirectoryA");
    const auto getFullPathNameA =
        resolve(registry, "kernel32.dll", "GetFullPathNameA");
    const auto getFullPathNameW =
        resolve(registry, "kernel32.dll", "GetFullPathNameW");
    const char relativeFullPath[] = "..\\subdir\\.\\file.txt";
    const auto relativeFullPathBytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(relativeFullPath),
        sizeof(relativeFullPath));
    ok &= expect(getFullPathNameA != 0U && getFullPathNameW != 0U &&
                     memory.writeBytes(kPath, relativeFullPathBytes),
                 "registers GetFullPathNameA/W and writes a relative path");
    std::uint32_t filePartAddress = 0U;
    auto fullPathResult = invoke(
        memory, stack, dispatcher, getFullPathNameA,
        {kPath, 64U, kData + 0x300U, kData + 0x200U});
    std::array<std::uint8_t, 32U> fullPathBytes{};
    ok &= expect(fullPathResult.completed() &&
                     reg(fullPathResult.state, cpu::Register32::eax) == 18U &&
                     memory.readBytes(kData + 0x300U, fullPathBytes) &&
                     std::string(fullPathBytes.begin(),
                                 fullPathBytes.begin() + 18) ==
                         "C:\\subdir\\file.txt" &&
                     memory.read32(kData + 0x200U, filePartAddress) &&
                     filePartAddress == kData + 0x300U + 10U,
                 "resolves dot segments and returns the ANSI file-part pointer");
    fullPathResult = invoke(
        memory, stack, dispatcher, getFullPathNameA,
        {kPath, 4U, kData + 0x300U, 0U});
    ok &= expect(fullPathResult.completed() &&
                     reg(fullPathResult.state, cpu::Register32::eax) == 19U,
                 "reports required ANSI buffer size when output is too small");

    const char16_t unicodeFullPath[] = u"child\\item.txt";
    for (std::size_t index = 0U;
         index < sizeof(unicodeFullPath) / sizeof(unicodeFullPath[0]);
         ++index) {
        const auto unit = static_cast<std::uint16_t>(unicodeFullPath[index]);
        ok &= expect(
            memory.write8(
                kUnicodePath + static_cast<std::uint32_t>(index * 2U),
                static_cast<std::uint8_t>(unit & 0xFFU)) &&
                memory.write8(
                    kUnicodePath + static_cast<std::uint32_t>(index * 2U) + 1U,
                    static_cast<std::uint8_t>(unit >> 8U)),
            "writes a UTF-16 full-path input");
    }
    fullPathResult = invoke(
        memory, stack, dispatcher, getFullPathNameW,
        {kUnicodePath, 64U, kData + 0x400U, kData + 0x204U});
    std::array<std::uint8_t, 32U> fullPathWideBytes{};
    ok &= expect(fullPathResult.completed() &&
                     reg(fullPathResult.state, cpu::Register32::eax) == 21U &&
                     memory.readBytes(kData + 0x400U, fullPathWideBytes) &&
                     fullPathWideBytes[0U] == 'C' &&
                     fullPathWideBytes[2U] == ':' &&
                     fullPathWideBytes[4U] == '\\' &&
                     memory.read32(kData + 0x204U, filePartAddress) &&
                     filePartAddress == kData + 0x400U + 26U,
                 "resolves a UTF-16 relative path and returns its file-part pointer");

    const char16_t unicodeAbsolutePath[] = u"C:\\資料\\テスト.txt";
    for (std::size_t index = 0U;
         index < sizeof(unicodeAbsolutePath) / sizeof(unicodeAbsolutePath[0]);
         ++index) {
        const auto unit = static_cast<std::uint16_t>(unicodeAbsolutePath[index]);
        ok &= expect(
            memory.write8(
                kUnicodePath + static_cast<std::uint32_t>(index * 2U),
                static_cast<std::uint8_t>(unit & 0xFFU)) &&
                memory.write8(
                    kUnicodePath + static_cast<std::uint32_t>(index * 2U) + 1U,
                    static_cast<std::uint8_t>(unit >> 8U)),
            "writes a non-ASCII UTF-16 full path");
    }
    fullPathResult = invoke(
        memory, stack, dispatcher, getFullPathNameW,
        {kUnicodePath, 64U, kData + 0x500U, kData + 0x208U});
    std::uint8_t unicodeFilePartFirstByte = 0U;
    ok &= expect(fullPathResult.completed() &&
                     reg(fullPathResult.state, cpu::Register32::eax) == 13U &&
                     memory.read32(kData + 0x208U, filePartAddress) &&
                     filePartAddress == kData + 0x500U + 12U &&
                     memory.read8(filePartAddress, unicodeFilePartFirstByte) &&
                     unicodeFilePartFirstByte == 0xC6U,
                 "computes the UTF-16 file-part pointer in code units");

    const auto getEnvironmentVariableA =
        resolve(registry, "kernel32.dll", "GetEnvironmentVariableA");
    const auto getEnvironmentVariableW =
        resolve(registry, "kernel32.dll", "GetEnvironmentVariableW");
    const auto setEnvironmentVariableA =
        resolve(registry, "kernel32.dll", "SetEnvironmentVariableA");
    const auto setEnvironmentVariableW =
        resolve(registry, "kernel32.dll", "SetEnvironmentVariableW");
    const char tempNameA[] = "TEMP";
    const char tempValueA[] = "C:\\Temp";
    ok &= expect(getEnvironmentVariableA != 0U &&
                     getEnvironmentVariableW != 0U &&
                     setEnvironmentVariableA != 0U &&
                     setEnvironmentVariableW != 0U &&
                     memory.writeBytes(
                         kPath,
                         std::span<const std::uint8_t>(
                             reinterpret_cast<const std::uint8_t*>(tempNameA),
                             sizeof(tempNameA))) &&
                     memory.writeBytes(
                         kData + 0x600U,
                         std::span<const std::uint8_t>(
                             reinterpret_cast<const std::uint8_t*>(tempValueA),
                             sizeof(tempValueA))),
                 "registers environment-variable APIs and writes ANSI values");
    auto environmentResult = invoke(
        memory, stack, dispatcher, setEnvironmentVariableA,
        {kPath, kData + 0x600U});
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 1U,
                 "SetEnvironmentVariableA stores a process variable");

    const char tempNameLowerA[] = "temp";
    ok &= expect(memory.writeBytes(
                     kPath,
                     std::span<const std::uint8_t>(
                         reinterpret_cast<const std::uint8_t*>(tempNameLowerA),
                         sizeof(tempNameLowerA))),
                 "writes a case-variant environment variable name");
    environmentResult = invoke(
        memory, stack, dispatcher, getEnvironmentVariableA,
        {kPath, kData + 0x700U, 32U});
    std::array<std::uint8_t, 8U> tempValueRead{};
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 7U &&
                     memory.readBytes(kData + 0x700U, tempValueRead) &&
                     std::string(tempValueRead.begin(), tempValueRead.end() - 1) ==
                         "C:\\Temp" &&
                     tempValueRead.back() == 0U,
                 "GetEnvironmentVariableA performs case-insensitive lookup");

    environmentResult = invoke(
        memory, stack, dispatcher, getEnvironmentVariableA,
        {kPath, kData + 0x700U, 4U});
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 8U,
                 "reports required ANSI environment buffer size");

    const char16_t unicodeNameW[] = u"UNICODE_TEST";
    const char16_t unicodeValueW[] = u"日本語";
    const char16_t unicodeNameLowerW[] = u"unicode_test";
    const auto writeWideTestString = [&memory](
        std::uint32_t address, const char16_t* value, std::size_t count) {
        for (std::size_t index = 0U; index < count; ++index) {
            const auto unit = static_cast<std::uint16_t>(value[index]);
            if (!memory.write8(
                    address + static_cast<std::uint32_t>(index * 2U),
                    static_cast<std::uint8_t>(unit & 0xFFU)) ||
                !memory.write8(
                    address + static_cast<std::uint32_t>(index * 2U) + 1U,
                    static_cast<std::uint8_t>(unit >> 8U))) {
                return false;
            }
        }
        return true;
    };
    ok &= expect(
        writeWideTestString(
            kUnicodePath, unicodeNameW,
            sizeof(unicodeNameW) / sizeof(unicodeNameW[0])) &&
            writeWideTestString(
                kDirectoryPath, unicodeValueW,
                sizeof(unicodeValueW) / sizeof(unicodeValueW[0])),
        "writes UTF-16 environment variable name and value");
    environmentResult = invoke(
        memory, stack, dispatcher, setEnvironmentVariableW,
        {kUnicodePath, kDirectoryPath});
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 1U,
                 "SetEnvironmentVariableW stores a Unicode value");
    ok &= expect(
        writeWideTestString(
            kUnicodePath, unicodeNameLowerW,
            sizeof(unicodeNameLowerW) / sizeof(unicodeNameLowerW[0])),
        "writes a lowercase UTF-16 environment variable name");
    environmentResult = invoke(
        memory, stack, dispatcher, getEnvironmentVariableW,
        {kUnicodePath, kData + 0x800U, 8U});
    std::array<std::uint8_t, 8U> unicodeValueRead{};
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 3U &&
                     memory.readBytes(kData + 0x800U, unicodeValueRead) &&
                     unicodeValueRead[0U] == 0xE5U &&
                     unicodeValueRead[1U] == 0x65U &&
                     unicodeValueRead[2U] == 0x2CU &&
                     unicodeValueRead[3U] == 0x67U &&
                     unicodeValueRead[4U] == 0x9EU &&
                     unicodeValueRead[5U] == 0x8A &&
                     unicodeValueRead[6U] == 0U &&
                     unicodeValueRead[7U] == 0U,
                 "GetEnvironmentVariableW returns UTF-16 values");

    std::uint32_t environmentBlockPointer = 0U;
    std::uint8_t environmentBlockFirstByte = 0U;
    ok &= expect(
        memory.read32(
            processEnvironment.processParametersAddress() +
                runtime::kGuestProcessParameters32EnvironmentOffset,
            environmentBlockPointer) &&
            environmentBlockPointer == processEnvironment.environmentAddress() &&
            memory.canRead(environmentBlockPointer, 4U) &&
            memory.read8(environmentBlockPointer, environmentBlockFirstByte) &&
            environmentBlockFirstByte == static_cast<std::uint8_t>('T'),
        "PEB process parameters reference the live sorted environment block");

    const auto expandEnvironmentStringsA =
        resolve(registry, "kernel32.dll", "ExpandEnvironmentStringsA");
    const auto expandEnvironmentStringsW =
        resolve(registry, "kernel32.dll", "ExpandEnvironmentStringsW");
    const char expansionSourceA[] = "Path=%TEMP%\\bin";
    ok &= expect(
        expandEnvironmentStringsA != 0U &&
            expandEnvironmentStringsW != 0U &&
            memory.writeBytes(
                kData + 0x500U,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(expansionSourceA),
                    sizeof(expansionSourceA))),
        "registers environment expansion APIs and writes an ANSI template");
    environmentResult = invoke(
        memory, stack, dispatcher, expandEnvironmentStringsA,
        {kData + 0x500U, kData + 0xA00U, 64U});
    std::array<std::uint8_t, 17U> expandedAnsi{};
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 17U &&
                     memory.readBytes(kData + 0xA00U, expandedAnsi) &&
                     std::string(
                         expandedAnsi.begin(), expandedAnsi.end() - 1) ==
                         "Path=C:\\Temp\\bin" &&
                     expandedAnsi.back() == 0U,
                 "ExpandEnvironmentStringsA expands process variables");

    const char16_t expansionSourceW[] = u"Value=%UNICODE_TEST%";
    ok &= expect(
        writeWideTestString(
            kUnicodePath, expansionSourceW,
            sizeof(expansionSourceW) / sizeof(expansionSourceW[0])),
        "writes a UTF-16 environment expansion template");
    environmentResult = invoke(
        memory, stack, dispatcher, expandEnvironmentStringsW,
        {kUnicodePath, kData + 0xB00U, 64U});
    std::array<std::uint8_t, 20U> expandedWide{};
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 10U &&
                     memory.readBytes(kData + 0xB00U, expandedWide) &&
                     expandedWide[0U] == 'V' &&
                     expandedWide[12U] == 0xE5U &&
                     expandedWide[13U] == 0x65U &&
                     expandedWide[14U] == 0x2CU &&
                     expandedWide[15U] == 0x67U &&
                     expandedWide[16U] == 0x9EU &&
                     expandedWide[17U] == 0x8AU &&
                     expandedWide[18U] == 0U &&
                     expandedWide[19U] == 0U,
                 "ExpandEnvironmentStringsW expands Unicode values");

    const auto getEnvironmentStringsA =
        resolve(registry, "kernel32.dll", "GetEnvironmentStringsA");
    const auto getEnvironmentStringsW =
        resolve(registry, "kernel32.dll", "GetEnvironmentStringsW");
    const auto freeEnvironmentStringsA =
        resolve(registry, "kernel32.dll", "FreeEnvironmentStringsA");
    const auto freeEnvironmentStringsW =
        resolve(registry, "kernel32.dll", "FreeEnvironmentStringsW");
    const char snapshotName[] = "SNAPSHOT_TEST";
    const char snapshotBefore[] = "before";
    ok &= expect(
        getEnvironmentStringsA != 0U && getEnvironmentStringsW != 0U &&
            freeEnvironmentStringsA != 0U && freeEnvironmentStringsW != 0U &&
            memory.writeBytes(
                kData + 0xC00U,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(snapshotName),
                    sizeof(snapshotName))) &&
            memory.writeBytes(
                kData + 0xC40U,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(snapshotBefore),
                    sizeof(snapshotBefore))),
        "registers environment string APIs and prepares a snapshot variable");
    auto snapshotResult = invoke(
        memory, stack, dispatcher, setEnvironmentVariableA,
        {kData + 0xC00U, kData + 0xC40U});
    ok &= expect(snapshotResult.completed() &&
                     reg(snapshotResult.state, cpu::Register32::eax) == 1U,
                 "sets the environment value before taking snapshots");
    const auto snapshotAResult = invoke(
        memory, stack, dispatcher, getEnvironmentStringsA);
    const auto snapshotWResult = invoke(
        memory, stack, dispatcher, getEnvironmentStringsW);
    const auto snapshotA = reg(snapshotAResult.state, cpu::Register32::eax);
    const auto snapshotW = reg(snapshotWResult.state, cpu::Register32::eax);
    std::array<std::uint8_t, 21U> snapshotABytes{};
    std::array<std::uint8_t, 40U> snapshotWBytes{};
    ok &= expect(
        snapshotAResult.completed() && snapshotWResult.completed() &&
            snapshotA != 0U && snapshotW != 0U &&
            memory.readBytes(snapshotA, snapshotABytes) &&
            memory.readBytes(snapshotW, snapshotWBytes) &&
            std::string(snapshotABytes.begin(), snapshotABytes.begin() + 20U)
                .find("SNAPSHOT_TEST=before") != std::string::npos &&
            snapshotWBytes[0U] == 'S' && snapshotWBytes[1U] == 0U &&
            snapshotWBytes[2U] == 'N' && snapshotWBytes[3U] == 0U,
        "returns separately allocated ANSI and UTF-16 environment snapshots");
    const char snapshotAfter[] = "after";
    ok &= expect(
        memory.writeBytes(
            kData + 0xC40U,
            std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(snapshotAfter),
                sizeof(snapshotAfter))),
        "prepares a changed environment value");
    snapshotResult = invoke(
        memory, stack, dispatcher, setEnvironmentVariableA,
        {kData + 0xC00U, kData + 0xC40U});
    std::array<std::uint8_t, 21U> unchangedSnapshot{};
    ok &= expect(
        snapshotResult.completed() &&
            memory.readBytes(snapshotA, unchangedSnapshot) &&
            std::string(unchangedSnapshot.begin(), unchangedSnapshot.begin() + 20U)
                .find("SNAPSHOT_TEST=before") != std::string::npos,
        "keeps an acquired environment snapshot immutable");
    auto freeResult = invoke(
        memory, stack, dispatcher, freeEnvironmentStringsA, {snapshotW});
    ok &= expect(
        freeResult.completed() &&
            reg(freeResult.state, cpu::Register32::eax) == 0U,
        "rejects freeing a UTF-16 snapshot through the ANSI API");
    freeResult = invoke(
        memory, stack, dispatcher, freeEnvironmentStringsW, {snapshotW});
    ok &= expect(
        freeResult.completed() &&
            reg(freeResult.state, cpu::Register32::eax) == 1U,
        "frees a UTF-16 environment snapshot");
    freeResult = invoke(
        memory, stack, dispatcher, freeEnvironmentStringsW, {snapshotW});
    ok &= expect(
        freeResult.completed() &&
            reg(freeResult.state, cpu::Register32::eax) == 0U,
        "rejects a second free of the same environment snapshot");
    freeResult = invoke(
        memory, stack, dispatcher, freeEnvironmentStringsA, {snapshotA});
    ok &= expect(
        freeResult.completed() &&
            reg(freeResult.state, cpu::Register32::eax) == 1U,
        "frees an ANSI environment snapshot");

    environmentResult = invoke(
        memory, stack, dispatcher, expandEnvironmentStringsA,
        {kData + 0x500U, kData + 0xA00U, 4U});
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 17U,
                 "ExpandEnvironmentStringsA reports required buffer size");

    environmentResult = invoke(
        memory, stack, dispatcher, setEnvironmentVariableA,
        {kPath, 0U});
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 1U,
                 "SetEnvironmentVariableA removes a variable when value is null");
    environmentResult = invoke(
        memory, stack, dispatcher, getEnvironmentVariableA,
        {kPath, kData + 0x700U, 32U});
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 0U &&
                     environment.lastError() == 203U,
                 "reports a missing environment variable");

    const char emptyEnvironmentName[] = "EMPTY_TEST";
    const char emptyEnvironmentValue[] = "";
    ok &= expect(
        memory.writeBytes(
            kPath,
            std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(emptyEnvironmentName),
                sizeof(emptyEnvironmentName))) &&
            memory.writeBytes(
                kData + 0x600U,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(emptyEnvironmentValue),
                    sizeof(emptyEnvironmentValue))),
        "writes an empty environment-variable value");
    environmentResult = invoke(
        memory, stack, dispatcher, setEnvironmentVariableA,
        {kPath, kData + 0x600U});
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 1U,
                 "SetEnvironmentVariableA accepts an empty value");
    environmentResult = invoke(
        memory, stack, dispatcher, getEnvironmentVariableA,
        {kPath, kData + 0x700U, 1U});
    std::uint8_t emptyEnvironmentOutput = 0xFFU;
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 0U &&
                     memory.read8(kData + 0x700U, emptyEnvironmentOutput) &&
                     emptyEnvironmentOutput == 0U,
                 "GetEnvironmentVariableA writes a terminator for an empty value");
    environmentResult = invoke(
        memory, stack, dispatcher, setEnvironmentVariableA,
        {kPath, 0U});
    ok &= expect(environmentResult.completed() &&
                     reg(environmentResult.state, cpu::Register32::eax) == 1U,
                 "deletes the empty environment variable");

    const auto setCurrentDirectoryW =
        resolve(registry, "kernel32.dll", "SetCurrentDirectoryW");
    std::uint32_t directorySetupError = 0U;
    ok &= expect(setCurrentDirectoryA != 0U && setCurrentDirectoryW != 0U &&
                     fileSystem.createDirectory("C:\\app", directorySetupError) &&
                     fileSystem.createDirectory(
                         "C:\\app\\subdir", directorySetupError) &&
                     fileSystem.createDirectory(
                         "C:\\app\\subdir\\child", directorySetupError),
                 "registers current-directory setters and creates test directories");

    const char subdirectoryA[] = "C:\\app\\subdir";
    const auto subdirectoryABytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(subdirectoryA),
        sizeof(subdirectoryA));
    ok &= expect(memory.writeBytes(kPath, subdirectoryABytes),
                 "writes an ANSI directory path");
    auto setCurrentDirectoryResult = invoke(
        memory, stack, dispatcher, setCurrentDirectoryA, {kPath});
    ok &= expect(setCurrentDirectoryResult.completed() &&
                     reg(setCurrentDirectoryResult.state,
                         cpu::Register32::eax) == 1U &&
                     processEnvironment.currentDirectory() == "C:\\app\\subdir",
                 "SetCurrentDirectoryA updates the process current directory");
    currentDirectoryResult = invoke(
        memory, stack, dispatcher, getCurrentDirectoryA, {32U, kData});
    std::array<std::uint8_t, 14U> updatedCurrentDirectoryA{};
    ok &= expect(currentDirectoryResult.completed() &&
                     reg(currentDirectoryResult.state, cpu::Register32::eax) == 13U &&
                     memory.readBytes(kData, updatedCurrentDirectoryA) &&
                     std::string(
                         updatedCurrentDirectoryA.begin(),
                         updatedCurrentDirectoryA.end() - 1) ==
                         "C:\\app\\subdir" &&
                     updatedCurrentDirectoryA.back() == 0U,
                 "GetCurrentDirectoryA observes the updated process directory");

    const char relativeChildA[] = "child";
    const auto relativeChildBytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(relativeChildA),
        sizeof(relativeChildA));
    ok &= expect(memory.writeBytes(kPath, relativeChildBytes),
                 "writes a relative current-directory path");
    setCurrentDirectoryResult = invoke(
        memory, stack, dispatcher, setCurrentDirectoryA, {kPath});
    ok &= expect(setCurrentDirectoryResult.completed() &&
                     reg(setCurrentDirectoryResult.state,
                         cpu::Register32::eax) == 1U &&
                     processEnvironment.currentDirectory() ==
                         "C:\\app\\subdir\\child",
                 "SetCurrentDirectoryA resolves paths relative to the current directory");

    const char16_t parentDirectoryW[] = u"C:\\app";
    for (std::size_t index = 0U;
         index < sizeof(parentDirectoryW) / sizeof(parentDirectoryW[0]);
         ++index) {
        const auto unit = static_cast<std::uint16_t>(parentDirectoryW[index]);
        ok &= expect(
            memory.write8(
                kUnicodePath + static_cast<std::uint32_t>(index * 2U),
                static_cast<std::uint8_t>(unit & 0xFFU)) &&
                memory.write8(
                    kUnicodePath + static_cast<std::uint32_t>(index * 2U) + 1U,
                    static_cast<std::uint8_t>(unit >> 8U)),
            "writes a UTF-16 current-directory path");
    }
    setCurrentDirectoryResult = invoke(
        memory, stack, dispatcher, setCurrentDirectoryW, {kUnicodePath});
    ok &= expect(setCurrentDirectoryResult.completed() &&
                     reg(setCurrentDirectoryResult.state,
                         cpu::Register32::eax) == 1U &&
                     processEnvironment.currentDirectory() == "C:\\app",
                 "SetCurrentDirectoryW updates the process current directory");
    currentDirectoryResult = invoke(
        memory, stack, dispatcher, getCurrentDirectoryW, {32U, kData + 0x100U});
    std::array<std::uint8_t, 14U> updatedCurrentDirectoryW{};
    ok &= expect(currentDirectoryResult.completed() &&
                     reg(currentDirectoryResult.state, cpu::Register32::eax) == 6U &&
                     memory.readBytes(kData + 0x100U, updatedCurrentDirectoryW) &&
                     updatedCurrentDirectoryW[0] == 'C' &&
                     updatedCurrentDirectoryW[2] == ':' &&
                     updatedCurrentDirectoryW[4] == 0x5CU &&
                     updatedCurrentDirectoryW[12] == 0U &&
                     updatedCurrentDirectoryW[13] == 0U,
                 "GetCurrentDirectoryW observes the updated process directory");

    std::uint32_t currentDirectoryDescriptorBuffer = 0U;
    std::uint8_t processParametersDirectoryFirstByte = 0U;
    ok &= expect(
        memory.read32(
            processEnvironment.processParametersAddress() +
                runtime::kGuestProcessParameters32CurrentDirectoryOffset +
                runtime::kGuestUnicodeString32BufferOffset,
            currentDirectoryDescriptorBuffer) &&
            currentDirectoryDescriptorBuffer != 0U &&
            memory.read8(currentDirectoryDescriptorBuffer,
                         processParametersDirectoryFirstByte) &&
            processParametersDirectoryFirstByte ==
                static_cast<std::uint8_t>('C'),
        "updates the PEB process-parameters current-directory UNICODE_STRING");

    const char fileInsteadOfDirectory[] = "C:\\app\\not-a-directory.txt";
    std::uint32_t directoryTestFile = runtime::kInvalidFileHandle;
    ok &= expect(
        fileSystem.createFile(
            fileInsteadOfDirectory, runtime::kGenericRead,
            runtime::kFileShareRead, runtime::kCreateNew,
            directoryTestFile, directorySetupError) &&
            fileSystem.closeHandle(directoryTestFile, directorySetupError),
        "creates a file for the not-a-directory error test");
    const auto filePathBytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(fileInsteadOfDirectory),
        sizeof(fileInsteadOfDirectory));
    ok &= expect(memory.writeBytes(kPath, filePathBytes),
                 "writes a file path for SetCurrentDirectoryA");
    setCurrentDirectoryResult = invoke(
        memory, stack, dispatcher, setCurrentDirectoryA, {kPath});
    ok &= expect(setCurrentDirectoryResult.completed() &&
                     reg(setCurrentDirectoryResult.state,
                         cpu::Register32::eax) == 0U &&
                     environment.lastError() == 267U &&
                     processEnvironment.currentDirectory() == "C:\\app",
                 "rejects a file path without changing the current directory");
    ok &= expect(
        fileSystem.deleteFile(fileInsteadOfDirectory, directorySetupError),
        "removes the temporary not-a-directory test file");

    const char missingDirectory[] = "C:\\app\\missing";
    const auto missingDirectoryBytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(missingDirectory),
        sizeof(missingDirectory));
    ok &= expect(memory.writeBytes(kPath, missingDirectoryBytes),
                 "writes a missing directory path");
    setCurrentDirectoryResult = invoke(
        memory, stack, dispatcher, setCurrentDirectoryA, {kPath});
    ok &= expect(setCurrentDirectoryResult.completed() &&
                     reg(setCurrentDirectoryResult.state,
                         cpu::Register32::eax) == 0U &&
                     environment.lastError() == runtime::kErrorPathNotFound &&
                     processEnvironment.currentDirectory() == "C:\\app",
                 "reports a missing directory without changing process state");

    const auto createFile = resolve(registry, "kernel32.dll", "CreateFileA");
    const auto createFileW = resolve(registry, "kernel32.dll", "CreateFileW");
    const auto readFile = resolve(registry, "kernel32.dll", "ReadFile");
    const auto writeFile = resolve(registry, "kernel32.dll", "WriteFile");
    const auto closeHandle = resolve(registry, "kernelbase.dll", "CloseHandle");
    const auto getFileSize = resolve(registry, "kernel32.dll", "GetFileSize");
    const auto setFilePointer =
        resolve(registry, "kernel32.dll", "SetFilePointer");
    const auto getFileAttributesA =
        resolve(registry, "kernel32.dll", "GetFileAttributesA");
    const auto getFileAttributesW =
        resolve(registry, "kernel32.dll", "GetFileAttributesW");
    const auto setFileAttributesA =
        resolve(registry, "kernel32.dll", "SetFileAttributesA");
    const auto setFileAttributesW =
        resolve(registry, "kernel32.dll", "SetFileAttributesW");
    const auto createDirectoryA =
        resolve(registry, "kernel32.dll", "CreateDirectoryA");
    const auto createDirectoryW =
        resolve(registry, "kernel32.dll", "CreateDirectoryW");
    const auto removeDirectoryA =
        resolve(registry, "kernel32.dll", "RemoveDirectoryA");
    const auto removeDirectoryW =
        resolve(registry, "kernel32.dll", "RemoveDirectoryW");
    const auto deleteFileA =
        resolve(registry, "kernel32.dll", "DeleteFileA");
    const auto deleteFileW =
        resolve(registry, "kernel32.dll", "DeleteFileW");
    const auto findFirstFileA =
        resolve(registry, "kernel32.dll", "FindFirstFileA");
    const auto findFirstFileW =
        resolve(registry, "kernel32.dll", "FindFirstFileW");
    const auto findNextFileA =
        resolve(registry, "kernel32.dll", "FindNextFileA");
    const auto findNextFileW =
        resolve(registry, "kernel32.dll", "FindNextFileW");
    const auto findClose =
        resolve(registry, "kernel32.dll", "FindClose");
    const auto setEndOfFile =
        resolve(registry, "kernel32.dll", "SetEndOfFile");
    const auto flushFileBuffers =
        resolve(registry, "kernel32.dll", "FlushFileBuffers");
    const auto getFileType =
        resolve(registry, "kernel32.dll", "GetFileType");
    const auto getFileInformationByHandle =
        resolve(registry, "kernel32.dll", "GetFileInformationByHandle");
    const auto getFileTime = resolve(registry, "kernel32.dll", "GetFileTime");
    const auto setFileTime = resolve(registry, "kernel32.dll", "SetFileTime");
    const auto copyFileA = resolve(registry, "kernel32.dll", "CopyFileA");
    const auto copyFileW = resolve(registry, "kernel32.dll", "CopyFileW");
    const auto moveFileA = resolve(registry, "kernel32.dll", "MoveFileA");
    const auto moveFileW = resolve(registry, "kernel32.dll", "MoveFileW");
    ok &= expect(createFile && createFileW && readFile && writeFile &&
                     closeHandle && getFileSize && setFilePointer &&
                     getFileAttributesA && getFileAttributesW &&
                     setFileAttributesA && setFileAttributesW &&
                     resolve(registry, "kernel32.dll", "SetCurrentDirectoryA") &&
                     resolve(registry, "kernel32.dll", "SetCurrentDirectoryW") &&
                     createDirectoryA && createDirectoryW &&
                     removeDirectoryA && removeDirectoryW &&
                     deleteFileA && deleteFileW &&
                     findFirstFileA && findFirstFileW &&
                     findNextFileA && findNextFileW && findClose &&
                     setEndOfFile && flushFileBuffers && getFileType &&
                     getFileInformationByHandle && getFileTime && setFileTime &&
                     copyFileA && copyFileW && moveFileA && moveFileW,
                 "registers file APIs in kernel32 and kernelbase");

    const char path[] = "C:\\Data\\Test.txt";
    const auto pathBytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(path), sizeof(path));
    ok &= expect(memory.writeBytes(kPath, pathBytes),
                 "writes a guest ANSI file path");

    const std::array<std::uint8_t, 10> payload{
        0x57U, 0x69U, 0x6EU, 0x43U, 0x6FU,
        0x6DU, 0x70U, 0x61U, 0x74U, 0x21U
    };
    ok &= expect(memory.writeBytes(kWriteBuffer, payload),
                 "writes data into the guest write buffer");

    auto result = invoke(
        memory, stack, dispatcher, createFile,
        {kPath, runtime::kGenericRead | runtime::kGenericWrite,
         runtime::kFileShareRead | runtime::kFileShareWrite,
         0U, runtime::kCreateAlways, 0U, 0U});
    const auto handle = reg(result.state, cpu::Register32::eax);
    ok &= expect(result.completed() &&
                     handle != runtime::kInvalidFileHandle,
                 "CreateFileA creates a virtual file and guest handle");
    ok &= expect(fileSystem.fileCount() == 1U &&
                     fileSystem.openHandleCount() == 1U,
                 "tracks the virtual file and its open handle");

    result = invoke(
        memory, stack, dispatcher, writeFile,
        {handle, kWriteBuffer, static_cast<std::uint32_t>(payload.size()),
         kBytesRead, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "WriteFile writes guest bytes to the virtual file");
    std::uint32_t byteCount = 0U;
    ok &= expect(memory.read32(kBytesRead, byteCount) &&
                     byteCount == payload.size(),
                 "WriteFile reports the number of bytes written");
    result = invoke(memory, stack, dispatcher, deleteFileA, {kPath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 0U &&
                     environment.lastError() == runtime::kErrorSharingViolation,
                 "DeleteFileA reports a sharing violation without FILE_SHARE_DELETE");

    // New opens must be permitted by existing share flags, and their
    // share flags must permit access already granted to existing handles.
    result = invoke(
        memory, stack, dispatcher, createFile,
        {kPath, runtime::kGenericRead, 0U, 0U,
         runtime::kOpenExisting, 0U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         runtime::kInvalidFileHandle &&
                     environment.lastError() == runtime::kErrorSharingViolation,
                 "CreateFileA rejects share flags that deny existing handle access");
    result = invoke(
        memory, stack, dispatcher, createFile,
        {kPath, runtime::kGenericWrite, runtime::kFileShareRead, 0U,
         runtime::kOpenExisting, 0U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         runtime::kInvalidFileHandle &&
                     environment.lastError() == runtime::kErrorSharingViolation,
                 "CreateFileA rejects access denied by an existing share mode");
    result = invoke(
        memory, stack, dispatcher, createFile,
        {kPath, runtime::kGenericRead,
         runtime::kFileShareRead | runtime::kFileShareWrite,
         0U, runtime::kOpenExisting, 0U, 0U});
    const auto sharedReadHandle = reg(result.state, cpu::Register32::eax);
    ok &= expect(result.completed() &&
                     sharedReadHandle != runtime::kInvalidFileHandle,
                 "CreateFileA permits compatible shared read access");
    result = invoke(memory, stack, dispatcher, closeHandle, {sharedReadHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "closes compatible shared read handle");

    result = invoke(memory, stack, dispatcher, getFileAttributesA, {kPath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         runtime::kFileAttributeArchive,
                 "GetFileAttributesA reports the default archive attribute");
    result = invoke(
        memory, stack, dispatcher, setFileAttributesA,
        {kPath, runtime::kFileAttributeReadOnly |
                   runtime::kFileAttributeHidden});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "SetFileAttributesA updates file metadata");
    result = invoke(memory, stack, dispatcher, getFileAttributesA, {kPath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         (runtime::kFileAttributeReadOnly |
                          runtime::kFileAttributeHidden),
                 "GetFileAttributesA returns updated flags");
    result = invoke(
        memory, stack, dispatcher, writeFile,
        {handle, kWriteBuffer, 1U, kBytesRead, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 0U &&
                     environment.lastError() == runtime::kErrorAccessDenied,
                 "read-only attributes prevent writes to an open file handle");
    result = invoke(
        memory, stack, dispatcher, setFileAttributesA,
        {kPath, runtime::kFileAttributeArchive});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "SetFileAttributesA can clear read-only state");



    result = invoke(
        memory, stack, dispatcher, getFileSize, {handle, kBytesHigh});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == payload.size(),
                 "GetFileSize returns the low file-size word");
    std::uint32_t highSize = 1U;
    ok &= expect(memory.read32(kBytesHigh, highSize) && highSize == 0U,
                 "GetFileSize writes the high file-size word");

    result = invoke(
        memory, stack, dispatcher, setFilePointer,
        {handle, 0U, kBytesHigh, runtime::kFileBegin});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 0U,
                 "SetFilePointer seeks to the start of the file");
    ok &= expect(memory.read32(kBytesHigh, highSize) && highSize == 0U,
                 "SetFilePointer returns the high position word");

    const std::array<std::uint8_t, 10> emptyReadBuffer{
        0xCCU,0xCCU,0xCCU,0xCCU,0xCCU,
        0xCCU,0xCCU,0xCCU,0xCCU,0xCCU
    };
    ok &= expect(memory.writeBytes(kReadBuffer, emptyReadBuffer),
                 "initializes the guest read buffer");
    result = invoke(
        memory, stack, dispatcher, readFile,
        {handle, kReadBuffer, 32U, kBytesRead, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "ReadFile reads file contents into guest memory");
    ok &= expect(memory.read32(kBytesRead, byteCount) &&
                     byteCount == payload.size(),
                 "ReadFile reports the actual bytes read at EOF");
    std::array<std::uint8_t, 10> readBack{};
    ok &= expect(memory.readBytes(kReadBuffer, readBack) &&
                     readBack == payload,
                 "ReadFile preserves the written file contents");

    result = invoke(
        memory, stack, dispatcher, setFilePointer,
        {handle, 0U, kBytesHigh, runtime::kFileEnd});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == payload.size(),
                 "SetFilePointer supports FILE_END");

    result = invoke(memory, stack, dispatcher, closeHandle, {handle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "CloseHandle closes the guest file handle");
    ok &= expect(fileSystem.openHandleCount() == 0U &&
                     fileSystem.fileCount() == 1U,
                 "closing a handle keeps the virtual file persistent");

    result = invoke(
        memory, stack, dispatcher, readFile,
        {handle, kReadBuffer, 1U, kBytesRead, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 0U &&
                     environment.lastError() == runtime::kErrorInvalidHandle,
                 "ReadFile rejects a closed handle");

    // CopyFileA copies bytes and attributes; MoveFileA updates live handles.
    const char copyPathA[] = "C:\\Copy.txt";
    const char movePathA[] = "C:\\Moved.txt";
    ok &= expect(memory.writeBytes(
                     kDirectoryPath,
                     std::span<const std::uint8_t>(
                         reinterpret_cast<const std::uint8_t*>(copyPathA),
                         sizeof(copyPathA))) &&
                     memory.writeBytes(
                         kSearchPattern,
                         std::span<const std::uint8_t>(
                             reinterpret_cast<const std::uint8_t*>(movePathA),
                             sizeof(movePathA))),
                 "writes ANSI copy and move destinations");
    result = invoke(memory, stack, dispatcher, copyFileA,
                    {kPath, kDirectoryPath, 1U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "CopyFileA creates a destination copy");
    result = invoke(memory, stack, dispatcher, copyFileA,
                    {kPath, kDirectoryPath, 1U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 0U &&
                     environment.lastError() == runtime::kErrorFileExists,
                 "CopyFileA honors fail-if-exists");
    result = invoke(
        memory, stack, dispatcher, createFile,
        {kDirectoryPath, runtime::kGenericRead, runtime::kFileShareDelete, 0U,
         runtime::kOpenExisting, 0U, 0U});
    const auto copyHandleA = reg(result.state, cpu::Register32::eax);
    ok &= expect(result.completed() &&
                     copyHandleA != runtime::kInvalidFileHandle,
                 "opens the copied ANSI file before moving it");
    result = invoke(memory, stack, dispatcher, moveFileA,
                    {kDirectoryPath, kSearchPattern});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "MoveFileA renames the copied file");
    result = invoke(memory, stack, dispatcher, getFileSize, {copyHandleA, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == payload.size(),
                 "an open handle remains valid after MoveFileA");
    result = invoke(memory, stack, dispatcher, closeHandle, {copyHandleA});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "closes the handle after MoveFileA");
    std::vector<std::uint8_t> movedAnsiBytes;
    std::string movedAnsiPath;
    ok &= expect(fileSystem.readWholeFile(
                     "C:\\Moved.txt", movedAnsiBytes, movedAnsiPath) &&
                     movedAnsiBytes ==
                         std::vector<std::uint8_t>(payload.begin(), payload.end()) &&
                     movedAnsiPath == "c:/moved.txt",
                 "MoveFileA preserves copied contents at the new path");
    result = invoke(memory, stack, dispatcher, deleteFileA, {kSearchPattern});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "DeleteFileA cleans up the moved ANSI copy");

    const char samePath[] = "c:/data/test.TXT";
    const auto samePathBytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(samePath), sizeof(samePath));
    ok &= expect(memory.writeBytes(kPath, samePathBytes),
                 "writes a case-variant guest path");
    result = invoke(
        memory, stack, dispatcher, createFile,
        {kPath, runtime::kGenericRead, 0U, 0U,
         runtime::kOpenExisting, 0U, 0U});
    const auto reopenedHandle = reg(result.state, cpu::Register32::eax);
    ok &= expect(result.completed() &&
                     reopenedHandle != runtime::kInvalidFileHandle,
                 "opens the same file using case-insensitive path lookup");
    result = invoke(memory, stack, dispatcher, closeHandle, {reopenedHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "closes the reopened file handle");


    const char searchPatternA[] = "C:\\Data\\*.txt";
    const auto searchPatternABytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(searchPatternA),
        sizeof(searchPatternA));
    ok &= expect(memory.writeBytes(kSearchPattern, searchPatternABytes),
                 "writes an ANSI wildcard search pattern");
    result = invoke(
        memory, stack, dispatcher, findFirstFileA,
        {kSearchPattern, kFindDataA});
    const auto ansiSearchHandle = reg(result.state, cpu::Register32::eax);
    ok &= expect(result.completed() &&
                     ansiSearchHandle != runtime::kInvalidFileHandle,
                 "FindFirstFileA finds a matching virtual file");
    std::uint32_t findAttribute = 0U;
    std::uint32_t findSize = 0U;
    std::array<std::uint8_t, 8U> foundName{};
    ok &= expect(memory.read32(kFindDataA, findAttribute) &&
                     findAttribute == runtime::kFileAttributeArchive &&
                     memory.read32(kFindDataA + 32U, findSize) &&
                     findSize == payload.size() &&
                     memory.readBytes(kFindDataA + 44U, foundName) &&
                     std::string(foundName.begin(), foundName.begin() + 8) ==
                         "test.txt",
                 "FindFirstFileA fills WIN32_FIND_DATAA attributes, size and name");
    result = invoke(
        memory, stack, dispatcher, findNextFileA,
        {ansiSearchHandle, kFindDataA});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 0U &&
                     environment.lastError() == runtime::kErrorNoMoreFiles,
                 "FindNextFileA reports end of a one-entry search");
    result = invoke(memory, stack, dispatcher, findClose, {ansiSearchHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "FindClose releases a search handle");


    result = invoke(
        memory, stack, dispatcher, createFile,
        {kPath, runtime::kGenericRead | runtime::kGenericWrite,
         0U, 0U, runtime::kOpenExisting, 0U, 0U});
    const auto informationHandle = reg(result.state, cpu::Register32::eax);
    ok &= expect(result.completed() &&
                     informationHandle != runtime::kInvalidFileHandle,
                 "reopens the file for handle-information tests");
    result = invoke(memory, stack, dispatcher, getFileType, {informationHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         runtime::kFileTypeDisk,
                 "GetFileType identifies virtual files as disk files");
    // FILETIME uses the Windows 64-bit 100 ns timestamp representation.
    result = invoke(
        memory, stack, dispatcher, getFileTime,
        {informationHandle, kFindDataA, kFindDataA + 8U, kFindDataA + 16U});
    std::uint32_t initialCreationLow = 0U;
    std::uint32_t initialCreationHigh = 0U;
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U &&
                     memory.read32(kFindDataA, initialCreationLow) &&
                     memory.read32(kFindDataA + 4U, initialCreationHigh) &&
                     (initialCreationLow != 0U || initialCreationHigh != 0U),
                 "GetFileTime returns a nonzero creation timestamp");

    constexpr std::uint64_t kCustomCreationTime = 0x1122334455667788ULL;
    constexpr std::uint64_t kCustomAccessTime = 0x2233445566778899ULL;
    constexpr std::uint64_t kCustomWriteTime = 0x33445566778899AAULL;
    const auto writeFileTime = [&memory](
        std::uint32_t address, std::uint64_t value) {
        return memory.write32(address, static_cast<std::uint32_t>(
                                   value & 0xFFFFFFFFULL)) &&
            memory.write32(address + 4U, static_cast<std::uint32_t>(
                                      value >> 32U));
    };
    ok &= expect(writeFileTime(kFindDataW, kCustomCreationTime) &&
                     writeFileTime(kFindDataW + 8U, kCustomAccessTime) &&
                     writeFileTime(kFindDataW + 16U, kCustomWriteTime),
                 "writes three guest FILETIME values");
    result = invoke(
        memory, stack, dispatcher, setFileTime,
        {informationHandle, kFindDataW, kFindDataW + 8U, kFindDataW + 16U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "SetFileTime updates all three file timestamps");
    result = invoke(
        memory, stack, dispatcher, getFileTime,
        {informationHandle, kFindDataA, kFindDataA + 8U, kFindDataA + 16U});
    std::uint32_t creationLow = 0U, creationHigh = 0U;
    std::uint32_t accessLow = 0U, accessHigh = 0U;
    std::uint32_t writeLow = 0U, writeHigh = 0U;
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U &&
                     memory.read32(kFindDataA, creationLow) &&
                     memory.read32(kFindDataA + 4U, creationHigh) &&
                     memory.read32(kFindDataA + 8U, accessLow) &&
                     memory.read32(kFindDataA + 12U, accessHigh) &&
                     memory.read32(kFindDataA + 16U, writeLow) &&
                     memory.read32(kFindDataA + 20U, writeHigh) &&
                     (static_cast<std::uint64_t>(creationLow) |
                      (static_cast<std::uint64_t>(creationHigh) << 32U)) ==
                         kCustomCreationTime &&
                     (static_cast<std::uint64_t>(accessLow) |
                      (static_cast<std::uint64_t>(accessHigh) << 32U)) ==
                         kCustomAccessTime &&
                     (static_cast<std::uint64_t>(writeLow) |
                      (static_cast<std::uint64_t>(writeHigh) << 32U)) ==
                         kCustomWriteTime,
                 "GetFileTime returns exact FILETIME values");

    result = invoke(
        memory, stack, dispatcher, getFileInformationByHandle,
        {informationHandle, kFindDataA});
    std::uint32_t handleAttributes = 0U;
    std::uint32_t handleCreationLow = 0U, handleCreationHigh = 0U;
    std::uint32_t handleAccessLow = 0U, handleAccessHigh = 0U;
    std::uint32_t handleWriteLow = 0U, handleWriteHigh = 0U;
    std::uint32_t handleVolumeSerial = 0U;
    std::uint32_t handleFileSize = 0U;
    std::uint32_t handleLinkCount = 0U;
    std::uint32_t handleFileIndexLow = 0U;
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U &&
                     memory.read32(kFindDataA, handleAttributes) &&
                     handleAttributes == runtime::kFileAttributeArchive &&
                     memory.read32(kFindDataA + 4U, handleCreationLow) &&
                     memory.read32(kFindDataA + 8U, handleCreationHigh) &&
                     memory.read32(kFindDataA + 12U, handleAccessLow) &&
                     memory.read32(kFindDataA + 16U, handleAccessHigh) &&
                     memory.read32(kFindDataA + 20U, handleWriteLow) &&
                     memory.read32(kFindDataA + 24U, handleWriteHigh) &&
                     (static_cast<std::uint64_t>(handleCreationLow) |
                      (static_cast<std::uint64_t>(handleCreationHigh) << 32U)) ==
                         kCustomCreationTime &&
                     (static_cast<std::uint64_t>(handleAccessLow) |
                      (static_cast<std::uint64_t>(handleAccessHigh) << 32U)) ==
                         kCustomAccessTime &&
                     (static_cast<std::uint64_t>(handleWriteLow) |
                      (static_cast<std::uint64_t>(handleWriteHigh) << 32U)) ==
                         kCustomWriteTime &&
                     memory.read32(kFindDataA + 28U, handleVolumeSerial) &&
                     handleVolumeSerial == 1U &&
                     memory.read32(kFindDataA + 36U, handleFileSize) &&
                     handleFileSize == payload.size() &&
                     memory.read32(kFindDataA + 40U, handleLinkCount) &&
                     handleLinkCount == 1U &&
                     memory.read32(kFindDataA + 48U, handleFileIndexLow) &&
                     handleFileIndexLow != 0U,
                 "GetFileInformationByHandle fills modeled metadata");
    result = invoke(
        memory, stack, dispatcher, flushFileBuffers, {informationHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "FlushFileBuffers accepts a writable virtual file handle");

    result = invoke(
        memory, stack, dispatcher, setFilePointer,
        {informationHandle, 4U, 0U, runtime::kFileBegin});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 4U,
                 "seeks to a shorter end-of-file position");
    result = invoke(memory, stack, dispatcher, setEndOfFile, {informationHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "SetEndOfFile truncates at the current file pointer");
    result = invoke(memory, stack, dispatcher, getFileSize, {informationHandle, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 4U,
                 "GetFileSize reports the truncated length");

    result = invoke(
        memory, stack, dispatcher, setFilePointer,
        {informationHandle, 6U, 0U, runtime::kFileBegin});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 6U,
                 "seeks beyond end-of-file before extending");
    result = invoke(memory, stack, dispatcher, setEndOfFile, {informationHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "SetEndOfFile extends a file with zero-filled bytes");
    result = invoke(memory, stack, dispatcher, getFileSize, {informationHandle, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 6U,
                 "GetFileSize reports the extended length");
    result = invoke(memory, stack, dispatcher, closeHandle, {informationHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "closes the handle used for file metadata tests");
    std::vector<std::uint8_t> resizedBytes;
    std::string resizedPath;
    ok &= expect(fileSystem.readWholeFile(
                     "C:\\Data\\Test.txt", resizedBytes, resizedPath) &&
                     resizedBytes.size() == 6U &&
                     resizedBytes[0] == payload[0] &&
                     resizedBytes[3] == payload[3] &&
                     resizedBytes[4] == 0U &&
                     resizedBytes[5] == 0U,
                 "SetEndOfFile preserves the prefix and zero-fills an extension");

    result = invoke(
        memory, stack, dispatcher, createFile,
        {kPath, runtime::kGenericRead, 0U, 0U,
         runtime::kCreateNew, 0U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         runtime::kInvalidFileHandle &&
                     environment.lastError() == runtime::kErrorFileExists,
                 "CREATE_NEW rejects an existing virtual path");

    result = invoke(
        memory, stack, dispatcher, createFile,
        {kPath, runtime::kGenericRead, 0U, 0U,
         runtime::kOpenAlways, 0U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) !=
                         runtime::kInvalidFileHandle &&
                     environment.lastError() == runtime::kErrorAlreadyExists,
                 "OPEN_ALWAYS opens an existing file and reports ERROR_ALREADY_EXISTS");
    const auto openAlwaysHandle = reg(result.state, cpu::Register32::eax);
    result = invoke(memory, stack, dispatcher, closeHandle, {openAlwaysHandle});
    ok &= expect(result.completed(), "closes OPEN_ALWAYS handle");

    ok &= expect(fileSystem.fileCount() == 1U &&
                     fileSystem.openHandleCount() == 0U,
                 "finishes with one persistent virtual file and no open handles");

    // CreateFileW receives UTF-16LE guest memory and stores normalized UTF-8
    // paths in the virtual filesystem without dropping non-ASCII characters.
    const std::u16string unicodePath = u"C:\\資料\\テスト.txt";
    std::vector<std::uint8_t> unicodePathBytes;
    unicodePathBytes.reserve((unicodePath.size() + 1U) * 2U);
    for (const char16_t unit : unicodePath) {
        unicodePathBytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
        unicodePathBytes.push_back(static_cast<std::uint8_t>(
            (static_cast<std::uint16_t>(unit) >> 8U) & 0xFFU));
    }
    unicodePathBytes.push_back(0U);
    unicodePathBytes.push_back(0U);
    ok &= expect(memory.writeBytes(kUnicodePath, unicodePathBytes),
                 "writes a UTF-16LE guest file path");

    result = invoke(
        memory, stack, dispatcher, createFileW,
        {kUnicodePath, runtime::kGenericRead | runtime::kGenericWrite,
         0U, 0U, runtime::kCreateAlways, 0U, 0U});
    const auto unicodeHandle = reg(result.state, cpu::Register32::eax);
    ok &= expect(result.completed() &&
                     unicodeHandle != runtime::kInvalidFileHandle,
                 "CreateFileW creates a file with a non-ASCII path");
    result = invoke(
        memory, stack, dispatcher, writeFile,
        {unicodeHandle, kWriteBuffer, static_cast<std::uint32_t>(payload.size()),
         kBytesRead, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "WriteFile writes data to a file created through CreateFileW");

    result = invoke(memory, stack, dispatcher, getFileAttributesW, {kUnicodePath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         runtime::kFileAttributeArchive,
                 "GetFileAttributesW resolves Unicode file paths");
    result = invoke(
        memory, stack, dispatcher, setFileAttributesW,
        {kUnicodePath, runtime::kFileAttributeReadOnly |
                       runtime::kFileAttributeTemporary});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "SetFileAttributesW updates metadata for a Unicode path");
    result = invoke(memory, stack, dispatcher, getFileAttributesW, {kUnicodePath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         (runtime::kFileAttributeReadOnly |
                          runtime::kFileAttributeTemporary),
                 "GetFileAttributesW returns Unicode path metadata");
    result = invoke(
        memory, stack, dispatcher, setFileAttributesW,
        {kUnicodePath, runtime::kFileAttributeArchive});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "SetFileAttributesW restores writable file attributes");



    std::vector<std::uint8_t> unicodeFileBytes;
    std::string normalizedUnicodePath;
    const std::string expectedUnicodeUtf8Path = "C:\\資料\\テスト.txt";
    ok &= expect(fileSystem.readWholeFile(
                     expectedUnicodeUtf8Path, unicodeFileBytes,
                     normalizedUnicodePath) &&
                     unicodeFileBytes ==
                         std::vector<std::uint8_t>(payload.begin(), payload.end()) &&
                     normalizedUnicodePath == "c:/資料/テスト.txt",
                 "stores the Unicode path as UTF-8 and preserves file contents");

    result = invoke(memory, stack, dispatcher, closeHandle, {unicodeHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "closes the Unicode file handle");
    result = invoke(
        memory, stack, dispatcher, createFileW,
        {kUnicodePath, runtime::kGenericRead, 0U, 0U,
         runtime::kOpenExisting, 0U, 0U});
    const auto reopenedUnicodeHandle = reg(result.state, cpu::Register32::eax);
    ok &= expect(result.completed() &&
                     reopenedUnicodeHandle != runtime::kInvalidFileHandle,
                 "CreateFileW reopens an existing Unicode path");
    result = invoke(
        memory, stack, dispatcher, getFileSize,
        {reopenedUnicodeHandle, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == payload.size(),
                 "GetFileSize works on a Unicode file path");
    result = invoke(
        memory, stack, dispatcher, closeHandle, {reopenedUnicodeHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "closes the reopened Unicode file handle");

    const std::array<std::uint8_t, 4U> invalidSurrogate{
        0x00U, 0xD8U, 0x00U, 0x00U
    };
    ok &= expect(memory.writeBytes(kUnicodePath, invalidSurrogate),
                 "writes a malformed UTF-16 path");
    result = invoke(
        memory, stack, dispatcher, createFileW,
        {kUnicodePath, runtime::kGenericRead, 0U, 0U,
         runtime::kOpenExisting, 0U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         runtime::kInvalidFileHandle &&
                     environment.lastError() ==
                         runtime::kWin32ErrorInvalidParameter,
                 "CreateFileW rejects an unpaired UTF-16 surrogate");


    // Restore the valid source path after the malformed-surrogate test above.
    ok &= expect(memory.writeBytes(kUnicodePath, unicodePathBytes),
                 "restores the valid Unicode source path for CopyFileW");

    // The wide copy/move entry points preserve non-ASCII UTF-16 paths.
    const std::u16string copyPathW = u"C:\\資料\\コピー.txt";
    const std::u16string movePathW = u"C:\\資料\\移動.txt";
    const auto encodeUtf16 = [](const std::u16string& value) {
        std::vector<std::uint8_t> bytes;
        bytes.reserve((value.size() + 1U) * 2U);
        for (const char16_t unit : value) {
            bytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
            bytes.push_back(static_cast<std::uint8_t>(
                (static_cast<std::uint16_t>(unit) >> 8U) & 0xFFU));
        }
        bytes.push_back(0U);
        bytes.push_back(0U);
        return bytes;
    };
    const auto copyPathWBytes = encodeUtf16(copyPathW);
    const auto movePathWBytes = encodeUtf16(movePathW);
    ok &= expect(memory.writeBytes(kDirectoryPath, copyPathWBytes) &&
                     memory.writeBytes(kSearchPattern, movePathWBytes),
                 "writes Unicode copy and move destinations");
    result = invoke(memory, stack, dispatcher, copyFileW,
                    {kUnicodePath, kDirectoryPath, 1U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "CopyFileW copies a file with a non-ASCII path");
    result = invoke(
        memory, stack, dispatcher, createFileW,
        {kDirectoryPath, runtime::kGenericRead, runtime::kFileShareDelete, 0U,
         runtime::kOpenExisting, 0U, 0U});
    const auto copyHandleW = reg(result.state, cpu::Register32::eax);
    ok &= expect(result.completed() &&
                     copyHandleW != runtime::kInvalidFileHandle,
                 "opens the copied Unicode file before moving it");
    result = invoke(memory, stack, dispatcher, moveFileW,
                    {kDirectoryPath, kSearchPattern});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "MoveFileW renames a Unicode path");
    result = invoke(memory, stack, dispatcher, getFileSize, {copyHandleW, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == payload.size(),
                 "an open Unicode handle remains valid after MoveFileW");
    result = invoke(memory, stack, dispatcher, closeHandle, {copyHandleW});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "closes the moved Unicode file handle");
    std::vector<std::uint8_t> movedWideBytes;
    std::string movedWidePath;
    const std::string expectedMovedWidePath = "C:\\資料\\移動.txt";
    ok &= expect(fileSystem.readWholeFile(
                     expectedMovedWidePath, movedWideBytes, movedWidePath) &&
                     movedWideBytes ==
                         std::vector<std::uint8_t>(payload.begin(), payload.end()) &&
                     movedWidePath == "c:/資料/移動.txt",
                 "MoveFileW preserves Unicode path and file contents");
    result = invoke(memory, stack, dispatcher, deleteFileW, {kSearchPattern});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "DeleteFileW cleans up the moved Unicode copy");

    // DeleteFileW removes a closed Unicode file and its saved attributes.
    ok &= expect(memory.writeBytes(kUnicodePath, unicodePathBytes),
                 "restores a valid UTF-16 path for DeleteFileW");
    result = invoke(memory, stack, dispatcher, deleteFileW, {kUnicodePath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "DeleteFileW removes an existing Unicode file");
    result = invoke(memory, stack, dispatcher, getFileAttributesW, {kUnicodePath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         runtime::kInvalidFileAttributes &&
                     environment.lastError() == runtime::kErrorFileNotFound,
                 "GetFileAttributesW reports a deleted file as missing");

    const char directoryPath[] = "C:\\Work";
    const auto directoryBytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(directoryPath),
        sizeof(directoryPath));
    ok &= expect(memory.writeBytes(kDirectoryPath, directoryBytes),
                 "writes an ANSI directory path");
    result = invoke(
        memory, stack, dispatcher, createDirectoryA,
        {kDirectoryPath, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "CreateDirectoryA creates a directory");
    result = invoke(
        memory, stack, dispatcher, createDirectoryA,
        {kDirectoryPath, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 0U &&
                     environment.lastError() == runtime::kErrorAlreadyExists,
                 "CreateDirectoryA rejects an existing directory");

    const std::u16string unicodeDirectory = u"C:\\Work\\資料";
    std::vector<std::uint8_t> unicodeDirectoryBytes;
    unicodeDirectoryBytes.reserve((unicodeDirectory.size() + 1U) * 2U);
    for (const char16_t unit : unicodeDirectory) {
        unicodeDirectoryBytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
        unicodeDirectoryBytes.push_back(static_cast<std::uint8_t>(
            (static_cast<std::uint16_t>(unit) >> 8U) & 0xFFU));
    }
    unicodeDirectoryBytes.push_back(0U);
    unicodeDirectoryBytes.push_back(0U);
    ok &= expect(memory.writeBytes(kUnicodePath, unicodeDirectoryBytes),
                 "writes a UTF-16LE directory path");
    result = invoke(
        memory, stack, dispatcher, createDirectoryW,
        {kUnicodePath, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "CreateDirectoryW creates a Unicode directory");
    result = invoke(
        memory, stack, dispatcher, getFileAttributesW,
        {kUnicodePath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         runtime::kFileAttributeDirectory,
                 "GetFileAttributesW identifies a directory");

    const std::u16string nestedDirectory = u"C:\\Work\\資料\\Child";
    std::vector<std::uint8_t> nestedDirectoryBytes;
    nestedDirectoryBytes.reserve((nestedDirectory.size() + 1U) * 2U);
    for (const char16_t unit : nestedDirectory) {
        nestedDirectoryBytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
        nestedDirectoryBytes.push_back(static_cast<std::uint8_t>(
            (static_cast<std::uint16_t>(unit) >> 8U) & 0xFFU));
    }
    nestedDirectoryBytes.push_back(0U);
    nestedDirectoryBytes.push_back(0U);
    ok &= expect(memory.writeBytes(kUnicodePath, nestedDirectoryBytes),
                 "writes a nested UTF-16LE directory path");
    result = invoke(
        memory, stack, dispatcher, createDirectoryW,
        {kUnicodePath, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "CreateDirectoryW creates a Unicode child directory");


    const std::u16string searchPatternW = u"C:\\Work\\資料\\*";
    std::vector<std::uint8_t> searchPatternWBytes;
    searchPatternWBytes.reserve((searchPatternW.size() + 1U) * 2U);
    for (const char16_t unit : searchPatternW) {
        searchPatternWBytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
        searchPatternWBytes.push_back(static_cast<std::uint8_t>(
            (static_cast<std::uint16_t>(unit) >> 8U) & 0xFFU));
    }
    searchPatternWBytes.push_back(0U);
    searchPatternWBytes.push_back(0U);
    ok &= expect(memory.writeBytes(kSearchPattern, searchPatternWBytes),
                 "writes a Unicode wildcard search pattern");
    result = invoke(
        memory, stack, dispatcher, findFirstFileW,
        {kSearchPattern, kFindDataW});
    const auto unicodeSearchHandle = reg(result.state, cpu::Register32::eax);
    ok &= expect(result.completed() &&
                     unicodeSearchHandle != runtime::kInvalidFileHandle,
                 "FindFirstFileW finds a Unicode directory child");
    std::uint32_t wideFindAttributes = 0U;
    std::array<std::uint8_t, 10U> wideFindName{};
    ok &= expect(memory.read32(kFindDataW, wideFindAttributes) &&
                     wideFindAttributes == runtime::kFileAttributeDirectory &&
                     memory.readBytes(kFindDataW + 44U, wideFindName) &&
                     wideFindName[0] == static_cast<std::uint8_t>('c') &&
                     wideFindName[2] == static_cast<std::uint8_t>('h') &&
                     wideFindName[4] == static_cast<std::uint8_t>('i') &&
                     wideFindName[6] == static_cast<std::uint8_t>('l') &&
                     wideFindName[8] == static_cast<std::uint8_t>('d'),
                 "FindFirstFileW writes UTF-16 filename and directory attributes");
    result = invoke(
        memory, stack, dispatcher, findNextFileW,
        {unicodeSearchHandle, kFindDataW});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 0U &&
                     environment.lastError() == runtime::kErrorNoMoreFiles,
                 "FindNextFileW reports the end of a Unicode directory search");
    result = invoke(memory, stack, dispatcher, findClose, {unicodeSearchHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "FindClose releases a Unicode search handle");

    ok &= expect(memory.writeBytes(kUnicodePath, unicodeDirectoryBytes),
                 "restores the parent UTF-16LE directory path");
    result = invoke(
        memory, stack, dispatcher, removeDirectoryW,
        {kUnicodePath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 0U &&
                     environment.lastError() ==
                         runtime::kErrorDirectoryNotEmpty,
                 "RemoveDirectoryW rejects a non-empty directory");

    ok &= expect(memory.writeBytes(kUnicodePath, nestedDirectoryBytes),
                 "restores the child UTF-16LE directory path");
    result = invoke(
        memory, stack, dispatcher, removeDirectoryW,
        {kUnicodePath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "RemoveDirectoryW removes an empty Unicode child directory");

    ok &= expect(memory.writeBytes(kUnicodePath, unicodeDirectoryBytes),
                 "restores the parent UTF-16LE directory path");
    result = invoke(
        memory, stack, dispatcher, removeDirectoryW,
        {kUnicodePath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "RemoveDirectoryW removes an empty Unicode directory");

    result = invoke(
        memory, stack, dispatcher, removeDirectoryA,
        {kDirectoryPath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "RemoveDirectoryA removes the now-empty parent directory");

    result = invoke(memory, stack, dispatcher, deleteFileA, {kPath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) == 1U,
                 "DeleteFileA removes an existing file");
    result = invoke(memory, stack, dispatcher, getFileAttributesA, {kPath});
    ok &= expect(result.completed() &&
                     reg(result.state, cpu::Register32::eax) ==
                         runtime::kInvalidFileAttributes &&
                     environment.lastError() == runtime::kErrorFileNotFound,
                 "GetFileAttributesA reports a deleted file as missing");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
