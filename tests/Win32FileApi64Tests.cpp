#include "wincompat/runtime/Win32FileApi64.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <vector>

namespace {
using namespace wincompat;
using namespace wincompat::cpu;
using namespace wincompat::runtime;
constexpr std::uint64_t kThunk = 0x0000000050000000ULL;
constexpr std::uint64_t kData = 0x0000000060000000ULL;
constexpr std::uint64_t kStack = 0x0000000070000000ULL;
constexpr std::uint64_t kExit = 0x0000000040000000ULL;

bool expect(bool value, const char* message) {
    if (!value) std::cerr << "FAILED: " << message << '\\n';
    return value;
}
std::uint64_t get(const CpuState64& state, Register64 reg) {
    return state.registers[registerIndex(reg)];
}
void set(CpuState64& state, Register64 reg, std::uint64_t value) {
    state.registers[registerIndex(reg)] = value;
}
bool writeWide(Memory64& memory, std::uint64_t address, std::u16string_view value) {
    std::vector<std::uint8_t> bytes;
    for (const auto unit : value) {
        bytes.push_back(static_cast<std::uint8_t>(unit));
        bytes.push_back(static_cast<std::uint8_t>(unit >> 8U));
    }
    bytes.push_back(0U);
    bytes.push_back(0U);
    return memory.writeBytes(address, bytes);
}
std::uint64_t resolve(const ApiRegistry& registry, const char* name) {
    pe::ImportedSymbol symbol{};
    symbol.name = name;
    const auto result = registry.resolve("kernel32.dll", symbol);
    return result.status == ApiLookupStatus::found ? result.guestAddress : 0U;
}
ApiDispatchResult64 invoke(const ApiRegistry& registry,
                           const GuestApiDispatcher64& dispatcher,
                           Memory64& memory, const char* name,
                           std::uint64_t first, std::uint64_t second) {
    CpuState64 state{};
    set(state, Register64::rsp, kStack + 0x100U);
    set(state, Register64::rcx, first);
    set(state, Register64::rdx, second);
    static_cast<void>(memory.write64(kStack + 0x100U, kExit));
    return dispatcher.dispatch(resolve(registry, name), state, memory, kExit);
}
}

int main() {
    using namespace wincompat;
    using namespace wincompat::runtime;
    using namespace wincompat::cpu;
    bool ok = true;
    Memory64 memory(0x100000U);
    ok &= expect(memory.map(kData, 0x2000U, {true, true, false}),
                 "maps x64 file API test buffers");
    ok &= expect(memory.map(kStack, 0x1000U, {true, true, false}),
                 "maps x64 API caller stack");

    ApiRegistry registry;
    GuestApiDispatcher64 dispatcher;
    Win32ApiEnvironment64 environment;
    VirtualFileSystem fileSystem;
    std::uint32_t error = 0U;
    ok &= expect(fileSystem.createDirectory("docs", error),
                 "creates a VFS directory");
    std::uint32_t fileHandle = 0U;
    ok &= expect(fileSystem.createFile("docs/readme.txt",
                    kGenericRead | kGenericWrite, 0U, kCreateAlways,
                    fileHandle, error),
                 "creates a file for handle metadata");
    const std::array<std::uint8_t, 2U> contents{'o', 'k'};
    std::uint32_t written = 0U;
    ok &= expect(fileSystem.writeFile(fileHandle, contents, written, error) &&
                     written == contents.size(),
                 "writes test file contents");
    std::uint32_t secondHandle = 0U;
    ok &= expect(fileSystem.createFile("docs/second.txt", kGenericRead,
                    0U, kCreateAlways, secondHandle, error),
                 "creates a second file for enumeration");

    const auto installed = registerFileWin32Apis64(
        registry, dispatcher, memory, environment, fileSystem, kThunk);
    ok &= expect(installed.success && installed.apiCount == 28U,
                 "registers x64 file APIs including enumeration");

    ok &= expect(resolve(registry, "FindFirstFileW") != 0U &&
                     resolve(registry, "FindNextFileW") != 0U &&
                     resolve(registry, "FindClose") != 0U &&
                     resolve(registry, "GetFileInformationByHandle") != 0U,
                 "publishes the four required file enumeration exports");

    ok &= expect(writeWide(memory, kData, u"docs/*.txt"),
                 "writes UTF-16 search pattern");
    auto first = invoke(registry, dispatcher, memory, "FindFirstFileW",
                        kData, kData + 0x400U);
    const auto searchHandle = get(first.success ? CpuState64{} : CpuState64{},
                                  Register64::rax);
    // Invoke directly once more to retain the returned CPU state.
    CpuState64 findState{};
    set(findState, Register64::rsp, kStack + 0x100U);
    set(findState, Register64::rcx, kData);
    set(findState, Register64::rdx, kData + 0x400U);
    static_cast<void>(memory.write64(kStack + 0x100U, kExit));
    first = dispatcher.dispatch(resolve(registry, "FindFirstFileW"),
                                 findState, memory, kExit);
    const auto handle = get(findState, Register64::rax);
    std::array<std::uint8_t, 4U> attributes{};
    std::array<std::uint8_t, 8U> firstName{};
    ok &= expect(first.success && handle != 0xFFFFFFFFU &&
                     memory.readBytes(kData + 0x400U, attributes) &&
                     memory.readBytes(kData + 0x400U + 44U, firstName) &&
                     firstName[0] != 0U,
                 "FindFirstFileW returns a populated WIN32_FIND_DATAW");

    CpuState64 nextState{};
    set(nextState, Register64::rsp, kStack + 0x100U);
    set(nextState, Register64::rcx, handle);
    set(nextState, Register64::rdx, kData + 0x400U);
    static_cast<void>(memory.write64(kStack + 0x100U, kExit));
    const auto next = dispatcher.dispatch(resolve(registry, "FindNextFileW"),
                                           nextState, memory, kExit);
    ok &= expect(next.success && get(nextState, Register64::rax) == 1U,
                 "FindNextFileW returns the next matching file");

    CpuState64 closeState{};
    set(closeState, Register64::rsp, kStack + 0x100U);
    set(closeState, Register64::rcx, handle);
    static_cast<void>(memory.write64(kStack + 0x100U, kExit));
    const auto closed = dispatcher.dispatch(resolve(registry, "FindClose"),
                                              closeState, memory, kExit);
    ok &= expect(closed.success && get(closeState, Register64::rax) == 1U,
                 "FindClose releases the search handle");

    CpuState64 infoState{};
    set(infoState, Register64::rsp, kStack + 0x100U);
    set(infoState, Register64::rcx, fileHandle);
    set(infoState, Register64::rdx, kData + 0x800U);
    static_cast<void>(memory.write64(kStack + 0x100U, kExit));
    const auto info = dispatcher.dispatch(
        resolve(registry, "GetFileInformationByHandle"),
        infoState, memory, kExit);
    std::array<std::uint8_t, 4U> sizeLow{};
    ok &= expect(info.success && get(infoState, Register64::rax) == 1U &&
                     memory.readBytes(kData + 0x800U + 36U, sizeLow) &&
                     sizeLow[0] == 2U,
                 "GetFileInformationByHandle reports the file size");

    std::uint32_t closeError = 0U;
    static_cast<void>(fileSystem.closeHandle(fileHandle, closeError));
    static_cast<void>(fileSystem.closeHandle(secondHandle, closeError));
    if (!ok) return 1;
    std::cout << "x64 file enumeration API tests passed\\n";
    return 0;
}
