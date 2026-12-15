#include "wincompat/runtime/GuestProcessRuntime64.hpp"
#include "wincompat/runtime/GuestProcessEnvironment64.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {
constexpr std::size_t kPeOffset = 0x80U;
constexpr std::size_t kOptionalOffset = 0x98U;
constexpr std::size_t kSectionOffset = kOptionalOffset + 0xF0U;

void write16(std::vector<std::uint8_t>& b, std::size_t o, std::uint16_t v) {
    b[o] = static_cast<std::uint8_t>(v);
    b[o + 1U] = static_cast<std::uint8_t>(v >> 8U);
}
void write32(std::vector<std::uint8_t>& b, std::size_t o, std::uint32_t v) {
    for (unsigned i = 0; i < 4U; ++i) b[o + i] = static_cast<std::uint8_t>(v >> (i * 8U));
}
void write64(std::vector<std::uint8_t>& b, std::size_t o, std::uint64_t v) {
    for (unsigned i = 0; i < 8U; ++i) b[o + i] = static_cast<std::uint8_t>(v >> (i * 8U));
}
std::vector<std::uint8_t> makeExe() {
    std::vector<std::uint8_t> b(0x400U, 0U);
    b[0] = 'M'; b[1] = 'Z';
    write32(b, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    b[kPeOffset] = 'P'; b[kPeOffset + 1U] = 'E';
    write16(b, kPeOffset + 4U, 0x8664U);
    write16(b, kPeOffset + 6U, 1U);
    write16(b, kPeOffset + 20U, 0xF0U);
    write16(b, kPeOffset + 22U, 0x0022U);
    write16(b, kOptionalOffset, 0x020BU);
    write32(b, kOptionalOffset + 16U, 0x1000U);
    write64(b, kOptionalOffset + 24U, 0x0000000140000000ULL);
    write32(b, kOptionalOffset + 32U, 0x1000U);
    write32(b, kOptionalOffset + 36U, 0x0200U);
    write32(b, kOptionalOffset + 56U, 0x2000U);
    write32(b, kOptionalOffset + 60U, 0x0200U);
    write32(b, kOptionalOffset + 108U, 16U);
    const std::string name = ".text";
    for (std::size_t i = 0; i < name.size(); ++i)
        b[kSectionOffset + i] = static_cast<std::uint8_t>(name[i]);
    write32(b, kSectionOffset + 8U, 0x0200U);
    write32(b, kSectionOffset + 12U, 0x1000U);
    write32(b, kSectionOffset + 16U, 0x0200U);
    write32(b, kSectionOffset + 20U, 0x0200U);
    write32(b, kSectionOffset + 36U, 0x60000020U);
    // Import GetTickCount64 from the built-in kernel32 API surface.
    write32(b, kOptionalOffset + 112U + 8U, 0x1100U);
    write32(b, kOptionalOffset + 112U + 12U, 40U);
    write32(b, 0x300U, 0x1140U);
    write32(b, 0x30CU, 0x1180U);
    write32(b, 0x310U, 0x1160U);
    write64(b, 0x340U, 0x1190U);
    write64(b, 0x348U, 0U);
    write64(b, 0x360U, 0x1190U);
    write64(b, 0x368U, 0U);
    const std::string moduleName = "kernel32.dll";
    for (std::size_t i = 0U; i < moduleName.size(); ++i)
        b[0x380U + i] = static_cast<std::uint8_t>(moduleName[i]);
    b[0x380U + moduleName.size()] = 0U;
    write16(b, 0x390U, 0U);
    const std::string functionName = "GetTickCount64";
    for (std::size_t i = 0U; i < functionName.size(); ++i)
        b[0x392U + i] = static_cast<std::uint8_t>(functionName[i]);
    b[0x392U + functionName.size()] = 0U;

    // CALL qword ptr [RIP+0x15A] addresses the IAT slot at RVA 0x1160.
    b[0x200U] = 0xFFU;
    b[0x201U] = 0x15U;
    write32(b, 0x202U, 0x15AU);
    b[0x206U] = 0xC3U;
    return b;
}
bool expect(bool value, const char* message) {
    if (!value) std::cerr << "FAILED: " << message << '\n';
    return value;
}
}

int main() {
    using namespace wincompat;
    bool ok = true;
    cpu::Memory64 memory(0x800000U);
    runtime::VirtualFileSystem fileSystem(1024U * 1024U);
    runtime::GuestProcessRuntime64 process(memory, fileSystem);
    ok &= expect(process.initialize(), "registers the core x64 Win32 API surface");
    ok &= expect(process.registeredApiCount() == runtime::kCoreWin32Api64Count +
                     runtime::kModuleWin32Api64Count,
                 "reports the installed core and module x64 API counts");
    {
        cpu::Memory64 apiOnlyMemory(0x10000U);
        runtime::VirtualFileSystem apiOnlyFs(1024U);
        runtime::GuestProcessRuntime64 apiOnly(apiOnlyMemory, apiOnlyFs);
        const bool initialized = apiOnly.initialize();
        const auto released = apiOnly.shutdown();
        ok &= expect(initialized && released.success &&
                         apiOnly.state() == runtime::GuestProcessRuntimeState64::released &&
                         apiOnlyMemory.mappedBytes() == 0U,
                     "releases an initialized API-only runtime without requiring a guest process");
    }

    const auto image = makeExe();
    const auto loaded = process.loadProcess(image, "C:/app/sample.exe");
    ok &= expect(loaded.success &&
                     process.state() == runtime::GuestProcessRuntimeState64::running &&
                     process.startup().success,
                 "loads, resolves, initializes, and starts a PE32+ process");
    ok &= expect(process.registeredApiCount() ==
                     runtime::kCoreWin32Api64Count + runtime::kModuleWin32Api64Count +
                     runtime::kThreadWin32Api64Count,
                 "installs thread APIs after scheduler setup while retaining the module API surface");
    pe::ImportedSymbol importedModuleFileName{};
    importedModuleFileName.name = "GetModuleFileNameW";
    const auto moduleFileName = process.apiRegistry().resolve(
        "kernel32.dll", importedModuleFileName);
    ok &= expect(moduleFileName.status == runtime::ApiLookupStatus::found &&
                     process.dispatcher().hasHandler(moduleFileName.guestAddress),
                 "publishes GetModuleFileNameW through the initialized process runtime");
    {
        pe::ImportedSymbol getModuleHandleAName{};
        getModuleHandleAName.name = "GetModuleHandleA";
        pe::ImportedSymbol getModuleHandleWName{};
        getModuleHandleWName.name = "GetModuleHandleW";
        pe::ImportedSymbol getModuleFileNameAName{};
        getModuleFileNameAName.name = "GetModuleFileNameA";
        pe::ImportedSymbol getModuleFileNameWName{};
        getModuleFileNameWName.name = "GetModuleFileNameW";
        const auto getModuleHandleA = process.apiRegistry().resolve(
            "kernel32.dll", getModuleHandleAName);
        const auto getModuleHandleW = process.apiRegistry().resolve(
            "kernelbase.dll", getModuleHandleWName);
        const auto getModuleFileNameA = process.apiRegistry().resolve(
            "kernel32.dll", getModuleFileNameAName);
        const auto getModuleFileNameW = process.apiRegistry().resolve(
            "kernelbase.dll", getModuleFileNameWName);
        ok &= expect(getModuleHandleA.status == runtime::ApiLookupStatus::found &&
                         getModuleHandleW.status == runtime::ApiLookupStatus::found &&
                         getModuleFileNameA.status == runtime::ApiLookupStatus::found &&
                         getModuleFileNameW.status == runtime::ApiLookupStatus::found,
                     "resolves all main-executable module APIs from the running runtime");

        const std::uint64_t stack = process.bootstrap().stackBase;
        const std::uint64_t rsp = stack + 0x100U;
        const std::uint64_t buffer = stack + 0x200U;
        constexpr std::uint64_t returnAddress = 0x0000000050007000ULL;
        const auto invoke = [&](std::uint64_t address, std::uint64_t first,
                                std::uint64_t second, std::uint64_t third) {
            cpu::CpuState64 state{};
            static_cast<void>(memory.write64(rsp, returnAddress));
            state.registers[cpu::registerIndex(cpu::Register64::rsp)] = rsp;
            state.registers[cpu::registerIndex(cpu::Register64::rcx)] = first;
            state.registers[cpu::registerIndex(cpu::Register64::rdx)] = second;
            state.registers[cpu::registerIndex(cpu::Register64::r8)] = third;
            const auto dispatched = process.dispatcher().dispatch(
                address, state, memory, returnAddress);
            return std::pair<bool, std::uint64_t>{
                dispatched.success,
                state.registers[cpu::registerIndex(cpu::Register64::rax)]};
        };

        const auto handleA = invoke(getModuleHandleA.guestAddress, 0U, 0U, 0U);
        const auto handleW = invoke(getModuleHandleW.guestAddress, 0U, 0U, 0U);
        ok &= expect(handleA.first && handleW.first &&
                         handleA.second == process.bootstrap().image.imageBase &&
                         handleW.second == process.bootstrap().image.imageBase,
                     "GetModuleHandleA/W(NULL) return the running main executable image base");

        const auto fileA = invoke(getModuleFileNameA.guestAddress, 0U, buffer, 64U);
        std::vector<std::uint8_t> ansiPath(18U, 0U);
        const std::string expectedPath = "C:/app/sample.exe";
        bool ansiMatches = memory.readBytes(buffer, ansiPath);
        for (std::size_t i = 0U; i < expectedPath.size() && ansiMatches; ++i) {
            ansiMatches = ansiPath[i] == static_cast<std::uint8_t>(expectedPath[i]);
        }
        ansiMatches = ansiMatches && ansiPath[expectedPath.size()] == 0U;
        ok &= expect(fileA.first && fileA.second == expectedPath.size() && ansiMatches,
                     "GetModuleFileNameA(NULL) writes the running executable path");

        const auto fileAByHandle = invoke(
            getModuleFileNameA.guestAddress, handleA.second, buffer, 64U);
        ansiMatches = memory.readBytes(buffer, ansiPath);
        for (std::size_t i = 0U; i < expectedPath.size() && ansiMatches; ++i) {
            ansiMatches = ansiPath[i] == static_cast<std::uint8_t>(expectedPath[i]);
        }
        ansiMatches = ansiMatches && ansiPath[expectedPath.size()] == 0U;
        ok &= expect(fileAByHandle.first &&
                         fileAByHandle.second == expectedPath.size() && ansiMatches,
                     "GetModuleFileNameA accepts the HMODULE returned by GetModuleHandleA(NULL)");

        const auto fileW = invoke(getModuleFileNameW.guestAddress, 0U, buffer, 64U);
        std::vector<std::uint8_t> widePath((expectedPath.size() + 1U) * 2U, 0U);
        bool wideMatches = memory.readBytes(buffer, widePath);
        for (std::size_t i = 0U; i < expectedPath.size() && wideMatches; ++i) {
            wideMatches = widePath[i * 2U] ==
                              static_cast<std::uint8_t>(expectedPath[i]) &&
                          widePath[i * 2U + 1U] == 0U;
        }
        wideMatches = wideMatches &&
            widePath[expectedPath.size() * 2U] == 0U &&
            widePath[expectedPath.size() * 2U + 1U] == 0U;
        ok &= expect(fileW.first && fileW.second == expectedPath.size() && wideMatches,
                     "GetModuleFileNameW(NULL) writes the running executable path as UTF-16");

        const auto fileWByHandle = invoke(
            getModuleFileNameW.guestAddress, handleW.second, buffer, 64U);
        wideMatches = memory.readBytes(buffer, widePath);
        for (std::size_t i = 0U; i < expectedPath.size() && wideMatches; ++i) {
            wideMatches = widePath[i * 2U] ==
                              static_cast<std::uint8_t>(expectedPath[i]) &&
                          widePath[i * 2U + 1U] == 0U;
        }
        wideMatches = wideMatches &&
            widePath[expectedPath.size() * 2U] == 0U &&
            widePath[expectedPath.size() * 2U + 1U] == 0U;
        ok &= expect(fileWByHandle.first &&
                         fileWByHandle.second == expectedPath.size() && wideMatches,
                     "GetModuleFileNameW accepts the HMODULE returned by GetModuleHandleW(NULL)");
    }
    std::uint64_t pebImageBase = 0U;
    std::uint64_t tebSelf = 0U;
    std::uint64_t tebPeb = 0U;
    std::uint64_t tebStackBase = 0U;
    ok &= expect(
        memory.read64(process.bootstrap().pebBase +
                          runtime::kGuestPeb64ImageBaseAddressOffset,
                      pebImageBase) &&
            memory.read64(process.bootstrap().tebBase +
                              runtime::kGuestTeb64SelfOffset,
                          tebSelf) &&
            memory.read64(process.bootstrap().tebBase +
                              runtime::kGuestTeb64ProcessEnvironmentBlockOffset,
                          tebPeb) &&
            memory.read64(process.bootstrap().tebBase +
                              runtime::kGuestTeb64StackBaseOffset,
                          tebStackBase) &&
            pebImageBase == process.bootstrap().image.imageBase &&
            tebSelf == process.bootstrap().tebBase &&
            tebPeb == process.bootstrap().pebBase &&
            tebStackBase == process.bootstrap().stackBase +
                                process.bootstrap().stackSize,
        "keeps the existing x64 PEB/TEB bootstrap fields aligned with the shared guest ABI offsets");
    std::uint64_t importedThunk = 0U;
    pe::ImportedSymbol importedTickCount{};
    importedTickCount.name = "GetTickCount64";
    const auto tickResolution = process.apiRegistry().resolve(
        "kernel32.dll", importedTickCount);
    ok &= expect(memory.read64(0x0000000140001160ULL, importedThunk) &&
                     importedThunk == tickResolution.guestAddress &&
                     process.dispatcher().hasHandler(importedThunk),
                 "binds the EXE IAT to the runtime-owned core API thunk");
    const auto step = process.runNextQuantum(32U);
    ok &= expect(step.ranPrimary &&
                     step.primary.state == runtime::GuestProcessExecutionState64::completed &&
                     process.state() == runtime::GuestProcessRuntimeState64::completed,
                 "runs the primary EXE entry point and records process completion");
    const auto mainImageBase = process.bootstrap().image.imageBase;
    const auto shutdown = process.shutdown();
    if (!shutdown.success) std::cerr << "shutdown error: " << shutdown.error << '\\n';
    ok &= expect(shutdown.success &&
                     process.state() == runtime::GuestProcessRuntimeState64::released &&
                     memory.mappedBytes() == 0U &&
                     process.apiRegistry().moduleCount() == 0U,
                 "detaches and releases the complete x64 process and its API mappings");
    std::uint64_t staleMainHandle = 0U;
    std::uint32_t staleMainError = 0U;
    std::string staleMainPath;
    ok &= expect(!process.moduleManager().getModuleHandle(
                         "", staleMainHandle, staleMainError) &&
                     staleMainHandle == 0U &&
                     staleMainError == runtime::kErrorModuleNotFound64 &&
                     !process.moduleManager().getModuleFileName(
                         mainImageBase, staleMainPath, staleMainError) &&
                     staleMainPath.empty() &&
                     staleMainError == runtime::kErrorModuleNotFound64,
                 "invalidates main executable lookup by name and stale HMODULE after process teardown");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
