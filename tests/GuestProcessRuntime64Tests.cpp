#include "wincompat/runtime/GuestProcessRuntime64.hpp"
#include "wincompat/runtime/GuestProcessEnvironment64.hpp"
#include "wincompat/runtime/GuestPebLoaderLists64.hpp"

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
constexpr std::uint64_t kDllMainObserverThunk = 0x0000000180004000ULL;
constexpr std::uint64_t kDependencyDllMainObserverThunk = 0x0000000180014000ULL;

struct DllNotification {
    std::uint64_t imageBase{0U};
    std::uint64_t reason{0U};
    std::uint64_t reserved{0U};
};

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

std::vector<std::uint8_t> makeDll() {
    constexpr std::uint64_t imageBase = 0x0000000180000000ULL;
    const std::size_t dataSection = kSectionOffset + 40U;
    std::vector<std::uint8_t> b(0x600U, 0U);
    b[0] = 'M'; b[1] = 'Z';
    write32(b, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    b[kPeOffset] = 'P'; b[kPeOffset + 1U] = 'E';
    write16(b, kPeOffset + 4U, 0x8664U);
    write16(b, kPeOffset + 6U, 2U);
    write16(b, kPeOffset + 20U, 0xF0U);
    write16(b, kPeOffset + 22U, 0x2022U);
    write16(b, kOptionalOffset, 0x020BU);
    write64(b, kOptionalOffset + 24U, imageBase);
    write32(b, kOptionalOffset + 32U, 0x1000U);
    write32(b, kOptionalOffset + 36U, 0x0200U);
    write32(b, kOptionalOffset + 56U, 0x3000U);
    write32(b, kOptionalOffset + 60U, 0x0200U);
    write32(b, kOptionalOffset + 108U, 16U);
    write32(b, kOptionalOffset + 112U, 0x2000U);
    write32(b, kOptionalOffset + 116U, 0x100U);
    const std::string textName = ".text";
    for (std::size_t i = 0U; i < textName.size(); ++i)
        b[kSectionOffset + i] = static_cast<std::uint8_t>(textName[i]);
    write32(b, kSectionOffset + 8U, 0x0200U);
    write32(b, kSectionOffset + 12U, 0x1000U);
    write32(b, kSectionOffset + 16U, 0x0200U);
    write32(b, kSectionOffset + 20U, 0x0200U);
    write32(b, kSectionOffset + 36U, 0x60000020U);
    const std::string dataName = ".rdata";
    for (std::size_t i = 0U; i < dataName.size(); ++i)
        b[dataSection + i] = static_cast<std::uint8_t>(dataName[i]);
    write32(b, dataSection + 8U, 0x0200U);
    write32(b, dataSection + 12U, 0x2000U);
    write32(b, dataSection + 16U, 0x0200U);
    write32(b, dataSection + 20U, 0x0400U);
    write32(b, dataSection + 36U, 0x40000040U);
    // One named code export, GetTickCount64, at RVA 0x1000.
    write32(b, 0x40CU, 0x2080U);
    write32(b, 0x410U, 1U);
    write32(b, 0x414U, 1U);
    write32(b, 0x418U, 1U);
    write32(b, 0x41CU, 0x2040U);
    write32(b, 0x420U, 0x2044U);
    write32(b, 0x424U, 0x2048U);
    write32(b, 0x440U, 0x1000U);
    write32(b, 0x444U, 0x2090U);
    write16(b, 0x448U, 0U);
    const std::string moduleName = "sample.dll";
    for (std::size_t i = 0U; i < moduleName.size(); ++i)
        b[0x480U + i] = static_cast<std::uint8_t>(moduleName[i]);
    const std::string exportName = "GetTickCount64";
    for (std::size_t i = 0U; i < exportName.size(); ++i)
        b[0x490U + i] = static_cast<std::uint8_t>(exportName[i]);
    b[0x200U] = 0xC3U;
    return b;
}

std::vector<std::uint8_t> makeDllWithEntryPoint() {
    auto b = makeDll();
    // DllMain at RVA 0x1000 calls a host-observed guest thunk, then returns
    // TRUE. Keep the imported export separate at RVA 0x1010.
    write32(b, kOptionalOffset + 16U, 0x1000U);
    write32(b, 0x440U, 0x1010U);
    const auto displacement = static_cast<std::int32_t>(
        0x4000 - (0x1000 + 5));
    b[0x200U] = 0xE8U;
    write32(b, 0x201U, static_cast<std::uint32_t>(displacement));
    b[0x205U] = 0xB8U;
    b[0x206U] = 0x01U;
    b[0x20AU] = 0xC3U;
    b[0x210U] = 0xB8U;
    b[0x211U] = 0x01U;
    b[0x215U] = 0xC3U;
    return b;
}

std::vector<std::uint8_t> makeDllWithDependency() {
    auto b = makeDllWithEntryPoint();
    // Import GetTickCount64 from dependency.dll so startup order is
    // dependency.dll -> sample.dll and teardown order is reversed.
    write32(b, kOptionalOffset + 112U + 8U, 0x2100U);
    write32(b, kOptionalOffset + 112U + 12U, 40U);
    write32(b, 0x500U, 0x2140U);
    write32(b, 0x50CU, 0x2180U);
    write32(b, 0x510U, 0x2160U);
    write64(b, 0x540U, 0x2190U);
    write64(b, 0x548U, 0U);
    write64(b, 0x560U, 0x2190U);
    write64(b, 0x568U, 0U);
    const std::string dependencyName = "dependency.dll";
    for (std::size_t i = 0U; i < dependencyName.size(); ++i)
        b[0x580U + i] = static_cast<std::uint8_t>(dependencyName[i]);
    write16(b, 0x590U, 0U);
    const std::string importName = "GetTickCount64";
    for (std::size_t i = 0U; i < importName.size(); ++i)
        b[0x592U + i] = static_cast<std::uint8_t>(importName[i]);
    return b;
}

bool putFile(wincompat::runtime::VirtualFileSystem& fs, const std::string& path,
             const std::vector<std::uint8_t>& bytes) {
    std::uint32_t handle = 0U, error = 0U, written = 0U;
    if (!fs.createFile(path, wincompat::runtime::kGenericWrite, wincompat::runtime::kCreateAlways,
                       handle, error)) return false;
    const bool writeOk = fs.writeFile(handle, bytes, written, error) &&
        written == bytes.size();
    std::uint32_t closeError = 0U;
    return fs.closeHandle(handle, closeError) && writeOk;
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
    // Import GetTickCount64 from a guest DLL that is loaded with this EXE.
    write32(b, kOptionalOffset + 112U + 8U, 0x1100U);
    write32(b, kOptionalOffset + 112U + 12U, 40U);
    write32(b, 0x300U, 0x1140U);
    write32(b, 0x30CU, 0x1180U);
    write32(b, 0x310U, 0x1160U);
    write64(b, 0x340U, 0x1190U);
    write64(b, 0x348U, 0U);
    write64(b, 0x360U, 0x1190U);
    write64(b, 0x368U, 0U);
    const std::string moduleName = "sample.dll";
    for (std::size_t i = 0U; i < moduleName.size(); ++i)
        b[0x380U + i] = static_cast<std::uint8_t>(moduleName[i]);
    b[0x380U + moduleName.size()] = 0U;
    write16(b, 0x390U, 0U);
    const std::string functionName = "GetTickCount64";
    for (std::size_t i = 0U; i < functionName.size(); ++i)
        b[0x392U + i] = static_cast<std::uint8_t>(functionName[i]);
    b[0x392U + functionName.size()] = 0U;

    // Execute XORPS in the real PE entry path, then call the imported
    // DLL export through the IAT and return.
    b[0x200U] = 0x0FU;
    b[0x201U] = 0x57U;
    b[0x202U] = 0xC0U; // xorps xmm0, xmm0
    // CALL qword ptr [RIP+0x157] addresses the IAT slot at RVA 0x1160.
    b[0x203U] = 0xFFU;
    b[0x204U] = 0x15U;
    write32(b, 0x205U, 0x157U);
    b[0x209U] = 0xC3U;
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
    const bool observerThunkMapped = memory.map(
        kDllMainObserverThunk, 0x1000U, {true, false, true});
    ok &= expect(observerThunkMapped,
                 "maps the guest DLL notification observer thunk");
    const bool dependencyObserverThunkMapped = memory.map(
        kDependencyDllMainObserverThunk, 0x1000U, {true, false, true});
    ok &= expect(dependencyObserverThunkMapped,
                 "maps the dependency DLL notification observer thunk");
    ok &= expect(process.initialize(), "registers the core x64 Win32 API surface");
    {
        pe::ImportedSymbol commonControlsOrdinal{};
        commonControlsOrdinal.byOrdinal = true;
        commonControlsOrdinal.ordinal = 17U;
        const auto resolution = process.apiRegistry().resolve(
            "COMCTL32.dll", commonControlsOrdinal);
        const auto thunk = runtime::kGuestProcessRuntime64GuiThunkBase +
            (runtime::kGuiWin32Api64Count - 1U) * 16U;
        ok &= expect(resolution.status == runtime::ApiLookupStatus::found &&
                         resolution.guestAddress == thunk &&
                         process.dispatcher().hasHandler(thunk) &&
                         memory.canExecute(thunk, 2U),
                     "full runtime initialization registers and maps COMCTL32 ordinal 17");
    }
    ok &= expect(process.apiRegistry().hasModule("comdlg32.dll") &&
                     process.apiRegistry().hasModule("oleaut32.dll") &&
                     process.apiRegistry().hasModule("ole32.dll") &&
                     process.apiRegistry().hasModule("advapi32.dll") &&
                     process.apiRegistry().hasModule("shell32.dll"),
                 "registers diagnostic namespaces without pretending their imports are implemented");
    std::vector<DllNotification> dllNotifications;
    ok &= expect(process.dispatcher().registerHandler(
                     kDllMainObserverThunk,
                     [&dllNotifications](cpu::CpuState64& state, cpu::Memory64&) {
                         dllNotifications.push_back({
                             state.registers[cpu::registerIndex(cpu::Register64::rcx)],
                             state.registers[cpu::registerIndex(cpu::Register64::rdx)],
                             state.registers[cpu::registerIndex(cpu::Register64::r8)]
                         });
                         return true;
                     }),
                 "registers a guest-call observer for DLL process notifications");
    ok &= expect(process.dispatcher().registerHandler(
                     kDependencyDllMainObserverThunk,
                     [&dllNotifications](cpu::CpuState64& state, cpu::Memory64&) {
                         dllNotifications.push_back({
                             state.registers[cpu::registerIndex(cpu::Register64::rcx)],
                             state.registers[cpu::registerIndex(cpu::Register64::rdx)],
                             state.registers[cpu::registerIndex(cpu::Register64::r8)]
                         });
                         return true;
                     }),
                 "registers the dependency DLL notification observer");
    ok &= expect(process.registeredApiCount() == runtime::kCoreWin32Api64Count +
                     runtime::kModuleWin32Api64Count +
                     runtime::kGuiWin32Api64Count +
                     runtime::kMemoryWin32Api64Count +
                     runtime::kThreadWin32Api64Count +
                     runtime::kFileWin32Api64Count +
                     runtime::kCrtWin32Api64Count,
                 "reports the installed x64 core, module, GUI, memory, thread, and file API counts");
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

    {
        // A PE32+ image with no import directory must be independently
        // loadable and able to return through the normal process exit path.
        auto minimalImage = makeExe();
        write32(minimalImage, kOptionalOffset + 112U + 8U, 0U);
        write32(minimalImage, kOptionalOffset + 112U + 12U, 0U);
        minimalImage[0x200U] = 0xC3U; // ret to the bootstrap exit thunk
        for (std::size_t i = 0x201U; i < 0x20AU; ++i) {
            minimalImage[i] = 0U;
        }

        cpu::Memory64 minimalMemory(0x400000U);
        runtime::VirtualFileSystem minimalFs(1024U);
        runtime::GuestProcessRuntime64 minimalProcess(minimalMemory, minimalFs);
        const bool initialized = minimalProcess.initialize();
        const auto minimalLoad = initialized
            ? minimalProcess.loadProcess(minimalImage, "C:/app/minimal.exe")
            : runtime::GuestProcessRuntimeLoadResult64{};
        const auto loaderLists = minimalProcess.bootstrap().pebLoaderLists;
        if (!initialized || !minimalLoad.success ||
            minimalProcess.state() != runtime::GuestProcessRuntimeState64::running ||
            loaderLists == nullptr || loaderLists->size() != 1U ||
            minimalProcess.moduleManager().loadedModuleCount() != 0U) {
            std::cerr << "standalone EXE diagnostic: initialized=" << initialized
                      << " load success=" << minimalLoad.success
                      << " load error=" << minimalLoad.error
                      << " state=" << static_cast<int>(minimalProcess.state())
                      << " loader lists=" << (loaderLists != nullptr)
                      << " loader list size=" << (loaderLists != nullptr ? loaderLists->size() : 0U)
                      << " loaded modules=" << minimalProcess.moduleManager().loadedModuleCount()
                      << '\n';
        }
        ok &= expect(initialized && minimalLoad.success &&
                         minimalProcess.state() == runtime::GuestProcessRuntimeState64::running &&
                         loaderLists != nullptr && loaderLists->size() == 1U &&
                         minimalProcess.moduleManager().loadedModuleCount() == 0U,
                     "loads a standalone PE32+ executable without importing or loading a DLL");
        const auto minimalStep = minimalLoad.success
            ? minimalProcess.runNextQuantum(8U)
            : runtime::GuestProcessCoordinatorStep64{};
        ok &= expect(minimalStep.ranPrimary &&
                         minimalStep.primary.state == runtime::GuestProcessExecutionState64::completed &&
                         minimalStep.primary.exitCode == 0U &&
                         minimalProcess.state() == runtime::GuestProcessRuntimeState64::completed,
                     "runs a DLL-free executable entry point through the normal process exit path");
        const auto minimalImageBase = minimalProcess.bootstrap().image.imageBase;
        const auto minimalLoaderData = minimalProcess.bootstrap().loaderDataBase;
        const auto minimalShutdown = minimalProcess.shutdown();
        ok &= expect(minimalShutdown.success &&
                         minimalProcess.state() == runtime::GuestProcessRuntimeState64::released &&
                         minimalMemory.mappedBytes() == 0U &&
                         minimalProcess.apiRegistry().moduleCount() == 0U &&
                         minimalProcess.moduleManager().loadedModuleCount() == 0U &&
                         minimalImageBase != 0U && minimalLoaderData != 0U &&
                         !minimalMemory.canRead(minimalImageBase, 1U) &&
                         !minimalMemory.canRead(minimalLoaderData, 1U),
                     "releases all image, loader, stack, and API mappings after standalone EXE exit");
    }

    const auto image = makeExe();
    auto dependencyDll = makeDllWithEntryPoint();
    // Give the dependency a distinct preferred image base; the fixture DLLs
    // do not carry relocation data and therefore cannot share an image base.
    write64(dependencyDll, kOptionalOffset + 24U, 0x0000000180010000ULL);
    const auto dll = makeDllWithDependency();
    ok &= expect(putFile(fileSystem, "C:/app/dependency.dll", dependencyDll) &&
                     putFile(fileSystem, "C:/app/sample.dll", dll),
                 "places the imported PE32+ DLL dependency chain in the process virtual filesystem");
    const auto loaded = process.loadProcess(image, "C:/app/sample.exe");
    if (!loaded.success || !process.startup().success ||
        dllNotifications.size() != 2U) {
        std::cerr << "load success=" << loaded.success
                  << " load error=" << loaded.error
                  << " startup success=" << process.startup().success
                  << " startup error=" << process.startup().error
                  << " DLLs initialized=" << process.startup().dllsInitialized
                  << " notifications=" << dllNotifications.size() << '\n';
    }
    ok &= expect(loaded.success &&
                     process.state() == runtime::GuestProcessRuntimeState64::running &&
                     process.startup().success &&
                     process.startup().dllsInitialized == 2U &&
                     dllNotifications.size() == 2U &&
                     dllNotifications[0U].reason == 1U &&
                     dllNotifications[0U].reserved == 0U &&
                     dllNotifications[1U].reason == 1U &&
                     dllNotifications[1U].reserved == 0U,
                 "loads the EXE and runs dependency-first DLL process-attach entry points");
    ok &= expect(process.registeredApiCount() ==
                     runtime::kCoreWin32Api64Count + runtime::kModuleWin32Api64Count +
                     runtime::kGuiWin32Api64Count + runtime::kThreadWin32Api64Count +
                     runtime::kMemoryWin32Api64Count + runtime::kFileWin32Api64Count +
                     runtime::kCrtWin32Api64Count,
                 "keeps the complete x64 API surface registered after process startup");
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
    const auto dllResolution = process.apiRegistry().resolve(
        "sample.dll", importedTickCount);
    std::uint64_t dllHandle = 0U;
    std::uint32_t moduleError = 0U;
    std::string dllPath;
    std::uint64_t exportedAddress = 0U;
    ok &= expect(dllResolution.status == runtime::ApiLookupStatus::found,
                 "registers the imported DLL export namespace");
    const bool dllHandleFound = process.moduleManager().getModuleHandle(
        "sample.dll", dllHandle, moduleError);
    ok &= expect(dllHandleFound, "publishes the imported DLL by module name");
    std::uint64_t dependencyHandle = 0U;
    std::uint32_t dependencyError = 0U;
    const bool dependencyHandleFound = process.moduleManager().getModuleHandle(
        "dependency.dll", dependencyHandle, dependencyError);
    ok &= expect(dependencyHandleFound &&
                     dllNotifications[0U].imageBase == dependencyHandle &&
                     dllNotifications[1U].imageBase == dllHandle,
                 "attaches the dependency before the importing DLL");
    const bool dllPathFound = dllHandleFound &&
        process.moduleManager().getModuleFileName(dllHandle, dllPath, moduleError);
    ok &= expect(dllPathFound && dllPath == "c:/app/sample.dll",
                 "returns the loaded DLL path for its HMODULE");
    const bool exportFound = dllHandleFound &&
        process.moduleManager().getProcAddress(
            dllHandle, importedTickCount, exportedAddress, moduleError);
    ok &= expect(exportFound && exportedAddress == dllHandle + 0x1010U,
                 "resolves the named DLL export independently from the DLL entry point");
    const bool iatRead = memory.read64(
        0x0000000140001160ULL, importedThunk);
    ok &= expect(iatRead && importedThunk == exportedAddress,
                 "binds the EXE IAT to the guest DLL export");
    ok &= expect(iatRead && memory.canExecute(importedThunk, 1U),
                 "maps the imported DLL export as executable guest code");
    const auto loaderLists = process.bootstrap().pebLoaderLists;
    ok &= expect(loaderLists != nullptr && loaderLists->size() == 3U,
                 "publishes the EXE and both imported DLLs in the PEB loader list");
    const auto step = process.runNextQuantum(32U);
    std::array<std::uint8_t, 16U> zeroXmm{};
    ok &= expect(step.ranPrimary &&
                     step.primary.state == runtime::GuestProcessExecutionState64::completed &&
                     step.primary.execution.state.xmmRegisters[0U] == zeroXmm &&
                     process.state() == runtime::GuestProcessRuntimeState64::completed,
                 "loads a PE32+ EXE, executes SSE and its imported DLL call, then completes");
    const auto mainImageBase = process.bootstrap().image.imageBase;
    const auto loaderDataBase = process.bootstrap().loaderDataBase;
    const auto shutdown = process.shutdown();
    if (!shutdown.success) std::cerr << "shutdown error: " << shutdown.error << '\n';
    ok &= expect(!process.apiRegistry().hasModule("comdlg32.dll") &&
                     !process.apiRegistry().hasModule("oleaut32.dll") &&
                     !process.apiRegistry().hasModule("ole32.dll") &&
                     !process.apiRegistry().hasModule("advapi32.dll") &&
                     !process.apiRegistry().hasModule("shell32.dll"),
                 "releases diagnostic system-DLL namespaces during shutdown");
    const bool observerThunkUnmapped = memory.unmap(
        kDllMainObserverThunk, 0x1000U);
    const bool dependencyObserverThunkUnmapped = memory.unmap(
        kDependencyDllMainObserverThunk, 0x1000U);
    ok &= expect(observerThunkUnmapped && dependencyObserverThunkUnmapped,
                 "releases both test-owned DLL notification observer mappings");
    ok &= expect(shutdown.success && observerThunkUnmapped &&
                     dependencyObserverThunkUnmapped &&
                     process.state() == runtime::GuestProcessRuntimeState64::released &&
                     memory.mappedBytes() == 0U &&
                     process.apiRegistry().moduleCount() == 0U &&
                     process.moduleManager().loadedModuleCount() == 0U &&
                     loaderDataBase != 0U &&
                     !memory.canRead(loaderDataBase, 1U) &&
                     dllNotifications.size() == 4U &&
                     dllNotifications[2U].imageBase == dllHandle &&
                     dllNotifications[2U].reason == 0U &&
                     dllNotifications[2U].reserved == 1U &&
                     dllNotifications[3U].imageBase == dependencyHandle &&
                     dllNotifications[3U].reason == 0U &&
                     dllNotifications[3U].reserved == 1U,
                 "detaches DLLs in reverse dependency order and releases the complete process");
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
