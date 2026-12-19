#include "wincompat/runtime/GuestModuleManager64.hpp"
#include "wincompat/runtime/GuestPebLoaderLists64.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {
constexpr std::size_t kPe = 0x80U;
constexpr std::size_t kOptional = 0x98U;
constexpr std::size_t kSection = kOptional + 0xF0U;
constexpr std::uint64_t kBase = 0x0000000140000000ULL;

void u16(std::vector<std::uint8_t>& b, std::size_t o, std::uint16_t v) {
    b[o] = static_cast<std::uint8_t>(v);
    b[o + 1U] = static_cast<std::uint8_t>(v >> 8U);
}
void u32(std::vector<std::uint8_t>& b, std::size_t o, std::uint32_t v) {
    for (unsigned i = 0; i < 4U; ++i) b[o + i] = static_cast<std::uint8_t>(v >> (i * 8U));
}
void u64(std::vector<std::uint8_t>& b, std::size_t o, std::uint64_t v) {
    for (unsigned i = 0; i < 8U; ++i) b[o + i] = static_cast<std::uint8_t>(v >> (i * 8U));
}
std::vector<std::uint8_t> makeDll() {
    std::vector<std::uint8_t> b(0xA00U, 0U);
    b[0] = 'M'; b[1] = 'Z'; u32(b, 0x3CU, static_cast<std::uint32_t>(kPe));
    b[kPe] = 'P'; b[kPe + 1U] = 'E';
    u16(b, kPe + 4U, 0x8664U); u16(b, kPe + 6U, 3U);
    u16(b, kPe + 20U, 0xF0U); u16(b, kPe + 22U, 0x2022U);
    u16(b, kOptional, 0x20BU); u32(b, kOptional + 16U, 0U);
    u64(b, kOptional + 24U, kBase);
    u32(b, kOptional + 32U, 0x1000U); u32(b, kOptional + 36U, 0x200U);
    u32(b, kOptional + 56U, 0x4000U); u32(b, kOptional + 60U, 0x200U);
    u32(b, kOptional + 108U, 16U);
    u32(b, kOptional + 152U, 0x3000U);
    u32(b, kOptional + 156U, 12U);
    u32(b, kOptional + 112U, 0x2000U);
    u32(b, kOptional + 116U, 0x100U);
    const std::string name = ".text";
    for (std::size_t i = 0; i < name.size(); ++i) b[kSection + i] = static_cast<std::uint8_t>(name[i]);
    u32(b, kSection + 8U, 0x200U); u32(b, kSection + 12U, 0x1000U);
    u32(b, kSection + 16U, 0x200U); u32(b, kSection + 20U, 0x200U);
    u32(b, kSection + 36U, 0x60000020U);
    const auto dataSection = kSection + 40U;
    const std::string dataName = ".rdata";
    for (std::size_t i = 0; i < dataName.size(); ++i)
        b[dataSection + i] = static_cast<std::uint8_t>(dataName[i]);
    u32(b, dataSection + 8U, 0x200U);
    u32(b, dataSection + 12U, 0x2000U);
    u32(b, dataSection + 16U, 0x200U);
    u32(b, dataSection + 20U, 0x400U);
    u32(b, dataSection + 36U, 0x40000040U);

    // One named data export at RVA 0x2100.
    u32(b, 0x40CU, 0x2080U);
    u32(b, 0x410U, 1U);
    u32(b, 0x414U, 1U);
    u32(b, 0x418U, 1U);
    u32(b, 0x41CU, 0x2040U);
    u32(b, 0x420U, 0x2044U);
    u32(b, 0x424U, 0x2048U);
    u32(b, 0x440U, 0x2100U);
    u32(b, 0x444U, 0x2090U);
    u16(b, 0x448U, 0U);
    const std::string moduleName = "sample.dll";
    for (std::size_t i = 0; i < moduleName.size(); ++i)
        b[0x480U + i] = static_cast<std::uint8_t>(moduleName[i]);
    const std::string exportName = "SampleData";
    for (std::size_t i = 0; i < exportName.size(); ++i)
        b[0x490U + i] = static_cast<std::uint8_t>(exportName[i]);
    b[0x500U] = 0x5AU;
    u64(b, 0x220U, kBase + 0x1234U);
    const auto relocSection = dataSection + 40U;
    const std::string relocName = ".reloc";
    for (std::size_t i = 0; i < relocName.size(); ++i)
        b[relocSection + i] = static_cast<std::uint8_t>(relocName[i]);
    u32(b, relocSection + 8U, 0x200U);
    u32(b, relocSection + 12U, 0x3000U);
    u32(b, relocSection + 16U, 0x200U);
    u32(b, relocSection + 20U, 0x800U);
    u32(b, relocSection + 36U, 0x42000040U);
    u32(b, 0x800U, 0x1000U);
    u32(b, 0x804U, 12U);
    u16(b, 0x808U, 0xA020U);
    u16(b, 0x80AU, 0U);
    b[0x200U] = 0xC3U;
    return b;
}

std::vector<std::uint8_t> makeDllWithImport(
    const std::string& dependency, std::uint64_t imageBase = kBase) {
    auto bytes = makeDll();
    u64(bytes, kOptional + 24U, imageBase);
    bytes.resize(0xA00U, 0U);
    const auto dataSection = kSection + 40U;
    u32(bytes, dataSection + 8U, 0x400U);
    u32(bytes, dataSection + 16U, 0x400U);
    u32(bytes, dataSection + 36U, 0xC0000040U);
    // Keep the existing export directory at RVA 0x2000 and place the
    // import table in the remaining writable portion of .rdata.
    u32(bytes, kOptional + 120U, 0x2200U);
    u32(bytes, kOptional + 124U, 40U);
    u32(bytes, 0x600U, 0x2240U); // OriginalFirstThunk
    u32(bytes, 0x60CU, 0x2230U); // Name RVA
    u32(bytes, 0x610U, 0x2260U); // FirstThunk
    for (std::size_t i = 0U; i < dependency.size(); ++i) {
        bytes[0x630U + i] = static_cast<std::uint8_t>(dependency[i]);
    }
    u64(bytes, 0x640U, 0x2270U);
    u64(bytes, 0x648U, 0U);
    u16(bytes, 0x670U, 0U);
    const std::string symbol = "SampleData";
    for (std::size_t i = 0U; i < symbol.size(); ++i) {
        bytes[0x672U + i] = static_cast<std::uint8_t>(symbol[i]);
    }
    // Imports need a callable target, so expose the .text entry as well.
    u32(bytes, 0x440U, 0x1000U);
    return bytes;
}

std::vector<std::uint8_t> makeDllWithTwoMissingImports(
    const std::string& firstDependency,
    const std::string& secondDependency) {
    auto bytes = makeDllWithImport(firstDependency);
    // Extend the import directory with a second descriptor and its
    // null-terminated lookup/address tables inside the existing .rdata.
    u32(bytes, kOptional + 124U, 60U);
    u32(bytes, 0x614U, 0x22A0U); // OriginalFirstThunk
    u32(bytes, 0x620U, 0x2290U); // Name
    u32(bytes, 0x624U, 0x22B0U); // FirstThunk
    for (std::size_t i = 0U; i < secondDependency.size(); ++i) {
        bytes[0x690U + i] =
            static_cast<std::uint8_t>(secondDependency[i]);
    }
    u64(bytes, 0x6A0U, 0x22C0U);
    u64(bytes, 0x6A8U, 0U);
    u16(bytes, 0x6C0U, 0U);
    const std::string symbol = "SampleData";
    for (std::size_t i = 0U; i < symbol.size(); ++i) {
        bytes[0x6C2U + i] = static_cast<std::uint8_t>(symbol[i]);
    }
    return bytes;
}

std::vector<std::uint8_t> makeForwarderDll(
    const std::string& forwarder = "target.SampleData") {
    auto bytes = makeDll();
    // The export address points back into the export directory, making it
    // a forwarder string rather than an address inside a mapped section.
    u32(bytes, 0x440U, 0x20A0U);
    for (std::size_t i = 0U; i < forwarder.size(); ++i) {
        bytes[0x4A0U + i] = static_cast<std::uint8_t>(forwarder[i]);
    }
    bytes[0x4A0U + forwarder.size()] = 0U;
    return bytes;
}

bool expect(bool ok, const char* message) {
    if (!ok) std::cerr << "FAILED: " << message << '\n';
    return ok;
}
bool putFile(wincompat::runtime::VirtualFileSystem& fs,
             const std::string& path, const std::vector<std::uint8_t>& bytes) {
    std::uint32_t handle = 0U, error = 0U, written = 0U;
    if (!fs.createFile(path, wincompat::runtime::kGenericWrite,
                       wincompat::runtime::kCreateAlways, handle, error)) return false;
    const bool ok = fs.writeFile(handle, bytes, written, error) && written == bytes.size();
    std::uint32_t closeError = 0U;
    return fs.closeHandle(handle, closeError) && ok;
}
} // namespace

int main() {
    using namespace wincompat;
    bool ok = true;
    cpu::Memory64 memory(0x10000U);
    runtime::VirtualFileSystem fs(1024U * 1024U);
    runtime::ApiRegistry registry;
    runtime::GuestModuleManager64 manager(memory, fs, registry);
    const auto dll = makeDll();
    ok &= expect(putFile(fs, "C:/app/sample.dll", dll), "stores a PE32+ DLL in the VFS");

    std::uint64_t handle = 0U;
    std::string error;
    ok &= expect(manager.loadLibrary("C:/app/sample.dll", handle, error),
                 "maps a PE32+ DLL with no imports");

    {
        cpu::Memory64 relocationMemory(0x20000U);
        runtime::VirtualFileSystem relocationFs(1024U * 1024U);
        runtime::ApiRegistry relocationRegistry;
        runtime::GuestModuleManager64 relocationManager(
            relocationMemory, relocationFs, relocationRegistry);
        const auto first = makeDll();
        const auto second = makeDll();
        ok &= expect(putFile(relocationFs, "C:/reloc/first.dll", first) &&
                         putFile(relocationFs, "C:/reloc/second.dll", second),
                     "stores two DLLs with the same preferred image base");
        std::uint64_t firstHandle = 0U;
        std::uint64_t secondHandle = 0U;
        std::string relocationError;
        ok &= expect(relocationManager.loadLibrary(
                         "C:/reloc/first.dll", firstHandle, relocationError) &&
                         firstHandle == kBase,
                     "loads the first DLL at its preferred image base");
        ok &= expect(relocationManager.loadLibrary(
                         "C:/reloc/second.dll", secondHandle, relocationError) &&
                         secondHandle != kBase && secondHandle > kBase,
                     "relocates a second DLL when its preferred base is occupied");
        std::uint64_t relocatedPointer = 0U;
        ok &= expect(relocationMemory.read64(
                         secondHandle + 0x1020U, relocatedPointer) &&
                         relocatedPointer == secondHandle + 0x1234U,
                     "applies DIR64 relocation entries at the selected image base");
    }
    ok &= expect(handle == kBase && manager.loadedModuleCount() == 1U,
                 "returns the mapped 64-bit image base and tracks the module");
    {
        cpu::Memory64 diagnosticMemory(0x10000U);
        runtime::VirtualFileSystem diagnosticFs(1024U * 1024U);
        runtime::ApiRegistry diagnosticRegistry;
        runtime::GuestModuleManager64 diagnosticManager(
            diagnosticMemory, diagnosticFs, diagnosticRegistry);
        const auto imageBytes = makeDllWithTwoMissingImports(
            "COMCTL32.dll", "OLE32.dll");
        const auto image = pe::loadPE32Plus(imageBytes, diagnosticMemory);
        std::string diagnosticError;
        const bool dependenciesLoaded = image.valid &&
            diagnosticManager.loadDependenciesForImage(
                "C:/7zip/7zFM.exe", imageBytes, image, diagnosticError);
        ok &= expect(!dependenciesLoaded &&
                         diagnosticError.find("COMCTL32.dll") != std::string::npos &&
                         diagnosticError.find("OLE32.dll") != std::string::npos &&
                         diagnosticError.find("Could not locate PE32+ dependencies:") !=
                             std::string::npos &&
                         diagnosticError.find("COMCTL32.dll [SampleData]") !=
                             std::string::npos &&
                         diagnosticError.find("OLE32.dll [SampleData]") !=
                             std::string::npos &&
                         diagnosticManager.loadedModuleCount() == 0U,
                     "reports every missing PE32+ dependency before loading any of them");
    }

    {
        cpu::Memory64 forwardMemory(0x20000U);
        runtime::VirtualFileSystem forwardFs(1024U * 1024U);
        runtime::ApiRegistry forwardRegistry;
        runtime::GuestModuleManager64 forwardManager(
            forwardMemory, forwardFs, forwardRegistry);
        const auto forwarder = makeForwarderDll();
        const auto target = makeDll();
        ok &= expect(putFile(forwardFs, "C:/forward/forwarder.dll", forwarder) &&
                         putFile(forwardFs, "C:/forward/target.dll", target),
                     "stores a DLL with a named forwarded export and its target");
        std::uint64_t forwardHandle = 0U;
        std::string forwardError;
        ok &= expect(forwardManager.loadLibrary(
                         "C:/forward/forwarder.dll", forwardHandle, forwardError),
                     "loads a DLL whose export forwards to another DLL");
        pe::ImportedSymbol forwardedSymbol{};
        forwardedSymbol.name = "SampleData";
        const auto forwarded = forwardRegistry.resolve(
            "forwarder.dll", forwardedSymbol);
        const auto loaded = forwardManager.snapshotLoadedModules();
        ok &= expect(forwarded.status == runtime::ApiLookupStatus::found &&
                         loaded.size() == 2U &&
                         forwarded.guestAddress ==
                             loaded[1U].imageBase + 0x2100U,
                     "registers the forwarded name at the target export address");
    }

    {
        cpu::Memory64 ordinalMemory(0x20000U);
        runtime::VirtualFileSystem ordinalFs(1024U * 1024U);
        runtime::ApiRegistry ordinalRegistry;
        runtime::GuestModuleManager64 ordinalManager(
            ordinalMemory, ordinalFs, ordinalRegistry);
        ok &= expect(putFile(ordinalFs, "C:/forward/ordinal.dll",
                             makeForwarderDll("target.#1")) &&
                         putFile(ordinalFs, "C:/forward/target.dll", makeDll()),
                     "stores an ordinal-forwarding DLL and target");
        std::uint64_t ordinalHandle = 0U;
        std::string ordinalError;
        ok &= expect(ordinalManager.loadLibrary(
                         "C:/forward/ordinal.dll", ordinalHandle, ordinalError),
                     "loads a DLL with an ordinal forwarded export");
        pe::ImportedSymbol ordinalSymbol{};
        ordinalSymbol.byOrdinal = true;
        ordinalSymbol.ordinal = 1U;
        const auto ordinalForwarded = ordinalRegistry.resolve(
            "ordinal.dll", ordinalSymbol);
        ok &= expect(ordinalForwarded.status == runtime::ApiLookupStatus::found,
                     "resolves a forwarded export by ordinal");
    }

    ok &= expect(registry.hasModule("sample.dll"),
                 "registers the module export namespace");
    pe::ImportedSymbol dataSymbol{};
    dataSymbol.name = "SampleData";
    const auto dataExport = registry.resolve("sample.dll", dataSymbol);
    ok &= expect(dataExport.status == runtime::ApiLookupStatus::found &&
                     dataExport.guestAddress == kBase + 0x2100U &&
                     memory.canRead(dataExport.guestAddress, 1U),
                 "registers a data export inside a mapped non-executable section");
    const auto snapshot = manager.snapshotLoadedModules();
    ok &= expect(snapshot.size() == 1U && snapshot[0U].baseName == "sample.dll" &&
                     snapshot[0U].entryPoint == 0U &&
                     !snapshot[0U].hasTlsDirectory &&
                     snapshot[0U].tlsDirectory.callbackRvas.empty(),
                 "reports loaded DLL metadata and its absent TLS directory");

    std::uint64_t repeated = 0U;
    ok &= expect(manager.loadLibrary("C:/app/sample.dll", repeated, error) &&
                     repeated == handle && manager.loadedModuleCount() == 1U,
                 "returns the existing module for a repeated load");

    ok &= expect(!manager.loadLibrary("C:/app/missing.dll", repeated, error) &&
                     manager.loadedModuleCount() == 1U,
                 "does not change loaded modules when a file is missing");

    auto exe = dll;
    u16(exe, kPe + 22U, 0x0022U);
    ok &= expect(putFile(fs, "C:/app/not-a-dll.exe", exe),
                 "stores a PE32+ executable fixture");
    ok &= expect(!manager.loadLibrary("C:/app/not-a-dll.exe", repeated, error) &&
                     manager.loadedModuleCount() == 1U,
                 "rejects PE32+ images that are not DLLs");


    {
        cpu::Memory64 cycleMemory(0x20000U);
        runtime::VirtualFileSystem cycleFs(1024U * 1024U);
        runtime::ApiRegistry cycleRegistry;
        runtime::GuestModuleManager64 cycleManager(
            cycleMemory, cycleFs, cycleRegistry);
        const auto dllA = makeDllWithImport("B.dll");
        const auto dllB = makeDllWithImport("A.dll", kBase + 0x10000U);
        ok &= expect(putFile(cycleFs, "C:/cycle/A.dll", dllA) &&
                         putFile(cycleFs, "C:/cycle/B.dll", dllB),
                     "stores both DLLs in a circular dependency fixture");
        std::uint64_t cycleHandle = 0U;
        std::string cycleError;
        const bool cycleLoaded = cycleManager.loadLibrary(
            "C:/cycle/A.dll", cycleHandle, cycleError);
        if (!cycleLoaded) {
            std::cerr << "Circular dependency load error: "
                      << cycleError << '\n';
        }
        ok &= expect(cycleLoaded,
                     "loads a two-module circular dependency graph");
        ok &= expect(cycleManager.loadedModuleCount() == 2U &&
                         cycleRegistry.hasModule("a.dll") &&
                         cycleRegistry.hasModule("b.dll"),
                     "keeps both modules and their exports after circular binding");
        const auto cycleOrder = cycleManager.snapshotInitializationOrder();
        ok &= expect(cycleOrder.size() == 2U &&
                         cycleOrder[0U].baseName == "b.dll" &&
                         cycleOrder[1U].baseName == "a.dll",
                     "orders a circular dependency graph deterministically without recursion");
    }

    {
        cpu::Memory64 rollbackMemory(0x20000U);
        runtime::VirtualFileSystem rollbackFs(1024U * 1024U);
        runtime::ApiRegistry rollbackRegistry;
        runtime::GuestModuleManager64 rollbackManager(
            rollbackMemory, rollbackFs, rollbackRegistry);
        const auto root = makeDllWithImport("absent.dll");
        ok &= expect(putFile(rollbackFs, "C:/rollback/root.dll", root),
                     "stores a DLL with a missing dependency");
        std::uint64_t rollbackHandle = 0U;
        std::string rollbackError;
        ok &= expect(!rollbackManager.loadLibrary(
                         "C:/rollback/root.dll", rollbackHandle, rollbackError),
                     "fails a top-level load when a dependency is missing");
        ok &= expect(rollbackManager.loadedModuleCount() == 0U &&
                         rollbackRegistry.moduleCount() == 0U &&
                         !rollbackMemory.canRead(kBase + 0x1000U, 1U),
                     "rolls back the root module, exports, and mapped image");
    }


    {
        cpu::Memory64 bindingRollbackMemory(0x30000U);
        runtime::VirtualFileSystem bindingRollbackFs(1024U * 1024U);
        runtime::ApiRegistry bindingRollbackRegistry;
        runtime::GuestModuleManager64 bindingRollbackManager(
            bindingRollbackMemory, bindingRollbackFs, bindingRollbackRegistry);
        auto root = makeDllWithImport("child.dll");
        const std::string missingSymbol = "MissingData";
        for (std::size_t i = 0U; i < missingSymbol.size(); ++i) {
            root[0x672U + i] = static_cast<std::uint8_t>(missingSymbol[i]);
        }
        root[0x672U + missingSymbol.size()] = 0U;
        auto child = makeDll();
        u64(child, kOptional + 24U, kBase + 0x10000U);
        ok &= expect(putFile(bindingRollbackFs, "C:/binding-rollback/root.dll", root) &&
                         putFile(bindingRollbackFs, "C:/binding-rollback/child.dll", child),
                     "stores an importer and a dependency that lacks the requested export");
        std::uint64_t bindingRollbackHandle = 0U;
        std::string bindingRollbackError;
        ok &= expect(!bindingRollbackManager.loadLibrary(
                         "C:/binding-rollback/root.dll", bindingRollbackHandle,
                         bindingRollbackError),
                     "fails loading when a mapped dependency lacks the requested import");
        ok &= expect(bindingRollbackError.find(
                         "child.dll!MissingData (function unavailable)") !=
                         std::string::npos,
                     "reports the exact DLL and missing imported function");
        ok &= expect(bindingRollbackManager.loadedModuleCount() == 0U &&
                         bindingRollbackRegistry.moduleCount() == 0U &&
                         !bindingRollbackMemory.canRead(kBase + 0x1000U, 1U) &&
                         !bindingRollbackMemory.canRead(
                             kBase + 0x10000U + 0x1000U, 1U),
                     "rolls back both importer and already-mapped dependency after import binding failure");
    }

    {
        cpu::Memory64 transitiveMemory(0x30000U);
        runtime::VirtualFileSystem transitiveFs(1024U * 1024U);
        runtime::ApiRegistry transitiveRegistry;
        runtime::GuestModuleManager64 transitiveManager(
            transitiveMemory, transitiveFs, transitiveRegistry);
        const auto root = makeDllWithImport("child.dll");
        const auto child = makeDllWithImport(
            "missing-grandchild.dll", kBase + 0x10000U);
        ok &= expect(putFile(transitiveFs, "C:/transitive/root.dll", root) &&
                         putFile(transitiveFs, "C:/transitive/child.dll", child),
                     "stores a two-level dependency chain with a missing leaf");
        std::uint64_t transitiveHandle = 0U;
        std::string transitiveError;
        ok &= expect(!transitiveManager.loadLibrary(
                         "C:/transitive/root.dll", transitiveHandle,
                         transitiveError),
                     "fails a dependency chain when its nested dependency is missing");
        ok &= expect(transitiveManager.loadedModuleCount() == 0U &&
                         transitiveRegistry.moduleCount() == 0U &&
                         !transitiveMemory.canRead(kBase + 0x1000U, 1U) &&
                         !transitiveMemory.canRead(
                             kBase + 0x10000U + 0x1000U, 1U),
                     "rolls back both parent and child after nested dependency failure");
    }


    {
        cpu::Memory64 chainMemory(0x30000U);
        runtime::VirtualFileSystem chainFs(1024U * 1024U);
        runtime::ApiRegistry chainRegistry;
        runtime::GuestModuleManager64 chainManager(
            chainMemory, chainFs, chainRegistry);
        ok &= expect(
            putFile(chainFs, "C:/chain/root.dll",
                    makeForwarderDll("middle.SampleData")) &&
                putFile(chainFs, "C:/chain/middle.dll",
                        makeForwarderDll("final.SampleData")) &&
                putFile(chainFs, "C:/chain/final.dll", makeDll()),
            "stores a two-hop forwarded-export chain");
        std::uint64_t chainHandle = 0U;
        std::string chainError;
        const bool chainLoaded = chainManager.loadLibrary(
            "C:/chain/root.dll", chainHandle, chainError);
        if (!chainLoaded) {
            std::cerr << "Forwarder chain load error: " << chainError << '\n';
        }
        pe::ImportedSymbol chainSymbol{};
        chainSymbol.name = "SampleData";
        const auto chainResolution = chainRegistry.resolve(
            "root.dll", chainSymbol);
        const auto chainModules = chainManager.snapshotLoadedModules();
        ok &= expect(chainLoaded && chainModules.size() == 3U &&
                         chainResolution.status == runtime::ApiLookupStatus::found &&
                         chainResolution.guestAddress ==
                             chainModules[2U].imageBase + 0x2100U,
                     "resolves a forwarded export through multiple DLLs");
        const auto chainOrder = chainManager.snapshotInitializationOrder();
        ok &= expect(chainOrder.size() == 3U &&
                         chainOrder[0U].baseName == "final.dll" &&
                         chainOrder[1U].baseName == "middle.dll" &&
                         chainOrder[2U].baseName == "root.dll",
                     "orders forwarded-export targets before their importing DLLs");
    }

    {
        cpu::Memory64 missingTargetMemory(0x20000U);
        runtime::VirtualFileSystem missingTargetFs(1024U * 1024U);
        runtime::ApiRegistry missingTargetRegistry;
        runtime::GuestModuleManager64 missingTargetManager(
            missingTargetMemory, missingTargetFs, missingTargetRegistry);
        ok &= expect(putFile(missingTargetFs, "C:/bad-forward/root.dll",
                             makeForwarderDll("not-present.SampleData")),
                     "stores a forwarder whose target DLL is absent");
        std::uint64_t missingTargetHandle = 0U;
        std::string missingTargetError;
        ok &= expect(!missingTargetManager.loadLibrary(
                         "C:/bad-forward/root.dll", missingTargetHandle,
                         missingTargetError) &&
                         missingTargetManager.loadedModuleCount() == 0U &&
                         missingTargetRegistry.moduleCount() == 0U &&
                         !missingTargetMemory.canRead(kBase + 0x1000U, 1U),
                     "rolls back the source DLL when a forwarded target is missing");
    }

    {
        cpu::Memory64 failedUnloadMemory(0x10000U);
        runtime::VirtualFileSystem failedUnloadFs(1024U * 1024U);
        runtime::ApiRegistry failedUnloadRegistry;
        runtime::GuestModuleManager64 failedUnloadManager(
            failedUnloadMemory, failedUnloadFs, failedUnloadRegistry);
        ok &= expect(putFile(
                         failedUnloadFs, "C:/unload-failure/sample.dll", makeDll()),
                     "stores a DLL for failed-unmap retention coverage");
        std::uint64_t failedUnloadHandle = 0U;
        std::string failedUnloadError;
        ok &= expect(failedUnloadManager.loadLibrary(
                         "C:/unload-failure/sample.dll",
                         failedUnloadHandle, failedUnloadError),
                     "loads a DLL before simulating a missing header mapping");
        // The fixture's PE headers are mapped as an exact 0x200-byte region.
        ok &= expect(failedUnloadMemory.unmap(failedUnloadHandle, 0x200U),
                     "removes the header mapping to force an unload failure");
        ok &= expect(!failedUnloadManager.unloadAllModules(failedUnloadError) &&
                         failedUnloadManager.loadedModuleCount() == 1U &&
                         failedUnloadRegistry.hasModule("sample.dll") &&
                         failedUnloadError.find("sample.dll") != std::string::npos,
                     "retains module ownership and exports when any image unmap fails");
    }

    {
        cpu::Memory64 unloadMemory(0x30000U);
        runtime::VirtualFileSystem unloadFs(1024U * 1024U);
        runtime::ApiRegistry unloadRegistry;
        runtime::GuestModuleManager64 unloadManager(
            unloadMemory, unloadFs, unloadRegistry);
        ok &= expect(
            putFile(unloadFs, "C:/unload/root.dll",
                    makeForwarderDll("middle.SampleData")) &&
                putFile(unloadFs, "C:/unload/middle.dll",
                    makeForwarderDll("final.SampleData")) &&
                putFile(unloadFs, "C:/unload/final.dll", makeDll()),
            "stores a three-module dependency chain for teardown");
        std::uint64_t unloadHandle = 0U;
        std::string unloadError;
        const bool loadedForUnload = unloadManager.loadLibrary(
            "C:/unload/root.dll", unloadHandle, unloadError);
        const auto unloadSnapshot = unloadManager.snapshotLoadedModules();
        ok &= expect(loadedForUnload && unloadSnapshot.size() == 3U,
                     "loads all modules before explicit teardown");
        ok &= expect(unloadManager.unloadAllModules(unloadError) &&
                         unloadManager.loadedModuleCount() == 0U &&
                         unloadRegistry.moduleCount() == 0U,
                     "unregisters exports and unloads every dependency");
        bool allImagesReleased = true;
        for (const auto& module : unloadSnapshot) {
            allImagesReleased = allImagesReleased &&
                !unloadMemory.canRead(module.imageBase + 0x1000U, 1U);
        }
        ok &= expect(allImagesReleased,
                     "releases every mapped image section");
        ok &= expect(unloadManager.unloadAllModules(unloadError) &&
                         unloadManager.loadedModuleCount() == 0U,
                     "treats repeated empty teardown as successful");
    }

    {
        cpu::Memory64 dynamicMemory(0x30000U);
        runtime::VirtualFileSystem dynamicFs(1024U * 1024U);
        runtime::ApiRegistry dynamicRegistry;
        runtime::GuestModuleManager64 dynamicManager(
            dynamicMemory, dynamicFs, dynamicRegistry);
        constexpr std::uint64_t loaderBase = 0x0000000070000000ULL;
        ok &= expect(dynamicMemory.map(loaderBase, 0x1000U,
                         cpu::MemoryPermissions64{true, true, false}),
                     "maps guest loader storage for dynamic module synchronization");
        auto dynamicPebLists = std::make_shared<runtime::GuestPebLoaderLists64>();
        std::string pebError;
        ok &= expect(dynamicPebLists->initialize(dynamicMemory, loaderBase, {}, pebError),
                     "initializes an empty guest PEB loader list");
        dynamicManager.attachPebLoaderLists(dynamicPebLists);
        ok &= expect(
            putFile(dynamicFs, "C:/dynamic/root.dll",
                    makeDllWithImport("child.dll")) &&
                putFile(dynamicFs, "C:/dynamic/child.dll", makeDll()),
            "stores a dynamic DLL and its dependency");
        std::uint64_t dynamicHandle = 0U;
        std::string dynamicError;
        const bool dynamicLoaded = dynamicManager.loadLibrary(
            "C:/dynamic/root.dll", dynamicHandle, dynamicError);
        const auto dynamicModules = dynamicManager.snapshotLoadedModules();
        if (!dynamicLoaded) {
            std::cerr << "Dynamic DLL load error: " << dynamicError << '\n';
        }
        ok &= expect(dynamicLoaded && dynamicModules.size() == 2U &&
                         dynamicPebLists->size() == 2U,
                     "loads a dynamic DLL and publishes it and its dependency in PEB lists");

        std::uint64_t queriedHandle = 0U;
        std::uint32_t queryError = 0U;
        ok &= expect(dynamicManager.getModuleHandle(
                         "C:/dynamic/ROOT.DLL", queriedHandle, queryError) &&
                         queriedHandle == dynamicHandle && queryError == 0U,
                     "finds a loaded PE32+ DLL by case-insensitive full path");
        pe::ImportedSymbol queriedExport{};
        queriedExport.name = "SampleData";
        std::uint64_t queriedAddress = 0U;
        ok &= expect(dynamicManager.getProcAddress(
                         dynamicModules[1U].imageBase, queriedExport,
                         queriedAddress, queryError) &&
                         queriedAddress == dynamicModules[1U].imageBase + 0x2100U &&
                         queryError == 0U,
                     "resolves a named export from a loaded PE32+ DLL");
        ok &= expect(!dynamicManager.getModuleHandle(
                         "missing.dll", queriedHandle, queryError) &&
                         queriedHandle == 0U &&
                         queryError == runtime::kErrorModuleNotFound64,
                     "returns ERROR_MOD_NOT_FOUND for an unknown loaded module");
        pe::ImportedSymbol missingExport{};
        missingExport.name = "MissingExport";
        ok &= expect(!dynamicManager.getProcAddress(
                         dynamicHandle, missingExport, queriedAddress, queryError) &&
                         queriedAddress == 0U &&
                         queryError == runtime::kErrorProcedureNotFound64,
                     "returns ERROR_PROC_NOT_FOUND for an absent export");
        ok &= expect(!dynamicManager.getProcAddress(
                         0U, queriedExport, queriedAddress, queryError) &&
                         queriedAddress == 0U &&
                         queryError == runtime::kErrorInvalidParameter64,
                     "rejects a null module handle for GetProcAddress");
        const bool childUnloadBlocked =
            !dynamicManager.unloadLibrary("child.dll", dynamicError);
        if (!childUnloadBlocked) {
            std::cerr << "Unexpected child unload success; error: "
                      << dynamicError << '\n';
        }
        ok &= expect(childUnloadBlocked &&
                         dynamicManager.loadedModuleCount() == 2U &&
                         dynamicRegistry.hasModule("child.dll"),
                     "refuses to unload a DLL while another loaded module depends on it");
        const bool rootUnloaded = dynamicManager.unloadLibrary(
            "root.dll", dynamicError);
        if (!rootUnloaded) {
            std::cerr << "Root DLL unload error: " << dynamicError << '\n';
        }
        ok &= expect(rootUnloaded &&
                         dynamicManager.loadedModuleCount() == 1U &&
                         dynamicPebLists->size() == 1U &&
                         !dynamicRegistry.hasModule("root.dll") &&
                         !dynamicMemory.canRead(dynamicModules[0U].imageBase + 0x1000U, 1U),
                     "unloads an unreferenced importer and releases its image/export namespace");
        const bool childUnloaded = dynamicManager.unloadLibrary(
            "C:/dynamic/child.dll", dynamicError);
        if (!childUnloaded) {
            std::cerr << "Child DLL unload error: " << dynamicError << '\n';
        }
        ok &= expect(childUnloaded &&
                         dynamicManager.loadedModuleCount() == 0U &&
                         dynamicPebLists->size() == 0U &&
                         dynamicRegistry.moduleCount() == 0U &&
                         !dynamicMemory.canRead(dynamicModules[1U].imageBase + 0x1000U, 1U),
                     "unloads the dependency after its importer is removed");
        ok &= expect(!dynamicManager.unloadLibrary(
                         "missing.dll", dynamicError) &&
                         dynamicError.find("not loaded") != std::string::npos,
                     "reports attempts to unload a module that is not loaded");
    }


    {
        cpu::Memory64 capacityMemory(0x30000U);
        runtime::VirtualFileSystem capacityFs(1024U * 1024U);
        runtime::ApiRegistry capacityRegistry;
        runtime::GuestModuleManager64 capacityManager(
            capacityMemory, capacityFs, capacityRegistry);
        constexpr std::uint64_t loaderBase = 0x0000000070000000ULL;
        ok &= expect(capacityMemory.map(loaderBase, 0x1000U,
                         cpu::MemoryPermissions64{true, true, false}),
                     "maps guest loader storage for capacity rollback coverage");
        std::vector<runtime::GuestPebLoaderModule64> existingModules;
        for (std::size_t index = 0U;
             index + 1U < runtime::GuestPebLoaderLists64::kCapacity; ++index) {
            const auto suffix = std::to_string(index);
            runtime::GuestPebLoaderModule64 module{};
            module.fullName = u"C:\\existing";
            for (const char character : suffix) {
                module.fullName.push_back(static_cast<char16_t>(character));
            }
            module.fullName += u".dll";
            module.baseName = u"existing";
            for (const char character : suffix) {
                module.baseName.push_back(static_cast<char16_t>(character));
            }
            module.baseName += u".dll";
            module.imageBase = 0x0000000100000000ULL +
                static_cast<std::uint64_t>(index) * 0x10000U;
            module.imageSize = 0x4000U;
            existingModules.push_back(module);
        }
        auto capacityPebLists = std::make_shared<runtime::GuestPebLoaderLists64>();
        std::string capacityError;
        ok &= expect(capacityPebLists->initialize(
                         capacityMemory, loaderBase, existingModules, capacityError) &&
                         capacityPebLists->size() ==
                             runtime::GuestPebLoaderLists64::kCapacity - 1U,
                     "fills all but one guest PEB loader slot");
        capacityManager.attachPebLoaderLists(capacityPebLists);
        ok &= expect(
            putFile(capacityFs, "C:/capacity/root.dll",
                    makeDllWithImport("child.dll")) &&
                putFile(capacityFs, "C:/capacity/child.dll", makeDll()),
            "stores a two-module dependency transaction for capacity rollback");
        std::uint64_t capacityHandle = 0U;
        const bool capacityLoadSucceeded = capacityManager.loadLibrary(
            "C:/capacity/root.dll", capacityHandle, capacityError);
        ok &= expect(!capacityLoadSucceeded &&
                         capacityManager.loadedModuleCount() == 0U &&
                         capacityRegistry.moduleCount() == 0U &&
                         capacityPebLists->size() ==
                             runtime::GuestPebLoaderLists64::kCapacity - 1U &&
                         !capacityMemory.canRead(kBase + 0x1000U, 1U),
                     "rolls back the entire DLL dependency transaction when PEB capacity is exhausted");
    }

    {
        cpu::Memory64 mainMemory(0x10000U);
        runtime::VirtualFileSystem mainFs(1024U * 1024U);
        runtime::ApiRegistry mainRegistry;
        runtime::GuestModuleManager64 mainManager(
            mainMemory, mainFs, mainRegistry);
        runtime::GuestLoadedModuleInfo64 mainImage{};
        mainImage.baseName = "sample.exe";
        mainImage.fullName = "C:/app/sample.exe";
        mainImage.imageBase = 0x0000000140000000ULL;
        mainImage.imageSize = 0x5000U;
        mainManager.registerMainExecutable(mainImage);
        std::uint64_t mainHandle = 0U;
        std::uint32_t mainError = 0U;
        std::string mainPath;
        ok &= expect(mainManager.getModuleHandle("", mainHandle, mainError) &&
                         mainHandle == mainImage.imageBase && mainError == 0U,
                     "resolves a null module name to the main executable");
        ok &= expect(mainManager.getModuleFileName(0U, mainPath, mainError) &&
                         mainPath == mainImage.fullName && mainError == 0U,
                     "resolves a null module handle to the main executable path");
        ok &= expect(mainManager.getModuleFileName(
                         mainImage.imageBase, mainPath, mainError) &&
                         mainPath == mainImage.fullName && mainError == 0U,
                     "resolves the main executable path from its non-null HMODULE");
        mainManager.clearMainExecutable();
        ok &= expect(!mainManager.getModuleHandle("", mainHandle, mainError) &&
                         mainError == runtime::kErrorModuleNotFound64 &&
                         !mainManager.getModuleFileName(0U, mainPath, mainError) &&
                         !mainManager.getModuleFileName(
                             mainImage.imageBase, mainPath, mainError) &&
                         mainError == runtime::kErrorModuleNotFound64,
                     "stops resolving null and stale main executable handles after teardown");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
