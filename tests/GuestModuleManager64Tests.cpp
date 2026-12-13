#include "wincompat/runtime/GuestModuleManager64.hpp"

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
    std::vector<std::uint8_t> b(0x600U, 0U);
    b[0] = 'M'; b[1] = 'Z'; u32(b, 0x3CU, static_cast<std::uint32_t>(kPe));
    b[kPe] = 'P'; b[kPe + 1U] = 'E';
    u16(b, kPe + 4U, 0x8664U); u16(b, kPe + 6U, 2U);
    u16(b, kPe + 20U, 0xF0U); u16(b, kPe + 22U, 0x2022U);
    u16(b, kOptional, 0x20BU); u32(b, kOptional + 16U, 0U);
    u64(b, kOptional + 24U, kBase);
    u32(b, kOptional + 32U, 0x1000U); u32(b, kOptional + 36U, 0x200U);
    u32(b, kOptional + 56U, 0x3000U); u32(b, kOptional + 60U, 0x200U);
    u32(b, kOptional + 108U, 16U);\n    u32(b, kOptional + 112U, 0x2000U);\n    u32(b, kOptional + 116U, 0x100U);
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
    b[0x200U] = 0xC3U;
    return b;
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
    ok &= expect(handle == kBase && manager.loadedModuleCount() == 1U,
                 "returns the mapped 64-bit image base and tracks the module");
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
                     snapshot[0U].entryPoint == 0U,
                 "reports the loaded DLL metadata");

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

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
