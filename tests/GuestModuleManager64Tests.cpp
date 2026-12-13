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
    std::vector<std::uint8_t> b(0x400U, 0U);
    b[0] = 'M'; b[1] = 'Z'; u32(b, 0x3CU, static_cast<std::uint32_t>(kPe));
    b[kPe] = 'P'; b[kPe + 1U] = 'E';
    u16(b, kPe + 4U, 0x8664U); u16(b, kPe + 6U, 1U);
    u16(b, kPe + 20U, 0xF0U); u16(b, kPe + 22U, 0x2022U);
    u16(b, kOptional, 0x20BU); u32(b, kOptional + 16U, 0U);
    u64(b, kOptional + 24U, kBase);
    u32(b, kOptional + 32U, 0x1000U); u32(b, kOptional + 36U, 0x200U);
    u32(b, kOptional + 56U, 0x2000U); u32(b, kOptional + 60U, 0x200U);
    u32(b, kOptional + 108U, 16U);
    const std::string name = ".text";
    for (std::size_t i = 0; i < name.size(); ++i) b[kSection + i] = static_cast<std::uint8_t>(name[i]);
    u32(b, kSection + 8U, 0x200U); u32(b, kSection + 12U, 0x1000U);
    u32(b, kSection + 16U, 0x200U); u32(b, kSection + 20U, 0x200U);
    u32(b, kSection + 36U, 0x60000020U);
    b[0x200U] = 0xC3U;
    return b;
}
bool expect(bool ok, const char* message) {
    if (!ok) std::cerr << "FAILED: " << message << '\\n';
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
