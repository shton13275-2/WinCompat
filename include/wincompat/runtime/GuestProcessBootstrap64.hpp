#pragma once

#include "wincompat/cpu/X64Interpreter.hpp"
#include "wincompat/pe/PELoader64.hpp"
#include "wincompat/runtime/GuestApiDispatcher64.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace wincompat::runtime {

class GuestModuleManager64;
class GuestPebLoaderLists64;

struct GuestProcessBootstrapOptions64 {
    std::uint64_t stackBase{0x0000000070000000ULL};
    std::uint64_t stackSize{0x00100000ULL};
    std::uint64_t exitAddress{0x0000000071000000ULL};
    std::uint64_t pebBase{0x0000000072000000ULL};
    std::uint64_t tebBase{0x0000000072001000ULL};
    std::uint64_t processParametersBase{0x0000000072002000ULL};
    // Follows the 0x31000-byte process-parameters block and a guard page.
    std::uint64_t loaderDataBase{0x0000000072034000ULL};
    std::uint32_t processId{1U};
    std::uint32_t threadId{1U};
};

struct GuestProcessBootstrapResult64 {
    bool valid{false};
    pe::LoadedImage64 image;
    cpu::CpuState64 initialState;
    std::vector<GuestCodeRegion64> codeRegions;
    std::uint32_t headerSize{0U};
    std::uint64_t stackBase{0U};
    std::uint64_t stackSize{0U};
    std::uint64_t exitAddress{0U};
    std::uint64_t pebBase{0U};
    std::uint64_t tebBase{0U};
    std::uint64_t processParametersBase{0U};
    std::uint64_t loaderDataBase{0U};
    std::shared_ptr<GuestPebLoaderLists64> pebLoaderLists;
    std::string error;
};

 // Releases only the EXE image, stack, PEB, and primary TEB owned by a
 // successful bootstrap result. DLLs loaded through GuestModuleManager64
 // must be detached and unloaded separately. Successful unmaps are removed
 // from the result so a later call can retry remaining resources.
[[nodiscard]] bool releaseGuestProcessBootstrap64(
    cpu::Memory64& memory, GuestProcessBootstrapResult64& bootstrap);

// Maps a PE32+ EXE, builds its executable-region list, and prepares an
// aligned Windows x64 entry stack. The basic overload rejects images with
// imports; the module-manager overload resolves DLL dependencies and binds
// the EXE's IAT before returning.
[[nodiscard]] GuestProcessBootstrapResult64 bootstrapPE32PlusProcess(
    std::span<const std::uint8_t> file,
    cpu::Memory64& memory,
    const GuestProcessBootstrapOptions64& options = {});

// Variant that resolves the EXE's imports through a persistent module manager.
// The caller must keep the manager, its VFS, and its registry alive while the
// returned process image can execute.
[[nodiscard]] GuestProcessBootstrapResult64 bootstrapPE32PlusProcess(
    std::span<const std::uint8_t> file,
    std::string_view imagePath,
    cpu::Memory64& memory,
    GuestModuleManager64& moduleManager,
    const GuestProcessBootstrapOptions64& options = {});

} // namespace wincompat::runtime
