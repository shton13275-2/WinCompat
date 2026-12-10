#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/cpu/X86Interpreter.hpp"
#include "wincompat/pe/PELoader.hpp"
#include "wincompat/runtime/ImportBinder.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace wincompat::runtime {

struct GuestProcessAddressSpaceOptions32 {
    std::size_t memoryCapacityBytes{16U * 1024U * 1024U};
    std::uint32_t primaryStackBase{0x7FF00000U};
    std::uint32_t primaryStackSize{64U * 1024U};
    pe::PE32LoadOptions imageOptions{};
};

// Owns one process's guest memory, mapped main image, and primary stack.
// Each instance has a separate Memory32 object, so equal guest virtual
// addresses in different processes never refer to the same host storage.
class GuestProcessAddressSpace32 {
public:
    explicit GuestProcessAddressSpace32(
        const GuestProcessAddressSpaceOptions32& options = {});

    GuestProcessAddressSpace32(const GuestProcessAddressSpace32&) = delete;
    GuestProcessAddressSpace32& operator=(
        const GuestProcessAddressSpace32&) = delete;
    GuestProcessAddressSpace32(GuestProcessAddressSpace32&&) = delete;
    GuestProcessAddressSpace32& operator=(
        GuestProcessAddressSpace32&&) = delete;

    // Loads one PE32 executable and reserves the primary guest stack.
    // An address-space instance is intentionally one-shot: a failed or
    // successful load cannot be followed by another load attempt.
    [[nodiscard]] bool loadExecutable(
        std::span<const std::uint8_t> executableBytes);

    // Resolves the main executable IAT against exports already registered for\n    // this process. A failed bind leaves the IAT unchanged and may be retried.\n    [[nodiscard]] ImportBindResult bindImports(const ApiRegistry& registry);\n\n    [[nodiscard]] bool ready() const noexcept;\n    [[nodiscard]] bool executionReady() const noexcept;\n    [[nodiscard]] bool importsBound() const noexcept;\n    [[nodiscard]] std::size_t boundImportCount() const noexcept;\n    [[nodiscard]] bool loadAttempted() const noexcept;
    [[nodiscard]] const std::string& error() const noexcept;

    [[nodiscard]] cpu::Memory32& memory() noexcept;
    [[nodiscard]] const cpu::Memory32& memory() const noexcept;

    [[nodiscard]] cpu::Stack32* primaryStack() noexcept;
    [[nodiscard]] const cpu::Stack32* primaryStack() const noexcept;

    [[nodiscard]] const pe::LoadedImage32& mainImage() const noexcept;
    [[nodiscard]] cpu::CpuState32 initialCpuState() const noexcept;

private:
    GuestProcessAddressSpaceOptions32 options_;
    cpu::Memory32 memory_;
    pe::LoadedImage32 mainImage_;
    std::vector<std::uint8_t> executableBytes_;
    std::unique_ptr<cpu::Stack32> primaryStack_;
    std::string error_;
    bool loadAttempted_{false};
    bool importsBound_{false};
    std::size_t boundImportCount_{0U};
};

} // namespace wincompat::runtime
