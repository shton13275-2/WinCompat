#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/cpu/X86Interpreter.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace wincompat::runtime {

inline constexpr std::uint32_t kGuestEnvironmentPageSize32 = 0x1000U;

inline constexpr std::uint32_t kGuestPeb32BeingDebuggedOffset = 0x02U;
inline constexpr std::uint32_t kGuestPeb32ImageBaseOffset = 0x08U;
inline constexpr std::uint32_t kGuestPeb32LoaderDataOffset = 0x0CU;
inline constexpr std::uint32_t kGuestPeb32ProcessParametersOffset = 0x10U;
inline constexpr std::uint32_t kGuestPeb32ProcessHeapOffset = 0x18U;

inline constexpr std::uint32_t kGuestProcessParameters32MaximumLengthOffset = 0x00U;
inline constexpr std::uint32_t kGuestProcessParameters32LengthOffset = 0x04U;
inline constexpr std::uint32_t kGuestProcessParameters32FlagsOffset = 0x08U;
inline constexpr std::uint32_t kGuestProcessParameters32CurrentDirectoryOffset = 0x24U;
inline constexpr std::uint32_t kGuestProcessParameters32CurrentDirectoryHandleOffset = 0x2CU;
inline constexpr std::uint32_t kGuestProcessParameters32DllPathOffset = 0x30U;
inline constexpr std::uint32_t kGuestProcessParameters32ImagePathOffset = 0x38U;
inline constexpr std::uint32_t kGuestProcessParameters32CommandLineOffset = 0x40U;
inline constexpr std::uint32_t kGuestProcessParameters32EnvironmentOffset = 0x48U;
inline constexpr std::uint32_t kGuestProcessParameters32FixedSize = 0x4CU;
inline constexpr std::uint32_t kGuestUnicodeString32BufferOffset = 0x04U;
inline constexpr std::uint32_t kGuestUnicodeString32Size = 0x08U;
inline constexpr std::uint32_t kGuestProcessParameters32Normalized = 0x01U;

inline constexpr std::uint32_t kGuestTeb32ExceptionListOffset = 0x00U;
inline constexpr std::uint32_t kGuestTeb32StackBaseOffset = 0x04U;
inline constexpr std::uint32_t kGuestTeb32StackLimitOffset = 0x08U;
inline constexpr std::uint32_t kGuestTeb32SelfOffset = 0x18U;
inline constexpr std::uint32_t kGuestTeb32ClientIdProcessOffset = 0x20U;
inline constexpr std::uint32_t kGuestTeb32ClientIdThreadOffset = 0x24U;
inline constexpr std::uint32_t kGuestTeb32ProcessEnvironmentBlockOffset = 0x30U;
inline constexpr std::uint32_t kGuestTeb32LastErrorValueOffset = 0x34U;

struct GuestProcessEnvironmentOptions32 {
    std::uint32_t pebAddress{0x7FFDE000U};
    std::uint32_t primaryTebAddress{0x7FFDD000U};
    std::uint32_t processParametersAddress{0x7FFDC000U};
};

// Minimal x86 process environment: a PEB, primary-thread TEB, and normalized
// RTL_USER_PROCESS_PARAMETERS prefix with inline UTF-16 image/command/current
// directory strings. Loader lists, heap, custom environment variables, TLS,
// child-thread TEBs and per-thread last-error synchronization remain out of scope.
class GuestProcessEnvironment32 {
public:
    explicit GuestProcessEnvironment32(
        cpu::Memory32& memory,
        const GuestProcessEnvironmentOptions32& options = {}) noexcept;

    ~GuestProcessEnvironment32();

    GuestProcessEnvironment32(const GuestProcessEnvironment32&) = delete;
    GuestProcessEnvironment32& operator=(const GuestProcessEnvironment32&) = delete;
    GuestProcessEnvironment32(GuestProcessEnvironment32&&) = delete;
    GuestProcessEnvironment32& operator=(GuestProcessEnvironment32&&) = delete;

    [[nodiscard]] bool initialize(
        std::uint32_t imageBase,
        std::uint32_t processId,
        std::uint32_t primaryThreadId,
        const cpu::Stack32& primaryStack,
        std::uint32_t& error);

    [[nodiscard]] bool initialize(
        std::uint32_t imageBase,
        std::uint32_t processId,
        std::uint32_t primaryThreadId,
        const cpu::Stack32& primaryStack,
        std::string_view imagePath,
        std::string_view commandLine,
        std::string_view currentDirectory,
        std::uint32_t& error);

    [[nodiscard]] bool initialized() const noexcept;
    [[nodiscard]] std::uint32_t pebAddress() const noexcept;
    [[nodiscard]] std::uint32_t primaryTebAddress() const noexcept;
    [[nodiscard]] std::uint32_t processParametersAddress() const noexcept;
    [[nodiscard]] const std::string& error() const noexcept;

private:
    void releaseMappings() noexcept;

    cpu::Memory32* memory_{nullptr};
    GuestProcessEnvironmentOptions32 options_;
    std::string error_;
    std::uint32_t imageBase_{0U};
    std::uint32_t processId_{0U};
    std::uint32_t primaryThreadId_{0U};
    std::string imagePath_;
    std::string commandLine_;
    std::string currentDirectory_;
    bool pebMapped_{false};
    bool tebMapped_{false};
    bool processParametersMapped_{false};
    bool initialized_{false};
};

} // namespace wincompat::runtime
