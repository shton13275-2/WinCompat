#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/cpu/X86Interpreter.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <unordered_map>

namespace wincompat::runtime {

inline constexpr std::uint32_t kGuestEnvironmentPageSize32 = 0x1000U;

inline constexpr std::uint32_t kGuestPeb32BeingDebuggedOffset = 0x02U;
inline constexpr std::uint32_t kGuestPeb32ImageBaseOffset = 0x08U;
inline constexpr std::uint32_t kGuestPeb32LoaderDataOffset = 0x0CU;
inline constexpr std::uint32_t kGuestPeb32ProcessParametersOffset = 0x10U;
inline constexpr std::uint32_t kGuestPeb32ProcessHeapOffset = 0x18U;


inline constexpr std::uint32_t kGuestPebLdrData32Length = 0x30U;
inline constexpr std::uint32_t kGuestLdrData32InLoadOrderOffset = 0x0CU;
inline constexpr std::uint32_t kGuestLdrData32InMemoryOrderOffset = 0x14U;
inline constexpr std::uint32_t kGuestLdrData32InInitializationOrderOffset = 0x1CU;
inline constexpr std::uint32_t kGuestLdrDataTableEntry32Size = 0x3CU;
inline constexpr std::uint32_t kGuestLdrEntry32InLoadOrderLinksOffset = 0x00U;
inline constexpr std::uint32_t kGuestLdrEntry32InMemoryOrderLinksOffset = 0x08U;
inline constexpr std::uint32_t kGuestLdrEntry32InInitializationOrderLinksOffset = 0x10U;
inline constexpr std::uint32_t kGuestLdrEntry32DllBaseOffset = 0x18U;
inline constexpr std::uint32_t kGuestLdrEntry32EntryPointOffset = 0x1CU;
inline constexpr std::uint32_t kGuestLdrEntry32SizeOfImageOffset = 0x20U;
inline constexpr std::uint32_t kGuestLdrEntry32FullDllNameOffset = 0x24U;
inline constexpr std::uint32_t kGuestLdrEntry32BaseDllNameOffset = 0x2CU;
inline constexpr std::uint32_t kGuestLdrEntry32LoadCountOffset = 0x38U;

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
inline constexpr std::uint32_t kGuestTeb32TlsSlotsOffset = 0xE10U;

struct GuestLoaderModule32 {
    std::string baseName;
    std::string fullName;
    std::uint32_t imageBase{0U};
    std::uint32_t entryPoint{0U};
    std::uint32_t imageSize{0U};
    bool mainExecutable{false};
};

struct GuestProcessEnvironmentOptions32 {
    std::uint32_t loaderDataAddress{0x7FFDF000U};
    std::uint32_t pebAddress{0x7FFDE000U};
    std::uint32_t primaryTebAddress{0x7FFDD000U};
    std::uint32_t processParametersAddress{0x7FFDC000U};
    std::uint32_t processHeapAddress{0x7FFDB000U};
    std::uint32_t environmentAddress{0x7FFD8000U};
    std::uint32_t environmentBlockAddress{0x7FFD8000U};
    std::uint32_t commandLineAnsiAddress{0x7FFD9000U};
};

// Minimal x86 process environment: a PEB, primary-thread TEB, normalized
// RTL_USER_PROCESS_PARAMETERS prefix, and guest-visible module loader lists.
// The lists are refreshed after successful dynamic DLL load/unload. PEB.ProcessHeap
// points to the runtime's opaque guest heap anchor, not a full RTL_HEAP layout.
// TLS expansion slots remain out of scope.
// The CPU runtime supplies this environment's TEB address as the x86 FS base.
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
        std::uint32_t& error,
        std::uint32_t processHeapAddress = 0U);

    [[nodiscard]] bool initialize(
        std::uint32_t imageBase,
        std::uint32_t processId,
        std::uint32_t primaryThreadId,
        const cpu::Stack32& primaryStack,
        std::string_view imagePath,
        std::string_view commandLine,
        std::string_view currentDirectory,
        std::uint32_t& error,
        std::uint32_t processHeapAddress = 0U);

    // Builds PEB_LDR_DATA and three circular module lists from the initial
    // executable/DLL snapshot. The main executable is excluded from init order.
    [[nodiscard]] bool initializeLoaderData(
        std::span<const GuestLoaderModule32> modules,
        std::uint32_t& error);

    // Rebuilds the mapped loader lists after LoadLibrary/FreeLibrary changes
    // the process module set. Existing capacity is reused; growth relocates
    // the non-executable loader-data block and updates PEB.Ldr atomically.
    [[nodiscard]] bool refreshLoaderData(
        std::span<const GuestLoaderModule32> modules,
        std::uint32_t& error);

    [[nodiscard]] bool createThreadTeb(
        std::uint32_t threadId,
        std::uint32_t stackBase,
        std::uint32_t stackTop,
        std::uint32_t& tebAddress,
        std::uint32_t& error);
    void releaseThreadTeb(std::uint32_t threadId) noexcept;
    [[nodiscard]] std::uint32_t threadTebAddress(
        std::uint32_t threadId) const noexcept;
    [[nodiscard]] bool setThreadLastError(
        std::uint32_t threadId,
        std::uint32_t value) noexcept;

    [[nodiscard]] bool initialized() const noexcept;
    [[nodiscard]] const std::string& currentDirectory() const noexcept;
    [[nodiscard]] bool setCurrentDirectory(
        std::string_view path, std::uint32_t& error);
    [[nodiscard]] bool getEnvironmentVariable(
        std::string_view name, std::string& value) const;
    [[nodiscard]] bool setEnvironmentVariable(
        std::string_view name, std::string_view value, bool remove,
        std::uint32_t& error);
    [[nodiscard]] bool loaderDataInitialized() const noexcept;
    [[nodiscard]] std::uint32_t loaderDataAddress() const noexcept;
    [[nodiscard]] std::uint32_t loaderDataSize() const noexcept;
    [[nodiscard]] std::uint32_t pebAddress() const noexcept;
    [[nodiscard]] std::uint32_t primaryTebAddress() const noexcept;
    [[nodiscard]] std::uint32_t processParametersAddress() const noexcept;
    [[nodiscard]] std::uint32_t commandLineAnsiAddress() const noexcept;
    [[nodiscard]] std::uint32_t environmentBlockAddress() const noexcept;
    [[nodiscard]] std::uint32_t environmentAddress() const noexcept;
    [[nodiscard]] bool getEnvironmentVariable(
        std::string_view name, std::string& value) const;
    [[nodiscard]] bool setEnvironmentVariable(
        std::string_view name, std::optional<std::string_view> value,
        std::uint32_t& error);
    [[nodiscard]] const std::string& error() const noexcept;

private:
    void releaseMappings() noexcept;

    cpu::Memory32* memory_{nullptr};
    GuestProcessEnvironmentOptions32 options_;
    std::string error_;
    std::uint32_t imageBase_{0U};
    std::uint32_t processId_{0U};
    std::uint32_t primaryThreadId_{0U};
    std::uint32_t processHeapAddress_{0U};
    std::uint32_t nextThreadTebAddress_{0x7FFDA000U};
    std::unordered_map<std::uint32_t, std::uint32_t> threadTebs_;
    std::string imagePath_;
    std::string commandLine_;
    std::string currentDirectory_;
    std::unordered_map<std::string, std::pair<std::string, std::string>> environmentVariables_;
    std::uint32_t currentDirectoryBufferAddress_{0U};
    std::uint16_t currentDirectoryBufferCapacity_{0U};
    std::uint32_t processParametersUsedBytes_{0U};
    std::vector<std::pair<std::string, std::string>> environmentVariables_;
    bool environmentMapped_{false};
    bool pebMapped_{false};
    bool tebMapped_{false};
    bool processParametersMapped_{false};
    bool commandLineAnsiMapped_{false};
    bool environmentBlockMapped_{false};
    bool loaderDataMapped_{false};
    bool loaderDataInitialized_{false};
    std::uint32_t loaderDataSize_{0U};
    std::uint32_t loaderDataAddress_{0U};
    bool initialized_{false};
};

} // namespace wincompat::runtime
