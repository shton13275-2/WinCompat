#pragma once

#include <cstddef>
#include <cstdint>

namespace wincompat::runtime {

// Windows x64 user-mode process environment layout constants. These are
// guest ABI offsets, not host structure offsets. Keep all guest pointers
// 64-bit even when the host is an iPhone/ARM64 process.

inline constexpr std::uint64_t kGuestPeb64BeingDebuggedOffset = 0x02U;
inline constexpr std::uint64_t kGuestPeb64ImageBaseAddressOffset = 0x10U;
inline constexpr std::uint64_t kGuestPeb64LdrOffset = 0x18U;
inline constexpr std::uint64_t kGuestPeb64ProcessParametersOffset = 0x20U;
inline constexpr std::uint64_t kGuestPeb64ProcessHeapOffset = 0x30U;

inline constexpr std::uint64_t kGuestTeb64StackBaseOffset = 0x08U;
inline constexpr std::uint64_t kGuestTeb64StackLimitOffset = 0x10U;
inline constexpr std::uint64_t kGuestTeb64SelfOffset = 0x30U;
inline constexpr std::uint64_t kGuestTeb64ClientIdProcessOffset = 0x40U;
inline constexpr std::uint64_t kGuestTeb64ClientIdThreadOffset = 0x48U;
inline constexpr std::uint64_t kGuestTeb64ProcessEnvironmentBlockOffset = 0x60U;
inline constexpr std::uint64_t kGuestTeb64LastErrorValueOffset = 0x68U;
inline constexpr std::uint64_t kGuestTeb64TlsSlotsOffset = 0x1480U;

inline constexpr std::uint64_t kGuestUnicodeString64LengthOffset = 0x00U;
inline constexpr std::uint64_t kGuestUnicodeString64MaximumLengthOffset = 0x02U;
inline constexpr std::uint64_t kGuestUnicodeString64BufferOffset = 0x08U;
inline constexpr std::uint64_t kGuestUnicodeString64Size = 0x10U;

inline constexpr std::uint64_t kGuestPebLdrData64LengthOffset = 0x00U;
inline constexpr std::uint64_t kGuestPebLdrData64InitializedOffset = 0x04U;
inline constexpr std::uint64_t kGuestPebLdrData64InLoadOrderOffset = 0x10U;
inline constexpr std::uint64_t kGuestPebLdrData64InMemoryOrderOffset = 0x20U;
inline constexpr std::uint64_t kGuestPebLdrData64InInitializationOrderOffset = 0x30U;
inline constexpr std::uint64_t kGuestPebLdrData64MinimumSize = 0x58U;

inline constexpr std::uint64_t kGuestLdrEntry64InLoadOrderLinksOffset = 0x00U;
inline constexpr std::uint64_t kGuestLdrEntry64InMemoryOrderLinksOffset = 0x10U;
inline constexpr std::uint64_t kGuestLdrEntry64InInitializationOrderLinksOffset = 0x20U;
inline constexpr std::uint64_t kGuestLdrEntry64DllBaseOffset = 0x30U;
inline constexpr std::uint64_t kGuestLdrEntry64EntryPointOffset = 0x38U;
inline constexpr std::uint64_t kGuestLdrEntry64SizeOfImageOffset = 0x40U;
inline constexpr std::uint64_t kGuestLdrEntry64FullDllNameOffset = 0x48U;
inline constexpr std::uint64_t kGuestLdrEntry64BaseDllNameOffset = 0x58U;
inline constexpr std::uint64_t kGuestLdrEntry64MinimumSize = 0x68U;

inline constexpr std::uint64_t kGuestProcessParameters64MaximumLengthOffset = 0x00U;
inline constexpr std::uint64_t kGuestProcessParameters64LengthOffset = 0x04U;
inline constexpr std::uint64_t kGuestProcessParameters64FlagsOffset = 0x08U;
inline constexpr std::uint64_t kGuestProcessParameters64CurrentDirectoryOffset = 0x38U;
inline constexpr std::uint64_t kGuestProcessParameters64DllPathOffset = 0x50U;
inline constexpr std::uint64_t kGuestProcessParameters64ImagePathOffset = 0x60U;
inline constexpr std::uint64_t kGuestProcessParameters64CommandLineOffset = 0x70U;
inline constexpr std::uint64_t kGuestProcessParameters64EnvironmentOffset = 0x80U;
inline constexpr std::uint64_t kGuestProcessParameters64MinimumSize = 0x100U;

inline constexpr std::uint64_t kGuestEnvironmentPageSize64 = 0x1000U;

static_assert(kGuestPeb64ProcessParametersOffset == 0x20U);
static_assert(kGuestTeb64ProcessEnvironmentBlockOffset == 0x60U);
static_assert(kGuestUnicodeString64Size == 16U);
static_assert(kGuestPebLdrData64MinimumSize == 0x58U);
static_assert(kGuestProcessParameters64CommandLineOffset +
              kGuestUnicodeString64Size <=
              kGuestProcessParameters64MinimumSize);

} // namespace wincompat::runtime
