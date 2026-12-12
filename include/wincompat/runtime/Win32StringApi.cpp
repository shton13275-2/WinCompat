#include "wincompat/runtime/Win32StringApi.hpp"

#include "wincompat/runtime/InternalEncoding.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <vector>

namespace wincompat::runtime {
namespace {

using cpu::CpuState32;
using cpu::Memory32;
using cpu::Register32;
using cpu::Stack32;
using encoding::CodePage;

constexpr std::uint32_t kThunkStride = 16U;
constexpr std::uint32_t kThunkBytes =
    static_cast<std::uint32_t>(kStringWin32ApiCount) * kThunkStride;

// Upper bounds that keep a malformed cbMultiByte/cchWideChar from turning into
// a multi-gigabyte guest read. Real conversions of this size do not occur while
// loading an application image.
constexpr std::uint32_t kMaximumInputUnits = 0x10000U;
constexpr std::uint32_t kMaximumStringUnits = 0x100000U;

// cbMultiByte / cchWideChar sentinel meaning "read until the terminator".
constexpr std::uint32_t kNullTerminated = 0xFFFFFFFFU;

void setEax(CpuState32& state, std::uint32_t value) noexcept {
    state.registers[static_cast<std::size_t>(Register32::eax)] = value;
}

bool readArgument(const Memory32& memory,
                  const Stack32& stack,
                  std::size_t index,
                  std::uint32_t& value) noexcept {
    const auto address = static_cast<std::uint64_t>(stack.stackPointer()) +
                         4ULL + (static_cast<std::uint64_t>(index) * 4ULL);
    return address <= std::numeric_limits<std::uint32_t>::max() &&
           memory.read32(static_cast<std::uint32_t>(address), value);
}

// Reads up to limit narrow bytes from guest memory. With stopAtNull the read
// ends at the first zero byte, which is excluded from the output; a missing
// terminator within limit is reported as failure.
bool readGuestBytes(const Memory32& memory,
                    std::uint32_t address,
                    std::uint32_t limit,
                    bool stopAtNull,
                    std::vector<std::uint8_t>& out) {
    out.clear();
    if (address == 0U) return false;
    out.reserve(std::min<std::size_t>(limit, 4096U));
    for (std::uint32_t index = 0U; index < limit; ++index) {
        const auto current = static_cast<std::uint64_t>(address) + index;
        if (current > std::numeric_limits<std::uint32_t>::max()) return false;
        std::uint8_t byte = 0U;
        if (!memory.read8(static_cast<std::uint32_t>(current), byte)) return false;
        if (byte == 0U && stopAtNull) return true;
        out.push_back(byte);
    }
    return !stopAtNull;
}

bool readGuestWideUnits(const Memory32& memory,
                        std::uint32_t address,
                        std::uint32_t limit,
                        bool stopAtNull,
                        std::vector<std::uint16_t>& out) {
    out.clear();
    if (address == 0U) return false;
    out.reserve(std::min<std::size_t>(limit, 4096U));
    for (std::uint32_t index = 0U; index < limit; ++index) {
        const auto current = static_cast<std::uint64_t>(address) +
                             static_cast<std::uint64_t>(index) * 2ULL;
        if (current + 1ULL > std::numeric_limits<std::uint32_t>::max()) return false;
        std::uint8_t low = 0U;
        std::uint8_t high = 0U;
        if (!memory.read8(static_cast<std::uint32_t>(current), low) ||
            !memory.read8(static_cast<std::uint32_t>(current + 1ULL), high)) {
            return false;
        }
        const auto unit = static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(low) |
            static_cast<std::uint16_t>(static_cast<std::uint16_t>(high) << 8U));
        if (unit == 0U && stopAtNull) return true;
        out.push_back(unit);
    }
    return !stopAtNull;
}

bool writeGuestWideUnits(Memory32& memory,
                         std::uint32_t address,
                         const std::vector<std::uint16_t>& units) {
    std::vector<std::uint8_t> bytes;
    bytes.reserve(units.size() * 2U);
    for (const std::uint16_t unit : units) {
        bytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
        bytes.push_back(static_cast<std::uint8_t>((unit >> 8U) & 0xFFU));
    }
    return memory.writeBytes(address, bytes);
}

struct Definition {
    const char* name;
    std::uint32_t cleanup;
    GuestApiHandler handler;
};

} // namespace

Win32ApiInstallResult registerStringWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    Memory32& memory,
    Win32ApiEnvironment& env,
    std::uint32_t base) {
    Win32ApiInstallResult out{};
    out.thunkBase = base;

    if (base % kThunkStride != 0U) {
        out.error = "String API thunk base must be 16-byte aligned";
        return out;
    }
    const auto end = static_cast<std::uint64_t>(base) + kThunkBytes;
    if (end > static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
        out.error = "String API thunk range exceeds guest address space";
        return out;
    }

    // int MultiByteToWideChar(UINT, DWORD, LPCCH, int, LPWSTR, int)
    const auto multiByteToWideChar =
        [&env](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t codePage = 0U;
        std::uint32_t flags = 0U;
        std::uint32_t source = 0U;
        std::uint32_t sourceBytes = 0U;
        std::uint32_t destination = 0U;
        std::uint32_t destinationChars = 0U;
        if (!readArgument(m, st, 0U, codePage) ||
            !readArgument(m, st, 1U, flags) ||
            !readArgument(m, st, 2U, source) ||
            !readArgument(m, st, 3U, sourceBytes) ||
            !readArgument(m, st, 4U, destination) ||
            !readArgument(m, st, 5U, destinationChars)) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }

        const std::optional<CodePage> page = encoding::classifyCodePage(codePage);
        if (!page.has_value()) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if ((flags & ~kMbErrInvalidChars) != 0U) {
            env.setLastError(kStringErrorInvalidFlags);
            setEax(s, 0U);
            return true;
        }
        if (source == 0U || sourceBytes == 0U) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }

        const bool terminated = sourceBytes == kNullTerminated;
        if (!terminated && sourceBytes > kMaximumInputUnits) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        const std::uint32_t limit = terminated ? kMaximumInputUnits : sourceBytes;

        std::vector<std::uint8_t> narrow;
        if (!readGuestBytes(m, source, limit, terminated, narrow)) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }

        std::vector<std::uint16_t> wide;
        if (!encoding::decodeNarrow(narrow, *page, wide)) {
            env.setLastError(kStringErrorNoUnicodeTranslation);
            setEax(s, 0U);
            return true;
        }
        if (terminated) wide.push_back(0U);

        // Windows uses a null output pointer with a zero capacity as the
        // required-size query. A mismatched pointer/capacity pair is invalid.
        if (destination == 0U && destinationChars == 0U) {
            setEax(s, static_cast<std::uint32_t>(wide.size()));
            return true;
        }
        if (destination == 0U || destinationChars == 0U) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (wide.size() > static_cast<std::size_t>(destinationChars)) {
            env.setLastError(kStringErrorInsufficientBuffer);
            setEax(s, 0U);
            return true;
        }
        if (!writeGuestWideUnits(m, destination, wide)) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, static_cast<std::uint32_t>(wide.size()));
        return true;
    };

    // int WideCharToMultiByte(UINT, DWORD, LPCWCH, int, LPSTR, int, LPCCH, LPBOOL)
    const auto wideCharToMultiByte =
        [&env](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t codePage = 0U;
        std::uint32_t flags = 0U;
        std::uint32_t source = 0U;
        std::uint32_t sourceChars = 0U;
        std::uint32_t destination = 0U;
        std::uint32_t destinationBytes = 0U;
        std::uint32_t usedDefaultOut = 0U;
        if (!readArgument(m, st, 0U, codePage) ||
            !readArgument(m, st, 1U, flags) ||
            !readArgument(m, st, 2U, source) ||
            !readArgument(m, st, 3U, sourceChars) ||
            !readArgument(m, st, 4U, destination) ||
            !readArgument(m, st, 5U, destinationBytes) ||
            !readArgument(m, st, 7U, usedDefaultOut)) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }

        const std::optional<CodePage> page = encoding::classifyCodePage(codePage);
        if (!page.has_value()) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if ((flags & ~kWcErrInvalidChars) != 0U) {
            env.setLastError(kStringErrorInvalidFlags);
            setEax(s, 0U);
            return true;
        }
        if (source == 0U || sourceChars == 0U) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }

        const bool terminated = sourceChars == kNullTerminated;
        if (!terminated && sourceChars > kMaximumInputUnits) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        const std::uint32_t limit = terminated ? kMaximumInputUnits : sourceChars;

        std::vector<std::uint16_t> wide;
        if (!readGuestWideUnits(m, source, limit, terminated, wide)) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }

        std::vector<std::uint8_t> narrow;
        bool usedDefault = false;
        if (!encoding::encodeNarrow(wide, *page, narrow, usedDefault)) {
            env.setLastError(kStringErrorNoUnicodeTranslation);
            setEax(s, 0U);
            return true;
        }
        if (terminated) narrow.push_back(0U);

        // lpUsedDefaultChar is written even on the size-query path, as on Windows.
        if (usedDefaultOut != 0U) {
            const std::vector<std::uint8_t> marker{
                static_cast<std::uint8_t>(usedDefault ? 1U : 0U), 0U, 0U, 0U};
            if (!m.writeBytes(usedDefaultOut, marker)) {
                env.setLastError(kStringErrorInvalidParameter);
                setEax(s, 0U);
                return true;
            }
        }

        if (destination == 0U && destinationBytes == 0U) {
            setEax(s, static_cast<std::uint32_t>(narrow.size()));
            return true;
        }
        if (destination == 0U || destinationBytes == 0U) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (narrow.size() > static_cast<std::size_t>(destinationBytes)) {
            env.setLastError(kStringErrorInsufficientBuffer);
            setEax(s, 0U);
            return true;
        }
        if (!m.writeBytes(destination, narrow)) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, static_cast<std::uint32_t>(narrow.size()));
        return true;
    };

    // int lstrlenA(LPCSTR)
    const auto lengthAnsi =
        [&env](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t address = 0U;
        if (!readArgument(m, st, 0U, address)) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        std::vector<std::uint8_t> bytes;
        if (address == 0U ||
            !readGuestBytes(m, address, kMaximumStringUnits, true, bytes)) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, static_cast<std::uint32_t>(bytes.size()));
        return true;
    };

    // int lstrlenW(LPCWSTR)
    const auto lengthWide =
        [&env](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t address = 0U;
        if (!readArgument(m, st, 0U, address)) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        std::vector<std::uint16_t> units;
        if (address == 0U ||
            !readGuestWideUnits(m, address, kMaximumStringUnits, true, units)) {
            env.setLastError(kStringErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, static_cast<std::uint32_t>(units.size()));
        return true;
    };

    const std::array<Definition, kStringWin32ApiCount> defs{{
        {"MultiByteToWideChar", 24U, multiByteToWideChar},
        {"WideCharToMultiByte", 32U, wideCharToMultiByte},
        {"lstrlenA", 4U, lengthAnsi},
        {"lstrlenW", 4U, lengthWide}
    }};

    for (std::size_t index = 0U; index < defs.size(); ++index) {
        const auto address = base + static_cast<std::uint32_t>(index) * kThunkStride;
        if (dispatcher.hasHandler(address)) {
            out.error = "A string API thunk address is already registered";
            return out;
        }
        pe::ImportedSymbol symbol{};
        symbol.name = defs[index].name;
        if (registry.resolve("kernel32.dll", symbol).status == ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status == ApiLookupStatus::found) {
            out.error = "A string API name is already registered";
            return out;
        }
    }

    if (!memory.map(base, kThunkBytes, cpu::MemoryPermissions{true, true, false})) {
        out.error = "Could not map string API thunks";
        return out;
    }

    std::vector<std::uint8_t> code(kThunkBytes, 0x90U);
    for (std::size_t index = 0U; index < defs.size(); ++index) {
        code[index * kThunkStride] = 0x0FU;
        code[index * kThunkStride + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(base, code) ||
        !memory.protect(base, kThunkBytes, cpu::MemoryPermissions{true, false, true})) {
        static_cast<void>(memory.unmap(base, kThunkBytes));
        out.error = "Could not initialize string API thunks";
        return out;
    }

    for (std::size_t index = 0U; index < defs.size(); ++index) {
        const auto address = base + static_cast<std::uint32_t>(index) * kThunkStride;
        if (!dispatcher.registerHandler(address, defs[index].cleanup, defs[index].handler) ||
            !registry.registerFunction("kernel32.dll", defs[index].name, address) ||
            !registry.registerFunction("kernelbase.dll", defs[index].name, address)) {
            out.error = "Could not register string API handler";
            return out;
        }
    }

    out.success = true;
    out.apiCount = defs.size();
    return out;
}

} // namespace wincompat::runtime
