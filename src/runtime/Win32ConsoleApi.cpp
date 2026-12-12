#include "wincompat/runtime/Win32ConsoleApi.hpp"

#include "wincompat/runtime/InternalEncoding.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

namespace wincompat::runtime {
namespace {

using cpu::CpuState32;
using cpu::Memory32;
using cpu::Register32;
using cpu::Stack32;

constexpr std::uint32_t kThunkStride = 16U;
constexpr std::uint32_t kThunkBytes =
    static_cast<std::uint32_t>(kConsoleWin32ApiCount) * kThunkStride;

// A single WriteConsole call is never larger than this in practice; the bound
// keeps a bogus nNumberOfCharsToWrite from becoming a huge guest read.
constexpr std::uint32_t kMaximumWriteChars = 0x100000U;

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

bool isStandardStream(std::uint32_t handle) noexcept {
    return handle == kStdInputHandle || handle == kStdOutputHandle ||
           handle == kStdErrorHandle;
}

bool readNarrowGuest(const Memory32& memory,
                     std::uint32_t address,
                     std::uint32_t count,
                     std::vector<std::uint8_t>& out) {
    out.clear();
    if (address == 0U) return false;
    out.resize(count);
    for (std::uint32_t index = 0U; index < count; ++index) {
        const auto current = static_cast<std::uint64_t>(address) + index;
        if (current > std::numeric_limits<std::uint32_t>::max()) return false;
        if (!memory.read8(static_cast<std::uint32_t>(current), out[index])) return false;
    }
    return true;
}

bool readNarrowGuestAsUtf8(const Memory32& memory,
                           std::uint32_t address,
                           std::uint32_t count,
                           std::vector<std::uint8_t>& out) {
    std::vector<std::uint8_t> narrow;
    if (!readNarrowGuest(memory, address, count, narrow)) return false;

    std::vector<std::uint16_t> wide;
    if (!encoding::decodeNarrow(narrow.data(), narrow.size(),
                                encoding::CodePage::cp1252, wide)) {
        return false;
    }
    bool usedDefault = false;
    return encoding::encodeNarrow(wide, encoding::CodePage::utf8,
                                  out, usedDefault);
}

// Reads cchWideChar UTF-16 units and re-encodes them as UTF-8 so the console
// buffer holds one encoding regardless of which entry point the guest used.
bool readWideGuestAsUtf8(const Memory32& memory,
                         std::uint32_t address,
                         std::uint32_t count,
                         std::vector<std::uint8_t>& out) {
    out.clear();
    if (address == 0U) return false;

    std::vector<std::uint16_t> units;
    units.resize(count);
    for (std::uint32_t index = 0U; index < count; ++index) {
        const auto current = static_cast<std::uint64_t>(address) +
                             static_cast<std::uint64_t>(index) * 2ULL;
        if (current + 1ULL > std::numeric_limits<std::uint32_t>::max()) return false;
        std::uint8_t low = 0U;
        std::uint8_t high = 0U;
        if (!memory.read8(static_cast<std::uint32_t>(current), low) ||
            !memory.read8(static_cast<std::uint32_t>(current + 1ULL), high)) {
            return false;
        }
        units[index] = static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(low) |
            static_cast<std::uint16_t>(static_cast<std::uint16_t>(high) << 8U));
    }

    bool usedDefault = false;
    return encoding::encodeNarrow(units, encoding::CodePage::utf8, out, usedDefault);
}

bool writeCount(Memory32& memory, std::uint32_t address, std::uint32_t value) {
    return address == 0U || memory.write32(address, value);
}

struct Definition {
    const char* name;
    std::uint32_t cleanup;
    GuestApiHandler handler;
};

} // namespace

std::size_t GuestConsole::append(std::uint32_t handle,
                                 const std::vector<std::uint8_t>& bytes) {
    std::vector<std::uint8_t>* stream = nullptr;
    if (handle == handleFor(kStdOutputHandle)) {
        stream = &standardOutput;
    } else if (handle == handleFor(kStdErrorHandle)) {
        stream = &standardError;
    } else {
        return 0U;
    }
    if (bytes.empty()) return 0U;

    stream->insert(stream->end(), bytes.begin(), bytes.end());
    if (maximumBytes != 0U && stream->size() > maximumBytes) {
        const std::size_t excess = stream->size() - maximumBytes;
        stream->erase(stream->begin(),
                      stream->begin() + static_cast<std::ptrdiff_t>(excess));
    }
    return bytes.size();
}

void GuestConsole::clear() {
    standardOutput.clear();
    standardError.clear();
}

std::uint32_t GuestConsole::handleFor(std::uint32_t standardStream) const {
    if (standardStream == kStdOutputHandle) return redirectOutput;
    if (standardStream == kStdErrorHandle) return redirectError;
    return standardStream;
}

Win32ApiInstallResult registerConsoleWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    Memory32& memory,
    Win32ApiEnvironment& env,
    GuestConsole& console,
    std::uint32_t base) {
    Win32ApiInstallResult out{};
    out.thunkBase = base;

    if (base % kThunkStride != 0U) {
        out.error = "Console API thunk base must be 16-byte aligned";
        return out;
    }
    const auto end = static_cast<std::uint64_t>(base) + kThunkBytes;
    if (end > static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
        out.error = "Console API thunk range exceeds guest address space";
        return out;
    }

    // HANDLE GetStdHandle(DWORD nStdHandle)
    const auto getStdHandle =
        [&env, &console](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t which = 0U;
        if (!readArgument(m, st, 0U, which)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (!isStandardStream(which)) {
            env.setLastError(kConsoleErrorInvalidHandle);
            setEax(s, 0U);
            return true;
        }
        setEax(s, console.handleFor(which));
        return true;
    };

    // BOOL SetStdHandle(DWORD nStdHandle, HANDLE hHandle)
    const auto setStdHandle =
        [&env, &console](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t which = 0U;
        std::uint32_t handle = 0U;
        if (!readArgument(m, st, 0U, which) || !readArgument(m, st, 1U, handle)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (which == kStdOutputHandle) {
            console.redirectOutput = handle;
        } else if (which == kStdErrorHandle) {
            console.redirectError = handle;
        } else if (which != kStdInputHandle) {
            env.setLastError(kConsoleErrorInvalidHandle);
            setEax(s, 0U);
            return true;
        }
        setEax(s, 1U);
        return true;
    };

    // BOOL GetConsoleMode(HANDLE hConsoleHandle, LPDWORD lpMode)
    const auto getConsoleMode =
        [&env, &console](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t stream = 0U;
        std::uint32_t modeOut = 0U;
        if (!readArgument(m, st, 0U, stream) || !readArgument(m, st, 1U, modeOut)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (modeOut == 0U || !isStandardStream(stream)) {
            env.setLastError(modeOut == 0U ? kConsoleErrorInvalidParameter
                                           : kConsoleErrorInvalidHandle);
            setEax(s, 0U);
            return true;
        }
        const std::uint32_t mode = (stream == kStdInputHandle) ? console.inputMode
                                                              : console.outputMode;
        if (!m.write32(modeOut, mode)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, 1U);
        return true;
    };

    // BOOL SetConsoleMode(HANDLE hConsoleHandle, DWORD dwMode)
    const auto setConsoleMode =
        [&env, &console](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t stream = 0U;
        std::uint32_t mode = 0U;
        if (!readArgument(m, st, 0U, stream) || !readArgument(m, st, 1U, mode)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (!isStandardStream(stream) || (mode & ~kConsoleModeAll) != 0U) {
            env.setLastError(isStandardStream(stream) ? kConsoleErrorInvalidParameter
                                                      : kConsoleErrorInvalidHandle);
            setEax(s, 0U);
            return true;
        }
        if (stream == kStdInputHandle) {
            console.inputMode = mode;
        } else {
            console.outputMode = mode;
        }
        setEax(s, 1U);
        return true;
    };

    // BOOL AllocConsole()
    const auto allocConsole =
        [&console](CpuState32& s, Memory32&, const Stack32&) -> bool {
        console.allocated = true;
        setEax(s, 1U);
        return true;
    };

    // BOOL FreeConsole()
    const auto freeConsole =
        [&console](CpuState32& s, Memory32&, const Stack32&) -> bool {
        console.allocated = false;
        console.clear();
        setEax(s, 1U);
        return true;
    };

    // BOOL WriteConsoleA(HANDLE, LPCVOID, DWORD, LPDWORD, LPVOID)
    const auto writeConsoleAnsi =
        [&env, &console](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t handle = 0U;
        std::uint32_t buffer = 0U;
        std::uint32_t count = 0U;
        std::uint32_t writtenOut = 0U;
        if (!readArgument(m, st, 0U, handle) || !readArgument(m, st, 1U, buffer) ||
            !readArgument(m, st, 2U, count) || !readArgument(m, st, 3U, writtenOut)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (count > kMaximumWriteChars || (count != 0U && buffer == 0U)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }

        std::vector<std::uint8_t> bytes;
        if (count != 0U && !readNarrowGuestAsUtf8(m, buffer, count, bytes)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        const std::size_t stored = console.append(handle, bytes);
        if (stored != bytes.size()) {
            // Unknown handle: this is what Windows reports for a stale handle.
            env.setLastError(kConsoleErrorInvalidHandle);
            setEax(s, 0U);
            return true;
        }
        if (!writeCount(m, writtenOut, static_cast<std::uint32_t>(stored))) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, 1U);
        return true;
    };

    // BOOL WriteConsoleW(HANDLE, LPCVOID, DWORD, LPDWORD, LPVOID)
    const auto writeConsoleWide =
        [&env, &console](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t handle = 0U;
        std::uint32_t buffer = 0U;
        std::uint32_t count = 0U;
        std::uint32_t writtenOut = 0U;
        if (!readArgument(m, st, 0U, handle) || !readArgument(m, st, 1U, buffer) ||
            !readArgument(m, st, 2U, count) || !readArgument(m, st, 3U, writtenOut)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (count > kMaximumWriteChars || (count != 0U && buffer == 0U)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }

        std::vector<std::uint8_t> bytes;
        if (count != 0U && !readWideGuestAsUtf8(m, buffer, count, bytes)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (console.append(handle, bytes) != bytes.size()) {
            env.setLastError(kConsoleErrorInvalidHandle);
            setEax(s, 0U);
            return true;
        }
        // nNumberOfCharsWritten counts UTF-16 units, not the UTF-8 bytes stored.
        if (!writeCount(m, writtenOut, count)) {
            env.setLastError(kConsoleErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, 1U);
        return true;
    };

    const std::array<Definition, kConsoleWin32ApiCount> defs{{
        {"GetStdHandle", 4U, getStdHandle},
        {"SetStdHandle", 8U, setStdHandle},
        {"GetConsoleMode", 8U, getConsoleMode},
        {"SetConsoleMode", 8U, setConsoleMode},
        {"AllocConsole", 0U, allocConsole},
        {"FreeConsole", 0U, freeConsole},
        {"WriteConsoleA", 20U, writeConsoleAnsi},
        {"WriteConsoleW", 20U, writeConsoleWide}
    }};

    for (std::size_t index = 0U; index < defs.size(); ++index) {
        const auto address = base + static_cast<std::uint32_t>(index) * kThunkStride;
        if (dispatcher.hasHandler(address)) {
            out.error = "A console API thunk address is already registered";
            return out;
        }
        pe::ImportedSymbol symbol{};
        symbol.name = defs[index].name;
        if (registry.resolve("kernel32.dll", symbol).status == ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status == ApiLookupStatus::found) {
            out.error = "A console API name is already registered";
            return out;
        }
    }

    if (!memory.map(base, kThunkBytes, cpu::MemoryPermissions{true, true, false})) {
        out.error = "Could not map console API thunks";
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
        out.error = "Could not initialize console API thunks";
        return out;
    }

    for (std::size_t index = 0U; index < defs.size(); ++index) {
        const auto address = base + static_cast<std::uint32_t>(index) * kThunkStride;
        if (!dispatcher.registerHandler(address, defs[index].cleanup, defs[index].handler) ||
            !registry.registerFunction("kernel32.dll", defs[index].name, address) ||
            !registry.registerFunction("kernelbase.dll", defs[index].name, address)) {
            out.error = "Could not register console API handler";
            return out;
        }
    }

    out.success = true;
    out.apiCount = defs.size();
    return out;
}

} // namespace wincompat::runtime
