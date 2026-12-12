#include "wincompat/runtime/Win32EnvironmentApi.hpp"

#include "wincompat/runtime/InternalEncoding.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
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
    static_cast<std::uint32_t>(kEnvironmentWin32ApiCount) * kThunkStride;
constexpr std::uint32_t kThunkAndScratchBytes = kThunkBytes;

constexpr std::uint32_t kMaximumNameUnits = 256U;
constexpr std::uint32_t kMaximumValueUnits = 0x8000U;
constexpr std::uint32_t kMaximumPathChars = 260U;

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

std::string toUpperAscii(std::string text) {
    for (char& ch : text) {
        const auto value = static_cast<unsigned char>(ch);
        if (value >= 'a' && value <= 'z') {
            ch = static_cast<char>(value - ('a' - 'A'));
        }
    }
    return text;
}

// Reads a NUL-terminated narrow guest string, indexing from the base address.
bool readGuestString(const Memory32& memory,
                     std::uint32_t address,
                     std::uint32_t limit,
                     std::string& out) {
    out.clear();
    if (address == 0U) return false;
    out.reserve(std::min<std::size_t>(limit, 256U));
    for (std::uint32_t index = 0U; index < limit; ++index) {
        const auto current = static_cast<std::uint64_t>(address) + index;
        if (current > std::numeric_limits<std::uint32_t>::max()) return false;
        std::uint8_t byte = 0U;
        if (!memory.read8(static_cast<std::uint32_t>(current), byte)) return false;
        if (byte == 0U) return true;
        out.push_back(static_cast<char>(byte));
    }
    return false; // unterminated within the limit
}

// Writes text plus its terminator and reports the byte count including NUL.
bool writeGuestString(Memory32& memory, std::uint32_t address, const std::string& text) {
    std::vector<std::uint8_t> bytes;
    bytes.reserve(text.size() + 1U);
    for (const char ch : text) bytes.push_back(static_cast<std::uint8_t>(ch));
    bytes.push_back(0U);
    return memory.writeBytes(address, bytes);
}

bool writeGuestWideString(Memory32& memory,
                          std::uint32_t address,
                          const std::vector<std::uint16_t>& units) {
    std::vector<std::uint8_t> bytes;
    bytes.reserve((units.size() + 1U) * 2U);
    for (const std::uint16_t unit : units) {
        bytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
        bytes.push_back(static_cast<std::uint8_t>((unit >> 8U) & 0xFFU));
    }
    bytes.push_back(0U);
    bytes.push_back(0U);
    return memory.writeBytes(address, bytes);
}

// Decodes a narrow guest string into UTF-16 under the ACP, or reports failure.
bool narrowToWide(const std::string& narrow, std::vector<std::uint16_t>& wide) {
    return encoding::decodeNarrow(
        reinterpret_cast<const std::uint8_t*>(narrow.data()),
        narrow.size(),
        CodePage::cp1252,
        wide);
}

std::string wideToNarrowOrEmpty(const std::vector<std::uint16_t>& wide) {
    std::vector<std::uint8_t> narrow;
    bool usedDefault = false;
    if (!encoding::encodeNarrow(wide, CodePage::cp1252, narrow, usedDefault)) {
        return {};
    }
    return std::string(narrow.begin(), narrow.end());
}

std::string trimTrailingSeparators(std::string path) {
    while (path.size() > 3U &&
           (path.back() == '\\' || path.back() == '/')) {
        path.pop_back();
    }
    return path;
}

// %NAME% expansion, matching ExpandEnvironmentStrings: unknown names are copied
// through verbatim and "%%" collapses to "%".
bool expandVariables(const Win32EnvironmentStore& store,
                     const std::string& input,
                     std::string& out) {
    out.clear();
    out.reserve(input.size());
    for (std::size_t index = 0U; index < input.size();) {
        const char ch = input[index];
        if (ch != '%') {
            out.push_back(ch);
            ++index;
            continue;
        }
        const std::size_t close = input.find('%', index + 1U);
        if (close == std::string::npos) {
            out.push_back(ch);
            ++index;
            continue;
        }
        if (close == index + 1U) { // "%%" is a literal percent sign
            out.push_back('%');
            index = close + 1U;
            continue;
        }
        const std::string name = input.substr(index + 1U, close - index - 1U);
        if (const std::string* value = store.find(name); value != nullptr) {
            out.append(*value);
        } else {
            out.append(input, index, close - index + 1U);
        }
        index = close + 1U;
    }
    return true;
}

struct Definition {
    const char* name;
    std::uint32_t cleanup;
    GuestApiHandler handler;
};

} // namespace

void Win32EnvironmentStore::applyDefaults() {
    const std::array<std::pair<const char*, const char*>, 9U> defaults{{
        {"PATH", "C:\\Windows\\System32;C:\\Windows"},
        {"SYSTEMROOT", "C:\\Windows"},
        {"WINDIR", "C:\\Windows"},
        {"TEMP", "C:\\Temp"},
        {"TMP", "C:\\Temp"},
        {"OS", "Windows_NT"},
        {"COMPUTERNAME", "WINCOMPAT"},
        {"PROCESSOR_ARCHITECTURE", "x86"},
        {"NUMBER_OF_PROCESSORS", "1"}
    }};
    for (const auto& entry : defaults) {
        variables[entry.first] = entry.second;
    }
}

const std::string* Win32EnvironmentStore::find(const std::string& name) const {
    const auto found = variables.find(toUpperAscii(name));
    return found == variables.end() ? nullptr : &found->second;
}

void Win32EnvironmentStore::set(const std::string& name, const std::string& value) {
    const std::string key = toUpperAscii(name);
    variables[key] = value;
    wideVariables.erase(key);
}

void Win32EnvironmentStore::setWide(
    const std::string& name, const std::vector<std::uint16_t>& value) {
    const std::string key = toUpperAscii(name);
    variables[key] = wideToNarrowOrEmpty(value);
    wideVariables[key] = value;
}

const std::vector<std::uint16_t>* Win32EnvironmentStore::findWide(
    const std::string& name) const {
    const auto found = wideVariables.find(toUpperAscii(name));
    return found == wideVariables.end() ? nullptr : &found->second;
}

bool Win32EnvironmentStore::erase(const std::string& name) {
    const std::string key = toUpperAscii(name);
    const bool removedNarrow = variables.erase(key) != 0U;
    const bool removedWide = wideVariables.erase(key) != 0U;
    return removedNarrow || removedWide;
}

Win32ApiInstallResult registerEnvironmentWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    Memory32& memory,
    Win32ApiEnvironment& env,
    Win32EnvironmentStore& store,
    std::uint32_t base) {
    Win32ApiInstallResult out{};
    out.thunkBase = base;

    if (base % kThunkStride != 0U) {
        out.error = "Environment API thunk base must be 16-byte aligned";
        return out;
    }
    const auto end = static_cast<std::uint64_t>(base) + kThunkAndScratchBytes;
    if (end > static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
        out.error = "Environment API thunk range exceeds guest address space";
        return out;
    }
    const auto scratchAddress = static_cast<std::uint64_t>(base) +
                                kCommandLineScratchOffset;
    if (scratchAddress + kCommandLineScratchBytes >
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
        out.error = "Command-line scratch range exceeds guest address space";
        return out;
    }
    const std::uint32_t scratchBase = static_cast<std::uint32_t>(scratchAddress);

    // LPSTR GetCommandLineA()
    const auto getCommandLine =
        [&env, &store, scratchBase](CpuState32& s, Memory32& m, const Stack32&) -> bool {
        if (store.commandLine.size() > kMaximumCommandLineBytes) {
            env.setLastError(kEnvironmentErrorFilenameExceededRange);
            setEax(s, 0U);
            return true;
        }
        if (!writeGuestString(m, scratchBase, store.commandLine)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, scratchBase);
        return true;
    };

    // DWORD GetEnvironmentVariableA(LPCSTR, LPSTR, DWORD)
    const auto getEnvironmentVariableAnsi =
        [&env, &store](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t nameAddress = 0U;
        std::uint32_t buffer = 0U;
        std::uint32_t bufferChars = 0U;
        if (!readArgument(m, st, 0U, nameAddress) ||
            !readArgument(m, st, 1U, buffer) ||
            !readArgument(m, st, 2U, bufferChars)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        std::string name;
        if (nameAddress == 0U ||
            !readGuestString(m, nameAddress, kMaximumNameUnits, name) || name.empty()) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        const std::string* value = store.find(name);
        if (value == nullptr) {
            env.setLastError(kEnvironmentErrorEnvironmentNotFound);
            setEax(s, 0U);
            return true;
        }
        const std::uint32_t required = static_cast<std::uint32_t>(value->size()) + 1U;
        if (buffer == 0U && bufferChars == 0U) {
            // Required size including the terminator, as Windows reports it.
            setEax(s, required);
            return true;
        }
        if (buffer == 0U || bufferChars < required) {
            env.setLastError(buffer == 0U ? kEnvironmentErrorInvalidParameter
                                          : kEnvironmentErrorInsufficientBuffer);
            // Windows returns the required capacity, including the NUL,
            // when a non-null destination buffer is too small.
            setEax(s, buffer == 0U ? 0U : required);
            return true;
        }
        if (!writeGuestString(m, buffer, *value)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, required - 1U);
        return true;
    };

    // DWORD GetEnvironmentVariableW(LPCWSTR, LPWSTR, DWORD)
    const auto getEnvironmentVariableWide =
        [&env, &store](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t nameAddress = 0U;
        std::uint32_t buffer = 0U;
        std::uint32_t bufferChars = 0U;
        if (!readArgument(m, st, 0U, nameAddress) ||
            !readArgument(m, st, 1U, buffer) ||
            !readArgument(m, st, 2U, bufferChars)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }

        std::string name;
        if (nameAddress == 0U) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        // Read the wide name, convert through the ACP, then look it up.
        std::vector<std::uint16_t> nameUnits;
        for (std::uint32_t index = 0U; index < kMaximumNameUnits; ++index) {
            const auto current = static_cast<std::uint64_t>(nameAddress) +
                                 static_cast<std::uint64_t>(index) * 2ULL;
            if (current + 1ULL > std::numeric_limits<std::uint32_t>::max()) {
                env.setLastError(kEnvironmentErrorInvalidParameter);
                setEax(s, 0U);
                return true;
            }
            std::uint8_t low = 0U;
            std::uint8_t high = 0U;
            if (!m.read8(static_cast<std::uint32_t>(current), low) ||
                !m.read8(static_cast<std::uint32_t>(current + 1ULL), high)) {
                env.setLastError(kEnvironmentErrorInvalidParameter);
                setEax(s, 0U);
                return true;
            }
            const auto unit = static_cast<std::uint16_t>(
                static_cast<std::uint16_t>(low) |
                static_cast<std::uint16_t>(static_cast<std::uint16_t>(high) << 8U));
            if (unit == 0U) break;
            nameUnits.push_back(unit);
        }
        name = wideToNarrowOrEmpty(nameUnits);
        if (name.empty()) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }

        const std::string* value = store.find(name);
        if (value == nullptr) {
            env.setLastError(kEnvironmentErrorEnvironmentNotFound);
            setEax(s, 0U);
            return true;
        }
        std::vector<std::uint16_t> wideValue;
        if (const auto* storedWide = store.findWide(name); storedWide != nullptr) {
            wideValue = *storedWide;
        } else if (!narrowToWide(*value, wideValue)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        const std::uint32_t required = static_cast<std::uint32_t>(wideValue.size()) + 1U;
        if (buffer == 0U && bufferChars == 0U) {
            setEax(s, required);
            return true;
        }
        if (buffer == 0U || bufferChars < required) {
            env.setLastError(buffer == 0U ? kEnvironmentErrorInvalidParameter
                                          : kEnvironmentErrorInsufficientBuffer);
            // Windows returns the required capacity, including the NUL,
            // when a non-null destination buffer is too small.
            setEax(s, buffer == 0U ? 0U : required);
            return true;
        }
        if (!writeGuestWideString(m, buffer, wideValue)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, required - 1U);
        return true;
    };

    // BOOL SetEnvironmentVariableA(LPCSTR, LPCSTR)
    const auto setEnvironmentVariableAnsi =
        [&env, &store](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t nameAddress = 0U;
        std::uint32_t valueAddress = 0U;
        if (!readArgument(m, st, 0U, nameAddress) ||
            !readArgument(m, st, 1U, valueAddress)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        std::string name;
        if (nameAddress == 0U ||
            !readGuestString(m, nameAddress, kMaximumNameUnits, name) || name.empty()) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (name.find('=') != std::string::npos) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (valueAddress == 0U) { // deleting a variable is idempotent
            static_cast<void>(store.erase(name));
            setEax(s, 1U);
            return true;
        }
        std::string value;
        if (!readGuestString(m, valueAddress, kMaximumValueUnits, value)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        store.set(name, value);
        setEax(s, 1U);
        return true;
    };

    // BOOL SetEnvironmentVariableW(LPCWSTR, LPCWSTR)
    const auto setEnvironmentVariableWide =
        [&env, &store](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t nameAddress = 0U;
        std::uint32_t valueAddress = 0U;
        if (!readArgument(m, st, 0U, nameAddress) ||
            !readArgument(m, st, 1U, valueAddress)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (nameAddress == 0U) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }

        const auto readWide = [&m](std::uint32_t address, std::uint32_t limit,
                                   std::vector<std::uint16_t>& units) {
            units.clear();
            for (std::uint32_t index = 0U; index < limit; ++index) {
                const auto current = static_cast<std::uint64_t>(address) +
                                     static_cast<std::uint64_t>(index) * 2ULL;
                if (current + 1ULL > std::numeric_limits<std::uint32_t>::max()) return false;
                std::uint8_t low = 0U;
                std::uint8_t high = 0U;
                if (!m.read8(static_cast<std::uint32_t>(current), low) ||
                    !m.read8(static_cast<std::uint32_t>(current + 1ULL), high)) {
                    return false;
                }
                const auto unit = static_cast<std::uint16_t>(
                    static_cast<std::uint16_t>(low) |
                    static_cast<std::uint16_t>(static_cast<std::uint16_t>(high) << 8U));
                if (unit == 0U) return true;
                units.push_back(unit);
            }
            return false;
        };

        std::vector<std::uint16_t> nameUnits;
        if (!readWide(nameAddress, kMaximumNameUnits, nameUnits) || nameUnits.empty()) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        const std::string name = wideToNarrowOrEmpty(nameUnits);
        if (name.empty() || name.find('=') != std::string::npos) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (valueAddress == 0U) {
            static_cast<void>(store.erase(name));
            setEax(s, 1U);
            return true;
        }
        std::vector<std::uint16_t> valueUnits;
        if (!readWide(valueAddress, kMaximumValueUnits, valueUnits)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        store.setWide(name, valueUnits);
        setEax(s, 1U);
        return true;
    };

    // DWORD GetCurrentDirectoryA(DWORD nBufferLength, LPSTR lpBuffer)
    const auto getCurrentDirectory =
        [&env, &store](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t bufferChars = 0U;
        std::uint32_t buffer = 0U;
        if (!readArgument(m, st, 0U, bufferChars) || !readArgument(m, st, 1U, buffer)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        const std::uint32_t required =
            static_cast<std::uint32_t>(store.currentDirectory.size()) + 1U;
        if (buffer == 0U && bufferChars == 0U) {
            setEax(s, required);
            return true;
        }
        if (buffer == 0U || bufferChars < required) {
            env.setLastError(buffer == 0U ? kEnvironmentErrorInvalidParameter
                                          : kEnvironmentErrorInsufficientBuffer);
            setEax(s, 0U);
            return true;
        }
        if (!writeGuestString(m, buffer, store.currentDirectory)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, required - 1U);
        return true;
    };

    // BOOL SetCurrentDirectoryA(LPCSTR lpPathName)
    const auto setCurrentDirectory =
        [&env, &store](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t pathAddress = 0U;
        if (!readArgument(m, st, 0U, pathAddress)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        std::string path;
        if (pathAddress == 0U ||
            !readGuestString(m, pathAddress, kMaximumPathChars + 1U, path) || path.empty()) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        if (path.size() > kMaximumPathChars) {
            env.setLastError(kEnvironmentErrorFilenameExceededRange);
            setEax(s, 0U);
            return true;
        }
        // Relative paths resolve against the current directory.
        const bool rooted = path.size() >= 2U &&
                            ((path[0] == '\\' && path[1] == '\\') ||
                             (path.size() >= 2U && path[1] == ':'));
        if (!rooted) {
            std::string combined = trimTrailingSeparators(store.currentDirectory);
            if (!combined.empty() && combined.back() != '\\') combined.push_back('\\');
            combined.append(path);
            path = combined;
        }
        for (char& ch : path) {
            if (ch == '/') ch = '\\';
        }
        store.currentDirectory = trimTrailingSeparators(path);
        if (store.currentDirectory.empty()) store.currentDirectory = "C:\\";
        if (store.currentDirectory.size() >= 2U && store.currentDirectory[1] == ':' &&
            store.currentDirectory.size() == 2U) {
            store.currentDirectory.push_back('\\');
        }
        setEax(s, 1U);
        return true;
    };

    // DWORD ExpandEnvironmentStringsA(LPCSTR, LPSTR, DWORD)
    const auto expandEnvironmentStrings =
        [&env, &store](CpuState32& s, Memory32& m, const Stack32& st) -> bool {
        std::uint32_t sourceAddress = 0U;
        std::uint32_t buffer = 0U;
        std::uint32_t bufferChars = 0U;
        if (!readArgument(m, st, 0U, sourceAddress) ||
            !readArgument(m, st, 1U, buffer) ||
            !readArgument(m, st, 2U, bufferChars)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        std::string source;
        if (sourceAddress == 0U ||
            !readGuestString(m, sourceAddress, kMaximumValueUnits, source)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        std::string expanded;
        expandVariables(store, source, expanded);
        const std::uint32_t required = static_cast<std::uint32_t>(expanded.size()) + 1U;
        if (buffer == 0U && bufferChars == 0U) {
            setEax(s, required);
            return true;
        }
        if (buffer == 0U || bufferChars < required) {
            if (buffer == 0U) {
                env.setLastError(kEnvironmentErrorInvalidParameter);
                setEax(s, 0U);
            } else {
                // This API reports the required capacity, including the NUL.
                setEax(s, required);
            }
            return true;
        }
        if (!writeGuestString(m, buffer, expanded)) {
            env.setLastError(kEnvironmentErrorInvalidParameter);
            setEax(s, 0U);
            return true;
        }
        setEax(s, required);
        return true;
    };

    const std::array<Definition, kEnvironmentWin32ApiCount> defs{{
        {"GetCommandLineA", 0U, getCommandLine},
        {"GetEnvironmentVariableA", 12U, getEnvironmentVariableAnsi},
        {"GetEnvironmentVariableW", 12U, getEnvironmentVariableWide},
        {"SetEnvironmentVariableA", 8U, setEnvironmentVariableAnsi},
        {"SetEnvironmentVariableW", 8U, setEnvironmentVariableWide},
        {"GetCurrentDirectoryA", 8U, getCurrentDirectory},
        {"SetCurrentDirectoryA", 4U, setCurrentDirectory},
        {"ExpandEnvironmentStringsA", 12U, expandEnvironmentStrings}
    }};

    for (std::size_t index = 0U; index < defs.size(); ++index) {
        const auto address = base + static_cast<std::uint32_t>(index) * kThunkStride;
        if (dispatcher.hasHandler(address)) {
            out.error = "An environment API thunk address is already registered";
            return out;
        }
        pe::ImportedSymbol symbol{};
        symbol.name = defs[index].name;
        if (registry.resolve("kernel32.dll", symbol).status == ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status == ApiLookupStatus::found) {
            out.error = "An environment API name is already registered";
            return out;
        }
    }

    if (!memory.map(base, kThunkAndScratchBytes, cpu::MemoryPermissions{true, true, false})) {
        out.error = "Could not map environment API thunks";
        return out;
    }
    if (!memory.map(scratchBase, kCommandLineScratchBytes,
                    cpu::MemoryPermissions{true, true, false})) {
        static_cast<void>(memory.unmap(base, kThunkAndScratchBytes));
        out.error = "Could not map command-line scratch";
        return out;
    }

    std::vector<std::uint8_t> code(kThunkBytes, 0x90U);
    for (std::size_t index = 0U; index < defs.size(); ++index) {
        code[index * kThunkStride] = 0x0FU;
        code[index * kThunkStride + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(base, code) ||
        !memory.protect(base, kThunkBytes, cpu::MemoryPermissions{true, false, true})) {
        static_cast<void>(memory.unmap(base, kThunkAndScratchBytes));
        static_cast<void>(memory.unmap(scratchBase, kCommandLineScratchBytes));
        out.error = "Could not initialize environment API thunks";
        return out;
    }

    for (std::size_t index = 0U; index < defs.size(); ++index) {
        const auto address = base + static_cast<std::uint32_t>(index) * kThunkStride;
        if (!dispatcher.registerHandler(address, defs[index].cleanup, defs[index].handler) ||
            !registry.registerFunction("kernel32.dll", defs[index].name, address) ||
            !registry.registerFunction("kernelbase.dll", defs[index].name, address)) {
            out.error = "Could not register environment API handler";
            return out;
        }
    }

    out.success = true;
    out.apiCount = defs.size();
    return out;
}

} // namespace wincompat::runtime
