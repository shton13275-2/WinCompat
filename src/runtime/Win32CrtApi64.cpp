#include "wincompat/runtime/Win32CrtApi64.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <span>
#include <string>
#include <vector>

namespace wincompat::runtime {
namespace {

using cpu::CpuState64;
using cpu::Memory64;
using cpu::Register64;

constexpr std::uint64_t kThunkStride = 16U;
constexpr std::uint64_t kThunkBytes =
    static_cast<std::uint64_t>(kCrtWin32Api64Count) * kThunkStride;
constexpr std::uint64_t kMaximumUserAddress = 0x00007FFFFFFFFFFFULL;
constexpr std::uint64_t kMaximumStringLength = 16U * 1024U * 1024U;
constexpr std::uint32_t kErrorNotEnoughMemory = 8U;
constexpr std::uint32_t kErrorNoAccess = 998U;

std::uint64_t argument(const CpuState64& state, std::size_t index) noexcept {
    constexpr std::array<Register64, 4U> registers{
        Register64::rcx, Register64::rdx, Register64::r8, Register64::r9
    };
    return index < registers.size()
        ? state.registers[cpu::registerIndex(registers[index])] : 0U;
}

void setReturnValue(CpuState64& state, std::uint64_t value) noexcept {
    state.registers[cpu::registerIndex(Register64::rax)] = value;
}

struct ApiDefinition {
    const char* name;
    GuestApiHandler64 handler;
};

bool readRange(Memory64& memory, std::uint64_t address,
               std::uint64_t size, std::vector<std::uint8_t>& bytes) {
    if (size > static_cast<std::uint64_t>(
            std::numeric_limits<std::size_t>::max()) ||
        (size != 0U && !memory.canRead(address, static_cast<std::size_t>(size)))) {
        return false;
    }
    bytes.resize(static_cast<std::size_t>(size));
    return size == 0U || memory.readBytes(address, bytes);
}

bool writeRange(Memory64& memory, std::uint64_t address,
                const std::vector<std::uint8_t>& bytes) {
    return bytes.empty() || memory.writeBytes(address, bytes);
}

bool readStringLength(Memory64& memory, std::uint64_t address,
                      std::uint64_t& length) noexcept {
    length = 0U;
    if (address == 0U) return false;
    for (; length < kMaximumStringLength; ++length) {
        if (address > kMaximumUserAddress - length) return false;
        std::uint8_t value = 0U;
        if (!memory.readBytes(address + length,
                std::span<std::uint8_t>(&value, 1U))) return false;
        if (value == 0U) return true;
    }
    return false;
}

} // namespace

Win32ApiInstallResult64 registerCrtWin32Apis64(
    ApiRegistry& registry, GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory, Win32ApiEnvironment64& environment,
    GuestMemoryManager64& memoryManager, std::uint64_t thunkBase) {
    Win32ApiInstallResult64 result{};
    result.thunkBase = thunkBase;
    if (thunkBase == 0U || thunkBase % kThunkStride != 0U ||
        thunkBase > kMaximumUserAddress ||
        kThunkBytes > kMaximumUserAddress + 1U - thunkBase) {
        result.error = "Invalid x64 C runtime thunk range";
        return result;
    }

    constexpr std::array<const char*, kCrtWin32Api64Count> names{
        "malloc", "free", "realloc", "memcpy", "memmove", "memset", "memcmp", "strlen",
        "strcmp", "wcslen", "wcsstr", "wcscmp"
    };
    for (std::size_t index = 0U; index < names.size(); ++index) {
        pe::ImportedSymbol symbol{};
        symbol.name = names[index];
        const auto address = thunkBase + index * kThunkStride;
        if (dispatcher.hasHandler(address) ||
            registry.resolve("msvcrt.dll", symbol).status == ApiLookupStatus::found) {
            result.error = "Duplicate x64 C runtime API registration";
            return result;
        }
    }
    if (!memory.map(thunkBase, kThunkBytes,
                    cpu::MemoryPermissions64{true, true, false})) {
        result.error = "Could not map x64 C runtime API thunks";
        return result;
    }
    struct MappingGuard {
        Memory64& memory;
        std::uint64_t base;
        bool active{true};
        ~MappingGuard() {
            if (active) static_cast<void>(memory.unmap(base, kThunkBytes));
        }
    } mapping{memory, thunkBase};

    std::vector<std::uint8_t> code;
    try {
        code.assign(static_cast<std::size_t>(kThunkBytes), 0x90U);
    } catch (...) {
        result.error = "Could not allocate x64 C runtime thunk bytes";
        return result;
    }
    for (std::size_t index = 0U; index < names.size(); ++index) {
        code[index * kThunkStride] = 0x0FU;
        code[index * kThunkStride + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(thunkBase, code) ||
        !memory.protect(thunkBase, kThunkBytes,
                        cpu::MemoryPermissions64{true, false, true})) {
        result.error = "Could not initialize x64 C runtime thunk code";
        return result;
    }

    const std::array<ApiDefinition, kCrtWin32Api64Count> definitions{{
        {"malloc", [&memoryManager, &environment](CpuState64& state, Memory64&) {
            std::uint64_t address = 0U;
            std::uint32_t error = 0U;
            if (!memoryManager.heapAlloc(memoryManager.processHeapHandle(), 0U,
                    argument(state, 0U), address, error)) {
                environment.setLastError(error);
            }
            setReturnValue(state, address);
            return true;
        }},
        {"free", [&memoryManager, &environment](CpuState64& state, Memory64&) {
            const auto address = argument(state, 0U);
            if (address == 0U) {
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = memoryManager.heapFree(
                memoryManager.processHeapHandle(), 0U, address, error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, 0U);
            return true;
        }},
        {"realloc", [&memoryManager, &environment](CpuState64& state, Memory64&) {
            const auto address = argument(state, 0U);
            const auto size = argument(state, 1U);
            std::uint64_t output = 0U;
            std::uint32_t error = 0U;
            bool success = false;
            if (address == 0U) {
                success = memoryManager.heapAlloc(memoryManager.processHeapHandle(),
                    0U, size, output, error);
            } else if (size == 0U) {
                success = memoryManager.heapFree(memoryManager.processHeapHandle(),
                    0U, address, error);
            } else {
                success = memoryManager.heapReAlloc(memoryManager.processHeapHandle(),
                    0U, address, size, output, error);
            }
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? output : 0U);
            return true;
        }},
        {"memcpy", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto destination = argument(state, 0U);
            const auto source = argument(state, 1U);
            const auto size = argument(state, 2U);
            std::vector<std::uint8_t> bytes;
            try {
                if (!readRange(guestMemory, source, size, bytes) ||
                    (size != 0U && !guestMemory.canWrite(
                        destination, static_cast<std::size_t>(size))) ||
                    !writeRange(guestMemory, destination, bytes)) {
                    environment.setLastError(kErrorNoAccess);
                    setReturnValue(state, 0U);
                    return true;
                }
            } catch (...) {
                environment.setLastError(kErrorNotEnoughMemory);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, destination);
            return true;
        }},
        {"memmove", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto destination = argument(state, 0U);
            const auto source = argument(state, 1U);
            const auto size = argument(state, 2U);
            std::vector<std::uint8_t> bytes;
            try {
                if (!readRange(guestMemory, source, size, bytes) ||
                    (size != 0U && !guestMemory.canWrite(
                        destination, static_cast<std::size_t>(size))) ||
                    !writeRange(guestMemory, destination, bytes)) {
                    environment.setLastError(kErrorNoAccess);
                    setReturnValue(state, 0U);
                    return true;
                }
            } catch (...) {
                environment.setLastError(kErrorNotEnoughMemory);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, destination);
            return true;
        }},
        {"memset", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto destination = argument(state, 0U);
            const auto value = static_cast<std::uint8_t>(argument(state, 1U));
            const auto size = argument(state, 2U);
            if (size > static_cast<std::uint64_t>(
                    std::numeric_limits<std::size_t>::max()) ||
                (size != 0U && !guestMemory.canWrite(
                    destination, static_cast<std::size_t>(size)))) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            try {
                std::vector<std::uint8_t> bytes(
                    static_cast<std::size_t>(size), value);
                if (!writeRange(guestMemory, destination, bytes)) {
                    environment.setLastError(kErrorNoAccess);
                    setReturnValue(state, 0U);
                    return true;
                }
            } catch (...) {
                environment.setLastError(kErrorNotEnoughMemory);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, destination);
            return true;
        }},
        {"memcmp", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto first = argument(state, 0U);
            const auto second = argument(state, 1U);
            const auto size = argument(state, 2U);
            std::vector<std::uint8_t> left;
            std::vector<std::uint8_t> right;
            try {
                if (!readRange(guestMemory, first, size, left) ||
                    !readRange(guestMemory, second, size, right)) {
                    environment.setLastError(kErrorNoAccess);
                    setReturnValue(state, 0U);
                    return true;
                }
            } catch (...) {
                environment.setLastError(kErrorNotEnoughMemory);
                setReturnValue(state, 0U);
                return true;
            }
            int comparison = 0;
            for (std::size_t index = 0U; index < left.size(); ++index) {
                if (left[index] != right[index]) {
                    comparison = left[index] < right[index] ? -1 : 1;
                    break;
                }
            }
            setReturnValue(state, static_cast<std::uint64_t>(
                static_cast<std::int64_t>(comparison)));
            return true;
        }},
        {"strlen", [&environment](CpuState64& state, Memory64& guestMemory) {
            std::uint64_t length = 0U;
            if (!readStringLength(guestMemory, argument(state, 0U), length)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, length);
            return true;
        }},
        {"strcmp", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto left = argument(state, 0U);
            const auto right = argument(state, 1U);
            int comparison = 0;
            for (std::uint64_t index = 0U; index < kMaximumStringLength; ++index) {
                if (left > kMaximumUserAddress - index ||
                    right > kMaximumUserAddress - index) {
                    environment.setLastError(kErrorNoAccess);
                    setReturnValue(state, 0U);
                    return true;
                }
                std::uint8_t a = 0U, b = 0U;
                if (!guestMemory.readBytes(left + index, std::span<std::uint8_t>(&a, 1U)) ||
                    !guestMemory.readBytes(right + index, std::span<std::uint8_t>(&b, 1U))) {
                    environment.setLastError(kErrorNoAccess);
                    setReturnValue(state, 0U);
                    return true;
                }
                if (a != b) { comparison = a < b ? -1 : 1; break; }
                if (a == 0U) break;
                if (index + 1U == kMaximumStringLength) {
                    environment.setLastError(kErrorNoAccess);
                }
            }
            setReturnValue(state, static_cast<std::uint64_t>(static_cast<std::int64_t>(comparison)));
            return true;
        }},
        {"wcslen", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto address = argument(state, 0U);
            std::uint64_t length = 0U;
            if (address == 0U) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            for (; length < kMaximumStringLength; ++length) {
                if (address > kMaximumUserAddress - length * 2U) break;
                std::array<std::uint8_t, 2U> unit{};
                if (!guestMemory.readBytes(address + length * 2U, unit)) break;
                if (unit[0] == 0U && unit[1] == 0U) {
                    setReturnValue(state, length);
                    return true;
                }
            }
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }},
        {"wcsstr", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto haystack = argument(state, 0U);
            const auto needle = argument(state, 1U);
            if (haystack == 0U || needle == 0U) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            std::vector<std::uint16_t> hay;
            std::vector<std::uint16_t> search;
            const auto readWideString = [&guestMemory](std::uint64_t address,
                    std::vector<std::uint16_t>& output) {
                output.clear();
                for (std::uint64_t index = 0U; index < kMaximumStringLength; ++index) {
                    if (address > kMaximumUserAddress - index * 2U) return false;
                    std::array<std::uint8_t, 2U> unit{};
                    if (!guestMemory.readBytes(address + index * 2U, unit)) return false;
                    const auto value = static_cast<std::uint16_t>(
                        unit[0] | (static_cast<std::uint16_t>(unit[1]) << 8U));
                    if (value == 0U) return true;
                    output.push_back(value);
                }
                return false;
            };
            try {
                if (!readWideString(haystack, hay) ||
                    !readWideString(needle, search)) {
                    environment.setLastError(kErrorNoAccess);
                    setReturnValue(state, 0U);
                    return true;
                }
            } catch (...) {
                environment.setLastError(kErrorNotEnoughMemory);
                setReturnValue(state, 0U);
                return true;
            }
            if (search.empty()) {
                setReturnValue(state, haystack);
                return true;
            }
            const auto found = std::search(hay.begin(), hay.end(),
                                           search.begin(), search.end());
            setReturnValue(state, found == hay.end() ? 0U :
                haystack + static_cast<std::uint64_t>(found - hay.begin()) * 2U);
            return true;
        }},
        {"wcscmp", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto left = argument(state, 0U);
            const auto right = argument(state, 1U);
            int comparison = 0;
            bool terminated = false;
            for (std::uint64_t index = 0U; index < kMaximumStringLength; ++index) {
                if (left > kMaximumUserAddress - index * 2U ||
                    right > kMaximumUserAddress - index * 2U) break;
                std::array<std::uint8_t, 2U> a{}, b{};
                if (!guestMemory.readBytes(left + index * 2U, a) ||
                    !guestMemory.readBytes(right + index * 2U, b)) break;
                const auto av = static_cast<std::uint16_t>(a[0] | (a[1] << 8U));
                const auto bv = static_cast<std::uint16_t>(b[0] | (b[1] << 8U));
                if (av != bv) { comparison = av < bv ? -1 : 1; terminated = true; break; }
                if (av == 0U) { terminated = true; break; }
            }
            if (!terminated) environment.setLastError(kErrorNoAccess);
            setReturnValue(state, static_cast<std::uint64_t>(static_cast<std::int64_t>(comparison)));
            return true;
        }}
    }};

    const bool hadModule = registry.hasModule("msvcrt.dll");
    std::array<bool, kCrtWin32Api64Count> dispatcherAdded{};
    std::array<bool, kCrtWin32Api64Count> registryAdded{};
    const auto rollback = [&]() {
        for (std::size_t index = 0U; index < names.size(); ++index) {
            const auto address = thunkBase + index * kThunkStride;
            if (dispatcherAdded[index]) {
                static_cast<void>(dispatcher.unregisterHandler(address));
            }
            if (registryAdded[index]) {
                static_cast<void>(registry.unregisterFunction(
                    "msvcrt.dll", names[index], address));
            }
        }
        if (!hadModule) {
            static_cast<void>(registry.unregisterModuleIfEmpty("msvcrt.dll"));
        }
        static_cast<void>(memory.unmap(thunkBase, kThunkBytes));
        mapping.active = false;
    };
    try {
        for (std::size_t index = 0U; index < names.size(); ++index) {
            const auto address = thunkBase + index * kThunkStride;
            dispatcherAdded[index] =
                dispatcher.registerHandler(address, definitions[index].handler);
            if (!dispatcherAdded[index]) throw 0;
            registryAdded[index] = registry.registerFunction(
                "msvcrt.dll", definitions[index].name, address);
            if (!registryAdded[index]) throw 0;
        }
    } catch (...) {
        rollback();
        result.error = "Could not register x64 C runtime APIs; changes were rolled back";
        return result;
    }

    mapping.active = false;
    result.success = true;
    result.apiCount = definitions.size();
    return result;
}

} // namespace wincompat::runtime
