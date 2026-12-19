#include "wincompat/runtime/Win32CrtApi64.hpp"
#include "wincompat/runtime/GuestDllMainRunner64.hpp"

#include <algorithm>
#include <atomic>
#include <array>
#include <limits>
#include <memory>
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
constexpr std::uint32_t kCrtErrorNoAccess = 998U;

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
    GuestMemoryManager64& memoryManager, std::uint64_t thunkBase,
    GuestCrtExecutionContext64* executionContext) {
    Win32ApiInstallResult64 result{};
    result.thunkBase = thunkBase;
    if (thunkBase == 0U || thunkBase % kThunkStride != 0U ||
        thunkBase > kMaximumUserAddress ||
        kThunkBytes > kMaximumUserAddress + 1U - thunkBase) {
        result.error = "Invalid x64 C runtime thunk range";
        return result;
    }

    const auto dataBase = thunkBase + kCrtWin32Api64DataOffset;
    if (dataBase < thunkBase || dataBase > kMaximumUserAddress ||
        kCrtWin32Api64DataBytes > kMaximumUserAddress + 1U - dataBase) {
        result.error = "Invalid x64 C runtime data range";
        return result;
    }
    constexpr std::array<const char*, 3U> dataNames{"_acmdln", "_fmode", "_commode"};
    for (const auto* name : dataNames) {
        pe::ImportedSymbol symbol{};
        symbol.name = name;
        if (registry.resolve("msvcrt.dll", symbol).status == ApiLookupStatus::found) {
            result.error = "Duplicate x64 C runtime data registration";
            return result;
        }
    }

    constexpr std::array<const char*, kCrtWin32Api64Count> names{
        "malloc", "free", "memcpy", "memmove", "memset", "memcmp", "strlen",
        "strcmp", "wcslen", "wcscmp", "rand", "srand", "_initterm", "wcsstr",
        "__getmainargs"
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

    struct DataMappingGuard {
        Memory64& memory;
        std::uint64_t base;
        bool active{true};
        ~DataMappingGuard() {
            if (active) static_cast<void>(memory.unmap(base, kCrtWin32Api64DataBytes));
        }
    } dataMapping{memory, dataBase, false};
    if (!memory.map(dataBase, kCrtWin32Api64DataBytes,
                    cpu::MemoryPermissions64{true, true, false})) {
        result.error = "Could not map x64 C runtime data exports";
        return result;
    }
    dataMapping.active = true;
    constexpr std::array<std::uint8_t, 8U> defaultModes{};
    constexpr std::array<std::uint8_t, 1U> emptyCommandLine{0U};
    if (!memory.write64(dataBase, dataBase + 0x100U) ||
        !memory.writeBytes(dataBase + 8U, defaultModes) ||
        !memory.writeBytes(dataBase + 0x100U, emptyCommandLine)) {
        result.error = "Could not initialize x64 C runtime data exports";
        return result;
    }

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

    const auto randomState = std::make_shared<std::atomic<std::uint32_t>>(1U);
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
                    environment.setLastError(kCrtErrorNoAccess);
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
                    environment.setLastError(kCrtErrorNoAccess);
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
                environment.setLastError(kCrtErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            try {
                std::vector<std::uint8_t> bytes(
                    static_cast<std::size_t>(size), value);
                if (!writeRange(guestMemory, destination, bytes)) {
                    environment.setLastError(kCrtErrorNoAccess);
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
                    environment.setLastError(kCrtErrorNoAccess);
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
                environment.setLastError(kCrtErrorNoAccess);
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
                    environment.setLastError(kCrtErrorNoAccess);
                    setReturnValue(state, 0U);
                    return true;
                }
                std::uint8_t a = 0U, b = 0U;
                if (!guestMemory.readBytes(left + index, std::span<std::uint8_t>(&a, 1U)) ||
                    !guestMemory.readBytes(right + index, std::span<std::uint8_t>(&b, 1U))) {
                    environment.setLastError(kCrtErrorNoAccess);
                    setReturnValue(state, 0U);
                    return true;
                }
                if (a != b) { comparison = a < b ? -1 : 1; break; }
                if (a == 0U) break;
                if (index + 1U == kMaximumStringLength) {
                    environment.setLastError(kCrtErrorNoAccess);
                }
            }
            setReturnValue(state, static_cast<std::uint64_t>(static_cast<std::int64_t>(comparison)));
            return true;
        }},
        {"wcslen", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto address = argument(state, 0U);
            std::uint64_t length = 0U;
            if (address == 0U) {
                environment.setLastError(kCrtErrorNoAccess);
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
            environment.setLastError(kCrtErrorNoAccess);
            setReturnValue(state, 0U);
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
            if (!terminated) environment.setLastError(kCrtErrorNoAccess);
            setReturnValue(state, static_cast<std::uint64_t>(static_cast<std::int64_t>(comparison)));
            return true;
        }},
        {"rand", [randomState](CpuState64& state, Memory64&) {
            auto previous = randomState->load(std::memory_order_relaxed);
            std::uint32_t next = 0U;
            do {
                next = previous * 214013U + 2531011U;
            } while (!randomState->compare_exchange_weak(
                previous, next, std::memory_order_relaxed,
                std::memory_order_relaxed));
            setReturnValue(state, (next >> 16U) & 0x7FFFU);
            return true;
        }},
        {"srand", [randomState](CpuState64& state, Memory64&) {
            randomState->store(static_cast<std::uint32_t>(argument(state, 0U)),
                               std::memory_order_relaxed);
            setReturnValue(state, 0U);
            return true;
        }},
        {"_initterm", [&environment, &memory, &dispatcher, executionContext](
            CpuState64& state, Memory64& guestMemory) {
            const auto begin = argument(state, 0U);
            const auto end = argument(state, 1U);
            constexpr std::uint64_t kMaximumInitializers = 1U << 20U;
            if (begin > end || (begin % alignof(std::uint64_t)) != 0U ||
                (end % alignof(std::uint64_t)) != 0U ||
                ((end - begin) % sizeof(std::uint64_t)) != 0U ||
                (end - begin) / sizeof(std::uint64_t) > kMaximumInitializers ||
                (begin != end && !guestMemory.canRead(
                    begin, static_cast<std::size_t>(end - begin))) ||
                executionContext == nullptr ||
                executionContext->codeRegions == nullptr ||
                executionContext->tebBase == 0U ||
                executionContext->stackBase == 0U ||
                executionContext->stackSize < 0x1000U ||
                executionContext->exitAddress == 0U ||
                executionContext->instructionLimit == 0U) {
                environment.setLastError(kCrtErrorNoAccess);
                return false;
            }
            std::uint64_t instructionsUsed = 0U;
            for (auto slot = begin; slot < end; slot += sizeof(std::uint64_t)) {
                std::uint64_t initializer = 0U;
                if (!guestMemory.read64(slot, initializer)) {
                    environment.setLastError(kCrtErrorNoAccess);
                    return false;
                }
                if (initializer == 0U) continue;
                if (instructionsUsed >= executionContext->instructionLimit) {
                    environment.setLastError(kCrtErrorNoAccess);
                    return false;
                }
                const auto executed = executeGuestFunction64(
                    memory, initializer, executionContext->tebBase,
                    *executionContext->codeRegions, dispatcher,
                    executionContext->stackBase, executionContext->stackSize,
                    executionContext->exitAddress,
                    executionContext->instructionLimit - instructionsUsed);
                instructionsUsed += executed.instructionsExecuted;
                if (!executed.success) {
                    environment.setLastError(kCrtErrorNoAccess);
                    return false;
                }
            }
            setReturnValue(state, 0U);
            return true;
        }},
        {"wcsstr", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto haystack = argument(state, 0U);
            const auto needle = argument(state, 1U);
            if (haystack == 0U || needle == 0U) {
                environment.setLastError(kCrtErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            const auto readUnit = [&guestMemory](std::uint64_t base,
                                                  std::uint64_t index,
                                                  std::uint16_t& value) {
                if (base > kMaximumUserAddress ||
                    index > (kMaximumUserAddress - base) / 2U) return false;
                std::array<std::uint8_t, 2U> bytes{};
                if (!guestMemory.readBytes(base + index * 2U, bytes)) return false;
                value = static_cast<std::uint16_t>(bytes[0] |
                    (static_cast<std::uint16_t>(bytes[1]) << 8U));
                return true;
            };
            std::uint16_t firstNeedle = 0U;
            if (!readUnit(needle, 0U, firstNeedle)) {
                environment.setLastError(kCrtErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            if (firstNeedle == 0U) {
                setReturnValue(state, haystack);
                return true;
            }
            for (std::uint64_t start = 0U; start < kMaximumStringLength; ++start) {
                std::uint16_t firstHay = 0U;
                if (!readUnit(haystack, start, firstHay)) {
                    environment.setLastError(kCrtErrorNoAccess);
                    setReturnValue(state, 0U);
                    return true;
                }
                if (firstHay == 0U) {
                    setReturnValue(state, 0U);
                    return true;
                }
                if (firstHay != firstNeedle) continue;
                for (std::uint64_t offset = 1U; offset < kMaximumStringLength; ++offset) {
                    std::uint16_t h = 0U, n = 0U;
                    if (!readUnit(haystack, start + offset, h) ||
                        !readUnit(needle, offset, n)) {
                        environment.setLastError(kCrtErrorNoAccess);
                        setReturnValue(state, 0U);
                        return true;
                    }
                    if (n == 0U) {
                        setReturnValue(state, haystack + start * 2U);
                        return true;
                    }
                    if (h != n || h == 0U) break;
                }
            }
            setReturnValue(state, 0U);
            return true;
        }},
        {"__getmainargs", [&environment, &memoryManager, executionContext](
            CpuState64& state, Memory64& guestMemory) {
            const auto argcAddress = argument(state, 0U);
            const auto argvAddress = argument(state, 1U);
            const auto envpAddress = argument(state, 2U);
            if (executionContext == nullptr ||
                executionContext->executablePath.empty() ||
                argcAddress == 0U || argvAddress == 0U || envpAddress == 0U ||
                !guestMemory.canWrite(argcAddress, sizeof(std::uint32_t)) ||
                !guestMemory.canWrite(argvAddress, sizeof(std::uint64_t)) ||
                !guestMemory.canWrite(envpAddress, sizeof(std::uint64_t)) ||
                executionContext->commandLineArguments.size() >=
                    static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
                environment.setLastError(kCrtErrorNoAccess);
                setReturnValue(state, static_cast<std::uint64_t>(-1LL));
                return true;
            }

            std::vector<std::string> arguments;
            std::uint64_t stringBytes = 0U;
            try {
                arguments.reserve(executionContext->commandLineArguments.size() + 1U);
                arguments.push_back(executionContext->executablePath);
                for (const auto& value : executionContext->commandLineArguments) {
                    if (value.find('\0') != std::string::npos ||
                        value.size() >= kMaximumStringLength ||
                        stringBytes > kMaximumStringLength - value.size() - 1U) {
                        environment.setLastError(kCrtErrorNoAccess);
                        setReturnValue(state, static_cast<std::uint64_t>(-1LL));
                        return true;
                    }
                    arguments.push_back(value);
                    stringBytes += static_cast<std::uint64_t>(value.size()) + 1U;
                }
                stringBytes += static_cast<std::uint64_t>(
                    executionContext->executablePath.size()) + 1U;
            } catch (...) {
                environment.setLastError(kErrorNotEnoughMemory);
                setReturnValue(state, static_cast<std::uint64_t>(-1LL));
                return true;
            }

            const auto argc = static_cast<std::uint32_t>(arguments.size());
            const auto pointerBytes = (static_cast<std::uint64_t>(argc) + 2U) *
                sizeof(std::uint64_t);
            if (stringBytes > kMaximumStringLength ||
                pointerBytes > kMaximumStringLength ||
                stringBytes > kMaximumStringLength - pointerBytes) {
                environment.setLastError(kCrtErrorNoAccess);
                setReturnValue(state, static_cast<std::uint64_t>(-1LL));
                return true;
            }
            const auto allocationSize = pointerBytes + stringBytes;
            std::uint64_t block = 0U;
            std::uint32_t error = 0U;
            if (!memoryManager.heapAlloc(memoryManager.processHeapHandle(), 0U,
                    allocationSize, block, error)) {
                environment.setLastError(error);
                setReturnValue(state, static_cast<std::uint64_t>(-1LL));
                return true;
            }

            bool initialized = true;
            auto stringAddress = block + pointerBytes;
            for (std::size_t index = 0U; index < arguments.size() && initialized; ++index) {
                const auto& value = arguments[index];
                std::vector<std::uint8_t> bytes;
                try {
                    bytes.reserve(value.size() + 1U);
                    for (const char character : value) {
                        bytes.push_back(static_cast<std::uint8_t>(
                            static_cast<unsigned char>(character)));
                    }
                    bytes.push_back(0U);
                } catch (...) {
                    initialized = false;
                    error = kErrorNotEnoughMemory;
                    break;
                }
                initialized = guestMemory.write64(
                    block + static_cast<std::uint64_t>(index) * sizeof(std::uint64_t),
                    stringAddress) && guestMemory.writeBytes(stringAddress, bytes);
                stringAddress += static_cast<std::uint64_t>(bytes.size());
            }
            const auto envpPointer = block +
                (static_cast<std::uint64_t>(argc) + 1U) * sizeof(std::uint64_t);
            const std::array<std::uint8_t, sizeof(std::uint32_t)> argcBytes{
                static_cast<std::uint8_t>(argc),
                static_cast<std::uint8_t>(argc >> 8U),
                static_cast<std::uint8_t>(argc >> 16U),
                static_cast<std::uint8_t>(argc >> 24U)};
            initialized = initialized &&
                guestMemory.write64(
                    block + static_cast<std::uint64_t>(argc) * sizeof(std::uint64_t),
                    0U) &&
                guestMemory.write64(envpPointer, 0U) &&
                guestMemory.writeBytes(argcAddress, argcBytes) &&
                guestMemory.write64(argvAddress, block) &&
                guestMemory.write64(envpAddress, envpPointer);
            if (!initialized) {
                static_cast<void>(memoryManager.heapFree(
                    memoryManager.processHeapHandle(), 0U, block, error));
                environment.setLastError(error == 0U ? kCrtErrorNoAccess : error);
                setReturnValue(state, static_cast<std::uint64_t>(-1LL));
                return true;
            }
            setReturnValue(state, 0U);
            return true;
        }}
    }};

    const bool hadModule = registry.hasModule("msvcrt.dll");
    std::array<bool, kCrtWin32Api64Count> dispatcherAdded{};
    std::array<bool, kCrtWin32Api64Count> registryAdded{};
    std::array<bool, 3U> dataRegistryAdded{};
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
        for (std::size_t index = 0U; index < dataNames.size(); ++index) {
            if (dataRegistryAdded[index]) {
                const std::array<std::uint64_t, 3U> addresses{
                    dataBase, dataBase + 8U, dataBase + 12U};
                static_cast<void>(registry.unregisterFunction(
                    "msvcrt.dll", dataNames[index], addresses[index]));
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
        const std::array<std::uint64_t, 3U> dataAddresses{
            dataBase, dataBase + 8U, dataBase + 12U};
        for (std::size_t index = 0U; index < dataNames.size(); ++index) {
            dataRegistryAdded[index] = registry.registerData(
                "msvcrt.dll", dataNames[index], dataAddresses[index]);
            if (!dataRegistryAdded[index]) throw 0;
        }
    } catch (...) {
        rollback();
        result.error = "Could not register x64 C runtime APIs; changes were rolled back";
        return result;
    }

    mapping.active = false;
    dataMapping.active = false;
    result.success = true;
    result.apiCount = definitions.size();
    return result;
}

} // namespace wincompat::runtime
