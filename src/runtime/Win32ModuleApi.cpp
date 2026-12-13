#include "wincompat/runtime/Win32ModuleApi.hpp"

#include "wincompat/runtime/ImportBinder.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace wincompat::runtime {
namespace {

using cpu::CpuState32;
using cpu::Memory32;
using cpu::MemoryPermissions;
using cpu::Register32;
using cpu::Stack32;

constexpr std::uint32_t kThunkStride = 16U;
constexpr std::uint32_t kThunkBytes =
    static_cast<std::uint32_t>(kModuleWin32ApiCount) * kThunkStride;
constexpr std::uint16_t kImageFileDll = 0x2000U;
constexpr std::uint32_t kBuiltinKernel32Handle = 0x7FFB0000U;
constexpr std::uint32_t kBuiltinKernelbaseHandle = 0x7FFC0000U;
constexpr std::uint32_t kMaximumAnsiStringLength = 1024U;
constexpr std::size_t kMaximumRegisteredModules = 128U;
constexpr std::uint32_t kSectionMemExecute = 0x20000000U;
constexpr std::uint32_t kDllProcessDetach = 0U;
constexpr std::uint32_t kDllProcessAttach = 1U;
constexpr std::uint64_t kMaximumDllEntryInstructions = 1000000U;

void setEax(CpuState32& state, std::uint32_t value) noexcept {
    state.registers[static_cast<std::size_t>(Register32::eax)] = value;
}

bool readArgument(const Memory32& memory,
                  const Stack32& stack,
                  std::size_t index,
                  std::uint32_t& value) noexcept {
    const auto address = static_cast<std::uint64_t>(stack.stackPointer()) +
        4ULL + static_cast<std::uint64_t>(index) * 4ULL;
    return address <= std::numeric_limits<std::uint32_t>::max() &&
        memory.read32(static_cast<std::uint32_t>(address), value);
}

bool readGuestAnsiString(const Memory32& memory,
                         std::uint32_t address,
                         std::string& value) {
    if (address == 0U) {
        return false;
    }
    value.clear();
    value.reserve(kMaximumAnsiStringLength);
    for (std::uint32_t index = 0U;
         index < kMaximumAnsiStringLength; ++index) {
        const auto current =
            static_cast<std::uint64_t>(address) + index;
        if (current > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        std::uint8_t character = 0U;
        if (!memory.read8(static_cast<std::uint32_t>(current), character)) {
            return false;
        }
        if (character == 0U) {
            return !value.empty();
        }
        if (character < 0x20U || character > 0x7EU) {
            return false;
        }
        value.push_back(static_cast<char>(character));
    }
    return false;
}


bool readGuestWideString(const Memory32& memory,
                         std::uint32_t address,
                         std::string& value) {
    value.clear();
    if (address == 0U) {
        return false;
    }
    try {
        for (std::uint32_t index = 0U; index < kMaximumAnsiStringLength; ++index) {
            const auto current = static_cast<std::uint64_t>(address) +
                static_cast<std::uint64_t>(index) * 2ULL;
            if (current + 1ULL > std::numeric_limits<std::uint32_t>::max()) {
                value.clear();
                return false;
            }
            std::uint8_t low = 0U;
            std::uint8_t high = 0U;
            if (!memory.read8(static_cast<std::uint32_t>(current), low) ||
                !memory.read8(static_cast<std::uint32_t>(current + 1ULL), high)) {
                value.clear();
                return false;
            }
            const auto unit = static_cast<std::uint16_t>(
                static_cast<std::uint16_t>(low) |
                (static_cast<std::uint16_t>(high) << 8U));
            if (unit == 0U) {
                return !value.empty();
            }
            std::uint32_t point = unit;
            if (unit >= 0xD800U && unit <= 0xDBFFU) {
                if (index + 1U >= kMaximumAnsiStringLength) {
                    value.clear();
                    return false;
                }
                std::uint8_t nextLow = 0U;
                std::uint8_t nextHigh = 0U;
                if (!memory.read8(static_cast<std::uint32_t>(current + 2ULL), nextLow) ||
                    !memory.read8(static_cast<std::uint32_t>(current + 3ULL), nextHigh)) {
                    value.clear();
                    return false;
                }
                const auto next = static_cast<std::uint16_t>(
                    static_cast<std::uint16_t>(nextLow) |
                    (static_cast<std::uint16_t>(nextHigh) << 8U));
                if (next < 0xDC00U || next > 0xDFFFU) {
                    value.clear();
                    return false;
                }
                point = 0x10000U +
                    ((static_cast<std::uint32_t>(unit) - 0xD800U) << 10U) +
                    (static_cast<std::uint32_t>(next) - 0xDC00U);
                ++index;
            } else if (unit >= 0xDC00U && unit <= 0xDFFFU) {
                value.clear();
                return false;
            }
            if (point <= 0x7FU) {
                value.push_back(static_cast<char>(point));
            } else if (point <= 0x7FFU) {
                value.push_back(static_cast<char>(0xC0U | (point >> 6U)));
                value.push_back(static_cast<char>(0x80U | (point & 0x3FU)));
            } else if (point <= 0xFFFFU) {
                value.push_back(static_cast<char>(0xE0U | (point >> 12U)));
                value.push_back(static_cast<char>(0x80U | ((point >> 6U) & 0x3FU)));
                value.push_back(static_cast<char>(0x80U | (point & 0x3FU)));
            } else {
                value.push_back(static_cast<char>(0xF0U | (point >> 18U)));
                value.push_back(static_cast<char>(0x80U | ((point >> 12U) & 0x3FU)));
                value.push_back(static_cast<char>(0x80U | ((point >> 6U) & 0x3FU)));
                value.push_back(static_cast<char>(0x80U | (point & 0x3FU)));
            }
        }
    } catch (...) {
        value.clear();
        return false;
    }
    value.clear();
    return false;
}

struct Definition {
    const char* name;
    std::uint32_t cleanup;
    GuestApiHandler handler;
};

bool parseForwarder(std::string_view forwarder,
                     std::string& moduleName,
                     pe::ImportedSymbol& symbol) {
    try {
        if (forwarder.empty() || forwarder.size() > 1024U) {
            return false;
        }

        std::size_t separator = std::string_view::npos;
        for (std::size_t index = 0U; index + 5U <= forwarder.size(); ++index) {
            if (forwarder[index] != '.') {
                continue;
            }
            const auto matchesDll =
                std::tolower(static_cast<unsigned char>(forwarder[index + 1U])) == 'd' &&
                std::tolower(static_cast<unsigned char>(forwarder[index + 2U])) == 'l' &&
                std::tolower(static_cast<unsigned char>(forwarder[index + 3U])) == 'l' &&
                forwarder[index + 4U] == '.';
            if (matchesDll) {
                separator = index + 4U;
                break;
            }
        }
        if (separator == std::string_view::npos) {
            separator = forwarder.find('.');
        }
        if (separator == std::string_view::npos ||
            separator == 0U || separator + 1U >= forwarder.size()) {
            return false;
        }

        const auto modulePart = forwarder.substr(0U, separator);
        const auto procedurePart = forwarder.substr(separator + 1U);
        if (modulePart.empty() || modulePart.size() > 260U ||
            modulePart.find_first_of("/\\:") != std::string_view::npos ||
            procedurePart.empty() || procedurePart.size() > 1024U) {
            return false;
        }

        moduleName.assign(modulePart);
        const bool hasDllExtension = moduleName.size() >= 4U &&
            std::tolower(static_cast<unsigned char>(
                moduleName[moduleName.size() - 4U])) == '.' &&
            std::tolower(static_cast<unsigned char>(
                moduleName[moduleName.size() - 3U])) == 'd' &&
            std::tolower(static_cast<unsigned char>(
                moduleName[moduleName.size() - 2U])) == 'l' &&
            std::tolower(static_cast<unsigned char>(
                moduleName[moduleName.size() - 1U])) == 'l';
        if (!hasDllExtension) {
            moduleName.append(".dll");
        }

        symbol = pe::ImportedSymbol{};
        if (procedurePart.front() == '#') {
            if (procedurePart.size() == 1U) {
                return false;
            }
            std::uint32_t ordinal = 0U;
            for (std::size_t index = 1U; index < procedurePart.size(); ++index) {
                const auto character =
                    static_cast<unsigned char>(procedurePart[index]);
                if (character < static_cast<unsigned char>('0') ||
                    character > static_cast<unsigned char>('9')) {
                    return false;
                }
                ordinal = ordinal * 10U +
                    static_cast<std::uint32_t>(
                        character - static_cast<unsigned char>('0'));
                if (ordinal > 0xFFFFU) {
                    return false;
                }
            }
            if (ordinal == 0U) {
                return false;
            }
            symbol.byOrdinal = true;
            symbol.ordinal = static_cast<std::uint16_t>(ordinal);
        } else {
            for (const char rawCharacter : procedurePart) {
                const auto character =
                    static_cast<unsigned char>(rawCharacter);
                if (character < 0x20U || character > 0x7EU) {
                    return false;
                }
            }
            symbol.name.assign(procedurePart);
        }
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace

GuestModuleManager::GuestModuleManager(
    cpu::Memory32& memory,
    VirtualFileSystem& fileSystem,
    ApiRegistry& registry) noexcept
    : memory_(&memory), fileSystem_(&fileSystem), registry_(&registry) {}

std::string GuestModuleManager::moduleNameFromPath(std::string_view path) {
    const auto separator = path.find_last_of("/\\");
    const auto name = separator == std::string_view::npos
        ? path
        : path.substr(separator + 1U);
    std::string normalized;
    normalized.reserve(name.size());
    for (const char raw : name) {
        normalized.push_back(static_cast<char>(
            std::tolower(static_cast<unsigned char>(raw))));
    }
    return normalized;
}

const GuestModuleManager::LoadedModule* GuestModuleManager::findByHandle(
    std::uint32_t handle) const noexcept {
    for (const auto& module : modules_) {
        if (module.image.imageBase == handle) {
            return &module;
        }
    }
    return nullptr;
}

const GuestModuleManager::LoadedModule* GuestModuleManager::findByName(
    std::string_view moduleName) const {
    const auto name = moduleNameFromPath(moduleName);
    for (const auto& module : modules_) {
        if (module.name == name || module.path == moduleName) {
            return &module;
        }
    }
    return nullptr;
}

bool GuestModuleManager::mapImage(
    std::span<const std::uint8_t> file,
    const pe::ImageMetadata& metadata,
    pe::LoadedImage32& loaded,
    std::uint32_t& error) {
    if (memory_ == nullptr) {
        error = kErrorBadExeFormat;
        return false;
    }

    loaded = pe::loadPE32(file, *memory_);
    if (loaded.valid) {
        return true;
    }

    const bool hasRelocations =
        metadata.dataDirectories.size() > 5U &&
        metadata.dataDirectories[5U].address != 0U &&
        metadata.dataDirectories[5U].size != 0U;
    if (!hasRelocations) {
        error = kErrorBadExeFormat;
        return false;
    }

    constexpr std::uint32_t kFirstFallbackBase = 0x50000000U;
    constexpr std::uint32_t kLastFallbackBase = 0x6F000000U;
    constexpr std::uint32_t kAllocationGranularity = 0x10000U;
    for (std::uint64_t candidate = kFirstFallbackBase;
         candidate <= kLastFallbackBase;
         candidate += kAllocationGranularity) {
        loaded = pe::loadPE32(
            file, *memory_,
            pe::PE32LoadOptions{
                static_cast<std::uint32_t>(candidate)
            });
        if (loaded.valid) {
            return true;
        }
    }
    error = kErrorBadExeFormat;
    return false;
}

void GuestModuleManager::rollbackImage(
    const pe::ImageMetadata& metadata,
    const pe::LoadedImage32& loaded) noexcept {
    if (memory_ == nullptr || !loaded.valid) {
        return;
    }
    static_cast<void>(memory_->unmap(
        loaded.imageBase, metadata.sizeOfHeaders));
    for (const auto& section : loaded.sections) {
        if (section.mappedSize != 0U) {
            static_cast<void>(memory_->unmap(
                section.base, section.mappedSize));
        }
    }
}

bool GuestModuleManager::loadLibrary(
    std::string_view path,
    std::uint32_t& moduleHandle,
    std::uint32_t& error) {
    moduleHandle = 0U;
    error = 0U;
    if (unloading_ || dllEntryCallbackActive_) {
        error = 170U; // ERROR_BUSY: loader re-entry from DllMain is not modeled.
        return false;
    }
    std::vector<std::string> transactionModules;
    std::vector<std::string> attachedModules;
    const auto detachAttachedModules = [this, &attachedModules]() {
        for (auto attached = attachedModules.rbegin();
             attached != attachedModules.rend(); ++attached) {
            const auto* loaded = findByName(*attached);
            if (loaded == nullptr) {
                continue;
            }
            bool ignoredAccepted = true;
            std::uint32_t ignoredError = 0U;
            dllEntryCallbackActive_ = true;
            static_cast<void>(runDllEntryPoint(
                *loaded, kDllProcessDetach,
                ignoredAccepted, ignoredError));
            dllEntryCallbackActive_ = false;
        }
        attachedModules.clear();
    };

    const auto rollbackTransaction = [this, &transactionModules]() {
        for (auto module = transactionModules.rbegin();
             module != transactionModules.rend(); ++module) {
            rollbackLoadedModule(*module);
        }
    };

    try {
        if (!loadLibraryInternal(
                path, moduleHandle, error, transactionModules)) {
            rollbackTransaction();
            moduleHandle = 0U;
            return false;
        }

        // All modules are staged before resolving forwarders. This lets a
        // forwarder traverse chains and cycles across the complete graph.
        for (const auto& moduleName : transactionModules) {
            const auto* module = findByName(moduleName);
            if (module == nullptr) {
                error = kErrorModuleNotFound;
                rollbackTransaction();
                moduleHandle = 0U;
                return false;
            }

            for (const auto& exported : module->exports) {
                if (!exported.forwarded) {
                    continue;
                }

                pe::ImportedSymbol lookup{};
                if (!exported.names.empty()) {
                    lookup.name = exported.names.front();
                } else if (exported.ordinal != 0U &&
                           exported.ordinal <= 0xFFFFU) {
                    lookup.byOrdinal = true;
                    lookup.ordinal =
                        static_cast<std::uint16_t>(exported.ordinal);
                } else {
                    continue;
                }

                std::vector<std::string> resolutionPath;
                std::uint32_t address = 0U;
                if (!resolveExportAddress(
                        module->name, lookup, address, error,
                        resolutionPath)) {
                    rollbackTransaction();
                    moduleHandle = 0U;
                    return false;
                }

                for (const auto& name : exported.names) {
                    if (!registry_->registerFunction(
                            module->name, name, address)) {
                        error = kErrorBadExeFormat;
                        rollbackTransaction();
                        moduleHandle = 0U;
                        return false;
                    }
                }
                if (exported.ordinal != 0U &&
                    exported.ordinal <= 0xFFFFU &&
                    !registry_->registerOrdinal(
                        module->name,
                        static_cast<std::uint16_t>(exported.ordinal),
                        address)) {
                    error = kErrorBadExeFormat;
                    rollbackTransaction();
                    moduleHandle = 0U;
                    return false;
                }
            }
        }

        // Only bind IATs after every module's forwarded exports have been
        // registered, so import descriptors can target a forwarded symbol.
        for (const auto& moduleName : transactionModules) {
            const auto* module = findByName(moduleName);
            if (module == nullptr) {
                error = kErrorModuleNotFound;
                rollbackTransaction();
                moduleHandle = 0U;
                return false;
            }
            const auto bound = bindPE32Imports(
                module->file, module->image, *registry_, *memory_);
            if (!bound.valid) {
                error = kErrorProcedureNotFound;
                for (const auto& unresolved : bound.unresolved) {
                    if (unresolved.reason ==
                        ApiLookupStatus::moduleNotRegistered) {
                        error = kErrorModuleNotFound;
                        break;
                    }
                }
                rollbackTransaction();
                moduleHandle = 0U;
                return false;
            }
        }

        attachedModules.reserve(transactionModules.size());
        // Dependencies are staged after their importer, so attach in
        // reverse transaction order. A failed attach detaches modules that
        // already accepted PROCESS_ATTACH before rolling the transaction back.
        for (auto moduleName = transactionModules.rbegin();
             moduleName != transactionModules.rend(); ++moduleName) {
            const auto* loaded = findByName(*moduleName);
            if (loaded == nullptr) {
                error = kErrorModuleNotFound;
                detachAttachedModules();
                rollbackTransaction();
                moduleHandle = 0U;
                return false;
            }
            bool accepted = true;
            dllEntryCallbackActive_ = true;
            const bool entrySucceeded = runDllEntryPoint(
                *loaded, kDllProcessAttach, accepted, error);
            dllEntryCallbackActive_ = false;
            if (!entrySucceeded || !accepted) {
                if (error == 0U) {
                    error = kErrorDllInitFailed;
                }
                detachAttachedModules();
                rollbackTransaction();
                moduleHandle = 0U;
                return false;
            }
            if (loaded->image.hasEntryPoint) {
                attachedModules.push_back(*moduleName);
            }
        }
    } catch (...) {
        error = 8U;
        detachAttachedModules();
        rollbackTransaction();
        moduleHandle = 0U;
        return false;
    }

    if (moduleHandle != kBuiltinKernel32Handle &&
        moduleHandle != kBuiltinKernelbaseHandle) {
        const auto loaded = std::find_if(
            modules_.begin(), modules_.end(),
            [moduleHandle](const LoadedModule& module) {
                return module.image.imageBase == moduleHandle;
            });
        if (loaded == modules_.end()) {
            error = kErrorModuleNotFound;
            moduleHandle = 0U;
            return false;
        }
        if (loaded->referenceCount ==
            std::numeric_limits<std::uint32_t>::max()) {
            error = 534U; // ERROR_ARITHMETIC_OVERFLOW
            moduleHandle = 0U;
            return false;
        }
        ++loaded->referenceCount;
    }
    if (!transactionModules.empty()) {
        notifyModuleListChanged();
    }
    return true;
}

bool GuestModuleManager::freeLibrary(
    std::uint32_t moduleHandle,
    std::uint32_t& error) {
    error = 0U;
    if (moduleHandle == kBuiltinKernel32Handle ||
        moduleHandle == kBuiltinKernelbaseHandle) {
        return true;
    }
    if (unloading_ || dllEntryCallbackActive_) {
        error = 170U; // ERROR_BUSY
        return false;
    }

    auto target = std::find_if(
        modules_.begin(), modules_.end(),
        [moduleHandle](const LoadedModule& module) {
            return module.image.imageBase == moduleHandle;
        });
    if (target == modules_.end() || target->referenceCount == 0U) {
        error = kErrorInvalidHandle;
        return false;
    }

    if (target->pinned) {
        return true;
    }
    --target->referenceCount;
    std::vector<std::string> unloadOrder;
    try {
        // Explicit LoadLibrary references are roots. Dependencies stay mapped
        // while reachable from any live root, including across cycles.
        std::vector<std::uint8_t> reachable(modules_.size(), 0U);
        std::vector<std::size_t> pending;
        pending.reserve(modules_.size());
        for (std::size_t index = 0U; index < modules_.size(); ++index) {
            if (modules_[index].referenceCount != 0U) {
                reachable[index] = 1U;
                pending.push_back(index);
            }
        }
        while (!pending.empty()) {
            const auto current = pending.back();
            pending.pop_back();
            for (const auto& dependencyName : modules_[current].dependencies) {
                const auto dependency = std::find_if(
                    modules_.begin(), modules_.end(),
                    [&dependencyName](const LoadedModule& module) {
                        return module.name == dependencyName;
                    });
                if (dependency == modules_.end()) {
                    continue;
                }
                const auto dependencyIndex = static_cast<std::size_t>(
                    std::distance(modules_.begin(), dependency));
                if (reachable[dependencyIndex] == 0U) {
                    reachable[dependencyIndex] = 1U;
                    pending.push_back(dependencyIndex);
                }
            }
        }

        // Unload importers before dependencies so their detach callbacks can
        // still use those images. Unreachable cycles are broken deterministically.
        std::vector<std::uint8_t> remaining(modules_.size(), 0U);
        std::size_t remainingCount = 0U;
        for (std::size_t index = 0U; index < modules_.size(); ++index) {
            if (reachable[index] == 0U) {
                remaining[index] = 1U;
                ++remainingCount;
            }
        }
        unloadOrder.reserve(remainingCount);
        while (remainingCount != 0U) {
            std::size_t selected = modules_.size();
            for (std::size_t candidate = 0U;
                 candidate < modules_.size(); ++candidate) {
                if (remaining[candidate] == 0U) {
                    continue;
                }
                bool hasRemainingImporter = false;
                for (std::size_t importer = 0U;
                     importer < modules_.size(); ++importer) {
                    if (remaining[importer] == 0U || importer == candidate) {
                        continue;
                    }
                    if (std::find(
                            modules_[importer].dependencies.begin(),
                            modules_[importer].dependencies.end(),
                            modules_[candidate].name) !=
                        modules_[importer].dependencies.end()) {
                        hasRemainingImporter = true;
                        break;
                    }
                }
                if (!hasRemainingImporter) {
                    selected = candidate;
                    break;
                }
            }
            if (selected == modules_.size()) {
                for (std::size_t index = 0U;
                     index < modules_.size(); ++index) {
                    if (remaining[index] != 0U) {
                        selected = index;
                        break;
                    }
                }
            }
            unloadOrder.push_back(modules_[selected].name);
            remaining[selected] = 0U;
            --remainingCount;
        }
    } catch (...) {
        ++target->referenceCount;
        error = 8U;
        return false;
    }

    unloading_ = true;
    // Keep every image mapped until all unreachable DLLs have received detach.
    for (const auto& name : unloadOrder) {
        const auto module = std::find_if(
            modules_.begin(), modules_.end(),
            [&name](const LoadedModule& candidate) {
                return candidate.name == name;
            });
        if (module != modules_.end()) {
            bool ignoredAccepted = true;
            std::uint32_t ignoredError = 0U;
            static_cast<void>(runDllEntryPoint(
                *module, kDllProcessDetach,
                ignoredAccepted, ignoredError));
        }
    }
    for (const auto& name : unloadOrder) {
        rollbackLoadedModule(name);
    }
    unloading_ = false;
    if (!unloadOrder.empty()) {
        notifyModuleListChanged();
    }
    return true;
}

bool GuestModuleManager::loadLibraryInternal(
    std::string_view path,
    std::uint32_t& moduleHandle,
    std::uint32_t& error,
    std::vector<std::string>& transactionModules) {
    moduleHandle = 0U;
    error = 0U;
    if (memory_ == nullptr || fileSystem_ == nullptr || registry_ == nullptr) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    const auto requestedName = moduleNameFromPath(path);
    if (requestedName == "kernel32.dll") {
        moduleHandle = kBuiltinKernel32Handle;
        return true;
    }
    if (requestedName == "kernelbase.dll") {
        moduleHandle = kBuiltinKernelbaseHandle;
        return true;
    }

    std::vector<std::uint8_t> file;
    std::string normalizedPath;
    if (!fileSystem_->readWholeFile(path, file, normalizedPath)) {
        error = kErrorModuleNotFound;
        return false;
    }

    const auto moduleName = moduleNameFromPath(normalizedPath);
    if (moduleName.empty()) {
        error = kErrorModuleNotFound;
        return false;
    }
    if (const auto* existing = findByName(moduleName)) {
        moduleHandle = existing->image.imageBase;
        return true;
    }
    if (registry_->hasModule(moduleName)) {
        error = kErrorModuleNotFound;
        return false;
    }
    if (modules_.size() >= kMaximumRegisteredModules) {
        error = 8U;
        return false;
    }

    const auto metadata = pe::loadMetadata(file);
    if (!metadata.valid ||
        metadata.image.architecture != pe::Architecture::x86 ||
        (metadata.image.fileCharacteristics & kImageFileDll) == 0U) {
        error = kErrorBadExeFormat;
        return false;
    }

    const auto exports = pe::loadExports(file, metadata.image);
    const auto imports = pe::loadImports(file, metadata.image);
    if (!exports.valid || !imports.valid) {
        error = kErrorBadExeFormat;
        return false;
    }

    for (const auto& exported : exports.symbols) {
        if (exported.forwarded) {
            std::string targetModule;
            pe::ImportedSymbol targetSymbol{};
            if (!parseForwarder(
                    exported.forwarder, targetModule, targetSymbol)) {
                error = kErrorBadExeFormat;
                return false;
            }
        }
    }

    pe::LoadedImage32 loaded{};
    if (!mapImage(file, metadata.image, loaded, error)) {
        return false;
    }

    if (!registry_->registerModule(moduleName)) {
        rollbackImage(metadata.image, loaded);
        error = kErrorModuleNotFound;
        return false;
    }

    bool exportsRegistered = true;
    for (const auto& exported : exports.symbols) {
        if (exported.forwarded) {
            continue;
        }
        const auto address64 =
            static_cast<std::uint64_t>(loaded.imageBase) +
            exported.functionRva;
        if (address64 > std::numeric_limits<std::uint32_t>::max()) {
            exportsRegistered = false;
            break;
        }
        const auto address = static_cast<std::uint32_t>(address64);
        for (const auto& name : exported.names) {
            if (!registry_->registerFunction(moduleName, name, address)) {
                exportsRegistered = false;
                break;
            }
        }
        if (!exportsRegistered) {
            break;
        }
        if (exported.ordinal != 0U && exported.ordinal <= 0xFFFFU &&
            !registry_->registerOrdinal(
                moduleName, static_cast<std::uint16_t>(exported.ordinal),
                address)) {
            exportsRegistered = false;
            break;
        }
    }

    if (!exportsRegistered) {
        static_cast<void>(registry_->unregisterModule(moduleName));
        rollbackImage(metadata.image, loaded);
        error = kErrorBadExeFormat;
        return false;
    }

    try {
        LoadedModule record{};
        record.name = moduleName;
        record.path = normalizedPath;
        record.image = loaded;
        record.metadata = metadata.image;
        record.file = std::move(file);
        record.sizeOfHeaders = metadata.image.sizeOfHeaders;
        record.exports = exports.symbols;
        modules_.push_back(std::move(record));
        try {
            transactionModules.push_back(moduleName);
        } catch (...) {
            modules_.pop_back();
            throw;
        }
    } catch (...) {
        static_cast<void>(registry_->unregisterModule(moduleName));
        rollbackImage(metadata.image, loaded);
        error = 8U;
        return false;
    }

    const auto loadDependency = [this, &moduleName, &normalizedPath,
                                 &transactionModules, &error](
        std::string_view requestedDependency) {
        auto dependencyName = moduleNameFromPath(requestedDependency);
        if (dependencyName.empty() || dependencyName.size() > 260U ||
            dependencyName.find_first_of("/\\:") != std::string::npos) {
            error = kErrorBadExeFormat;
            return false;
        }
        if (dependencyName != "kernel32.dll" &&
            dependencyName != "kernelbase.dll" &&
            !dependencyName.ends_with(".dll")) {
            dependencyName.append(".dll");
        }

        const auto linkDependency = [this, &moduleName, &error](
            std::string_view requestedName) {
            const auto dependency = findByName(requestedName);
            if (dependency == nullptr) {
                return true; // Built-in kernel32/kernelbase pseudo modules.
            }
            const auto importer = std::find_if(
                modules_.begin(), modules_.end(),
                [&moduleName](const LoadedModule& module) {
                    return module.name == moduleName;
                });
            if (importer == modules_.end()) {
                error = kErrorModuleNotFound;
                return false;
            }
            if (std::find(
                    importer->dependencies.begin(),
                    importer->dependencies.end(), dependency->name) ==
                importer->dependencies.end()) {
                try {
                    importer->dependencies.push_back(dependency->name);
                } catch (...) {
                    error = 8U;
                    return false;
                }
            }
            return true;
        };

        if (findByName(dependencyName) != nullptr) {
            return linkDependency(dependencyName);
        }
        if (registry_->hasModule(dependencyName)) {
            return true;
        }

        std::string siblingPath;
        const auto separator = normalizedPath.find_last_of('/');
        if (separator != std::string::npos) {
            siblingPath = normalizedPath.substr(0U, separator + 1U);
            siblingPath.append(dependencyName);
        }

        std::vector<std::uint8_t> dependencyBytes;
        std::string dependencyNormalizedPath;
        std::string dependencyPath;
        if (!siblingPath.empty() &&
            fileSystem_->readWholeFile(
                siblingPath, dependencyBytes, dependencyNormalizedPath)) {
            dependencyPath = siblingPath;
        } else if (fileSystem_->readWholeFile(
                       dependencyName,
                       dependencyBytes,
                       dependencyNormalizedPath)) {
            dependencyPath = dependencyName;
        } else {
            error = kErrorModuleNotFound;
            return false;
        }

        std::uint32_t dependencyHandle = 0U;
        std::uint32_t dependencyError = 0U;
        if (!loadLibraryInternal(
                dependencyPath, dependencyHandle, dependencyError,
                transactionModules)) {
            error = dependencyError;
            return false;
        }
        return linkDependency(dependencyName);
    };

    // Load all modules referenced by forwarder strings, not just those listed
    // in the normal import directory.
    for (const auto& exported : exports.symbols) {
        if (!exported.forwarded) {
            continue;
        }
        std::string targetModule;
        pe::ImportedSymbol targetSymbol{};
        if (!parseForwarder(
                exported.forwarder, targetModule, targetSymbol) ||
            !loadDependency(targetModule)) {
            if (error == 0U) {
                error = kErrorBadExeFormat;
            }
            return false;
        }
    }

    for (const auto& importedModule : imports.modules) {
        if (!loadDependency(importedModule.name)) {
            return false;
        }
    }

    moduleHandle = loaded.imageBase;
    return true;
}

void GuestModuleManager::rollbackLoadedModule(
    std::string_view moduleName) noexcept {
    const auto found = std::find_if(
        modules_.begin(), modules_.end(),
        [moduleName](const LoadedModule& module) {
            return module.name == moduleName;
        });
    if (found == modules_.end()) {
        return;
    }

    if (memory_ != nullptr) {
        static_cast<void>(memory_->unmap(
            found->image.imageBase, found->sizeOfHeaders));
        for (const auto& section : found->image.sections) {
            if (section.mappedSize != 0U) {
                static_cast<void>(memory_->unmap(
                    section.base, section.mappedSize));
            }
        }
    }
    if (registry_ != nullptr) {
        static_cast<void>(registry_->unregisterModule(found->name));
    }
    modules_.erase(found);
}

bool GuestModuleManager::configureDllEntryExecution(
    cpu::Stack32& stack,
    const GuestApiDispatcher& dispatcher,
    std::uint64_t instructionLimit) noexcept {
    if (memory_ == nullptr || !stack.valid() ||
        !stack.usesMemory(*memory_) || instructionLimit == 0U ||
        instructionLimit > kMaximumDllEntryInstructions) {
        return false;
    }
    dllEntryStack_ = &stack;
    dllEntryDispatcher_ = &dispatcher;
    dllEntryInstructionLimit_ = instructionLimit;
    return true;
}

bool GuestModuleManager::runDllEntryPoint(
    const LoadedModule& module,
    std::uint32_t reason,
    bool& accepted,
    std::uint32_t& error) noexcept {
    constexpr std::uint32_t kDllEntryReturnAddress = 0xFFFFFFFEU;
    accepted = true;
    error = 0U;
    if (!module.image.hasEntryPoint) {
        return true;
    }
    if (memory_ == nullptr || dllEntryStack_ == nullptr ||
        dllEntryDispatcher_ == nullptr ||
        !dllEntryStack_->valid() ||
        !dllEntryStack_->usesMemory(*memory_)) {
        error = kErrorDllInitFailed;
        return false;
    }

    const pe::LoadedSection32* entrySection = nullptr;
    for (const auto& section : module.image.sections) {
        const auto sectionEnd =
            static_cast<std::uint64_t>(section.base) + section.mappedSize;
        if ((section.characteristics & kSectionMemExecute) != 0U &&
            section.base <= module.image.entryPoint &&
            static_cast<std::uint64_t>(module.image.entryPoint) < sectionEnd) {
            entrySection = &section;
            break;
        }
    }
    if (entrySection == nullptr || entrySection->mappedSize == 0U) {
        error = kErrorDllInitFailed;
        return false;
    }

    const auto savedStackPointer = dllEntryStack_->stackPointer();
    try {
        std::vector<GuestCodeRegion32> executableRegions;
        for (const auto& loaded : modules_) {
            for (const auto& section : loaded.image.sections) {
                if ((section.characteristics & kSectionMemExecute) != 0U &&
                    section.mappedSize != 0U) {
                    executableRegions.push_back(
                        GuestCodeRegion32{section.base, section.mappedSize});
                }
            }
        }
        if (executableRegions.empty() ||
            !dllEntryStack_->push32(0U) ||
            !dllEntryStack_->push32(reason) ||
            !dllEntryStack_->push32(module.image.imageBase) ||
            !dllEntryStack_->push32(kDllEntryReturnAddress)) {
            static_cast<void>(
                dllEntryStack_->setStackPointer(savedStackPointer));
            error = kErrorDllInitFailed;
            return false;
        }

        cpu::CpuState32 initialState{};
        initialState.eip = module.image.entryPoint;
        initialState.registers[
            static_cast<std::size_t>(cpu::Register32::esp)] =
            dllEntryStack_->stackPointer();

        const auto execution = run32WithApiDispatch(
            *memory_, *dllEntryStack_, executableRegions, initialState,
            *dllEntryDispatcher_, kDllEntryReturnAddress,
            dllEntryInstructionLimit_);
        const auto finalStackPointer = dllEntryStack_->stackPointer();
        const bool stackRestored =
            dllEntryStack_->setStackPointer(savedStackPointer);

        if (!execution.completed() ||
            execution.state.eip != kDllEntryReturnAddress ||
            finalStackPointer != savedStackPointer || !stackRestored) {
            error = kErrorDllInitFailed;
            return false;
        }
        accepted = execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::eax)] != 0U;
        if (!accepted) {
            error = kErrorDllInitFailed;
            return false;
        }
        return true;
    } catch (...) {
        static_cast<void>(
            dllEntryStack_->setStackPointer(savedStackPointer));
        accepted = false;
        error = kErrorDllInitFailed;
        return false;
    }
}

bool GuestModuleManager::resolveExportAddress(
    std::string_view moduleName,
    const pe::ImportedSymbol& symbol,
    std::uint32_t& address,
    std::uint32_t& error,
    std::vector<std::string>& resolutionPath) const {
    address = 0U;
    error = 0U;

    const auto normalizedModule = moduleNameFromPath(moduleName);
    if (normalizedModule.empty()) {
        error = kErrorModuleNotFound;
        return false;
    }

    std::string key;
    try {
        key = normalizedModule;
        key.push_back('!');
        if (symbol.byOrdinal) {
            key.push_back('#');
            key.append(std::to_string(symbol.ordinal));
        } else {
            key.append(symbol.name);
        }
    } catch (...) {
        error = 8U;
        return false;
    }

    if (resolutionPath.size() >= 32U ||
        std::find(resolutionPath.begin(), resolutionPath.end(), key) !=
            resolutionPath.end()) {
        error = kErrorProcedureNotFound;
        return false;
    }

    try {
        resolutionPath.push_back(key);
    } catch (...) {
        error = 8U;
        return false;
    }

    const auto popPath = [&resolutionPath]() {
        resolutionPath.pop_back();
    };

    const auto* module = findByName(normalizedModule);
    if (module == nullptr) {
        if (registry_ == nullptr) {
            error = kErrorModuleNotFound;
            popPath();
            return false;
        }
        const auto resolution = registry_->resolve(normalizedModule, symbol);
        if (resolution.status == ApiLookupStatus::found) {
            address = resolution.guestAddress;
            popPath();
            return true;
        }
        error = resolution.status == ApiLookupStatus::moduleNotRegistered
            ? kErrorModuleNotFound
            : kErrorProcedureNotFound;
        popPath();
        return false;
    }

    const auto found = std::find_if(
        module->exports.begin(), module->exports.end(),
        [&symbol](const pe::ExportedSymbol& exported) {
            return symbol.byOrdinal
                ? exported.ordinal == symbol.ordinal
                : std::find(
                    exported.names.begin(), exported.names.end(),
                    symbol.name) != exported.names.end();
        });
    if (found == module->exports.end()) {
        error = kErrorProcedureNotFound;
        popPath();
        return false;
    }

    if (found->forwarded) {
        std::string targetModule;
        pe::ImportedSymbol targetSymbol{};
        if (!parseForwarder(
                found->forwarder, targetModule, targetSymbol)) {
            error = kErrorBadExeFormat;
            popPath();
            return false;
        }
        const bool resolved = resolveExportAddress(
            targetModule, targetSymbol, address, error, resolutionPath);
        popPath();
        return resolved;
    }

    const auto address64 =
        static_cast<std::uint64_t>(module->image.imageBase) +
        found->functionRva;
    if (address64 > std::numeric_limits<std::uint32_t>::max()) {
        error = kErrorProcedureNotFound;
        popPath();
        return false;
    }
    address = static_cast<std::uint32_t>(address64);
    popPath();
    return true;
}

bool GuestModuleManager::getModuleHandle(
    std::string_view moduleName,
    std::uint32_t& moduleHandle,
    std::uint32_t& error) const {
    moduleHandle = 0U;
    error = 0U;
    const auto name = moduleNameFromPath(moduleName);
    if (name.empty()) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }
    if (const auto* module = findByName(name)) {
        moduleHandle = module->image.imageBase;
        return true;
    }
    if (registry_ != nullptr && registry_->hasModule(name)) {
        if (name == "kernel32.dll") {
            moduleHandle = kBuiltinKernel32Handle;
            return true;
        }
        if (name == "kernelbase.dll") {
            moduleHandle = kBuiltinKernelbaseHandle;
            return true;
        }
    }
    error = kErrorModuleNotFound;
    return false;
}

bool GuestModuleManager::getModuleHandleEx(
    std::uint32_t flags, std::string_view moduleName, std::uint32_t address,
    std::uint32_t& moduleHandle, std::uint32_t& error) {
    constexpr std::uint32_t kFromAddress=4U, kUnchanged=2U, kPin=1U;
    moduleHandle=0U; error=0U;
    if ((flags & ~7U)!=0U || ((flags&kPin)!=0U && (flags&kUnchanged)!=0U)) {
        error=kWin32ErrorInvalidParameter; return false;
    }
    LoadedModule* selected=nullptr;
    if ((flags&kFromAddress)!=0U) {
        const auto it=std::find_if(modules_.begin(),modules_.end(),
            [address](const LoadedModule& m) {
                const auto begin=static_cast<std::uint64_t>(m.image.imageBase);
                return static_cast<std::uint64_t>(address)>=begin &&
                    static_cast<std::uint64_t>(address)<begin+m.metadata.sizeOfImage;
            });
        if(it!=modules_.end()) selected=&*it;
    } else {
        if(moduleName.empty()){error=kWin32ErrorInvalidParameter;return false;}
        const auto normalized=moduleNameFromPath(moduleName);
        const auto it=std::find_if(modules_.begin(),modules_.end(),
            [&normalized](const LoadedModule& m){return m.name==normalized;});
        if(it!=modules_.end()) selected=&*it;
        else if(registry_!=nullptr && registry_->hasModule(normalized)) {
            if(normalized=="kernel32.dll"){moduleHandle=kBuiltinKernel32Handle;return true;}
            if(normalized=="kernelbase.dll"){moduleHandle=kBuiltinKernelbaseHandle;return true;}
        }
    }
    if(selected==nullptr){error=kErrorModuleNotFound;return false;}
    if((flags&kUnchanged)==0U) {
        if(selected->referenceCount==std::numeric_limits<std::uint32_t>::max()){
            error=534U;return false;
        }
        ++selected->referenceCount;
    }
    if((flags&kPin)!=0U) selected->pinned=true;
    moduleHandle=selected->image.imageBase;
    return true;
}

bool GuestModuleManager::getProcAddress(
    std::uint32_t moduleHandle,
    const pe::ImportedSymbol& symbol,
    std::uint32_t& procedureAddress,
    std::uint32_t& error) const noexcept {
    procedureAddress = 0U;
    error = 0U;
    if (const auto* module = findByHandle(moduleHandle)) {
        try {
            std::vector<std::string> resolutionPath;
            return resolveExportAddress(
                module->name, symbol, procedureAddress, error,
                resolutionPath);
        } catch (...) {
            error = kErrorProcedureNotFound;
            return false;
        }
    }

    std::string_view builtinName;
    if (moduleHandle == kBuiltinKernel32Handle) {
        builtinName = "kernel32.dll";
    } else if (moduleHandle == kBuiltinKernelbaseHandle) {
        builtinName = "kernelbase.dll";
    } else {
        error = kErrorProcedureNotFound;
        return false;
    }
    if (registry_ == nullptr) {
        error = kErrorProcedureNotFound;
        return false;
    }
    const auto resolution = registry_->resolve(builtinName, symbol);
    if (resolution.status != ApiLookupStatus::found) {
        error = kErrorProcedureNotFound;
        return false;
    }
    procedureAddress = resolution.guestAddress;
    return true;
}

bool GuestModuleManager::getModuleFileName(
    std::uint32_t moduleHandle,
    std::span<char> destination,
    std::uint32_t& length,
    std::uint32_t& error) const noexcept {
    length = 0U;
    error = 0U;
    if (destination.empty()) {
        error = kErrorInsufficientBuffer;
        return false;
    }

    std::string_view path;
    if (const auto* module = findByHandle(moduleHandle)) {
        path = module->path;
    } else if (moduleHandle == kBuiltinKernel32Handle) {
        path = "kernel32.dll";
    } else if (moduleHandle == kBuiltinKernelbaseHandle) {
        path = "kernelbase.dll";
    } else {
        error = kErrorInvalidHandle;
        return false;
    }

    const auto copyCount = std::min(path.size(), destination.size() - 1U);
    std::copy_n(path.begin(), copyCount, destination.begin());
    destination[copyCount] = '\0';
    length = static_cast<std::uint32_t>(copyCount);
    if (copyCount != path.size()) {
        length = static_cast<std::uint32_t>(destination.size());
        error = kErrorInsufficientBuffer;
    }
    return true;
}

std::size_t GuestModuleManager::loadedModuleCount() const noexcept {
    return modules_.size();
}

std::vector<GuestLoadedModuleInfo32>
GuestModuleManager::snapshotLoadedModules() const {
    std::vector<GuestLoadedModuleInfo32> snapshot;
    snapshot.reserve(modules_.size());
    for (const auto& module : modules_) {
        snapshot.push_back(GuestLoadedModuleInfo32{
            module.name,
            module.path,
            module.image.imageBase,
            module.image.hasEntryPoint ? module.image.entryPoint : 0U,
            module.metadata.sizeOfImage
        });
    }
    return snapshot;
}

std::vector<GuestCodeRegion32>
GuestModuleManager::snapshotExecutableCodeRegions() const {
    std::vector<GuestCodeRegion32> regions;
    for (const auto& module : modules_) {
        for (const auto& section : module.image.sections) {
            if ((section.characteristics & kSectionMemExecute) != 0U &&
                section.mappedSize != 0U) {
                regions.push_back(
                    GuestCodeRegion32{section.base, section.mappedSize});
            }
        }
    }
    return regions;
}

void GuestModuleManager::setModuleListChangedCallback(
    std::function<void()> callback) noexcept {
    moduleListChangedCallback_ = std::move(callback);
}

void GuestModuleManager::notifyModuleListChanged() noexcept {
    if (!moduleListChangedCallback_) {
        return;
    }
    try {
        moduleListChangedCallback_();
    } catch (...) {
        // Loader-list diagnostics must never unwind through guest API dispatch.
    }
}


Win32ApiInstallResult registerModuleWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    Memory32& memory,
    Win32ApiEnvironment& environment,
    GuestModuleManager& moduleManager,
    std::uint32_t thunkBase) {
    Win32ApiInstallResult result{};
    result.thunkBase = thunkBase;
    if (thunkBase % kThunkStride != 0U ||
        static_cast<std::uint64_t>(thunkBase) + kThunkBytes >
            static_cast<std::uint64_t>(
                std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
        result.error = "Module API thunk range is invalid or misaligned";
        return result;
    }

    constexpr std::array<const char*, kModuleWin32ApiCount> names{
        "LoadLibraryA", "GetModuleHandleA", "LoadLibraryW", "GetModuleHandleW",
        "GetProcAddress", "GetModuleFileNameA", "GetModuleFileNameW", "FreeLibrary",
        "GetModuleHandleExA", "GetModuleHandleExW"
    };
    for (std::size_t index = 0U; index < names.size(); ++index) {
        const auto address =
            thunkBase + static_cast<std::uint32_t>(index) * kThunkStride;
        if (dispatcher.hasHandler(address)) {
            result.error = "A module API thunk address is already registered";
            return result;
        }
        pe::ImportedSymbol symbol{};
        symbol.name = names[index];
        if (registry.resolve("kernel32.dll", symbol).status ==
                ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status ==
                ApiLookupStatus::found) {
            result.error = "A module API name is already registered";
            return result;
        }
    }

    if (!memory.map(
            thunkBase, kThunkBytes,
            MemoryPermissions{true, true, false})) {
        result.error = "Could not map module API thunk slots";
        return result;
    }
    std::vector<std::uint8_t> thunkBytes(kThunkBytes, 0x90U);
    for (std::size_t index = 0U; index < names.size(); ++index) {
        const auto offset = index * static_cast<std::size_t>(kThunkStride);
        thunkBytes[offset] = 0x0FU;
        thunkBytes[offset + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(thunkBase, thunkBytes) ||
        !memory.protect(
            thunkBase, kThunkBytes,
            MemoryPermissions{true, false, true})) {
        static_cast<void>(memory.unmap(thunkBase, kThunkBytes));
        result.error = "Could not initialize module API thunks";
        return result;
    }

    const auto loadLibrary = [&moduleManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t pathAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, pathAddress)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::string path;
        if (!readGuestAnsiString(guestMemory, pathAddress, path)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t handle = 0U;
        std::uint32_t error = 0U;
        if (!moduleManager.loadLibrary(path, handle, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, handle);
        return true;
    };

    const auto freeLibrary = [&moduleManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t moduleHandle = 0U;
        if (!readArgument(guestMemory, stack, 0U, moduleHandle)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        if (!moduleManager.freeLibrary(moduleHandle, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const auto getModuleHandle = [&moduleManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t nameAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, nameAddress)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::string name;
        if (!readGuestAnsiString(guestMemory, nameAddress, name)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t handle = 0U;
        std::uint32_t error = 0U;
        if (!moduleManager.getModuleHandle(name, handle, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, handle);
        return true;
    };


    const auto loadLibraryW = [&moduleManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t pathAddress = 0U;
        std::string path;
        if (!readArgument(guestMemory, stack, 0U, pathAddress) ||
            !readGuestWideString(guestMemory, pathAddress, path)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t handle = 0U;
        std::uint32_t error = 0U;
        if (!moduleManager.loadLibrary(path, handle, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, handle);
        return true;
    };

    const auto getModuleHandleW = [&moduleManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t nameAddress = 0U;
        std::string name;
        if (!readArgument(guestMemory, stack, 0U, nameAddress) ||
            !readGuestWideString(guestMemory, nameAddress, name)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t handle = 0U;
        std::uint32_t error = 0U;
        if (!moduleManager.getModuleHandle(name, handle, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, handle);
        return true;
    };

    const auto getModuleHandleExA = [&moduleManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t flags=0U, nameOrAddress=0U, output=0U;
        if(!readArgument(guestMemory,stack,0U,flags) ||
           !readArgument(guestMemory,stack,1U,nameOrAddress) ||
           !readArgument(guestMemory,stack,2U,output) ||
           output==0U || !guestMemory.canWrite(output,4U)) {
            environment.setLastError(kWin32ErrorInvalidParameter);setEax(state,0U);return true;
        }
        std::string name;
        if((flags&4U)==0U && !readGuestAnsiString(guestMemory,nameOrAddress,name)) {
            environment.setLastError(kWin32ErrorInvalidParameter);setEax(state,0U);return true;
        }
        std::uint32_t handle=0U,error=0U;
        if(!moduleManager.getModuleHandleEx(flags,name,nameOrAddress,handle,error) ||
           !guestMemory.write32(output,handle)) {
            environment.setLastError(error==0U?kErrorNoAccess:error);setEax(state,0U);return true;
        }
        setEax(state,1U);return true;
    };
    const auto getModuleHandleExW = [&moduleManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t flags=0U, nameOrAddress=0U, output=0U;
        if(!readArgument(guestMemory,stack,0U,flags) ||
           !readArgument(guestMemory,stack,1U,nameOrAddress) ||
           !readArgument(guestMemory,stack,2U,output) ||
           output==0U || !guestMemory.canWrite(output,4U)) {
            environment.setLastError(kWin32ErrorInvalidParameter);setEax(state,0U);return true;
        }
        std::string name;
        if((flags&4U)==0U && !readGuestWideString(guestMemory,nameOrAddress,name)) {
            environment.setLastError(kWin32ErrorInvalidParameter);setEax(state,0U);return true;
        }
        std::uint32_t handle=0U,error=0U;
        if(!moduleManager.getModuleHandleEx(flags,name,nameOrAddress,handle,error) ||
           !guestMemory.write32(output,handle)) {
            environment.setLastError(error==0U?kErrorNoAccess:error);setEax(state,0U);return true;
        }
        setEax(state,1U);return true;
    };

    const auto getProcAddress = [&moduleManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t moduleHandle = 0U;
        std::uint32_t nameOrOrdinal = 0U;
        if (!readArgument(guestMemory, stack, 0U, moduleHandle) ||
            !readArgument(guestMemory, stack, 1U, nameOrOrdinal)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        pe::ImportedSymbol symbol{};
        if (nameOrOrdinal != 0U && nameOrOrdinal <= 0xFFFFU) {
            symbol.byOrdinal = true;
            symbol.ordinal = static_cast<std::uint16_t>(nameOrOrdinal);
        } else {
            if (!readGuestAnsiString(guestMemory, nameOrOrdinal,
                                     symbol.name)) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
        }
        std::uint32_t address = 0U;
        std::uint32_t error = 0U;
        if (!moduleManager.getProcAddress(
                moduleHandle, symbol, address, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, address);
        return true;
    };

    const auto getModuleFileName = [&moduleManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t moduleHandle = 0U;
        std::uint32_t outputAddress = 0U;
        std::uint32_t outputSize = 0U;
        if (!readArgument(guestMemory, stack, 0U, moduleHandle) ||
            !readArgument(guestMemory, stack, 1U, outputAddress) ||
            !readArgument(guestMemory, stack, 2U, outputSize)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        if (outputAddress == 0U || outputSize == 0U ||
            !guestMemory.canWrite(outputAddress, outputSize)) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        std::vector<char> buffer;
        try {
            buffer.resize(outputSize);
        } catch (...) {
            environment.setLastError(8U);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t length = 0U;
        std::uint32_t error = 0U;
        if (!moduleManager.getModuleFileName(
                moduleHandle, buffer, length, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        if (!guestMemory.writeBytes(
                outputAddress,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(buffer.data()),
                    buffer.size()))) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        if (error != 0U) {
            environment.setLastError(error);
        }
        setEax(state, length);
        return true;
    };

    const auto getModuleFileNameW = [&moduleManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t moduleHandle = 0U;
        std::uint32_t outputAddress = 0U;
        std::uint32_t outputSize = 0U;
        if (!readArgument(guestMemory, stack, 0U, moduleHandle) ||
            !readArgument(guestMemory, stack, 1U, outputAddress) ||
            !readArgument(guestMemory, stack, 2U, outputSize)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        if (outputAddress == 0U || outputSize == 0U ||
            static_cast<std::uint64_t>(outputAddress) +
                static_cast<std::uint64_t>(outputSize) * 2ULL >
                static_cast<std::uint64_t>(
                    std::numeric_limits<std::uint32_t>::max()) + 1ULL ||
            !guestMemory.canWrite(outputAddress, outputSize * 2U)) {
            environment.setLastError(outputSize == 0U
                ? kErrorInsufficientBuffer : kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }

        std::vector<char> pathBuffer;
        try {
            pathBuffer.resize(32768U);
        } catch (...) {
            environment.setLastError(8U);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t pathLength = 0U;
        std::uint32_t error = 0U;
        if (!moduleManager.getModuleFileName(
                moduleHandle, pathBuffer, pathLength, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }

        std::vector<std::uint16_t> widePath;
        try {
            for (std::size_t i = 0U; i < pathLength;) {
                const auto first = static_cast<std::uint8_t>(pathBuffer[i]);
                std::uint32_t point = 0U;
                std::size_t count = 0U;
                if (first <= 0x7FU) {
                    point = first;
                    count = 1U;
                } else if ((first & 0xE0U) == 0xC0U) {
                    point = first & 0x1FU;
                    count = 2U;
                } else if ((first & 0xF0U) == 0xE0U) {
                    point = first & 0x0FU;
                    count = 3U;
                } else if ((first & 0xF8U) == 0xF0U) {
                    point = first & 0x07U;
                    count = 4U;
                } else {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                if (i + count > pathLength) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                for (std::size_t j = 1U; j < count; ++j) {
                    const auto next = static_cast<std::uint8_t>(pathBuffer[i + j]);
                    if ((next & 0xC0U) != 0x80U) {
                        environment.setLastError(kWin32ErrorInvalidParameter);
                        setEax(state, 0U);
                        return true;
                    }
                    point = (point << 6U) | (next & 0x3FU);
                }
                const bool invalid = (count == 2U && point < 0x80U) ||
                    (count == 3U && point < 0x800U) ||
                    (count == 4U && point < 0x10000U) ||
                    point > 0x10FFFFU ||
                    (point >= 0xD800U && point <= 0xDFFFU);
                if (invalid) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                if (point <= 0xFFFFU) {
                    widePath.push_back(static_cast<std::uint16_t>(point));
                } else {
                    point -= 0x10000U;
                    widePath.push_back(static_cast<std::uint16_t>(
                        0xD800U + (point >> 10U)));
                    widePath.push_back(static_cast<std::uint16_t>(
                        0xDC00U + (point & 0x3FFU)));
                }
                i += count;
            }
        } catch (...) {
            environment.setLastError(8U);
            setEax(state, 0U);
            return true;
        }

        const auto copied = std::min<std::size_t>(
            widePath.size(), static_cast<std::size_t>(outputSize - 1U));
        for (std::size_t i = 0U; i < copied; ++i) {
            const auto value = widePath[i];
            if (!guestMemory.write8(
                    outputAddress + static_cast<std::uint32_t>(i * 2U),
                    static_cast<std::uint8_t>(value & 0xFFU)) ||
                !guestMemory.write8(
                    outputAddress + static_cast<std::uint32_t>(i * 2U) + 1U,
                    static_cast<std::uint8_t>(value >> 8U))) {
                environment.setLastError(kErrorNoAccess);
                setEax(state, 0U);
                return true;
            }
        }
        const auto terminator = outputAddress +
            static_cast<std::uint32_t>(copied * 2U);
        if (!guestMemory.write8(terminator, 0U) ||
            !guestMemory.write8(terminator + 1U, 0U)) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        if (copied != widePath.size()) {
            environment.setLastError(kErrorInsufficientBuffer);
            setEax(state, outputSize);
        } else {
            if (error != 0U) {
                environment.setLastError(error);
            }
            setEax(state, static_cast<std::uint32_t>(copied));
        }
        return true;
    };

    const std::array<Definition, kModuleWin32ApiCount> definitions{{
        {"LoadLibraryA", 4U, loadLibrary},
        {"GetModuleHandleA", 4U, getModuleHandle},
        {"LoadLibraryW", 4U, loadLibraryW},
        {"GetModuleHandleW", 4U, getModuleHandleW},
        {"GetProcAddress", 8U, getProcAddress},
        {"GetModuleFileNameA", 12U, getModuleFileName},
        {"GetModuleFileNameW", 12U, getModuleFileNameW},
        {"FreeLibrary", 4U, freeLibrary},
        {"GetModuleHandleExA", 12U, getModuleHandleExA},
        {"GetModuleHandleExW", 12U, getModuleHandleExW}
    }};

    for (std::size_t index = 0U; index < definitions.size(); ++index) {
        const auto address =
            thunkBase + static_cast<std::uint32_t>(index) * kThunkStride;
        const auto& definition = definitions[index];
        if (!dispatcher.registerHandler(
                address, definition.cleanup, definition.handler) ||
            !registry.registerFunction(
                "kernel32.dll", definition.name, address) ||
            !registry.registerFunction(
                "kernelbase.dll", definition.name, address)) {
            result.error = "Could not register a module API handler";
            return result;
        }
    }

    result.success = true;
    result.apiCount = definitions.size();
    return result;
}

} // namespace wincompat::runtime
