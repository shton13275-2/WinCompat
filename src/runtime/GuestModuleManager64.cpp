#include "wincompat/runtime/GuestModuleManager64.hpp"

#include "wincompat/runtime/ImportBinder64.hpp"
#include "wincompat/runtime/GuestPebLoaderLists64.hpp"

#include <algorithm>
#include <charconv>
#include <cctype>
#include <limits>
#include <functional>
#include <utility>

namespace wincompat::runtime {
namespace {

std::string lowerAscii(std::string_view value) {
    std::string result(value);
    std::transform(result.begin(), result.end(), result.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return result;
}

std::string parentDirectory(std::string_view path) {
    const auto slash = path.find_last_of("/\\");
    return slash == std::string_view::npos ? std::string{} :
        std::string(path.substr(0U, slash + 1U));
}

std::string describeUnresolvedImports(
    const std::vector<UnresolvedImport64>& unresolved) {
    std::string result = "Unresolved imports: ";
    constexpr std::size_t maximumDetails = 12U;
    const auto count = std::min(unresolved.size(), maximumDetails);
    for (std::size_t index = 0U; index < count; ++index) {
        if (index != 0U) result += ", ";
        const auto& item = unresolved[index];
        result += item.module;
        result += "!";
        if (item.symbol.byOrdinal) {
            result += "#";
            result += std::to_string(item.symbol.ordinal);
        } else {
            result += item.symbol.name;
        }
        if (item.reason == ApiLookupStatus::moduleNotRegistered) {
            result += " (module unavailable)";
        } else {
            result += " (function unavailable)";
        }
    }
    if (unresolved.size() > maximumDetails) {
        result += ", and ";
        result += std::to_string(unresolved.size() - maximumDetails);
        result += " more";
    }
    return result;
}

bool toUtf16(std::string_view input, std::u16string& output) {
    output.clear();
    for (std::size_t i = 0U; i < input.size();) {
        const auto first = static_cast<std::uint8_t>(input[i]);
        std::uint32_t cp = 0U; std::size_t count = 0U;
        if (first <= 0x7FU) { cp = first; count = 1U; }
        else if (first >= 0xC2U && first <= 0xDFU) { cp = first & 0x1FU; count = 2U; }
        else if (first >= 0xE0U && first <= 0xEFU) { cp = first & 0x0FU; count = 3U; }
        else if (first >= 0xF0U && first <= 0xF4U) { cp = first & 0x07U; count = 4U; }
        else return false;
        if (count > input.size() - i) return false;
        for (std::size_t j = 1U; j < count; ++j) {
            const auto next = static_cast<std::uint8_t>(input[i + j]);
            if ((next & 0xC0U) != 0x80U) return false;
            cp = (cp << 6U) | (next & 0x3FU);
        }
        if ((count == 2U && cp < 0x80U) || (count == 3U && cp < 0x800U) ||
            (count == 4U && cp < 0x10000U) || cp == 0U || cp > 0x10FFFFU ||
            (cp >= 0xD800U && cp <= 0xDFFFU)) return false;
        if (cp <= 0xFFFFU) output.push_back(static_cast<char16_t>(cp));
        else { cp -= 0x10000U; output.push_back(static_cast<char16_t>(0xD800U + (cp >> 10U)));
               output.push_back(static_cast<char16_t>(0xDC00U + (cp & 0x3FFU))); }
        i += count;
    }
    return !output.empty();
}

bool makePebModule(const GuestLoadedModuleInfo64& info, GuestPebLoaderModule64& result) {
    if (!toUtf16(info.fullName, result.fullName) ||
        !toUtf16(info.baseName, result.baseName)) return false;
    result.imageBase = info.imageBase; result.entryPoint = info.entryPoint;
    result.imageSize = info.imageSize; return true;
}

} // namespace

GuestModuleManager64::GuestModuleManager64(
    cpu::Memory64& memory,
    VirtualFileSystem& fileSystem,
    ApiRegistry& registry) noexcept
    : memory_(&memory), fileSystem_(&fileSystem), registry_(&registry) {}

void GuestModuleManager64::attachPebLoaderLists(
    const std::shared_ptr<GuestPebLoaderLists64>& lists) noexcept {
    pebLoaderLists_ = lists;
}

void GuestModuleManager64::registerMainExecutable(
    const GuestLoadedModuleInfo64& info) {
    mainExecutable_ = info;
    hasMainExecutable_ = info.imageBase != 0U && !info.fullName.empty();
}

void GuestModuleManager64::clearMainExecutable() noexcept {
    mainExecutable_ = {};
    hasMainExecutable_ = false;
}

std::string GuestModuleManager64::moduleNameFromPath(std::string_view path) {
    const auto slash = path.find_last_of("/\\");
    const auto name = slash == std::string_view::npos ?
        path : path.substr(slash + 1U);
    return lowerAscii(name);
}

GuestModuleManager64::LoadedModule* GuestModuleManager64::findByName(
    std::string_view name) noexcept {
    const auto normalized = lowerAscii(name);
    const auto found = std::find_if(modules_.begin(), modules_.end(),
        [&normalized](const LoadedModule& module) {
            return module.info.baseName == normalized;
        });
    return found == modules_.end() ? nullptr : &*found;
}

bool GuestModuleManager64::resolveDependencyPath(
    std::string_view importerPath, std::string_view dependency,
    std::string& resolvedPath, std::vector<std::uint8_t>& bytes) const {
    const auto localPath = parentDirectory(importerPath) +
        std::string(dependency);
    if (fileSystem_->readWholeFile(localPath, bytes, resolvedPath)) {
        return true;
    }
    return fileSystem_->readWholeFile(dependency, bytes, resolvedPath);
}

bool GuestModuleManager64::loadLibrary(
    std::string_view path, std::uint64_t& moduleHandle, std::string& error) {
    std::vector<std::string> transaction;
    if (!loadLibraryInternal(path, moduleHandle, error, transaction)) {
        rollbackTransaction(transaction);
        return false;
    }
    if (const auto pebLists = pebLoaderLists_.lock()) {
        std::vector<std::uint64_t> inserted;
        for (const auto& name : transaction) {
            const auto* module = findByName(name);
            GuestPebLoaderModule64 entry{};
            if (module == nullptr || !makePebModule(module->info, entry) ||
                !pebLists->insert(entry, error)) {
                for (auto it = inserted.rbegin(); it != inserted.rend(); ++it) {
                    std::string ignored;
                    static_cast<void>(pebLists->remove(*it, ignored));
                }
                rollbackTransaction(transaction);
                if (error.empty()) error = "Could not publish DLL in guest PEB loader lists";
                return false;
            }
            inserted.push_back(module->info.imageBase);
        }
    }
    return true;
}

bool GuestModuleManager64::loadLibraryInternal(
    std::string_view path, std::uint64_t& moduleHandle, std::string& error,
    std::vector<std::string>& transaction) {
    std::vector<std::uint8_t> file;
    std::string normalizedPath;
    if (!fileSystem_->readWholeFile(path, file, normalizedPath)) {
        error = "PE32+ DLL was not found in the virtual filesystem";
        return false;
    }

    const auto baseName = moduleNameFromPath(normalizedPath);
    if (auto* existing = findByName(baseName); existing != nullptr) {
        moduleHandle = existing->image.imageBase;
        return true;
    }
    if (modules_.size() >= 128U) {
        error = "PE32+ module limit exceeded";
        return false;
    }

    const auto metadata = pe::loadMetadata(file);
    if (!metadata.valid || metadata.image.architecture != pe::Architecture::x64 ||
        (metadata.image.fileCharacteristics & 0x2000U) == 0U) {
        error = metadata.valid ?
            "Dependency is not a PE32+ x64 DLL" : metadata.error;
        return false;
    }

    const auto tls = pe::loadTlsDirectory64(file, metadata.image);
    if (!tls.valid) {
        error = tls.error;
        return false;
    }

    LoadedModule module{};
    module.info.baseName = baseName;
    module.info.fullName = normalizedPath;
    module.metadata = metadata.image;
    module.file = std::move(file);
    module.image = pe::loadPE32Plus(module.file, *memory_);
    if (!module.image.valid) {
        const auto& directories = module.metadata.dataDirectories;
        constexpr std::size_t kBaseRelocationDirectoryIndex = 5U;
        constexpr std::uint64_t kAllocationGranularity = 0x10000ULL;
        constexpr std::uint64_t kMaximumUserAddress = 0x00007FFFFFFFFFFFULL;
        const bool hasRelocations =
            directories.size() > kBaseRelocationDirectoryIndex &&
            directories[kBaseRelocationDirectoryIndex].address != 0U &&
            directories[kBaseRelocationDirectoryIndex].size >= 8U;
        const auto imageSize = static_cast<std::uint64_t>(
            module.metadata.sizeOfImage);
        const auto step = (imageSize + kAllocationGranularity - 1U) &
            ~(kAllocationGranularity - 1U);
        if (hasRelocations && step != 0U &&
            module.metadata.imageBase <=
                std::numeric_limits<std::uint64_t>::max() - step) {
            auto candidate = module.metadata.imageBase + step;
            for (std::size_t attempt = 0U; attempt < 128U; ++attempt) {
                if (candidate > kMaximumUserAddress ||
                    imageSize > (kMaximumUserAddress + 1U) - candidate) {
                    break;
                }
                pe::PE32PlusLoadOptions options{};
                options.requestedImageBase = candidate;
                auto relocated = pe::loadPE32Plus(
                    module.file, *memory_, options);
                if (relocated.valid) {
                    module.image = std::move(relocated);
                    break;
                }
                if (candidate >
                    std::numeric_limits<std::uint64_t>::max() - step) {
                    break;
                }
                candidate += step;
            }
        }
        if (!module.image.valid) {
            error = module.image.error;
            return false;
        }
    }
    module.info.imageBase = module.image.imageBase;
    module.info.entryPoint = module.image.entryPoint;
    module.info.imageSize = module.metadata.sizeOfImage;
    module.info.hasTlsDirectory = tls.present;
    module.info.tlsDirectory = tls.tls;

    const auto exports = pe::loadExports(module.file, module.metadata);
    if (!exports.valid) {
        error = exports.error;
        unmapModule(module);
        return false;
    }
    if (!registry_->registerModule(baseName)) {
        error = "Could not register PE32+ module exports";
        unmapModule(module);
        return false;
    }

    // Publish direct exports before recursing so circular import graphs
    // can bind against a module that is already being loaded. Forwarders are
    // resolved after their target modules have been loaded.
    for (const auto& symbol : exports.symbols) {
        if (symbol.forwarded) {
            continue;
        }
        const auto address = module.image.imageBase + symbol.functionRva;
        const auto mapped = std::any_of(
            module.image.sections.begin(), module.image.sections.end(),
            [address](const pe::LoadedSection64& section) {
                const auto end = section.base +
                    static_cast<std::uint64_t>(section.mappedSize);
                return address >= section.base && address < end;
            });
        if (!mapped) {
            error = "PE32+ export does not point into a mapped image section";
            (void)registry_->unregisterModule(baseName);
            unmapModule(module);
            return false;
        }
        const auto executable = std::any_of(
            module.metadata.sections.begin(), module.metadata.sections.end(),
            [&symbol](const pe::Section& section) {
                const auto extent = std::max(section.virtualSize, section.rawDataSize);
                return symbol.functionRva >= section.virtualAddress &&
                    symbol.functionRva - section.virtualAddress < extent &&
                    (section.characteristics & 0x20000000U) != 0U;
            });
        const auto registerOrdinal = executable
            ? registry_->registerOrdinal(baseName,
                static_cast<std::uint16_t>(symbol.ordinal), address)
            : registry_->registerDataOrdinal(baseName,
                static_cast<std::uint16_t>(symbol.ordinal), address);
        if (symbol.ordinal > std::numeric_limits<std::uint16_t>::max() ||
            !registerOrdinal) {
            error = "Could not register PE32+ ordinal export";
            (void)registry_->unregisterModule(baseName);
            unmapModule(module);
            return false;
        }
        for (const auto& name : symbol.names) {
            const auto registered = executable
                ? registry_->registerFunction(baseName, name, address)
                : registry_->registerData(baseName, name, address);
            if (!registered) {
                error = "Could not register PE32+ named export";
                (void)registry_->unregisterModule(baseName);
                unmapModule(module);
                return false;
            }
        }
    }

    transaction.push_back(baseName);
    modules_.push_back(std::move(module));
    auto* stored = findByName(baseName);
    if (stored == nullptr) {
        error = "Internal PE32+ module registration failure";
        return false;
    }

    const auto importerPath = stored->info.fullName;
    const auto imports = pe::loadImports(stored->file, stored->metadata);
    if (!imports.valid) {
        error = imports.error;
        return false;
    }
    for (const auto& dependency : imports.modules) {
        std::string dependencyPath;
        std::vector<std::uint8_t> dependencyBytes;
        if (!resolveDependencyPath(importerPath, dependency.name,
                                   dependencyPath, dependencyBytes)) {
            error = "Could not locate PE32+ dependency: " + dependency.name;
            return false;
        }
        std::uint64_t dependencyHandle = 0U;
        if (!loadLibraryInternal(dependencyPath, dependencyHandle, error,
                                 transaction)) {
            return false;
        }
        // Recursive loading can reallocate modules_; reacquire the importer.
        auto* importer = findByName(baseName);
        if (importer == nullptr) {
            error = "Importer disappeared while recording its dependencies";
            return false;
        }
        const auto dependencyName = moduleNameFromPath(dependencyPath);
        if (std::find(importer->dependencies.begin(),
                      importer->dependencies.end(), dependencyName) ==
            importer->dependencies.end()) {
            importer->dependencies.push_back(dependencyName);
        }
    }

    // Resolve forwarded exports after normal dependencies are available.
    // PE forwarders use "MODULE.Symbol" or "MODULE.#ordinal" strings.
    for (const auto& symbol : exports.symbols) {
        if (!symbol.forwarded) {
            continue;
        }
        const auto separator = symbol.forwarder.find('.');
        if (separator == std::string::npos || separator == 0U ||
            separator + 1U >= symbol.forwarder.size()) {
            error = "PE32+ forwarded export has an invalid target string";
            return false;
        }
        auto targetModuleName = symbol.forwarder.substr(0U, separator);
        if (targetModuleName.find('.') == std::string::npos) {
            targetModuleName += ".dll";
        }
        const auto targetSymbolText =
            symbol.forwarder.substr(separator + 1U);
        pe::ImportedSymbol targetSymbol{};
        if (!targetSymbolText.empty() && targetSymbolText.front() == '#') {
            std::uint32_t ordinal = 0U;
            const auto digits = std::string_view(targetSymbolText).substr(1U);
            const auto parsed = std::from_chars(
                digits.data(), digits.data() + digits.size(), ordinal);
            if (digits.empty() || parsed.ec != std::errc{} ||
                parsed.ptr != digits.data() + digits.size() ||
                ordinal == 0U ||
                ordinal > std::numeric_limits<std::uint16_t>::max()) {
                error = "PE32+ forwarded export has an invalid ordinal";
                return false;
            }
            targetSymbol.byOrdinal = true;
            targetSymbol.ordinal = static_cast<std::uint16_t>(ordinal);
        } else {
            targetSymbol.name = targetSymbolText;
        }

        std::string targetPath;
        std::vector<std::uint8_t> targetBytes;
        if (!resolveDependencyPath(importerPath, targetModuleName,
                                   targetPath, targetBytes)) {
            error = "Could not locate forwarded-export target DLL: " +
                targetModuleName;
            return false;
        }
        std::uint64_t targetHandle = 0U;
        if (!loadLibraryInternal(targetPath, targetHandle, error, transaction)) {
            return false;
        }
        auto* importer = findByName(baseName);
        if (importer == nullptr) {
            error = "Forwarder source disappeared while recording its dependency";
            return false;
        }
        const auto targetName = moduleNameFromPath(targetPath);
        if (std::find(importer->dependencies.begin(),
                      importer->dependencies.end(), targetName) ==
            importer->dependencies.end()) {
            importer->dependencies.push_back(targetName);
        }
        const auto targetResolution =
            registry_->resolve(targetModuleName, targetSymbol);
        if (targetResolution.status != ApiLookupStatus::found ||
            targetResolution.guestAddress == 0U) {
            error = "Could not resolve forwarded PE32+ export: " +
                symbol.forwarder;
            return false;
        }
        if (symbol.ordinal > std::numeric_limits<std::uint16_t>::max() ||
            !registry_->registerOrdinal(baseName,
                static_cast<std::uint16_t>(symbol.ordinal),
                targetResolution.guestAddress)) {
            error = "Could not register forwarded PE32+ ordinal export";
            return false;
        }
        for (const auto& name : symbol.names) {
            if (!registry_->registerFunction(
                    baseName, name, targetResolution.guestAddress)) {
                error = "Could not register forwarded PE32+ named export";
                return false;
            }
        }
    }

    // Recursive loads may reallocate modules_; reacquire the parent by name.
    stored = findByName(baseName);
    if (stored == nullptr) {
        error = "Parent PE32+ module disappeared during dependency loading";
        return false;
    }
    const auto bind = bindPE32PlusImports(
        stored->file, stored->image, *registry_, *memory_);
    if (!bind.valid) {
        error = bind.error;
        if (!bind.unresolved.empty()) {
            error += ": " + describeUnresolvedImports(bind.unresolved);
        }
        return false;
    }

    stored->loading = false;
    moduleHandle = stored->image.imageBase;
    return true;
}


bool GuestModuleManager64::getModuleHandle(
    std::string_view moduleName, std::uint64_t& moduleHandle,
    std::uint32_t& error) const {
    moduleHandle = 0U;
    error = 0U;
    if (moduleName.empty()) {
        if (hasMainExecutable_) {
            moduleHandle = mainExecutable_.imageBase;
            return moduleHandle != 0U;
        }
        error = kErrorModuleNotFound64;
        return false;
    }
    if (moduleName.size() > 260U) {
        error = kErrorInvalidParameter64;
        return false;
    }
    const auto normalized = moduleNameFromPath(moduleName);
    const auto found = std::find_if(modules_.begin(), modules_.end(),
        [&normalized](const LoadedModule& module) {
            return !module.loading && module.info.baseName == normalized;
        });
    if (found == modules_.end()) {
        error = kErrorModuleNotFound64;
        return false;
    }
    moduleHandle = found->info.imageBase;
    return moduleHandle != 0U;
}


bool GuestModuleManager64::getModuleFileName(
    std::uint64_t moduleHandle, std::string& fileName,
    std::uint32_t& error) const {
    fileName.clear();
    error = 0U;
    if (moduleHandle == 0U ||
        (hasMainExecutable_ && moduleHandle == mainExecutable_.imageBase)) {
        if (hasMainExecutable_) {
            if (mainExecutable_.fullName.empty() ||
                mainExecutable_.fullName.size() > 32767U) {
                error = kErrorInvalidParameter64;
                return false;
            }
            fileName = mainExecutable_.fullName;
            return true;
        }
        error = kErrorModuleNotFound64;
        return false;
    }
    const auto found = std::find_if(modules_.begin(), modules_.end(),
        [moduleHandle](const LoadedModule& module) {
            return !module.loading && module.info.imageBase == moduleHandle;
        });
    if (found == modules_.end()) {
        error = kErrorModuleNotFound64;
        return false;
    }
    if (found->info.fullName.empty() || found->info.fullName.size() > 32767U) {
        error = kErrorInvalidParameter64;
        return false;
    }
    fileName = found->info.fullName;
    return true;
}


bool GuestModuleManager64::getProcAddress(
    std::uint64_t moduleHandle, const pe::ImportedSymbol& symbol,
    std::uint64_t& procedureAddress, std::uint32_t& error) const {
    procedureAddress = 0U;
    error = 0U;
    if (moduleHandle == 0U ||
        (symbol.byOrdinal ? symbol.ordinal == 0U :
            (symbol.name.empty() || symbol.name.size() > 1024U))) {
        error = kErrorInvalidParameter64;
        return false;
    }
    const auto found = std::find_if(modules_.begin(), modules_.end(),
        [moduleHandle](const LoadedModule& module) {
            return !module.loading && module.info.imageBase == moduleHandle;
        });
    if (found == modules_.end()) {
        error = kErrorModuleNotFound64;
        return false;
    }
    const auto resolved = registry_->resolve(found->info.baseName, symbol);
    if (resolved.status != ApiLookupStatus::found ||
        resolved.guestAddress == 0U) {
        error = kErrorProcedureNotFound64;
        return false;
    }
    procedureAddress = resolved.guestAddress;
    return true;
}

bool GuestModuleManager64::unmapModule(LoadedModule& module) noexcept {
    // Remove ownership records only after the corresponding exact mapping was
    // successfully released. A failed range remains available for a later retry.
    for (std::size_t index = module.image.sections.size(); index > 0U; --index) {
        const auto slot = index - 1U;
        const auto section = module.image.sections[slot];
        if (section.mappedSize != 0U &&
            !memory_->unmap(section.base, section.mappedSize)) {
            return false;
        }
        module.image.sections.erase(
            module.image.sections.begin() +
            static_cast<std::ptrdiff_t>(slot));
    }
    if (module.metadata.sizeOfHeaders != 0U) {
        if (!memory_->unmap(module.image.imageBase,
                            module.metadata.sizeOfHeaders)) {
            return false;
        }
        module.metadata.sizeOfHeaders = 0U;
    }
    return true;
}

void GuestModuleManager64::rollbackTransaction(
    const std::vector<std::string>& transaction) noexcept {
    for (auto it = transaction.rbegin(); it != transaction.rend(); ++it) {
        auto found = std::find_if(modules_.begin(), modules_.end(),
            [&it](const LoadedModule& module) {
                return module.info.baseName == *it;
            });
        if (found == modules_.end()) {
            continue;
        }
        if (!unmapModule(*found)) {
            continue;
        }
        if (!registry_->unregisterModule(found->info.baseName)) {
            continue;
        }
        modules_.erase(found);
    }
}

bool GuestModuleManager64::loadDependenciesForImage(
    std::string_view importerPath,
    std::span<const std::uint8_t> file,
    const pe::LoadedImage64& image,
    std::string& error) {
    const auto metadata = pe::loadMetadata(file);
    if (!metadata.valid) {
        error = metadata.error;
        return false;
    }
    const auto imports = pe::loadImports(file, metadata.image);
    if (!imports.valid) {
        error = imports.error;
        return false;
    }

    struct ResolvedDependency {
        std::string path;
        std::vector<std::uint8_t> bytes;
    };
    std::vector<ResolvedDependency> resolvedDependencies;
    std::vector<std::string> missingDependencies;
    resolvedDependencies.reserve(imports.modules.size());
    for (const auto& dependency : imports.modules) {
        // Built-in API modules are registered without a backing PE file.
        if (registry_->hasModule(dependency.name)) {
            continue;
        }
        ResolvedDependency resolved{};
        if (!resolveDependencyPath(importerPath, dependency.name,
                                   resolved.path, resolved.bytes)) {
            missingDependencies.push_back(dependency.name);
            continue;
        }
        resolvedDependencies.push_back(std::move(resolved));
    }
    if (!missingDependencies.empty()) {
        error = "Could not locate PE32+ dependencies: ";
        for (std::size_t index = 0U; index < missingDependencies.size(); ++index) {
            if (index != 0U) error += ", ";
            const auto& missingName = missingDependencies[index];
            error += missingName;
            const auto importedModule = std::find_if(
                imports.modules.begin(), imports.modules.end(),
                [&missingName](const pe::ImportedModule& candidate) {
                    return lowerAscii(candidate.name) == lowerAscii(missingName);
                });
            if (importedModule == imports.modules.end() ||
                importedModule->symbols.empty()) {
                continue;
            }
            error += " [";
            constexpr std::size_t maximumSymbolsPerModule = 8U;
            const auto symbolCount = std::min(
                importedModule->symbols.size(), maximumSymbolsPerModule);
            for (std::size_t symbolIndex = 0U;
                 symbolIndex < symbolCount; ++symbolIndex) {
                if (symbolIndex != 0U) error += ", ";
                const auto& symbol = importedModule->symbols[symbolIndex];
                if (symbol.byOrdinal) {
                    error += "#";
                    error += std::to_string(symbol.ordinal);
                } else {
                    error += symbol.name;
                }
            }
            if (importedModule->symbols.size() > maximumSymbolsPerModule) {
                error += ", +";
                error += std::to_string(
                    importedModule->symbols.size() - maximumSymbolsPerModule);
                error += " more";
            }
            error += "]";
        }
        return false;
    }

    std::vector<std::string> transaction;
    for (const auto& dependency : resolvedDependencies) {
        std::uint64_t dependencyHandle = 0U;
        if (!loadLibraryInternal(dependency.path, dependencyHandle, error,
                                 transaction)) {
            rollbackTransaction(transaction);
            return false;
        }
    }

    const auto binding = bindPE32PlusImports(file, image, *registry_, *memory_);
    if (!binding.valid) {
        error = binding.error;
        if (!binding.unresolved.empty()) {
            error += ": " + describeUnresolvedImports(binding.unresolved);
        }
        rollbackTransaction(transaction);
        return false;
    }
    return true;
}

std::vector<GuestCodeRegion64>
GuestModuleManager64::snapshotExecutableRegions() const {
    constexpr std::uint32_t kSectionMemExecute = 0x20000000U;
    std::vector<GuestCodeRegion64> result;
    for (const auto& module : modules_) {
        for (const auto& section : module.image.sections) {
            if ((section.characteristics & kSectionMemExecute) == 0U ||
                section.mappedSize == 0U ||
                !memory_->canExecute(section.base, section.mappedSize)) {
                continue;
            }
            result.push_back(GuestCodeRegion64{
                section.base, section.mappedSize
            });
        }
    }
    return result;
}

std::size_t GuestModuleManager64::loadedModuleCount() const noexcept {
    return modules_.size();
}

bool GuestModuleManager64::unloadLibrary(
    std::string_view path, std::string& error) {
    error.clear();
    const auto baseName = moduleNameFromPath(path);
    auto found = std::find_if(modules_.begin(), modules_.end(),
        [&baseName](const LoadedModule& module) {
            return module.info.baseName == baseName;
        });
    if (found == modules_.end()) {
        error = "PE32+ module is not loaded: " + baseName;
        return false;
    }
    if (found->loading || !registry_->hasModule(baseName)) {
        error = "Cannot unload a PE32+ module while its load/export state is incomplete";
        return false;
    }
    for (const auto& module : modules_) {
        if (&module == &*found) continue;
        if (std::find(module.dependencies.begin(), module.dependencies.end(),
                      baseName) != module.dependencies.end()) {
            error = "Cannot unload PE32+ module while another loaded module depends on it: " +
                baseName;
            return false;
        }
    }
    const auto pebLists = pebLoaderLists_.lock();
    bool removedFromPeb = false;
    if (pebLists) {
        if (!pebLists->remove(found->info.imageBase, error)) return false;
        removedFromPeb = true;
    }
    if (!unmapModule(*found)) {
        if (removedFromPeb) {
            GuestPebLoaderModule64 entry{}; std::string restoreError;
            if (makePebModule(found->info, entry))
                static_cast<void>(pebLists->insert(entry, restoreError));
        }
        error = "Could not release every mapped range of PE32+ module: " + baseName;
        return false;
    }
    if (!registry_->unregisterModule(baseName)) {
        error = "Could not unregister PE32+ module exports: " + baseName;
        return false;
    }
    modules_.erase(found);
    return true;
}

bool GuestModuleManager64::unloadAllModules(std::string& error) {
    error.clear();
    // Do not tear down an in-progress dependency transaction. The manager is
    // single-threaded, so this preflight keeps the operation all-or-nothing
    // for every state that can be observed through its public API.
    for (const auto& module : modules_) {
        if (module.loading || !registry_->hasModule(module.info.baseName)) {
            error = "Cannot unload PE32+ modules while loading or export state is incomplete";
            return false;
        }
    }

    const auto pebLists = pebLoaderLists_.lock();
    while (!modules_.empty()) {
        auto& module = modules_.back();
        bool removedFromPeb = false;
        if (pebLists) {
            if (!pebLists->remove(module.info.imageBase, error)) return false;
            removedFromPeb = true;
        }
        if (!unmapModule(module)) {
            if (removedFromPeb) {
                GuestPebLoaderModule64 entry{}; std::string restoreError;
                if (makePebModule(module.info, entry))
                    static_cast<void>(pebLists->insert(entry, restoreError));
            }
            error = "Could not release every mapped range of PE32+ module: " +
                module.info.baseName;
            return false;
        }
        if (!registry_->unregisterModule(module.info.baseName)) {
            error = "Could not unregister a PE32+ module export namespace";
            return false;
        }
        modules_.pop_back();
    }
    return true;
}

std::vector<GuestLoadedModuleInfo64>
GuestModuleManager64::snapshotLoadedModules() const {
    std::vector<GuestLoadedModuleInfo64> result;
    result.reserve(modules_.size());
    for (const auto& module : modules_) {
        result.push_back(module.info);
    }
    return result;
}

std::vector<GuestLoadedModuleInfo64>
GuestModuleManager64::snapshotInitializationOrder() const {
    // 0 = unvisited, 1 = visiting, 2 = emitted. A back-edge into a
    // visiting node is ignored, which makes a strongly connected component
    // deterministic and prevents unbounded recursion on circular imports.
    std::vector<std::uint8_t> states(modules_.size(), 0U);
    std::vector<GuestLoadedModuleInfo64> result;
    result.reserve(modules_.size());

    const auto findIndex = [this](std::string_view name) {
        for (std::size_t index = 0U; index < modules_.size(); ++index) {
            if (modules_[index].info.baseName == name) {
                return index;
            }
        }
        return modules_.size();
    };

    std::function<void(std::size_t)> visit = [&](std::size_t index) {
        if (index >= modules_.size() || states[index] != 0U) {
            return;
        }
        states[index] = 1U;
        for (const auto& dependency : modules_[index].dependencies) {
            const auto dependencyIndex = findIndex(dependency);
            if (dependencyIndex < modules_.size() &&
                states[dependencyIndex] == 0U) {
                visit(dependencyIndex);
            }
        }
        states[index] = 2U;
        result.push_back(modules_[index].info);
    };

    // Preserve load order among otherwise independent roots.
    for (std::size_t index = 0U; index < modules_.size(); ++index) {
        visit(index);
    }
    return result;
}

} // namespace wincompat::runtime
