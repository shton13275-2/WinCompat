#include "wincompat/runtime/ApiRegistry.hpp"

#include <utility>

namespace wincompat::runtime {

std::string ApiRegistry::normalizeModuleName(
    std::string_view moduleName) {
    if (moduleName.empty() || moduleName.size() > 260U) {
        return {};
    }

    std::string normalized;
    normalized.reserve(moduleName.size());
    for (const auto character : moduleName) {
        const auto byte = static_cast<unsigned char>(character);
        if (byte == 0U || byte < 0x20U || byte == 0x7FU) {
            return {};
        }
        if (byte >= static_cast<unsigned char>('A') &&
            byte <= static_cast<unsigned char>('Z')) {
            normalized.push_back(static_cast<char>(
                byte + static_cast<unsigned char>('a' - 'A')));
        } else {
            normalized.push_back(static_cast<char>(byte));
        }
    }
    return normalized;
}

std::size_t ApiRegistry::findModule(
    std::string_view normalizedName) const noexcept {
    for (std::size_t index = 0; index < modules_.size(); ++index) {
        if (modules_[index].normalizedName == normalizedName) {
            return index;
        }
    }
    return modules_.size();
}

std::size_t ApiRegistry::findModuleByName(
    std::string_view moduleName) const noexcept {
    if (moduleName.empty() || moduleName.size() > 260U) {
        return modules_.size();
    }
    for (std::size_t index = 0U; index < modules_.size(); ++index) {
        const auto& normalized = modules_[index].normalizedName;
        if (normalized.size() != moduleName.size()) continue;
        bool matches = true;
        for (std::size_t character = 0U; character < moduleName.size(); ++character) {
            const auto byte = static_cast<unsigned char>(moduleName[character]);
            if (byte == 0U || byte < 0x20U || byte == 0x7FU) {
                matches = false;
                break;
            }
            const auto lower = byte >= static_cast<unsigned char>('A') &&
                               byte <= static_cast<unsigned char>('Z')
                ? static_cast<unsigned char>(byte + static_cast<unsigned char>('a' - 'A'))
                : byte;
            if (static_cast<unsigned char>(normalized[character]) != lower) {
                matches = false;
                break;
            }
        }
        if (matches) return index;
    }
    return modules_.size();
}

std::size_t ApiRegistry::getOrCreateModule(std::string normalizedName) {
    const auto existing = findModule(normalizedName);
    if (existing != modules_.size()) {
        return existing;
    }

    ModuleExports module{};
    module.normalizedName = std::move(normalizedName);
    modules_.push_back(std::move(module));
    return modules_.size() - 1U;
}

bool ApiRegistry::registerModule(std::string_view moduleName) {
    auto normalizedName = normalizeModuleName(moduleName);
    if (normalizedName.empty() ||
        findModule(normalizedName) != modules_.size()) {
        return false;
    }
    static_cast<void>(getOrCreateModule(std::move(normalizedName)));
    return true;
}

bool ApiRegistry::registerFunction(std::string_view moduleName,
                                   std::string_view functionName,
                                   std::uint64_t guestAddress) {
    if (functionName.empty() || functionName.size() > 1024U ||
        guestAddress == 0U) {
        return false;
    }
    for (const auto character : functionName) {
        if (character == '\0') {
            return false;
        }
    }

    auto normalizedName = normalizeModuleName(moduleName);
    if (normalizedName.empty()) {
        return false;
    }

    const auto moduleIndex = getOrCreateModule(std::move(normalizedName));
    return modules_[moduleIndex].functions.emplace(
        std::string(functionName), guestAddress).second;
}

bool ApiRegistry::registerData(std::string_view moduleName,
                               std::string_view symbolName,
                               std::uint64_t guestAddress) {
    if (!registerFunction(moduleName, symbolName, guestAddress)) return false;
    const auto index = findModuleByName(moduleName);
    if (index == modules_.size()) return false;
    modules_[index].dataFunctions.emplace(std::string(symbolName), true);
    return true;
}

bool ApiRegistry::registerDataOrdinal(std::string_view moduleName,
                                      std::uint16_t ordinal,
                                      std::uint64_t guestAddress) {
    if (!registerOrdinal(moduleName, ordinal, guestAddress)) return false;
    const auto index = findModuleByName(moduleName);
    if (index == modules_.size()) return false;
    modules_[index].dataOrdinals.emplace(ordinal, true);
    return true;
}

bool ApiRegistry::registerOrdinal(std::string_view moduleName,
                                  std::uint16_t ordinal,
                                  std::uint64_t guestAddress) {
    if (ordinal == 0U || guestAddress == 0U) {
        return false;
    }

    auto normalizedName = normalizeModuleName(moduleName);
    if (normalizedName.empty()) {
        return false;
    }

    const auto moduleIndex = getOrCreateModule(std::move(normalizedName));
    return modules_[moduleIndex].ordinals.emplace(
        ordinal, guestAddress).second;
}

ApiResolution ApiRegistry::resolve(
    std::string_view moduleName,
    const pe::ImportedSymbol& symbol) const {
    const auto normalizedName = normalizeModuleName(moduleName);
    if (normalizedName.empty()) {
        return {};
    }

    const auto moduleIndex = findModule(normalizedName);
    if (moduleIndex == modules_.size()) {
        return ApiResolution{ApiLookupStatus::moduleNotRegistered, 0U};
    }

    const auto& module = modules_[moduleIndex];
    if (symbol.byOrdinal) {
        const auto found = module.ordinals.find(symbol.ordinal);
        if (found == module.ordinals.end()) {
            return ApiResolution{ApiLookupStatus::symbolNotRegistered, 0U};
        }
        return ApiResolution{ApiLookupStatus::found, found->second,
            module.dataOrdinals.find(symbol.ordinal) == module.dataOrdinals.end()};
    }

    const auto found = module.functions.find(symbol.name);
    if (found == module.functions.end()) {
        return ApiResolution{ApiLookupStatus::symbolNotRegistered, 0U};
    }
    return ApiResolution{ApiLookupStatus::found, found->second,
        module.dataFunctions.find(symbol.name) == module.dataFunctions.end()};
}


bool ApiRegistry::unregisterFunction(std::string_view moduleName,
                                     std::string_view functionName,
                                     std::uint64_t expectedAddress) {
    if (functionName.empty() || expectedAddress == 0U) return false;
    const auto index = findModuleByName(moduleName);
    if (index == modules_.size()) return false;
    auto& functions = modules_[index].functions;
    for (auto found = functions.begin(); found != functions.end(); ++found) {
        if (found->first == functionName && found->second == expectedAddress) {
            functions.erase(found);
            modules_[index].dataFunctions.erase(found->first);
            return true;
        }
    }
    return false;
}

bool ApiRegistry::unregisterOrdinal(std::string_view moduleName,
                                    std::uint16_t ordinal,
                                    std::uint64_t expectedAddress) {
    if (ordinal == 0U || expectedAddress == 0U) return false;
    const auto index = findModuleByName(moduleName);
    if (index == modules_.size()) return false;
    auto& ordinals = modules_[index].ordinals;
    const auto found = ordinals.find(ordinal);
    if (found == ordinals.end() || found->second != expectedAddress) return false;
    ordinals.erase(found);
    modules_[index].dataOrdinals.erase(ordinal);
    return true;
}

bool ApiRegistry::hasModule(std::string_view moduleName) const {
    const auto normalizedName = normalizeModuleName(moduleName);
    return !normalizedName.empty() &&
        findModule(normalizedName) != modules_.size();
}

bool ApiRegistry::unregisterModule(std::string_view moduleName) {
    const auto normalizedName = normalizeModuleName(moduleName);
    if (normalizedName.empty()) {
        return false;
    }
    const auto index = findModule(normalizedName);
    if (index == modules_.size()) {
        return false;
    }
    modules_.erase(modules_.begin() + static_cast<std::ptrdiff_t>(index));
    return true;
}

bool ApiRegistry::unregisterModuleIfEmpty(std::string_view moduleName) {
    const auto index = findModuleByName(moduleName);
    if (index == modules_.size() || !modules_[index].functions.empty() ||
        !modules_[index].ordinals.empty()) return false;
    modules_.erase(modules_.begin() + static_cast<std::ptrdiff_t>(index));
    return true;
}

std::size_t ApiRegistry::moduleCount() const noexcept {
    return modules_.size();
}

} // namespace wincompat::runtime
