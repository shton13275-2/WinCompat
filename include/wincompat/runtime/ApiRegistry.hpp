#pragma once

#include "wincompat/pe/PEImage.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace wincompat::runtime {

enum class ApiLookupStatus {
    found,
    moduleNotRegistered,
    symbolNotRegistered
};

struct ApiResolution {
    ApiLookupStatus status{ApiLookupStatus::moduleNotRegistered};
    std::uint64_t guestAddress{0U};
    bool executable{true};
};

class ApiRegistry {
public:
    [[nodiscard]] bool registerModule(std::string_view moduleName);
    [[nodiscard]] bool registerFunction(std::string_view moduleName,
                                        std::string_view functionName,
                                        std::uint64_t guestAddress);
    [[nodiscard]] bool registerData(std::string_view moduleName,
                                    std::string_view symbolName,
                                    std::uint64_t guestAddress);
    [[nodiscard]] bool registerDataOrdinal(std::string_view moduleName,
                                           std::uint16_t ordinal,
                                           std::uint64_t guestAddress);
    [[nodiscard]] bool registerOrdinal(std::string_view moduleName,
                                       std::uint16_t ordinal,
                                       std::uint64_t guestAddress);

    [[nodiscard]] ApiResolution resolve(
        std::string_view moduleName,
        const pe::ImportedSymbol& symbol) const;

    [[nodiscard]] bool unregisterFunction(std::string_view moduleName,
                                          std::string_view functionName,
                                          std::uint64_t expectedAddress);
    [[nodiscard]] bool unregisterOrdinal(std::string_view moduleName,
                                         std::uint16_t ordinal,
                                         std::uint64_t expectedAddress);
    [[nodiscard]] bool hasModule(std::string_view moduleName) const;
    [[nodiscard]] bool unregisterModule(std::string_view moduleName);
    [[nodiscard]] bool unregisterModuleIfEmpty(std::string_view moduleName);
    [[nodiscard]] std::size_t moduleCount() const noexcept;

private:
    struct ModuleExports {
        std::string normalizedName;
        std::unordered_map<std::string, std::uint64_t> functions;
        std::unordered_map<std::uint16_t, std::uint64_t> ordinals;
        std::unordered_map<std::string, bool> dataFunctions;
        std::unordered_map<std::uint16_t, bool> dataOrdinals;
    };

    [[nodiscard]] static std::string normalizeModuleName(
        std::string_view moduleName);
    [[nodiscard]] std::size_t findModule(
        std::string_view normalizedName) const noexcept;
    [[nodiscard]] std::size_t findModuleByName(
        std::string_view moduleName) const noexcept;
    [[nodiscard]] std::size_t getOrCreateModule(
        std::string normalizedName);

    std::vector<ModuleExports> modules_;
};

} // namespace wincompat::runtime
