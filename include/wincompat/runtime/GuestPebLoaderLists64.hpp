#pragma once

#include "wincompat/cpu/Memory64.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace wincompat::runtime {

struct GuestPebLoaderModule64 {
    std::u16string fullName;
    std::u16string baseName;
    std::uint64_t imageBase{0U};
    std::uint64_t entryPoint{0U};
    std::uint32_t imageSize{0U};
    bool includeInInitializationOrder{true};
};

// Owns a bounded, guest-visible PEB loader list stored in an already-mapped
// 4 KiB loader-data page. Eight stable entry slots allow runtime insert/remove
// without relocating guest pointers.
class GuestPebLoaderLists64 {
public:
    static constexpr std::size_t kCapacity = 8U;

    [[nodiscard]] bool initialize(cpu::Memory64& memory,
                                  std::uint64_t loaderDataBase,
                                  const std::vector<GuestPebLoaderModule64>& modules,
                                  std::string& error);
    [[nodiscard]] bool insert(const GuestPebLoaderModule64& module,
                              std::string& error);
    [[nodiscard]] bool remove(std::uint64_t imageBase,
                              std::string& error);
    [[nodiscard]] std::size_t size() const noexcept;

private:
    struct Slot {
        bool active{false};
        GuestPebLoaderModule64 module;
    };

    [[nodiscard]] bool writeEntry(std::size_t slot,
                                  const GuestPebLoaderModule64& module);
    [[nodiscard]] bool rebuildLists();
    [[nodiscard]] std::uint64_t entryAddress(std::size_t slot) const noexcept;

    cpu::Memory64* memory_{nullptr};
    std::uint64_t base_{0U};
    std::vector<Slot> slots_;
    std::vector<std::size_t> loadOrder_;
};

} // namespace wincompat::runtime
