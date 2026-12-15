#include "wincompat/runtime/GuestPebLoaderLists64.hpp"

#include "wincompat/runtime/GuestProcessEnvironment64.hpp"

#include <algorithm>
#include <array>
#include <limits>

namespace wincompat::runtime {
namespace {

constexpr std::uint64_t kEntryStart = 0x100U;
constexpr std::uint64_t kNamesStart = 0x500U;
constexpr std::uint64_t kNameSlotSize = 0x160U;
constexpr std::uint64_t kNameHalfSize = 0xB0U;

bool writeUnicode(cpu::Memory64& memory, std::uint64_t structure,
                  std::uint64_t buffer, std::u16string_view value) {
    if (value.empty() || value.size() > (kNameHalfSize / 2U) - 1U ||
        value.find(u'\0') != std::u16string_view::npos) {
        return false;
    }
    std::vector<std::uint8_t> bytes;
    bytes.reserve((value.size() + 1U) * 2U);
    for (const auto character : value) {
        const auto unit = static_cast<std::uint16_t>(character);
        bytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
        bytes.push_back(static_cast<std::uint8_t>(unit >> 8U));
    }
    bytes.push_back(0U);
    bytes.push_back(0U);
    const auto length = static_cast<std::uint16_t>(value.size() * 2U);
    const auto maximum = static_cast<std::uint16_t>(length + 2U);
    const std::array<std::uint8_t, 4U> sizes{
        static_cast<std::uint8_t>(length & 0xFFU),
        static_cast<std::uint8_t>(length >> 8U),
        static_cast<std::uint8_t>(maximum & 0xFFU),
        static_cast<std::uint8_t>(maximum >> 8U)};
    return memory.writeBytes(buffer, bytes) &&
        memory.writeBytes(structure, sizes) &&
        memory.write64(structure + kGuestUnicodeString64BufferOffset, buffer);
}

} // namespace

std::uint64_t GuestPebLoaderLists64::entryAddress(std::size_t slot) const noexcept {
    return base_ + kEntryStart +
        static_cast<std::uint64_t>(slot) * kGuestLdrEntry64MinimumSize;
}

bool GuestPebLoaderLists64::initialize(
    cpu::Memory64& memory, std::uint64_t loaderDataBase,
    const std::vector<GuestPebLoaderModule64>& modules,
    std::string& error) {
    error.clear();
    if (modules.size() > kCapacity || loaderDataBase == 0U ||
        loaderDataBase > std::numeric_limits<std::uint64_t>::max() -
            kGuestEnvironmentPageSize64 ||
        !memory.canWrite(loaderDataBase, static_cast<std::size_t>(
            kGuestEnvironmentPageSize64))) {
        error = "Invalid or insufficient guest PEB loader-data storage";
        return false;
    }

    memory_ = &memory;
    base_ = loaderDataBase;
    slots_.assign(kCapacity, Slot{});
    loadOrder_.clear();
    for (const auto& module : modules) {
        if (module.imageBase == 0U ||
            !insert(module, error)) {
            memory_ = nullptr;
            base_ = 0U;
            slots_.clear();
            if (error.empty()) error = "Invalid guest PEB loader module";
            return false;
        }
    }
    const std::uint32_t length = static_cast<std::uint32_t>(kGuestPebLdrData64MinimumSize);
    const std::array<std::uint8_t, 4U> lengthBytes{
        static_cast<std::uint8_t>(length & 0xFFU),
        static_cast<std::uint8_t>((length >> 8U) & 0xFFU),
        static_cast<std::uint8_t>((length >> 16U) & 0xFFU),
        static_cast<std::uint8_t>((length >> 24U) & 0xFFU)};
    const std::uint8_t initialized = 1U;
    if (!memory_->writeBytes(base_ + kGuestPebLdrData64LengthOffset, lengthBytes) ||
        !memory_->write64(base_ + kGuestPebLdrData64InLoadOrderOffset,
                          base_ + kGuestPebLdrData64InLoadOrderOffset) ||
        !memory_->write64(base_ + kGuestPebLdrData64InLoadOrderOffset + 8U,
                          base_ + kGuestPebLdrData64InLoadOrderOffset) ||
        !memory_->writeBytes(base_ + kGuestPebLdrData64InitializedOffset,
            std::span<const std::uint8_t>(&initialized, 1U))) {
        error = "Could not initialize guest PEB loader data";
        memory_ = nullptr;
        base_ = 0U;
        slots_.clear();
        return false;
    }
    return rebuildLists();
}

bool GuestPebLoaderLists64::writeEntry(
    std::size_t slot, const GuestPebLoaderModule64& module) {
    const auto entry = entryAddress(slot);
    const auto names = base_ + kNamesStart +
        static_cast<std::uint64_t>(slot) * kNameSlotSize;
    const std::array<std::uint8_t, 4U> imageSize{
        static_cast<std::uint8_t>(module.imageSize & 0xFFU),
        static_cast<std::uint8_t>((module.imageSize >> 8U) & 0xFFU),
        static_cast<std::uint8_t>((module.imageSize >> 16U) & 0xFFU),
        static_cast<std::uint8_t>((module.imageSize >> 24U) & 0xFFU)};
    return writeUnicode(*memory_, entry + kGuestLdrEntry64FullDllNameOffset,
                        names, module.fullName) &&
        writeUnicode(*memory_, entry + kGuestLdrEntry64BaseDllNameOffset,
                     names + kNameHalfSize, module.baseName) &&
        memory_->write64(entry + kGuestLdrEntry64DllBaseOffset,
                         module.imageBase) &&
        memory_->write64(entry + kGuestLdrEntry64EntryPointOffset,
                         module.entryPoint) &&
        memory_->writeBytes(entry + kGuestLdrEntry64SizeOfImageOffset,
                            imageSize);
}

bool GuestPebLoaderLists64::rebuildLists() {
    if (memory_ == nullptr || slots_.size() != kCapacity) return false;
    const std::array<std::uint64_t, 3U> heads{
        base_ + kGuestPebLdrData64InLoadOrderOffset,
        base_ + kGuestPebLdrData64InMemoryOrderOffset,
        base_ + kGuestPebLdrData64InInitializationOrderOffset};
    const std::array<std::uint64_t, 3U> offsets{
        kGuestLdrEntry64InLoadOrderLinksOffset,
        kGuestLdrEntry64InMemoryOrderLinksOffset,
        kGuestLdrEntry64InInitializationOrderLinksOffset};
    for (std::size_t list = 0U; list < heads.size(); ++list) {
        std::vector<std::uint64_t> links;
        links.reserve(loadOrder_.size());
        for (const auto index : loadOrder_) {
            if (index >= slots_.size() || !slots_[index].active) return false;
            if (list == 2U &&
                !slots_[index].module.includeInInitializationOrder) {
                continue;
            }
            links.push_back(entryAddress(index) + offsets[list]);
        }
        const auto first = links.empty() ? heads[list] : links.front();
        const auto last = links.empty() ? heads[list] : links.back();
        if (!memory_->write64(heads[list], first) ||
            !memory_->write64(heads[list] + 8U, last)) return false;
        for (std::size_t index = 0U; index < links.size(); ++index) {
            const auto next = index + 1U < links.size()
                ? links[index + 1U] : heads[list];
            const auto previous = index > 0U
                ? links[index - 1U] : heads[list];
            if (!memory_->write64(links[index], next) ||
                !memory_->write64(links[index] + 8U, previous)) return false;
        }
    }
    return true;
}

bool GuestPebLoaderLists64::insert(
    const GuestPebLoaderModule64& module, std::string& error) {
    error.clear();
    if (memory_ == nullptr || module.imageBase == 0U ||
        module.fullName.empty() || module.baseName.empty()) {
        error = "Guest PEB loader list is not initialized or module is invalid";
        return false;
    }
    for (const auto& slot : slots_) {
        if (slot.active && slot.module.imageBase == module.imageBase) {
            error = "Guest PEB loader module is already present";
            return false;
        }
    }
    for (std::size_t index = 0U; index < slots_.size(); ++index) {
        if (!slots_[index].active) {
            if (!writeEntry(index, module)) {
                error = "Guest PEB loader module name or entry does not fit";
                return false;
            }
            loadOrder_.push_back(index);
            slots_[index] = Slot{true, module};
            if (!rebuildLists()) {
                slots_[index] = Slot{};
                loadOrder_.pop_back();
                (void)rebuildLists();
                error = "Could not link guest PEB loader entry";
                return false;
            }
            return true;
        }
    }
    error = "Guest PEB loader list capacity is exhausted";
    return false;
}

bool GuestPebLoaderLists64::remove(
    std::uint64_t imageBase, std::string& error) {
    error.clear();
    if (memory_ == nullptr || imageBase == 0U) {
        error = "Guest PEB loader list is not initialized";
        return false;
    }
    for (std::size_t position = 0U; position < slots_.size(); ++position) {
        auto& slot = slots_[position];
        if (slot.active && slot.module.imageBase == imageBase) {
            const auto previous = slot;
            const auto orderPosition = std::find(
                loadOrder_.begin(), loadOrder_.end(), position);
            if (orderPosition == loadOrder_.end()) {
                error = "Guest PEB loader slot is missing from load order";
                return false;
            }
            const auto savedOrderPosition = static_cast<std::size_t>(
                std::distance(loadOrder_.begin(), orderPosition));
            loadOrder_.erase(orderPosition);
            slot = Slot{};
            if (!rebuildLists()) {
                slot = previous;
                loadOrder_.insert(loadOrder_.begin() +
                    static_cast<std::ptrdiff_t>(savedOrderPosition), position);
                (void)rebuildLists();
                error = "Could not unlink guest PEB loader entry";
                return false;
            }
            return true;
        }
    }
    error = "Guest PEB loader module is not present";
    return false;
}

std::size_t GuestPebLoaderLists64::size() const noexcept {
    return loadOrder_.size();
}

} // namespace wincompat::runtime
