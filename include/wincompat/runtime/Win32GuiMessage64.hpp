#pragma once

#include "wincompat/platform/GuiBridge.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>

namespace wincompat::runtime {

// Minimal Win32 MSG-compatible payloads produced from native iOS input.
// Mouse-move and button coordinates are client coordinates. The current
// native input payload carries wheel delta in y (not a screen-space point), so
// wheel lParam is zero; character input maps one UTF-16 unit to WM_CHAR.
struct Win32GuiMessage64 {
    std::uint64_t hwnd{0U};
    std::uint32_t message{0U};
    std::uint64_t wParam{0U};
    std::int64_t lParam{0};
    std::uint32_t time{0U};
    std::int32_t pointX{0};
    std::int32_t pointY{0};
};

struct Win32GuiMessageBatch64 {
    std::array<Win32GuiMessage64, 2U> messages{};
    std::size_t count{0U};
};

[[nodiscard]] inline std::uint64_t packGuiCoordinates64(
    std::int32_t x, std::int32_t y) noexcept {
    const auto low = static_cast<std::uint16_t>(x);
    const auto high = static_cast<std::uint16_t>(y);
    return static_cast<std::uint64_t>(low) |
        (static_cast<std::uint64_t>(high) << 16U);
}

[[nodiscard]] inline bool translateGuiInput64(
    const platform::GuiInput& input, std::uint64_t hwnd,
    Win32GuiMessageBatch64& output) noexcept {
    constexpr std::uint32_t kWmClose = 0x0010U;
    constexpr std::uint32_t kWmMouseMove = 0x0200U;
    constexpr std::uint32_t kWmLButtonDown = 0x0201U;
    constexpr std::uint32_t kWmLButtonUp = 0x0202U;
    constexpr std::uint32_t kWmRButtonDown = 0x0204U;
    constexpr std::uint32_t kWmRButtonUp = 0x0205U;
    constexpr std::uint32_t kWmMouseWheel = 0x020AU;
    constexpr std::uint32_t kWmChar = 0x0102U;
    constexpr std::uint64_t kMkLButton = 0x0001U;
    constexpr std::uint64_t kMkRButton = 0x0002U;

    output = {};
    if (hwnd == 0U) return false;
    const auto coordinates = packGuiCoordinates64(input.x, input.y);
    switch (input.type) {
    case platform::GuiInputType::tap:
    case platform::GuiInputType::leftClick:
        output.messages[0U] = {hwnd, kWmLButtonDown, kMkLButton,
                               static_cast<std::int64_t>(coordinates)};
        output.messages[1U] = {hwnd, kWmLButtonUp, 0U,
                               static_cast<std::int64_t>(coordinates)};
        output.count = 2U;
        return true;
    case platform::GuiInputType::rightClick:
        output.messages[0U] = {hwnd, kWmRButtonDown, kMkRButton,
                               static_cast<std::int64_t>(coordinates)};
        output.messages[1U] = {hwnd, kWmRButtonUp, 0U,
                               static_cast<std::int64_t>(coordinates)};
        output.count = 2U;
        return true;
    case platform::GuiInputType::mouseMove:
        output.messages[0U] = {hwnd, kWmMouseMove, 0U,
                               static_cast<std::int64_t>(coordinates)};
        output.count = 1U;
        return true;
    case platform::GuiInputType::wheel:
        output.messages[0U] = {
            hwnd, kWmMouseWheel,
            static_cast<std::uint64_t>(
                static_cast<std::uint16_t>(input.y)) << 16U,
            0};
        output.count = 1U;
        return true;
    case platform::GuiInputType::close:
        output.messages[0U] = {hwnd, kWmClose, 0U, 0};
        output.count = 1U;
        return true;
    case platform::GuiInputType::character:
        if (input.x < 0 || input.x > 0xffff) return false;
        output.messages[0U] = {
            hwnd, kWmChar, static_cast<std::uint16_t>(input.x), 1};
        output.count = 1U;
        return true;
    }
    return false;
}

[[nodiscard]] inline bool pollWin32GuiMessage64(
    platform::GuiBridge& bridge,
    Win32GuiMessageBatch64& output) noexcept {
    platform::GuiInput input{};
    if (!bridge.pollInput(input) || input.windowId == 0U ||
        input.windowId > 0x0000ffffffffffffULL) {
        output = {};
        return false;
    }
    constexpr std::uint64_t kHwndTag = 0x5743000000000000ULL;
    return translateGuiInput64(input, kHwndTag | input.windowId, output);
}

class Win32GuiMessageQueue64 {
public:
    static constexpr std::size_t kCapacity = 256U;

    [[nodiscard]] bool post(
        const Win32GuiMessageBatch64& batch) noexcept {
        if (batch.count == 0U || batch.count > batch.messages.size() ||
            batch.count > kCapacity - count_) {
            return false;
        }
        for (std::size_t index = 0U; index < batch.count; ++index) {
            const auto tail = (head_ + count_) % kCapacity;
            messages_[tail] = batch.messages[index];
            ++count_;
        }
        return true;
    }

    [[nodiscard]] bool post(const Win32GuiMessage64& message) noexcept {
        if (count_ == kCapacity) return false;
        const auto tail = (head_ + count_) % kCapacity;
        messages_[tail] = message;
        ++count_;
        return true;
    }

    [[nodiscard]] bool peek(
        Win32GuiMessage64& message, bool remove = true) noexcept {
        if (count_ == 0U) return false;
        message = messages_[head_];
        if (remove) {
            head_ = (head_ + 1U) % kCapacity;
            --count_;
        }
        return true;
    }

    [[nodiscard]] bool retrieve(
        Win32GuiMessage64& message, std::uint64_t hwndFilter,
        std::uint32_t minimum, std::uint32_t maximum,
        bool remove = true) noexcept {
        const auto lowMinimum = minimum & 0xffffU;
        const auto lowMaximum = maximum & 0xffffU;
        for (std::size_t offset = 0U; offset < count_; ++offset) {
            const auto index = (head_ + offset) % kCapacity;
            const auto& candidate = messages_[index];
            const bool isQuit = candidate.message == 0x0012U;
            if (!isQuit &&
                hwndFilter == std::numeric_limits<std::uint64_t>::max()) {
                if (candidate.hwnd != 0U) continue;
            } else if (!isQuit && hwndFilter != 0U &&
                       candidate.hwnd != hwndFilter) {
                continue;
            }
            if (!isQuit && (minimum != 0U || maximum != 0U) &&
                (candidate.message < lowMinimum ||
                 candidate.message > lowMaximum)) continue;
            message = candidate;
            if (remove) {
                for (std::size_t move = offset; move + 1U < count_; ++move) {
                    messages_[(head_ + move) % kCapacity] =
                        messages_[(head_ + move + 1U) % kCapacity];
                }
                --count_;
            }
            return true;
        }
        return false;
    }

    [[nodiscard]] std::size_t size() const noexcept {
        return count_;
    }

    [[nodiscard]] std::size_t available() const noexcept {
        return kCapacity - count_;
    }

    [[nodiscard]] bool contains(
        std::uint64_t hwnd, std::uint32_t message) const noexcept {
        for (std::size_t offset = 0U; offset < count_; ++offset) {
            const auto& candidate = messages_[(head_ + offset) % kCapacity];
            if (candidate.hwnd == hwnd && candidate.message == message) {
                return true;
            }
        }
        return false;
    }

    void erase(std::uint64_t hwnd, std::uint32_t message) noexcept {
        const auto originalCount = count_;
        std::size_t kept = 0U;
        for (std::size_t offset = 0U; offset < originalCount; ++offset) {
            const auto candidate = messages_[(head_ + offset) % kCapacity];
            if (candidate.hwnd == hwnd && candidate.message == message) continue;
            messages_[(head_ + kept) % kCapacity] = candidate;
            ++kept;
        }
        count_ = kept;
    }

    void eraseForWindow(std::uint64_t hwnd) noexcept {
        const auto originalCount = count_;
        std::size_t kept = 0U;
        for (std::size_t offset = 0U; offset < originalCount; ++offset) {
            const auto candidate = messages_[(head_ + offset) % kCapacity];
            if (candidate.hwnd == hwnd) continue;
            messages_[(head_ + kept) % kCapacity] = candidate;
            ++kept;
        }
        count_ = kept;
    }

    void clear() noexcept {
        head_ = 0U;
        count_ = 0U;
    }

private:
    std::array<Win32GuiMessage64, kCapacity> messages_{};
    std::size_t head_{0U};
    std::size_t count_{0U};
};

} // namespace wincompat::runtime
