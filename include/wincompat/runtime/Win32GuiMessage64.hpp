#pragma once

#include "wincompat/platform/GuiBridge.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace wincompat::runtime {

// Minimal Win32 MSG-compatible payloads produced from native iOS input.
// Mouse-move and button coordinates are client coordinates. The current
// native input payload carries wheel delta in y (not a screen-space point), so
// wheel lParam is zero until the transport carries both values separately.
struct Win32GuiMessage64 {
    std::uint64_t hwnd{0U};
    std::uint32_t message{0U};
    std::uint64_t wParam{0U};
    std::int64_t lParam{0};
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

    [[nodiscard]] std::size_t size() const noexcept {
        return count_;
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
