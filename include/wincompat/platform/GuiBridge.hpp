#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <utility>

namespace wincompat::platform {

enum class GuiCommandType : std::uint32_t {
    createWindow = 1,
    showWindow = 2,
    destroyWindow = 3,
    setWindowTitle = 4,
    drawText = 5,
    fillRect = 6,
    strokeRect = 7,
    hideWindow = 8,
    clearWindow = 9,
    setCursor = 10,
    createEditControl = 11,
    updateEditControl = 12
};

struct GuiCommand {
    GuiCommandType type{GuiCommandType::createWindow};
    std::uint64_t windowId{0U};
    std::uint64_t parentWindowId{0U};
    std::uint32_t style{0U};
    std::int32_t x{0};
    std::int32_t y{0};
    std::int32_t width{0};
    std::int32_t height{0};
    std::uint8_t red{0U};
    std::uint8_t green{0U};
    std::uint8_t blue{0U};
    std::uint8_t alpha{255U};
    std::int32_t lineWidth{1};
    std::string text;
};

enum class GuiInputType : std::uint32_t {
    tap = 1,       // legacy left-click event
    close = 2,
    mouseMove = 3,
    leftClick = 4,
    rightClick = 5,
    wheel = 6,
    character = 7
};

struct GuiInput {
    GuiInputType type{GuiInputType::tap};
    std::uint64_t windowId{0U};
    std::int32_t x{0};
    std::int32_t y{0};
};

// Thread-safe, bounded transport between the guest Win32 implementation and
// the native UI. Producers never block the guest indefinitely when the UI is
// not draining commands.
class GuiBridge final {
public:
    static constexpr std::size_t kMaximumQueuedItems = 256U;

    [[nodiscard]] bool publish(GuiCommand command);
    [[nodiscard]] bool poll(GuiCommand& command);
    [[nodiscard]] bool postInput(const GuiInput& input);
    [[nodiscard]] bool peekInput(GuiInput& input);
    [[nodiscard]] bool pollInput(GuiInput& input);
    void clear() noexcept;

private:
    std::mutex mutex_;
    std::deque<GuiCommand> commands_;
    std::deque<GuiInput> inputs_;
};

} // namespace wincompat::platform
