#include "wincompat/platform/GuiBridge.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}
}

int main() {
    using namespace wincompat::platform;
    bool ok = true;
    GuiBridge bridge;
    GuiCommand command{};
    GuiInput input{};

    ok &= expect(!bridge.poll(command), "empty command queue reports no event");
    ok &= expect(!bridge.pollInput(input), "empty input queue reports no event");

    GuiCommand create{};
    create.type = GuiCommandType::createWindow;
    create.windowId = 7U;
    create.width = 320;
    create.height = 240;
    create.text = "WinCompat test";
    ok &= expect(bridge.publish(create), "publishes a window creation command");
    ok &= expect(bridge.poll(command) &&
                     command.type == GuiCommandType::createWindow &&
                     command.windowId == 7U && command.width == 320 &&
                     command.height == 240 && command.text == "WinCompat test",
                 "preserves command fields and FIFO delivery");

    GuiCommand fill{};
    fill.type = GuiCommandType::fillRect;
    fill.windowId = 7U;
    fill.x = 10;
    fill.y = 20;
    fill.width = 80;
    fill.height = 40;
    fill.red = 24U;
    fill.green = 128U;
    fill.blue = 240U;
    fill.alpha = 200U;
    ok &= expect(bridge.publish(fill), "publishes a filled rectangle");
    ok &= expect(bridge.poll(command) &&
                     command.type == GuiCommandType::fillRect &&
                     command.windowId == 7U && command.x == 10 &&
                     command.y == 20 && command.width == 80 &&
                     command.height == 40 && command.red == 24U &&
                     command.green == 128U && command.blue == 240U &&
                     command.alpha == 200U,
                 "preserves filled rectangle geometry and color");

    GuiCommand stroke{};
    stroke.type = GuiCommandType::strokeRect;
    stroke.windowId = 7U;
    stroke.width = 64;
    stroke.height = 32;
    stroke.lineWidth = 3;
    ok &= expect(bridge.publish(stroke) && bridge.poll(command) &&
                     command.type == GuiCommandType::strokeRect &&
                     command.lineWidth == 3,
                 "preserves rectangle outline width");

    const GuiInput tap{GuiInputType::tap, 7U, 12, 34};
    ok &= expect(bridge.postInput(tap), "posts legacy native tap input");
    ok &= expect(bridge.peekInput(input) &&
                     input.type == GuiInputType::tap &&
                     input.windowId == 7U && input.x == 12 && input.y == 34 &&
                     bridge.peekInput(input) && input.type == GuiInputType::tap,
                 "peeks native input without consuming or reordering it");
    ok &= expect(bridge.pollInput(input) &&
                     input.type == GuiInputType::tap &&
                     input.windowId == 7U && input.x == 12 && input.y == 34,
                 "returns legacy tap input to the guest side");

    const GuiInput mouseMove{GuiInputType::mouseMove, 7U, 20, 30};
    const GuiInput latestMouseMove{GuiInputType::mouseMove, 7U, 44, 55};
    const GuiInput leftClick{GuiInputType::leftClick, 7U, 20, 30};
    const GuiInput rightClick{GuiInputType::rightClick, 7U, 20, 30};
    const GuiInput wheel{GuiInputType::wheel, 7U, 0, -120};
    ok &= expect(bridge.postInput(mouseMove) &&
                     bridge.postInput(latestMouseMove) &&
                     bridge.postInput(leftClick) &&
                     bridge.postInput(rightClick) &&
                     bridge.postInput(wheel),
                 "queues cursor movement, left/right click, and wheel events");
    ok &= expect(bridge.pollInput(input) &&
                     input.type == GuiInputType::mouseMove &&
                     input.x == 44 && input.y == 55 &&
                     bridge.pollInput(input) && input.type == GuiInputType::leftClick &&
                     bridge.pollInput(input) && input.type == GuiInputType::rightClick &&
                     bridge.pollInput(input) && input.type == GuiInputType::wheel &&
                     input.y == -120,
                 "coalesces stale movement while preserving clicks and wheel order");

    for (std::size_t index = 0U; index < GuiBridge::kMaximumQueuedItems; ++index) {
        ok &= expect(bridge.publish(GuiCommand{}), "accepts commands up to queue capacity");
    }
    ok &= expect(!bridge.publish(GuiCommand{}), "bounds command queue growth");
    bridge.clear();
    ok &= expect(!bridge.poll(command), "clear resets pending commands");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
