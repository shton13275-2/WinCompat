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

    const GuiInput tap{GuiInputType::tap, 7U, 12, 34};
    ok &= expect(bridge.postInput(tap), "posts native tap input");
    ok &= expect(bridge.pollInput(input) &&
                     input.type == GuiInputType::tap &&
                     input.windowId == 7U && input.x == 12 && input.y == 34,
                 "returns native input to the guest side");

    for (std::size_t index = 0U; index < GuiBridge::kMaximumQueuedItems; ++index) {
        ok &= expect(bridge.publish(GuiCommand{}), "accepts commands up to queue capacity");
    }
    ok &= expect(!bridge.publish(GuiCommand{}), "bounds command queue growth");
    bridge.clear();
    ok &= expect(!bridge.poll(command), "clear resets pending commands");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
