#include "wincompat/platform/GuiBridge.hpp"

namespace wincompat::platform {

bool GuiBridge::publish(GuiCommand command) {
    std::lock_guard lock(mutex_);
    if (commands_.size() >= kMaximumQueuedItems) {
        return false;
    }
    commands_.push_back(std::move(command));
    return true;
}

bool GuiBridge::poll(GuiCommand& command) {
    std::lock_guard lock(mutex_);
    if (commands_.empty()) {
        return false;
    }
    command = std::move(commands_.front());
    commands_.pop_front();
    return true;
}

bool GuiBridge::postInput(const GuiInput& input) {
    std::lock_guard lock(mutex_);
    if (inputs_.size() >= kMaximumQueuedItems) {
        return false;
    }
    inputs_.push_back(input);
    return true;
}

bool GuiBridge::pollInput(GuiInput& input) {
    std::lock_guard lock(mutex_);
    if (inputs_.empty()) {
        return false;
    }
    input = inputs_.front();
    inputs_.pop_front();
    return true;
}

void GuiBridge::clear() noexcept {
    std::lock_guard lock(mutex_);
    commands_.clear();
    inputs_.clear();
}

} // namespace wincompat::platform
