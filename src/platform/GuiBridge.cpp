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

    // Mouse movement is state, not a sequence that applications need to
    // process exhaustively. Replace a pending move for the same window with
    // the newest coordinates so pointer movement cannot crowd out clicks,
    // wheel events, or character input.
    if (input.type == GuiInputType::mouseMove) {
        for (auto it = inputs_.rbegin(); it != inputs_.rend(); ++it) {
            if (it->windowId == input.windowId &&
                it->type == GuiInputType::mouseMove) {
                *it = input;
                return true;
            }
        }
    }

    if (inputs_.size() >= kMaximumQueuedItems) {
        return false;
    }
    inputs_.push_back(input);
    return true;
}

bool GuiBridge::peekInput(GuiInput& input) {
    std::lock_guard lock(mutex_);
    if (inputs_.empty()) {
        return false;
    }
    input = inputs_.front();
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
