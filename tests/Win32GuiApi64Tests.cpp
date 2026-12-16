#include "wincompat/platform/GuiBridge.hpp"
#include "wincompat/runtime/Win32GuiApi64.hpp"
#include "wincompat/runtime/Win32GuiMessage64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace wincompat;
constexpr std::uint64_t kThunkBase = 0x0000000050001800ULL;
constexpr std::uint64_t kReturnAddress = 0x0000000050000000ULL;
constexpr std::uint64_t kStack = 0x2000U;

bool expect(bool value, const char* message) {
    if (!value) std::cerr << "FAILED: " << message << '\n';
    return value;
}
bool write32(cpu::Memory64& memory, std::uint64_t address, std::uint32_t value) {
    const std::array<std::uint8_t, 4U> bytes{
        static_cast<std::uint8_t>(value),
        static_cast<std::uint8_t>(value >> 8U),
        static_cast<std::uint8_t>(value >> 16U),
        static_cast<std::uint8_t>(value >> 24U)};
    return memory.writeBytes(address, bytes);
}
bool writeWide(cpu::Memory64& memory, std::uint64_t address, const std::string& text) {
    std::vector<std::uint8_t> bytes;
    for (const auto character : text) {
        bytes.push_back(static_cast<std::uint8_t>(character));
        bytes.push_back(0U);
    }
    bytes.push_back(0U);
    bytes.push_back(0U);
    return memory.writeBytes(address, bytes);
}
}

int main() {
    cpu::Memory64 memory(0x10000U);
    platform::GuiBridge bridge;
    runtime::ApiRegistry registry;
    runtime::GuestApiDispatcher64 dispatcher;
    runtime::Win32ApiEnvironment64 environment;
    bool ok = true;
    ok &= expect(memory.map(0x1000U, 0x3000U, {true, true, false}),
                 "maps guest data and stack");
    ok &= expect(memory.map(kReturnAddress, 0x1000U, {true, false, true}),
                 "maps a valid API return address");
    const auto installed = runtime::registerGuiWin32Apis64(
        registry, dispatcher, memory, environment, bridge, kThunkBase);
    ok &= expect(installed.success && installed.apiCount == runtime::kGuiWin32Api64Count,
                 "registers the bounded user32 GUI API surface");

    const auto invoke = [&](std::size_t index,
                            std::array<std::uint64_t, 4U> arguments,
                            std::array<std::uint64_t, 4U> stackArguments = {}) {
        cpu::CpuState64 state{};
        state.registers[cpu::registerIndex(cpu::Register64::rsp)] = kStack;
        state.registers[cpu::registerIndex(cpu::Register64::rcx)] = arguments[0U];
        state.registers[cpu::registerIndex(cpu::Register64::rdx)] = arguments[1U];
        state.registers[cpu::registerIndex(cpu::Register64::r8)] = arguments[2U];
        state.registers[cpu::registerIndex(cpu::Register64::r9)] = arguments[3U];
        static_cast<void>(memory.write64(kStack, kReturnAddress));
        for (std::size_t slot = 0U; slot < stackArguments.size(); ++slot) {
            static_cast<void>(memory.write64(kStack + 0x28U + slot * 8U,
                                              stackArguments[slot]));
        }
        const auto dispatched = dispatcher.dispatch(
            kThunkBase + index * 16U, state, memory);
        return std::pair<runtime::ApiDispatchResult64, cpu::CpuState64>{
            dispatched, state};
    };

    constexpr std::uint64_t className = 0x1200U;
    constexpr std::uint64_t title = 0x1300U;
    constexpr std::uint64_t updatedTitle = 0x1400U;
    constexpr std::uint64_t classStruct = 0x1100U;
    ok &= expect(writeWide(memory, className, "WinCompatWindow") &&
                     writeWide(memory, title, "GUI smoke test") &&
                     writeWide(memory, updatedTitle, "Updated title") &&
                     write32(memory, classStruct, 80U) &&
                     memory.write64(classStruct + 8U, kReturnAddress) &&
                     memory.write64(classStruct + 64U, className),
                 "writes a minimal WNDCLASSEXW and UTF-16 strings");
    ok &= expect(memory.write64(classStruct + 8U, 0U),
                 "clears WndProc to exercise invalid registration");
    const auto rejectedClass = invoke(0U, {classStruct, 0U, 0U, 0U});
    ok &= expect(rejectedClass.first.success &&
                     rejectedClass.second.registers[cpu::registerIndex(cpu::Register64::rax)] == 0U,
                 "RegisterClassExW rejects a missing WndProc");
    ok &= expect(memory.write64(classStruct + 8U, kReturnAddress),
                 "restores an executable guest WndProc");
    const auto registered = invoke(0U, {classStruct, 0U, 0U, 0U});
    ok &= expect(registered.first.success &&
                     registered.second.registers[cpu::registerIndex(cpu::Register64::rax)] == 1U,
                 "RegisterClassExW records the guest window class and executable WndProc");

    const auto created = invoke(1U, {0U, className, title, 0x00CF0000U},
                                {10U, 20U, 480U, 320U});
    const auto hwnd = created.second.registers[cpu::registerIndex(cpu::Register64::rax)];
    ok &= expect(created.first.success && hwnd != 0U,
                 "CreateWindowExW returns a guest HWND");
    platform::GuiCommand command{};
    ok &= expect(bridge.poll(command) &&
                     command.type == platform::GuiCommandType::createWindow &&
                     command.width == 480 && command.height == 320 &&
                     command.text == "GUI smoke test",
                 "CreateWindowExW publishes the native window creation command");

    const auto shown = invoke(2U, {hwnd, 5U, 0U, 0U});
    ok &= expect(shown.first.success, "ShowWindow accepts the created HWND");
    ok &= expect(bridge.poll(command) &&
                     command.type == platform::GuiCommandType::showWindow,
                 "ShowWindow publishes a native visibility command");

    const auto titled = invoke(3U, {hwnd, updatedTitle, 0U, 0U});
    ok &= expect(titled.first.success && bridge.poll(command) &&
                     command.type == platform::GuiCommandType::setWindowTitle &&
                     command.text == "Updated title",
                 "SetWindowTextW publishes the updated window title");

    const auto destroyed = invoke(4U, {hwnd, 0U, 0U, 0U});
    ok &= expect(destroyed.first.success && bridge.poll(command) &&
                     command.type == platform::GuiCommandType::destroyWindow,
                 "DestroyWindow publishes native window teardown");
    runtime::Win32GuiMessageBatch64 translated{};
    ok &= expect(runtime::translateGuiInput64(
                     platform::GuiInput{platform::GuiInputType::leftClick, 1U, 12, 34},
                     hwnd, translated) &&
                     translated.count == 2U &&
                     translated.messages[0U].message == 0x0201U &&
                     translated.messages[0U].wParam == 1U &&
                     translated.messages[1U].message == 0x0202U &&
                     translated.messages[1U].wParam == 0U &&
                     translated.messages[0U].lParam == 0x0022000c,
                 "translates a left click into ordered Win32 down/up messages");
    ok &= expect(runtime::translateGuiInput64(
                     platform::GuiInput{platform::GuiInputType::rightClick, 1U, 5, 9},
                     hwnd, translated) &&
                     translated.count == 2U &&
                     translated.messages[0U].message == 0x0204U &&
                     translated.messages[1U].message == 0x0205U,
                 "translates a right click into ordered Win32 down/up messages");
    ok &= expect(runtime::translateGuiInput64(
                     platform::GuiInput{platform::GuiInputType::mouseMove, 1U, -2, 7},
                     hwnd, translated) &&
                     translated.count == 1U &&
                     translated.messages[0U].message == 0x0200U &&
                     static_cast<std::uint64_t>(translated.messages[0U].lParam) ==
                         0x0007fffeU,
                 "preserves signed client coordinates for mouse movement");
    ok &= expect(runtime::translateGuiInput64(
                     platform::GuiInput{platform::GuiInputType::wheel, 1U, 20, -120},
                     hwnd, translated) &&
                     translated.count == 1U &&
                     translated.messages[0U].message == 0x020aU &&
                     translated.messages[0U].wParam == 0xff880000U &&
                     translated.messages[0U].lParam == 0,
                 "encodes wheel delta in the high word of wParam");
    ok &= expect(!runtime::translateGuiInput64(
                     platform::GuiInput{platform::GuiInputType::leftClick, 1U, 0, 0},
                     0U, translated) && translated.count == 0U,
                 "rejects messages without a valid HWND");

    ok &= expect(bridge.postInput(platform::GuiInput{
                     platform::GuiInputType::leftClick, 7U, 21, 43}) &&
                     runtime::pollWin32GuiMessage64(bridge, translated) &&
                     translated.count == 2U &&
                     translated.messages[0U].hwnd == 0x5743000000000007ULL &&
                     translated.messages[0U].message == 0x0201U &&
                     translated.messages[1U].message == 0x0202U,
                 "drains native input and resolves its guest HWND into Win32 messages");
    ok &= expect(bridge.postInput(platform::GuiInput{
                     platform::GuiInputType::wheel, 0U, 0, -120}) &&
                     !runtime::pollWin32GuiMessage64(bridge, translated) &&
                     translated.count == 0U,
                 "drops native input without a guest window identifier");

    runtime::Win32GuiMessageQueue64 messageQueue;
    ok &= expect(messageQueue.post(translated) == false &&
                     messageQueue.size() == 0U,
                 "rejects empty message batches");
    ok &= expect(runtime::translateGuiInput64(
                     platform::GuiInput{platform::GuiInputType::leftClick, 7U, 4, 8},
                     hwnd, translated) &&
                     messageQueue.post(translated) &&
                     messageQueue.size() == 2U,
                 "queues both messages from one click atomically");
    runtime::Win32GuiMessage64 queued{};
    ok &= expect(messageQueue.peek(queued, false) &&
                     queued.message == 0x0201U &&
                     messageQueue.size() == 2U,
                 "supports non-removing message inspection");
    ok &= expect(messageQueue.peek(queued) &&
                     queued.message == 0x0201U &&
                     messageQueue.peek(queued) &&
                     queued.message == 0x0202U &&
                     messageQueue.size() == 0U,
                 "removes queued click messages in FIFO order");

    runtime::Win32GuiMessageBatch64 clickBatch{};
    ok &= expect(runtime::translateGuiInput64(
                     platform::GuiInput{platform::GuiInputType::leftClick, 7U, 1, 2},
                     hwnd, clickBatch),
                 "prepares a valid two-message click batch");
    bool filledQueue = true;
    for (std::size_t index = 0U;
         index < runtime::Win32GuiMessageQueue64::kCapacity / 2U; ++index) {
        filledQueue = filledQueue && messageQueue.post(clickBatch);
    }
    const auto fullQueueSize = messageQueue.size();
    ok &= expect(filledQueue &&
                     fullQueueSize == runtime::Win32GuiMessageQueue64::kCapacity &&
                     !messageQueue.post(clickBatch) &&
                     messageQueue.size() == fullQueueSize,
                 "rejects a full-queue batch without partially posting it");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
