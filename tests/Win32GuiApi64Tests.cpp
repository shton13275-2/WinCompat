#include "wincompat/pe/PEImage.hpp"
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
bool read32(const cpu::Memory64& memory, std::uint64_t address, std::uint32_t& value) {
    std::array<std::uint8_t, 4U> bytes{};
    if (!memory.readBytes(address, bytes)) return false;
    value = static_cast<std::uint32_t>(bytes[0U]) |
        (static_cast<std::uint32_t>(bytes[1U]) << 8U) |
        (static_cast<std::uint32_t>(bytes[2U]) << 16U) |
        (static_cast<std::uint32_t>(bytes[3U]) << 24U);
    return true;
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
    // Leave room for the 64 KiB guest WndProc callback stack in addition
    // to the test image, API thunks, and message buffers.
    cpu::Memory64 memory(0x20000U);
    platform::GuiBridge bridge;
    runtime::ApiRegistry registry;
    runtime::GuestApiDispatcher64 dispatcher;
    runtime::Win32ApiEnvironment64 environment;
    bool ok = true;
    ok &= expect(memory.map(0x1000U, 0x3000U, {true, true, false}),
                 "maps guest data and stack");
    ok &= expect(memory.map(kReturnAddress, 0x1000U, {true, false, true}),
                 "maps a valid API return address");
    runtime::Win32GuiExecutionContext64 executionContext{};
    const auto installed = runtime::registerGuiWin32Apis64(
        registry, dispatcher, memory, environment, bridge, kThunkBase,
        &executionContext);
    ok &= expect(installed.success && installed.apiCount == runtime::kGuiWin32Api64Count,
                 "registers the bounded user32 GUI API surface");
    ok &= expect(registry.hasModule("comctl32.dll"),
                 "registers the built-in COMCTL32 module namespace");
    pe::ImportedSymbol initCommonControlsOrdinal{};
    initCommonControlsOrdinal.byOrdinal = true;
    initCommonControlsOrdinal.ordinal = 17U;
    const auto ordinal17 = registry.resolve("COMCTL32.dll", initCommonControlsOrdinal);
    ok &= expect(ordinal17.status == runtime::ApiLookupStatus::found &&
                     ordinal17.guestAddress == kThunkBase +
                         (runtime::kGuiWin32Api64Count - 1U) * 16U &&
                     ordinal17.executable,
                 "resolves COMCTL32 ordinal #17 to InitCommonControls");
    ok &= expect(write32(memory, 0x1700U, 8U) &&
                     write32(memory, 0x1704U, 0x00000100U),
                 "writes a valid INITCOMMONCONTROLSEX structure");
    const auto commonControls = [&]() {
        cpu::CpuState64 state{};
        state.registers[cpu::registerIndex(cpu::Register64::rsp)] = kStack;
        state.registers[cpu::registerIndex(cpu::Register64::rcx)] = 0x1700U;
        static_cast<void>(memory.write64(kStack, kReturnAddress));
        const auto dispatched = dispatcher.dispatch(
            kThunkBase + (runtime::kGuiWin32Api64Count -
                runtime::kComctl32GuiWin32Api64Count) * 16U,
            state, memory);
        return std::pair<runtime::ApiDispatchResult64, cpu::CpuState64>{
            dispatched, state};
    }();
    ok &= expect(commonControls.first.success &&
                     commonControls.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 1U,
                 "InitCommonControlsEx accepts a valid initialization structure");
    ok &= expect(write32(memory, 0x1704U, 0U),
                 "writes invalid zero common-control flags");
    const auto invalidCommonControls = [&]() {
        cpu::CpuState64 state{};
        state.registers[cpu::registerIndex(cpu::Register64::rsp)] = kStack;
        state.registers[cpu::registerIndex(cpu::Register64::rcx)] = 0x1700U;
        static_cast<void>(memory.write64(kStack, kReturnAddress));
        const auto dispatched = dispatcher.dispatch(
            kThunkBase + (runtime::kGuiWin32Api64Count -
                runtime::kComctl32GuiWin32Api64Count) * 16U,
            state, memory);
        return std::pair<runtime::ApiDispatchResult64, cpu::CpuState64>{
            dispatched, state};
    }();
    ok &= expect(invalidCommonControls.first.success &&
                     invalidCommonControls.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 0U,
                 "InitCommonControlsEx rejects zero initialization flags");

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

    const auto getParentInvalid = invoke(30U, {0U, 0U, 0U, 0U});
    ok &= expect(getParentInvalid.first.success &&
                     getParentInvalid.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 0U,
                 "GetParent safely rejects an invalid HWND");
    const auto getDlgItemInvalid = invoke(31U, {0U, 1U, 0U, 0U});
    ok &= expect(getDlgItemInvalid.first.success &&
                     getDlgItemInvalid.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 0U,
                 "GetDlgItem safely rejects an invalid parent HWND");
    const auto getWindowTextLengthInvalid = invoke(32U, {0U, 0U, 0U, 0U});
    ok &= expect(getWindowTextLengthInvalid.first.success &&
                     getWindowTextLengthInvalid.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 0U,
                 "GetWindowTextLengthW safely rejects an invalid HWND");
    const auto sendMessageInvalid = invoke(
        34U, {0U, 0x000fU, 0U, 0U});
    ok &= expect(sendMessageInvalid.first.success &&
                     sendMessageInvalid.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 0U,
                 "SendMessageW safely rejects an invalid HWND");
    constexpr std::size_t menuApiBase =
        runtime::kGuiWin32Api64Count - runtime::kComctl32GuiWin32Api64Count - runtime::kAdditionalUser32GuiWin32Api64Count + 6U;
    const auto popupMenu = invoke(menuApiBase, {0U, 0U, 0U, 0U});
    const auto popupHandle = popupMenu.second.registers[
        cpu::registerIndex(cpu::Register64::rax)];
    ok &= expect(popupMenu.first.success && popupHandle != 0U,
                 "CreatePopupMenu returns a valid menu handle");
    const auto appendSeparator = invoke(
        menuApiBase + 2U, {popupHandle, 0U, 123U, 0U});
    ok &= expect(appendSeparator.first.success &&
                     appendSeparator.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 1U,
                 "AppendMenuW appends a separator item");
    const auto menuItemCount = invoke(menuApiBase + 3U, {popupHandle, 0U, 0U, 0U});
    ok &= expect(menuItemCount.first.success &&
                     menuItemCount.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 1U,
                 "GetMenuItemCount reports stored menu items");
    const auto disableMenuItem = invoke(menuApiBase + 7U, {popupHandle, 123U, 0x0002U, 0U});
    ok &= expect(disableMenuItem.first.success &&
                     disableMenuItem.second.registers[cpu::registerIndex(cpu::Register64::rax)] == 0U,
                 "EnableMenuItem returns the previous enabled state");
    const auto checkMenuItem = invoke(menuApiBase + 8U, {popupHandle, 123U, 0x0008U, 0U});
    ok &= expect(checkMenuItem.first.success &&
                     checkMenuItem.second.registers[cpu::registerIndex(cpu::Register64::rax)] == 0U,
                 "CheckMenuItem updates the checked state");
    const auto removeMenuItem = invoke(menuApiBase + 6U, {popupHandle, 123U, 0U, 0U});
    ok &= expect(removeMenuItem.first.success &&
                     removeMenuItem.second.registers[cpu::registerIndex(cpu::Register64::rax)] == 1U,
                 "RemoveMenu removes an item by command ID");
    ok &= expect(write32(memory, 0x1900U, 80U) &&
                     write32(memory, 0x1904U, 0x00000103U),
                 "prepares MENUITEMINFOW for reading state and ID");
    const auto getMenuItemInfo = invoke(
        menuApiBase + 10U, {popupHandle, 0U, 1U, 0x1900U});
    std::uint32_t returnedMenuItemId = 0U;
    ok &= expect(getMenuItemInfo.first.success &&
                     read32(memory, 0x1910U, returnedMenuItemId) &&
                     returnedMenuItemId == 123U,
                 "GetMenuItemInfoW returns the stored command ID");
    ok &= expect(write32(memory, 0x1904U, 0x1U) &&
                     write32(memory, 0x190cU, 0x8U),
                 "prepares checked state for MENUITEMINFOW update");
    const auto setMenuItemInfo = invoke(
        menuApiBase + 11U, {popupHandle, 123U, 0U, 0x1900U});
    ok &= expect(setMenuItemInfo.first.success &&
                     setMenuItemInfo.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 1U,
                 "SetMenuItemInfoW updates an item by command ID");
    ok &= expect(write32(memory, 0x1900U, 80U) &&
                     write32(memory, 0x1904U, 0x2U) &&
                     write32(memory, 0x1910U, 456U),
                 "prepares a new MENUITEMINFOW item");
    const auto insertMenuItem = invoke(
        menuApiBase + 12U, {popupHandle, 1U, 1U, 0x1900U});
    ok &= expect(insertMenuItem.first.success &&
                     insertMenuItem.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 1U,
                 "InsertMenuItemW inserts an item at a position");
    ok &= expect(write32(memory, 0x1904U, 0x1U),
                 "prepares MENUITEMINFOW state query");
    const auto verifyCheckedState = invoke(
        menuApiBase + 10U, {popupHandle, 0U, 1U, 0x1900U});
    std::uint32_t returnedMenuItemState = 0U;
    ok &= expect(verifyCheckedState.first.success &&
                     read32(memory, 0x190cU, returnedMenuItemState) &&
                     (returnedMenuItemState & 0x8U) != 0U,
                 "GetMenuItemInfoW returns the updated checked state");
    const auto menuCountAfterInsert = invoke(menuApiBase + 3U, {popupHandle, 0U, 0U, 0U});
    ok &= expect(menuCountAfterInsert.first.success &&
                     menuCountAfterInsert.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 2U,
                 "InsertMenuItemW increases the menu item count");
    const auto destroyPopupMenu = invoke(menuApiBase + 1U, {popupHandle, 0U, 0U, 0U});
    ok &= expect(destroyPopupMenu.first.success &&
                     destroyPopupMenu.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 1U,
                 "DestroyMenu releases a created menu");
    const auto setDlgItemTextInvalid = invoke(
        33U, {0U, 1U, 0x1800U, 0U});
    ok &= expect(setDlgItemTextInvalid.first.success &&
                     setDlgItemTextInvalid.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 0U,
                 "SetDlgItemTextW safely rejects an invalid parent HWND");
    for (const auto* name : {"GetParent", "GetDlgItem", "GetWindowTextLengthW", "SetDlgItemTextW", "SendMessageW", "CreatePopupMenu", "DestroyMenu", "AppendMenuW", "GetMenuItemCount", "GetMenu", "SetMenu", "RemoveMenu", "EnableMenuItem", "CheckMenuItem", "GetSubMenu", "GetMenuItemInfoW", "SetMenuItemInfoW", "InsertMenuItemW"}) {
        pe::ImportedSymbol symbol{};
        symbol.name = name;
        ok &= expect(registry.resolve("user32.dll", symbol).status ==
                         runtime::ApiLookupStatus::found,
                     "registers the additional USER32 query API");
    }

    ok &= expect(registry.resolve("comctl32.dll", initCommonControlsOrdinal).status ==
                     runtime::ApiLookupStatus::found,
                 "resolves COMCTL32 ordinal 17 as InitCommonControls");
    const auto initCommonControls = invoke(
        runtime::kGuiWin32Api64Count - 1U, {0U, 0U, 0U, 0U});
    ok &= expect(initCommonControls.first.success,
                 "InitCommonControls ordinal 17 dispatches without parameters");

    constexpr std::size_t imageListCreateIndex = runtime::kGuiWin32Api64Count - 6U;
    constexpr std::size_t imageListDestroyIndex = runtime::kGuiWin32Api64Count - 5U;
    constexpr std::size_t imageListCountIndex = runtime::kGuiWin32Api64Count - 4U;
    constexpr std::size_t imageListAddMaskedIndex = runtime::kGuiWin32Api64Count - 3U;
    constexpr std::size_t imageListReplaceIconIndex = runtime::kGuiWin32Api64Count - 2U;
    const auto imageListCreated = invoke(imageListCreateIndex, {16U, 16U, 0x21U, 0U},
                                         {4U});
    const auto imageList = imageListCreated.second.registers[
        cpu::registerIndex(cpu::Register64::rax)];
    ok &= expect(imageListCreated.first.success && imageList != 0U,
                 "ImageList_Create creates a bounded guest image-list handle");
    const auto initialImageCount = invoke(imageListCountIndex, {imageList, 0U, 0U, 0U});
    ok &= expect(initialImageCount.first.success &&
                     initialImageCount.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 0U,
                 "ImageList_Create reserves initial capacity without creating images");
    const auto imageAdded = invoke(imageListAddMaskedIndex, {imageList, 0x2200U, 0U, 0U});
    ok &= expect(imageAdded.first.success &&
                     imageAdded.second.registers[cpu::registerIndex(cpu::Register64::rax)] == 0U,
                 "ImageList_AddMasked appends an image slot");
    const auto imageReplaced = invoke(imageListReplaceIconIndex, {imageList, 0xffffffffffffffffULL, 0x2300U, 0U});
    ok &= expect(imageReplaced.first.success &&
                     imageReplaced.second.registers[cpu::registerIndex(cpu::Register64::rax)] == 1U,
                 "ImageList_ReplaceIcon appends when index is -1");
    const auto imageCount = invoke(imageListCountIndex, {imageList, 0U, 0U, 0U});
    ok &= expect(imageCount.first.success &&
                     imageCount.second.registers[cpu::registerIndex(cpu::Register64::rax)] == 2U,
                 "ImageList_GetImageCount reports the current image-slot count");
    const auto imageListDestroyed = invoke(imageListDestroyIndex, {imageList, 0U, 0U, 0U});
    ok &= expect(imageListDestroyed.first.success &&
                     imageListDestroyed.second.registers[cpu::registerIndex(cpu::Register64::rax)] == 1U,
                 "ImageList_Destroy releases the image-list handle");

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

    const auto comctlBase = runtime::kGuiWin32Api64Count -
        runtime::kComctl32GuiWin32Api64Count;
    constexpr std::uint64_t toolbarButtons = 0x5000U;
    ok &= expect(memory.map(toolbarButtons, 0x1000U, {true, true, false}),
                 "maps toolbar button descriptors");
    const auto toolbar = [&]() {
        cpu::CpuState64 state{};
        state.registers[cpu::registerIndex(cpu::Register64::rsp)] = kStack;
        state.registers[cpu::registerIndex(cpu::Register64::rcx)] = hwnd;
        state.registers[cpu::registerIndex(cpu::Register64::rdx)] = 0x00000100U;
        state.registers[cpu::registerIndex(cpu::Register64::r8)] = 1001U;
        state.registers[cpu::registerIndex(cpu::Register64::r9)] = 1U;
        const std::array<std::uint64_t, 9U> stackArgs{
            0U, 0U, toolbarButtons, 1U, 24U, 24U, 16U, 16U, 32U};
        static_cast<void>(memory.write64(kStack, kReturnAddress));
        for (std::size_t i = 0U; i < stackArgs.size(); ++i)
            static_cast<void>(memory.write64(kStack + 0x28U + i * 8U, stackArgs[i]));
        const auto dispatched = dispatcher.dispatch(
            kThunkBase + (comctlBase + 6U) * 16U, state, memory);
        return std::pair<runtime::ApiDispatchResult64, cpu::CpuState64>{dispatched, state};
    }();
    const auto toolbarHwnd = toolbar.second.registers[
        cpu::registerIndex(cpu::Register64::rax)];
    ok &= expect(toolbar.first.success && toolbarHwnd != 0U &&
                     bridge.poll(command) &&
                     command.type == platform::GuiCommandType::createWindow &&
                     command.parentWindowId == (hwnd & 0x0000ffffffffffffULL) &&
                     command.text == "Toolbar",
                 "CreateToolbarEx creates a guest-visible child toolbar");
    const auto status = invoke(comctlBase + 7U,
        {0x00000100U, title, hwnd, 1002U});
    const auto statusHwnd = status.second.registers[
        cpu::registerIndex(cpu::Register64::rax)];
    ok &= expect(status.first.success && statusHwnd != 0U &&
                     bridge.poll(command) &&
                     command.type == platform::GuiCommandType::createWindow &&
                     command.parentWindowId == (hwnd & 0x0000ffffffffffffULL) &&
                     command.text == "GUI smoke test",
                 "CreateStatusWindowW creates a child status bar with initial text");
    const auto statusText = invoke(34U,
        {statusHwnd, 0x040bU, 0U, updatedTitle});
    ok &= expect(statusText.first.success &&
                     statusText.second.registers[
                         cpu::registerIndex(cpu::Register64::rax)] == 1U &&
                     bridge.poll(command) &&
                     command.type == platform::GuiCommandType::setWindowTitle &&
                     command.text == "Updated title",
                 "SendMessageW handles the Unicode SB_SETTEXTW status-bar message");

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

    // Exercise the complete native-input -> GetMessageW -> DispatchMessageW
    // path with an executable guest WndProc that stores the received message.
    constexpr std::uint64_t callbackAddress = 0x60000000ULL;
    constexpr std::uint64_t callbackResult = 0x1500U;
    constexpr std::uint64_t messageBuffer = 0x1600U;
    constexpr std::uint64_t callbackSize = 13U;
    std::array<std::uint8_t, callbackSize> callbackCode{
        0x89U, 0x15U, 0U, 0U, 0U, 0U, // mov [rip+disp32], edx
        0xb8U, 0x01U, 0U, 0U, 0U,     // mov eax, 1
        0xc3U};                       // ret
    const auto displacement = static_cast<std::int32_t>(
        static_cast<std::int64_t>(callbackResult) -
        static_cast<std::int64_t>(callbackAddress + 6U));
    for (std::size_t byte = 0U; byte < 4U; ++byte) {
        callbackCode[2U + byte] = static_cast<std::uint8_t>(
            static_cast<std::uint32_t>(displacement) >> (byte * 8U));
    }
    ok &= expect(memory.map(callbackAddress, callbackSize, {true, true, true}) &&
                     memory.writeBytes(callbackAddress, callbackCode),
                 "maps an executable test WndProc");

    // Isolate the guest callback from DispatchMessageW: verify that the CPU
    // executes its RIP-relative store and returns through the callback stack.
    cpu::CpuState64 isolatedCallback{};
    isolatedCallback.rip = callbackAddress;
    isolatedCallback.registers[cpu::registerIndex(cpu::Register64::rdx)] = 0x12345678U;
    isolatedCallback.registers[cpu::registerIndex(cpu::Register64::rsp)] = kStack;
    ok &= expect(memory.write64(kStack, kReturnAddress),
                 "prepares the isolated callback return address");
    const auto isolatedExecution = cpu::run64FromMemory(
        memory, callbackAddress, callbackSize, isolatedCallback);
    std::uint64_t isolatedValue = 0U;
    const bool isolatedWrite = memory.read64(callbackResult, isolatedValue);
    ok &= expect(isolatedExecution.reason == cpu::StopReason64::externalReturn &&
                     isolatedExecution.state.rip == kReturnAddress &&
                     isolatedWrite && isolatedValue == 0x12345678U,
                 "executes the WndProc instruction sequence directly in the x64 CPU");
    ok &= expect(memory.write64(callbackResult, 0U),
                 "clears the isolated callback result before GUI dispatch");

    runtime::GuestApiDispatcher64 callbackDispatcher;
    const std::array<runtime::GuestCodeRegion64, 1U> isolatedRegions{{
        {callbackAddress, callbackSize}}};
    isolatedCallback.rip = callbackAddress;
    isolatedCallback.registers[cpu::registerIndex(cpu::Register64::rdx)] =
        0x23456789U;
    isolatedCallback.registers[cpu::registerIndex(cpu::Register64::rsp)] =
        kStack;
    ok &= expect(memory.write64(kStack, kReturnAddress),
                 "prepares the API-dispatch callback return address");
    const auto dispatchedCallback = runtime::run64WithApiDispatch(
        memory, isolatedRegions, isolatedCallback, callbackDispatcher,
        kReturnAddress);
    std::uint64_t dispatchedValue = 0U;
    const bool dispatchedWrite = memory.read64(callbackResult, dispatchedValue);
    ok &= expect(dispatchedCallback.completed() &&
                     dispatchedCallback.state.rip == kReturnAddress &&
                     dispatchedWrite && dispatchedValue == 0x23456789U,
                 "executes and returns from the WndProc through API dispatch");
    ok &= expect(memory.write64(callbackResult, 0U),
                 "clears the API-dispatch callback result before GUI dispatch");
    std::vector<runtime::GuestCodeRegion64> callbackRegions{
        {callbackAddress, callbackSize}};
    const std::uint64_t callbackExit = kReturnAddress;
    executionContext.codeRegions = &callbackRegions;
    executionContext.exitAddress = &callbackExit;
    ok &= expect(memory.write64(classStruct + 8U, callbackAddress),
                 "points the test class at the executable WndProc");
    const auto callbackClass = invoke(0U, {classStruct, 0U, 0U, 0U});
    ok &= expect(callbackClass.first.success &&
                     callbackClass.second.registers[cpu::registerIndex(cpu::Register64::rax)] == 1U,
                 "registers the executable test WndProc");
    const auto callbackWindow = invoke(1U, {0U, className, title, 0x00CF0000U},
                                       {10U, 20U, 480U, 320U});
    const auto callbackHwnd = callbackWindow.second.registers[
        cpu::registerIndex(cpu::Register64::rax)];
    ok &= expect(callbackWindow.first.success && callbackHwnd != 0U &&
                     bridge.poll(command) &&
                     command.type == platform::GuiCommandType::createWindow,
                 "creates a window using the executable test WndProc");
    const auto callbackShown = invoke(2U, {callbackHwnd, 5U, 0U, 0U});
    ok &= expect(callbackShown.first.success && bridge.poll(command) &&
                     command.type == platform::GuiCommandType::showWindow,
                 "shows the test window");

    const auto dispatchNextMessage = [&](std::uint32_t expectedMessage) {
        const auto received = invoke(5U, {messageBuffer, 0U, 0U, 0U});
        const auto receivedValue = received.second.registers[
            cpu::registerIndex(cpu::Register64::rax)];
        const bool gotMessage = received.first.success && receivedValue == 1U;
        if (!gotMessage) {
            std::cerr << "GetMessageW diagnostic: success=" << received.first.success
                      << " yielded=" << received.first.yielded
                      << " rax=" << receivedValue
                      << " error=" << received.first.error << '\n';
            return false;
        }
        const auto dispatched = invoke(7U, {messageBuffer, 0U, 0U, 0U});
        std::uint64_t actualMessage = 0U;
        const bool readCallback = memory.read64(callbackResult, actualMessage);
        if (!dispatched.first.success || !readCallback ||
            actualMessage != expectedMessage) {
            std::cerr << "DispatchMessageW diagnostic: success="
                      << dispatched.first.success << " error=" << dispatched.first.error
                      << " callback=" << actualMessage
                      << " expected=" << expectedMessage << '\n';
        }
        return dispatched.first.success && readCallback &&
            actualMessage == expectedMessage;
    };
    // Drain the deterministic create/show/size/paint messages first.
    ok &= expect(dispatchNextMessage(0x0001U) &&
                     dispatchNextMessage(0x0018U) &&
                     dispatchNextMessage(0x0005U) &&
                     dispatchNextMessage(0x000fU),
                 "dispatches initial window lifecycle messages to the guest WndProc");
    ok &= expect(bridge.postInput(platform::GuiInput{
                     platform::GuiInputType::leftClick, callbackHwnd & 0x0000ffffffffffffULL,
                     21, 43}) &&
                     dispatchNextMessage(0x0201U) &&
                     dispatchNextMessage(0x0202U),
                 "delivers native left-click down/up through GetMessageW and DispatchMessageW");
    ok &= expect(bridge.postInput(platform::GuiInput{
                     platform::GuiInputType::rightClick, callbackHwnd & 0x0000ffffffffffffULL,
                     7, 9}) &&
                     dispatchNextMessage(0x0204U) &&
                     dispatchNextMessage(0x0205U),
                 "delivers native right-click down/up through the guest WndProc");
    ok &= expect(bridge.postInput(platform::GuiInput{
                     platform::GuiInputType::wheel, callbackHwnd & 0x0000ffffffffffffULL,
                     0, -120}) &&
                     dispatchNextMessage(0x020aU),
                 "delivers native wheel input through the guest WndProc");

    ok &= expect(bridge.postInput(platform::GuiInput{
                     platform::GuiInputType::mouseMove, callbackHwnd & 0x0000ffffffffffffULL,
                     30, 40}) && dispatchNextMessage(0x0200U),
                 "sends WM_SETCURSOR before delivering mouse movement");

    const auto loadedArrow = invoke(27U, {0U, 32512U, 0U, 0U});
    const auto loadedHand = invoke(27U, {0U, 32649U, 0U, 0U});
    const auto arrowHandle = loadedArrow.second.registers[
        cpu::registerIndex(cpu::Register64::rax)];
    const auto handHandle = loadedHand.second.registers[
        cpu::registerIndex(cpu::Register64::rax)];
    ok &= expect(loadedArrow.first.success && arrowHandle != 0U &&
                     loadedHand.first.success && handHandle != 0U &&
                     arrowHandle != handHandle,
                 "LoadCursorW resolves IDC_ARROW and IDC_HAND");
    const auto setHand = invoke(28U, {handHandle, 0U, 0U, 0U});
    const auto previousArrow = setHand.second.registers[
        cpu::registerIndex(cpu::Register64::rax)];
    ok &= expect(setHand.first.success && previousArrow == arrowHandle &&
                     bridge.poll(command) &&
                     command.type == platform::GuiCommandType::setCursor &&
                     command.windowId == (callbackHwnd & 0x0000ffffffffffffULL) &&
                     command.x == 1,
                 "SetCursor publishes the hand cursor for the active guest window");
    const auto setArrow = invoke(28U, {arrowHandle, 0U, 0U, 0U});
    ok &= expect(setArrow.first.success &&
                     setArrow.second.registers[cpu::registerIndex(cpu::Register64::rax)] ==
                         handHandle &&
                     bridge.poll(command) &&
                     command.type == platform::GuiCommandType::setCursor &&
                     command.x == 0,
                 "SetCursor restores the standard arrow cursor");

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
