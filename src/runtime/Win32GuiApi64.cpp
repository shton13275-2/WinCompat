#include "wincompat/runtime/Win32GuiApi64.hpp"
#include "wincompat/pe/PEImage.hpp"

#include <array>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <utility>
#include <string>
#include <string_view>
#include <vector>

namespace wincompat::runtime {
namespace {
using cpu::CpuState64;
using cpu::Memory64;
using cpu::Register64;
constexpr std::uint64_t kStride = 16U;
constexpr std::uint64_t kBytes = kGuiWin32Api64Count * kStride;
constexpr std::uint64_t kMaximumAddress = 0x00007FFFFFFFFFFFULL;
constexpr std::uint32_t kErrorInvalidHandle = 6U;
constexpr std::uint32_t kErrorInvalidParameter = 87U;
constexpr std::uint32_t kErrorNoAccess = 998U;

std::uint64_t arg(const CpuState64& state, Register64 reg) noexcept {
    return state.registers[cpu::registerIndex(reg)];
}
void ret(CpuState64& state, std::uint64_t value) noexcept {
    state.registers[cpu::registerIndex(Register64::rax)] = value;
}
bool read32(const Memory64& memory, std::uint64_t address, std::uint32_t& value) noexcept {
    std::array<std::uint8_t, 4U> bytes{};
    if (!memory.readBytes(address, bytes)) return false;
    value = static_cast<std::uint32_t>(bytes[0]) |
        (static_cast<std::uint32_t>(bytes[1]) << 8U) |
        (static_cast<std::uint32_t>(bytes[2]) << 16U) |
        (static_cast<std::uint32_t>(bytes[3]) << 24U);
    return true;
}
bool stackArg(const CpuState64& state, Memory64& memory,
              std::uint64_t offset, std::uint64_t& value) noexcept {
    const auto rsp = arg(state, Register64::rsp);
    return rsp <= std::numeric_limits<std::uint64_t>::max() - offset &&
           memory.read64(rsp + offset, value);
}
bool readWideString(const Memory64& memory, std::uint64_t address,
                    std::string& output) {
    output.clear();
    if (address == 0U) return false;
    try {
        for (std::size_t index = 0U; index < 512U; ++index) {
            std::array<std::uint8_t, 2U> bytes{};
            if (address > std::numeric_limits<std::uint64_t>::max() - index * 2U ||
                !memory.readBytes(address + index * 2U, bytes)) {
                output.clear();
                return false;
            }
            const auto value = static_cast<std::uint16_t>(
                bytes[0] | (static_cast<std::uint16_t>(bytes[1]) << 8U));
            if (value == 0U) return true;
            if (value < 0x20U || value > 0x7eU) {
                output.clear();
                return false;
            }
            output.push_back(static_cast<char>(value));
        }
    } catch (...) {
        output.clear();
        return false;
    }
    output.clear();
    return false;
}

struct Window {
    std::uint64_t id{0U};
    std::uint64_t windowProcedure{0U};
    bool visible{false};
};
class GuiWindowState final {
public:
    explicit GuiWindowState(platform::GuiBridge& value) : bridge(value) {}
    platform::GuiBridge& bridge;
    std::map<std::string, std::uint64_t, std::less<>> classes;
    std::map<std::uint64_t, Window> windows;
    std::uint64_t nextId{1U};
};

bool validRange(std::uint64_t base) noexcept {
    return base != 0U && base % kStride == 0U &&
        base <= kMaximumAddress && kBytes <= kMaximumAddress + 1U - base;
}
} // namespace

Win32ApiInstallResult64 registerGuiWin32Apis64(
    ApiRegistry& registry, GuestApiDispatcher64& dispatcher,
    Memory64& memory, Win32ApiEnvironment64& environment,
    platform::GuiBridge& bridge, std::uint64_t thunkBase) {
    Win32ApiInstallResult64 result{};
    result.thunkBase = thunkBase;
    if (!validRange(thunkBase)) {
        result.error = "Invalid x64 GUI API thunk range";
        return result;
    }
    constexpr std::array<const char*, kGuiWin32Api64Count> names{
        "RegisterClassExW", "CreateWindowExW", "ShowWindow",
        "SetWindowTextW", "DestroyWindow"
    };
    for (std::size_t index = 0U; index < names.size(); ++index) {
        pe::ImportedSymbol symbol{};
        symbol.name = names[index];
        const auto address = thunkBase + index * kStride;
        if (dispatcher.hasHandler(address) ||
            registry.resolve("user32.dll", symbol).status == ApiLookupStatus::found) {
            result.error = "A GUI API name or thunk is already registered";
            return result;
        }
    }
    if (!memory.map(thunkBase, static_cast<std::size_t>(kBytes),
                    {true, true, false})) {
        result.error = "Could not map x64 GUI API thunk slots";
        return result;
    }
    std::vector<std::uint8_t> code(static_cast<std::size_t>(kBytes), 0x90U);
    for (std::size_t index = 0U; index < names.size(); ++index) {
        code[index * kStride] = 0x0fU;
        code[index * kStride + 1U] = 0x0bU;
    }
    if (!memory.writeBytes(thunkBase, code) ||
        !memory.protect(thunkBase, code.size(), {true, false, true})) {
        static_cast<void>(memory.unmap(thunkBase, code.size()));
        result.error = "Could not initialize x64 GUI API thunks";
        return result;
    }

    const auto state = std::make_shared<GuiWindowState>(bridge);
    const std::array<GuestApiHandler64, kGuiWin32Api64Count> handlers{{
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto structure = arg(cpu, Register64::rcx);
            std::uint32_t size = 0U;
            std::uint64_t windowProcedure = 0U;
            std::uint64_t classNameAddress = 0U;
            if (structure == 0U || !read32(guest, structure, size) ||
                size < 80U || !guest.read64(structure + 8U, windowProcedure) ||
                windowProcedure == 0U || !guest.canExecute(windowProcedure) ||
                !guest.read64(structure + 64U, classNameAddress)) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            std::string name;
            if (!readWideString(guest, classNameAddress, name) || name.empty()) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            state->classes[name] = windowProcedure;
            ret(cpu, 1U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto classAddress = arg(cpu, Register64::rdx);
            const auto titleAddress = arg(cpu, Register64::r8);
            std::string className, title;
            std::uint64_t x = 0U, y = 0U, width = 0U, height = 0U;
            if (!readWideString(guest, classAddress, className) ||
                !readWideString(guest, titleAddress, title) ||
                state->classes.find(className) == state->classes.end() ||
                !stackArg(cpu, guest, 0x28U, x) ||
                !stackArg(cpu, guest, 0x30U, y) ||
                !stackArg(cpu, guest, 0x38U, width) ||
                !stackArg(cpu, guest, 0x40U, height)) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            const auto signedWidth = static_cast<std::int32_t>(width);
            const auto signedHeight = static_cast<std::int32_t>(height);
            if (signedWidth <= 0 || signedHeight <= 0 ||
                signedWidth > 4096 || signedHeight > 4096 ||
                state->nextId > 0x0000ffffffffffffULL) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            const auto id = state->nextId++;
            platform::GuiCommand command{};
            command.type = platform::GuiCommandType::createWindow;
            command.windowId = id;
            command.x = static_cast<std::int32_t>(x);
            command.y = static_cast<std::int32_t>(y);
            command.width = signedWidth;
            command.height = signedHeight;
            command.text = title;
            if (!state->bridge.publish(std::move(command))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            state->windows.emplace(id, Window{id, state->classes.at(className), false});
            ret(cpu, 0x5743000000000000ULL | id);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto id = handle & 0x0000ffffffffffffULL;
            const auto found = state->windows.find(id);
            if ((handle >> 48U) != 0x5743U || found == state->windows.end()) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0U);
                return true;
            }
            const bool wasVisible = found->second.visible;
            platform::GuiCommand command{};
            command.type = platform::GuiCommandType::showWindow;
            command.windowId = id;
            if (!state->bridge.publish(std::move(command))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            found->second.visible = true;
            ret(cpu, wasVisible ? 1U : 0U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto id = handle & 0x0000ffffffffffffULL;
            const auto found = state->windows.find(id);
            std::string title;
            if ((handle >> 48U) != 0x5743U || found == state->windows.end()) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0U);
                return true;
            }
            if (!readWideString(guest, arg(cpu, Register64::rdx), title)) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            platform::GuiCommand command{};
            command.type = platform::GuiCommandType::setWindowTitle;
            command.windowId = id;
            command.text = std::move(title);
            if (!state->bridge.publish(std::move(command))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto id = handle & 0x0000ffffffffffffULL;
            const auto found = state->windows.find(id);
            if ((handle >> 48U) != 0x5743U || found == state->windows.end()) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0U);
                return true;
            }
            platform::GuiCommand command{};
            command.type = platform::GuiCommandType::destroyWindow;
            command.windowId = id;
            if (!state->bridge.publish(std::move(command))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            state->windows.erase(found);
            ret(cpu, 1U);
            return true;
        }
    }};

    const bool hadUser32 = registry.hasModule("user32.dll");
    std::array<bool, kGuiWin32Api64Count> dispatcherAdded{};
    std::array<bool, kGuiWin32Api64Count> registryAdded{};
    const auto rollback = [&]() {
        for (std::size_t index = 0U; index < names.size(); ++index) {
            const auto address = thunkBase + index * kStride;
            if (dispatcherAdded[index]) static_cast<void>(dispatcher.unregisterHandler(address));
            if (registryAdded[index]) static_cast<void>(registry.unregisterFunction(
                "user32.dll", names[index], address));
        }
        if (!hadUser32) static_cast<void>(registry.unregisterModuleIfEmpty("user32.dll"));
        static_cast<void>(memory.unmap(thunkBase, static_cast<std::size_t>(kBytes)));
    };
    try {
        for (std::size_t index = 0U; index < names.size(); ++index) {
            const auto address = thunkBase + index * kStride;
            dispatcherAdded[index] = dispatcher.registerHandler(address, handlers[index]);
            if (!dispatcherAdded[index]) throw 0;
            registryAdded[index] = registry.registerFunction(
                "user32.dll", names[index], address);
            if (!registryAdded[index]) throw 0;
        }
    } catch (...) {
        rollback();
        result.error = "Could not register x64 GUI APIs; changes were rolled back";
        return result;
    }
    result.success = true;
    result.apiCount = kGuiWin32Api64Count;
    return result;
}
} // namespace wincompat::runtime
