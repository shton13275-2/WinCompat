#include "wincompat/runtime/Win32GuiApi64.hpp"

#include "wincompat/pe/PEImage.hpp"
#include "wincompat/runtime/Win32GuiMessage64.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wincompat::runtime {
namespace {
using cpu::CpuState64;
using cpu::Memory64;
using cpu::Register64;

constexpr std::uint64_t kStride = 16U;
constexpr std::uint64_t kBytes = kGuiWin32Api64Count * kStride;
constexpr std::uint64_t kMaximumAddress = 0x00007FFFFFFFFFFFULL;
constexpr std::uint64_t kHwndTag = 0x5743000000000000ULL;
constexpr std::uint64_t kHdcTag = 0x4443000000000000ULL;
constexpr std::uint64_t kBrushTag = 0x4243000000000000ULL;
constexpr std::uint64_t kCursorTag = 0x4355000000000000ULL;
constexpr std::uint64_t kImageListTag = 0x494c000000000000ULL;
constexpr std::uint64_t kMenuTag = 0x4d4e000000000000ULL;
constexpr std::uint32_t kMfPopup = 0x0010U;
constexpr std::uint32_t kMfSeparator = 0x0800U;
constexpr std::uint32_t kMfBitmap = 0x0004U;
constexpr std::uint32_t kMfOwnerDraw = 0x0100U;
constexpr std::uint32_t kMfByPosition = 0x0400U;
constexpr std::uint32_t kMfDisabled = 0x0002U;
constexpr std::uint32_t kMfGrayed = 0x0001U;
constexpr std::uint32_t kMfChecked = 0x0008U;
constexpr std::uint64_t kArrowCursor = kCursorTag | 1U;
constexpr std::uint64_t kHandCursor = kCursorTag | 2U;
constexpr std::uint64_t kHwndIdMask = 0x0000ffffffffffffULL;
constexpr std::uint64_t kInvalidWindowFilter =
    std::numeric_limits<std::uint64_t>::max();
// Keep callback stacks bounded so small guest-memory configurations can run WndProc.
constexpr std::uint64_t kCallbackStackSize = 16U * 1024U;
constexpr std::size_t kMaximumGuiTextCharacters = 32768U;
constexpr std::uint32_t kErrorInvalidHandle = 6U;
constexpr std::uint32_t kErrorInvalidParameter = 87U;
constexpr std::uint32_t kErrorNotSupported = 50U;
constexpr std::uint32_t kErrorNoAccess = 998U;
constexpr std::uint32_t kErrorInvalidWindowHandle = 1400U;
constexpr std::uint32_t kWmCreate = 0x0001U;
constexpr std::uint32_t kWmDestroy = 0x0002U;
constexpr std::uint32_t kWmPaint = 0x000fU;
constexpr std::uint32_t kWmClose = 0x0010U;
constexpr std::uint32_t kWmQuit = 0x0012U;
constexpr std::uint32_t kWmSetFocus = 0x0007U;
constexpr std::uint32_t kWmKillFocus = 0x0008U;
constexpr std::uint32_t kWmShowWindow = 0x0018U;
constexpr std::uint32_t kWmSize = 0x0005U;
constexpr std::uint32_t kWmMouseMove = 0x0200U;
constexpr std::uint32_t kWmSetCursor = 0x0020U;
constexpr std::uint32_t kWmCommand = 0x0111U;
constexpr std::uint32_t kWmChar = 0x0102U;
constexpr std::uint32_t kWmNcCreate = 0x0081U;
constexpr std::uint32_t kWmNcDestroy = 0x0082U;
constexpr std::uint32_t kWsVisible = 0x10000000U;
constexpr std::uint32_t kWsChild = 0x40000000U;
constexpr std::uint32_t kEsMultiline = 0x00000004U;
constexpr std::uint32_t kEsReadOnly = 0x00000800U;
constexpr std::uint32_t kEnSetFocus = 0x0100U;
constexpr std::uint32_t kEnKillFocus = 0x0200U;
constexpr std::uint32_t kEnChange = 0x0300U;

std::uint64_t arg(const CpuState64& state, Register64 reg) noexcept {
    return state.registers[cpu::registerIndex(reg)];
}

void ret(CpuState64& state, std::uint64_t value) noexcept {
    state.registers[cpu::registerIndex(Register64::rax)] = value;
}

bool read32(const Memory64& memory, std::uint64_t address,
            std::uint32_t& value) noexcept {
    std::array<std::uint8_t, 4U> bytes{};
    if (!memory.readBytes(address, bytes)) return false;
    value = static_cast<std::uint32_t>(bytes[0]) |
        (static_cast<std::uint32_t>(bytes[1]) << 8U) |
        (static_cast<std::uint32_t>(bytes[2]) << 16U) |
        (static_cast<std::uint32_t>(bytes[3]) << 24U);
    return true;
}

bool write32(Memory64& memory, std::uint64_t address,
             std::uint32_t value) noexcept {
    const std::array<std::uint8_t, 4U> bytes{
        static_cast<std::uint8_t>(value),
        static_cast<std::uint8_t>(value >> 8U),
        static_cast<std::uint8_t>(value >> 16U),
        static_cast<std::uint8_t>(value >> 24U)};
    return memory.writeBytes(address, bytes);
}

bool readAt64(const Memory64& memory, std::uint64_t base,
              std::uint64_t offset, std::uint64_t& value) noexcept {
    if (base > std::numeric_limits<std::uint64_t>::max() - offset) {
        return false;
    }
    return memory.read64(base + offset, value);
}

bool read32At(const Memory64& memory, std::uint64_t base,
              std::uint64_t offset, std::uint32_t& value) noexcept {
    if (base > std::numeric_limits<std::uint64_t>::max() - offset) {
        return false;
    }
    return read32(memory, base + offset, value);
}

bool write32At(Memory64& memory, std::uint64_t base,
               std::uint64_t offset, std::uint32_t value) noexcept {
    if (base > std::numeric_limits<std::uint64_t>::max() - offset) {
        return false;
    }
    return write32(memory, base + offset, value);
}

bool stackArg(const CpuState64& state, Memory64& memory,
              std::uint64_t offset, std::uint64_t& value) noexcept {
    const auto rsp = arg(state, Register64::rsp);
    return rsp <= std::numeric_limits<std::uint64_t>::max() - offset &&
           memory.read64(rsp + offset, value);
}

void appendUtf8(std::string& output, std::uint32_t codePoint) {
    if (codePoint <= 0x7fU) {
        output.push_back(static_cast<char>(codePoint));
    } else if (codePoint <= 0x7ffU) {
        output.push_back(static_cast<char>(0xc0U | (codePoint >> 6U)));
        output.push_back(static_cast<char>(0x80U | (codePoint & 0x3fU)));
    } else if (codePoint <= 0xffffU) {
        output.push_back(static_cast<char>(0xe0U | (codePoint >> 12U)));
        output.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3fU)));
        output.push_back(static_cast<char>(0x80U | (codePoint & 0x3fU)));
    } else {
        output.push_back(static_cast<char>(0xf0U | (codePoint >> 18U)));
        output.push_back(static_cast<char>(0x80U | ((codePoint >> 12U) & 0x3fU)));
        output.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3fU)));
        output.push_back(static_cast<char>(0x80U | (codePoint & 0x3fU)));
    }
}

bool writeWideTextUtf8(Memory64& memory, std::uint64_t address,
                       std::uint32_t capacity, const std::string& input,
                       std::uint32_t& written) noexcept {
    written = 0U;
    if (address == 0U || capacity == 0U) return capacity == 0U;
    std::size_t index = 0U;
    while (index < input.size() && written + 1U < capacity) {
        const auto first = static_cast<std::uint8_t>(input[index++]);
        std::uint32_t cp = first;
        if ((first & 0xe0U) == 0xc0U && index < input.size()) {
            cp = (first & 0x1fU) << 6U;
            cp |= static_cast<std::uint8_t>(input[index++]) & 0x3fU;
        } else if ((first & 0xf0U) == 0xe0U && index + 1U < input.size()) {
            cp = (first & 0x0fU) << 12U;
            cp |= (static_cast<std::uint8_t>(input[index++]) & 0x3fU) << 6U;
            cp |= static_cast<std::uint8_t>(input[index++]) & 0x3fU;
        } else if ((first & 0xf8U) == 0xf0U && index + 2U < input.size()) {
            cp = (first & 0x07U) << 18U;
            cp |= (static_cast<std::uint8_t>(input[index++]) & 0x3fU) << 12U;
            cp |= (static_cast<std::uint8_t>(input[index++]) & 0x3fU) << 6U;
            cp |= static_cast<std::uint8_t>(input[index++]) & 0x3fU;
        }
        if (cp <= 0xffffU) {
            const auto word = static_cast<std::uint16_t>(cp);
            const std::array<std::uint8_t, 2U> bytes{
                static_cast<std::uint8_t>(word), static_cast<std::uint8_t>(word >> 8U)};
            if (!memory.writeBytes(address + static_cast<std::uint64_t>(written) * 2U, bytes)) return false;
            ++written;
        } else {
            if (written + 2U >= capacity) break;
            const auto value = cp - 0x10000U;
            const auto high = static_cast<std::uint16_t>(0xd800U + (value >> 10U));
            const auto low = static_cast<std::uint16_t>(0xdc00U + (value & 0x3ffU));
            const std::array<std::uint8_t, 4U> bytes{
                static_cast<std::uint8_t>(high), static_cast<std::uint8_t>(high >> 8U),
                static_cast<std::uint8_t>(low), static_cast<std::uint8_t>(low >> 8U)};
            if (!memory.writeBytes(address + static_cast<std::uint64_t>(written) * 2U, bytes)) return false;
            written += 2U;
        }
    }
    const std::array<std::uint8_t, 2U> terminator{0U, 0U};
    return memory.writeBytes(address + static_cast<std::uint64_t>(written) * 2U, terminator);
}

bool readWideString(const Memory64& memory, std::uint64_t address,
                    std::string& output) {
    output.clear();
    if (address == 0U) return false;
    try {
        for (std::size_t index = 0U; index < kMaximumGuiTextCharacters; ++index) {
            const auto offset = static_cast<std::uint64_t>(index) * 2U;
            if (address > std::numeric_limits<std::uint64_t>::max() - offset) {
                output.clear();
                return false;
            }
            std::array<std::uint8_t, 2U> bytes{};
            if (!memory.readBytes(address + offset, bytes)) {
                output.clear();
                return false;
            }
            const auto value = static_cast<std::uint16_t>(
                bytes[0] | (static_cast<std::uint16_t>(bytes[1]) << 8U));
            if (value == 0U) return true;
            std::uint32_t codePoint = value;
            if (value >= 0xd800U && value <= 0xdbffU) {
                if (index + 1U >= kMaximumGuiTextCharacters ||
                    address > std::numeric_limits<std::uint64_t>::max() - offset - 2U) {
                    output.clear();
                    return false;
                }
                std::array<std::uint8_t, 2U> lowBytes{};
                if (!memory.readBytes(address + offset + 2U, lowBytes)) {
                    output.clear();
                    return false;
                }
                const auto low = static_cast<std::uint16_t>(
                    lowBytes[0] | (static_cast<std::uint16_t>(lowBytes[1]) << 8U));
                if (low < 0xdc00U || low > 0xdfffU) {
                    output.clear();
                    return false;
                }
                codePoint = 0x10000U +
                    ((static_cast<std::uint32_t>(value) - 0xd800U) << 10U) +
                    (static_cast<std::uint32_t>(low) - 0xdc00U);
                ++index;
            } else if (value >= 0xdc00U && value <= 0xdfffU) {
                output.clear();
                return false;
            }
            appendUtf8(output, codePoint);
        }
    } catch (...) {
        output.clear();
        return false;
    }
    output.clear();
    return false;
}

bool equalAsciiIgnoreCase(std::string_view left,
                          std::string_view right) noexcept {
    if (left.size() != right.size()) return false;
    for (std::size_t index = 0U; index < left.size(); ++index) {
        const auto leftChar = static_cast<unsigned char>(left[index]);
        const auto rightChar = static_cast<unsigned char>(right[index]);
        if (std::tolower(leftChar) != std::tolower(rightChar)) return false;
    }
    return true;
}

std::u16string utf8ToUtf16(std::string_view input) {
    std::u16string output;
    for (std::size_t index = 0U; index < input.size();) {
        const auto first = static_cast<unsigned char>(input[index]);
        std::uint32_t codePoint = 0xfffdU;
        std::size_t count = 1U;
        if (first < 0x80U) {
            codePoint = first;
        } else if ((first & 0xe0U) == 0xc0U && index + 1U < input.size()) {
            const auto next = static_cast<unsigned char>(input[index + 1U]);
            if ((next & 0xc0U) == 0x80U) {
                codePoint = ((first & 0x1fU) << 6U) | (next & 0x3fU);
                count = 2U;
            }
        } else if ((first & 0xf0U) == 0xe0U && index + 2U < input.size()) {
            const auto second = static_cast<unsigned char>(input[index + 1U]);
            const auto third = static_cast<unsigned char>(input[index + 2U]);
            if ((second & 0xc0U) == 0x80U && (third & 0xc0U) == 0x80U) {
                codePoint = ((first & 0x0fU) << 12U) |
                    ((second & 0x3fU) << 6U) | (third & 0x3fU);
                count = 3U;
            }
        } else if ((first & 0xf8U) == 0xf0U && index + 3U < input.size()) {
            const auto second = static_cast<unsigned char>(input[index + 1U]);
            const auto third = static_cast<unsigned char>(input[index + 2U]);
            const auto fourth = static_cast<unsigned char>(input[index + 3U]);
            if ((second & 0xc0U) == 0x80U && (third & 0xc0U) == 0x80U &&
                (fourth & 0xc0U) == 0x80U) {
                codePoint = ((first & 0x07U) << 18U) |
                    ((second & 0x3fU) << 12U) |
                    ((third & 0x3fU) << 6U) | (fourth & 0x3fU);
                count = 4U;
            }
        }
        index += count;
        if (codePoint > 0x10ffffU ||
            (codePoint >= 0xd800U && codePoint <= 0xdfffU)) {
            codePoint = 0xfffdU;
        }
        if (codePoint <= 0xffffU) {
            output.push_back(static_cast<char16_t>(codePoint));
        } else {
            codePoint -= 0x10000U;
            output.push_back(static_cast<char16_t>(0xd800U + (codePoint >> 10U)));
            output.push_back(static_cast<char16_t>(0xdc00U + (codePoint & 0x3ffU)));
        }
    }
    return output;
}

std::string utf16ToUtf8(std::u16string_view input) {
    std::string output;
    for (std::size_t index = 0U; index < input.size(); ++index) {
        const auto value = static_cast<std::uint16_t>(input[index]);
        std::uint32_t codePoint = value;
        if (value >= 0xd800U && value <= 0xdbffU) {
            if (index + 1U < input.size()) {
                const auto low = static_cast<std::uint16_t>(input[index + 1U]);
                if (low >= 0xdc00U && low <= 0xdfffU) {
                    codePoint = 0x10000U +
                        ((static_cast<std::uint32_t>(value) - 0xd800U) << 10U) +
                        (static_cast<std::uint32_t>(low) - 0xdc00U);
                    ++index;
                } else {
                    codePoint = 0xfffdU;
                }
            } else {
                codePoint = 0xfffdU;
            }
        } else if (value >= 0xdc00U && value <= 0xdfffU) {
            codePoint = 0xfffdU;
        }
        appendUtf8(output, codePoint);
    }
    return output;
}

bool writeGuestMessage(Memory64& memory, std::uint64_t address,
                       const Win32GuiMessage64& message) noexcept {
    if (address == 0U || !memory.canWrite(address, 48U)) return false;
    if (!memory.write64(address, message.hwnd) ||
        !write32At(memory, address, 8U, message.message) ||
        !memory.write64(address + 16U, message.wParam) ||
        !memory.write64(address + 24U,
                        static_cast<std::uint64_t>(message.lParam)) ||
        !write32At(memory, address, 32U, message.time) ||
        !write32At(memory, address, 36U,
                   static_cast<std::uint32_t>(message.pointX)) ||
        !write32At(memory, address, 40U,
                   static_cast<std::uint32_t>(message.pointY)) ||
        !write32At(memory, address, 44U, 0U)) {
        return false;
    }
    return true;
}

bool readWideText(const Memory64& memory, std::uint64_t address,
                  std::uint32_t characterCount, std::string& output) {
    output.clear();
    if (address == 0U || characterCount > kMaximumGuiTextCharacters) return false;
    try {
        for (std::uint32_t index = 0U; index < characterCount; ++index) {
            const auto offset = static_cast<std::uint64_t>(index) * 2U;
            if (address > std::numeric_limits<std::uint64_t>::max() - offset) {
                output.clear();
                return false;
            }
            std::array<std::uint8_t, 2U> bytes{};
            if (!memory.readBytes(address + offset, bytes)) {
                output.clear();
                return false;
            }
            const auto value = static_cast<std::uint16_t>(
                bytes[0] | (static_cast<std::uint16_t>(bytes[1]) << 8U));
            if (value >= 0xd800U && value <= 0xdbffU) {
                if (++index >= characterCount ||
                    address > std::numeric_limits<std::uint64_t>::max() - offset - 2U) {
                    output.clear();
                    return false;
                }
                std::array<std::uint8_t, 2U> lowBytes{};
                if (!memory.readBytes(address + offset + 2U, lowBytes)) {
                    output.clear();
                    return false;
                }
                const auto low = static_cast<std::uint16_t>(
                    lowBytes[0] | (static_cast<std::uint16_t>(lowBytes[1]) << 8U));
                if (low < 0xdc00U || low > 0xdfffU) {
                    output.clear();
                    return false;
                }
                const auto codePoint = 0x10000U +
                    ((static_cast<std::uint32_t>(value) - 0xd800U) << 10U) +
                    (static_cast<std::uint32_t>(low) - 0xdc00U);
                appendUtf8(output, codePoint);
            } else if (value >= 0xdc00U && value <= 0xdfffU) {
                output.clear();
                return false;
            } else {
                appendUtf8(output, value);
            }
        }
    } catch (...) {
        output.clear();
        return false;
    }
    return true;
}

bool readGuestMessage(const Memory64& memory, std::uint64_t address,
                      Win32GuiMessage64& message) noexcept {
    std::uint32_t messageId = 0U, time = 0U, pointX = 0U, pointY = 0U;
    std::uint64_t hwnd = 0U, wParam = 0U, lParam = 0U;
    if (address == 0U || !memory.canRead(address, 48U) ||
        !readAt64(memory, address, 0U, hwnd) ||
        !read32At(memory, address, 8U, messageId) ||
        !readAt64(memory, address, 16U, wParam) ||
        !readAt64(memory, address, 24U, lParam) ||
        !read32At(memory, address, 32U, time) ||
        !read32At(memory, address, 36U, pointX) ||
        !read32At(memory, address, 40U, pointY)) {
        return false;
    }
    message = {hwnd, messageId, wParam, static_cast<std::int64_t>(lParam),
               time, static_cast<std::int32_t>(pointX),
               static_cast<std::int32_t>(pointY)};
    return true;
}

struct Window {
    std::uint64_t id{0U};
    std::uint64_t windowProcedure{0U};
    std::uint64_t menuId{0U};
    std::uint64_t parentWindowId{0U};
    std::uint32_t controlId{0U};
    std::uint32_t style{0U};
    std::int32_t x{0};
    std::int32_t y{0};
    std::int32_t width{0};
    std::int32_t height{0};
    std::string title;
    std::u16string editText;
    char16_t pendingHighSurrogate{0U};
    bool visible{false};
    bool editControl{false};
    bool toolbarControl{false};
    bool statusBarControl{false};
    std::uint32_t toolbarButtonCount{0U};
    std::uint32_t toolbarButtonStructSize{0U};
    bool invalidated{false};
    bool destroying{false};
    std::uint64_t cursor{kArrowCursor};
};

class GuiWindowState final {
public:
    explicit GuiWindowState(platform::GuiBridge& value,
                            Win32GuiExecutionContext64* contextValue)
        : bridge(value), executionContext(contextValue) {}

    platform::GuiBridge& bridge;
    Win32GuiExecutionContext64* executionContext{nullptr};
    std::map<std::string, std::uint64_t, std::less<>> classes;
    std::map<std::uint64_t, Window> windows;
    std::map<std::uint64_t, std::uint32_t> textColors;
    std::map<std::uint64_t, std::uint32_t> brushes;
    struct ImageList {
        std::uint32_t width{0U};
        std::uint32_t height{0U};
        std::uint32_t count{0U};
        std::uint32_t capacity{0U};
        std::uint32_t grow{1U};
    };
    std::map<std::uint64_t, ImageList> imageLists;
    struct MenuItem { std::uint32_t flags{0U}; std::uint64_t itemId{0U}; std::string text; std::uint64_t submenuId{0U}; };
    struct Menu { std::vector<MenuItem> items; };
    std::map<std::uint64_t, Menu> menus;
    Win32GuiMessageQueue64 messages;
    std::uint64_t nextId{1U};
    std::uint64_t nextBrushId{1U};
    std::uint64_t nextImageListId{1U};
    std::uint64_t nextMenuId{1U};
    std::uint64_t activeWindowId{0U};
    std::uint64_t focusedEditControlId{0U};
};

bool validRange(std::uint64_t base) noexcept {
    return base != 0U && base % kStride == 0U &&
        base <= kMaximumAddress && kBytes <= kMaximumAddress + 1U - base;
}

bool windowFromHandle(GuiWindowState& state, std::uint64_t handle,
                      Window*& window) noexcept {
    if ((handle & 0xffff000000000000ULL) != kHwndTag) return false;
    const auto id = handle & kHwndIdMask;
    const auto found = state.windows.find(id);
    if (found == state.windows.end()) return false;
    window = &found->second;
    return true;
}

bool windowFromDc(GuiWindowState& state, std::uint64_t dc,
                  Window*& window) noexcept {
    if ((dc & 0xffff000000000000ULL) != kHdcTag) return false;
    const auto id = dc & kHwndIdMask;
    const auto found = state.windows.find(id);
    if (found == state.windows.end()) return false;
    window = &found->second;
    return true;
}

void importNativeInput(GuiWindowState& state) noexcept {
    platform::GuiInput input{};
    if (!state.bridge.peekInput(input) || input.windowId == 0U ||
        input.windowId > kHwndIdMask) {
        return;
    }
    const auto found = state.windows.find(input.windowId);
    const auto requiredSlots =
        input.type == platform::GuiInputType::tap ||
        input.type == platform::GuiInputType::leftClick ||
        input.type == platform::GuiInputType::rightClick ? 2U : 1U;
    const bool leftClick = input.type == platform::GuiInputType::tap ||
        input.type == platform::GuiInputType::leftClick;
    const auto nextFocusId = leftClick && found != state.windows.end() &&
        found->second.editControl ? input.windowId : 0U;
    std::array<Win32GuiMessage64, 2U> focusMessages{};
    std::size_t focusMessageCount = 0U;
    if (leftClick && nextFocusId != state.focusedEditControlId) {
        const auto oldFocus = state.windows.find(state.focusedEditControlId);
        if (oldFocus != state.windows.end() && oldFocus->second.editControl) {
            focusMessages[focusMessageCount++] = {
                kHwndTag | oldFocus->second.id, kWmKillFocus,
                nextFocusId != 0U ? (kHwndTag | nextFocusId) :
                    (found != state.windows.end() ?
                        (kHwndTag | input.windowId) : 0U),
                0};
        }
        if (nextFocusId != 0U) {
            focusMessages[focusMessageCount++] = {
                kHwndTag | nextFocusId, kWmSetFocus,
                state.focusedEditControlId == 0U
                    ? 0U : (kHwndTag | state.focusedEditControlId), 0};
        }
    }
    if (state.messages.available() < requiredSlots + focusMessageCount) return;
    if (!state.bridge.pollInput(input)) return;
    if (found == state.windows.end()) return;
    Win32GuiMessageBatch64 batch{};
    const auto handle = kHwndTag | input.windowId;
    if (!translateGuiInput64(input, handle, batch)) return;
    if (leftClick && batch.count == 2U) {
        if (!state.messages.post(batch.messages[0U])) return;
        for (std::size_t index = 0U; index < focusMessageCount; ++index) {
            if (!state.messages.post(focusMessages[index])) return;
        }
        if (!state.messages.post(batch.messages[1U])) return;
        state.focusedEditControlId = nextFocusId;
        return;
    }
    static_cast<void>(state.messages.post(batch));
}

bool retrieveMessage(GuiWindowState& state, std::uint64_t messageAddress,
                     std::uint64_t hwndFilter, std::uint32_t minimum,
                     std::uint32_t maximum, bool remove,
                     Memory64& memory, bool pumpInput) noexcept {
    Win32GuiMessage64 message{};
    if (!state.messages.retrieve(message, hwndFilter, minimum, maximum, remove)) {
        if (pumpInput) importNativeInput(state);
        if (!state.messages.retrieve(message, hwndFilter, minimum, maximum,
                                      remove)) {
            return false;
        }
    }
    return writeGuestMessage(memory, messageAddress, message);
}

bool invokeWindowProcedure(
    std::uint64_t procedure, std::uint64_t hwnd, std::uint32_t message,
    std::uint64_t wParam, std::int64_t lParam, const CpuState64& caller,
    Memory64& memory, GuestApiDispatcher64& dispatcher,
    Win32GuiExecutionContext64* executionContext,
    std::uint64_t& returnValue, std::string* diagnostic = nullptr) {
    returnValue = 0U;
    if (diagnostic != nullptr) diagnostic->clear();
    if (executionContext == nullptr || executionContext->codeRegions == nullptr ||
        executionContext->exitAddress == nullptr ||
        executionContext->codeRegions->empty() ||
        *executionContext->exitAddress == 0U) {
        if (diagnostic != nullptr) *diagnostic = "WndProc callback context is unavailable";
        return false;
    }

    std::uint64_t stackBase = 0U;
    if (!memory.mapFirstAvailable(
            kCallbackStackSize, kCallbackStackSize, 0x0000000010000000ULL,
            0x0000800000000000ULL, {true, true, false}, stackBase)) {
        if (diagnostic != nullptr) *diagnostic = "WndProc callback stack allocation failed";
        return false;
    }
    struct StackMapping final {
        Memory64& memory;
        std::uint64_t base;
        ~StackMapping() {
            static_cast<void>(memory.unmap(base, kCallbackStackSize));
        }
    } stackMapping{memory, stackBase};
    CpuState64 callback = caller;
    callback.rip = procedure;
    callback.registers[cpu::registerIndex(Register64::rcx)] = hwnd;
    callback.registers[cpu::registerIndex(Register64::rdx)] = message;
    callback.registers[cpu::registerIndex(Register64::r8)] = wParam;
    callback.registers[cpu::registerIndex(Register64::r9)] =
        static_cast<std::uint64_t>(lParam);
    callback.registers[cpu::registerIndex(Register64::rsp)] =
        stackBase + kCallbackStackSize - 8U;
    if (!memory.write64(
            callback.registers[cpu::registerIndex(Register64::rsp)],
            *executionContext->exitAddress)) {
        if (diagnostic != nullptr) *diagnostic = "WndProc callback return address setup failed";
        return false;
    }

    try {
        const auto execution = run64WithApiDispatch(
            memory, *executionContext->codeRegions, callback, dispatcher,
            *executionContext->exitAddress, 1000000U);
        if (!execution.completed()) {
            if (diagnostic != nullptr) {
                // Show the guest-code offset and instruction bytes; the full
                // interpreter error is too long for the iOS title bar.
                const auto imageOffset = execution.state.rip >= 0x140000000ULL
                    ? execution.state.rip - 0x140000000ULL
                    : execution.state.rip;
                const auto bytesMarker = execution.error.find("(bytes:");
                std::string instructionBytes;
                if (bytesMarker != std::string::npos) {
                    instructionBytes = execution.error.substr(bytesMarker + 8U, 11U);
                }
                *diagnostic = "WndProc +" + std::to_string(imageOffset) +
                    " " + (instructionBytes.empty()
                        ? execution.error.substr(0U, 40U)
                        : instructionBytes);
            }
            return false;
        }
        returnValue = execution.state.registers[
            cpu::registerIndex(Register64::rax)];
        return true;
    } catch (...) {
        if (diagnostic != nullptr) *diagnostic = "WndProc callback raised an exception";
        return false;
    }
}

bool destroyWindow(GuiWindowState& state, Window& window,
                   const CpuState64& caller, Memory64& memory,
                   GuestApiDispatcher64& dispatcher,
                   Win32ApiEnvironment64& environment) {
    if (window.destroying) {
        environment.setLastError(kErrorInvalidWindowHandle);
        return false;
    }
    if (window.editControl) {
        platform::GuiCommand command{};
        command.type = platform::GuiCommandType::destroyWindow;
        command.windowId = window.id;
        if (!state.bridge.publish(std::move(command))) {
            environment.setLastError(kErrorNoAccess);
            return false;
        }
        const auto handle = kHwndTag | window.id;
        if (state.focusedEditControlId == window.id) {
            state.focusedEditControlId = 0U;
        }
        state.messages.eraseForWindow(handle);
        state.windows.erase(window.id);
        return true;
    }
    std::vector<std::uint64_t> childIds;
    for (const auto& [id, candidate] : state.windows) {
        if (candidate.editControl && candidate.parentWindowId == window.id) {
            childIds.push_back(id);
        }
    }
    window.destroying = true;
    const auto id = window.id;
    const auto handle = kHwndTag | id;
    const auto procedure = window.windowProcedure;
    if (state.executionContext != nullptr &&
        state.executionContext->codeRegions != nullptr &&
        !state.executionContext->codeRegions->empty() &&
        state.executionContext->exitAddress != nullptr &&
        *state.executionContext->exitAddress != 0U) {
        std::uint64_t ignored = 0U;
        if (!invokeWindowProcedure(procedure, handle, kWmDestroy, 0U, 0,
                                   caller, memory, dispatcher,
                                   state.executionContext, ignored) ||
            !invokeWindowProcedure(procedure, handle, kWmNcDestroy, 0U, 0,
                                   caller, memory, dispatcher,
                                   state.executionContext, ignored)) {
            window.destroying = false;
            environment.setLastError(kErrorInvalidParameter);
            return false;
        }
    }
    for (const auto id : childIds) {
        platform::GuiCommand childCommand{};
        childCommand.type = platform::GuiCommandType::destroyWindow;
        childCommand.windowId = id;
        if (!state.bridge.publish(std::move(childCommand))) {
            window.destroying = false;
            environment.setLastError(kErrorNoAccess);
            return false;
        }
    }
    for (const auto id : childIds) {
        state.messages.eraseForWindow(kHwndTag | id);
        state.windows.erase(id);
    }
    if (std::find(childIds.begin(), childIds.end(),
                  state.focusedEditControlId) != childIds.end()) {
        state.focusedEditControlId = 0U;
    }
    platform::GuiCommand command{};
    command.type = platform::GuiCommandType::destroyWindow;
    command.windowId = id;
    if (!state.bridge.publish(std::move(command))) {
        window.destroying = false;
        environment.setLastError(kErrorNoAccess);
        return false;
    }
    state.messages.eraseForWindow(handle);
    state.textColors.erase(id);
    state.windows.erase(id);
    return true;
}

} // namespace

Win32ApiInstallResult64 registerGuiWin32Apis64(
    ApiRegistry& registry, GuestApiDispatcher64& dispatcher,
    Memory64& memory, Win32ApiEnvironment64& environment,
    platform::GuiBridge& bridge, std::uint64_t thunkBase,
    Win32GuiExecutionContext64* executionContext) {
    Win32ApiInstallResult64 result{};
    result.thunkBase = thunkBase;
    if (!validRange(thunkBase)) {
        result.error = "Invalid x64 GUI API thunk range";
        return result;
    }
    constexpr std::array<const char*, kGuiWin32Api64Count> names{
        "RegisterClassExW", "CreateWindowExW", "ShowWindow",
        "SetWindowTextW", "DestroyWindow", "GetMessageW", "PeekMessageW",
        "DispatchMessageW", "TranslateMessage", "PostQuitMessage",
        "DefWindowProcW", "IsWindow", "GetClientRect", "GetWindowRect",
        "PostMessageW", "UpdateWindow", "GetDC", "ReleaseDC",
        "BeginPaint", "EndPaint", "FillRect", "InvalidateRect",
        "TextOutW", "Rectangle", "CreateSolidBrush", "DeleteObject",
        "SetTextColor", "LoadCursorW", "SetCursor", "GetWindowTextW", "GetParent",
        "GetDlgItem", "GetWindowTextLengthW", "SetDlgItemTextW", "SendMessageW", "CreatePopupMenu", "DestroyMenu", "AppendMenuW", "GetMenuItemCount", "GetMenu", "SetMenu", "RemoveMenu", "EnableMenuItem", "CheckMenuItem", "GetSubMenu", "GetMenuItemInfoW", "SetMenuItemInfoW", "InsertMenuItemW", "InitCommonControlsEx", "ImageList_Create", "ImageList_Destroy",
        "ImageList_GetImageCount", "ImageList_AddMasked", "ImageList_ReplaceIcon",
        "CreateToolbarEx", "CreateStatusWindowW", "InitCommonControls"
    };
    const auto moduleForIndex = [](std::size_t index) -> const char* {
        if (index < kUser32GuiWin32Api64Count ||
            (index >= kUser32GuiWin32Api64Count + kGdi32GuiWin32Api64Count &&
             index < kGuiWin32Api64Count - kComctl32GuiWin32Api64Count)) {
            return "user32.dll";
        }
        if (index < kUser32GuiWin32Api64Count + kGdi32GuiWin32Api64Count) {
            return "gdi32.dll";
        }
        return "comctl32.dll";
    };
    for (std::size_t index = 0U; index < names.size(); ++index) {
        pe::ImportedSymbol symbol{};
        symbol.name = names[index];
        const auto address = thunkBase + index * kStride;
        const auto moduleName = moduleForIndex(index);
        if (dispatcher.hasHandler(address) ||
            registry.resolve(moduleName, symbol).status == ApiLookupStatus::found) {
            result.error = "A GUI API name or thunk is already registered";
            return result;
        }
    }
    if (!memory.map(thunkBase, static_cast<std::size_t>(kBytes),
                    {true, true, false})) {
        result.error = "Could not map x64 GUI API thunk slots";
        return result;
    }
    struct ThunkMappingGuard final {
        Memory64& memory;
        std::uint64_t base;
        bool active{true};
        ~ThunkMappingGuard() {
            if (active) static_cast<void>(memory.unmap(
                base, static_cast<std::size_t>(kBytes)));
        }
    } thunkMapping{memory, thunkBase};
    std::vector<std::uint8_t> code(static_cast<std::size_t>(kBytes), 0x90U);
    for (std::size_t index = 0U; index < names.size(); ++index) {
        code[index * kStride] = 0x0fU;
        code[index * kStride + 1U] = 0x0bU;
    }
    if (!memory.writeBytes(thunkBase, code) ||
        !memory.protect(thunkBase, code.size(), {true, false, true})) {
        result.error = "Could not initialize x64 GUI API thunks";
        return result;
    }

    const auto state = std::make_shared<GuiWindowState>(bridge, executionContext);
    const GuestApiRetryHandler64 getMessage =
        [state, &environment](CpuState64& cpu, Memory64& guest,
                              bool& shouldRetry) {
            const auto output = arg(cpu, Register64::rcx);
            const auto filter = arg(cpu, Register64::rdx);
            const auto minimum = static_cast<std::uint32_t>(arg(cpu, Register64::r8));
            const auto maximum = static_cast<std::uint32_t>(arg(cpu, Register64::r9));
            if (output == 0U || !guest.canWrite(output, 48U) ||
                (filter != 0U && filter != kInvalidWindowFilter &&
                 (filter & 0xffff000000000000ULL) != kHwndTag)) {
                environment.setLastError(output == 0U
                    ? kErrorInvalidParameter : kErrorNoAccess);
                ret(cpu, std::numeric_limits<std::uint64_t>::max());
                return true;
            }
            if (filter != 0U && filter != kInvalidWindowFilter &&
                !state->windows.contains(filter & kHwndIdMask)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, std::numeric_limits<std::uint64_t>::max());
                return true;
            }
            Win32GuiMessage64 message{};
            if (!state->messages.retrieve(message, filter, minimum, maximum, true)) {
                importNativeInput(*state);
                if (!state->messages.retrieve(
                        message, filter, minimum, maximum, true)) {
                    shouldRetry = true;
                    return true;
                }
            }
            if (!writeGuestMessage(guest, output, message)) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, std::numeric_limits<std::uint64_t>::max());
                return true;
            }
            ret(cpu, message.message == kWmQuit ? 0U : 1U);
            return true;
        };

    const std::array<GuestApiHandler64, kGuiWin32Api64Count> handlers{{
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto structure = arg(cpu, Register64::rcx);
            std::uint32_t size = 0U;
            std::uint64_t windowProcedure = 0U, classNameAddress = 0U;
            if (structure == 0U || !read32(guest, structure, size) ||
                size < 80U || !readAt64(guest, structure, 8U, windowProcedure) ||
                windowProcedure == 0U || !guest.canExecute(windowProcedure) ||
                !readAt64(guest, structure, 64U, classNameAddress)) {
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
            try {
                state->classes[name] = windowProcedure;
            } catch (...) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto classAddress = arg(cpu, Register64::rdx);
            const auto titleAddress = arg(cpu, Register64::r8);
            const auto style = static_cast<std::uint32_t>(arg(cpu, Register64::r9));
            std::string className, title;
            std::uint64_t x = 0U, y = 0U, width = 0U, height = 0U;
            std::uint64_t parentHandle = 0U, childId = 0U;
            const bool titleValid = titleAddress == 0U
                ? true : readWideString(guest, titleAddress, title);
            if (!readWideString(guest, classAddress, className) ||
                !titleValid ||
                !stackArg(cpu, guest, 0x28U, x) ||
                !stackArg(cpu, guest, 0x30U, y) ||
                !stackArg(cpu, guest, 0x38U, width) ||
                !stackArg(cpu, guest, 0x40U, height) ||
                !stackArg(cpu, guest, 0x48U, parentHandle) ||
                !stackArg(cpu, guest, 0x50U, childId)) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            const bool isEditControl = equalAsciiIgnoreCase(className, "EDIT");
            Window* parentWindow = nullptr;
            if (isEditControl) {
                if ((style & kWsChild) == 0U || parentHandle == 0U ||
                    !windowFromHandle(*state, parentHandle, parentWindow) ||
                    parentWindow->editControl) {
                    environment.setLastError(kErrorInvalidParameter);
                    ret(cpu, 0U);
                    return true;
                }
            } else if (state->classes.find(className) == state->classes.end()) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            auto signedWidth = static_cast<std::int32_t>(width);
            auto signedHeight = static_cast<std::int32_t>(height);
            if (signedWidth == std::numeric_limits<std::int32_t>::min()) {
                signedWidth = 640;
            }
            if (signedHeight == std::numeric_limits<std::int32_t>::min()) {
                signedHeight = 480;
            }
            if (signedWidth <= 0 || signedHeight <= 0 ||
                signedWidth > 4096 || signedHeight > 4096 ||
                state->nextId > kHwndIdMask) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            const auto id = state->nextId;
            platform::GuiCommand command{};
            command.type = isEditControl
                ? platform::GuiCommandType::createEditControl
                : platform::GuiCommandType::createWindow;
            command.windowId = id;
            command.parentWindowId = isEditControl ? parentWindow->id : 0U;
            command.style = style;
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
            try {
                Window window{};
                window.id = id;
                window.windowProcedure = isEditControl
                    ? 0U : state->classes.at(className);
                window.parentWindowId = isEditControl ? parentWindow->id : 0U;
                window.controlId = static_cast<std::uint32_t>(childId);
                window.style = style;
                window.x = static_cast<std::int32_t>(x);
                window.y = static_cast<std::int32_t>(y);
                window.width = signedWidth;
                window.height = signedHeight;
                window.title = title;
                window.visible = isEditControl && (style & kWsVisible) != 0U;
                window.editControl = isEditControl;
                if (isEditControl) window.editText = utf8ToUtf16(title);
                state->windows.emplace(id, std::move(window));
                ++state->nextId;
                if (!isEditControl) {
                    static_cast<void>(state->messages.post(
                        Win32GuiMessage64{kHwndTag | id, kWmCreate, 0U, 0}));
                }
            } catch (...) {
                platform::GuiCommand rollback{};
                rollback.type = platform::GuiCommandType::destroyWindow;
                rollback.windowId = id;
                static_cast<void>(state->bridge.publish(std::move(rollback)));
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, kHwndTag | id);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            Window* window = nullptr;
            if (!windowFromHandle(*state, handle, window)) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0U);
                return true;
            }
            const bool wasVisible = window->visible;
            const bool show = arg(cpu, Register64::rdx) != 0U;
            platform::GuiCommand command{};
            command.type = show ? platform::GuiCommandType::showWindow
                                : platform::GuiCommandType::hideWindow;
            command.windowId = window->id;
            if (!state->bridge.publish(std::move(command))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            window->visible = show;
            if (!show && window->editControl &&
                state->focusedEditControlId == window->id) {
                state->focusedEditControlId = 0U;
            }
            if (show && !wasVisible && !window->editControl) {
                const auto packedSize =
                    (static_cast<std::uint32_t>(window->height) << 16U) |
                    (static_cast<std::uint32_t>(window->width) & 0xffffU);
                static_cast<void>(state->messages.post(Win32GuiMessage64{
                    handle, kWmShowWindow, 1U, 0}));
                static_cast<void>(state->messages.post(Win32GuiMessage64{
                    handle, kWmSize, 0U, static_cast<std::int64_t>(packedSize)}));
                window->invalidated = true;
                static_cast<void>(state->messages.post(Win32GuiMessage64{
                    handle, kWmPaint, 0U, 0}));
            }
            ret(cpu, wasVisible ? 1U : 0U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            Window* window = nullptr;
            std::string title;
            if (!windowFromHandle(*state, handle, window)) {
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
            command.type = window->editControl
                ? platform::GuiCommandType::updateEditControl
                : platform::GuiCommandType::setWindowTitle;
            command.windowId = window->id;
            command.parentWindowId = window->parentWindowId;
            command.text = title;
            if (!state->bridge.publish(std::move(command))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            window->title = title;
            if (window->editControl) {
                window->editText = utf8ToUtf16(title);
                window->pendingHighSurrogate = 0U;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment, &dispatcher](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            Window* window = nullptr;
            if (!windowFromHandle(*state, handle, window)) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0U);
                return true;
            }
            const bool destroyed = destroyWindow(
                *state, *window, cpu, guest, dispatcher, environment);
            ret(cpu, destroyed ? 1U : 0U);
            return true;
        },
        [](CpuState64&, Memory64&) { return true; }, // registered as retry
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto output = arg(cpu, Register64::rcx);
            const auto filter = arg(cpu, Register64::rdx);
            const auto minimum = static_cast<std::uint32_t>(arg(cpu, Register64::r8));
            const auto maximum = static_cast<std::uint32_t>(arg(cpu, Register64::r9));
            if (output == 0U || !guest.canWrite(output, 48U) ||
                (filter != 0U && filter != kInvalidWindowFilter &&
                 (filter & 0xffff000000000000ULL) != kHwndTag)) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            if (filter != 0U && filter != kInvalidWindowFilter &&
                !state->windows.contains(filter & kHwndIdMask)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            std::uint64_t flagsValue = 0U;
            if (!stackArg(cpu, guest, 0x28U, flagsValue)) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            const auto flags = static_cast<std::uint32_t>(flagsValue);
            const bool remove = (flags & 1U) != 0U;
            const bool found = retrieveMessage(
                *state, output, filter, minimum, maximum, remove,
                guest, true);
            if (!found && !guest.canWrite(output, 48U)) {
                environment.setLastError(kErrorNoAccess);
            }
            ret(cpu, found ? 1U : 0U);
            return true;
        },
        [state, &environment, &dispatcher](CpuState64& cpu, Memory64& guest) {
            Win32GuiMessage64 message{};
            if (!readGuestMessage(guest, arg(cpu, Register64::rcx), message)) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            if (message.hwnd == 0U || message.message == kWmQuit) {
                ret(cpu, 0U);
                return true;
            }
            Window* window = nullptr;
            if (!windowFromHandle(*state, message.hwnd, window)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            if (window->editControl) {
                std::uint32_t focusNotification = 0U;
                if (message.message == kWmSetFocus) {
                    focusNotification = kEnSetFocus;
                } else if (message.message == kWmKillFocus) {
                    focusNotification = kEnKillFocus;
                }
                if (focusNotification != 0U) {
                    const auto notification =
                        (static_cast<std::uint64_t>(focusNotification) << 16U) |
                        (window->controlId & 0xffffU);
                    static_cast<void>(state->messages.post(Win32GuiMessage64{
                        kHwndTag | window->parentWindowId, kWmCommand,
                        notification, static_cast<std::int64_t>(message.hwnd)}));
                }
                bool changed = false;
                if (message.message == kWmChar &&
                    (window->style & kEsReadOnly) == 0U) {
                    const auto character = static_cast<std::uint16_t>(
                        message.wParam & 0xffffU);
                    if (character == 0x0008U) {
                        if (window->pendingHighSurrogate != 0U) {
                            window->pendingHighSurrogate = 0U;
                        } else if (!window->editText.empty()) {
                            const auto last = static_cast<std::uint16_t>(
                                window->editText.back());
                            window->editText.pop_back();
                            if (last >= 0xdc00U && last <= 0xdfffU &&
                                !window->editText.empty()) {
                                const auto previous = static_cast<std::uint16_t>(
                                    window->editText.back());
                                if (previous >= 0xd800U && previous <= 0xdbffU) {
                                    window->editText.pop_back();
                                }
                            }
                            changed = true;
                        }
                    } else if (character == 0x000dU &&
                               (window->style & kEsMultiline) == 0U) {
                        // Enter submits the native proxy field; a single-line
                        // EDIT does not include the newline in its value.
                    } else if (window->editText.size() < 32767U) {
                        bool appendCurrentCharacter = true;
                        if (window->pendingHighSurrogate != 0U) {
                            if (character >= 0xdc00U && character <= 0xdfffU) {
                                window->editText.push_back(
                                    window->pendingHighSurrogate);
                                window->editText.push_back(
                                    static_cast<char16_t>(character));
                                window->pendingHighSurrogate = 0U;
                                changed = true;
                                appendCurrentCharacter = false;
                            } else {
                                window->editText.push_back(u'\ufffd');
                                window->pendingHighSurrogate = 0U;
                                changed = true;
                            }
                        }
                        if (appendCurrentCharacter && character >= 0xd800U &&
                            character <= 0xdbffU) {
                            window->pendingHighSurrogate =
                                static_cast<char16_t>(character);
                        } else if (appendCurrentCharacter) {
                            window->editText.push_back(
                                character >= 0xdc00U && character <= 0xdfffU
                                    ? u'\ufffd'
                                    : static_cast<char16_t>(character));
                            changed = true;
                        }
                    }
                }
                if (changed) {
                    platform::GuiCommand update{};
                    update.type = platform::GuiCommandType::updateEditControl;
                    update.windowId = window->id;
                    update.parentWindowId = window->parentWindowId;
                    update.text = utf16ToUtf8(window->editText);
                    if (!state->bridge.publish(std::move(update))) {
                        environment.setLastError(kErrorNoAccess);
                        ret(cpu, 0U);
                        return true;
                    }
                    const auto notification =
                        (static_cast<std::uint64_t>(kEnChange) << 16U) |
                        (window->controlId & 0xffffU);
                    const auto parentHandle = kHwndTag | window->parentWindowId;
                    if (!state->messages.post(Win32GuiMessage64{
                            parentHandle, kWmCommand, notification,
                            static_cast<std::int64_t>(message.hwnd)})) {
                        environment.setLastError(kErrorNoAccess);
                    }
                }
                ret(cpu, 0U);
                return true;
            }
            std::uint64_t value = 0U;
            std::string callbackDiagnostic;
            const auto previousActiveWindow = state->activeWindowId;
            state->activeWindowId = window->id;
            bool callbackSucceeded = true;
            if (message.message == kWmMouseMove) {
                std::uint64_t cursorResult = 0U;
                callbackSucceeded = invokeWindowProcedure(
                    window->windowProcedure, message.hwnd, kWmSetCursor,
                    message.hwnd,
                    static_cast<std::int64_t>((kWmMouseMove << 16U) | 1U),
                    cpu, guest, dispatcher, state->executionContext,
                    cursorResult, &callbackDiagnostic);
            }
            if (callbackSucceeded) {
                callbackSucceeded = invokeWindowProcedure(
                    window->windowProcedure, message.hwnd, message.message,
                    message.wParam, message.lParam, cpu, guest, dispatcher,
                    state->executionContext, value, &callbackDiagnostic);
            }
            state->activeWindowId = previousActiveWindow;
            if (!callbackSucceeded) {
                platform::GuiCommand diagnostic{};
                diagnostic.type = platform::GuiCommandType::setWindowTitle;
                diagnostic.windowId = window->id;
                diagnostic.text = callbackDiagnostic.empty()
                    ? "WndProc callback failed" : callbackDiagnostic;
                static_cast<void>(state->bridge.publish(std::move(diagnostic)));
                environment.setLastError(kErrorNotSupported);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, value);
            return true;
        },
        [](CpuState64& cpu, Memory64&) {
            // The native bridge currently produces pointer and close events;
            // it does not synthesize keyboard messages for TranslateMessage.
            ret(cpu, 0U);
            return true;
        },
        [state](CpuState64& cpu, Memory64&) {
            const auto exitCode = arg(cpu, Register64::rcx);
            static_cast<void>(state->messages.post(Win32GuiMessage64{
                0U, kWmQuit, exitCode, 0}));
            ret(cpu, 0U);
            return true;
        },
        [state, &environment, &dispatcher](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto message = static_cast<std::uint32_t>(arg(cpu, Register64::rdx));
            const auto wParam = arg(cpu, Register64::r8);
            const auto lParam = static_cast<std::int64_t>(arg(cpu, Register64::r9));
            if (message == kWmNcCreate) {
                ret(cpu, 1U);
                return true;
            }
            if (message == kWmClose) {
                Window* window = nullptr;
                if (!windowFromHandle(*state, handle, window)) {
                    environment.setLastError(kErrorInvalidWindowHandle);
                    ret(cpu, 0U);
                    return true;
                }
                static_cast<void>(destroyWindow(
                    *state, *window, cpu, guest, dispatcher, environment));
                ret(cpu, 0U);
                return true;
            }
            static_cast<void>(wParam);
            static_cast<void>(lParam);
            ret(cpu, 0U);
            return true;
        },
        [state](CpuState64& cpu, Memory64&) {
            Window* window = nullptr;
            ret(cpu, windowFromHandle(*state, arg(cpu, Register64::rcx), window)
                ? 1U : 0U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto rect = arg(cpu, Register64::rdx);
            Window* window = nullptr;
            if (!windowFromHandle(*state, handle, window)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            if (rect == 0U || !guest.canWrite(rect, 16U) ||
                !write32At(guest, rect, 0U, 0U) ||
                !write32At(guest, rect, 4U, 0U) ||
                !write32At(guest, rect, 8U,
                           static_cast<std::uint32_t>(window->width)) ||
                !write32At(guest, rect, 12U,
                           static_cast<std::uint32_t>(window->height))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto rect = arg(cpu, Register64::rdx);
            Window* window = nullptr;
            if (!windowFromHandle(*state, handle, window)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            if (rect == 0U || !guest.canWrite(rect, 16U) ||
                !write32At(guest, rect, 0U,
                           static_cast<std::uint32_t>(window->x)) ||
                !write32At(guest, rect, 4U,
                           static_cast<std::uint32_t>(window->y)) ||
                !write32At(guest, rect, 8U, static_cast<std::uint32_t>(
                    static_cast<std::int64_t>(window->x) + window->width)) ||
                !write32At(guest, rect, 12U, static_cast<std::uint32_t>(
                    static_cast<std::int64_t>(window->y) + window->height))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto message = static_cast<std::uint32_t>(arg(cpu, Register64::rdx));
            const auto wParam = arg(cpu, Register64::r8);
            const auto lParam = static_cast<std::int64_t>(arg(cpu, Register64::r9));
            if (handle != 0U) {
                Window* window = nullptr;
                if (!windowFromHandle(*state, handle, window)) {
                    environment.setLastError(kErrorInvalidWindowHandle);
                    ret(cpu, 0U);
                    return true;
                }
            }
            const bool posted = state->messages.post(
                Win32GuiMessage64{handle, message, wParam, lParam});
            if (!posted) environment.setLastError(kErrorNoAccess);
            ret(cpu, posted ? 1U : 0U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            Window* window = nullptr;
            if (!windowFromHandle(*state, handle, window)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            if (!window->visible) {
                ret(cpu, 0U);
                return true;
            }
            if (!window->invalidated) {
                ret(cpu, 0U);
                return true;
            }
            const bool posted = state->messages.contains(handle, kWmPaint) ||
                state->messages.post(Win32GuiMessage64{
                    handle, kWmPaint, 0U, 0});
            if (!posted) environment.setLastError(kErrorNoAccess);
            ret(cpu, posted ? 1U : 0U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            Window* window = nullptr;
            if (!windowFromHandle(*state, handle, window)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, kHdcTag | window->id);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto windowHandle = arg(cpu, Register64::rcx);
            const auto dc = arg(cpu, Register64::rdx);
            Window* window = nullptr;
            if (!windowFromHandle(*state, windowHandle, window) ||
                dc != (kHdcTag | window->id)) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto paintAddress = arg(cpu, Register64::rdx);
            Window* window = nullptr;
            if (!windowFromHandle(*state, handle, window)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            if (paintAddress == 0U || !guest.canWrite(paintAddress, 72U)) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            std::array<std::uint8_t, 72U> paint{};
            const auto dc = kHdcTag | window->id;
            for (std::size_t index = 0U; index < 8U; ++index) {
                paint[index] = static_cast<std::uint8_t>(dc >> (index * 8U));
            }
            const auto put32 = [&paint](std::size_t offset, std::uint32_t value) {
                for (std::size_t index = 0U; index < 4U; ++index) {
                    paint[offset + index] =
                        static_cast<std::uint8_t>(value >> (index * 8U));
                }
            };
            put32(8U, 1U);
            put32(20U, static_cast<std::uint32_t>(window->width));
            put32(24U, static_cast<std::uint32_t>(window->height));
            if (!guest.writeBytes(paintAddress, paint)) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            platform::GuiCommand clear{};
            clear.type = platform::GuiCommandType::clearWindow;
            clear.windowId = window->id;
            if (!state->bridge.publish(std::move(clear))) {
                window->invalidated = true;
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            window->invalidated = false;
            state->messages.erase(handle, kWmPaint);
            ret(cpu, dc);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto paintAddress = arg(cpu, Register64::rdx);
            Window* window = nullptr;
            std::uint64_t dc = 0U;
            if (!windowFromHandle(*state, handle, window) ||
                paintAddress == 0U || !guest.canRead(paintAddress, 72U) ||
                !readAt64(guest, paintAddress, 0U, dc) ||
                dc != (kHdcTag | window->id)) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto dc = arg(cpu, Register64::rcx);
            const auto rectAddress = arg(cpu, Register64::rdx);
            const auto brushHandle = arg(cpu, Register64::r8);
            Window* window = nullptr;
            if (!windowFromDc(*state, dc, window) || rectAddress == 0U ||
                !guest.canRead(rectAddress, 16U) ||
                (brushHandle & 0xffff000000000000ULL) != kBrushTag) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            const auto brush = state->brushes.find(brushHandle & kHwndIdMask);
            std::uint32_t leftBits = 0U, topBits = 0U;
            std::uint32_t rightBits = 0U, bottomBits = 0U;
            if (brush == state->brushes.end() ||
                !read32At(guest, rectAddress, 0U, leftBits) ||
                !read32At(guest, rectAddress, 4U, topBits) ||
                !read32At(guest, rectAddress, 8U, rightBits) ||
                !read32At(guest, rectAddress, 12U, bottomBits)) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            const auto left = static_cast<std::int32_t>(leftBits);
            const auto top = static_cast<std::int32_t>(topBits);
            const auto right = static_cast<std::int32_t>(rightBits);
            const auto bottom = static_cast<std::int32_t>(bottomBits);
            const auto width = static_cast<std::int64_t>(right) - left;
            const auto height = static_cast<std::int64_t>(bottom) - top;
            if (width < 0 || height < 0 ||
                width > std::numeric_limits<std::int32_t>::max() ||
                height > std::numeric_limits<std::int32_t>::max()) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            platform::GuiCommand command{};
            command.type = platform::GuiCommandType::fillRect;
            command.windowId = window->id;
            command.x = left;
            command.y = top;
            command.width = static_cast<std::int32_t>(width);
            command.height = static_cast<std::int32_t>(height);
            command.red = static_cast<std::uint8_t>(brush->second);
            command.green = static_cast<std::uint8_t>(brush->second >> 8U);
            command.blue = static_cast<std::uint8_t>(brush->second >> 16U);
            const bool published = state->bridge.publish(std::move(command));
            if (!published) environment.setLastError(kErrorNoAccess);
            ret(cpu, published ? 1U : 0U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto rectAddress = arg(cpu, Register64::rdx);
            Window* window = nullptr;
            if (!windowFromHandle(*state, handle, window)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            if (rectAddress != 0U && !guest.canRead(rectAddress, 16U)) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            const bool wasInvalidated = window->invalidated;
            window->invalidated = true;
            const bool posted = !window->visible || wasInvalidated ||
                state->messages.post(Win32GuiMessage64{
                    handle, kWmPaint, 0U, 0});
            if (!posted) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto dc = arg(cpu, Register64::rcx);
            const auto x = static_cast<std::int32_t>(arg(cpu, Register64::rdx));
            const auto y = static_cast<std::int32_t>(arg(cpu, Register64::r8));
            const auto textAddress = arg(cpu, Register64::r9);
            std::uint64_t characterCountValue = 0U;
            Window* window = nullptr;
            std::string text;
            if (!windowFromDc(*state, dc, window) ||
                !stackArg(cpu, guest, 0x28U, characterCountValue) ||
                characterCountValue > kMaximumGuiTextCharacters ||
                (characterCountValue != 0U && !readWideText(
                    guest, textAddress, static_cast<std::uint32_t>(characterCountValue), text))) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            if (characterCountValue == 0U) {
                ret(cpu, 1U);
                return true;
            }
            const auto color = state->textColors.find(window->id);
            const auto textColor = color == state->textColors.end()
                ? 0U : color->second;
            platform::GuiCommand command{};
            command.type = platform::GuiCommandType::drawText;
            command.windowId = window->id;
            command.x = x;
            command.y = y;
            command.red = static_cast<std::uint8_t>(textColor);
            command.green = static_cast<std::uint8_t>(textColor >> 8U);
            command.blue = static_cast<std::uint8_t>(textColor >> 16U);
            command.text = std::move(text);
            const bool published = state->bridge.publish(std::move(command));
            if (!published) environment.setLastError(kErrorNoAccess);
            ret(cpu, published ? 1U : 0U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto dc = arg(cpu, Register64::rcx);
            const auto left = static_cast<std::int32_t>(arg(cpu, Register64::rdx));
            const auto top = static_cast<std::int32_t>(arg(cpu, Register64::r8));
            const auto right = static_cast<std::int32_t>(arg(cpu, Register64::r9));
            std::uint64_t bottomValue = 0U;
            Window* window = nullptr;
            if (!windowFromDc(*state, dc, window) ||
                !stackArg(cpu, guest, 0x28U, bottomValue)) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0U);
                return true;
            }
            const auto bottom = static_cast<std::int32_t>(bottomValue);
            const auto width = static_cast<std::int64_t>(right) - left;
            const auto height = static_cast<std::int64_t>(bottom) - top;
            if (width < std::numeric_limits<std::int32_t>::min() ||
                width > std::numeric_limits<std::int32_t>::max() ||
                height < std::numeric_limits<std::int32_t>::min() ||
                height > std::numeric_limits<std::int32_t>::max()) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            const auto foundColor = state->textColors.find(window->id);
            const auto color = foundColor == state->textColors.end()
                ? 0U : foundColor->second;
            platform::GuiCommand command{};
            command.type = platform::GuiCommandType::strokeRect;
            command.windowId = window->id;
            command.x = left;
            command.y = top;
            command.width = static_cast<std::int32_t>(width);
            command.height = static_cast<std::int32_t>(height);
            command.red = static_cast<std::uint8_t>(color);
            command.green = static_cast<std::uint8_t>(color >> 8U);
            command.blue = static_cast<std::uint8_t>(color >> 16U);
            const bool published = state->bridge.publish(std::move(command));
            if (!published) environment.setLastError(kErrorNoAccess);
            ret(cpu, published ? 1U : 0U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            if (state->nextBrushId > kHwndIdMask) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            const auto id = state->nextBrushId++;
            try {
                state->brushes.emplace(id,
                    static_cast<std::uint32_t>(arg(cpu, Register64::rcx)));
            } catch (...) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, kBrushTag | id);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            if ((handle & 0xffff000000000000ULL) != kBrushTag ||
                state->brushes.erase(handle & kHwndIdMask) == 0U) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto dc = arg(cpu, Register64::rcx);
            Window* window = nullptr;
            if (!windowFromDc(*state, dc, window)) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0xffffffffU);
                return true;
            }
            const auto previous = state->textColors.find(window->id);
            const auto previousColor = previous == state->textColors.end()
                ? 0U : previous->second;
            try {
                state->textColors[window->id] =
                    static_cast<std::uint32_t>(arg(cpu, Register64::rdx));
            } catch (...) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0xffffffffU);
                return true;
            }
            ret(cpu, previousColor);
            return true;
        },
        [](CpuState64& cpu, Memory64&) {
            const auto resource = arg(cpu, Register64::rdx) & 0xffffU;
            if (resource == 32512U) ret(cpu, kArrowCursor);
            else if (resource == 32649U) ret(cpu, kHandCursor);
            else ret(cpu, 0U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto cursor = arg(cpu, Register64::rcx);
            if (cursor != kArrowCursor && cursor != kHandCursor) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            auto found = state->windows.end();
            if (state->activeWindowId != 0U)
                found = state->windows.find(state->activeWindowId);
            if (found == state->windows.end()) {
                for (auto candidate = state->windows.begin();
                     candidate != state->windows.end(); ++candidate) {
                    if (candidate->second.visible) { found = candidate; break; }
                }
            }
            if (found == state->windows.end()) { ret(cpu, 0U); return true; }
            const auto previous = found->second.cursor;
            platform::GuiCommand command{};
            command.type = platform::GuiCommandType::setCursor;
            command.windowId = found->second.id;
            command.x = cursor == kHandCursor ? 1 : 0;
            if (!state->bridge.publish(std::move(command))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            found->second.cursor = cursor;
            ret(cpu, previous);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            Window* window = nullptr;
            if (!windowFromHandle(*state, arg(cpu, Register64::rcx), window)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            const auto output = arg(cpu, Register64::rdx);
            const auto maximum = static_cast<std::int32_t>(
                arg(cpu, Register64::r8));
            if (maximum <= 0) {
                ret(cpu, 0U);
                return true;
            }
            if (output == 0U) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            const auto text = window->editControl
                ? window->editText : utf8ToUtf16(window->title);
            auto copied = std::min<std::size_t>(
                text.size(), static_cast<std::size_t>(maximum - 1));
            if (copied > 0U && copied < text.size()) {
                const auto last = static_cast<std::uint16_t>(text[copied - 1U]);
                const auto next = static_cast<std::uint16_t>(text[copied]);
                if (last >= 0xd800U && last <= 0xdbffU &&
                    next >= 0xdc00U && next <= 0xdfffU) {
                    --copied;
                }
            }
            if (copied >= kMaximumGuiTextCharacters ||
                !guest.canWrite(output, (copied + 1U) * 2U)) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            std::vector<std::uint8_t> bytes((copied + 1U) * 2U, 0U);
            for (std::size_t index = 0U; index < copied; ++index) {
                const auto value = static_cast<std::uint16_t>(text[index]);
                bytes[index * 2U] = static_cast<std::uint8_t>(value);
                bytes[index * 2U + 1U] = static_cast<std::uint8_t>(value >> 8U);
            }
            if (!guest.writeBytes(output, bytes)) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, copied);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            Window* window = nullptr;
            if (!windowFromHandle(*state, arg(cpu, Register64::rcx), window)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, window->parentWindowId == 0U
                ? 0U : (kHwndTag | window->parentWindowId));
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            Window* parent = nullptr;
            if (!windowFromHandle(*state, arg(cpu, Register64::rcx), parent)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            const auto requestedId = static_cast<std::uint32_t>(
                arg(cpu, Register64::rdx));
            for (const auto& [id, child] : state->windows) {
                if (child.parentWindowId == parent->id &&
                    child.controlId == requestedId) {
                    ret(cpu, kHwndTag | id);
                    return true;
                }
            }
            ret(cpu, 0U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            Window* window = nullptr;
            if (!windowFromHandle(*state, arg(cpu, Register64::rcx), window)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            const auto length = window->editControl
                ? window->editText.size()
                : utf8ToUtf16(window->title).size();
            ret(cpu, static_cast<std::uint64_t>(length));
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            Window* parent = nullptr;
            if (!windowFromHandle(*state, arg(cpu, Register64::rcx), parent)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            const auto requestedId = static_cast<std::uint32_t>(
                arg(cpu, Register64::rdx));
            auto child = std::find_if(
                state->windows.begin(), state->windows.end(),
                [parent, requestedId](const auto& entry) {
                    return entry.second.parentWindowId == parent->id &&
                           entry.second.controlId == requestedId;
                });
            if (child == state->windows.end()) {
                ret(cpu, 0U);
                return true;
            }
            std::string title;
            if (!readWideString(guest, arg(cpu, Register64::r8), title)) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            auto& window = child->second;
            platform::GuiCommand command{};
            command.type = window.editControl
                ? platform::GuiCommandType::updateEditControl
                : platform::GuiCommandType::setWindowTitle;
            command.windowId = window.id;
            command.parentWindowId = window.parentWindowId;
            command.text = title;
            if (!state->bridge.publish(std::move(command))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            window.title = title;
            if (window.editControl) {
                window.editText = utf8ToUtf16(title);
                window.pendingHighSurrogate = 0U;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment, &dispatcher](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto message = static_cast<std::uint32_t>(arg(cpu, Register64::rdx));
            const auto wParam = arg(cpu, Register64::r8);
            const auto lParam = static_cast<std::int64_t>(arg(cpu, Register64::r9));
            Window* window = nullptr;
            if (!windowFromHandle(*state, handle, window)) {
                environment.setLastError(kErrorInvalidWindowHandle);
                ret(cpu, 0U);
                return true;
            }
            if (window->statusBarControl && (message == 0x040bU || message == 0x0401U)) {
                std::string text;
                if (lParam <= 0 || !readWideString(
                        guest, static_cast<std::uint64_t>(lParam), text)) {
                    environment.setLastError(kErrorNoAccess);
                    ret(cpu, 0U);
                    return true;
                }
                platform::GuiCommand command{};
                command.type = platform::GuiCommandType::setWindowTitle;
                command.windowId = window->id;
                command.parentWindowId = window->parentWindowId;
                command.text = text;
                if (!state->bridge.publish(std::move(command))) {
                    environment.setLastError(kErrorNoAccess);
                    ret(cpu, 0U);
                    return true;
                }
                window->title = std::move(text);
                ret(cpu, 1U);
                return true;
            }
            if (window->toolbarControl) {
                if (message == 0x041eU) {
                    if (wParam != 32U) {
                        environment.setLastError(kErrorInvalidParameter);
                        ret(cpu, 0U);
                    } else {
                        window->toolbarButtonStructSize = 32U;
                        ret(cpu, 1U);
                    }
                    return true;
                }
                if (message == 0x0418U) {
                    ret(cpu, window->toolbarButtonCount);
                    return true;
                }
                if (message == 0x0421U) {
                    ret(cpu, 1U);
                    return true;
                }
                if (message == 0x0414U || message == 0x0444U) {
                    const auto count = static_cast<std::uint32_t>(wParam);
                    const auto stride = window->toolbarButtonStructSize == 0U
                        ? 32U : window->toolbarButtonStructSize;
                    if (count > 256U - std::min<std::uint32_t>(
                            window->toolbarButtonCount, 256U) ||
                        (count != 0U && (lParam <= 0 || !guest.canRead(
                            static_cast<std::uint64_t>(lParam),
                            static_cast<std::size_t>(count) * stride)))) {
                        environment.setLastError(kErrorInvalidParameter);
                        ret(cpu, 0U);
                    } else {
                        window->toolbarButtonCount += count;
                        ret(cpu, 1U);
                    }
                    return true;
                }
                ret(cpu, 0U);
                return true;
            }
            if (window->editControl) {
                environment.setLastError(kErrorNotSupported);
                ret(cpu, 0U);
                return true;
            }
            if (window->windowProcedure == 0U) {
                ret(cpu, 0U);
                return true;
            }
            std::uint64_t resultValue = 0U;
            std::string diagnostic;
            if (!invokeWindowProcedure(window->windowProcedure, handle, message,
                    wParam, lParam, cpu, guest, dispatcher,
                    state->executionContext, resultValue, &diagnostic)) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, resultValue);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            if (state->nextMenuId > kHwndIdMask) {
                environment.setLastError(kErrorNoAccess); ret(cpu, 0U); return true;
            }
            const auto id = state->nextMenuId++;
            try { state->menus.emplace(id, GuiWindowState::Menu{}); }
            catch (...) { environment.setLastError(kErrorNoAccess); ret(cpu, 0U); return true; }
            ret(cpu, kMenuTag | id); return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            if ((handle & 0xffff000000000000ULL) != kMenuTag ||
                state->menus.erase(handle & kHwndIdMask) == 0U) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
            }
            const auto id = handle & kHwndIdMask;
            for (auto& [windowId, window] : state->windows) {
                static_cast<void>(windowId);
                if (window.menuId == id) window.menuId = 0U;
            }
            for (auto& [menuId, menu] : state->menus) {
                static_cast<void>(menuId);
                for (auto& item : menu.items) if (item.submenuId == id) item.submenuId = 0U;
            }
            ret(cpu, 1U); return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto flags = static_cast<std::uint32_t>(arg(cpu, Register64::rdx));
            const auto itemValue = arg(cpu, Register64::r8);
            const auto textAddress = arg(cpu, Register64::r9);
            if ((handle & 0xffff000000000000ULL) != kMenuTag) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
            }
            const auto found = state->menus.find(handle & kHwndIdMask);
            if (found == state->menus.end() || found->second.items.size() >= 4096U) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
            }
            if ((flags & (kMfBitmap | kMfOwnerDraw)) != 0U) {
                environment.setLastError(kErrorNotSupported); ret(cpu, 0U); return true;
            }
            GuiWindowState::MenuItem item{};
            item.flags = flags;
            if ((flags & kMfSeparator) == 0U) {
                if ((flags & kMfPopup) != 0U) {
                    if ((itemValue & 0xffff000000000000ULL) != kMenuTag ||
                        !state->menus.contains(itemValue & kHwndIdMask)) {
                        environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
                    }
                    item.submenuId = itemValue & kHwndIdMask;
                } else item.itemId = itemValue;
                if (textAddress != 0U && !readWideString(guest, textAddress, item.text)) {
                    environment.setLastError(kErrorNoAccess); ret(cpu, 0U); return true;
                }
            }
            try { found->second.items.push_back(std::move(item)); }
            catch (...) { environment.setLastError(kErrorNoAccess); ret(cpu, 0U); return true; }
            ret(cpu, 1U); return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            if ((handle & 0xffff000000000000ULL) != kMenuTag) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, -1LL); return true;
            }
            const auto found = state->menus.find(handle & kHwndIdMask);
            if (found == state->menus.end()) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, -1LL); return true;
            }
            ret(cpu, static_cast<std::uint64_t>(found->second.items.size())); return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            Window* window = nullptr;
            if (!windowFromHandle(*state, arg(cpu, Register64::rcx), window)) {
                environment.setLastError(kErrorInvalidWindowHandle); ret(cpu, 0U); return true;
            }
            ret(cpu, window->menuId == 0U ? 0U : (kMenuTag | window->menuId)); return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            Window* window = nullptr;
            if (!windowFromHandle(*state, arg(cpu, Register64::rcx), window)) {
                environment.setLastError(kErrorInvalidWindowHandle); ret(cpu, 0U); return true;
            }
            const auto menuHandle = arg(cpu, Register64::rdx);
            std::uint64_t menuId = 0U;
            if (menuHandle != 0U) {
                if ((menuHandle & 0xffff000000000000ULL) != kMenuTag ||
                    !state->menus.contains(menuHandle & kHwndIdMask)) {
                    environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
                }
                menuId = menuHandle & kHwndIdMask;
            }
            window->menuId = menuId; ret(cpu, 1U); return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto itemValue = arg(cpu, Register64::rdx);
            const auto flags = static_cast<std::uint32_t>(arg(cpu, Register64::r8));
            if ((handle & 0xffff000000000000ULL) != kMenuTag) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
            }
            auto menu = state->menus.find(handle & kHwndIdMask);
            if (menu == state->menus.end()) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
            }
            auto item = menu->second.items.end();
            if ((flags & kMfByPosition) != 0U) {
                if (itemValue < menu->second.items.size())
                    item = menu->second.items.begin() + static_cast<std::ptrdiff_t>(itemValue);
            } else {
                item = std::find_if(menu->second.items.begin(), menu->second.items.end(),
                    [itemValue](const auto& entry) { return entry.itemId == itemValue; });
            }
            if (item == menu->second.items.end()) {
                environment.setLastError(kErrorInvalidParameter); ret(cpu, 0U); return true;
            }
            // RemoveMenu detaches the item; unlike DeleteMenu it does not
            // destroy an attached submenu.
            menu->second.items.erase(item);
            ret(cpu, 1U); return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto itemValue = arg(cpu, Register64::rdx);
            const auto flags = static_cast<std::uint32_t>(arg(cpu, Register64::r8));
            if ((handle & 0xffff000000000000ULL) != kMenuTag) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0xffffffffU); return true;
            }
            auto menu = state->menus.find(handle & kHwndIdMask);
            if (menu == state->menus.end()) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0xffffffffU); return true;
            }
            auto item = menu->second.items.end();
            if ((flags & kMfByPosition) != 0U) {
                if (itemValue < menu->second.items.size())
                    item = menu->second.items.begin() + static_cast<std::ptrdiff_t>(itemValue);
            } else {
                item = std::find_if(menu->second.items.begin(), menu->second.items.end(),
                    [itemValue](const auto& entry) { return entry.itemId == itemValue; });
            }
            if (item == menu->second.items.end()) {
                environment.setLastError(kErrorInvalidParameter); ret(cpu, 0xffffffffU); return true;
            }
            const auto previous = item->flags & (kMfDisabled | kMfGrayed);
            item->flags &= ~(kMfDisabled | kMfGrayed);
            item->flags |= flags & (kMfDisabled | kMfGrayed);
            ret(cpu, previous); return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto itemValue = arg(cpu, Register64::rdx);
            const auto flags = static_cast<std::uint32_t>(arg(cpu, Register64::r8));
            if ((handle & 0xffff000000000000ULL) != kMenuTag) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0xffffffffU); return true;
            }
            auto menu = state->menus.find(handle & kHwndIdMask);
            if (menu == state->menus.end()) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0xffffffffU); return true;
            }
            auto item = menu->second.items.end();
            if ((flags & kMfByPosition) != 0U) {
                if (itemValue < menu->second.items.size())
                    item = menu->second.items.begin() + static_cast<std::ptrdiff_t>(itemValue);
            } else {
                item = std::find_if(menu->second.items.begin(), menu->second.items.end(),
                    [itemValue](const auto& entry) { return entry.itemId == itemValue; });
            }
            if (item == menu->second.items.end()) {
                environment.setLastError(kErrorInvalidParameter); ret(cpu, 0xffffffffU); return true;
            }
            const auto previous = (item->flags & kMfChecked) != 0U ? 1U : 0U;
            item->flags &= ~kMfChecked;
            if ((flags & kMfChecked) != 0U) item->flags |= kMfChecked;
            ret(cpu, previous); return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto position = arg(cpu, Register64::rdx);
            if ((handle & 0xffff000000000000ULL) != kMenuTag) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
            }
            const auto menu = state->menus.find(handle & kHwndIdMask);
            if (menu == state->menus.end() || position >= menu->second.items.size()) {
                environment.setLastError(kErrorInvalidParameter); ret(cpu, 0U); return true;
            }
            const auto submenuId = menu->second.items[static_cast<std::size_t>(position)].submenuId;
            ret(cpu, submenuId == 0U ? 0U : (kMenuTag | submenuId)); return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto itemValue = arg(cpu, Register64::rdx);
            const bool byPosition = arg(cpu, Register64::r8) != 0U;
            const auto info = arg(cpu, Register64::r9);
            std::uint32_t size = 0U, mask = 0U;
            if ((handle & 0xffff000000000000ULL) != kMenuTag ||
                info == 0U || !read32At(guest, info, 0U, size) ||
                !read32At(guest, info, 4U, mask) || size < 80U ||
                !guest.canWrite(info, size)) {
                environment.setLastError(kErrorInvalidParameter); ret(cpu, 0U); return true;
            }
            const auto menu = state->menus.find(handle & kHwndIdMask);
            if (menu == state->menus.end()) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
            }
            auto item = menu->second.items.end();
            if (byPosition) {
                if (itemValue < menu->second.items.size())
                    item = menu->second.items.begin() + static_cast<std::ptrdiff_t>(itemValue);
            } else {
                item = std::find_if(menu->second.items.begin(), menu->second.items.end(),
                    [itemValue](const auto& entry) { return entry.itemId == itemValue; });
            }
            if (item == menu->second.items.end()) {
                environment.setLastError(kErrorInvalidParameter); ret(cpu, 0U); return true;
            }
            bool ok = true;
            if ((mask & 0x1U) != 0U) ok &= write32At(guest, info, 12U, item->flags & (kMfDisabled | kMfGrayed | kMfChecked));
            if ((mask & 0x2U) != 0U) ok &= write32At(guest, info, 16U, static_cast<std::uint32_t>(item->itemId));
            if ((mask & 0x4U) != 0U) ok &= guest.write64(info + 24U, item->submenuId == 0U ? 0U : (kMenuTag | item->submenuId));
            if ((mask & (0x10U | 0x100U)) != 0U) ok &= write32At(guest, info, 8U, item->flags);
            if ((mask & 0x20U) != 0U) ok &= guest.write64(info + 48U, 0U);
            if ((mask & 0x40U) != 0U) {
                std::uint64_t textAddress = 0U; std::uint32_t capacity = 0U, written = 0U;
                ok &= readAt64(guest, info, 56U, textAddress) && read32At(guest, info, 64U, capacity);
                if (ok && textAddress != 0U) ok &= writeWideTextUtf8(guest, textAddress, capacity, item->text, written);
                if (ok) ok &= write32At(guest, info, 64U, written);
            }
            ret(cpu, ok ? 1U : 0U);
            if (!ok) environment.setLastError(kErrorNoAccess);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto itemValue = arg(cpu, Register64::rdx);
            const bool byPosition = arg(cpu, Register64::r8) != 0U;
            const auto info = arg(cpu, Register64::r9);
            std::uint32_t size = 0U, mask = 0U, type = 0U, itemState = 0U, id = 0U;
            std::uint64_t submenu = 0U, textAddress = 0U;
            if ((handle & 0xffff000000000000ULL) != kMenuTag ||
                info == 0U || !read32At(guest, info, 0U, size) ||
                !read32At(guest, info, 4U, mask) || size < 80U ||
                !guest.canRead(info, size)) {
                environment.setLastError(kErrorInvalidParameter); ret(cpu, 0U); return true;
            }
            const auto menu = state->menus.find(handle & kHwndIdMask);
            if (menu == state->menus.end()) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
            }
            auto item = menu->second.items.end();
            if (byPosition) {
                if (itemValue < menu->second.items.size())
                    item = menu->second.items.begin() + static_cast<std::ptrdiff_t>(itemValue);
            } else {
                item = std::find_if(menu->second.items.begin(), menu->second.items.end(),
                    [itemValue](const auto& entry) { return entry.itemId == itemValue; });
            }
            if (item == menu->second.items.end()) {
                environment.setLastError(kErrorInvalidParameter); ret(cpu, 0U); return true;
            }
            if ((mask & (0x10U | 0x100U)) != 0U) {
                if (!read32At(guest, info, 8U, type)) { ret(cpu, 0U); return true; }
                item->flags = (item->flags & ~(kMfPopup | kMfSeparator)) | (type & (kMfPopup | kMfSeparator));
            }
            if ((mask & 0x1U) != 0U) {
                if (!read32At(guest, info, 12U, itemState)) { ret(cpu, 0U); return true; }
                item->flags = (item->flags & ~(kMfDisabled | kMfGrayed | kMfChecked)) |
                              (itemState & (kMfDisabled | kMfGrayed | kMfChecked));
            }
            if ((mask & 0x2U) != 0U) {
                if (!read32At(guest, info, 16U, id)) { ret(cpu, 0U); return true; }
                item->itemId = id;
            }
            if ((mask & 0x4U) != 0U) {
                if (!readAt64(guest, info, 24U, submenu)) { ret(cpu, 0U); return true; }
                if (submenu != 0U && ((submenu & 0xffff000000000000ULL) != kMenuTag ||
                    !state->menus.contains(submenu & kHwndIdMask))) {
                    environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
                }
                item->submenuId = submenu == 0U ? 0U : submenu & kHwndIdMask;
            }
            if ((mask & 0x40U) != 0U) {
                if (!readAt64(guest, info, 56U, textAddress) ||
                    (textAddress != 0U && !readWideString(guest, textAddress, item->text))) {
                    environment.setLastError(kErrorNoAccess); ret(cpu, 0U); return true;
                }
            }
            if ((mask & (0x8U | 0x20U | 0x80U)) != 0U) {
                environment.setLastError(kErrorNotSupported); ret(cpu, 0U); return true;
            }
            ret(cpu, 1U); return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto itemValue = arg(cpu, Register64::rdx);
            const bool byPosition = arg(cpu, Register64::r8) != 0U;
            const auto info = arg(cpu, Register64::r9);
            std::uint32_t size = 0U, mask = 0U, type = 0U, itemState = 0U, id = 0U;
            std::uint64_t submenu = 0U, textAddress = 0U;
            if ((handle & 0xffff000000000000ULL) != kMenuTag ||
                info == 0U || !read32At(guest, info, 0U, size) ||
                !read32At(guest, info, 4U, mask) || size < 80U ||
                !guest.canRead(info, size)) {
                environment.setLastError(kErrorInvalidParameter); ret(cpu, 0U); return true;
            }
            const auto menu = state->menus.find(handle & kHwndIdMask);
            if (menu == state->menus.end() || menu->second.items.size() >= 4096U) {
                environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
            }
            auto insertion = menu->second.items.end();
            if (byPosition) {
                if (itemValue > menu->second.items.size()) {
                    environment.setLastError(kErrorInvalidParameter); ret(cpu, 0U); return true;
                }
                insertion = menu->second.items.begin() + static_cast<std::ptrdiff_t>(itemValue);
            } else {
                insertion = std::find_if(menu->second.items.begin(), menu->second.items.end(),
                    [itemValue](const auto& entry) { return entry.itemId == itemValue; });
                if (insertion == menu->second.items.end()) {
                    environment.setLastError(kErrorInvalidParameter); ret(cpu, 0U); return true;
                }
            }
            GuiWindowState::MenuItem value{};
            if ((mask & (0x10U | 0x100U)) != 0U && read32At(guest, info, 8U, type)) value.flags = type;
            if ((mask & 0x1U) != 0U && read32At(guest, info, 12U, itemState))
                value.flags = (value.flags & ~(kMfDisabled | kMfGrayed | kMfChecked)) |
                              (itemState & (kMfDisabled | kMfGrayed | kMfChecked));
            if ((mask & 0x2U) != 0U && read32At(guest, info, 16U, id)) value.itemId = id;
            if ((mask & 0x4U) != 0U) {
                if (!readAt64(guest, info, 24U, submenu) ||
                    (submenu != 0U && ((submenu & 0xffff000000000000ULL) != kMenuTag ||
                    !state->menus.contains(submenu & kHwndIdMask)))) {
                    environment.setLastError(kErrorInvalidHandle); ret(cpu, 0U); return true;
                }
                value.submenuId = submenu == 0U ? 0U : submenu & kHwndIdMask;
            }
            if ((mask & 0x40U) != 0U) {
                if (!readAt64(guest, info, 56U, textAddress) ||
                    (textAddress != 0U && !readWideString(guest, textAddress, value.text))) {
                    environment.setLastError(kErrorNoAccess); ret(cpu, 0U); return true;
                }
            }
            if ((mask & (0x8U | 0x20U | 0x80U)) != 0U) {
                environment.setLastError(kErrorNotSupported); ret(cpu, 0U); return true;
            }
            menu->second.items.insert(insertion, std::move(value));
            ret(cpu, 1U); return true;
        },
        [&environment](CpuState64& cpu, Memory64& guest) {
            // INITCOMMONCONTROLSEX contains dwSize and dwICC.
            // This accepts the initialization request only; concrete common
            // control creation APIs are still resolved independently.
            const auto structure = arg(cpu, Register64::rcx);
            std::uint32_t size = 0U;
            std::uint32_t flags = 0U;
            if (structure == 0U || !read32(guest, structure, size) ||
                size < 8U || !read32(guest, structure + 4U, flags) ||
                flags == 0U) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            const auto width = static_cast<std::int32_t>(arg(cpu, Register64::rcx));
            const auto height = static_cast<std::int32_t>(arg(cpu, Register64::rdx));
            const auto initial = static_cast<std::int32_t>(arg(cpu, Register64::r9));
            std::uint64_t growValue = 0U;
            if (width <= 0 || height <= 0 || width > 256 || height > 256 ||
                initial < 0 || initial > 4096 ||
                !stackArg(cpu, guest, 0x28U, growValue) ||
                growValue > 4096U ||
                state->nextImageListId > kHwndIdMask) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            const auto id = state->nextImageListId++;
            try {
                state->imageLists.emplace(id, GuiWindowState::ImageList{
                    static_cast<std::uint32_t>(width),
                    static_cast<std::uint32_t>(height),
                    0U,
                    static_cast<std::uint32_t>(initial),
                    static_cast<std::uint32_t>(growValue == 0U ? 1U : growValue)});
            } catch (...) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, kImageListTag | id);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            if ((handle & 0xffff000000000000ULL) != kImageListTag ||
                state->imageLists.erase(handle & kHwndIdMask) == 0U) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, 1U);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            if ((handle & 0xffff000000000000ULL) != kImageListTag) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0xffffffffU);
                return true;
            }
            const auto found = state->imageLists.find(handle & kHwndIdMask);
            if (found == state->imageLists.end()) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, 0xffffffffU);
                return true;
            }
            ret(cpu, found->second.count);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto bitmap = arg(cpu, Register64::rdx);
            if ((handle & 0xffff000000000000ULL) != kImageListTag ||
                bitmap == 0U) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, -1LL);
                return true;
            }
            const auto found = state->imageLists.find(handle & kHwndIdMask);
            if (found == state->imageLists.end()) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, -1LL);
                return true;
            }
            if (found->second.count >= 4096U) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, -1LL);
                return true;
            }
            if (found->second.count >= found->second.capacity) {
                const auto nextCapacity = std::min<std::uint32_t>(
                    4096U, found->second.capacity + found->second.grow);
                if (nextCapacity <= found->second.capacity) {
                    environment.setLastError(kErrorNoAccess);
                    ret(cpu, -1LL);
                    return true;
                }
                found->second.capacity = nextCapacity;
            }
            const auto index = found->second.count++;
            ret(cpu, index);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64&) {
            const auto handle = arg(cpu, Register64::rcx);
            const auto requestedIndex = static_cast<std::int32_t>(
                arg(cpu, Register64::rdx));
            const auto icon = arg(cpu, Register64::r8);
            if ((handle & 0xffff000000000000ULL) != kImageListTag ||
                icon == 0U) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, -1LL);
                return true;
            }
            const auto found = state->imageLists.find(handle & kHwndIdMask);
            if (found == state->imageLists.end()) {
                environment.setLastError(kErrorInvalidHandle);
                ret(cpu, -1LL);
                return true;
            }
            std::uint32_t index = 0U;
            if (requestedIndex == -1) {
                if (found->second.count >= 4096U) {
                    environment.setLastError(kErrorNoAccess);
                    ret(cpu, -1LL);
                    return true;
                }
                if (found->second.count >= found->second.capacity) {
                    const auto nextCapacity = std::min<std::uint32_t>(
                        4096U, found->second.capacity + found->second.grow);
                    if (nextCapacity <= found->second.capacity) {
                        environment.setLastError(kErrorNoAccess);
                        ret(cpu, -1LL);
                        return true;
                    }
                    found->second.capacity = nextCapacity;
                }
                index = found->second.count++;
            } else if (requestedIndex < 0 ||
                       static_cast<std::uint32_t>(requestedIndex) >= found->second.count) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, -1LL);
                return true;
            } else {
                index = static_cast<std::uint32_t>(requestedIndex);
            }
            ret(cpu, index);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            // x64 TBBUTTON is 32 bytes. The guest-visible control is created
            // here; bitmap rendering remains the host bridge's responsibility.
            const auto parentHandle = arg(cpu, Register64::rcx);
            const auto style = static_cast<std::uint32_t>(arg(cpu, Register64::rdx));
            const auto controlId = static_cast<std::uint32_t>(arg(cpu, Register64::r8));
            std::uint64_t ignored = 0U, buttons = 0U, count = 0U;
            std::uint64_t buttonWidth = 0U, buttonHeight = 0U, structSize = 0U;
            Window* parent = nullptr;
            if (!windowFromHandle(*state, parentHandle, parent) ||
                !stackArg(cpu, guest, 0x28U, ignored) ||
                !stackArg(cpu, guest, 0x30U, ignored) ||
                !stackArg(cpu, guest, 0x38U, buttons) ||
                !stackArg(cpu, guest, 0x40U, count) ||
                !stackArg(cpu, guest, 0x48U, buttonWidth) ||
                !stackArg(cpu, guest, 0x50U, buttonHeight) ||
                !stackArg(cpu, guest, 0x58U, ignored) ||
                !stackArg(cpu, guest, 0x60U, ignored) ||
                !stackArg(cpu, guest, 0x68U, structSize) ||
                count > 256U || buttonWidth == 0U || buttonHeight == 0U ||
                buttonWidth > 512U || buttonHeight > 512U || structSize != 32U ||
                (count != 0U && (buttons == 0U || !guest.canRead(
                    buttons, static_cast<std::size_t>(count * 32U)))) ||
                state->nextId > kHwndIdMask) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            const auto id = state->nextId;
            const auto width = static_cast<std::int32_t>(std::min<std::uint64_t>(
                4096U, std::max<std::uint64_t>(120U, buttonWidth *
                    std::max<std::uint64_t>(1U, count))));
            const auto height = static_cast<std::int32_t>(
                std::min<std::uint64_t>(4096U, buttonHeight + 8U));
            platform::GuiCommand command{};
            command.type = platform::GuiCommandType::createWindow;
            command.windowId = id;
            command.parentWindowId = parent->id;
            command.style = style | kWsChild;
            command.width = width;
            command.height = height;
            command.text = "Toolbar";
            if (!state->bridge.publish(std::move(command))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            try {
                Window window{};
                window.id = id;
                window.parentWindowId = parent->id;
                window.controlId = controlId;
                window.style = style | kWsChild;
                window.width = width;
                window.height = height;
                window.toolbarControl = true;
                window.toolbarButtonCount = static_cast<std::uint32_t>(count);
                window.toolbarButtonStructSize = 32U;
                state->windows.emplace(id, std::move(window));
                ++state->nextId;
            } catch (...) {
                platform::GuiCommand rollback{};
                rollback.type = platform::GuiCommandType::destroyWindow;
                rollback.windowId = id;
                static_cast<void>(state->bridge.publish(std::move(rollback)));
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, kHwndTag | id);
            return true;
        },
        [state, &environment](CpuState64& cpu, Memory64& guest) {
            // CreateStatusWindowW(style, text, parent, controlId).
            const auto style = static_cast<std::uint32_t>(arg(cpu, Register64::rcx));
            const auto textAddress = arg(cpu, Register64::rdx);
            const auto parentHandle = arg(cpu, Register64::r8);
            const auto controlId = static_cast<std::uint32_t>(arg(cpu, Register64::r9));
            Window* parent = nullptr;
            std::string initialText;
            if (!windowFromHandle(*state, parentHandle, parent) ||
                (textAddress != 0U && !readWideString(guest, textAddress, initialText)) ||
                state->nextId > kHwndIdMask) {
                environment.setLastError(kErrorInvalidParameter);
                ret(cpu, 0U);
                return true;
            }
            const auto id = state->nextId;
            platform::GuiCommand command{};
            command.type = platform::GuiCommandType::createWindow;
            command.windowId = id;
            command.parentWindowId = parent->id;
            command.style = style | kWsChild;
            command.y = std::max(0, parent->height - 24);
            command.width = parent->width;
            command.height = 24;
            command.text = initialText;
            if (!state->bridge.publish(std::move(command))) {
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            try {
                Window window{};
                window.id = id;
                window.parentWindowId = parent->id;
                window.controlId = controlId;
                window.style = style | kWsChild;
                window.y = std::max(0, parent->height - 24);
                window.width = parent->width;
                window.height = 24;
                window.title = initialText;
                window.statusBarControl = true;
                state->windows.emplace(id, std::move(window));
                ++state->nextId;
            } catch (...) {
                platform::GuiCommand rollback{};
                rollback.type = platform::GuiCommandType::destroyWindow;
                rollback.windowId = id;
                static_cast<void>(state->bridge.publish(std::move(rollback)));
                environment.setLastError(kErrorNoAccess);
                ret(cpu, 0U);
                return true;
            }
            ret(cpu, kHwndTag | id);
            return true;
        },
        [](CpuState64&, Memory64&) {
            // InitCommonControls has no parameters or return value. The
            // built-in common-control classes are provided by this runtime.
            return true;
        }
    }};

    const bool hadUser32 = registry.hasModule("user32.dll");
    const bool hadGdi32 = registry.hasModule("gdi32.dll");
    const bool hadComctl32 = registry.hasModule("comctl32.dll");
    std::array<bool, kGuiWin32Api64Count> dispatcherAdded{};
    std::array<bool, kGuiWin32Api64Count> registryAdded{};
    bool initCommonControlsOrdinalAdded = false;
    const auto rollback = [&]() {
        if (initCommonControlsOrdinalAdded) {
            static_cast<void>(registry.unregisterOrdinal(
                "comctl32.dll", 17U,
                thunkBase + (kGuiWin32Api64Count - 1U) * kStride));
        }
        for (std::size_t index = 0U; index < names.size(); ++index) {
            const auto address = thunkBase + index * kStride;
            if (dispatcherAdded[index]) {
                static_cast<void>(dispatcher.unregisterHandler(address));
            }
            if (registryAdded[index]) {
                const auto moduleName = moduleForIndex(index);
                static_cast<void>(registry.unregisterFunction(
                    moduleName, names[index], address));
            }
        }
        if (!hadUser32) {
            static_cast<void>(registry.unregisterModuleIfEmpty("user32.dll"));
        }
        if (!hadGdi32) {
            static_cast<void>(registry.unregisterModuleIfEmpty("gdi32.dll"));
        }
        if (!hadComctl32) {
            static_cast<void>(registry.unregisterModuleIfEmpty("comctl32.dll"));
        }
        thunkMapping.active = false;
        static_cast<void>(memory.unmap(
            thunkBase, static_cast<std::size_t>(kBytes)));
    };
    try {
        for (std::size_t index = 0U; index < names.size(); ++index) {
            const auto address = thunkBase + index * kStride;
            dispatcherAdded[index] = index == 5U
                ? dispatcher.registerRetryHandler(address, getMessage)
                : dispatcher.registerHandler(address, handlers[index]);
            if (!dispatcherAdded[index]) throw 0;
            const auto moduleName = moduleForIndex(index);
            registryAdded[index] = registry.registerFunction(
                moduleName, names[index], address);
            if (!registryAdded[index]) throw 0;
            if (index == names.size() - 1U) {
                if (!registry.registerOrdinal("comctl32.dll", 17U, address)) throw 0;
                initCommonControlsOrdinalAdded = true;
            }
        }
    } catch (...) {
        rollback();
        result.error = "Could not register x64 GUI APIs; changes were rolled back";
        return result;
    }
    thunkMapping.active = false;
    result.success = true;
    result.apiCount = kGuiWin32Api64Count;
    return result;
}
} // namespace wincompat::runtime
