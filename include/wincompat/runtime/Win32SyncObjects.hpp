#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/Win32Api.hpp"

#include <cstddef>
#include <cstdint>
#include <unordered_map>

namespace wincompat::runtime {

inline constexpr std::size_t kSyncObjectWin32ApiCount = 3U;
inline constexpr std::uint32_t kEventErrorInvalidHandle = 6U;
inline constexpr std::uint32_t kEventErrorInvalidParameter = 87U;
inline constexpr std::uint32_t kEventErrorNotEnoughMemory = 8U;
inline constexpr std::uint32_t kEventErrorNotSupported = 50U;

// Bounded in-process event objects. Names and security descriptors are not
// modeled; handles occupy a range distinct from file handles and thread IDs.
class GuestSyncObjectManager {
public:
    [[nodiscard]] bool createEvent(
        bool manualReset,
        bool initialState,
        std::uint32_t& eventHandle,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool setEvent(
        std::uint32_t eventHandle,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool resetEvent(
        std::uint32_t eventHandle,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool closeEvent(
        std::uint32_t eventHandle,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool isEventHandle(
        std::uint32_t eventHandle) const noexcept;

    [[nodiscard]] bool isSignaled(
        std::uint32_t eventHandle) const noexcept;

    // A successful wait consumes an auto-reset event's signal. Manual-reset
    // events remain signaled until ResetEvent is called.
    [[nodiscard]] bool waitEvent(
        std::uint32_t eventHandle,
        bool& signaled,
        std::uint32_t& error) noexcept;

    [[nodiscard]] std::size_t eventCount() const noexcept;

private:
    struct Event {
        bool manualReset{false};
        bool signaled{false};
    };

    [[nodiscard]] std::uint32_t allocateHandle() noexcept;

    static constexpr std::uint32_t kFirstEventHandle = 0xF0000000U;
    static constexpr std::size_t kMaximumEvents = 256U;

    std::uint32_t nextHandle_{kFirstEventHandle};
    std::unordered_map<std::uint32_t, Event> events_;
};

[[nodiscard]] Win32ApiInstallResult registerSyncObjectWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    Win32ApiEnvironment& environment,
    GuestSyncObjectManager& syncObjects,
    std::uint32_t thunkBase);

} // namespace wincompat::runtime
