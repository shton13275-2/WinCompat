#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/Win32Api.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>

namespace wincompat::runtime {

class GuestThreadScheduler32;

inline constexpr std::size_t kSyncObjectWin32ApiCount = 22U;
inline constexpr std::uint32_t kEventErrorInvalidHandle = 6U;
inline constexpr std::uint32_t kEventErrorInvalidParameter = 87U;
inline constexpr std::uint32_t kEventErrorNotEnoughMemory = 8U;
inline constexpr std::uint32_t kEventErrorNotSupported = 50U;
inline constexpr std::uint32_t kEventErrorFileNotFound = 2U;
inline constexpr std::uint32_t kEventErrorInvalidName = 123U;
inline constexpr std::uint32_t kEventErrorAlreadyExists = 183U;
inline constexpr std::uint32_t kEventErrorNoAccess = 998U;
inline constexpr std::uint32_t kMutexErrorNotOwner = 288U;
inline constexpr std::uint32_t kMutexErrorTooManyPosts = 298U;
inline constexpr std::uint32_t kSemaphoreErrorTooManyPosts = 298U;
inline constexpr std::uint32_t kCriticalSectionErrorBusy = 170U;

// Bounded in-process synchronization objects. Named handles share object state
// while at least one handle remains open. Security descriptors are not modeled.
class GuestSyncObjectManager {
public:
    [[nodiscard]] bool createEvent(
        bool manualReset,
        bool initialState,
        std::uint32_t& eventHandle,
        std::uint32_t& error,
        const std::string& name = {},
        bool* alreadyExists = nullptr) noexcept;

    [[nodiscard]] bool openEvent(
        const std::string& name,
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

    [[nodiscard]] bool createMutex(
        bool initialOwner,
        std::uint32_t ownerThreadId,
        std::uint32_t& mutexHandle,
        std::uint32_t& error,
        const std::string& name = {},
        bool* alreadyExists = nullptr) noexcept;

    [[nodiscard]] bool openMutex(
        const std::string& name,
        std::uint32_t& mutexHandle,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool isMutexHandle(
        std::uint32_t mutexHandle) const noexcept;

    [[nodiscard]] bool isMutexAvailable(
        std::uint32_t mutexHandle,
        std::uint32_t threadId) const noexcept;

    [[nodiscard]] bool acquireMutex(
        std::uint32_t mutexHandle,
        std::uint32_t threadId,
        bool& acquired,
        bool& abandoned,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool releaseMutex(
        std::uint32_t mutexHandle,
        std::uint32_t threadId,
        std::uint32_t& error) noexcept;

    void abandonMutexesOwnedBy(std::uint32_t threadId) noexcept;

    [[nodiscard]] std::size_t mutexCount() const noexcept;

    [[nodiscard]] bool createSemaphore(
        std::uint32_t initialCount,
        std::uint32_t maximumCount,
        std::uint32_t& semaphoreHandle,
        std::uint32_t& error,
        const std::string& name = {},
        bool* alreadyExists = nullptr) noexcept;

    [[nodiscard]] bool openSemaphore(
        const std::string& name,
        std::uint32_t& semaphoreHandle,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool isSemaphoreHandle(
        std::uint32_t semaphoreHandle) const noexcept;

    [[nodiscard]] bool isSemaphoreAvailable(
        std::uint32_t semaphoreHandle) const noexcept;

    [[nodiscard]] bool acquireSemaphore(
        std::uint32_t semaphoreHandle,
        bool& acquired,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool releaseSemaphore(
        std::uint32_t semaphoreHandle,
        std::uint32_t releaseCount,
        std::uint32_t& previousCount,
        std::uint32_t& error) noexcept;

    [[nodiscard]] std::size_t semaphoreCount() const noexcept;

    // Models the 24-byte x86 CRITICAL_SECTION layout in guest memory.
    [[nodiscard]] bool initializeCriticalSection(
        cpu::Memory32& memory,
        std::uint32_t guestAddress,
        std::uint32_t spinCount,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool isCriticalSectionAvailable(
        std::uint32_t guestAddress,
        std::uint32_t threadId) const noexcept;

    [[nodiscard]] bool tryEnterCriticalSection(
        cpu::Memory32& memory,
        std::uint32_t guestAddress,
        std::uint32_t threadId,
        bool& acquired,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool leaveCriticalSection(
        cpu::Memory32& memory,
        std::uint32_t guestAddress,
        std::uint32_t threadId,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool deleteCriticalSection(
        cpu::Memory32& memory,
        std::uint32_t guestAddress,
        std::uint32_t& error) noexcept;

    [[nodiscard]] std::size_t criticalSectionCount() const noexcept;
    [[nodiscard]] bool closeHandle(
        std::uint32_t handle,
        std::uint32_t& error) noexcept;

private:
    struct Event {
        bool manualReset{false};
        bool signaled{false};
    };

    struct Mutex {
        std::uint32_t ownerThreadId{0U};
        std::uint32_t recursionCount{0U};
        bool abandoned{false};
    };

    struct Semaphore {
        std::uint32_t currentCount{0U};
        std::uint32_t maximumCount{0U};
    };

    struct CriticalSection {
        std::uint32_t ownerThreadId{0U};
        std::uint32_t recursionCount{0U};
        std::uint32_t spinCount{0U};
    };

    [[nodiscard]] std::uint32_t allocateHandle() noexcept;

    static constexpr std::uint32_t kFirstEventHandle = 0xF0000000U;
    static constexpr std::size_t kMaximumSyncObjects = 256U;

    std::uint32_t nextHandle_{kFirstEventHandle};
    std::unordered_map<std::uint32_t, std::shared_ptr<Event>> events_;
    std::unordered_map<std::uint32_t, std::shared_ptr<Mutex>> mutexes_;
    std::unordered_map<std::uint32_t, std::shared_ptr<Semaphore>> semaphores_;
    std::unordered_map<std::string, std::weak_ptr<Event>> eventNames_;
    std::unordered_map<std::string, std::weak_ptr<Mutex>> mutexNames_;
    std::unordered_map<std::string, std::weak_ptr<Semaphore>> semaphoreNames_;
    std::unordered_map<std::uint32_t, CriticalSection> criticalSections_;
};

[[nodiscard]] Win32ApiInstallResult registerSyncObjectWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    Win32ApiEnvironment& environment,
    GuestSyncObjectManager& syncObjects,
    std::uint32_t thunkBase,
    GuestThreadScheduler32* threadScheduler = nullptr);

} // namespace wincompat::runtime
