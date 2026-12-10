#include "wincompat/runtime/Win32SyncObjects.hpp"
#include "wincompat/runtime/GuestThreadScheduler.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace wincompat::runtime {
namespace {

using cpu::CpuState32;
using cpu::Memory32;
using cpu::MemoryPermissions;
using cpu::Register32;
using cpu::Stack32;

constexpr std::uint32_t kThunkStride = 16U;
constexpr std::uint32_t kThunkBytes =
    static_cast<std::uint32_t>(kSyncObjectWin32ApiCount) * kThunkStride;

void setEax(CpuState32& state, std::uint32_t value) noexcept {
    state.registers[static_cast<std::size_t>(Register32::eax)] = value;
}

bool readArgument(const Memory32& memory,
                  const Stack32& stack,
                  std::size_t index,
                  std::uint32_t& value) noexcept {
    const auto address = static_cast<std::uint64_t>(stack.stackPointer()) +
        4ULL + (static_cast<std::uint64_t>(index) * 4ULL);
    return address <= std::numeric_limits<std::uint32_t>::max() &&
        memory.read32(static_cast<std::uint32_t>(address), value);
}

constexpr std::size_t kMaximumObjectNameCharacters = 260U;

bool readObjectName(const Memory32& memory,
                    std::uint32_t address,
                    bool wide,
                    std::string& name,
                    std::uint32_t& error) noexcept {
    name.clear();
    error = 0U;
    if (address == 0U) {
        return true;
    }

    const auto appendCodePoint = [&name](std::uint32_t codePoint) {
        if (codePoint <= 0x7FU) {
            name.push_back(static_cast<char>(codePoint));
        } else if (codePoint <= 0x7FFU) {
            name.push_back(static_cast<char>(0xC0U | (codePoint >> 6U)));
            name.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
        } else if (codePoint <= 0xFFFFU) {
            name.push_back(static_cast<char>(0xE0U | (codePoint >> 12U)));
            name.push_back(static_cast<char>(
                0x80U | ((codePoint >> 6U) & 0x3FU)));
            name.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
        } else {
            name.push_back(static_cast<char>(0xF0U | (codePoint >> 18U)));
            name.push_back(static_cast<char>(
                0x80U | ((codePoint >> 12U) & 0x3FU)));
            name.push_back(static_cast<char>(
                0x80U | ((codePoint >> 6U) & 0x3FU)));
            name.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
        }
    };

    try {
        name.reserve(kMaximumObjectNameCharacters);
        for (std::size_t index = 0U;
             index < kMaximumObjectNameCharacters; ++index) {
            const auto unitAddress = static_cast<std::uint64_t>(address) +
                static_cast<std::uint64_t>(index) * (wide ? 2ULL : 1ULL);
            if (unitAddress + (wide ? 1ULL : 0ULL) >
                std::numeric_limits<std::uint32_t>::max()) {
                error = kEventErrorNoAccess;
                return false;
            }
            std::uint8_t low = 0U;
            if (!memory.read8(static_cast<std::uint32_t>(unitAddress), low)) {
                error = kEventErrorNoAccess;
                return false;
            }
            std::uint32_t codePoint = low;
            if (wide) {
                std::uint8_t high = 0U;
                if (!memory.read8(
                        static_cast<std::uint32_t>(unitAddress + 1ULL), high)) {
                    error = kEventErrorNoAccess;
                    return false;
                }
                const auto unit = static_cast<std::uint16_t>(
                    static_cast<std::uint16_t>(low) |
                    (static_cast<std::uint16_t>(high) << 8U));
                if (unit == 0U) {
                    return true;
                }
                if (unit >= 0xD800U && unit <= 0xDBFFU) {
                    if (index + 1U >= kMaximumObjectNameCharacters) {
                        error = kEventErrorInvalidName;
                        return false;
                    }
                    const auto nextAddress = unitAddress + 2ULL;
                    std::uint8_t nextLow = 0U;
                    std::uint8_t nextHigh = 0U;
                    if (nextAddress + 1ULL >
                            std::numeric_limits<std::uint32_t>::max() ||
                        !memory.read8(
                            static_cast<std::uint32_t>(nextAddress), nextLow) ||
                        !memory.read8(
                            static_cast<std::uint32_t>(nextAddress + 1ULL),
                            nextHigh)) {
                        error = kEventErrorNoAccess;
                        return false;
                    }
                    const auto nextUnit = static_cast<std::uint16_t>(
                        static_cast<std::uint16_t>(nextLow) |
                        (static_cast<std::uint16_t>(nextHigh) << 8U));
                    if (nextUnit < 0xDC00U || nextUnit > 0xDFFFU) {
                        error = kEventErrorInvalidName;
                        return false;
                    }
                    codePoint = 0x10000U +
                        ((static_cast<std::uint32_t>(unit) - 0xD800U) << 10U) +
                        (static_cast<std::uint32_t>(nextUnit) - 0xDC00U);
                    ++index;
                } else if (unit >= 0xDC00U && unit <= 0xDFFFU) {
                    error = kEventErrorInvalidName;
                    return false;
                } else {
                    codePoint = unit;
                }
            } else if (low == 0U) {
                return true;
            }
            appendCodePoint(codePoint);
        }
    } catch (...) {
        error = kEventErrorNotEnoughMemory;
        name.clear();
        return false;
    }

    error = kEventErrorInvalidName;
    name.clear();
    return false;
}

template <typename T>
void pruneExpiredNames(
    std::unordered_map<std::string, std::weak_ptr<T>>& names) noexcept {
    for (auto current = names.begin(); current != names.end();) {
        if (current->second.expired()) {
            current = names.erase(current);
        } else {
            ++current;
        }
    }
}

struct Definition {
    const char* name;
    std::uint32_t cleanup;
    GuestApiHandler handler;
};

} // namespace

std::uint32_t GuestSyncObjectManager::allocateHandle() noexcept {
    constexpr std::uint32_t kHandleCount =
        static_cast<std::uint32_t>(kMaximumSyncObjects * 4U);
    for (std::uint32_t attempt = 0U; attempt < kHandleCount; ++attempt) {
        const auto candidate = nextHandle_;
        ++nextHandle_;
        if (nextHandle_ < kFirstEventHandle ||
            nextHandle_ == 0xFFFFFFFFU) {
            nextHandle_ = kFirstEventHandle;
        }
        if (candidate != 0U && candidate != 0xFFFFFFFFU &&
            events_.find(candidate) == events_.end() &&
            mutexes_.find(candidate) == mutexes_.end() &&
            semaphores_.find(candidate) == semaphores_.end()) {
            return candidate;
        }
    }
    return 0U;
}

bool GuestSyncObjectManager::createEvent(
    bool manualReset,
    bool initialState,
    std::uint32_t& eventHandle,
    std::uint32_t& error,
    const std::string& name,
    bool* alreadyExists) noexcept {
    eventHandle = 0U;
    error = 0U;
    if (alreadyExists != nullptr) {
        *alreadyExists = false;
    }
    if (!name.empty()) {
        const auto mutexName = mutexNames_.find(name);
        if (mutexName != mutexNames_.end()) {
            if (!mutexName->second.expired()) {
                error = kEventErrorInvalidHandle;
                return false;
            }
            mutexNames_.erase(mutexName);
        }
        const auto semaphoreName = semaphoreNames_.find(name);
        if (semaphoreName != semaphoreNames_.end()) {
            if (!semaphoreName->second.expired()) {
                error = kEventErrorInvalidHandle;
                return false;
            }
            semaphoreNames_.erase(semaphoreName);
        }
        const auto named = eventNames_.find(name);
        if (named != eventNames_.end()) {
            auto existing = named->second.lock();
            if (existing) {
                if (events_.size() + mutexes_.size() + semaphores_.size() +
                        criticalSections_.size() >= kMaximumSyncObjects) {
                    error = kEventErrorNotEnoughMemory;
                    return false;
                }
                const auto candidate = allocateHandle();
                if (candidate == 0U) {
                    error = kEventErrorNotEnoughMemory;
                    return false;
                }
                try {
                    if (!events_.emplace(candidate, std::move(existing)).second) {
                        error = kEventErrorNotEnoughMemory;
                        return false;
                    }
                } catch (...) {
                    error = kEventErrorNotEnoughMemory;
                    return false;
                }
                eventHandle = candidate;
                if (alreadyExists != nullptr) {
                    *alreadyExists = true;
                }
                return true;
            }
            eventNames_.erase(named);
        }
    }
    if (events_.size() + mutexes_.size() + semaphores_.size() +
            criticalSections_.size() >= kMaximumSyncObjects) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    const auto candidate = allocateHandle();
    if (candidate == 0U) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    try {
        auto object = std::make_shared<Event>(Event{manualReset, initialState});
        if (!events_.emplace(candidate, object).second) {
            error = kEventErrorNotEnoughMemory;
            return false;
        }
        if (!name.empty()) {
            try {
                eventNames_.insert_or_assign(name, object);
            } catch (...) {
                events_.erase(candidate);
                throw;
            }
        }
    } catch (...) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    eventHandle = candidate;
    return true;
}

bool GuestSyncObjectManager::openEvent(
    const std::string& name,
    std::uint32_t& eventHandle,
    std::uint32_t& error) noexcept {
    eventHandle = 0U;
    error = 0U;
    if (name.empty()) {
        error = kEventErrorInvalidParameter;
        return false;
    }
    const auto found = eventNames_.find(name);
    if (found == eventNames_.end()) {
        const auto mutexName = mutexNames_.find(name);
        const auto semaphoreName = semaphoreNames_.find(name);
        error = (mutexName != mutexNames_.end() && !mutexName->second.expired()) ||
                (semaphoreName != semaphoreNames_.end() &&
                 !semaphoreName->second.expired())
            ? kEventErrorInvalidHandle
            : kEventErrorFileNotFound;
        return false;
    }
    auto object = found->second.lock();
    if (!object) {
        eventNames_.erase(found);
        error = kEventErrorFileNotFound;
        return false;
    }
    if (events_.size() + mutexes_.size() + semaphores_.size() +
            criticalSections_.size() >= kMaximumSyncObjects) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    const auto candidate = allocateHandle();
    if (candidate == 0U) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    try {
        if (!events_.emplace(candidate, std::move(object)).second) {
            error = kEventErrorNotEnoughMemory;
            return false;
        }
    } catch (...) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    eventHandle = candidate;
    return true;
}

bool GuestSyncObjectManager::setEvent(
    std::uint32_t eventHandle,
    std::uint32_t& error) noexcept {
    error = 0U;
    const auto found = events_.find(eventHandle);
    if (found == events_.end()) {
        error = kEventErrorInvalidHandle;
        return false;
    }
    found->second->signaled = true;
    return true;
}

bool GuestSyncObjectManager::resetEvent(
    std::uint32_t eventHandle,
    std::uint32_t& error) noexcept {
    error = 0U;
    const auto found = events_.find(eventHandle);
    if (found == events_.end()) {
        error = kEventErrorInvalidHandle;
        return false;
    }
    found->second->signaled = false;
    return true;
}

bool GuestSyncObjectManager::closeEvent(
    std::uint32_t eventHandle,
    std::uint32_t& error) noexcept {
    error = 0U;
    const auto found = events_.find(eventHandle);
    if (found == events_.end()) {
        error = kEventErrorInvalidHandle;
        return false;
    }
    events_.erase(found);
    pruneExpiredNames(eventNames_);
    pruneExpiredNames(mutexNames_);
    pruneExpiredNames(semaphoreNames_);
    return true;
}

bool GuestSyncObjectManager::isEventHandle(
    std::uint32_t eventHandle) const noexcept {
    return events_.find(eventHandle) != events_.end();
}

bool GuestSyncObjectManager::isSignaled(
    std::uint32_t eventHandle) const noexcept {
    const auto found = events_.find(eventHandle);
    return found != events_.end() && found->second->signaled;
}

bool GuestSyncObjectManager::waitEvent(
    std::uint32_t eventHandle,
    bool& signaled,
    std::uint32_t& error) noexcept {
    signaled = false;
    error = 0U;
    const auto found = events_.find(eventHandle);
    if (found == events_.end()) {
        error = kEventErrorInvalidHandle;
        return false;
    }

    signaled = found->second->signaled;
    if (signaled && !found->second->manualReset) {
        found->second->signaled = false;
    }
    return true;
}

std::size_t GuestSyncObjectManager::eventCount() const noexcept {
    return events_.size();
}

bool GuestSyncObjectManager::createMutex(
    bool initialOwner,
    std::uint32_t ownerThreadId,
    std::uint32_t& mutexHandle,
    std::uint32_t& error,
    const std::string& name,
    bool* alreadyExists) noexcept {
    mutexHandle = 0U;
    error = 0U;
    if (alreadyExists != nullptr) {
        *alreadyExists = false;
    }
    if (initialOwner && ownerThreadId == 0U) {
        error = kEventErrorInvalidParameter;
        return false;
    }
    if (!name.empty()) {
        const auto eventName = eventNames_.find(name);
        if (eventName != eventNames_.end()) {
            if (!eventName->second.expired()) {
                error = kEventErrorInvalidHandle;
                return false;
            }
            eventNames_.erase(eventName);
        }
        const auto semaphoreName = semaphoreNames_.find(name);
        if (semaphoreName != semaphoreNames_.end()) {
            if (!semaphoreName->second.expired()) {
                error = kEventErrorInvalidHandle;
                return false;
            }
            semaphoreNames_.erase(semaphoreName);
        }
        const auto named = mutexNames_.find(name);
        if (named != mutexNames_.end()) {
            auto existing = named->second.lock();
            if (existing) {
                if (events_.size() + mutexes_.size() + semaphores_.size() +
                        criticalSections_.size() >= kMaximumSyncObjects) {
                    error = kEventErrorNotEnoughMemory;
                    return false;
                }
                const auto candidate = allocateHandle();
                if (candidate == 0U) {
                    error = kEventErrorNotEnoughMemory;
                    return false;
                }
                try {
                    if (!mutexes_.emplace(candidate, std::move(existing)).second) {
                        error = kEventErrorNotEnoughMemory;
                        return false;
                    }
                } catch (...) {
                    error = kEventErrorNotEnoughMemory;
                    return false;
                }
                mutexHandle = candidate;
                if (alreadyExists != nullptr) {
                    *alreadyExists = true;
                }
                return true;
            }
            mutexNames_.erase(named);
        }
    }
    if (events_.size() + mutexes_.size() + semaphores_.size() +
            criticalSections_.size() >= kMaximumSyncObjects) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    const auto candidate = allocateHandle();
    if (candidate == 0U) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    try {
        auto object = std::make_shared<Mutex>(Mutex{
            initialOwner ? ownerThreadId : 0U,
            initialOwner ? 1U : 0U,
            false});
        if (!mutexes_.emplace(candidate, object).second) {
            error = kEventErrorNotEnoughMemory;
            return false;
        }
        if (!name.empty()) {
            try {
                mutexNames_.insert_or_assign(name, object);
            } catch (...) {
                mutexes_.erase(candidate);
                throw;
            }
        }
    } catch (...) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    mutexHandle = candidate;
    return true;
}

bool GuestSyncObjectManager::openMutex(
    const std::string& name,
    std::uint32_t& mutexHandle,
    std::uint32_t& error) noexcept {
    mutexHandle = 0U;
    error = 0U;
    if (name.empty()) {
        error = kEventErrorInvalidParameter;
        return false;
    }
    const auto found = mutexNames_.find(name);
    if (found == mutexNames_.end()) {
        const auto eventName = eventNames_.find(name);
        const auto semaphoreName = semaphoreNames_.find(name);
        error = (eventName != eventNames_.end() && !eventName->second.expired()) ||
                (semaphoreName != semaphoreNames_.end() &&
                 !semaphoreName->second.expired())
            ? kEventErrorInvalidHandle
            : kEventErrorFileNotFound;
        return false;
    }
    auto object = found->second.lock();
    if (!object) {
        mutexNames_.erase(found);
        error = kEventErrorFileNotFound;
        return false;
    }
    if (events_.size() + mutexes_.size() + semaphores_.size() +
            criticalSections_.size() >= kMaximumSyncObjects) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    const auto candidate = allocateHandle();
    if (candidate == 0U) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    try {
        if (!mutexes_.emplace(candidate, std::move(object)).second) {
            error = kEventErrorNotEnoughMemory;
            return false;
        }
    } catch (...) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    mutexHandle = candidate;
    return true;
}

bool GuestSyncObjectManager::isMutexHandle(
    std::uint32_t mutexHandle) const noexcept {
    return mutexes_.find(mutexHandle) != mutexes_.end();
}

bool GuestSyncObjectManager::isMutexAvailable(
    std::uint32_t mutexHandle,
    std::uint32_t threadId) const noexcept {
    const auto found = mutexes_.find(mutexHandle);
    return found != mutexes_.end() &&
        (found->second->ownerThreadId == 0U ||
         found->second->ownerThreadId == threadId);
}

bool GuestSyncObjectManager::acquireMutex(
    std::uint32_t mutexHandle,
    std::uint32_t threadId,
    bool& acquired,
    bool& abandoned,
    std::uint32_t& error) noexcept {
    acquired = false;
    abandoned = false;
    error = 0U;
    if (threadId == 0U) {
        error = kEventErrorInvalidParameter;
        return false;
    }

    const auto found = mutexes_.find(mutexHandle);
    if (found == mutexes_.end()) {
        error = kEventErrorInvalidHandle;
        return false;
    }

    auto& mutex = *found->second;
    if (mutex.ownerThreadId == 0U) {
        mutex.ownerThreadId = threadId;
        mutex.recursionCount = 1U;
        acquired = true;
        abandoned = mutex.abandoned;
        mutex.abandoned = false;
        return true;
    }
    if (mutex.ownerThreadId != threadId) {
        return true;
    }
    if (mutex.recursionCount == std::numeric_limits<std::uint32_t>::max()) {
        error = kMutexErrorTooManyPosts;
        return false;
    }
    ++mutex.recursionCount;
    acquired = true;
    return true;
}

bool GuestSyncObjectManager::releaseMutex(
    std::uint32_t mutexHandle,
    std::uint32_t threadId,
    std::uint32_t& error) noexcept {
    error = 0U;
    const auto found = mutexes_.find(mutexHandle);
    if (found == mutexes_.end()) {
        error = kEventErrorInvalidHandle;
        return false;
    }
    auto& mutex = *found->second;
    if (threadId == 0U || mutex.ownerThreadId != threadId ||
        mutex.recursionCount == 0U) {
        error = kMutexErrorNotOwner;
        return false;
    }
    --mutex.recursionCount;
    if (mutex.recursionCount == 0U) {
        mutex.ownerThreadId = 0U;
    }
    return true;
}

void GuestSyncObjectManager::abandonMutexesOwnedBy(
    std::uint32_t threadId) noexcept {
    if (threadId == 0U) {
        return;
    }
    for (auto& [handle, mutex] : mutexes_) {
        static_cast<void>(handle);
        if (mutex->ownerThreadId == threadId) {
            mutex->ownerThreadId = 0U;
            mutex->recursionCount = 0U;
            mutex->abandoned = true;
        }
    }
}

std::size_t GuestSyncObjectManager::mutexCount() const noexcept {
    return mutexes_.size();
}

bool GuestSyncObjectManager::createSemaphore(
    std::uint32_t initialCount,
    std::uint32_t maximumCount,
    std::uint32_t& semaphoreHandle,
    std::uint32_t& error,
    const std::string& name,
    bool* alreadyExists) noexcept {
    semaphoreHandle = 0U;
    error = 0U;
    if (alreadyExists != nullptr) {
        *alreadyExists = false;
    }
    constexpr std::uint32_t kMaximumSignedCount = 0x7FFFFFFFU;
    if (maximumCount == 0U || maximumCount > kMaximumSignedCount ||
        initialCount > maximumCount) {
        error = kEventErrorInvalidParameter;
        return false;
    }
    if (!name.empty()) {
        const auto eventName = eventNames_.find(name);
        if (eventName != eventNames_.end()) {
            if (!eventName->second.expired()) {
                error = kEventErrorInvalidHandle;
                return false;
            }
            eventNames_.erase(eventName);
        }
        const auto mutexName = mutexNames_.find(name);
        if (mutexName != mutexNames_.end()) {
            if (!mutexName->second.expired()) {
                error = kEventErrorInvalidHandle;
                return false;
            }
            mutexNames_.erase(mutexName);
        }
        const auto named = semaphoreNames_.find(name);
        if (named != semaphoreNames_.end()) {
            auto existing = named->second.lock();
            if (existing) {
                if (events_.size() + mutexes_.size() + semaphores_.size() +
                        criticalSections_.size() >= kMaximumSyncObjects) {
                    error = kEventErrorNotEnoughMemory;
                    return false;
                }
                const auto candidate = allocateHandle();
                if (candidate == 0U) {
                    error = kEventErrorNotEnoughMemory;
                    return false;
                }
                try {
                    if (!semaphores_.emplace(candidate, std::move(existing)).second) {
                        error = kEventErrorNotEnoughMemory;
                        return false;
                    }
                } catch (...) {
                    error = kEventErrorNotEnoughMemory;
                    return false;
                }
                semaphoreHandle = candidate;
                if (alreadyExists != nullptr) {
                    *alreadyExists = true;
                }
                return true;
            }
            semaphoreNames_.erase(named);
        }
    }
    if (events_.size() + mutexes_.size() + semaphores_.size() +
            criticalSections_.size() >= kMaximumSyncObjects) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    const auto candidate = allocateHandle();
    if (candidate == 0U) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    try {
        auto object = std::make_shared<Semaphore>(
            Semaphore{initialCount, maximumCount});
        if (!semaphores_.emplace(candidate, object).second) {
            error = kEventErrorNotEnoughMemory;
            return false;
        }
        if (!name.empty()) {
            try {
                semaphoreNames_.insert_or_assign(name, object);
            } catch (...) {
                semaphores_.erase(candidate);
                throw;
            }
        }
    } catch (...) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    semaphoreHandle = candidate;
    return true;
}

bool GuestSyncObjectManager::openSemaphore(
    const std::string& name,
    std::uint32_t& semaphoreHandle,
    std::uint32_t& error) noexcept {
    semaphoreHandle = 0U;
    error = 0U;
    if (name.empty()) {
        error = kEventErrorInvalidParameter;
        return false;
    }
    const auto found = semaphoreNames_.find(name);
    if (found == semaphoreNames_.end()) {
        const auto eventName = eventNames_.find(name);
        const auto mutexName = mutexNames_.find(name);
        error = (eventName != eventNames_.end() && !eventName->second.expired()) ||
                (mutexName != mutexNames_.end() && !mutexName->second.expired())
            ? kEventErrorInvalidHandle
            : kEventErrorFileNotFound;
        return false;
    }
    auto object = found->second.lock();
    if (!object) {
        semaphoreNames_.erase(found);
        error = kEventErrorFileNotFound;
        return false;
    }
    if (events_.size() + mutexes_.size() + semaphores_.size() +
            criticalSections_.size() >= kMaximumSyncObjects) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    const auto candidate = allocateHandle();
    if (candidate == 0U) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    try {
        if (!semaphores_.emplace(candidate, std::move(object)).second) {
            error = kEventErrorNotEnoughMemory;
            return false;
        }
    } catch (...) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    semaphoreHandle = candidate;
    return true;
}

bool GuestSyncObjectManager::isSemaphoreHandle(
    std::uint32_t semaphoreHandle) const noexcept {
    return semaphores_.find(semaphoreHandle) != semaphores_.end();
}

bool GuestSyncObjectManager::isSemaphoreAvailable(
    std::uint32_t semaphoreHandle) const noexcept {
    const auto found = semaphores_.find(semaphoreHandle);
    return found != semaphores_.end() && found->second->currentCount > 0U;
}

bool GuestSyncObjectManager::acquireSemaphore(
    std::uint32_t semaphoreHandle,
    bool& acquired,
    std::uint32_t& error) noexcept {
    acquired = false;
    error = 0U;
    const auto found = semaphores_.find(semaphoreHandle);
    if (found == semaphores_.end()) {
        error = kEventErrorInvalidHandle;
        return false;
    }
    if (found->second->currentCount == 0U) {
        return true;
    }
    --found->second->currentCount;
    acquired = true;
    return true;
}

bool GuestSyncObjectManager::releaseSemaphore(
    std::uint32_t semaphoreHandle,
    std::uint32_t releaseCount,
    std::uint32_t& previousCount,
    std::uint32_t& error) noexcept {
    previousCount = 0U;
    error = 0U;
    const auto found = semaphores_.find(semaphoreHandle);
    if (found == semaphores_.end()) {
        error = kEventErrorInvalidHandle;
        return false;
    }
    if (releaseCount == 0U || releaseCount > 0x7FFFFFFFU) {
        error = kEventErrorInvalidParameter;
        return false;
    }
    if (releaseCount > found->second->maximumCount -
            found->second->currentCount) {
        error = kSemaphoreErrorTooManyPosts;
        return false;
    }
    previousCount = found->second->currentCount;
    found->second->currentCount += releaseCount;
    return true;
}

std::size_t GuestSyncObjectManager::semaphoreCount() const noexcept {
    return semaphores_.size();
}

bool GuestSyncObjectManager::initializeCriticalSection(
    cpu::Memory32& memory,
    std::uint32_t guestAddress,
    std::uint32_t spinCount,
    std::uint32_t& error) noexcept {
    error = 0U;
    constexpr std::uint32_t kCriticalSectionSize = 24U;
    constexpr std::uint32_t kNoOwnerLockCount = 0xFFFFFFFFU;
    if (guestAddress == 0U ||
        !memory.canWrite(guestAddress, kCriticalSectionSize)) {
        error = 998U;
        return false;
    }
    if (events_.size() + mutexes_.size() + semaphores_.size() +
            criticalSections_.size() >= kMaximumSyncObjects) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }
    if (criticalSections_.find(guestAddress) != criticalSections_.end()) {
        error = kEventErrorInvalidParameter;
        return false;
    }

    try {
        const auto inserted = criticalSections_.emplace(
            guestAddress, CriticalSection{0U, 0U, spinCount});
        if (!inserted.second) {
            error = kEventErrorInvalidParameter;
            return false;
        }
    } catch (...) {
        error = kEventErrorNotEnoughMemory;
        return false;
    }

    // x86 CRITICAL_SECTION fields: DebugInfo, LockCount, RecursionCount,
    // OwningThread, LockSemaphore and SpinCount.
    const bool written =
        memory.write32(guestAddress, 0U) &&
        memory.write32(guestAddress + 4U, kNoOwnerLockCount) &&
        memory.write32(guestAddress + 8U, 0U) &&
        memory.write32(guestAddress + 12U, 0U) &&
        memory.write32(guestAddress + 16U, 0U) &&
        memory.write32(guestAddress + 20U, spinCount);
    if (!written) {
        criticalSections_.erase(guestAddress);
        error = 998U;
        return false;
    }
    return true;
}

bool GuestSyncObjectManager::isCriticalSectionAvailable(
    std::uint32_t guestAddress,
    std::uint32_t threadId) const noexcept {
    const auto found = criticalSections_.find(guestAddress);
    return found != criticalSections_.end() &&
        (found->second->ownerThreadId == 0U ||
         found->second->ownerThreadId == threadId);
}

bool GuestSyncObjectManager::tryEnterCriticalSection(
    cpu::Memory32& memory,
    std::uint32_t guestAddress,
    std::uint32_t threadId,
    bool& acquired,
    std::uint32_t& error) noexcept {
    acquired = false;
    error = 0U;
    if (threadId == 0U) {
        error = kEventErrorInvalidParameter;
        return false;
    }
    const auto found = criticalSections_.find(guestAddress);
    if (found == criticalSections_.end()) {
        error = kEventErrorInvalidParameter;
        return false;
    }
    if (!memory.canWrite(guestAddress, 24U)) {
        error = 998U;
        return false;
    }

    auto& section = found->second;
    if (section.ownerThreadId != 0U &&
        section.ownerThreadId != threadId) {
        return true;
    }
    if (section.recursionCount == std::numeric_limits<std::uint32_t>::max()) {
        error = kMutexErrorTooManyPosts;
        return false;
    }
    if (section.ownerThreadId == 0U) {
        section.ownerThreadId = threadId;
    }
    ++section.recursionCount;

    const auto lockCount = section.recursionCount - 1U;
    if (!memory.write32(guestAddress + 4U, lockCount) ||
        !memory.write32(guestAddress + 8U, section.recursionCount) ||
        !memory.write32(guestAddress + 12U, section.ownerThreadId)) {
        --section.recursionCount;
        if (section.recursionCount == 0U) {
            section.ownerThreadId = 0U;
        }
        error = 998U;
        return false;
    }
    acquired = true;
    return true;
}

bool GuestSyncObjectManager::leaveCriticalSection(
    cpu::Memory32& memory,
    std::uint32_t guestAddress,
    std::uint32_t threadId,
    std::uint32_t& error) noexcept {
    error = 0U;
    const auto found = criticalSections_.find(guestAddress);
    if (found == criticalSections_.end()) {
        error = kEventErrorInvalidParameter;
        return false;
    }
    if (!memory.canWrite(guestAddress, 24U)) {
        error = 998U;
        return false;
    }
    auto& section = found->second;
    if (threadId == 0U || section.ownerThreadId != threadId ||
        section.recursionCount == 0U) {
        error = kMutexErrorNotOwner;
        return false;
    }

    --section.recursionCount;
    if (section.recursionCount == 0U) {
        section.ownerThreadId = 0U;
    }
    const auto lockCount = section.recursionCount == 0U
        ? 0xFFFFFFFFU
        : section.recursionCount - 1U;
    if (!memory.write32(guestAddress + 4U, lockCount) ||
        !memory.write32(guestAddress + 8U, section.recursionCount) ||
        !memory.write32(guestAddress + 12U, section.ownerThreadId)) {
        error = 998U;
        return false;
    }
    return true;
}

bool GuestSyncObjectManager::deleteCriticalSection(
    cpu::Memory32& memory,
    std::uint32_t guestAddress,
    std::uint32_t& error) noexcept {
    error = 0U;
    const auto found = criticalSections_.find(guestAddress);
    if (found == criticalSections_.end()) {
        error = kEventErrorInvalidParameter;
        return false;
    }
    if (found->second->ownerThreadId != 0U ||
        found->second->recursionCount != 0U) {
        error = kCriticalSectionErrorBusy;
        return false;
    }
    if (!memory.canWrite(guestAddress, 24U)) {
        error = 998U;
        return false;
    }
    criticalSections_.erase(found);
    for (std::uint32_t offset = 0U; offset < 24U; offset += 4U) {
        if (!memory.write32(guestAddress + offset, 0U)) {
            error = 998U;
            return false;
        }
    }
    return true;
}

std::size_t GuestSyncObjectManager::criticalSectionCount() const noexcept {
    return criticalSections_.size();
}

bool GuestSyncObjectManager::closeHandle(
    std::uint32_t handle,
    std::uint32_t& error) noexcept {
    const auto event = events_.find(handle);
    if (event != events_.end()) {
        events_.erase(event);
        pruneExpiredNames(eventNames_);
        pruneExpiredNames(mutexNames_);
        pruneExpiredNames(semaphoreNames_);
        error = 0U;
        return true;
    }
    const auto mutex = mutexes_.find(handle);
    if (mutex != mutexes_.end()) {
        mutexes_.erase(mutex);
        pruneExpiredNames(eventNames_);
        pruneExpiredNames(mutexNames_);
        pruneExpiredNames(semaphoreNames_);
        error = 0U;
        return true;
    }
    const auto semaphore = semaphores_.find(handle);
    if (semaphore != semaphores_.end()) {
        semaphores_.erase(semaphore);
        pruneExpiredNames(eventNames_);
        pruneExpiredNames(mutexNames_);
        pruneExpiredNames(semaphoreNames_);
        error = 0U;
        return true;
    }
    error = kEventErrorInvalidHandle;
    return false;
}

Win32ApiInstallResult registerSyncObjectWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    Memory32& memory,
    Win32ApiEnvironment& environment,
    GuestSyncObjectManager& syncObjects,
    std::uint32_t thunkBase,
    GuestThreadScheduler32* threadScheduler) {
    Win32ApiInstallResult result{};
    result.thunkBase = thunkBase;
    if ((thunkBase % kThunkStride) != 0U ||
        static_cast<std::uint64_t>(thunkBase) + kThunkBytes >
            static_cast<std::uint64_t>(
                std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
        result.error = "Event API thunk range is invalid or misaligned";
        return result;
    }

    constexpr std::array<const char*, kSyncObjectWin32ApiCount> names{
        "CreateEventA", "CreateEventW", "SetEvent", "ResetEvent",
        "OpenEventA", "OpenEventW",
        "CreateMutexA", "CreateMutexW", "ReleaseMutex",
        "OpenMutexA", "OpenMutexW",
        "CreateSemaphoreA", "CreateSemaphoreW", "ReleaseSemaphore",
        "OpenSemaphoreA", "OpenSemaphoreW",
        "InitializeCriticalSection", "InitializeCriticalSectionAndSpinCount",
        "EnterCriticalSection", "TryEnterCriticalSection",
        "LeaveCriticalSection", "DeleteCriticalSection"
    };
    for (std::size_t index = 0U; index < names.size(); ++index) {
        const auto address =
            thunkBase + static_cast<std::uint32_t>(index) * kThunkStride;
        if (dispatcher.hasHandler(address)) {
            result.error = "An event API thunk address is already registered";
            return result;
        }
        pe::ImportedSymbol symbol{};
        symbol.name = names[index];
        if (registry.resolve("kernel32.dll", symbol).status ==
                ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status ==
                ApiLookupStatus::found) {
            result.error = "An event API name is already registered";
            return result;
        }
    }

    if (!memory.map(
            thunkBase, kThunkBytes,
            MemoryPermissions{true, true, false})) {
        result.error = "Could not map event API thunk slots";
        return result;
    }

    std::vector<std::uint8_t> thunkBytes(kThunkBytes, 0x90U);
    for (std::size_t index = 0U; index < names.size(); ++index) {
        const auto offset = index * static_cast<std::size_t>(kThunkStride);
        thunkBytes[offset] = 0x0FU;
        thunkBytes[offset + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(thunkBase, thunkBytes) ||
        !memory.protect(
            thunkBase, kThunkBytes, MemoryPermissions{true, false, true})) {
        static_cast<void>(memory.unmap(thunkBase, kThunkBytes));
        result.error = "Could not initialize event API thunks";
        return result;
    }

    const auto makeCreateEvent = [&syncObjects, &environment](bool wide) {
        return [&syncObjects, &environment, wide](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            std::uint32_t securityAttributes = 0U;
            std::uint32_t manualReset = 0U;
            std::uint32_t initialState = 0U;
            std::uint32_t nameAddress = 0U;
            if (!readArgument(guestMemory, stack, 0U, securityAttributes) ||
                !readArgument(guestMemory, stack, 1U, manualReset) ||
                !readArgument(guestMemory, stack, 2U, initialState) ||
                !readArgument(guestMemory, stack, 3U, nameAddress)) {
                environment.setLastError(kEventErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
            if (securityAttributes != 0U) {
                environment.setLastError(kEventErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }

            std::string name;
            std::uint32_t error = 0U;
            if (!readObjectName(guestMemory, nameAddress, wide, name, error) ||
                (nameAddress != 0U && name.empty())) {
                environment.setLastError(
                    error == 0U ? kEventErrorInvalidName : error);
                setEax(state, 0U);
                return true;
            }

            std::uint32_t eventHandle = 0U;
            bool alreadyExists = false;
            if (!syncObjects.createEvent(
                    manualReset != 0U, initialState != 0U,
                    eventHandle, error, name, &alreadyExists)) {
                environment.setLastError(error);
                setEax(state, 0U);
                return true;
            }
            if (alreadyExists) {
                environment.setLastError(kEventErrorAlreadyExists);
            }
            setEax(state, eventHandle);
            return true;
        };
    };
    const auto createEventA = makeCreateEvent(false);
    const auto createEventW = makeCreateEvent(true);

    const auto setEvent = [&syncObjects, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t eventHandle = 0U;
        if (!readArgument(guestMemory, stack, 0U, eventHandle)) {
            environment.setLastError(kEventErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        const bool success = syncObjects.setEvent(eventHandle, error);
        if (!success) {
            environment.setLastError(error);
        }
        setEax(state, success ? 1U : 0U);
        return true;
    };

    const auto resetEvent = [&syncObjects, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t eventHandle = 0U;
        if (!readArgument(guestMemory, stack, 0U, eventHandle)) {
            environment.setLastError(kEventErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        const bool success = syncObjects.resetEvent(eventHandle, error);
        if (!success) {
            environment.setLastError(error);
        }
        setEax(state, success ? 1U : 0U);
        return true;
    };

    const auto makeCreateMutex = [&syncObjects, &environment](bool wide) {
        return [&syncObjects, &environment, wide](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            std::uint32_t securityAttributes = 0U;
            std::uint32_t initialOwner = 0U;
            std::uint32_t nameAddress = 0U;
            if (!readArgument(guestMemory, stack, 0U, securityAttributes) ||
                !readArgument(guestMemory, stack, 1U, initialOwner) ||
                !readArgument(guestMemory, stack, 2U, nameAddress)) {
                environment.setLastError(kEventErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
            if (securityAttributes != 0U) {
                environment.setLastError(kEventErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }

            std::string name;
            std::uint32_t error = 0U;
            if (!readObjectName(guestMemory, nameAddress, wide, name, error) ||
                (nameAddress != 0U && name.empty())) {
                environment.setLastError(
                    error == 0U ? kEventErrorInvalidName : error);
                setEax(state, 0U);
                return true;
            }

            std::uint32_t mutexHandle = 0U;
            bool alreadyExists = false;
            if (!syncObjects.createMutex(
                    initialOwner != 0U, environment.threadId(),
                    mutexHandle, error, name, &alreadyExists)) {
                environment.setLastError(error);
                setEax(state, 0U);
                return true;
            }
            if (alreadyExists) {
                environment.setLastError(kEventErrorAlreadyExists);
            }
            setEax(state, mutexHandle);
            return true;
        };
    };
    const auto createMutexA = makeCreateMutex(false);
    const auto createMutexW = makeCreateMutex(true);

    const auto makeOpenObject = [&syncObjects, &environment](
        bool wide, std::uint32_t objectKind) {
        return [&syncObjects, &environment, wide, objectKind](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            std::uint32_t desiredAccess = 0U;
            std::uint32_t inheritHandle = 0U;
            std::uint32_t nameAddress = 0U;
            if (!readArgument(guestMemory, stack, 0U, desiredAccess) ||
                !readArgument(guestMemory, stack, 1U, inheritHandle) ||
                !readArgument(guestMemory, stack, 2U, nameAddress)) {
                environment.setLastError(kEventErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
            static_cast<void>(desiredAccess);
            static_cast<void>(inheritHandle);

            std::string name;
            std::uint32_t error = 0U;
            if (!readObjectName(guestMemory, nameAddress, wide, name, error) ||
                name.empty()) {
                environment.setLastError(
                    error == 0U ? kEventErrorInvalidParameter : error);
                setEax(state, 0U);
                return true;
            }

            std::uint32_t handle = 0U;
            bool success = false;
            switch (objectKind) {
            case 0U:
                success = syncObjects.openEvent(name, handle, error);
                break;
            case 1U:
                success = syncObjects.openMutex(name, handle, error);
                break;
            case 2U:
                success = syncObjects.openSemaphore(name, handle, error);
                break;
            default:
                error = kEventErrorInvalidParameter;
                break;
            }
            if (!success) {
                environment.setLastError(error);
                setEax(state, 0U);
                return true;
            }
            setEax(state, handle);
            return true;
        };
    };
    const auto openEventA = makeOpenObject(false, 0U);
    const auto openEventW = makeOpenObject(true, 0U);
    const auto openMutexA = makeOpenObject(false, 1U);
    const auto openMutexW = makeOpenObject(true, 1U);
    const auto openSemaphoreA = makeOpenObject(false, 2U);
    const auto openSemaphoreW = makeOpenObject(true, 2U);

    const auto releaseMutex = [&syncObjects, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t mutexHandle = 0U;
        if (!readArgument(guestMemory, stack, 0U, mutexHandle)) {
            environment.setLastError(kEventErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        const bool success = syncObjects.releaseMutex(
            mutexHandle, environment.threadId(), error);
        if (!success) {
            environment.setLastError(error);
        }
        setEax(state, success ? 1U : 0U);
        return true;
    };

    const auto makeCreateSemaphore = [&syncObjects, &environment](bool wide) {
        return [&syncObjects, &environment, wide](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            std::uint32_t securityAttributes = 0U;
            std::uint32_t initialCount = 0U;
            std::uint32_t maximumCount = 0U;
            std::uint32_t nameAddress = 0U;
            if (!readArgument(guestMemory, stack, 0U, securityAttributes) ||
                !readArgument(guestMemory, stack, 1U, initialCount) ||
                !readArgument(guestMemory, stack, 2U, maximumCount) ||
                !readArgument(guestMemory, stack, 3U, nameAddress)) {
                environment.setLastError(kEventErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
            if (securityAttributes != 0U) {
                environment.setLastError(kEventErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }

            std::string name;
            std::uint32_t error = 0U;
            if (!readObjectName(guestMemory, nameAddress, wide, name, error) ||
                (nameAddress != 0U && name.empty())) {
                environment.setLastError(
                    error == 0U ? kEventErrorInvalidName : error);
                setEax(state, 0U);
                return true;
            }

            std::uint32_t semaphoreHandle = 0U;
            bool alreadyExists = false;
            if (!syncObjects.createSemaphore(
                    initialCount, maximumCount, semaphoreHandle,
                    error, name, &alreadyExists)) {
                environment.setLastError(error);
                setEax(state, 0U);
                return true;
            }
            if (alreadyExists) {
                environment.setLastError(kEventErrorAlreadyExists);
            }
            setEax(state, semaphoreHandle);
            return true;
        };
    };
    const auto createSemaphoreA = makeCreateSemaphore(false);
    const auto createSemaphoreW = makeCreateSemaphore(true);

    const auto releaseSemaphore = [&syncObjects, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t semaphoreHandle = 0U;
        std::uint32_t releaseCount = 0U;
        std::uint32_t previousCountAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, semaphoreHandle) ||
            !readArgument(guestMemory, stack, 1U, releaseCount) ||
            !readArgument(guestMemory, stack, 2U, previousCountAddress)) {
            environment.setLastError(kEventErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        if (previousCountAddress != 0U &&
            !guestMemory.canWrite(
                previousCountAddress, sizeof(std::uint32_t))) {
            environment.setLastError(998U);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t previousCount = 0U;
        std::uint32_t error = 0U;
        if (!syncObjects.releaseSemaphore(
                semaphoreHandle, releaseCount, previousCount, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        if (previousCountAddress != 0U &&
            !guestMemory.write32(previousCountAddress, previousCount)) {
            environment.setLastError(998U);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const auto initializeCriticalSection = [&syncObjects, &environment](
        CpuState32&, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t criticalSectionAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, criticalSectionAddress)) {
            environment.setLastError(kEventErrorInvalidParameter);
            return true;
        }
        std::uint32_t error = 0U;
        if (!syncObjects.initializeCriticalSection(
                guestMemory, criticalSectionAddress, 0U, error)) {
            environment.setLastError(error);
        }
        return true;
    };

    const auto initializeCriticalSectionAndSpinCount =
        [&syncObjects, &environment](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t criticalSectionAddress = 0U;
        std::uint32_t spinCount = 0U;
        if (!readArgument(guestMemory, stack, 0U, criticalSectionAddress) ||
            !readArgument(guestMemory, stack, 1U, spinCount)) {
            environment.setLastError(kEventErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        const bool initialized = syncObjects.initializeCriticalSection(
            guestMemory, criticalSectionAddress, spinCount, error);
        if (!initialized) {
            environment.setLastError(error);
        }
        setEax(state, initialized ? 1U : 0U);
        return true;
    };

    const auto enterCriticalSection =
        [&syncObjects, &environment, threadScheduler](
            CpuState32&, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t criticalSectionAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, criticalSectionAddress)) {
            environment.setLastError(kEventErrorInvalidParameter);
            return true;
        }
        bool acquired = false;
        std::uint32_t error = 0U;
        if (!syncObjects.tryEnterCriticalSection(
                guestMemory, criticalSectionAddress, environment.threadId(),
                acquired, error)) {
            environment.setLastError(error);
            return true;
        }
        if (acquired) {
            return true;
        }
        if (threadScheduler == nullptr) {
            environment.setLastError(kCriticalSectionErrorBusy);
            return true;
        }
        bool conditionSatisfied = false;
        const auto waitingThreadId = environment.threadId();
        if (!threadScheduler->runUntilCondition(
                [&syncObjects, criticalSectionAddress, waitingThreadId]() {
                    return syncObjects.isCriticalSectionAvailable(
                        criticalSectionAddress, waitingThreadId);
                },
                1000000ULL, conditionSatisfied)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            return true;
        }
        if (!conditionSatisfied ||
            !syncObjects.tryEnterCriticalSection(
                guestMemory, criticalSectionAddress, waitingThreadId,
                acquired, error) ||
            !acquired) {
            environment.setLastError(
                error == 0U ? kCriticalSectionErrorBusy : error);
        }
        return true;
    };

    const auto tryEnterCriticalSection =
        [&syncObjects, &environment](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t criticalSectionAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, criticalSectionAddress)) {
            environment.setLastError(kEventErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        bool acquired = false;
        std::uint32_t error = 0U;
        const bool success = syncObjects.tryEnterCriticalSection(
            guestMemory, criticalSectionAddress, environment.threadId(),
            acquired, error);
        if (!success) {
            environment.setLastError(error);
        }
        setEax(state, success && acquired ? 1U : 0U);
        return true;
    };

    const auto leaveCriticalSection = [&syncObjects, &environment](
        CpuState32&, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t criticalSectionAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, criticalSectionAddress)) {
            environment.setLastError(kEventErrorInvalidParameter);
            return true;
        }
        std::uint32_t error = 0U;
        if (!syncObjects.leaveCriticalSection(
                guestMemory, criticalSectionAddress,
                environment.threadId(), error)) {
            environment.setLastError(error);
        }
        return true;
    };

    const auto deleteCriticalSection = [&syncObjects, &environment](
        CpuState32&, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t criticalSectionAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, criticalSectionAddress)) {
            environment.setLastError(kEventErrorInvalidParameter);
            return true;
        }
        std::uint32_t error = 0U;
        if (!syncObjects.deleteCriticalSection(
                guestMemory, criticalSectionAddress, error)) {
            environment.setLastError(error);
        }
        return true;
    };

    const std::array<Definition, kSyncObjectWin32ApiCount> definitions{{
        {"CreateEventA", 16U, createEventA},
        {"CreateEventW", 16U, createEventW},
        {"SetEvent", 4U, setEvent},
        {"ResetEvent", 4U, resetEvent},
        {"OpenEventA", 12U, openEventA},
        {"OpenEventW", 12U, openEventW},
        {"CreateMutexA", 12U, createMutexA},
        {"CreateMutexW", 12U, createMutexW},
        {"ReleaseMutex", 4U, releaseMutex},
        {"OpenMutexA", 12U, openMutexA},
        {"OpenMutexW", 12U, openMutexW},
        {"CreateSemaphoreA", 16U, createSemaphoreA},
        {"CreateSemaphoreW", 16U, createSemaphoreW},
        {"ReleaseSemaphore", 12U, releaseSemaphore},
        {"OpenSemaphoreA", 12U, openSemaphoreA},
        {"OpenSemaphoreW", 12U, openSemaphoreW},
        {"InitializeCriticalSection", 4U, initializeCriticalSection},
        {"InitializeCriticalSectionAndSpinCount", 8U,
         initializeCriticalSectionAndSpinCount},
        {"EnterCriticalSection", 4U, enterCriticalSection},
        {"TryEnterCriticalSection", 4U, tryEnterCriticalSection},
        {"LeaveCriticalSection", 4U, leaveCriticalSection},
        {"DeleteCriticalSection", 4U, deleteCriticalSection}
    }};

    for (std::size_t index = 0U; index < definitions.size(); ++index) {
        const auto address =
            thunkBase + static_cast<std::uint32_t>(index) * kThunkStride;
        const auto& definition = definitions[index];
        if (!dispatcher.registerHandler(
                address, definition.cleanup, definition.handler) ||
            !registry.registerFunction(
                "kernel32.dll", definition.name, address) ||
            !registry.registerFunction(
                "kernelbase.dll", definition.name, address)) {
            result.error = "Could not register an event Win32 API handler";
            return result;
        }
    }

    result.success = true;
    result.apiCount = definitions.size();
    return result;
}

} // namespace wincompat::runtime
