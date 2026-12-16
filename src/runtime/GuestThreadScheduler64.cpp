#include "wincompat/runtime/GuestThreadScheduler64.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace wincompat::runtime {
namespace {
constexpr std::uint64_t kPageSize = 4096U;
constexpr std::uint64_t kMinimumStackSize = 4096U;
constexpr std::uint64_t kMaximumStackSize = 8U * 1024U * 1024U;
constexpr std::size_t kMaximumThreads = 64U;
constexpr std::size_t kMaximumCodeRegions = 4096U;

std::uint64_t alignUp(std::uint64_t value, std::uint64_t alignment) noexcept {
    if (value > std::numeric_limits<std::uint64_t>::max() - (alignment - 1U)) return 0U;
    return ((value + alignment - 1U) / alignment) * alignment;
}
} // namespace

GuestThreadScheduler64::GuestThreadScheduler64(
    cpu::Memory64& memory, const GuestApiDispatcher64& dispatcher,
    std::span<const GuestCodeRegion64> codeRegions, std::uint64_t exitAddress,
    std::uint32_t primaryThreadId, std::uint64_t defaultStackSize,
    std::uint64_t firstStackBase)
    : memory_(&memory), dispatcher_(&dispatcher),
      primaryThreadId_(primaryThreadId == 0U ? 1U : primaryThreadId),
      currentThreadId_(primaryThreadId == 0U ? 1U : primaryThreadId),
      exitAddress_(exitAddress), nextStackBase_(firstStackBase) {
    if (codeRegions.empty() || codeRegions.size() > kMaximumCodeRegions ||
        exitAddress_ == 0U) {
        initializationError_ = "x64 scheduler requires code regions and an exit address";
        return;
    }
    try { codeRegions_.assign(codeRegions.begin(), codeRegions.end()); }
    catch (...) {
        initializationError_ = "Could not copy x64 executable regions";
        return;
    }
    for (std::size_t i = 0U; i < codeRegions_.size(); ++i) {
        const auto& region = codeRegions_[i];
        if (region.size == 0U ||
            region.size > std::numeric_limits<std::uint64_t>::max() - region.base ||
            region.size > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()) ||
            !memory.canExecute(region.base, static_cast<std::size_t>(region.size))) {
            initializationError_ = "An x64 scheduler region is not executable memory";
            return;
        }
        const auto end = region.base + region.size;
        for (std::size_t j = 0U; j < i; ++j) {
            const auto& previous = codeRegions_[j];
            if (region.base < previous.base + previous.size &&
                previous.base < end) {
                initializationError_ =
                    "x64 scheduler executable regions overlap: [" +
                    std::to_string(previous.base) + "," +
                    std::to_string(previous.base + previous.size) +
                    ") with [" + std::to_string(region.base) + "," +
                    std::to_string(end) + ")";
                return;
            }
        }
    }
    const auto aligned = alignUp(std::max(defaultStackSize, kMinimumStackSize), kPageSize);
    if (aligned == 0U || aligned > kMaximumStackSize ||
        (firstStackBase % kPageSize) != 0U) {
        initializationError_ = "x64 scheduler stack configuration is invalid";
        return;
    }
    defaultStackSize_ = aligned;
    valid_ = true;
}

GuestThreadScheduler64::~GuestThreadScheduler64() {
    if (!shutdown_) {
        std::string ignored;
        static_cast<void>(shutdown(ignored));
    }
    // A failed detach deliberately leaves guest stacks mapped. Releasing them
    // here could invalidate a guest TLS/DLL detach path that still owns them.
}
bool GuestThreadScheduler64::valid() const noexcept { return valid_; }
const std::string& GuestThreadScheduler64::initializationError() const noexcept { return initializationError_; }

bool GuestThreadScheduler64::isExecutableAddress(std::uint64_t address) const noexcept {
    for (const auto& region : codeRegions_)
        if (address >= region.base && address - region.base < region.size) return true;
    return false;
}
GuestThreadScheduler64::Thread* GuestThreadScheduler64::findThread(std::uint32_t id) noexcept {
    const auto it = std::find_if(threads_.begin(), threads_.end(),
        [id](const Thread& t) { return t.id == id; });
    return it == threads_.end() ? nullptr : &*it;
}
const GuestThreadScheduler64::Thread* GuestThreadScheduler64::findThread(std::uint32_t id) const noexcept {
    const auto it = std::find_if(threads_.begin(), threads_.end(),
        [id](const Thread& t) { return t.id == id; });
    return it == threads_.end() ? nullptr : &*it;
}
void GuestThreadScheduler64::releaseStack(Thread& thread) noexcept {
    if (memory_ != nullptr && thread.stackBase != 0U && thread.stackSize != 0U) {
        static_cast<void>(memory_->unmap(thread.stackBase, thread.stackSize));
        thread.stackBase = 0U;
        thread.stackSize = 0U;
    }
}
void GuestThreadScheduler64::notifyCurrentThreadChanged() noexcept {
    if (currentThreadChangedCallback_) {
        try { currentThreadChangedCallback_(currentThreadId_); } catch (...) {}
    }
    if (currentThreadContextChangedCallback_) {
        std::uint64_t gsBase = 0U;
        if (const auto* thread = findThread(currentThreadId_)) {
            gsBase = thread->state.gsBase;
        }
        try {
            currentThreadContextChangedCallback_(currentThreadId_, gsBase);
        } catch (...) {}
    }
}

bool GuestThreadScheduler64::createThread(
    std::uint64_t startAddress, std::uint64_t parameter,
    std::uint32_t& threadHandle, std::uint32_t& error, std::uint64_t stackSize) {
    threadHandle = 0U;
    error = 0U;
    if (!valid_ || shutdown_ || memory_ == nullptr || dispatcher_ == nullptr ||
        !isExecutableAddress(startAddress)) {
        error = kGuestThreadErrorInvalidParameter64;
        return false;
    }
    std::size_t openCount = 0U;
    for (const auto& thread : threads_) if (thread.handleOpen) ++openCount;
    if (openCount >= kMaximumThreads) {
        error = kGuestThreadErrorNotEnoughMemory64;
        return false;
    }
    const auto requested = stackSize == 0U ? defaultStackSize_ :
        alignUp(std::max(stackSize, kMinimumStackSize), kPageSize);
    if (requested == 0U || requested > kMaximumStackSize) {
        error = kGuestThreadErrorInvalidParameter64;
        return false;
    }

    std::uint64_t base = 0U;
    for (std::size_t attempt = 0U; attempt < 64U; ++attempt) {
        const auto candidate = alignUp(nextStackBase_, kPageSize);
        if (candidate == 0U || candidate > std::numeric_limits<std::uint64_t>::max() - requested - kPageSize) break;
        nextStackBase_ = candidate + requested + kPageSize;
        if (memory_->map(candidate, requested, {true, true, false})) {
            base = candidate;
            break;
        }
    }
    if (base == 0U) {
        error = kGuestThreadErrorNotEnoughMemory64;
        return false;
    }
    const auto top = base + requested;
    // Windows x64 entry invariant: RSP % 16 == 8 and 32 bytes of caller
    // shadow space are available above the return address.
    const auto rsp = top - 8U;
    if (!memory_->write64(rsp, exitAddress_)) {
        static_cast<void>(memory_->unmap(base, requested));
        error = kGuestThreadErrorNotEnoughMemory64;
        return false;
    }

    auto id = nextThreadId_++;
    while (id == 0U || id == primaryThreadId_ || findThread(id) != nullptr) {
        id = nextThreadId_++;
        if (nextThreadId_ == 0U) nextThreadId_ = 2U;
    }
    Thread thread{};
    thread.id = id;
    thread.stackBase = base;
    thread.stackSize = requested;
    thread.state.rip = startAddress;
    thread.state.registers[cpu::registerIndex(cpu::Register64::rsp)] = rsp;
    thread.state.registers[cpu::registerIndex(cpu::Register64::rcx)] = parameter;
    try { threads_.push_back(std::move(thread)); }
    catch (...) {
        static_cast<void>(memory_->unmap(base, requested));
        error = kGuestThreadErrorNotEnoughMemory64;
        return false;
    }
    auto& stored = threads_.back();
    if (threadCreatedCallback_) {
        bool attached = false;
        try {
            attached = threadCreatedCallback_(
                id, stored.stackBase, stored.stackSize, stored.state, error);
        } catch (...) {
            error = kGuestThreadErrorNotEnoughMemory64;
        }
        if (!attached) {
            releaseStack(stored);
            threads_.pop_back();
            if (error == 0U) error = kGuestThreadErrorNotEnoughMemory64;
            return false;
        }
        stored.lifecycleAttached = true;
    }
    threadHandle = id;
    return true;
}

GuestThreadStep64 GuestThreadScheduler64::runNextQuantum(std::uint64_t instructionBudget) {
    GuestThreadStep64 step{};
    if (!valid_ || shutdown_ || instructionBudget == 0U || threads_.empty()) return step;
    const auto count = threads_.size();
    for (std::size_t checked = 0U; checked < count; ++checked) {
        const auto index = nextThreadIndex_++ % count;
        auto& thread = threads_[index];
        if (thread.status != GuestThreadState64::ready) continue;
        step.ranThread = true;
        step.threadId = thread.id;
        thread.status = GuestThreadState64::running;
        currentThreadId_ = thread.id;
        notifyCurrentThreadChanged();
        const auto execution = run64WithApiDispatch(
            *memory_, codeRegions_, thread.state, *dispatcher_, exitAddress_, instructionBudget);
        thread.state = execution.state;
        thread.instructionsExecuted += execution.instructionsExecuted;
        step.instructionsExecuted = execution.instructionsExecuted;
        if (execution.reason == cpu::StopReason64::instructionLimit) {
            thread.status = GuestThreadState64::ready;
        } else if (execution.reason == cpu::StopReason64::apiYielded) {
            if (thread.status == GuestThreadState64::blocked) {
                // A wait API parked this worker before yielding. Keep its
                // post-call CPU state until its dependency exits.
            } else {
                // Retry-style APIs such as GetMessage keep RIP/RSP at the API
                // thunk so the next worker quantum can resume that call.
                thread.status = GuestThreadState64::ready;
            }
        } else if (execution.completed()) {
            thread.status = GuestThreadState64::terminated;
            thread.exitCode = static_cast<std::uint32_t>(
                thread.state.registers[cpu::registerIndex(cpu::Register64::rax)]);
        } else {
            thread.status = GuestThreadState64::failed;
            thread.error = execution.error.empty() ? "x64 guest thread execution failed" : execution.error;
            thread.exitCode = 1U;
        }
        if ((thread.status == GuestThreadState64::terminated ||
             thread.status == GuestThreadState64::failed) &&
            thread.lifecycleAttached) {
            thread.lifecycleAttached = false;
            if (threadTerminatedCallback_) {
                bool detached = false;
                std::string detachError;
                try {
                    detached = threadTerminatedCallback_(
                        thread.id, thread.state, detachError);
                } catch (...) {
                    detachError = "x64 thread detach callback raised an exception";
                }
                if (!detached) {
                    thread.status = GuestThreadState64::failed;
                    thread.exitCode = 1U;
                    thread.error = detachError.empty()
                        ? "x64 thread TLS detach failed" : std::move(detachError);
                }
            }
        }
        if (thread.status == GuestThreadState64::terminated ||
            thread.status == GuestThreadState64::failed) {
            if (primaryWaitingOnThreadId_ == thread.id) {
                primaryWaitingOnThreadId_ = 0U;
                primaryWaitDeadlineMilliseconds_ = 0U;
                primaryWakeResult_ = 0U;
                primaryThreadWakePending_ = true;
            }
            for (auto& waiter : threads_) {
                if (waiter.status == GuestThreadState64::blocked &&
                    waiter.waitingOnThreadId == thread.id) {
                    waiter.waitingOnThreadId = 0U;
                    waiter.waitDeadlineMilliseconds = 0U;
                    waiter.waitResult = 0U;
                    waiter.state.registers[cpu::registerIndex(cpu::Register64::rax)] = 0U;
                    waiter.status = GuestThreadState64::ready;
                }
            }
        }
        step.state = thread.status;
        step.error = thread.error;
        currentThreadId_ = primaryThreadId_;
        notifyCurrentThreadChanged();
        if (!thread.handleOpen &&
            (thread.status == GuestThreadState64::terminated ||
             thread.status == GuestThreadState64::failed)) {
            releaseStack(thread);
        }
        return step;
    }
    currentThreadId_ = primaryThreadId_;
    return step;
}

bool GuestThreadScheduler64::getThreadInfo(
    std::uint32_t handle, GuestThreadInfo64& info, std::uint32_t& error) const noexcept {
    const auto* thread = findThread(handle);
    if (thread == nullptr || !thread->handleOpen) {
        error = kGuestThreadErrorInvalidHandle64;
        return false;
    }
    info = {thread->id, thread->status, thread->exitCode,
            thread->instructionsExecuted, thread->error};
    error = 0U;
    return true;
}
GuestThreadWaitResult64 GuestThreadScheduler64::blockThreadOn(
    std::uint32_t waiterId, std::uint32_t targetId) noexcept {
    return waitThreadOn(waiterId, targetId, 0xFFFFFFFFU);
}

GuestThreadWaitResult64 GuestThreadScheduler64::waitThreadOn(
    std::uint32_t waiterId, std::uint32_t targetId,
    std::uint32_t timeoutMilliseconds) noexcept {
    auto* waiter = findThread(waiterId);
    const auto* target = findThread(targetId);
    if (waiter == nullptr || target == nullptr ||
        !waiter->handleOpen || !target->handleOpen)
        return GuestThreadWaitResult64::invalidHandle;
    if (waiterId == targetId) return GuestThreadWaitResult64::selfWait;
    if (target->status == GuestThreadState64::terminated ||
        target->status == GuestThreadState64::failed)
        return GuestThreadWaitResult64::alreadyCompleted;
    if (waiter->status != GuestThreadState64::ready &&
        !(waiter->status == GuestThreadState64::running &&
          waiterId == currentThreadId_))
        return GuestThreadWaitResult64::invalidHandle;
    if (timeoutMilliseconds == 0U) {
        waiter->state.registers[cpu::registerIndex(cpu::Register64::rax)] = 258U;
        return GuestThreadWaitResult64::timedOut;
    }
    const auto deadline = timeoutMilliseconds == 0xFFFFFFFFU
        ? 0U
        : (virtualTimeMilliseconds_ >
            std::numeric_limits<std::uint64_t>::max() - timeoutMilliseconds
            ? std::numeric_limits<std::uint64_t>::max()
            : virtualTimeMilliseconds_ + timeoutMilliseconds);
    if (deadline != 0U && deadline <= virtualTimeMilliseconds_) {
        waiter->state.registers[cpu::registerIndex(cpu::Register64::rax)] = 258U;
        return GuestThreadWaitResult64::timedOut;
    }
    waiter->status = GuestThreadState64::blocked;
    waiter->waitingOnThreadId = targetId;
    waiter->waitResult = 0U;
    waiter->waitDeadlineMilliseconds = deadline;
    return GuestThreadWaitResult64::blocked;
}

GuestThreadWaitResult64 GuestThreadScheduler64::blockPrimaryThreadOn(
    std::uint32_t targetId) noexcept {
    return waitPrimaryThreadOn(targetId, 0xFFFFFFFFU);
}

GuestThreadWaitResult64 GuestThreadScheduler64::waitPrimaryThreadOn(
    std::uint32_t targetId, std::uint32_t timeoutMilliseconds) noexcept {
    const auto* target = findThread(targetId);
    if (target == nullptr || !target->handleOpen)
        return GuestThreadWaitResult64::invalidHandle;
    if (targetId == primaryThreadId_)
        return GuestThreadWaitResult64::selfWait;
    if (target->status == GuestThreadState64::terminated ||
        target->status == GuestThreadState64::failed)
        return GuestThreadWaitResult64::alreadyCompleted;
    if (primaryWaitingOnThreadId_ != 0U)
        return GuestThreadWaitResult64::invalidHandle;
    if (timeoutMilliseconds == 0U) {
        primaryWakeResult_ = 258U;
        return GuestThreadWaitResult64::timedOut;
    }
    const auto deadline = timeoutMilliseconds == 0xFFFFFFFFU
        ? 0U
        : (virtualTimeMilliseconds_ >
            std::numeric_limits<std::uint64_t>::max() - timeoutMilliseconds
            ? std::numeric_limits<std::uint64_t>::max()
            : virtualTimeMilliseconds_ + timeoutMilliseconds);
    if (deadline != 0U && deadline <= virtualTimeMilliseconds_) {
        primaryWakeResult_ = 258U;
        return GuestThreadWaitResult64::timedOut;
    }
    primaryWaitingOnThreadId_ = targetId;
    primaryWaitDeadlineMilliseconds_ = deadline;
    primaryWakeResult_ = 0U;
    return GuestThreadWaitResult64::blocked;
}
bool GuestThreadScheduler64::primaryThreadBlocked() const noexcept {
    return primaryWaitingOnThreadId_ != 0U;
}

void GuestThreadScheduler64::cancelPrimaryWait() noexcept {
    primaryWaitingOnThreadId_ = 0U;
    primaryWaitDeadlineMilliseconds_ = 0U;
    primaryWakeResult_ = 0U;
    primaryThreadWakePending_ = false;
}
bool GuestThreadScheduler64::consumePrimaryThreadWake() noexcept {
    const bool pending = primaryThreadWakePending_;
    primaryThreadWakePending_ = false;
    return pending;
}
std::uint32_t GuestThreadScheduler64::consumePrimaryThreadWakeResult() noexcept {
    primaryThreadWakePending_ = false;
    const auto result = primaryWakeResult_;
    primaryWakeResult_ = 0U;
    return result;
}

bool GuestThreadScheduler64::advanceVirtualTime(
    std::uint64_t elapsedMilliseconds) noexcept {
    if (shutdown_ || elapsedMilliseconds == 0U) return !shutdown_;
    virtualTimeMilliseconds_ =
        virtualTimeMilliseconds_ > std::numeric_limits<std::uint64_t>::max() - elapsedMilliseconds
        ? std::numeric_limits<std::uint64_t>::max()
        : virtualTimeMilliseconds_ + elapsedMilliseconds;
    for (auto& thread : threads_) {
        if (thread.status != GuestThreadState64::blocked ||
            thread.waitDeadlineMilliseconds == 0U ||
            thread.waitDeadlineMilliseconds > virtualTimeMilliseconds_)
            continue;
        thread.waitingOnThreadId = 0U;
        thread.waitDeadlineMilliseconds = 0U;
        thread.waitResult = 258U;
        thread.state.registers[cpu::registerIndex(cpu::Register64::rax)] = 258U;
        thread.status = GuestThreadState64::ready;
    }
    if (primaryWaitingOnThreadId_ != 0U &&
        primaryWaitDeadlineMilliseconds_ != 0U &&
        primaryWaitDeadlineMilliseconds_ <= virtualTimeMilliseconds_) {
        primaryWaitingOnThreadId_ = 0U;
        primaryWaitDeadlineMilliseconds_ = 0U;
        primaryWakeResult_ = 258U;
        primaryThreadWakePending_ = true;
    }
    return true;
}

std::uint64_t GuestThreadScheduler64::virtualTimeMilliseconds() const noexcept {
    return virtualTimeMilliseconds_;
}

bool GuestThreadScheduler64::nextWaitDeadlineMilliseconds(
    std::uint64_t& deadlineMilliseconds) const noexcept {
    bool found = false;
    deadlineMilliseconds = 0U;
    const auto consider = [&](std::uint64_t candidate) {
        if (candidate == 0U) return;
        if (!found || candidate < deadlineMilliseconds) {
            deadlineMilliseconds = candidate;
            found = true;
        }
    };
    consider(primaryWaitDeadlineMilliseconds_);
    for (const auto& thread : threads_) {
        if (thread.status == GuestThreadState64::blocked)
            consider(thread.waitDeadlineMilliseconds);
    }
    return found;
}

bool GuestThreadScheduler64::closeThread(std::uint32_t handle, std::uint32_t& error) noexcept {
    auto* thread = findThread(handle);
    if (thread == nullptr || !thread->handleOpen) {
        error = kGuestThreadErrorInvalidHandle64;
        return false;
    }
    thread->handleOpen = false;
    if (thread->status == GuestThreadState64::terminated ||
        thread->status == GuestThreadState64::failed) releaseStack(*thread);
    error = 0U;
    return true;
}
std::uint32_t GuestThreadScheduler64::currentThreadId() const noexcept { return currentThreadId_; }
std::uint32_t GuestThreadScheduler64::primaryThreadId() const noexcept { return primaryThreadId_; }
std::size_t GuestThreadScheduler64::threadCount() const noexcept {
    return static_cast<std::size_t>(std::count_if(threads_.begin(), threads_.end(),
        [](const Thread& t) { return t.handleOpen; }));
}
bool GuestThreadScheduler64::shutdown(std::string& error) noexcept {
    error.clear();
    if (shutdown_) {
        if (!shutdownSucceeded_) {
            error = "x64 scheduler shutdown previously failed during thread detach";
        }
        return shutdownSucceeded_;
    }
    shutdown_ = true;
    cancelPrimaryWait();
    bool success = true;
    for (auto& thread : threads_) {
        if (thread.lifecycleAttached) {
            thread.lifecycleAttached = false;
            if (threadTerminatedCallback_) {
                std::string detachError;
                bool detached = false;
                try {
                    detached = threadTerminatedCallback_(thread.id, thread.state, detachError);
                } catch (...) {
                    detachError = "x64 thread detach callback raised an exception during shutdown";
                }
                if (!detached) {
                    success = false;
                    if (error.empty()) error = detachError.empty()
                        ? "x64 thread TLS detach failed during scheduler shutdown"
                        : std::move(detachError);
                }
            }
        }
        thread.waitingOnThreadId = 0U;
        if (thread.status == GuestThreadState64::ready ||
            thread.status == GuestThreadState64::running ||
            thread.status == GuestThreadState64::blocked) {
            thread.status = GuestThreadState64::failed;
            thread.exitCode = 1U;
            thread.error = "x64 guest thread stopped during scheduler shutdown";
        }
    }
    currentThreadId_ = primaryThreadId_;
    if (!success) {
        // Preserve every worker stack until all detach hooks have succeeded.
        // The process owner must retain the guest address space on this error.
        return false;
    }
    for (auto& thread : threads_) {
        releaseStack(thread);
    }
    shutdownSucceeded_ = true;
    return true;
}
void GuestThreadScheduler64::setCurrentThreadChangedCallback(std::function<void(std::uint32_t)> callback) {
    currentThreadChangedCallback_ = std::move(callback);
}
void GuestThreadScheduler64::setCurrentThreadContextChangedCallback(
    std::function<void(std::uint32_t, std::uint64_t)> callback) {
    currentThreadContextChangedCallback_ = std::move(callback);
}
void GuestThreadScheduler64::setThreadCreatedCallback(
    std::function<bool(std::uint32_t, std::uint64_t, std::uint64_t,
                       cpu::CpuState64&, std::uint32_t&)> callback) {
    threadCreatedCallback_ = std::move(callback);
}
void GuestThreadScheduler64::setThreadTerminatedCallback(
    std::function<bool(std::uint32_t, cpu::CpuState64&, std::string&)> callback) {
    threadTerminatedCallback_ = std::move(callback);
}
} // namespace wincompat::runtime
