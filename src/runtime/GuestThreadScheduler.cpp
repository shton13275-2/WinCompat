#include "wincompat/runtime/GuestThreadScheduler.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <thread>
#include <utility>

namespace wincompat::runtime {
namespace {

constexpr std::uint32_t kPageSize = 4096U;
constexpr std::uint32_t kMinimumStackSize = 4096U;
constexpr std::uint32_t kMaximumStackSize = 1024U * 1024U;
constexpr std::size_t kMaximumGuestThreads = 64U;
constexpr std::size_t kMaximumExecutableRegions = 4096U;

std::uint32_t alignUp(std::uint32_t value, std::uint32_t alignment) noexcept {
    const auto aligned =
        (static_cast<std::uint64_t>(value) + alignment - 1U) /
        alignment * alignment;
    return aligned > std::numeric_limits<std::uint32_t>::max()
        ? 0U
        : static_cast<std::uint32_t>(aligned);
}

bool isFinished(GuestThreadState32 state) noexcept {
    return state == GuestThreadState32::terminated ||
           state == GuestThreadState32::failed;
}

} // namespace

GuestThreadScheduler32::GuestThreadScheduler32(
    cpu::Memory32& memory,
    const GuestApiDispatcher& dispatcher,
    std::span<const GuestCodeRegion32> codeRegions,
    std::uint32_t primaryThreadId,
    std::uint32_t defaultStackSize,
    std::uint32_t firstStackBase)
    : memory_(&memory),
      dispatcher_(&dispatcher),
      nextStackBase_(firstStackBase),
      currentThreadId_(primaryThreadId == 0U ? 1U : primaryThreadId),
      primaryThreadId_(primaryThreadId == 0U ? 1U : primaryThreadId) {
    if (codeRegions.empty() ||
        codeRegions.size() > kMaximumExecutableRegions) {
        initializationError_ =
            "Scheduler requires between one and 4096 executable guest regions";
        return;
    }

    try {
        codeRegions_.assign(codeRegions.begin(), codeRegions.end());
    } catch (...) {
        initializationError_ = "Could not copy executable guest regions";
        return;
    }

    for (std::size_t index = 0U; index < codeRegions_.size(); ++index) {
        const auto& region = codeRegions_[index];
        const auto end =
            static_cast<std::uint64_t>(region.base) + region.size;
        if (region.size == 0U ||
            end > std::numeric_limits<std::uint32_t>::max() ||
            !memory.canExecute(region.base, region.size)) {
            initializationError_ =
                "A scheduler code region is not mapped executable memory";
            return;
        }
        for (std::size_t other = 0U; other < index; ++other) {
            const auto& previous = codeRegions_[other];
            const auto previousEnd =
                static_cast<std::uint64_t>(previous.base) + previous.size;
            if (static_cast<std::uint64_t>(region.base) < previousEnd &&
                static_cast<std::uint64_t>(previous.base) < end) {
                initializationError_ =
                    "Scheduler executable guest regions overlap";
                return;
            }
        }
    }

    const auto alignedStackSize = alignUp(
        std::max(defaultStackSize, kMinimumStackSize), kPageSize);
    if (alignedStackSize == 0U ||
        alignedStackSize > kMaximumStackSize ||
        (firstStackBase % kPageSize) != 0U) {
        initializationError_ = "Default thread stack configuration is invalid";
        return;
    }
    defaultStackSize_ = alignedStackSize;
    valid_ = true;
}

GuestThreadScheduler32::~GuestThreadScheduler32() {
    for (auto& thread : threads_) {
        releaseStack(thread);
    }
}

bool GuestThreadScheduler32::valid() const noexcept {
    return valid_;
}

const std::string& GuestThreadScheduler32::initializationError() const noexcept {
    return initializationError_;
}

bool GuestThreadScheduler32::isExecutableAddress(
    std::uint32_t address) const noexcept {
    for (const auto& region : codeRegions_) {
        const auto end =
            static_cast<std::uint64_t>(region.base) + region.size;
        if (address >= region.base &&
            static_cast<std::uint64_t>(address) < end) {
            return true;
        }
    }
    return false;
}

bool GuestThreadScheduler32::createThread(
    std::uint32_t startAddress,
    std::uint32_t parameter,
    std::uint32_t& threadHandle,
    std::uint32_t& error,
    std::uint32_t stackSize) {
    threadHandle = 0U;
    error = 0U;
    if (!valid_ || memory_ == nullptr || dispatcher_ == nullptr) {
        error = kGuestErrorInvalidParameter;
        return false;
    }
    if (!isExecutableAddress(startAddress)) {
        error = kGuestErrorInvalidParameter;
        return false;
    }

    std::size_t openCount = 0U;
    for (const auto& thread : threads_) {
        if (thread.handleOpen) {
            ++openCount;
        }
    }
    if (openCount >= kMaximumGuestThreads) {
        error = kGuestErrorNotEnoughMemory;
        return false;
    }

    const auto requestedStackSize = stackSize == 0U
        ? defaultStackSize_
        : alignUp(std::max(stackSize, kMinimumStackSize), kPageSize);
    if (requestedStackSize == 0U ||
        requestedStackSize > kMaximumStackSize) {
        error = kGuestErrorInvalidParameter;
        return false;
    }

    std::unique_ptr<cpu::Stack32> stack;
    std::uint32_t stackBase = 0U;
    constexpr std::size_t kMaximumStackAllocationAttempts = 32U;
    for (std::size_t attempt = 0U;
         attempt < kMaximumStackAllocationAttempts; ++attempt) {
        const auto candidate = alignUp(nextStackBase_, kPageSize);
        const auto next = static_cast<std::uint64_t>(candidate) +
            requestedStackSize + kPageSize;
        if (candidate == 0U ||
            next > std::numeric_limits<std::uint32_t>::max()) {
            break;
        }
        nextStackBase_ = static_cast<std::uint32_t>(next);
        try {
            auto candidateStack =
                std::make_unique<cpu::Stack32>(
                    *memory_, candidate, requestedStackSize);
            if (candidateStack->valid()) {
                stackBase = candidate;
                stack = std::move(candidateStack);
                break;
            }
        } catch (...) {
            error = kGuestErrorNotEnoughMemory;
            return false;
        }
    }
    if (!stack || stackBase == 0U) {
        error = kGuestErrorNotEnoughMemory;
        return false;
    }

    if (!stack->push32(parameter) ||
        !stack->push32(kGuestThreadReturnAddress)) {
        stack.reset();
        static_cast<void>(memory_->unmap(stackBase, requestedStackSize));
        error = kGuestErrorNotEnoughMemory;
        return false;
    }

    auto candidateId = nextThreadId_++;
    if (candidateId == 0U || candidateId == primaryThreadId_ ||
        findThread(candidateId) != nullptr) {
        candidateId = nextThreadId_++;
    }
    if (nextThreadId_ == 0U) {
        nextThreadId_ = 2U;
    }

    try {
        Thread thread{};
        thread.id = candidateId;
        thread.stackBase = stackBase;
        thread.stackSize = requestedStackSize;
        thread.stack = std::move(stack);
        thread.cpuState.eip = startAddress;
        thread.cpuState.registers[
            static_cast<std::size_t>(cpu::Register32::esp)] =
            thread.stack->stackPointer();
        threads_.push_back(std::move(thread));
    } catch (...) {
        stack.reset();
        static_cast<void>(memory_->unmap(stackBase, requestedStackSize));
        error = kGuestErrorNotEnoughMemory;
        return false;
    }

    if (threadCreatedCallback_) {
        bool created = false;
        try {
            created = threadCreatedCallback_(
                candidateId, stackBase,
                stackBase + requestedStackSize, error);
        } catch (...) {
            error = kGuestErrorNotEnoughMemory;
        }
        if (!created) {
            if (!threads_.empty() && threads_.back().id == candidateId) {
                releaseStack(threads_.back());
                threads_.pop_back();
            }
            if (error == 0U) {
                error = kGuestErrorNotEnoughMemory;
            }
            return false;
        }
    }

    threadHandle = candidateId;
    return true;
}

GuestThreadScheduler32::Thread* GuestThreadScheduler32::findThread(
    std::uint32_t id) noexcept {
    const auto found = std::find_if(
        threads_.begin(), threads_.end(),
        [id](const Thread& thread) { return thread.id == id; });
    return found == threads_.end() ? nullptr : &*found;
}

const GuestThreadScheduler32::Thread* GuestThreadScheduler32::findThread(
    std::uint32_t id) const noexcept {
    const auto found = std::find_if(
        threads_.begin(), threads_.end(),
        [id](const Thread& thread) { return thread.id == id; });
    return found == threads_.end() ? nullptr : &*found;
}

void GuestThreadScheduler32::releaseStack(Thread& thread) noexcept {
    if (thread.stack) {
        thread.stack.reset();
        if (memory_ != nullptr && thread.stackBase != 0U &&
            thread.stackSize != 0U) {
            static_cast<void>(
                memory_->unmap(thread.stackBase, thread.stackSize));
        }
    }
}

void GuestThreadScheduler32::notifyCurrentThreadChanged() noexcept {
    if (!currentThreadChangedCallback_) {
        return;
    }
    try {
        currentThreadChangedCallback_(currentThreadId_);
    } catch (...) {
        // A callback must never unwind guest execution.
    }
}

void GuestThreadScheduler32::notifyThreadTerminated(
    std::uint32_t threadId) noexcept {
    // TLS belongs to the thread, not its handle. Drop it as soon as the
    // execution context terminates even when the guest still holds a handle.
    tlsValuesByThread_.erase(threadId);
    if (!threadTerminatedCallback_) {
        return;
    }
    try {
        threadTerminatedCallback_(threadId);
    } catch (...) {
        // A callback must never unwind guest execution.
    }
}

bool GuestThreadScheduler32::yieldCurrentThread(
    std::uint64_t instructionBudget,
    bool& anotherThreadRan) {
    anotherThreadRan = false;
    if (!valid_ || instructionBudget == 0U) {
        return false;
    }

    const auto yieldingThreadId = currentThreadId_;
    auto* yieldingThread = yieldingThreadId == primaryThreadId_
        ? nullptr
        : findThread(yieldingThreadId);
    const auto previousState = yieldingThread != nullptr
        ? yieldingThread->state
        : GuestThreadState32::ready;
    if (yieldingThread != nullptr &&
        yieldingThread->state == GuestThreadState32::running) {
        yieldingThread->state = GuestThreadState32::waiting;
    }

    const auto step = runNextQuantum(instructionBudget);
    if (yieldingThread != nullptr &&
        yieldingThread->state == GuestThreadState32::waiting) {
        yieldingThread->state = previousState;
    }

    currentThreadId_ = yieldingThreadId;
    notifyCurrentThreadChanged();
    anotherThreadRan =
        step.ranThread && step.threadId != yieldingThreadId;
    return true;
}

bool GuestThreadScheduler32::sleepCurrentThread(
    std::uint32_t milliseconds,
    std::uint64_t totalInstructionBudget) {
    if (!valid_ || milliseconds == kGuestInfiniteWait) {
        return false;
    }
    if (milliseconds == 0U) {
        bool anotherThreadRan = false;
        return yieldCurrentThread(
            std::max<std::uint64_t>(totalInstructionBudget, 1U),
            anotherThreadRan);
    }

    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() +
        std::chrono::milliseconds(milliseconds);
    const auto sleepingThreadId = currentThreadId_;
    auto* sleepingThread = sleepingThreadId == primaryThreadId_
        ? nullptr
        : findThread(sleepingThreadId);
    const auto previousState = sleepingThread != nullptr
        ? sleepingThread->state
        : GuestThreadState32::ready;
    if (sleepingThread != nullptr &&
        sleepingThread->state == GuestThreadState32::running) {
        sleepingThread->state = GuestThreadState32::waiting;
    }

    std::uint64_t executed = 0U;
    while (Clock::now() < deadline) {
        if (executed < totalInstructionBudget) {
            const auto remaining = totalInstructionBudget - executed;
            const auto step = runNextQuantum(
                std::min<std::uint64_t>(remaining, 1000U));
            if (step.ranThread) {
                executed += std::max<std::uint64_t>(
                    step.instructionsExecuted, 1U);
                continue;
            }
        }

        // There is no runnable guest work. Sleep until the requested deadline
        // instead of busy-spinning on the host CPU.
        std::this_thread::sleep_until(deadline);
    }

    if (sleepingThread != nullptr &&
        sleepingThread->state == GuestThreadState32::waiting) {
        sleepingThread->state = previousState;
    }
    currentThreadId_ = sleepingThreadId;
    notifyCurrentThreadChanged();
    return true;
}


bool GuestThreadScheduler32::queueUserApc(
    std::uint32_t threadHandle,
    std::uint32_t callbackAddress,
    std::uint32_t data,
    std::uint32_t& error) {
    error = 0U;
    if (!valid_ || !isExecutableAddress(callbackAddress)) {
        error = kGuestErrorInvalidParameter;
        return false;
    }

    auto* thread = findThread(threadHandle);
    if (thread == nullptr || !thread->handleOpen ||
        isFinished(thread->state)) {
        error = kGuestErrorInvalidHandle;
        return false;
    }

    constexpr std::size_t kMaximumPendingApcsPerThread = 64U;
    if (thread->pendingApcs.size() >= kMaximumPendingApcsPerThread) {
        error = kGuestErrorNotEnoughMemory;
        return false;
    }
    try {
        thread->pendingApcs.push_back(
            PendingApc{callbackAddress, data});
    } catch (...) {
        error = kGuestErrorNotEnoughMemory;
        return false;
    }
    return true;
}

bool GuestThreadScheduler32::deliverNextUserApc(
    cpu::CpuState32& state,
    cpu::Stack32& stack,
    bool& delivered) {
    delivered = false;
    if (!valid_ || memory_ == nullptr || dispatcher_ == nullptr ||
        !stack.valid() || !stack.usesMemory(*memory_)) {
        return false;
    }

    auto* thread = findThread(currentThreadId_);
    if (thread == nullptr || thread->pendingApcs.empty()) {
        return true;
    }

    const auto apc = thread->pendingApcs.front();
    thread->pendingApcs.pop_front();
    if (!isExecutableAddress(apc.callbackAddress)) {
        return false;
    }

    const auto originalStackPointer = stack.stackPointer();
    if (!stack.push32(apc.data) ||
        !stack.push32(kGuestApcReturnAddress)) {
        static_cast<void>(stack.setStackPointer(originalStackPointer));
        return false;
    }

    auto apcState = state;
    apcState.eip = apc.callbackAddress;
    apcState.registers[
        static_cast<std::size_t>(cpu::Register32::esp)] =
        stack.stackPointer();

    constexpr std::uint64_t kApcInstructionBudget = 100000U;
    const auto execution = run32WithApiDispatch(
        *memory_, stack, codeRegions_, apcState, *dispatcher_,
        kGuestApcReturnAddress, kApcInstructionBudget);
    const bool stackRestored =
        stack.setStackPointer(originalStackPointer);
    if (!stackRestored || !execution.completed()) {
        return false;
    }

    delivered = true;
    return true;
}

bool GuestThreadScheduler32::sleepCurrentThreadEx(
    cpu::CpuState32& state,
    cpu::Stack32& stack,
    std::uint32_t milliseconds,
    bool alertable,
    std::uint64_t totalInstructionBudget,
    bool& ioCompletion) {
    ioCompletion = false;
    if (!valid_ || milliseconds == kGuestInfiniteWait) {
        return false;
    }

    const auto sleepingThreadId = currentThreadId_;
    if (alertable && sleepingThreadId == primaryThreadId_) {
        // The primary process thread is owned by the process runner and does
        // not yet have scheduler-owned CPU/stack state for APC delivery.
        return false;
    }

    const auto deliverIfQueued = [&]() {
        if (!alertable) {
            return true;
        }
        bool delivered = false;
        if (!deliverNextUserApc(state, stack, delivered)) {
            return false;
        }
        if (delivered) {
            ioCompletion = true;
        }
        return true;
    };

    if (!deliverIfQueued()) {
        return false;
    }
    if (ioCompletion) {
        return true;
    }

    if (milliseconds == 0U) {
        bool anotherThreadRan = false;
        if (!yieldCurrentThread(
                std::max<std::uint64_t>(totalInstructionBudget, 1U),
                anotherThreadRan)) {
            return false;
        }
        return deliverIfQueued();
    }

    auto* sleepingThread = findThread(sleepingThreadId);
    const auto previousState = sleepingThread != nullptr
        ? sleepingThread->state
        : GuestThreadState32::ready;
    if (sleepingThread != nullptr &&
        sleepingThread->state == GuestThreadState32::running) {
        sleepingThread->state = GuestThreadState32::waiting;
    }

    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() +
        std::chrono::milliseconds(milliseconds);
    std::uint64_t executed = 0U;
    while (Clock::now() < deadline) {
        if (!deliverIfQueued()) {
            if (sleepingThread != nullptr) {
                sleepingThread->state = previousState;
            }
            currentThreadId_ = sleepingThreadId;
            notifyCurrentThreadChanged();
            return false;
        }
        if (ioCompletion) {
            break;
        }

        if (executed < totalInstructionBudget) {
            const auto remaining = totalInstructionBudget - executed;
            const auto step = runNextQuantum(
                std::min<std::uint64_t>(remaining, 1000U));
            if (step.ranThread) {
                executed += std::max<std::uint64_t>(
                    step.instructionsExecuted, 1U);
                continue;
            }
        }

        // No runnable guest work remains; wait for the monotonic deadline
        // without consuming host CPU in a polling loop.
        std::this_thread::sleep_until(deadline);
    }

    if (!ioCompletion && !deliverIfQueued()) {
        if (sleepingThread != nullptr) {
            sleepingThread->state = previousState;
        }
        currentThreadId_ = sleepingThreadId;
        notifyCurrentThreadChanged();
        return false;
    }
    if (sleepingThread != nullptr &&
        sleepingThread->state == GuestThreadState32::waiting) {
        sleepingThread->state = previousState;
    }
    currentThreadId_ = sleepingThreadId;
    notifyCurrentThreadChanged();
    return true;
}

GuestThreadStep32 GuestThreadScheduler32::runNextQuantum(
    std::uint64_t instructionBudget) {
    GuestThreadStep32 step{};
    if (!valid_ || instructionBudget == 0U || threads_.empty() ||
        dispatcher_->processTerminationRequested()) {
        return step;
    }

    std::size_t selected = threads_.size();
    for (std::size_t offset = 0U; offset < threads_.size(); ++offset) {
        const auto index = (nextThreadIndex_ + offset) % threads_.size();
        if (threads_[index].state == GuestThreadState32::ready &&
            threads_[index].stack) {
            selected = index;
            break;
        }
    }
    if (selected == threads_.size()) {
        return step;
    }

    auto& thread = threads_[selected];
    const auto previousThreadId = currentThreadId_;
    thread.state = GuestThreadState32::running;
    currentThreadId_ = thread.id;
    notifyCurrentThreadChanged();

    cpu::ExecutionResult execution{};
    try {
        execution = run32WithApiDispatch(
            *memory_, *thread.stack, codeRegions_, thread.cpuState,
            *dispatcher_, kGuestThreadReturnAddress, instructionBudget);
    } catch (...) {
        execution.state = thread.cpuState;
        execution.reason = cpu::StopReason::invalidState;
        execution.error = "Guest thread execution raised an exception";
    }

    if (execution.reason == cpu::StopReason::memoryAccessViolation &&
        execution.memoryFault.has_value() && threadFaultHandler_) {
        try {
            static_cast<void>(threadFaultHandler_(
                thread.id, execution, *thread.stack, instructionBudget));
        } catch (...) {
            execution.reason = cpu::StopReason::invalidState;
            execution.error = "Child-thread exception dispatch raised an exception";
        }
    }

    thread.cpuState = execution.state;
    thread.instructionsExecuted += execution.instructionsExecuted;
    step.ranThread = true;
    step.threadId = thread.id;
    step.instructionsExecuted = execution.instructionsExecuted;

    if (dispatcher_->processTerminationRequested()) {
        const auto processExitCode = dispatcher_->processExitCode();
        for (auto& processThread : threads_) {
            if (isFinished(processThread.state)) {
                continue;
            }
            processThread.state = GuestThreadState32::terminated;
            processThread.exitCode = processExitCode;
            processThread.error.clear();
            notifyThreadTerminated(processThread.id);
            if (!processThread.handleOpen) {
                releaseStack(processThread);
            }
        }
    } else if (execution.completed()) {
        thread.state = GuestThreadState32::terminated;
        thread.exitCode = execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::eax)];
        notifyThreadTerminated(thread.id);
        if (!thread.handleOpen) {
            releaseStack(thread);
        }
    } else if (execution.reason == cpu::StopReason::instructionLimit) {
        thread.state = GuestThreadState32::ready;
    } else {
        thread.state = GuestThreadState32::failed;
        thread.exitCode = 0U;
        thread.error = execution.error.empty()
            ? "Guest thread execution failed"
            : execution.error;
        notifyThreadTerminated(thread.id);
        if (!thread.handleOpen) {
            releaseStack(thread);
        }
    }

    step.state = thread.state;
    step.error = thread.error;
    nextThreadIndex_ = (selected + 1U) % threads_.size();

    currentThreadId_ = previousThreadId;
    notifyCurrentThreadChanged();
    return step;
}

bool GuestThreadScheduler32::runUntilCondition(
    const std::function<bool()>& condition,
    std::uint64_t totalInstructionBudget,
    bool& conditionSatisfied) {
    conditionSatisfied = false;
    if (!valid_ || !condition) {
        return false;
    }

    const auto evaluateCondition = [&condition]() noexcept {
        try {
            return condition();
        } catch (...) {
            return false;
        }
    };
    if (evaluateCondition()) {
        conditionSatisfied = true;
        return true;
    }

    const auto waiterId = currentThreadId_;
    auto* waiter = waiterId == primaryThreadId_
        ? nullptr
        : findThread(waiterId);
    const auto previousWaiterState =
        waiter != nullptr ? waiter->state : GuestThreadState32::ready;
    if (waiter != nullptr &&
        waiter->state == GuestThreadState32::running) {
        waiter->state = GuestThreadState32::waiting;
    }

    std::uint64_t executed = 0U;
    while (executed < totalInstructionBudget) {
        if (evaluateCondition()) {
            conditionSatisfied = true;
            break;
        }

        const auto remaining = totalInstructionBudget - executed;
        const auto step = runNextQuantum(
            std::min<std::uint64_t>(remaining, 1000U));
        if (!step.ranThread || step.instructionsExecuted == 0U) {
            break;
        }
        executed += step.instructionsExecuted;
    }

    if (evaluateCondition()) {
        conditionSatisfied = true;
    }
    if (waiter != nullptr &&
        waiter->state == GuestThreadState32::waiting) {
        waiter->state = previousWaiterState;
    }
    currentThreadId_ = waiterId;
    notifyCurrentThreadChanged();
    return true;
}

bool GuestThreadScheduler32::runUntilConditionFor(
    const std::function<bool()>& condition,
    std::uint32_t timeoutMilliseconds,
    std::uint64_t totalInstructionBudget,
    bool& conditionSatisfied) {
    conditionSatisfied = false;
    if (!valid_ || !condition ||
        timeoutMilliseconds == kGuestInfiniteWait) {
        return false;
    }

    const auto evaluateCondition = [&condition]() noexcept {
        try {
            return condition();
        } catch (...) {
            return false;
        }
    };
    if (evaluateCondition()) {
        conditionSatisfied = true;
        return true;
    }
    if (timeoutMilliseconds == 0U) {
        return true;
    }

    const auto waiterId = currentThreadId_;
    auto* waiter = waiterId == primaryThreadId_
        ? nullptr
        : findThread(waiterId);
    const auto previousWaiterState =
        waiter != nullptr ? waiter->state : GuestThreadState32::ready;
    if (waiter != nullptr &&
        waiter->state == GuestThreadState32::running) {
        waiter->state = GuestThreadState32::waiting;
    }

    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() +
        std::chrono::milliseconds(timeoutMilliseconds);
    std::uint64_t executed = 0U;
    while (Clock::now() < deadline) {
        if (evaluateCondition()) {
            conditionSatisfied = true;
            break;
        }

        if (executed < totalInstructionBudget) {
            const auto remaining = totalInstructionBudget - executed;
            const auto step = runNextQuantum(
                std::min<std::uint64_t>(remaining, 1000U));
            if (step.ranThread) {
                executed += std::max<std::uint64_t>(
                    step.instructionsExecuted, 1U);
                continue;
            }
        }

        // No guest thread can make progress, or the instruction budget has
        // been used. Wait out the remainder of the real timeout without
        // consuming host CPU in a polling loop.
        std::this_thread::sleep_until(deadline);
    }

    if (evaluateCondition()) {
        conditionSatisfied = true;
    }
    if (waiter != nullptr &&
        waiter->state == GuestThreadState32::waiting) {
        waiter->state = previousWaiterState;
    }
    currentThreadId_ = waiterId;
    notifyCurrentThreadChanged();
    return true;
}

bool GuestThreadScheduler32::runUntilConditionAlertableFor(
    const std::function<bool()>& condition,
    std::uint32_t timeoutMilliseconds,
    std::uint64_t totalInstructionBudget,
    cpu::CpuState32& state,
    cpu::Stack32& stack,
    bool& conditionSatisfied,
    bool& ioCompletion) {
    conditionSatisfied = false;
    ioCompletion = false;
    if (!valid_ || !condition ||
        currentThreadId_ == primaryThreadId_ ||
        !stack.valid() || !stack.usesMemory(*memory_)) {
        return false;
    }

    const auto waiterId = currentThreadId_;
    const auto* initialWaiter = findThread(waiterId);
    if (initialWaiter == nullptr || !initialWaiter->handleOpen ||
        initialWaiter->stack.get() != &stack ||
        isFinished(initialWaiter->state)) {
        return false;
    }
    const auto previousWaiterState = initialWaiter->state;

    const auto evaluateCondition = [&condition]() noexcept {
        try {
            return condition();
        } catch (...) {
            return false;
        }
    };
    const auto dispatchPendingApc = [&]() {
        auto* waiter = findThread(waiterId);
        if (waiter == nullptr || !waiter->handleOpen ||
            isFinished(waiter->state)) {
            return false;
        }
        const bool restoreWaitingState =
            waiter->state == GuestThreadState32::waiting;
        if (restoreWaitingState) {
            waiter->state = GuestThreadState32::running;
        }

        bool delivered = false;
        const bool dispatched = deliverNextUserApc(state, stack, delivered);

        // The APC may call CreateThread, which can reallocate threads_. Always
        // reacquire the waiter by ID instead of retaining a vector element
        // pointer across guest callback execution.
        waiter = findThread(waiterId);
        if (waiter == nullptr || !waiter->handleOpen) {
            return false;
        }
        if (restoreWaitingState &&
            waiter->state == GuestThreadState32::running) {
            waiter->state = GuestThreadState32::waiting;
        }
        if (!dispatched) {
            return false;
        }
        ioCompletion = delivered;
        return true;
    };
    const auto restoreWaiter = [&]() {
        auto* waiter = findThread(waiterId);
        if (waiter != nullptr && waiter->state == GuestThreadState32::waiting) {
            waiter->state = previousWaiterState;
        }
        currentThreadId_ = waiterId;
        notifyCurrentThreadChanged();
    };

    auto* waiter = findThread(waiterId);
    if (waiter == nullptr) {
        return false;
    }
    if (waiter->state == GuestThreadState32::running) {
        waiter->state = GuestThreadState32::waiting;
    }
    if (!dispatchPendingApc()) {
        restoreWaiter();
        return false;
    }
    if (ioCompletion) {
        restoreWaiter();
        return true;
    }
    if (evaluateCondition()) {
        conditionSatisfied = true;
        restoreWaiter();
        return true;
    }
    if (timeoutMilliseconds == 0U) {
        restoreWaiter();
        return true;
    }

    const bool finiteTimeout = timeoutMilliseconds != kGuestInfiniteWait;
    using Clock = std::chrono::steady_clock;
    const auto deadline = finiteTimeout
        ? Clock::now() + std::chrono::milliseconds(timeoutMilliseconds)
        : Clock::time_point::max();
    std::uint64_t executed = 0U;
    while (!finiteTimeout || Clock::now() < deadline) {
        if (!dispatchPendingApc()) {
            restoreWaiter();
            return false;
        }
        if (ioCompletion) {
            break;
        }
        if (evaluateCondition()) {
            conditionSatisfied = true;
            break;
        }

        if (executed < totalInstructionBudget) {
            const auto remaining = totalInstructionBudget - executed;
            const auto step = runNextQuantum(
                std::min<std::uint64_t>(remaining, 1000U));
            if (step.ranThread) {
                executed += std::max<std::uint64_t>(
                    step.instructionsExecuted, 1U);
                continue;
            }
        }

        if (!finiteTimeout) {
            break;
        }
        // No runnable guest work remains, or the instruction budget has been
        // used. Wait for the real deadline without spinning on the host CPU.
        std::this_thread::sleep_until(deadline);
    }

    if (!ioCompletion && !dispatchPendingApc()) {
        restoreWaiter();
        return false;
    }
    if (!ioCompletion && evaluateCondition()) {
        conditionSatisfied = true;
    }
    restoreWaiter();
    return true;
}

bool GuestThreadScheduler32::waitForThread(
    std::uint32_t threadHandle,
    std::uint32_t timeoutMilliseconds,
    std::uint64_t totalInstructionBudget,
    bool& signaled,
    std::uint32_t& error) {
    signaled = false;
    error = 0U;
    const auto* initialTarget = findThread(threadHandle);
    if (initialTarget == nullptr || !initialTarget->handleOpen) {
        error = kGuestErrorInvalidHandle;
        return false;
    }
    if (isFinished(initialTarget->state)) {
        signaled = true;
        return true;
    }
    if (timeoutMilliseconds == 0U) {
        return true;
    }

    const auto targetFinishedOrClosed = [this, threadHandle]() {
        const auto* target = findThread(threadHandle);
        return target == nullptr || !target->handleOpen ||
            isFinished(target->state);
    };
    bool conditionSatisfied = false;
    const bool waitSucceeded =
        timeoutMilliseconds == kGuestInfiniteWait
            ? runUntilCondition(
                  targetFinishedOrClosed,
                  totalInstructionBudget,
                  conditionSatisfied)
            : runUntilConditionFor(
                  targetFinishedOrClosed,
                  timeoutMilliseconds,
                  totalInstructionBudget,
                  conditionSatisfied);
    if (!waitSucceeded) {
        error = kGuestErrorInvalidParameter;
        return false;
    }

    const auto* target = findThread(threadHandle);
    if (target == nullptr || !target->handleOpen) {
        error = kGuestErrorInvalidHandle;
        return false;
    }
    signaled = isFinished(target->state);
    return true;
}

bool GuestThreadScheduler32::getThreadInfo(
    std::uint32_t threadHandle,
    GuestThreadInfo32& info,
    std::uint32_t& error) const noexcept {
    error = 0U;
    const auto* thread = findThread(threadHandle);
    if (thread == nullptr || !thread->handleOpen) {
        error = kGuestErrorInvalidHandle;
        return false;
    }
    info.threadId = thread->id;
    info.state = thread->state;
    info.exitCode = isFinished(thread->state)
        ? thread->exitCode
        : kGuestStillActive;
    info.instructionsExecuted = thread->instructionsExecuted;
    info.handleOpen = thread->handleOpen;
    info.error = thread->error;
    return true;
}

bool GuestThreadScheduler32::closeThread(
    std::uint32_t threadHandle,
    std::uint32_t& error) noexcept {
    error = 0U;
    auto* thread = findThread(threadHandle);
    if (thread == nullptr || !thread->handleOpen) {
        error = kGuestErrorInvalidHandle;
        return false;
    }
    thread->handleOpen = false;
    if (isFinished(thread->state)) {
        releaseStack(*thread);
    }
    return true;
}

bool GuestThreadScheduler32::allocateTlsIndex(
    std::uint32_t& index) noexcept {
    index = kGuestTlsOutOfIndexes;
    for (std::size_t slot = 0U; slot < tlsIndexAllocated_.size(); ++slot) {
        if (!tlsIndexAllocated_[slot]) {
            tlsIndexAllocated_[slot] = true;
            index = static_cast<std::uint32_t>(slot);
            return true;
        }
    }
    return false;
}

bool GuestThreadScheduler32::freeTlsIndex(
    std::uint32_t index) noexcept {
    if (index >= tlsIndexAllocated_.size() || !tlsIndexAllocated_[index]) {
        return false;
    }
    tlsIndexAllocated_[index] = false;
    for (auto& [threadId, values] : tlsValuesByThread_) {
        const auto found = values.find(index);
        if (found == values.end()) {
            continue;
        }
        if (tlsValueChangedCallback_) {
            try {
                tlsValueChangedCallback_(threadId, index, 0U);
            } catch (...) {
                // TLS release must not unwind through a guest API.
            }
        }
        values.erase(found);
    }
    return true;
}

bool GuestThreadScheduler32::getTlsValue(
    std::uint32_t index, std::uint32_t& value) const noexcept {
    value = 0U;
    if (index >= tlsIndexAllocated_.size() || !tlsIndexAllocated_[index]) {
        return false;
    }
    const auto thread = tlsValuesByThread_.find(currentThreadId_);
    if (thread == tlsValuesByThread_.end()) {
        return true;
    }
    const auto found = thread->second.find(index);
    if (found != thread->second.end()) {
        value = found->second;
    }
    return true;
}

bool GuestThreadScheduler32::setTlsValue(
    std::uint32_t index, std::uint32_t value) noexcept {
    if (index >= tlsIndexAllocated_.size() || !tlsIndexAllocated_[index]) {
        return false;
    }
    try {
        auto& values = tlsValuesByThread_[currentThreadId_];
        if (value == 0U) {
            values.erase(index);
        } else {
            values[index] = value;
        }
    } catch (...) {
        return false;
    }
    if (tlsValueChangedCallback_) {
        try {
            tlsValueChangedCallback_(currentThreadId_, index, value);
        } catch (...) {
            // Guest TLS storage remains valid even if the TEB mirror fails.
        }
    }
    return true;
}

void GuestThreadScheduler32::setTlsValueChangedCallback(
    std::function<void(std::uint32_t, std::uint32_t, std::uint32_t)> callback) {
    tlsValueChangedCallback_ = std::move(callback);
}

std::uint32_t GuestThreadScheduler32::currentThreadId() const noexcept {
    return currentThreadId_;
}

std::uint32_t GuestThreadScheduler32::primaryThreadId() const noexcept {
    return primaryThreadId_;
}

std::size_t GuestThreadScheduler32::threadCount() const noexcept {
    return static_cast<std::size_t>(std::count_if(
        threads_.begin(), threads_.end(),
        [](const Thread& thread) { return thread.handleOpen; }));
}

bool GuestThreadScheduler32::setThreadFsBase(
    std::uint32_t threadId, std::uint32_t fsBase) noexcept {
    if (threadId == 0U) {
        return false;
    }
    if (threadId == primaryThreadId_) {
        primaryFsBase_ = fsBase;
        return true;
    }
    auto* thread = findThread(threadId);
    if (thread == nullptr || isFinished(thread->state)) {
        return false;
    }
    thread->cpuState.fsBase = fsBase;
    return true;
}

std::uint32_t GuestThreadScheduler32::threadFsBase(
    std::uint32_t threadId) const noexcept {
    if (threadId == primaryThreadId_) {
        return primaryFsBase_;
    }
    const auto* thread = findThread(threadId);
    return thread == nullptr ? 0U : thread->cpuState.fsBase;
}

cpu::Stack32* GuestThreadScheduler32::threadStack(
    std::uint32_t threadId) noexcept {
    auto* thread = findThread(threadId);
    return thread == nullptr ? nullptr : thread->stack.get();
}

std::span<const GuestCodeRegion32>
GuestThreadScheduler32::executableRegions() const noexcept {
    return codeRegions_;
}

void GuestThreadScheduler32::setThreadFaultHandler(
    std::function<bool(
        std::uint32_t, cpu::ExecutionResult&, cpu::Stack32&, std::uint64_t)> callback) {
    threadFaultHandler_ = std::move(callback);
}

void GuestThreadScheduler32::setCurrentThreadChangedCallback(
    std::function<void(std::uint32_t)> callback) {
    currentThreadChangedCallback_ = std::move(callback);
    notifyCurrentThreadChanged();
}

void GuestThreadScheduler32::setThreadCreatedCallback(
    std::function<bool(
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t&)> callback) {
    threadCreatedCallback_ = std::move(callback);
}

void GuestThreadScheduler32::setThreadTerminatedCallback(
    std::function<void(std::uint32_t)> callback) {
    threadTerminatedCallback_ = std::move(callback);
}

} // namespace wincompat::runtime
