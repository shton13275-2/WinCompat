#include "wincompat/runtime/GuestProcessExecution64.hpp"

#include <limits>
#include <utility>
#include <vector>

namespace wincompat::runtime {

GuestProcessExecutionSession64::GuestProcessExecutionSession64(
    const GuestProcessStartupResult64& startup)
    : state_(startup.initialState) {
    const auto rsp = state_.registers[
        cpu::registerIndex(cpu::Register64::rsp)];
    if (!startup.success || state_.rip == 0U || state_.gsBase == 0U ||
        rsp == 0U) {
        initializationError_ = "Guest process startup state is incomplete";
        return;
    }
    valid_ = true;
}

bool GuestProcessExecutionSession64::valid() const noexcept {
    return valid_;
}

const cpu::CpuState64& GuestProcessExecutionSession64::cpuState() const noexcept {
    return state_;
}

std::uint64_t GuestProcessExecutionSession64::instructionsExecuted() const noexcept {
    return instructionsExecuted_;
}

void GuestProcessExecutionSession64::setReturnValue(std::uint64_t value) noexcept {
    if (!terminal_) {
        state_.registers[cpu::registerIndex(cpu::Register64::rax)] = value;
    }
}

GuestProcessExecutionStep64 GuestProcessExecutionSession64::runQuantum(
    cpu::Memory64& memory,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t exitAddress,
    std::uint64_t instructionBudget) {
    GuestProcessExecutionStep64 step{};
    step.execution.state = state_;
    if (!valid_ || terminal_ || exitAddress == 0U ||
        codeRegions.empty() || instructionBudget == 0U) {
        step.state = GuestProcessExecutionState64::failed;
        step.error = initializationError_.empty()
            ? "Guest process execution session cannot run"
            : initializationError_;
        step.execution.reason = cpu::StopReason64::invalidState;
        step.execution.error = step.error;
        terminal_ = true;
        return step;
    }

    auto execution = run64WithApiDispatch(
        memory, codeRegions, state_, dispatcher, exitAddress, instructionBudget);
    if (execution.instructionsExecuted >
        std::numeric_limits<std::uint64_t>::max() - instructionsExecuted_) {
        step.state = GuestProcessExecutionState64::failed;
        step.error = "Guest process instruction counter overflowed";
        step.execution = std::move(execution);
        step.execution.reason = cpu::StopReason64::invalidState;
        step.execution.error = step.error;
        terminal_ = true;
        return step;
    }

    state_ = execution.state;
    instructionsExecuted_ += execution.instructionsExecuted;
    step.execution = std::move(execution);

    if (step.execution.completed()) {
        step.state = GuestProcessExecutionState64::completed;
        step.exitCode = state_.registers[
            cpu::registerIndex(cpu::Register64::rax)];
        terminal_ = true;
        return step;
    }

    if (step.execution.reason == cpu::StopReason64::instructionLimit ||
        step.execution.reason == cpu::StopReason64::apiYielded) {
        step.state = GuestProcessExecutionState64::yielded;
        return step;
    }

    step.state = GuestProcessExecutionState64::failed;
    step.error = step.execution.error.empty()
        ? "Guest process execution failed"
        : step.execution.error;
    terminal_ = true;
    return step;
}


GuestProcessThreadCoordinator64::GuestProcessThreadCoordinator64(
    GuestProcessExecutionSession64& primary,
    GuestThreadScheduler64& workers,
    cpu::Memory64& memory,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t exitAddress)
    : primary_(&primary), workers_(&workers), memory_(&memory),
      dispatcher_(&dispatcher), exitAddress_(exitAddress) {
    if (!primary.valid() || !workers.valid() || codeRegions.empty() ||
        exitAddress == 0U) {
        initializationError_ = "Primary/worker coordinator configuration is invalid";
        return;
    }
    try {
        codeRegions_.assign(codeRegions.begin(), codeRegions.end());
    } catch (...) {
        initializationError_ = "Could not copy coordinator executable regions";
    }
}

bool GuestProcessThreadCoordinator64::advanceVirtualTime(
    std::uint64_t elapsedMilliseconds) noexcept {
    return !shutdown_ && workers_ != nullptr &&
        workers_->advanceVirtualTime(elapsedMilliseconds);
}

std::uint64_t GuestProcessThreadCoordinator64::virtualTimeMilliseconds() const noexcept {
    return workers_ == nullptr ? 0U : workers_->virtualTimeMilliseconds();
}

GuestProcessCoordinatorStep64 GuestProcessThreadCoordinator64::runNextQuantum(
    std::uint64_t instructionBudget) {
    GuestProcessCoordinatorStep64 step{};
    if (shutdown_ || !initializationError_.empty() || primary_ == nullptr ||
        workers_ == nullptr || memory_ == nullptr || dispatcher_ == nullptr ||
        instructionBudget == 0U) {
        step.primary.state = GuestProcessExecutionState64::failed;
        step.primary.error = initializationError_.empty()
            ? "Primary/worker coordinator cannot run"
            : initializationError_;
        return step;
    }

    if (workers_->primaryThreadBlocked()) {
        step.worker = workers_->runNextQuantum(instructionBudget);
        step.ranWorker = step.worker.ranThread;
        if (workers_->primaryThreadBlocked()) {
            step.primaryBlocked = true;
            if (!step.ranWorker) {
                if (workers_->nextWaitDeadlineMilliseconds(
                        step.nextWaitDeadlineMilliseconds)) {
                    step.waitingForVirtualTime = true;
                } else {
                    step.deadlocked = true;
                    step.error = "Primary is blocked and no worker is runnable";
                }
            }
            return step;
        }
    } else if (workerTurn_) {
        step.worker = workers_->runNextQuantum(instructionBudget);
        step.ranWorker = step.worker.ranThread;
        workerTurn_ = false;
        if (step.ranWorker) return step;
    }

    if (workers_->consumePrimaryThreadWake()) {
        // Completion and virtual timeout both publish an explicit Win32 result.
        primary_->setReturnValue(workers_->consumePrimaryThreadWakeResult());
    }

    step.ranPrimary = true;
    step.primary = primary_->runQuantum(
        *memory_, codeRegions_, *dispatcher_, exitAddress_, instructionBudget);
    step.primaryBlocked = workers_->primaryThreadBlocked();
    workerTurn_ = true;
    return step;
}

bool GuestProcessThreadCoordinator64::shutdown(std::string& error) noexcept {
    error.clear();
    if (shutdown_) return true;
    shutdown_ = true;
    workerTurn_ = false;
    if (workers_ == nullptr) {
        error = "Primary/worker coordinator has no scheduler";
        return false;
    }
    return workers_->shutdown(error);
}

GuestProcessExecutionResult64 executeGuestProcess64(
    cpu::Memory64& memory,
    const GuestProcessStartupResult64& startup,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t exitAddress,
    std::uint64_t instructionLimit) {
    GuestProcessExecutionResult64 result{};
    GuestProcessExecutionSession64 session(startup);
    if (!session.valid()) {
        result.error = "Guest process startup state is incomplete";
        result.execution.state = startup.initialState;
        result.execution.reason = cpu::StopReason64::invalidState;
        result.execution.error = result.error;
        return result;
    }

    const auto step = session.runQuantum(
        memory, codeRegions, dispatcher, exitAddress, instructionLimit);
    result.execution = step.execution;
    if (step.state != GuestProcessExecutionState64::completed) {
        result.error = step.error.empty()
            ? "Guest process execution did not reach its exit sentinel"
            : step.error;
        return result;
    }

    result.success = true;
    result.exitCode = step.exitCode;
    return result;
}

} // namespace wincompat::runtime
