#pragma once

#include "wincompat/cpu/X86Interpreter.hpp"

#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <unordered_map>

namespace wincompat::runtime {

inline constexpr std::uint32_t kGuestApiThreadExitAddress = 0xFFFFFFFCU;
inline constexpr std::uint32_t kGuestApiProcessExitAddress = 0xFFFFFFF4U;

using GuestApiHandler = std::function<bool(
    cpu::CpuState32&, cpu::Memory32&, const cpu::Stack32&)>;

struct ApiDispatchResult {
    bool success{false};
    std::string error;
};

struct GuestCodeRegion32 {
    std::uint32_t base{0U};
    std::uint32_t size{0U};
};

// Maps an executable guest thunk address to a trusted, explicit host-side
// compatibility handler. The handler receives guest state/memory, not host
// pointers supplied by the EXE.
class GuestApiDispatcher {
public:
    [[nodiscard]] bool registerHandler(
        std::uint32_t guestAddress,
        std::uint32_t stackCleanupBytes,
        GuestApiHandler handler,
        bool terminatesThread = false,
        bool terminatesProcess = false,
        bool allowsControlTransfer = false);

    [[nodiscard]] bool hasHandler(std::uint32_t guestAddress) const noexcept;

    // A process-exit API invoked by any guest thread stops all guest threads.
    [[nodiscard]] bool processTerminationRequested() const noexcept;
    [[nodiscard]] std::uint32_t processExitCode() const noexcept;

    // Dispatches one external CALL. Normal handlers must not change the
    // guest stack pointer; the dispatcher performs RET and stdcall cleanup.
    // A control-transfer handler may instead supply a validated executable
    // EIP and in-stack ESP; the dispatcher installs that state without RET.
    [[nodiscard]] ApiDispatchResult dispatch(
        std::uint32_t guestAddress,
        cpu::CpuState32& state,
        cpu::Memory32& memory,
        cpu::Stack32& stack) const;

private:
    struct Registration {
        std::uint32_t stackCleanupBytes{0};
        GuestApiHandler handler;
        bool terminatesThread{false};
        bool terminatesProcess{false};
        bool allowsControlTransfer{false};
    };

    std::unordered_map<std::uint32_t, Registration> handlers_;
    mutable bool processTerminationRequested_{false};
    mutable std::uint32_t processExitCode_{0U};
};

// Runs one executable guest-memory region and services CALLs only through
// explicitly registered GuestApiDispatcher handlers.
[[nodiscard]] cpu::ExecutionResult run32WithApiDispatch(
    cpu::Memory32& memory,
    cpu::Stack32& stack,
    std::uint32_t codeBase,
    std::uint32_t codeSize,
    cpu::CpuState32 initialState,
    const GuestApiDispatcher& dispatcher,
    std::uint64_t instructionLimit = 100000);

// Routes CALL/RET/JMP between a bounded set of executable guest regions.
// Transfers outside these regions are accepted only for registered API thunks.
// Execution ends only when control returns to exitAddress.
[[nodiscard]] cpu::ExecutionResult run32WithApiDispatch(
    cpu::Memory32& memory,
    cpu::Stack32& stack,
    std::span<const GuestCodeRegion32> codeRegions,
    cpu::CpuState32 initialState,
    const GuestApiDispatcher& dispatcher,
    std::uint32_t exitAddress,
    std::uint64_t instructionLimit = 100000);

} // namespace wincompat::runtime
