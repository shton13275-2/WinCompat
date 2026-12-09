#pragma once

#include "wincompat/cpu/X86Interpreter.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>

namespace wincompat::runtime {

using GuestApiHandler = std::function<bool(
    cpu::CpuState32&, cpu::Memory32&, const cpu::Stack32&)>;

struct ApiDispatchResult {
    bool success{false};
    std::string error;
};

// Maps an executable guest thunk address to a trusted, explicit host-side
// compatibility handler. The handler receives guest state/memory, not host
// pointers supplied by the EXE.
class GuestApiDispatcher {
public:
    [[nodiscard]] bool registerHandler(
        std::uint32_t guestAddress,
        std::uint32_t stackCleanupBytes,
        GuestApiHandler handler);

    [[nodiscard]] bool hasHandler(std::uint32_t guestAddress) const noexcept;

    // Dispatches one external CALL. The handler must not change the guest
    // stack pointer. The dispatcher performs the RET and optional stdcall
    // argument cleanup after validating the return address.
    [[nodiscard]] ApiDispatchResult dispatch(
        std::uint32_t guestAddress,
        cpu::CpuState32& state,
        cpu::Memory32& memory,
        cpu::Stack32& stack) const;

private:
    struct Registration {
        std::uint32_t stackCleanupBytes{0};
        GuestApiHandler handler;
    };

    std::unordered_map<std::uint32_t, Registration> handlers_;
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

} // namespace wincompat::runtime
