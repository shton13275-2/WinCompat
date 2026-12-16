#pragma once

#include "wincompat/cpu/X64Interpreter.hpp"

#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace wincompat::runtime {

using GuestApiHandler64 = std::function<bool(
    cpu::CpuState64&, cpu::Memory64&)>;

struct ApiDispatchResult64 {
    bool success{false};
    std::string error;
    bool yielded{false};
};

using GuestApiYieldHandler64 = std::function<bool(
    cpu::CpuState64&, cpu::Memory64&, bool& shouldYield)>;

// A retry handler can suspend an API call without consuming its return address.
// The next process quantum resumes at the same thunk and invokes it again.
using GuestApiRetryHandler64 = std::function<bool(
    cpu::CpuState64&, cpu::Memory64&, bool& shouldRetry)>;

struct GuestCodeRegion64 {
    std::uint64_t base{0U};
    std::uint64_t size{0U};
};

// Explicitly maps executable x64 API thunk addresses to trusted host handlers.
// Windows x64 uses caller-side stack cleanup, so dispatch consumes only RET.
class GuestApiDispatcher64 {
public:
    [[nodiscard]] bool registerHandler(
        std::uint64_t guestAddress, GuestApiHandler64 handler);

    [[nodiscard]] bool registerYieldHandler(
        std::uint64_t guestAddress, GuestApiYieldHandler64 handler);

    [[nodiscard]] bool registerRetryHandler(
        std::uint64_t guestAddress, GuestApiRetryHandler64 handler);

    [[nodiscard]] bool registerThreadExitHandler(
        std::uint64_t guestAddress, GuestApiHandler64 handler);

    [[nodiscard]] bool unregisterHandler(std::uint64_t guestAddress) noexcept;

    [[nodiscard]] bool hasHandler(
        std::uint64_t guestAddress) const noexcept;

    [[nodiscard]] bool hasRetryHandler(
        std::uint64_t guestAddress) const noexcept;

    [[nodiscard]] ApiDispatchResult64 dispatch(
        std::uint64_t guestAddress,
        cpu::CpuState64& state,
        cpu::Memory64& memory,
        std::uint64_t exitAddress = 0U) const;

private:
    std::unordered_map<std::uint64_t, GuestApiHandler64> handlers_;
    std::unordered_set<std::uint64_t> threadExitHandlers_;
    std::unordered_map<std::uint64_t, GuestApiYieldHandler64> yieldHandlers_;
    std::unordered_map<std::uint64_t, GuestApiRetryHandler64> retryHandlers_;
};

// Runs across a bounded set of executable guest regions. External CALLs are
// routed to another region or an explicitly registered API thunk. JMP/RET
// handoffs may target registered code regions or the process exit address.
[[nodiscard]] cpu::ExecutionResult64 run64WithApiDispatch(
    cpu::Memory64& memory,
    std::span<const GuestCodeRegion64> codeRegions,
    cpu::CpuState64 initialState,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t exitAddress,
    std::uint64_t instructionLimit = 100000U);

} // namespace wincompat::runtime
