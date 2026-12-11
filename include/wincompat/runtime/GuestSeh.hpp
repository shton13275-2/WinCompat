#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/cpu/X86Interpreter.hpp"
#include "wincompat/runtime/GuestApiDispatcher.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace wincompat::runtime {

inline constexpr std::uint32_t kGuestSehNoExceptionList32 = 0xFFFFFFFFU;
inline constexpr std::size_t kGuestSehMaximumFrames32 = 64U;

inline constexpr std::uint32_t kGuestExceptionAccessViolation32 = 0xC0000005U;
inline constexpr std::uint32_t kGuestExceptionUnwindingFlag32 = 0x00000002U;
inline constexpr std::uint32_t kGuestExceptionExitUnwindFlag32 = 0x00000004U;
inline constexpr std::uint32_t kGuestExceptionNestedCallFlag32 = 0x00000010U;
inline constexpr std::size_t kGuestExceptionMaximumNestedRecords32 = 8U;
inline constexpr std::uint32_t kGuestContextI386Integer32 = 0x00010002U;
inline constexpr std::size_t kGuestExceptionRecord32Size = 80U;
inline constexpr std::size_t kGuestContext32Size = 716U;

struct GuestExceptionPacket32 {
    std::uint32_t exceptionRecordAddress{0U};
    std::uint32_t contextAddress{0U};
    std::uint32_t exceptionCode{0U};
    std::uint32_t exceptionAddress{0U};
    std::uint32_t accessType{0U};
    std::uint32_t faultAddress{0U};
};

enum class GuestExceptionRecordChainStatus32 {
    success,
    invalidInput,
    invalidRecordAddress,
    unreadableRecord,
    cycleDetected,
    recordLimitExceeded
};

struct GuestExceptionRecordChainResult32 {
    GuestExceptionRecordChainStatus32 status{
        GuestExceptionRecordChainStatus32::success};
    std::array<std::uint32_t, kGuestExceptionMaximumNestedRecords32> addresses{};
    std::size_t recordCount{0U};
    std::string error;

    [[nodiscard]] bool valid() const noexcept {
        return status == GuestExceptionRecordChainStatus32::success;
    }
};

struct GuestSehRegistrationRecord32 {
    std::uint32_t frameAddress{0U};
    std::uint32_t next{ kGuestSehNoExceptionList32 };
    std::uint32_t handler{0U};
};

enum class GuestSehChainStatus32 {
    success,
    invalidTeb,
    invalidStackBounds,
    invalidLimit,
    invalidFrame,
    unreadableFrame,
    invalidHandler,
    cycleDetected,
    frameLimitExceeded
};

struct GuestSehChainResult32 {
    GuestSehChainStatus32 status{GuestSehChainStatus32::success};
    std::uint32_t stackBase{0U};
    std::uint32_t stackLimit{0U};
    std::array<GuestSehRegistrationRecord32, kGuestSehMaximumFrames32> frames{};
    std::size_t frameCount{0U};
    std::string error;

    [[nodiscard]] bool valid() const noexcept {
        return status == GuestSehChainStatus32::success;
    }
};


enum class GuestSehUnwindPlanStatus32 {
    success,
    invalidChain,
    targetNotFound
};

// A snapshot-based plan. It records the entire chain so commit can reject
// stale plans instead of unlinking frames from a chain that changed meanwhile.
struct GuestSehUnwindPlan32 {
    GuestSehUnwindPlanStatus32 status{
        GuestSehUnwindPlanStatus32::invalidChain};
    std::uint32_t tebAddress{0U};
    std::uint32_t originalHead{kGuestSehNoExceptionList32};
    std::uint32_t targetFrame{kGuestSehNoExceptionList32};
    std::array<GuestSehRegistrationRecord32, kGuestSehMaximumFrames32>
        chainFrames{};
    std::size_t chainFrameCount{0U};
    std::size_t removedFrameCount{0U};
    std::string error;

    [[nodiscard]] bool valid() const noexcept {
        return status == GuestSehUnwindPlanStatus32::success;
    }
};

// Plans removal of the registration records newer than targetFrame. The target
// remains linked, matching x86 RtlUnwind's target-frame boundary. Passing the
// sentinel removes every frame. This does not invoke termination handlers or
// restore CPU registers/ESP.
[[nodiscard]] GuestSehUnwindPlan32 prepareGuestSehUnwind32(
    const cpu::Memory32& memory,
    std::uint32_t tebAddress,
    std::uint32_t targetFrame,
    std::size_t maximumFrames = kGuestSehMaximumFrames32);

// Commits a previously prepared plan only if the entire active chain still
// matches its snapshot. Commit atomically advances TEB.ExceptionList to the
// target; callers remain responsible for handler callbacks and CPU context.
[[nodiscard]] bool applyGuestSehUnwind32(
    cpu::Memory32& memory,
    const GuestSehUnwindPlan32& plan,
    std::string& error);


// Reads the active x86 thread's FS:[0] registration chain from its TEB.
// Every record must be aligned, fully contained in the TEB-reported stack,
// and point to executable guest code. Traversal is bounded and cycle-checked.
// This only validates the chain; it does not invoke exception handlers.
[[nodiscard]] GuestSehChainResult32 inspectGuestSehChain32(
    const cpu::Memory32& memory,
    std::uint32_t tebAddress,
    std::size_t maximumFrames = kGuestSehMaximumFrames32);

// Walks the EXCEPTION_RECORD.ExceptionRecord links with alignment, mapping,
// cycle and depth checks. The starting record is included in the result.
[[nodiscard]] GuestExceptionRecordChainResult32 inspectGuestExceptionRecordChain32(
    const cpu::Memory32& memory,
    std::uint32_t exceptionRecordAddress,
    std::size_t maximumRecords = kGuestExceptionMaximumNestedRecords32);

// Builds a nested access-violation packet whose EXCEPTION_RECORD links to the
// parent packet and carries EXCEPTION_NESTED_CALL. Parent records remain the
// caller's responsibility to keep mapped until nested dispatch has completed.
[[nodiscard]] bool buildGuestNestedAccessViolationPacket32(
    const cpu::ExecutionResult& execution,
    cpu::Memory32& memory,
    std::uint32_t exceptionRecordAddress,
    std::uint32_t contextAddress,
    const GuestExceptionPacket32& parentPacket,
    GuestExceptionPacket32& packet,
    std::string& error);

// Serializes an x86 EXCEPTION_RECORD and CONTEXT into caller-reserved
// writable guest memory. AccessViolation parameters are: 0=read, 1=write,
// 8=execute, followed by the faulting guest address. No handler is invoked.
[[nodiscard]] bool buildGuestAccessViolationPacket32(
    const cpu::ExecutionResult& execution,
    cpu::Memory32& memory,
    std::uint32_t exceptionRecordAddress,
    std::uint32_t contextAddress,
    GuestExceptionPacket32& packet,
    std::string& error);


inline constexpr std::uint32_t kGuestSehHandlerReturnAddress32 = 0xFFFFFFE8U;
inline constexpr std::uint64_t kGuestSehHandlerMaximumInstructionLimit32 =
    100000U;

// These are the native x86 EXCEPTION_DISPOSITION values returned by a
// frame-based exception routine. They are not the EXCEPTION_* filter values.
enum class GuestSehHandlerDisposition32 : std::uint32_t {
    continueExecution = 0U,
    continueSearch = 1U,
    nestedException = 2U,
    collidedUnwind = 3U
};

enum class GuestSehHandlerInvokeStatus32 {
    success,
    invalidInput,
    invalidFrame,
    invalidExceptionPacket,
    invalidCodeRegions,
    stackFault,
    guestMemoryFault,
    executionFailed,
    instructionLimit,
    invalidDisposition
};

struct GuestSehHandlerInvokeResult32 {
    GuestSehHandlerInvokeStatus32 status{
        GuestSehHandlerInvokeStatus32::invalidInput};
    GuestSehHandlerDisposition32 disposition{
        GuestSehHandlerDisposition32::continueSearch};
    std::uint32_t rawDisposition{0xFFFFFFFFU};
    std::uint32_t dispatcherValue{kGuestSehNoExceptionList32};
    std::uint32_t dispatcherStateAddress{0U};
    cpu::CpuState32 state{};
    std::uint64_t instructionsExecuted{0U};
    std::optional<cpu::MemoryAccessFault32> memoryFault;
    std::optional<cpu::CpuState32> interruptedState;
    std::string error;

    [[nodiscard]] bool succeeded() const noexcept {
        return status == GuestSehHandlerInvokeStatus32::success;
    }
};


enum class GuestSehUnwindExecutionStatus32 {
    success,
    invalidPlan,
    invalidPacket,
    handlerFailure,
    unsupportedDisposition,
    instructionLimit,
    commitFailed,
    invalidDispatcherState
};

struct GuestSehUnwindExecutionResult32 {
    GuestSehUnwindExecutionStatus32 status{
        GuestSehUnwindExecutionStatus32::invalidPlan};
    cpu::CpuState32 state{};
    std::size_t handlersInvoked{0U};
    std::size_t collidedUnwindRestarts{0U};
    std::size_t nestedHandlersInvoked{0U};
    std::size_t nestedExceptionsRecovered{0U};
    std::uint64_t instructionsExecuted{0U};
    std::string error;

    [[nodiscard]] bool succeeded() const noexcept {
        return status == GuestSehUnwindExecutionStatus32::success;
    }
};

struct GuestSehUnwindFaultRecoveryResult32 {
    bool recovered{false};
    GuestSehUnwindExecutionStatus32 failureStatus{
        GuestSehUnwindExecutionStatus32::handlerFailure};
    GuestSehHandlerInvokeResult32 invocation{};
    std::size_t handlersInvoked{0U};
    std::size_t nestedExceptionsRecovered{0U};
    // Counts nested dispatch instructions only. The resumed unwind handler's
    // instructions remain in invocation.instructionsExecuted.
    std::uint64_t instructionsExecuted{0U};
    std::string error;
};

using GuestSehUnwindFaultRecoveryCallback32 = std::function<
    GuestSehUnwindFaultRecoveryResult32(
        std::size_t,
        const GuestSehHandlerInvokeResult32&,
        std::uint64_t)>;

// Invokes one validated x86 frame handler using the four native arguments:
// EXCEPTION_RECORD*, EstablisherFrame, CONTEXT*, and an x86 dispatcher
// pointer slot. Both cdecl and stdcall-style RET cleanup are accepted.
// The dispatcher slot is allocated on the active guest stack. This primitive
// reports the disposition; chain walking, unwinding, and CONTEXT restoration
// remain the caller's responsibility.
[[nodiscard]] GuestSehHandlerInvokeResult32 invokeGuestSehHandler32(
    cpu::Memory32& memory,
    cpu::Stack32& stack,
    std::uint32_t tebAddress,
    const GuestSehRegistrationRecord32& frame,
    const GuestExceptionPacket32& packet,
    std::span<const GuestCodeRegion32> codeRegions,
    cpu::CpuState32 initialState,
    const GuestApiDispatcher& dispatcher,
    std::uint64_t instructionLimit = 10000U);

// Continues a handler after a nested exception handler has repaired the
// interrupted CONTEXT. The original synthetic return and dispatcher slot are
// preserved; the temporary nested call stack is unwound before returning.
[[nodiscard]] GuestSehHandlerInvokeResult32 resumeGuestSehHandler32(
    cpu::Memory32& memory,
    cpu::Stack32& stack,
    std::uint32_t tebAddress,
    const GuestSehHandlerInvokeResult32& interruptedInvocation,
    cpu::CpuState32 resumedState,
    std::span<const GuestCodeRegion32> codeRegions,
    const GuestApiDispatcher& dispatcher,
    std::uint64_t instructionLimit = 10000U);

// Runs the unwind callbacks for frames removed by a prepared plan. The
// EXCEPTION_RECORD receives EXCEPTION_UNWINDING (and EXIT_UNWIND for the
// sentinel target). ExceptionContinueSearch advances normally. A bounded
// ExceptionCollidedUnwind may redirect to a validated removed frame; nested
// unwind operations that mutate the active TEB chain remain unsupported.
[[nodiscard]] GuestSehUnwindExecutionResult32 executeGuestSehUnwindHandlers32(
    cpu::Memory32& memory,
    cpu::Stack32& stack,
    const GuestSehUnwindPlan32& plan,
    const GuestExceptionPacket32& packet,
    std::span<const GuestCodeRegion32> codeRegions,
    cpu::CpuState32 initialState,
    const GuestApiDispatcher& dispatcher,
    std::uint64_t instructionLimit = 100000U,
    const GuestSehUnwindFaultRecoveryCallback32& recoverHandlerFault = {});

} // namespace wincompat::runtime
