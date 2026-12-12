#include "wincompat/cpu/X64Interpreter.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAILED: " << message << '\n';
    return condition;
}
}

int main() {
    using namespace wincompat::cpu;
    bool ok = true;

    constexpr std::array<std::uint8_t, 29> code{
        0x48U, 0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U,
        0x49U, 0xB9U, 0x0AU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U,
        0x48U, 0x05U, 0x02U, 0x00U, 0x00U, 0x00U,
        0x48U, 0x2DU, 0x01U
    };
    const auto truncated = run64(code);
    ok &= expect(truncated.reason == StopReason64::truncatedInstruction,
                 "detects a truncated final arithmetic immediate");

    constexpr std::array<std::uint8_t, 32> completeCode{
        0x48U, 0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U,
        0x49U, 0xB9U, 0x0AU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U,
        0x48U, 0x05U, 0x02U, 0x00U, 0x00U, 0x00U,
        0x48U, 0x2DU, 0x01U, 0x00U, 0x00U, 0x00U
    };
    const auto result = run64(completeCode);
    ok &= expect(result.completed(), "executes the initial x64 instruction subset");
    ok &= expect(result.state.registers[registerIndex(Register64::rax)] == 2U,
                 "executes 64-bit ADD and SUB on RAX");
    ok &= expect(result.state.registers[registerIndex(Register64::r9)] == 10U,
                 "uses REX.B to address the extended R9 register");
    ok &= expect(result.instructionsExecuted == 4U,
                 "counts each successfully executed instruction");

    constexpr std::array<std::uint8_t, 8> sibCode{
        0x48U, 0x89U, 0x1CU, 0x88U, // mov [rax + rcx*4], rbx
        0x48U, 0x8BU, 0x14U, 0x88U  // mov rdx, [rax + rcx*4]
    };
    Memory64 memory(256U);
    constexpr std::uint64_t dataBase = 0x0000001200001000ULL;
    ok &= expect(memory.map(dataBase, 256U),
                 "maps memory for x64 ModRM/SIB operand tests");
    CpuState64 memoryState{};
    memoryState.registers[registerIndex(Register64::rax)] = dataBase;
    memoryState.registers[registerIndex(Register64::rcx)] = 3U;
    memoryState.registers[registerIndex(Register64::rbx)] = 0xAABBCCDDEEFF0011ULL;
    const auto sibResult = run64(sibCode, memory, memoryState);
    ok &= expect(sibResult.completed(),
                 "executes ModRM memory operands with SIB addressing");
    ok &= expect(sibResult.state.registers[registerIndex(Register64::rdx)] ==
                     0xAABBCCDDEEFF0011ULL,
                 "loads the value stored through a scaled-index SIB address");
    std::uint64_t stored = 0U;
    ok &= expect(memory.read64(dataBase + 12U, stored) &&
                     stored == 0xAABBCCDDEEFF0011ULL,
                 "writes the expected value to the computed guest address");

    constexpr std::array<std::uint8_t, 3> movLoad{
        0x48U, 0x8BU, 0x08U // mov rcx, [rax]
    };
    CpuState64 noMemoryState{};
    noMemoryState.registers[registerIndex(Register64::rax)] = dataBase;
    ok &= expect(run64(movLoad, noMemoryState).reason ==
                     StopReason64::memoryFault,
                 "rejects a memory operand when no guest memory is supplied");

    constexpr std::array<std::uint8_t, 4> truncatedSib{
        0x48U, 0x8BU, 0x04U, 0x25U
    };
    ok &= expect(run64(truncatedSib, memory, memoryState).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated SIB displacement");

    constexpr std::array<std::uint8_t, 1> nop{0x90U};
    const auto limited = run64(nop, {}, 0U);
    ok &= expect(limited.reason == StopReason64::instructionLimit,
                 "enforces the instruction budget");

    constexpr std::array<std::uint8_t, 1> bad{0xCCU};
    const auto invalid = run64(bad);
    ok &= expect(invalid.reason == StopReason64::invalidOpcode,
                 "rejects unsupported opcodes");

    CpuState64 invalidState{};
    invalidState.rip = 2U;
    ok &= expect(run64(nop, invalidState).reason == StopReason64::invalidState,
                 "rejects an initial RIP outside the code buffer");


    constexpr std::array<std::uint8_t, 4> shortJump{
        0xEBU, 0x01U, 0xCCU, 0x90U
    };
    const auto jumpResult = run64(shortJump);
    ok &= expect(jumpResult.completed() && jumpResult.instructionsExecuted == 2U,
                 "short JMP skips an instruction using a signed relative offset");

    constexpr std::array<std::uint8_t, 4> shortJz{
        0x74U, 0x01U, 0xCCU, 0x90U
    };
    CpuState64 zeroState{};
    zeroState.rflags |= flags64::zero;
    const auto jzResult = run64(shortJz, zeroState);
    ok &= expect(jzResult.completed() && jzResult.instructionsExecuted == 2U,
                 "short JZ branches when ZF is set");

    constexpr std::array<std::uint8_t, 4> shortJnz{
        0x75U, 0x01U, 0xCCU, 0x90U
    };
    const auto jnzResult = run64(shortJnz, zeroState);
    ok &= expect(jnzResult.reason == StopReason64::invalidOpcode,
                 "short JNZ falls through when ZF is set");

    constexpr std::array<std::uint8_t, 7> nearJz{
        0x0FU, 0x84U, 0x00U, 0x00U, 0x00U, 0x00U, 0x90U
    };
    const auto nearJzResult = run64(nearJz, zeroState);
    ok &= expect(nearJzResult.completed() && nearJzResult.instructionsExecuted == 2U,
                 "near JZ uses a signed 32-bit relative offset");

    constexpr std::array<std::uint8_t, 2> badJump{
        0xEBU, 0x7FU
    };
    ok &= expect(run64(badJump).reason == StopReason64::invalidBranchTarget,
                 "rejects a relative branch outside the code buffer");

    constexpr std::array<std::uint8_t, 1> truncatedJcc{0x74U};
    ok &= expect(run64(truncatedJcc).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated short conditional branch");

    constexpr std::array<std::uint8_t, 2> pushPop{
        0x53U, 0x59U // push rbx; pop rcx
    };
    CpuState64 stackState{};
    constexpr std::uint64_t stackBase = 0x0000001200001080ULL;
    stackState.registers[registerIndex(Register64::rsp)] = stackBase;
    stackState.registers[registerIndex(Register64::rbx)] =
        0x1122334455667788ULL;
    const auto pushPopResult = run64(pushPop, memory, stackState);
    ok &= expect(pushPopResult.completed() &&
                     pushPopResult.state.registers[registerIndex(Register64::rcx)] ==
                         0x1122334455667788ULL &&
                     pushPopResult.state.registers[registerIndex(Register64::rsp)] ==
                         stackBase,
                 "PUSH and POP transfer a 64-bit value and restore RSP");

    constexpr std::array<std::uint8_t, 4> extendedPushPop{
        0x41U, 0x54U, 0x41U, 0x5DU // push r12; pop r13
    };
    stackState.registers[registerIndex(Register64::r12)] =
        0x8877665544332211ULL;
    const auto extendedStackResult = run64(extendedPushPop, memory, stackState);
    ok &= expect(extendedStackResult.completed() &&
                     extendedStackResult.state.registers[registerIndex(Register64::r13)] ==
                         0x8877665544332211ULL &&
                     extendedStackResult.state.registers[registerIndex(Register64::rsp)] ==
                         stackBase,
                 "REX.B selects extended registers for PUSH and POP");

    constexpr std::array<std::uint8_t, 1> pushWithoutMemory{0x50U};
    ok &= expect(run64(pushWithoutMemory, stackState).reason ==
                     StopReason64::memoryFault,
                 "PUSH fails safely when no guest memory is supplied");

    constexpr std::array<std::uint8_t, 9> callRetCode{
        0xE8U, 0x03U, 0x00U, 0x00U, 0x00U, // call function at offset 8
        0xEBU, 0x02U, 0xCCU, 0xC3U          // jump over function after return
    };
    CpuState64 callState{};
    callState.registers[registerIndex(Register64::rsp)] = stackBase;
    const auto callRetResult = run64(callRetCode, memory, callState);
    ok &= expect(callRetResult.completed() &&
                     callRetResult.instructionsExecuted == 3U &&
                     callRetResult.state.registers[registerIndex(Register64::rsp)] ==
                         stackBase,
                 "CALL stores a return address and RET restores execution and RSP");

    constexpr std::array<std::uint8_t, 1> truncatedCall{0xE8U};
    ok &= expect(run64(truncatedCall, memory, callState).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated relative CALL");

    constexpr std::array<std::uint8_t, 1> retOnly{0xC3U};
    ok &= expect(run64(retOnly, callState).reason == StopReason64::memoryFault,
                 "RET fails safely when guest stack memory is unavailable");

    ok &= expect(memory.write64(stackBase, 0x1000U),
                 "prepares an invalid return address");
    const auto badReturn = run64(retOnly, memory, callState);
    ok &= expect(badReturn.reason == StopReason64::invalidBranchTarget &&
                     badReturn.state.registers[registerIndex(Register64::rsp)] ==
                         stackBase,
                 "RET rejects an out-of-range target without changing RSP");

    constexpr std::array<std::uint8_t, 6> indirectCall{
        0xFFU, 0xD0U, // call rax
        0xEBU, 0x02U, // skip the function after returning
        0xCCU, 0xC3U  // function: ret
    };
    CpuState64 indirectCallState{};
    indirectCallState.registers[registerIndex(Register64::rax)] = 5U;
    indirectCallState.registers[registerIndex(Register64::rsp)] = stackBase;
    const auto indirectCallResult =
        run64(indirectCall, memory, indirectCallState);
    ok &= expect(indirectCallResult.completed() &&
                     indirectCallResult.instructionsExecuted == 3U &&
                     indirectCallResult.state.registers[registerIndex(Register64::rsp)] ==
                         stackBase,
                 "indirect CALL r64 stores a return address and RET restores RSP");

    constexpr std::array<std::uint8_t, 4> indirectJump{
        0xFFU, 0xE0U, // jmp rax
        0xCCU, 0x90U
    };
    CpuState64 indirectJumpState{};
    indirectJumpState.registers[registerIndex(Register64::rax)] = 3U;
    const auto indirectJumpResult = run64(indirectJump, indirectJumpState);
    ok &= expect(indirectJumpResult.completed() &&
                     indirectJumpResult.instructionsExecuted == 2U,
                 "indirect JMP r64 transfers to the selected code offset");

    constexpr std::array<std::uint8_t, 3> indirectMemoryCall{
        0xFFU, 0x10U, 0x90U // call qword ptr [rax]
    };
    constexpr std::uint64_t targetSlot = dataBase + 128U;
    ok &= expect(memory.canWrite(targetSlot, 8U),
                 "uses mapped storage for indirect memory target");
    ok &= expect(memory.write64(targetSlot, 2U),
                 "stores the indirect memory call target");
    CpuState64 indirectMemoryState{};
    indirectMemoryState.registers[registerIndex(Register64::rax)] = targetSlot;
    indirectMemoryState.registers[registerIndex(Register64::rsp)] = stackBase;
    const auto indirectMemoryResult =
        run64(indirectMemoryCall, memory, indirectMemoryState);
    ok &= expect(indirectMemoryResult.completed() &&
                     indirectMemoryResult.state.registers[registerIndex(Register64::rsp)] ==
                         stackBase - 8U,
                 "indirect CALL reads its target from guest memory and pushes return address");

    constexpr std::array<std::uint8_t, 2> truncatedIndirect{0xFFU, 0x10U};
    CpuState64 missingTargetState{};
    missingTargetState.registers[registerIndex(Register64::rax)] = targetSlot + 0x1000U;
    ok &= expect(run64(truncatedIndirect, memory, missingTargetState).reason ==
                     StopReason64::memoryFault,
                 "indirect branch reports an unmapped target operand");

    constexpr std::array<std::uint8_t, 2> invalidIndirect{0xFFU, 0xE0U};
    CpuState64 invalidIndirectState{};
    invalidIndirectState.registers[registerIndex(Register64::rax)] = 0x1000U;
    ok &= expect(run64(invalidIndirect, invalidIndirectState).reason ==
                     StopReason64::invalidBranchTarget,
                 "indirect JMP rejects targets outside the code buffer");

    constexpr std::array<std::uint8_t, 5> leaSib{
        0x4CU, 0x8DU, 0x44U, 0x88U, 0x10U // lea r8, [rax + rcx*4 + 0x10]
    };
    CpuState64 leaState{};
    leaState.registers[registerIndex(Register64::rax)] = 0x1000U;
    leaState.registers[registerIndex(Register64::rcx)] = 3U;
    const auto leaResult = run64(leaSib, leaState);
    ok &= expect(leaResult.completed() &&
                     leaResult.state.registers[registerIndex(Register64::r8)] ==
                         0x101CU,
                 "LEA computes a SIB effective address without reading memory");

    constexpr std::array<std::uint8_t, 7> leaRipRelative{
        0x48U, 0x8DU, 0x05U, 0x10U, 0x00U, 0x00U, 0x00U
    };
    const auto leaRipResult = run64(leaRipRelative);
    ok &= expect(leaRipResult.completed() &&
                     leaRipResult.state.registers[registerIndex(Register64::rax)] ==
                         23U,
                 "LEA computes a RIP-relative effective address");

    constexpr std::array<std::uint8_t, 3> leaRegisterInvalid{
        0x48U, 0x8DU, 0xC0U
    };
    ok &= expect(run64(leaRegisterInvalid).reason == StopReason64::invalidOpcode,
                 "LEA rejects register-direct ModRM form");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
