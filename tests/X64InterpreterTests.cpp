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

    {
        constexpr std::array<std::uint8_t, 5> addEaxImmediate{
            0x05U, 0xDFU, 0x9BU, 0x57U, 0x13U // add eax, 0x13579BDF
        };
        CpuState64 state{};
        state.registers[registerIndex(Register64::rax)] =
            0xAABBCCDD00000001ULL;
        const auto result = run64(addEaxImmediate, state);
        ok &= expect(result.completed() &&
                         result.state.registers[registerIndex(Register64::rax)] ==
                             0x0000000013579BE0ULL,
                     "opcode 05 defaults to 32-bit ADD EAX and zero-extends RAX");
        ok &= expect(result.state.rip == addEaxImmediate.size() &&
                         result.instructionsExecuted == 1U,
                     "ADD EAX,imm32 advances RIP by the five-byte instruction length");

        constexpr std::array<std::uint8_t, 4> truncatedAddEax{
            0x05U, 0xDFU, 0x9BU, 0x57U
        };
        ok &= expect(run64(truncatedAddEax, state).reason ==
                         StopReason64::truncatedInstruction,
                     "opcode 05 rejects a truncated imm32");
    }

    {
        // Regression for the real CoreSmokeTest failure at RIP +0x0C:
        // ADD EAX,imm32 followed by RET. The old diagnostic included
        // 05 DF 9B 57 13 C3 56 53; PUSH RSI/RBX are checked separately
        // by the following instructions in the same image.
        constexpr std::array<std::uint8_t, 8> coreSmokeEntry{
            0x05U, 0xDFU, 0x9BU, 0x57U, 0x13U, // add eax, 0x13579BDF
            0xC3U,                             // ret
            0x56U, 0x53U                       // push rsi; push rbx
        };
        Memory64 guestMemory(0x4000U);
        ok &= expect(guestMemory.map(0x1000U, 0x1000U,
                                     MemoryPermissions64{true, true, false}),
                     "maps CoreSmokeTest regression stack");
        constexpr std::uint64_t codeBase = 0x2000U;
        ok &= expect(guestMemory.map(codeBase, 0x1000U,
                                     MemoryPermissions64{true, true, true}) &&
                         guestMemory.writeBytes(codeBase, coreSmokeEntry),
                     "maps and writes the CoreSmokeTest executable region");
        CpuState64 state{};
        state.rip = codeBase;
        state.registers[registerIndex(Register64::rax)] = 1U;
        state.registers[registerIndex(Register64::rsp)] = 0x1800U;
        constexpr std::uint64_t returnAddress = 0x12345678U;
        ok &= expect(guestMemory.write64(0x1800U, returnAddress),
                     "writes CoreSmokeTest regression return address");
        const auto result = run64FromMemory(
            guestMemory, codeBase, coreSmokeEntry.size(), state);
        ok &= expect(result.reason == StopReason64::externalReturn &&
                         result.instructionsExecuted == 2U &&
                         result.state.registers[registerIndex(Register64::rax)] ==
                             0x13579BE0U &&
                         result.state.registers[registerIndex(Register64::rsp)] ==
                             0x1808U &&
                         result.state.rip == returnAddress,
                     "executes the previously failing ADD EAX,imm32 and returns cleanly");
    }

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

    constexpr std::array<std::uint8_t, 4> multiByteNop{
        0x0FU, 0x1FU, 0x40U, 0x00U
    };
    const auto multiByteNopResult = run64(multiByteNop);
    ok &= expect(multiByteNopResult.completed() &&
                     multiByteNopResult.instructionsExecuted == 1U,
                 "executes the common four-byte multi-byte NOP");

    constexpr std::array<std::uint8_t, 4> endbr64{
        0xF3U, 0x0FU, 0x1EU, 0xFAU
    };
    const auto endbr64Result = run64(endbr64);
    ok &= expect(endbr64Result.completed() &&
                     endbr64Result.instructionsExecuted == 1U,
                 "treats ENDBR64 as a no-op landing-pad marker");

    constexpr std::array<std::uint8_t, 4> bitTestRaxRcx{
        0x48U, 0x0FU, 0xA3U, 0xC8U // bt rax, rcx
    };
    CpuState64 bitTestState{};
    bitTestState.registers[registerIndex(Register64::rax)] = 1ULL << 5U;
    bitTestState.registers[registerIndex(Register64::rcx)] = 5U;
    const auto bitTestResult = run64(bitTestRaxRcx, bitTestState);
    ok &= expect(bitTestResult.completed() &&
                     (bitTestResult.state.rflags & flags64::carry) != 0U,
                 "BT sets CF to the selected register bit");

    constexpr std::array<std::uint8_t, 4> cmovzR9Rax{
        0x4CU, 0x0FU, 0x44U, 0xC8U // cmovz r9, rax
    };
    CpuState64 cmovState{};
    cmovState.rflags |= flags64::zero;
    cmovState.registers[registerIndex(Register64::rax)] =
        0x1122334455667788ULL;
    cmovState.registers[registerIndex(Register64::r9)] = 0xAABBCCDDU;
    const auto cmovResult = run64(cmovzR9Rax, cmovState);
    ok &= expect(cmovResult.completed() &&
                     cmovResult.state.registers[registerIndex(Register64::r9)] ==
                         0x1122334455667788ULL,
                 "CMOVZ writes the REX.R-selected R9 destination when ZF is set");

    {
        constexpr std::array<std::uint8_t, 7> testRaxImmediate{
            0x48U, 0xF7U, 0xC0U, 0x00U, 0x00U, 0x00U, 0x80U
        }; // test rax, 0x80000000 (imm32 sign-extended)
        CpuState64 testState{};
        testState.registers[registerIndex(Register64::rax)] =
            0xFFFFFFFF80000000ULL;
        testState.rflags |= flags64::carry | flags64::overflow;
        const auto testResult = run64(testRaxImmediate, testState);
        ok &= expect(testResult.completed() &&
                         (testResult.state.rflags & flags64::sign) != 0U &&
                         (testResult.state.rflags & flags64::zero) == 0U &&
                         (testResult.state.rflags &
                          (flags64::carry | flags64::overflow)) == 0U,
                     "TEST r/m64,imm32 sets logic flags and clears CF/OF");

        constexpr std::array<std::uint8_t, 3> testAlImmediate{
            0xF6U, 0xC0U, 0x08U
        }; // test al, 8
        CpuState64 byteTestState{};
        byteTestState.registers[registerIndex(Register64::rax)] = 0x08U;
        const auto byteTestResult = run64(testAlImmediate, byteTestState);
        ok &= expect(byteTestResult.completed() &&
                         (byteTestResult.state.rflags & flags64::zero) == 0U,
                     "TEST r/m8,imm8 evaluates the selected low-byte bits");
    }

    constexpr std::array<std::uint8_t, 2> negEcx{0xF7U, 0xD9U};
    CpuState64 negState{};
    negState.registers[registerIndex(Register64::rcx)] = 5U;
    const auto negResult = run64(negEcx, negState);
    ok &= expect(negResult.completed() &&
                     negResult.state.registers[registerIndex(Register64::rcx)] ==
                         0xFFFFFFFBU &&
                     (negResult.state.rflags & flags64::carry) != 0U,
                 "NEG r/m32 computes two's complement and sets CF for nonzero");

    constexpr std::array<std::uint8_t, 3> setbeAl{0x0FU, 0x96U, 0xC0U};
    CpuState64 setbeState{};
    setbeState.rflags |= flags64::carry;
    const auto setbeResult = run64(setbeAl, setbeState);
    ok &= expect(setbeResult.completed() &&
                     (setbeResult.state.registers[registerIndex(Register64::rax)] &
                      0xffU) == 1U,
                 "SETBE writes one to AL when CF is set");

    constexpr std::array<std::uint8_t, 3> cdqIdivEcx{
        0x99U, 0xF7U, 0xF9U
    };
    CpuState64 divideState{};
    divideState.registers[registerIndex(Register64::rax)] = 21U;
    divideState.registers[registerIndex(Register64::rcx)] = 4U;
    const auto divideResult = run64(cdqIdivEcx, divideState);
    ok &= expect(divideResult.completed() &&
                     divideResult.state.registers[registerIndex(Register64::rax)] == 5U &&
                     divideResult.state.registers[registerIndex(Register64::rdx)] == 1U,
                 "CDQ and IDIV r/m32 produce the signed quotient and remainder");

    constexpr std::array<std::uint8_t, 2> divEcx{
        0xF7U, 0xF1U // div ecx
    };
    CpuState64 unsignedDivideState{};
    unsignedDivideState.registers[registerIndex(Register64::rax)] = 100U;
    unsignedDivideState.registers[registerIndex(Register64::rcx)] = 9U;
    const auto unsignedDivideResult = run64(divEcx, unsignedDivideState);
    ok &= expect(unsignedDivideResult.completed() &&
                     unsignedDivideResult.state.registers[registerIndex(Register64::rax)] == 11U &&
                     unsignedDivideResult.state.registers[registerIndex(Register64::rdx)] == 1U,
                 "DIV r/m32 produces the unsigned quotient and remainder");

    constexpr std::array<std::uint8_t, 2> cdqe{0x48U, 0x98U};
    CpuState64 cdqeState{};
    cdqeState.registers[registerIndex(Register64::rax)] = 0x00000000FFFFFFFEULL;
    const auto cdqeResult = run64(cdqe, cdqeState);
    ok &= expect(cdqeResult.completed() &&
                     cdqeResult.state.registers[registerIndex(Register64::rax)] ==
                         0xFFFFFFFFFFFFFFFEULL,
                 "CDQE sign-extends EAX into RAX");

    constexpr std::array<std::uint8_t, 4> shrR8By16{
        0x49U, 0xC1U, 0xE8U, 0x10U // shr r8, 16
    };
    CpuState64 shrState{};
    shrState.registers[registerIndex(Register64::r8)] = 0x123456789ABCDEF0ULL;
    const auto shrResult = run64(shrR8By16, shrState);
    ok &= expect(shrResult.completed() &&
                     shrResult.state.registers[registerIndex(Register64::r8)] ==
                         0x0000123456789ABCULL,
                 "SHR r64, imm8 shifts the extended register by the requested count");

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

    constexpr std::uint64_t narrowBase = dataBase + 160U;
    const std::array<std::uint8_t, 4> narrowBytes{0xFEU, 0xFFU, 0xFFU, 0xFFU};
    ok &= expect(memory.writeBytes(narrowBase, narrowBytes),
                 "prepares byte, word, and dword sign-extension sources");

    constexpr std::array<std::uint8_t, 3> movzxEaxByte{
        0x0FU, 0xB6U, 0x03U // movzx eax, byte ptr [rbx]
    };
    CpuState64 movzxState{};
    movzxState.registers[registerIndex(Register64::rbx)] = narrowBase;
    movzxState.registers[registerIndex(Register64::rax)] =
        0xAABBCCDDEEFF0011ULL;
    const auto movzxResult = run64(movzxEaxByte, memory, movzxState);
    ok &= expect(movzxResult.completed() &&
                     movzxResult.state.registers[registerIndex(Register64::rax)] ==
                         0xFEU,
                 "MOVZX byte to EAX zero-extends through the upper 32 bits");

    constexpr std::array<std::uint8_t, 3> movsxEcxByte{
        0x0FU, 0xBEU, 0x0BU // movsx ecx, byte ptr [rbx]
    };
    const auto movsx32Result = run64(movsxEcxByte, memory, movzxState);
    ok &= expect(movsx32Result.completed() &&
                     movsx32Result.state.registers[registerIndex(Register64::rcx)] ==
                         0x00000000FFFFFFFEULL,
                 "MOVSX to a 32-bit register sign-extends then zeroes the upper half");

    constexpr std::array<std::uint8_t, 4> movsxR9Word{
        0x4CU, 0x0FU, 0xBFU, 0x08U // movsx r9, word ptr [rax]
    };
    CpuState64 movsx64State{};
    movsx64State.registers[registerIndex(Register64::rax)] = narrowBase;
    const auto movsx64Result = run64(movsxR9Word, memory, movsx64State);
    ok &= expect(movsx64Result.completed() &&
                     movsx64Result.state.registers[registerIndex(Register64::r9)] ==
                         0xFFFFFFFFFFFFFFFEULL,
                 "MOVSX word to a 64-bit register sign-extends to 64 bits");

    constexpr std::array<std::uint8_t, 3> movsxdR10{
        0x4CU, 0x63U, 0x10U // movsxd r10, dword ptr [rax]
    };
    const auto movsxdResult = run64(movsxdR10, memory, movsx64State);
    ok &= expect(movsxdResult.completed() &&
                     movsxdResult.state.registers[registerIndex(Register64::r10)] ==
                         0xFFFFFFFFFFFFFFFEULL,
                 "MOVSXD sign-extends a 32-bit memory operand to 64 bits");

    constexpr std::array<std::uint8_t, 3> movzxAh{
        0x0FU, 0xB6U, 0xC4U // movzx eax, ah
    };
    CpuState64 highByteState{};
    highByteState.registers[registerIndex(Register64::rax)] = 0x1234U;
    const auto highByteResult = run64(movzxAh, highByteState);
    ok &= expect(highByteResult.completed() &&
                     highByteResult.state.registers[registerIndex(Register64::rax)] ==
                         0x12U,
                 "legacy byte-register encoding reads AH without a REX prefix");

    constexpr std::array<std::uint8_t, 1> truncatedTwoByte{0x0FU};
    ok &= expect(run64(truncatedTwoByte).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated two-byte opcode");

    constexpr std::array<std::uint8_t, 4> movzxOutOfBounds{
        0x0FU, 0xB6U, 0x03U, 0x90U
    };
    CpuState64 outOfBoundsState{};
    outOfBoundsState.registers[registerIndex(Register64::rbx)] = dataBase + 256U;
    ok &= expect(run64(movzxOutOfBounds, memory, outOfBoundsState).reason ==
                     StopReason64::memoryFault,
                 "MOVZX reads only its byte width and faults beyond mapped memory");

    constexpr std::array<std::uint8_t, 3> mov32Reg{
        0x89U, 0xD8U, 0x90U // mov eax, ebx; nop
    };
    CpuState64 mov32State{};
    mov32State.registers[registerIndex(Register64::rax)] =
        0xAABBCCDDEEFF0011ULL;
    mov32State.registers[registerIndex(Register64::rbx)] =
        0x1122334455667788ULL;
    const auto mov32RegResult = run64(mov32Reg, mov32State);
    ok &= expect(mov32RegResult.completed() &&
                     mov32RegResult.state.registers[registerIndex(Register64::rax)] ==
                         0x55667788U,
                 "32-bit register MOV zero-extends the destination");

    constexpr std::array<std::uint8_t, 3> mov32Load{
        0x8BU, 0x03U, 0x90U // mov eax, [rbx]; nop
    };
    CpuState64 mov32MemoryState{};
    mov32MemoryState.registers[registerIndex(Register64::rbx)] = narrowBase;
    const auto mov32LoadResult = run64(mov32Load, memory, mov32MemoryState);
    ok &= expect(mov32LoadResult.completed() &&
                     mov32LoadResult.state.registers[registerIndex(Register64::rax)] ==
                         0xFFFFFFFEU,
                 "32-bit memory MOV reads exactly four bytes");

    constexpr std::array<std::uint8_t, 4> mov32Store{
        0x89U, 0x03U, 0x90U, 0x90U // mov [rbx], eax; nops
    };
    CpuState64 mov32StoreState{};
    mov32StoreState.registers[registerIndex(Register64::rbx)] = narrowBase + 8U;
    mov32StoreState.registers[registerIndex(Register64::rax)] =
        0xAABBCCDDEEFF1234ULL;
    const auto mov32StoreResult = run64(mov32Store, memory, mov32StoreState);
    std::array<std::uint8_t, 4> mov32Stored{};
    ok &= expect(mov32StoreResult.completed() &&
                     memory.readBytes(narrowBase + 8U, mov32Stored) &&
                     mov32Stored == std::array<std::uint8_t, 4>{
                         0x34U, 0x12U, 0xFFU, 0xEEU},
                 "32-bit memory MOV writes exactly four little-endian bytes");

    constexpr std::array<std::uint8_t, 6> movR9dImmediate{
        0x41U, 0xB9U, 0x78U, 0x56U, 0x34U, 0x12U
    };
    CpuState64 movImmediateState{};
    movImmediateState.registers[registerIndex(Register64::r9)] =
        0xFFFFFFFFAABBCCDDULL;
    const auto movImmediateResult = run64(movR9dImmediate, movImmediateState);
    ok &= expect(movImmediateResult.completed() &&
                     movImmediateResult.state.registers[registerIndex(Register64::r9)] ==
                         0x12345678U,
                 "32-bit immediate MOV supports REX.B and zero-extends");

    constexpr std::array<std::uint8_t, 2> truncatedMovImmediate{0xB8U, 0x01U};
    ok &= expect(run64(truncatedMovImmediate).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated 32-bit MOV immediate");


    constexpr std::array<std::uint8_t, 3> mov8HighToLow{
        0x88U, 0xE3U, 0x90U // mov bl, ah; nop
    };
    CpuState64 mov8State{};
    mov8State.registers[registerIndex(Register64::rax)] = 0x1122U;
    mov8State.registers[registerIndex(Register64::rbx)] = 0xAABBCCDDU;
    const auto mov8HighResult = run64(mov8HighToLow, mov8State);
    ok &= expect(mov8HighResult.completed() &&
                     mov8HighResult.state.registers[registerIndex(Register64::rbx)] ==
                         0xAABBCC11U,
                 "8-bit MOV reads AH and preserves the rest of RBX");

    constexpr std::array<std::uint8_t, 3> mov8LowToHigh{
        0x88U, 0xDCU, 0x90U // mov ah, bl; nop
    };
    const auto mov8DestHighResult = run64(mov8LowToHigh, mov8State);
    ok &= expect(mov8DestHighResult.completed() &&
                     mov8DestHighResult.state.registers[registerIndex(Register64::rax)] ==
                         0xDD22U,
                 "8-bit MOV writes AH while preserving AL and upper bits");

    constexpr std::array<std::uint8_t, 4> mov8RexSpl{
        0x40U, 0x88U, 0xE0U, 0x90U // mov al, spl; nop
    };
    CpuState64 splState{};
    splState.registers[registerIndex(Register64::rsp)] = 0x5AU;
    splState.registers[registerIndex(Register64::rax)] = 0x1234U;
    const auto movSplResult = run64(mov8RexSpl, splState);
    ok &= expect(movSplResult.completed() &&
                     movSplResult.state.registers[registerIndex(Register64::rax)] ==
                         0x125AU,
                 "REX prefix selects SPL instead of the legacy AH encoding");

    constexpr std::uint64_t mov8MemoryAddress = narrowBase + 24U;
    constexpr std::array<std::uint8_t, 3> mov8Store{
        0x88U, 0x03U, 0x90U // mov byte ptr [rbx], al; nop
    };
    CpuState64 mov8MemoryState{};
    mov8MemoryState.registers[registerIndex(Register64::rbx)] =
        mov8MemoryAddress;
    mov8MemoryState.registers[registerIndex(Register64::rax)] = 0x12345678U;
    const auto mov8StoreResult = run64(mov8Store, memory, mov8MemoryState);
    std::array<std::uint8_t, 1> mov8Stored{};
    ok &= expect(mov8StoreResult.completed() &&
                     memory.readBytes(mov8MemoryAddress, mov8Stored) &&
                     mov8Stored[0] == 0x78U,
                 "8-bit MOV stores exactly one byte to guest memory");

    constexpr std::array<std::uint8_t, 3> mov8Load{
        0x8AU, 0x03U, 0x90U // mov al, byte ptr [rbx]; nop
    };
    const auto mov8LoadResult = run64(mov8Load, memory, mov8MemoryState);
    ok &= expect(mov8LoadResult.completed() &&
                     mov8LoadResult.state.registers[registerIndex(Register64::rax)] ==
                         0x12345678U,
                 "8-bit MOV loads one byte and preserves the remaining RAX bits");

    constexpr std::array<std::uint8_t, 1> truncatedMov8{0x88U};
    ok &= expect(run64(truncatedMov8).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated 8-bit MOV ModRM byte");

    constexpr std::array<std::uint8_t, 4> mov16Register{
        0x66U, 0x89U, 0xD8U, 0x90U // mov ax, bx; nop
    };
    CpuState64 mov16State{};
    mov16State.registers[registerIndex(Register64::rax)] = 0xAABBCCDDEEFF0011ULL;
    mov16State.registers[registerIndex(Register64::rbx)] = 0x123456789ABCDEF0ULL;
    const auto mov16RegisterResult = run64(mov16Register, mov16State);
    ok &= expect(mov16RegisterResult.completed() &&
                     mov16RegisterResult.state.registers[registerIndex(Register64::rax)] ==
                         0xAABBCCDDEEFFDEF0ULL,
                 "0x66 MOV register form writes AX and preserves upper RAX bits");

    constexpr std::array<std::uint8_t, 4> mov16Immediate{
        0x66U, 0xB8U, 0x34U, 0x12U
    };
    const auto mov16ImmediateResult = run64(mov16Immediate, mov16State);
    ok &= expect(mov16ImmediateResult.completed() &&
                     mov16ImmediateResult.state.registers[registerIndex(Register64::rax)] ==
                         0xAABBCCDDEEFF1234ULL,
                 "0x66 MOV immediate form writes a 16-bit register");

    constexpr std::array<std::uint8_t, 4> mov16Load{
        0x66U, 0x8BU, 0x03U, 0x90U // mov ax, word ptr [rbx]; nop
    };
    constexpr std::uint64_t mov16Address = narrowBase + 32U;
    constexpr std::array<std::uint8_t, 2> mov16Bytes{0xCDU, 0xABU};
    ok &= expect(memory.writeBytes(mov16Address, mov16Bytes),
                 "prepares a two-byte MOV source");
    CpuState64 mov16MemoryState{};
    mov16MemoryState.registers[registerIndex(Register64::rbx)] = mov16Address;
    mov16MemoryState.registers[registerIndex(Register64::rax)] = 0x1122334455667788ULL;
    const auto mov16LoadResult = run64(mov16Load, memory, mov16MemoryState);
    ok &= expect(mov16LoadResult.completed() &&
                     mov16LoadResult.state.registers[registerIndex(Register64::rax)] ==
                         0x112233445566ABCDULL,
                 "0x66 MOV memory load reads exactly two bytes");

    constexpr std::array<std::uint8_t, 4> mov16Store{
        0x66U, 0x89U, 0x03U, 0x90U // mov word ptr [rbx], ax; nop
    };
    mov16MemoryState.registers[registerIndex(Register64::rax)] = 0xAABBCCDDEEFF1357ULL;
    const auto mov16StoreResult = run64(mov16Store, memory, mov16MemoryState);
    std::array<std::uint8_t, 2> mov16Stored{};
    ok &= expect(mov16StoreResult.completed() &&
                     memory.readBytes(mov16Address, mov16Stored) &&
                     mov16Stored == std::array<std::uint8_t, 2>{0x57U, 0x13U},
                 "0x66 MOV memory store writes exactly two bytes");

    constexpr std::array<std::uint8_t, 4> mov16RexW{
        0x66U, 0x48U, 0x89U, 0xD8U // REX.W overrides 0x66: mov rax, rbx
    };
    const auto mov16RexWResult = run64(mov16RexW, mov16State);
    ok &= expect(mov16RexWResult.completed() &&
                     mov16RexWResult.state.registers[registerIndex(Register64::rax)] ==
                         mov16State.registers[registerIndex(Register64::rbx)],
                 "REX.W takes precedence over the 0x66 word-size override");

    constexpr std::array<std::uint8_t, 1> truncatedOperandPrefix{0x66U};
    ok &= expect(run64(truncatedOperandPrefix).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated operand-size prefix");

    constexpr std::array<std::uint8_t, 3> movC6Register{
        0xC6U, 0xC0U, 0x7FU // mov al, 0x7f
    };
    CpuState64 movImmediateRmState{};
    movImmediateRmState.registers[registerIndex(Register64::rax)] =
        0x1122334455667788ULL;
    const auto movC6RegisterResult = run64(movC6Register, movImmediateRmState);
    ok &= expect(movC6RegisterResult.completed() &&
                     movC6RegisterResult.state.registers[registerIndex(Register64::rax)] ==
                         0x112233445566777FULL,
                 "C6 MOV writes an immediate byte and preserves upper register bits");

    constexpr std::array<std::uint8_t, 5> movC7WordRegister{
        0x66U, 0xC7U, 0xC0U, 0x34U, 0x12U // mov ax, 0x1234
    };
    const auto movC7WordResult = run64(movC7WordRegister, movImmediateRmState);
    ok &= expect(movC7WordResult.completed() &&
                     movC7WordResult.state.registers[registerIndex(Register64::rax)] ==
                         0x1122334455661234ULL,
                 "0x66 C7 MOV writes a 16-bit immediate");

    constexpr std::array<std::uint8_t, 6> movC7DwordMemory{
        0xC7U, 0x03U, 0x78U, 0x56U, 0x34U, 0x12U // mov dword ptr [rbx], 0x12345678
    };
    constexpr std::uint64_t movImmediateAddress = narrowBase + 48U;
    CpuState64 movC7MemoryState{};
    movC7MemoryState.registers[registerIndex(Register64::rbx)] =
        movImmediateAddress;
    const auto movC7MemoryResult = run64(movC7DwordMemory, memory, movC7MemoryState);
    std::array<std::uint8_t, 4> movC7Stored{};
    ok &= expect(movC7MemoryResult.completed() &&
                     memory.readBytes(movImmediateAddress, movC7Stored) &&
                     movC7Stored == std::array<std::uint8_t, 4>{
                         0x78U, 0x56U, 0x34U, 0x12U},
                 "C7 MOV writes exactly four immediate bytes to memory");

    constexpr std::array<std::uint8_t, 7> movC7QwordSignExtend{
        0x48U, 0xC7U, 0xC0U, 0xFFU, 0xFFU, 0xFFU, 0xFFU
    };
    const auto movC7QwordResult = run64(movC7QwordSignExtend, movImmediateRmState);
    ok &= expect(movC7QwordResult.completed() &&
                     movC7QwordResult.state.registers[registerIndex(Register64::rax)] ==
                         0xFFFFFFFFFFFFFFFFULL,
                 "REX.W C7 sign-extends its 32-bit immediate to 64 bits");

    constexpr std::array<std::uint8_t, 3> truncatedMovC6{
        0xC6U, 0xC0U, 0x01U
    };
    ok &= expect(run64(std::span<const std::uint8_t>(
                         truncatedMovC6.data(), 2U)).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated C6 immediate");

    constexpr std::array<std::uint8_t, 3> invalidMovC7Group{
        0xC7U, 0xC8U, 0x00U
    };
    ok &= expect(run64(invalidMovC7Group).reason ==
                     StopReason64::invalidOpcode,
                 "rejects unsupported C7 ModRM extensions");

    constexpr std::uint64_t moffsAddress = narrowBase + 64U;
    constexpr std::array<std::uint8_t, 10> movMoffsLoadByte{
        0xA0U, 0x40U, 0x10U, 0x00U, 0x00U, 0x12U, 0x00U, 0x00U, 0x00U,
        0x90U
    };
    const std::array<std::uint8_t, 1> moffsByte{0xA5U};
    ok &= expect(memory.writeBytes(moffsAddress, moffsByte),
                 "prepares an absolute-address byte MOV source");
    // Replace the encoded address with the mapped test address.
    auto moffsByteLoad = movMoffsLoadByte;
    for (std::size_t i = 0U; i < 8U; ++i)
        moffsByteLoad[1U + i] =
            static_cast<std::uint8_t>(moffsAddress >> (i * 8U));
    CpuState64 moffsState{};
    moffsState.registers[registerIndex(Register64::rax)] = 0x1122334455667788ULL;
    const auto moffsLoadResult = run64(
        std::span<const std::uint8_t>(moffsByteLoad.data(), 9U), memory, moffsState);
    ok &= expect(moffsLoadResult.completed() &&
                     moffsLoadResult.state.registers[registerIndex(Register64::rax)] ==
                         0x11223344556677A5ULL,
                 "A0 loads one absolute byte into AL and preserves upper RAX bits");

    std::array<std::uint8_t, 9> movMoffsStoreByte{
        0xA2U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U
    };
    for (std::size_t i = 0U; i < 8U; ++i)
        movMoffsStoreByte[1U + i] =
            static_cast<std::uint8_t>((moffsAddress + 1U) >> (i * 8U));
    moffsState.registers[registerIndex(Register64::rax)] = 0x5AU;
    const auto moffsStoreResult = run64(movMoffsStoreByte, memory, moffsState);
    std::array<std::uint8_t, 1> moffsStored{};
    ok &= expect(moffsStoreResult.completed() &&
                     memory.readBytes(moffsAddress + 1U, moffsStored) &&
                     moffsStored[0] == 0x5AU,
                 "A2 stores exactly one byte from AL to absolute memory");

    std::array<std::uint8_t, 10> movMoffsLoadDword{
        0xA1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x90U
    };
    for (std::size_t i = 0U; i < 8U; ++i)
        movMoffsLoadDword[1U + i] =
            static_cast<std::uint8_t>((moffsAddress + 4U) >> (i * 8U));
    const std::array<std::uint8_t, 4> moffsDword{0x78U, 0x56U, 0x34U, 0x12U};
    ok &= expect(memory.writeBytes(moffsAddress + 4U, moffsDword),
                 "prepares an absolute-address dword MOV source");
    const auto moffsDwordResult = run64(movMoffsLoadDword, memory, moffsState);
    ok &= expect(moffsDwordResult.completed() &&
                     moffsDwordResult.state.registers[registerIndex(Register64::rax)] ==
                         0x12345678U,
                 "A1 loads a dword and zero-extends EAX");

    std::array<std::uint8_t, 10> movMoffsStoreQword{
        0x48U, 0xA3U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x90U
    };
    for (std::size_t i = 0U; i < 8U; ++i)
        movMoffsStoreQword[2U + i] =
            static_cast<std::uint8_t>((moffsAddress + 8U) >> (i * 8U));
    moffsState.registers[registerIndex(Register64::rax)] =
        0xAABBCCDDEEFF0011ULL;
    const auto moffsQwordStoreResult = run64(movMoffsStoreQword, memory, moffsState);
    std::uint64_t moffsQwordStored = 0U;
    ok &= expect(moffsQwordStoreResult.completed() &&
                     memory.read64(moffsAddress + 8U, moffsQwordStored) &&
                     moffsQwordStored == 0xAABBCCDDEEFF0011ULL,
                 "REX.W A3 stores the full RAX value to absolute memory");

    constexpr std::array<std::uint8_t, 2> truncatedMoffs{0xA0U, 0x01U};
    ok &= expect(run64(truncatedMoffs).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated MOV moffs address");

    constexpr std::array<std::uint8_t, 3> movsxd32{
        0x63U, 0xC1U, 0x90U // movsxd eax, ecx (32-bit destination form)
    };
    CpuState64 movsxd32State{};
    movsxd32State.registers[registerIndex(Register64::rax)] =
        0xAABBCCDDEEFF0011ULL;
    movsxd32State.registers[registerIndex(Register64::rcx)] =
        0x1234567880000001ULL;
    const auto movsxd32Result = run64(movsxd32, movsxd32State);
    ok &= expect(movsxd32Result.completed() &&
                     movsxd32Result.state.registers[registerIndex(Register64::rax)] ==
                         0x0000000080000001ULL,
                 "MOVSXD without REX.W writes the low dword and clears upper RAX");

    constexpr std::array<std::uint8_t, 4> movsxd64{
        0x48U, 0x63U, 0xC1U, 0x90U // movsxd rax, ecx
    };
    const auto movsxd64Result = run64(movsxd64, movsxd32State);
    ok &= expect(movsxd64Result.completed() &&
                     movsxd64Result.state.registers[registerIndex(Register64::rax)] ==
                         0xFFFFFFFF80000001ULL,
                 "REX.W MOVSXD sign-extends the source dword to 64 bits");

    constexpr std::array<std::uint8_t, 3> truncatedMovsxd{
        0x63U, 0xC1U
    };
    ok &= expect(run64(truncatedMovsxd).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated MOVSXD ModRM operand");

    constexpr std::array<std::uint8_t, 3> add32Registers{
        0x01U, 0xC8U, 0x90U // add eax, ecx
    };
    CpuState64 arithmeticState{};
    arithmeticState.registers[registerIndex(Register64::rax)] =
        0xAABBCCDD00000001ULL;
    arithmeticState.registers[registerIndex(Register64::rcx)] = 2U;
    const auto add32Result = run64(add32Registers, arithmeticState);
    ok &= expect(add32Result.completed() &&
                     add32Result.state.registers[registerIndex(Register64::rax)] == 3U,
                 "32-bit ADD zero-extends the destination register");

    constexpr std::array<std::uint8_t, 3> add8Registers{
        0x00U, 0xC8U, 0x90U // add al, cl
    };
    arithmeticState.registers[registerIndex(Register64::rax)] =
        0x11223344556677FFULL;
    arithmeticState.registers[registerIndex(Register64::rcx)] = 1U;
    const auto add8Result = run64(add8Registers, arithmeticState);
    ok &= expect(add8Result.completed() &&
                     add8Result.state.registers[registerIndex(Register64::rax)] ==
                         0x1122334455667700ULL &&
                     (add8Result.state.rflags & flags64::carry) != 0U &&
                     (add8Result.state.rflags & flags64::zero) != 0U,
                 "8-bit ADD preserves upper bits and updates carry/zero flags");

    constexpr std::array<std::uint8_t, 4> add16Registers{
        0x66U, 0x01U, 0xC8U, 0x90U // add ax, cx
    };
    arithmeticState.registers[registerIndex(Register64::rax)] =
        0x112233445566FFFFULL;
    arithmeticState.registers[registerIndex(Register64::rcx)] = 1U;
    const auto add16Result = run64(add16Registers, arithmeticState);
    ok &= expect(add16Result.completed() &&
                     add16Result.state.registers[registerIndex(Register64::rax)] ==
                         0x1122334455660000ULL &&
                     (add16Result.state.rflags & flags64::carry) != 0U,
                 "16-bit ADD preserves upper bits and computes carry");

    constexpr std::array<std::uint8_t, 3> xor32Registers{
        0x31U, 0xC0U, 0x90U // xor eax, eax
    };
    arithmeticState.registers[registerIndex(Register64::rax)] = 0xFFFFFFFFFFFFFFFFULL;
    const auto xor32Result = run64(xor32Registers, arithmeticState);
    ok &= expect(xor32Result.completed() &&
                     xor32Result.state.registers[registerIndex(Register64::rax)] == 0U &&
                     (xor32Result.state.rflags & flags64::zero) != 0U &&
                     (xor32Result.state.rflags & flags64::carry) == 0U,
                 "32-bit XOR zero-extends and clears arithmetic carry");

    constexpr std::array<std::uint8_t, 3> cmp8Registers{
        0x38U, 0xC8U, 0x90U // cmp al, cl
    };
    arithmeticState.registers[registerIndex(Register64::rax)] = 0xAAU;
    arithmeticState.registers[registerIndex(Register64::rcx)] = 0x1AAU;
    const auto cmp8Result = run64(cmp8Registers, arithmeticState);
    ok &= expect(cmp8Result.completed() &&
                     arithmeticState.registers[registerIndex(Register64::rax)] == 0xAAU &&
                     cmp8Result.state.registers[registerIndex(Register64::rax)] == 0xAAU &&
                     (cmp8Result.state.rflags & flags64::zero) != 0U,
                 "8-bit CMP updates flags without modifying registers");

    constexpr std::uint64_t arithmeticMemoryAddress = dataBase + 128U;
    std::array<std::uint8_t, 8> arithmeticMemoryBytes{
        0x01U, 0x00U, 0x00U, 0x00U, 0xA5U, 0x5AU, 0xC3U, 0x3CU
    };
    ok &= expect(memory.writeBytes(arithmeticMemoryAddress,
                                   arithmeticMemoryBytes),
                 "initializes a bounded dword arithmetic memory operand");
    constexpr std::array<std::uint8_t, 3> addDwordMemory{
        0x01U, 0x0BU, 0x90U // add dword ptr [rbx], ecx
    };
    CpuState64 arithmeticMemoryState{};
    arithmeticMemoryState.registers[registerIndex(Register64::rbx)] =
        arithmeticMemoryAddress;
    arithmeticMemoryState.registers[registerIndex(Register64::rcx)] = 2U;
    const auto addMemoryResult = run64(addDwordMemory, memory,
                                       arithmeticMemoryState);
    std::array<std::uint8_t, 8> arithmeticMemoryAfter{};
    ok &= expect(addMemoryResult.completed() &&
                     memory.readBytes(arithmeticMemoryAddress,
                                      arithmeticMemoryAfter) &&
                     arithmeticMemoryAfter ==
                         std::array<std::uint8_t, 8>{
                             0x03U, 0x00U, 0x00U, 0x00U,
                             0xA5U, 0x5AU, 0xC3U, 0x3CU},
                 "dword memory ADD writes exactly four bytes");

    constexpr std::uint64_t qwordArithmeticAddress = dataBase + 144U;
    constexpr std::array<std::uint8_t, 8> qwordArithmeticInitial{
        0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U
    };
    ok &= expect(memory.writeBytes(qwordArithmeticAddress,
                                   qwordArithmeticInitial),
                 "initializes a qword arithmetic memory operand");
    constexpr std::array<std::uint8_t, 4> addQwordMemory{
        0x48U, 0x01U, 0x0BU, 0x90U // add qword ptr [rbx], rcx
    };
    arithmeticMemoryState.registers[registerIndex(Register64::rbx)] =
        qwordArithmeticAddress;
    arithmeticMemoryState.registers[registerIndex(Register64::rcx)] = 2U;
    const auto addQwordMemoryResult = run64(addQwordMemory, memory,
                                            arithmeticMemoryState);
    std::uint64_t qwordArithmeticAfter = 0U;
    ok &= expect(addQwordMemoryResult.completed() &&
                     memory.read64(qwordArithmeticAddress,
                                   qwordArithmeticAfter) &&
                     qwordArithmeticAfter == 3U,
                 "REX.W memory ADD reads and writes the full qword operand");

    constexpr std::array<std::uint8_t, 4> addImm8SignExtended{
        0x83U, 0xC0U, 0xFFU, 0x90U // add eax, -1
    };
    CpuState64 immediateState{};
    immediateState.registers[registerIndex(Register64::rax)] = 1U;
    const auto addImm8Result = run64(addImm8SignExtended, immediateState);
    ok &= expect(addImm8Result.completed() &&
                     addImm8Result.state.registers[registerIndex(Register64::rax)] == 0U &&
                     (addImm8Result.state.rflags & flags64::zero) != 0U &&
                     (addImm8Result.state.rflags & flags64::carry) != 0U,
                 "83 sign-extends imm8 and performs a 32-bit ADD");

    constexpr std::array<std::uint8_t, 8> addImm32SignExtendedQword{
        0x48U, 0x81U, 0xC0U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x90U
    };
    immediateState.registers[registerIndex(Register64::rax)] = 1U;
    const auto addImm32QwordResult = run64(addImm32SignExtendedQword,
                                           immediateState);
    ok &= expect(addImm32QwordResult.completed() &&
                     addImm32QwordResult.state.registers[registerIndex(Register64::rax)] == 0U &&
                     (addImm32QwordResult.state.rflags & flags64::zero) != 0U,
                 "REX.W 81 sign-extends imm32 to a qword");

    constexpr std::array<std::uint8_t, 6> subImm32{
        0x81U, 0xE8U, 0x34U, 0x12U, 0x00U, 0x00U // sub eax, 0x1234; nop
    };
    immediateState.registers[registerIndex(Register64::rax)] = 0x1234U;
    const auto subImm32Result = run64(subImm32, immediateState);
    ok &= expect(subImm32Result.completed() &&
                     subImm32Result.state.registers[registerIndex(Register64::rax)] == 0U &&
                     (subImm32Result.state.rflags & flags64::zero) != 0U,
                 "81 SUB applies a full-width immediate");

    constexpr std::array<std::uint8_t, 4> xorImm8{
        0x80U, 0xF0U, 0x0FU, 0x90U // xor al, 0x0f
    };
    immediateState.registers[registerIndex(Register64::rax)] = 0x112233445566770FU;
    const auto xorImm8Result = run64(xorImm8, immediateState);
    ok &= expect(xorImm8Result.completed() &&
                     xorImm8Result.state.registers[registerIndex(Register64::rax)] ==
                         0x1122334455667700ULL,
                 "80 XOR immediate updates only the low byte");

    constexpr std::array<std::uint8_t, 6> addImm16{
        0x66U, 0x81U, 0xC0U, 0xFFU, 0xFFU, 0x90U // add ax, 0xffff
    };
    immediateState.registers[registerIndex(Register64::rax)] =
        0xAABBCCDDEEFF0001ULL;
    const auto addImm16Result = run64(addImm16, immediateState);
    ok &= expect(addImm16Result.completed() &&
                     addImm16Result.state.registers[registerIndex(Register64::rax)] ==
                         0xAABBCCDDEEFF0000ULL &&
                     (addImm16Result.state.rflags & flags64::carry) != 0U,
                 "66 81 performs a 16-bit ADD and preserves upper register bits");

    constexpr std::array<std::uint8_t, 4> cmpImm8{
        0x83U, 0xF8U, 0x01U, 0x90U // cmp eax, 1
    };
    immediateState.registers[registerIndex(Register64::rax)] = 1U;
    const auto cmpImm8Result = run64(cmpImm8, immediateState);
    ok &= expect(cmpImm8Result.completed() &&
                     cmpImm8Result.state.registers[registerIndex(Register64::rax)] == 1U &&
                     (cmpImm8Result.state.rflags & flags64::zero) != 0U,
                 "83 CMP updates flags without modifying its destination");

    constexpr std::array<std::uint8_t, 6> cmpEaxImm32{
        0x3DU, 0x9AU, 0x01U, 0x00U, 0x00U, 0x90U // cmp eax, 0x19a
    };
    immediateState.registers[registerIndex(Register64::rax)] = 0x19AU;
    const auto cmpEaxImm32Result = run64(cmpEaxImm32, immediateState);
    ok &= expect(cmpEaxImm32Result.completed() &&
                     cmpEaxImm32Result.state.registers[
                         registerIndex(Register64::rax)] == 0x19AU &&
                     (cmpEaxImm32Result.state.rflags & flags64::zero) != 0U,
                 "3D CMP EAX,imm32 updates flags without changing RAX");

    constexpr std::array<std::uint8_t, 4> truncatedCmpEaxImm32{
        0x3DU, 0x9AU, 0x01U, 0x00U
    };
    ok &= expect(run64(truncatedCmpEaxImm32).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated 3D CMP accumulator immediate");

    constexpr std::array<std::uint8_t, 4> addImmMemory{
        0x83U, 0x03U, 0x01U, 0x90U // add dword ptr [rbx], 1
    };
    constexpr std::uint64_t immediateMemoryAddress = dataBase + 176U;
    constexpr std::array<std::uint8_t, 4> immediateMemoryInitial{
        0xFFU, 0x00U, 0x00U, 0x00U
    };
    ok &= expect(memory.writeBytes(immediateMemoryAddress,
                                   immediateMemoryInitial),
                 "initializes an immediate arithmetic memory destination");
    CpuState64 immediateMemoryState{};
    immediateMemoryState.registers[registerIndex(Register64::rbx)] =
        immediateMemoryAddress;
    const auto addImmMemoryResult = run64(addImmMemory, memory,
                                          immediateMemoryState);
    std::array<std::uint8_t, 4> immediateMemoryAfter{};
    ok &= expect(addImmMemoryResult.completed() &&
                     memory.readBytes(immediateMemoryAddress,
                                      immediateMemoryAfter) &&
                     immediateMemoryAfter ==
                         std::array<std::uint8_t, 4>{0x00U, 0x01U, 0x00U, 0x00U},
                 "83 immediate ADD updates exactly four memory bytes");

    constexpr std::array<std::uint8_t, 2> truncatedArithmeticImmediate{
        0x83U, 0xC0U
    };
    ok &= expect(run64(truncatedArithmeticImmediate).reason ==
                     StopReason64::truncatedInstruction,
                 "detects a truncated arithmetic immediate");

    constexpr std::array<std::uint8_t, 4> adcImm8{
        0x83U, 0xD0U, 0x00U, 0x90U // adc eax, 0
    };
    immediateState.registers[registerIndex(Register64::rax)] = 0xFFFFFFFFU;
    immediateState.rflags |= flags64::carry;
    const auto adcImm8Result = run64(adcImm8, immediateState);
    ok &= expect(adcImm8Result.completed() &&
                     adcImm8Result.state.registers[registerIndex(Register64::rax)] == 0U &&
                     (adcImm8Result.state.rflags & flags64::carry) != 0U &&
                     (adcImm8Result.state.rflags & flags64::zero) != 0U,
                 "83 ADC includes carry-in and computes carry-out");
    constexpr std::array<std::uint8_t, 4> sbbImm8{
        0x83U, 0xD8U, 0x00U, 0x90U // sbb eax, 0
    };
    immediateState.registers[registerIndex(Register64::rax)] = 0U;
    immediateState.rflags |= flags64::carry;
    const auto sbbImm8Result = run64(sbbImm8, immediateState);
    ok &= expect(sbbImm8Result.completed() &&
                     sbbImm8Result.state.registers[registerIndex(Register64::rax)] ==
                         0xFFFFFFFFULL &&
                     (sbbImm8Result.state.rflags & flags64::carry) != 0U &&
                     (sbbImm8Result.state.rflags & flags64::sign) != 0U,
                 "83 SBB includes borrow-in and computes borrow-out");
    immediateState.registers[registerIndex(Register64::rax)] = 5U;
    immediateState.rflags &= ~flags64::carry;
    const auto adcNoCarryResult = run64(adcImm8, immediateState);
    ok &= expect(adcNoCarryResult.completed() &&
                     adcNoCarryResult.state.registers[registerIndex(Register64::rax)] == 5U,
                 "ADC with clear carry leaves the addend unchanged");
    constexpr std::array<std::uint8_t, 4> adcMemory{
        0x83U, 0x13U, 0x01U, 0x90U // adc dword ptr [rbx], 1
    };
    constexpr std::uint64_t adcMemoryAddress = dataBase + 184U;
    constexpr std::array<std::uint8_t, 4> adcMemoryInitial{
        0xFFU, 0xFFU, 0xFFU, 0xFFU
    };
    ok &= expect(memory.writeBytes(adcMemoryAddress, adcMemoryInitial),
                 "initializes an ADC memory destination");
    CpuState64 adcMemoryState{};
    adcMemoryState.registers[registerIndex(Register64::rbx)] = adcMemoryAddress;
    adcMemoryState.rflags |= flags64::carry;
    const auto adcMemoryResult = run64(adcMemory, memory, adcMemoryState);
    std::array<std::uint8_t, 4> adcMemoryAfter{};
    ok &= expect(adcMemoryResult.completed() &&
                     memory.readBytes(adcMemoryAddress, adcMemoryAfter) &&
                     adcMemoryAfter == std::array<std::uint8_t, 4>{0x01U, 0x00U, 0x00U, 0x00U} &&
                     (adcMemoryResult.state.rflags & flags64::carry) != 0U,
                 "ADC immediate updates memory and sets carry-out");

    constexpr std::array<std::uint8_t, 3> incEax{
        0xFFU, 0xC0U, 0x90U // inc eax
    };
    CpuState64 incState{};
    incState.registers[registerIndex(Register64::rax)] = 0xFFFFFFFFULL;
    incState.rflags |= flags64::carry;
    const auto incResult = run64(incEax, incState);
    ok &= expect(incResult.completed() &&
                     incResult.state.registers[registerIndex(Register64::rax)] == 0U &&
                     (incResult.state.rflags & flags64::zero) != 0U &&
                     (incResult.state.rflags & flags64::carry) != 0U,
                 "FF /0 INC wraps at operand width and preserves CF");

    constexpr std::array<std::uint8_t, 3> decEax{
        0xFFU, 0xC8U, 0x90U // dec eax
    };
    CpuState64 decState{};
    decState.registers[registerIndex(Register64::rax)] = 0U;
    const auto decResult = run64(decEax, decState);
    ok &= expect(decResult.completed() &&
                     decResult.state.registers[registerIndex(Register64::rax)] ==
                         0xFFFFFFFFULL &&
                     (decResult.state.rflags & flags64::sign) != 0U,
                 "FF /1 DEC updates result and arithmetic flags");

    {
        constexpr std::uint64_t codeBase = 0x0000000140001000ULL;
        constexpr std::uint64_t dataAddress = codeBase + 0x1000U;
        Memory64 guestMemory(0x4000U);
        ok &= expect(guestMemory.map(
                         codeBase, 0x100U,
                         MemoryPermissions64{true, true, false}),
                     "maps executable guest code for absolute-RIP execution");
        ok &= expect(guestMemory.map(
                         dataAddress, 0x100U,
                         MemoryPermissions64{true, true, false}),
                     "maps data for RIP-relative x64 loads");
        constexpr std::array<std::uint8_t, 7U> ripRelativeLoad{
            0x48U, 0x8BU, 0x05U, 0xF9U, 0x0FU, 0x00U, 0x00U
        };
        constexpr std::uint64_t dataValue = 0x1122334455667788ULL;
        ok &= expect(guestMemory.writeBytes(codeBase, ripRelativeLoad) &&
                         guestMemory.write64(dataAddress, dataValue),
                     "initializes a memory-backed RIP-relative load");
        ok &= expect(guestMemory.protect(
                         codeBase, 0x100U,
                         MemoryPermissions64{true, false, true}),
                     "marks initialized RIP-relative code executable");
        const auto memoryResult = run64FromMemory(
            guestMemory, codeBase, ripRelativeLoad.size());
        ok &= expect(memoryResult.completed() &&
                         memoryResult.state.rip == codeBase + ripRelativeLoad.size() &&
                         memoryResult.state.registers[registerIndex(Register64::rax)] ==
                             dataValue,
                     "fetches x64 instructions from guest memory with absolute RIP-relative addressing");
    }

    {
        constexpr std::uint64_t codeBase = 0x0000000141001000ULL;
        constexpr std::uint64_t stackBase = 0x0000000070000000ULL;
        constexpr std::uint64_t externalTarget = codeBase + 0x80U;
        Memory64 guestMemory(0x4000U);
        ok &= expect(guestMemory.map(
                         codeBase, 0x100U,
                         MemoryPermissions64{true, true, false}),
                     "maps code for an external-call handoff");
        ok &= expect(guestMemory.map(
                         stackBase, 0x1000U,
                         MemoryPermissions64{true, true, false}),
                     "maps a writable x64 guest stack");
        constexpr std::array<std::uint8_t, 5U> callExternal{
            0xE8U, 0x7BU, 0x00U, 0x00U, 0x00U
        };
        ok &= expect(guestMemory.writeBytes(codeBase, callExternal),
                     "writes a relative CALL to an external target");
        ok &= expect(guestMemory.protect(
                         codeBase, 0x100U,
                         MemoryPermissions64{true, false, true}),
                     "marks initialized CALL code executable");
        CpuState64 callState{};
        callState.registers[registerIndex(Register64::rsp)] = stackBase + 0x800U;
        const auto callResult = run64FromMemory(
            guestMemory, codeBase, callExternal.size(), callState);
        std::uint64_t returnAddress = 0U;
        ok &= expect(callResult.reason == StopReason64::externalCall &&
                         callResult.state.rip == externalTarget &&
                         callResult.state.registers[registerIndex(Register64::rsp)] ==
                             stackBase + 0x7F8U,
                     "stops at an external CALL with an absolute guest target");
        ok &= expect(guestMemory.read64(stackBase + 0x7F8U, returnAddress) &&
                         returnAddress == codeBase + callExternal.size(),
                     "pushes the absolute return address for an external CALL");
    }

    {
        constexpr std::uint64_t codeBase = 0x0000000142001000ULL;
        constexpr std::uint64_t stackBase = 0x0000000071000000ULL;
        constexpr std::uint64_t hostReturn = codeBase + 6U;
        Memory64 guestMemory(0x4000U);
        ok &= expect(guestMemory.map(
                         codeBase, 0x100U,
                         MemoryPermissions64{true, true, false}),
                     "maps code for an external-return handoff");
        ok &= expect(guestMemory.map(
                         stackBase, 0x1000U,
                         MemoryPermissions64{true, true, false}),
                     "maps the stack for an external-return handoff");
        constexpr std::array<std::uint8_t, 6U> returnValue{
            0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U, 0xC3U
        };
        ok &= expect(guestMemory.writeBytes(codeBase, returnValue) &&
                         guestMemory.write64(stackBase + 0x800U, hostReturn),
                     "initializes a guest function and host return address");
        ok &= expect(guestMemory.protect(
                         codeBase, 0x100U,
                         MemoryPermissions64{true, false, true}),
                     "marks initialized return code executable");
        CpuState64 returnState{};
        returnState.registers[registerIndex(Register64::rsp)] = stackBase + 0x800U;
        const auto returnResult = run64FromMemory(
            guestMemory, codeBase, returnValue.size(), returnState);
        ok &= expect(returnResult.reason == StopReason64::externalReturn &&
                         returnResult.state.rip == hostReturn &&
                         returnResult.state.registers[registerIndex(Register64::rax)] ==
                             42U &&
                         returnResult.state.registers[registerIndex(Register64::rsp)] ==
                             stackBase + 0x808U,
                     "returns control to the host with absolute RIP and restored RSP");
    }

    {
        constexpr std::uint64_t codeBase = 0x0000000143001000ULL;
        Memory64 guestMemory(0x1000U);
        ok &= expect(guestMemory.map(
                         codeBase, 0x100U,
                         MemoryPermissions64{true, true, false}),
                     "maps non-executable memory for fetch-permission validation");
        constexpr std::array<std::uint8_t, 1U> nop{0x90U};
        ok &= expect(guestMemory.writeBytes(codeBase, nop),
                     "writes an instruction into non-executable guest memory");
        const auto result = run64FromMemory(guestMemory, codeBase, nop.size());
        ok &= expect(result.reason == StopReason64::memoryFault,
                     "rejects instruction fetch from non-executable guest memory");
    }

    {
        constexpr std::uint64_t codeBase = 0x0000000144001000ULL;
        Memory64 guestMemory(0x1000U);
        ok &= expect(guestMemory.map(
                         codeBase, 0x100U,
                         MemoryPermissions64{true, true, false}),
                     "maps code for a backward external branch");
        constexpr std::array<std::uint8_t, 5U> jumpBackward{
            0xE9U, 0xEBU, 0xFFU, 0xFFU, 0xFFU
        };
        ok &= expect(guestMemory.writeBytes(codeBase, jumpBackward),
                     "writes a negative-displacement external JMP");
        ok &= expect(guestMemory.protect(
                         codeBase, 0x100U,
                         MemoryPermissions64{true, false, true}),
                     "marks initialized backward-branch code executable");
        const auto result =
            run64FromMemory(guestMemory, codeBase, jumpBackward.size());
        ok &= expect(result.reason == StopReason64::externalBranch &&
                         result.state.rip == codeBase - 0x10U,
                     "preserves backward external branch targets below the code region");
    }

    {
        constexpr std::uint64_t simdBase = 0x0000000145000000ULL;
        Memory64 simdMemory(0x1000U);
        ok &= expect(simdMemory.map(
                         simdBase, 0x1000U,
                         MemoryPermissions64{true, true, false}),
                     "maps guest memory for SSE vector tests");
        std::array<std::uint8_t, 16U> vectorInput{};
        for (std::size_t index = 0U; index < vectorInput.size(); ++index)
            vectorInput[index] = static_cast<std::uint8_t>(index + 1U);
        ok &= expect(simdMemory.writeBytes(simdBase + 1U, vectorInput),
                     "initializes an unaligned 128-bit SSE source");
        CpuState64 simdState{};
        simdState.registers[registerIndex(Register64::rbx)] = simdBase + 1U;
        constexpr std::array<std::uint8_t, 3U> movupsLoad{
            0x0FU, 0x10U, 0x03U // movups xmm0, [rbx]
        };
        const auto movupsResult = run64(movupsLoad, simdMemory, simdState);
        ok &= expect(movupsResult.completed() &&
                         movupsResult.state.xmmRegisters[0U] == vectorInput,
                     "MOVUPS loads an unaligned 128-bit guest-memory value");
        constexpr std::array<std::uint8_t, 4U> movupsStore{
            0x0FU, 0x11U, 0x43U, 0x20U // movups [rbx+0x20], xmm0
        };
        auto storeState = movupsResult.state;
        storeState.rip = 0U; // Each run64 span starts at offset zero.
        const auto storeResult = run64(
            movupsStore, simdMemory, storeState);
        std::array<std::uint8_t, 16U> storedVector{};
        ok &= expect(storeResult.completed() &&
                         simdMemory.readBytes(simdBase + 0x21U, storedVector) &&
                         storedVector == vectorInput,
                     "MOVUPS stores all 128 bits to an unaligned guest address");

        CpuState64 alignedState{};
        alignedState.xmmRegisters[1U] = vectorInput;
        constexpr std::array<std::uint8_t, 4U> movdqaRegister{
            0x66U, 0x0FU, 0x6FU, 0xC1U // movdqa xmm0, xmm1
        };
        const auto movdqaResult = run64(movdqaRegister, alignedState);
        ok &= expect(movdqaResult.completed() &&
                         movdqaResult.state.xmmRegisters[0U] == vectorInput,
                     "MOVDQA copies a full XMM register");
        constexpr std::array<std::uint8_t, 5U> movdquUnaligned{
            0xF3U, 0x0FU, 0x6FU, 0x43U, 0x01U // movdqu xmm0, [rbx+1]
        };
        alignedState.registers[registerIndex(Register64::rbx)] = simdBase;
        const auto movdquResult = run64(
            movdquUnaligned, simdMemory, alignedState);
        ok &= expect(movdquResult.completed() &&
                         movdquResult.state.xmmRegisters[0U] == vectorInput,
                     "MOVDQU accepts an unaligned 128-bit memory operand");

        CpuState64 xorState{};
        xorState.xmmRegisters[0U].fill(0xF0U);
        xorState.xmmRegisters[1U].fill(0x0FU);
        std::array<std::uint8_t, 16U> xorExpected{};
        xorExpected.fill(0xFFU);
        constexpr std::array<std::uint8_t, 4U> pxor{
            0x66U, 0x0FU, 0xEFU, 0xC1U // pxor xmm0, xmm1
        };
        const auto xorResult = run64(pxor, xorState);
        ok &= expect(xorResult.completed() &&
                         xorResult.state.xmmRegisters[0U] ==
                             xorExpected,
                     "PXOR performs a 128-bit bitwise XOR");

        constexpr std::array<std::uint8_t, 4U> xorps{
            0x0FU, 0x57U, 0xC1U, 0x90U // xorps xmm0, xmm1; nop
        };
        const auto xorpsResult = run64(xorps, xorState);
        ok &= expect(xorpsResult.completed() &&
                         xorpsResult.state.xmmRegisters[0U] ==
                             xorExpected,
                     "XORPS shares the XMM bitwise execution path");

        constexpr std::array<std::uint8_t, 3U> movapsMisaligned{
            0x0FU, 0x28U, 0x03U // movaps xmm0, [rbx]
        };
        const auto alignmentFault = run64(
            movapsMisaligned, simdMemory, simdState);
        ok &= expect(alignmentFault.reason == StopReason64::memoryFault,
                     "MOVAPS rejects an unaligned memory operand");

        constexpr std::array<std::uint8_t, 4U> movdqaMisaligned{
            0x66U, 0x0FU, 0x6FU, 0x03U // movdqa xmm0, [rbx]
        };
        const auto dqaAlignmentFault = run64(
            movdqaMisaligned, simdMemory, simdState);
        ok &= expect(dqaAlignmentFault.reason == StopReason64::memoryFault,
                     "MOVDQA rejects an unaligned memory operand");

        constexpr std::array<std::uint8_t, 4U> movapsExtended{
            0x44U, 0x0FU, 0x10U, 0xC1U // movups xmm8, xmm1
        };
        const auto extendedResult = run64(movapsExtended, alignedState);
        ok &= expect(extendedResult.completed() &&
                         extendedResult.state.xmmRegisters[8U] ==
                             alignedState.xmmRegisters[1U],
                     "REX.R selects XMM8 in an SSE register move");
    }

    {
        constexpr std::uint64_t stosBase = 0x0000000146000000ULL;
        Memory64 stosMemory(0x1000U);
        ok &= expect(stosMemory.map(
                         stosBase, 0x1000U,
                         MemoryPermissions64{true, true, false}),
                     "maps guest memory for REP STOS");
        CpuState64 stosState{};
        stosState.registers[registerIndex(Register64::rax)] = 0xAABBCCDDU;
        stosState.registers[registerIndex(Register64::rcx)] = 3U;
        stosState.registers[registerIndex(Register64::rdi)] = stosBase + 0x100U;
        constexpr std::array<std::uint8_t, 2U> repStosd{0xF3U, 0xABU};
        const auto stosResult = run64(repStosd, stosMemory, stosState);
        std::array<std::uint8_t, 12U> storedDwords{};
        constexpr std::array<std::uint8_t, 12U> expectedDwords{
            0xDDU, 0xCCU, 0xBBU, 0xAAU,
            0xDDU, 0xCCU, 0xBBU, 0xAAU,
            0xDDU, 0xCCU, 0xBBU, 0xAAU
        };
        ok &= expect(stosResult.completed() &&
                         stosMemory.readBytes(stosBase + 0x100U, storedDwords) &&
                         storedDwords == expectedDwords &&
                         stosResult.state.registers[registerIndex(Register64::rcx)] == 0U &&
                         stosResult.state.registers[registerIndex(Register64::rdi)] ==
                             stosBase + 0x10CU,
                     "REP STOSD fills RCX dwords and advances RDI");
    }

    {
        constexpr std::uint64_t stosByteBase = 0x0000000146100000ULL;
        Memory64 stosByteMemory(0x1000U);
        ok &= expect(stosByteMemory.map(
                         stosByteBase, 0x1000U,
                         MemoryPermissions64{true, true, false}),
                     "maps guest memory for REP STOSB");
        CpuState64 stosByteState{};
        stosByteState.registers[registerIndex(Register64::rax)] = 0x5AU;
        stosByteState.registers[registerIndex(Register64::rcx)] = 4U;
        stosByteState.registers[registerIndex(Register64::rdi)] =
            stosByteBase + 0x200U;
        constexpr std::array<std::uint8_t, 2U> repStosb{0xF3U, 0xAAU};
        const auto stosByteResult =
            run64(repStosb, stosByteMemory, stosByteState);
        constexpr std::array<std::uint8_t, 4U> expectedBytes{
            0x5AU, 0x5AU, 0x5AU, 0x5AU
        };
        std::array<std::uint8_t, 4U> storedBytes{};
        ok &= expect(stosByteResult.completed() &&
                         stosByteMemory.readBytes(
                             stosByteBase + 0x200U, storedBytes) &&
                         storedBytes == expectedBytes &&
                         stosByteResult.state.registers[
                             registerIndex(Register64::rcx)] == 0U &&
                         stosByteResult.state.registers[
                             registerIndex(Register64::rdi)] ==
                             stosByteBase + 0x204U,
                     "REP STOSB fills RCX bytes and advances RDI");
    }

    {
        constexpr std::uint64_t stosBackwardBase = 0x0000000146150000ULL;
        Memory64 stosBackwardMemory(0x1000U);
        ok &= expect(stosBackwardMemory.map(
                         stosBackwardBase, 0x1000U,
                         MemoryPermissions64{true, true, false}),
                     "maps guest memory for backward REP STOSB");
        CpuState64 stosBackwardState{};
        stosBackwardState.registers[registerIndex(Register64::rax)] = 0xA5U;
        stosBackwardState.registers[registerIndex(Register64::rcx)] = 3U;
        stosBackwardState.registers[registerIndex(Register64::rdi)] =
            stosBackwardBase + 0x203U;
        stosBackwardState.rflags |= flags64::direction;
        constexpr std::array<std::uint8_t, 2U> backwardRepStosb{
            0xF3U, 0xAAU
        };
        const auto backwardResult = run64(
            backwardRepStosb, stosBackwardMemory, stosBackwardState);
        constexpr std::array<std::uint8_t, 3U> expectedBackwardBytes{
            0xA5U, 0xA5U, 0xA5U
        };
        std::array<std::uint8_t, 3U> storedBackwardBytes{};
        ok &= expect(backwardResult.completed() &&
                         stosBackwardMemory.readBytes(
                             stosBackwardBase + 0x201U, storedBackwardBytes) &&
                         storedBackwardBytes == expectedBackwardBytes &&
                         backwardResult.state.registers[
                             registerIndex(Register64::rcx)] == 0U &&
                         backwardResult.state.registers[
                             registerIndex(Register64::rdi)] ==
                             stosBackwardBase + 0x200U &&
                         (backwardResult.state.rflags & flags64::direction) != 0U,
                     "REP STOSB honors DF and decrements RDI");
    }

    {
        constexpr std::uint64_t sequenceBase = 0x0000000146200000ULL;
        Memory64 sequenceMemory(0x1000U);
        ok &= expect(sequenceMemory.map(
                         sequenceBase, 0x1000U,
                         MemoryPermissions64{true, true, false}),
                     "maps guest memory for REP STOSB followed by stack MOV");
        CpuState64 sequenceState{};
        sequenceState.registers[registerIndex(Register64::rax)] = 0x5AU;
        sequenceState.registers[registerIndex(Register64::rcx)] = 2U;
        sequenceState.registers[registerIndex(Register64::rdi)] =
            sequenceBase + 0x100U;
        sequenceState.registers[registerIndex(Register64::rsp)] =
            sequenceBase + 0x800U;
        constexpr std::array<std::uint8_t, 10U> repStosbThenMovStack{
            0xF3U, 0xAAU,                         // rep stosb
            0xC7U, 0x44U, 0x24U, 0x48U,           // mov dword ptr [rsp+0x48], 0
            0x00U, 0x00U, 0x00U, 0x00U
        };
        const auto sequenceResult = run64(
            repStosbThenMovStack, sequenceMemory, sequenceState);
        constexpr std::array<std::uint8_t, 2U> expectedSequenceBytes{
            0x5AU, 0x5AU
        };
        std::array<std::uint8_t, 2U> storedSequenceBytes{};
        std::array<std::uint8_t, 4U> storedStackDword{
            0xFFU, 0xFFU, 0xFFU, 0xFFU
        };
        ok &= expect(sequenceResult.completed() &&
                         sequenceMemory.readBytes(
                             sequenceBase + 0x100U, storedSequenceBytes) &&
                         storedSequenceBytes == expectedSequenceBytes &&
                         sequenceMemory.readBytes(
                             sequenceBase + 0x848U, storedStackDword) &&
                         storedStackDword == std::array<std::uint8_t, 4U>{
                             0U, 0U, 0U, 0U} &&
                         sequenceResult.state.registers[
                             registerIndex(Register64::rcx)] == 0U &&
                         sequenceResult.state.registers[
                             registerIndex(Register64::rdi)] ==
                             sequenceBase + 0x102U,
                     "executes REP STOSB followed by C7 [RSP+disp8], imm32");
    }

    {
        CpuState64 leaState{};
        leaState.registers[registerIndex(Register64::rdx)] = 0x1234567800000300ULL;
        constexpr std::array<std::uint8_t, 6U> leaEax{
            0x8DU, 0x82U, 0x00U, 0xFEU, 0xFFU, 0xFFU // lea eax, [rdx-0x200]
        };
        const auto leaResult = run64(leaEax, leaState);
        ok &= expect(leaResult.completed() &&
                         leaResult.state.registers[registerIndex(Register64::rax)] == 0x100U,
                     "32-bit LEA calculates an address and zero-extends EAX");

        constexpr std::array<std::uint8_t, 4U> leaAx{
            0x66U, 0x8DU, 0x42U, 0x10U // lea ax, [rdx+0x10]
        };
        const auto lea16Result = run64(leaAx, leaState);
        ok &= expect(lea16Result.completed() &&
                         lea16Result.state.registers[registerIndex(Register64::rax)] ==
                             0x310ULL,
                     "16-bit LEA updates only the low AX register");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
