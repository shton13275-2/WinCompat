#include "wincompat/cpu/CpuState64.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

} // namespace

int main() {
    bool ok = true;
    wincompat::cpu::CpuState64 state{};

    ok &= expect(state.registers.size() == 16U,
                 "provides all sixteen general-purpose x64 registers");
    ok &= expect(state.rip == 0U,
                 "initializes the instruction pointer");
    ok &= expect(state.rflags == wincompat::cpu::flags64::reserved,
                 "initializes RFLAGS with the architectural reserved bit");
    ok &= expect(state.fsBase == 0U && state.gsBase == 0U,
                 "tracks FS and GS segment bases independently");

    for (std::size_t i = 0; i < state.registers.size(); ++i) {
        state.registers[i] = 0x100000000ULL + i;
    }
    ok &= expect(
        state.registers[wincompat::cpu::registerIndex(
            wincompat::cpu::Register64::r15)] == 0x10000000FULL,
        "keeps the high registers distinct and 64-bit wide");
    ok &= expect(
        state.registers[wincompat::cpu::registerIndex(
            wincompat::cpu::Register64::rax)] == 0x100000000ULL,
        "keeps the legacy register prefix in x86-compatible order");

    state.rip = 0x00007FFF12345678ULL;
    state.fsBase = 0x00007FFF00000000ULL;
    state.gsBase = 0xFFFF800000000000ULL;
    ok &= expect(state.rip == 0x00007FFF12345678ULL,
                 "stores a canonical user-space RIP value");
    ok &= expect(state.fsBase != state.gsBase,
                 "does not alias FS and GS bases");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
