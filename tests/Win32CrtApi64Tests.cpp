#include "wincompat/runtime/Win32CrtApi64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAIL: " << message << '\n';
    return condition;
}
} // namespace

int main() {
    using namespace wincompat;
    bool ok = true;
    cpu::Memory64 memory(0x40000U);
    runtime::ApiRegistry registry;
    runtime::GuestApiDispatcher64 dispatcher;
    runtime::Win32ApiEnvironment64 environment(1U, 1U);
    runtime::GuestMemoryManager64 manager(memory);
    std::uint32_t heapError = 0U;
    ok &= expect(manager.initialize(heapError), "initializes the process heap");
    ok &= expect(memory.map(0x70000000ULL, 0x1000U), "maps the guest call stack");

    const auto installed = runtime::registerCrtWin32Apis64(
        registry, dispatcher, memory, environment, manager, 0x50003000ULL);
    ok &= expect(installed.success && installed.apiCount == runtime::kCrtWin32Api64Count,
                 "registers the supported MSVCRT base functions");

    const auto invoke = [&](const char* name, std::uint64_t first,
                            std::uint64_t second, std::uint64_t third) {
        pe::ImportedSymbol symbol{};
        symbol.name = name;
        const auto resolved = registry.resolve("msvcrt.dll", symbol);
        if (resolved.status != runtime::ApiLookupStatus::found) {
            return std::pair<bool, std::uint64_t>{false, 0U};
        }
        constexpr std::uint64_t rsp = 0x70000100ULL;
        constexpr std::uint64_t returnAddress = 0x70000200ULL;
        if (!memory.write64(rsp, returnAddress)) {
            return std::pair<bool, std::uint64_t>{false, 0U};
        }
        cpu::CpuState64 state{};
        state.registers[cpu::registerIndex(cpu::Register64::rsp)] = rsp;
        state.registers[cpu::registerIndex(cpu::Register64::rcx)] = first;
        state.registers[cpu::registerIndex(cpu::Register64::rdx)] = second;
        state.registers[cpu::registerIndex(cpu::Register64::r8)] = third;
        const auto dispatched = dispatcher.dispatch(
            resolved.guestAddress, state, memory, returnAddress);
        return std::pair<bool, std::uint64_t>{
            dispatched.success,
            state.registers[cpu::registerIndex(cpu::Register64::rax)]};
    };

    const auto allocation = invoke("malloc", 32U, 0U, 0U);
    ok &= expect(allocation.first && allocation.second != 0U,
                 "malloc returns a guest heap allocation");
    const auto fill = invoke("memset", allocation.second, 0x41U, 5U);
    ok &= expect(fill.first && fill.second == allocation.second,
                 "memset fills guest memory and returns the destination");
    std::array<std::uint8_t, 5U> bytes{};
    ok &= expect(memory.readBytes(allocation.second, bytes) &&
                     bytes == std::array<std::uint8_t, 5U>{
                         0x41U, 0x41U, 0x41U, 0x41U, 0x41U},
                 "memset writes the expected bytes");
    const std::array<std::uint8_t, 2U> terminator{0U, 0U};
    ok &= expect(memory.writeBytes(allocation.second + 5U, terminator),
                 "writes a string terminator");
    const auto length = invoke("strlen", allocation.second, 0U, 0U);
    ok &= expect(length.first && length.second == 5U,
                 "strlen reads a bounded guest C string");
    const auto freed = invoke("free", allocation.second, 0U, 0U);
    ok &= expect(freed.first && freed.second == 0U,
                 "free releases the guest heap allocation");

    std::string cleanupError;
    ok &= expect(manager.release(cleanupError), "releases the guest heap");
    ok &= expect(memory.unmap(0x50003000ULL,
                     runtime::kCrtWin32Api64Count * 16U),
                 "unmaps the C runtime thunk range");
    for (std::size_t index = 0U; index < runtime::kCrtWin32Api64Count; ++index) {
        static_cast<void>(dispatcher.unregisterHandler(
            0x50003000ULL + index * 16U));
    }
    ok &= expect(registry.unregisterModule("msvcrt.dll"),
                 "unregisters the MSVCRT namespace");
    ok &= expect(memory.unmap(0x70000000ULL, 0x1000U),
                 "unmaps the guest call stack");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
