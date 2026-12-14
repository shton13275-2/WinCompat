#include "wincompat/runtime/GuestTlsStorage64.hpp"

#include <cstdlib>
#include <iostream>
#include <vector>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAILED: " << message << '\n';
    return condition;
}
}

int main() {
    using namespace wincompat;
    bool ok = true;
    {
        cpu::Memory64 memory(0x10000U);
        const std::vector<runtime::GuestTlsModuleLayout64> modules{
            {"a.dll", 0x180000000ULL, true,
             pe::TlsDirectory64{0U, 32U, 0U, 0U, 16U, 0U, {}}},
            {"b.dll", 0x180010000ULL, false, {}},
            {"c.dll", 0x180020000ULL, true,
             pe::TlsDirectory64{0U, 0U, 0U, 0U, 0U, 0U, {}}}};
        const auto allocated = runtime::allocateGuestTlsStorage64(
            memory, modules, 0x60000000ULL, 0x60010000ULL);
        ok &= expect(allocated.valid && allocated.blockBases.size() == 2U &&
                         allocated.vectorBase != 0U,
                     "allocates one block per TLS-bearing module and a vector");
        ok &= expect(allocated.blockBases[0U] != allocated.blockBases[1U] &&
                         allocated.vectorBase != allocated.blockBases[0U] &&
                         allocated.vectorBase != allocated.blockBases[1U],
                     "keeps TLS blocks and vector in distinct mappings");
        ok &= expect(memory.regionCount() == 3U,
                     "retains exactly the successful TLS mappings");
        for (std::size_t i = 0U; i < allocated.blockBases.size(); ++i) {
            const auto size = i == 0U ? 48U : 1U;
            ok &= expect(memory.unmap(allocated.blockBases[i], size),
                         "allows caller to release a TLS block");
        }
        ok &= expect(memory.unmap(allocated.vectorBase, 16U),
                     "allows caller to release the TLS vector");
    }
    {
        cpu::Memory64 memory(0x100U);
        const std::vector<runtime::GuestTlsModuleLayout64> modules{
            {"small.dll", 0x180000000ULL, true,
             pe::TlsDirectory64{0U, 16U, 0U, 0U, 0U, 0U, {}}},
            {"large.dll", 0x180010000ULL, true,
             pe::TlsDirectory64{0U, 0x100U, 0U, 0U, 0x100U, 0U, {}}}};
        const auto allocated = runtime::allocateGuestTlsStorage64(
            memory, modules, 0x60000000ULL, 0x60010000ULL);
        ok &= expect(!allocated.valid && memory.mappedBytes() == 0U &&
                         memory.regionCount() == 0U,
                     "rolls back earlier reservations when a later allocation fails");
    }
    {
        cpu::Memory64 memory(0x100U);
        const std::vector<runtime::GuestTlsModuleLayout64> modules{
            {"plain.dll", 0x180000000ULL, false, {}}};
        const auto allocated = runtime::allocateGuestTlsStorage64(
            memory, modules);
        ok &= expect(allocated.valid && allocated.blockBases.empty() &&
                         allocated.vectorBase == 0U &&
                         memory.mappedBytes() == 0U,
                     "does not allocate TLS storage when no module has TLS");
    }
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
