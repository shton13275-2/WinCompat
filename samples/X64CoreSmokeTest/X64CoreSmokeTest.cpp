#include <cstdint>

namespace {
#if defined(__GNUC__)
__attribute__((noinline))
#endif
std::uint32_t transform(std::uint32_t value) {
    return ((value << 3U) ^ (value >> 2U)) + 0x13579BDFU;
}
}

extern "C" int entry() {
    std::uint32_t total = 0U;
    for (std::uint32_t i = 0U; i < 24U; ++i) {
        total += transform(i + 3U);
    }

    // A successful run returns 0x57430001. Any arithmetic, loop,
    // conditional-branch, CALL/RET, or stack error returns a distinct code.
    return total == 0xD036A816U ? 0x57430001 : 0x5743E001;
}
