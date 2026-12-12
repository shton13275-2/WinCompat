#include "wincompat/runtime/Win32StringApi.hpp"
#include "Harness.hpp"

#include <cstdint>
#include <string>
#include <vector>

using namespace harness;

// Every case rewrites its input immediately before the call so that a shared
// scratch buffer can never leak bytes (or a different encoding) into the next
// expectation.
int main() {
    Fixture fixture;
    const std::uint32_t thunkBase = 0x6F000000U;

    const auto installed = wincompat::runtime::registerStringWin32Apis(
        fixture.registry, fixture.dispatcher, fixture.memory, fixture.environment,
        thunkBase);
    check(installed.success, "string APIs install");
    check(installed.apiCount == 4U, "four string APIs installed");
    check(installed.thunkBase == thunkBase, "thunk base reported back");

    std::uint32_t result = 0U;

    // ---- MultiByteToWideChar: required-size query --------------------------
    std::uint32_t source = fixture.writeAnsi(Fixture::kBufferA, "Hello");
    fixture.reset();
    check(fixture.invoke("MultiByteToWideChar", {65001U, 0U, source, 5U, 0U, 0U}, result),
          "size query runs");
    check(result == 5U, "size query returns 5 code units");

    // ---- MultiByteToWideChar: real conversion -----------------------------
    source = fixture.writeAnsi(Fixture::kBufferA, "Hello");
    fixture.reset();
    check(fixture.invoke("MultiByteToWideChar",
                         {65001U, 0U, source, 5U, Fixture::kBufferB, 8U}, result),
          "conversion runs");
    check(result == 5U, "conversion returns 5");
    check(fixture.readWideAscii(Fixture::kBufferB, 5U) == "Hello", "buffer holds Hello");

    // ---- ACP (cp1252) mapping of a high byte ------------------------------
    {
        std::vector<std::uint8_t> asciiPlusE9{'c', 'a', 'f', 0xE9U, 0U};
        check(fixture.memory.writeBytes(Fixture::kBufferA, asciiPlusE9),
              "cp1252 sample written");
        fixture.reset();
        check(fixture.invoke("MultiByteToWideChar",
                             {0U, 0U, Fixture::kBufferA, 4U, Fixture::kBufferB, 8U},
                             result),
              "ACP conversion runs");
        check(result == 4U, "ACP length is 4");
        std::uint8_t low = 0U;
        std::uint8_t high = 0U;
        check(fixture.memory.read8(Fixture::kBufferB + 6U, low) &&
                  fixture.memory.read8(Fixture::kBufferB + 7U, high),
              "last unit readable");
        check(low == 0xE9U && high == 0x00U, "cp1252 0xE9 maps to U+00E9");
    }

    // ---- Insufficient buffer ----------------------------------------------
    source = fixture.writeAnsi(Fixture::kBufferA, "Hello");
    fixture.reset();
    check(fixture.invoke("MultiByteToWideChar",
                         {65001U, 0U, source, 5U, Fixture::kBufferB, 2U}, result),
          "short buffer runs");
    check(result == 0U, "short buffer returns 0");
    check(fixture.environment.lastError() == 122U, "short buffer sets error 122");

    // ---- NULL-terminated input counts the terminator ----------------------
    source = fixture.writeAnsi(Fixture::kBufferA, "Hello");
    fixture.reset();
    check(fixture.invoke("MultiByteToWideChar",
                         {65001U, 0U, source, 0xFFFFFFFFU, 0U, 0U}, result),
          "null-terminated query runs");
    check(result == 6U, "terminator counted");

    // ---- Unsupported code page -------------------------------------------
    source = fixture.writeAnsi(Fixture::kBufferA, "Hello");
    fixture.reset();
    check(fixture.invoke("MultiByteToWideChar", {932U, 0U, source, 5U, 0U, 0U}, result),
          "unsupported page runs");
    check(result == 0U, "unsupported page returns 0");
    check(fixture.environment.lastError() == 87U, "unsupported page sets error 87");

    // ---- WideCharToMultiByte ---------------------------------------------
    std::uint32_t wideSource = fixture.writeWide(Fixture::kBufferA, "Hello");
    fixture.reset();
    check(fixture.invoke("WideCharToMultiByte",
                         {65001U, 0U, wideSource, 5U, Fixture::kBufferB, 16U, 0U, 0U},
                         result),
          "WideCharToMultiByte runs");
    check(result == 5U, "wide conversion returns 5");
    check(fixture.readAnsi(Fixture::kBufferB, 5U) == "Hello", "narrow buffer holds Hello");

    // ---- cp437 round trip of a box-drawing byte --------------------------
    {
        std::vector<std::uint8_t> block{0xDBU, 0U};
        check(fixture.memory.writeBytes(Fixture::kBufferA, block), "cp437 sample written");
        fixture.reset();
        check(fixture.invoke("MultiByteToWideChar",
                             {1U, 0U, Fixture::kBufferA, 1U, Fixture::kBufferC, 4U},
                             result),
              "cp437 decodes block");
        check(result == 1U, "cp437 block is one unit");

        fixture.reset();
        check(fixture.invoke("WideCharToMultiByte",
                             {1U, 0U, Fixture::kBufferC, 1U, Fixture::kBufferB, 4U, 0U, 0U},
                             result),
              "cp437 re-encodes block");
        check(result == 1U, "cp437 block encodes to one byte");
        std::uint8_t back = 0U;
        check(fixture.memory.read8(Fixture::kBufferB, back), "block byte readable");
        check(back == 0xDBU, "cp437 block round trips");
    }

    // ---- Substitution and lpUsedDefaultChar ------------------------------
    {
        // "A" followed by U+4E2D and a terminator.
        check(fixture.memory.write8(Fixture::kBufferA, 0x41U), "A written");
        check(fixture.memory.write8(Fixture::kBufferA + 1U, 0x00U), "A terminator high");
        check(fixture.memory.write8(Fixture::kBufferA + 2U, 0x2DU), "cjk low byte");
        check(fixture.memory.write8(Fixture::kBufferA + 3U, 0x4EU), "cjk high byte");
        check(fixture.memory.write8(Fixture::kBufferA + 4U, 0x00U), "terminator low");
        check(fixture.memory.write8(Fixture::kBufferA + 5U, 0x00U), "terminator high");
        // Clear the flag slot so a stale 1 cannot pass the assertion below.
        check(fixture.memory.write32(Fixture::kBufferC, 0U), "flag slot cleared");

        fixture.reset();
        check(fixture.invoke("WideCharToMultiByte",
                             {1252U, 0U, Fixture::kBufferA, 2U, Fixture::kBufferB, 8U,
                              0U, Fixture::kBufferC},
                             result),
              "substitution runs");
        check(result == 2U, "two bytes written");
        check(fixture.readAnsi(Fixture::kBufferB, 2U) == "A?", "CJK becomes question mark");
        std::uint32_t usedDefault = 0U;
        check(fixture.memory.read32(Fixture::kBufferC, usedDefault), "flag readable");
        check((usedDefault & 0xFFU) == 1U, "lpUsedDefaultChar reports substitution");
    }

    // ---- lstrlenA / lstrlenW --------------------------------------------
    source = fixture.writeAnsi(Fixture::kBufferA, "Hello");
    fixture.reset();
    check(fixture.invoke("lstrlenA", {source}, result), "lstrlenA runs");
    check(result == 5U, "lstrlenA is 5");

    wideSource = fixture.writeWide(Fixture::kBufferA, "Hello");
    fixture.reset();
    check(fixture.invoke("lstrlenW", {wideSource}, result), "lstrlenW runs");
    check(result == 5U, "lstrlenW is 5");

    // Empty string is zero, not an error.
    source = fixture.writeAnsi(Fixture::kBufferA, "");
    fixture.reset();
    check(fixture.invoke("lstrlenA", {source}, result), "empty lstrlenA runs");
    check(result == 0U && fixture.environment.lastError() == 0U, "empty string is 0");

    // ---- kernelbase mirroring -------------------------------------------
    source = fixture.writeAnsi(Fixture::kBufferA, "Hello");
    fixture.reset();
    check(fixture.invokeKernelbase("lstrlenA", {source}, result), "kernelbase resolves");
    check(result == 5U, "kernelbase returns the same value");

    // ---- Install guards --------------------------------------------------
    const auto again = wincompat::runtime::registerStringWin32Apis(
        fixture.registry, fixture.dispatcher, fixture.memory, fixture.environment,
        thunkBase + 0x1000U);
    check(!again.success, "duplicate install is rejected");

    const auto misaligned = wincompat::runtime::registerStringWin32Apis(
        fixture.registry, fixture.dispatcher, fixture.memory, fixture.environment,
        thunkBase + 0x8008U);
    check(!misaligned.success, "misaligned base is rejected");

    return finish("String Win32 API tests");
}
