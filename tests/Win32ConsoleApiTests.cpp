#include "wincompat/runtime/Win32ConsoleApi.hpp"
#include "Harness.hpp"

#include <cstdint>
#include <string>

using namespace harness;

namespace {

std::string textOf(const std::vector<std::uint8_t>& bytes) {
    return std::string(bytes.begin(), bytes.end());
}

} // namespace

int main() {
    Fixture fixture;
    wincompat::runtime::GuestConsole console;
    const std::uint32_t thunkBase = 0x6F100000U;

    const auto installed = wincompat::runtime::registerConsoleWin32Apis(
        fixture.registry, fixture.dispatcher, fixture.memory, fixture.environment,
        console, thunkBase);
    check(installed.success, "console APIs install");
    check(installed.apiCount == 8U, "eight console APIs installed");

    std::uint32_t result = 0U;

    // GetStdHandle returns the documented pseudo handles.
    fixture.reset();
    check(fixture.invoke("GetStdHandle",
                         {wincompat::runtime::kStdOutputHandle}, result),
          "GetStdHandle runs");
    check(result == wincompat::runtime::kStdOutputHandle, "stdout handle");
    fixture.reset();
    check(fixture.invoke("GetStdHandle",
                         {wincompat::runtime::kStdErrorHandle}, result),
          "GetStdHandle stderr runs");
    check(result == wincompat::runtime::kStdErrorHandle, "stderr handle");
    fixture.reset();
    check(fixture.invoke("GetStdHandle", {0x12345678U}, result),
          "invalid handle runs");
    check(result == 0U && fixture.environment.lastError() == 6U,
          "invalid handle sets error 6");

    // WriteConsoleA appends to the output buffer and reports the count.
    const std::uint32_t text = fixture.writeAnsi(Fixture::kBufferA, "Hello\n");
    fixture.reset();
    check(fixture.invoke("WriteConsoleA",
                         {wincompat::runtime::kStdOutputHandle, text, 6U,
                          Fixture::kBufferC, 0U},
                         result),
          "WriteConsoleA runs");
    check(result == 1U, "WriteConsoleA succeeds");
    check(textOf(console.standardOutput) == "Hello\n", "output captured");
    std::uint32_t written = 0U;
    check(fixture.memory.read32(Fixture::kBufferC, written), "count readable");
    check(written == 6U, "chars written is 6");

    // CP1252 A input is normalized into the console's UTF-8 buffer.
    check(fixture.memory.write8(Fixture::kBufferA, 0xE9U), "write CP1252 byte");
    fixture.reset();
    check(fixture.invoke("WriteConsoleA",
                         {wincompat::runtime::kStdOutputHandle, Fixture::kBufferA, 1U,
                          0U, 0U}, result),
          "WriteConsoleA non-ASCII runs");
    check(result == 1U && console.standardOutput.size() == 8U,
          "WriteConsoleA appends one UTF-8 character");
    if (console.standardOutput.size() >= 8U) {
        check(console.standardOutput[6] == 0xC3U && console.standardOutput[7] == 0xA9U,
              "CP1252 e-acute converted to UTF-8");
    }

    // Stderr goes to its own stream. Recreate the original ASCII buffer because
    // the CP1252 conversion test above intentionally overwrote its first byte.
    const std::uint32_t stderrText = fixture.writeAnsi(Fixture::kBufferD, "Hello");
    fixture.reset();
    check(fixture.invoke("WriteConsoleA",
                         {wincompat::runtime::kStdErrorHandle, stderrText, 3U, 0U, 0U},
                         result),
          "WriteConsoleA stderr runs");
    check(textOf(console.standardError) == "Hel", "stderr captured");
    check(console.standardOutput.size() == 8U, "stdout unchanged");

    // WriteConsoleW converts UTF-16 to UTF-8 and reports UTF-16 unit count.
    const std::uint32_t wide = fixture.writeWide(Fixture::kBufferB, "Hi");
    fixture.reset();
    check(fixture.invoke("WriteConsoleW",
                         {wincompat::runtime::kStdOutputHandle, wide, 2U,
                          Fixture::kBufferC, 0U},
                         result),
          "WriteConsoleW runs");
    check(result == 1U, "WriteConsoleW succeeds");
    check(textOf(console.standardOutput) == std::string("Hello\n\xC3\xA9Hi"), "UTF-8 appended");
    check(fixture.memory.read32(Fixture::kBufferC, written), "wide count readable");
    check(written == 2U, "chars written counts UTF-16 units");

    // A non-ASCII UTF-16 unit is stored as multi-byte UTF-8.
    check(fixture.memory.write8(Fixture::kBufferB, 0x2DU), "cjk low");
    check(fixture.memory.write8(Fixture::kBufferB + 1U, 0x4EU), "cjk high");
    fixture.reset();
    check(fixture.invoke("WriteConsoleW",
                         {wincompat::runtime::kStdOutputHandle, wide, 1U, 0U, 0U},
                         result),
          "WriteConsoleW CJK runs");
    check(result == 1U, "CJK write succeeds");
    check(console.standardOutput.size() == 6U + 2U + 2U + 3U, "three UTF-8 bytes appended");
    if (console.standardOutput.size() >= 13U) {
        check(console.standardOutput[10] == 0xE4U && console.standardOutput[11] == 0xB8U &&
                  console.standardOutput[12] == 0xADU,
              "UTF-8 encoding of U+4E2D");
    } else {
        check(false, "UTF-8 encoding bytes are available");
    }

    // A stale handle is rejected rather than silently dropping output.
    console.clear();
    fixture.reset();
    check(fixture.invoke("WriteConsoleA", {0xDEADBEEFU, text, 1U, 0U, 0U}, result),
          "stale handle runs");
    check(result == 0U && fixture.environment.lastError() == 6U,
          "stale handle sets error 6");
    check(console.standardOutput.empty(), "nothing appended for a stale handle");

    // Zero-length writes are legal and touch no memory.
    fixture.reset();
    check(fixture.invoke("WriteConsoleA",
                         {wincompat::runtime::kStdOutputHandle, 0U, 0U, 0U, 0U},
                         result),
          "zero-length write runs");
    check(result == 1U, "zero-length write succeeds");

    // GetConsoleMode / SetConsoleMode round trip.
    fixture.reset();
    check(fixture.invoke("GetConsoleMode",
                         {wincompat::runtime::kStdOutputHandle, Fixture::kBufferC},
                         result),
          "GetConsoleMode runs");
    std::uint32_t mode = 0U;
    check(fixture.memory.read32(Fixture::kBufferC, mode), "mode readable");
    check(mode == wincompat::runtime::kConsoleModeDefault, "default output mode");

    fixture.reset();
    check(fixture.invoke("SetConsoleMode",
                         {wincompat::runtime::kStdOutputHandle, 0U}, result),
          "SetConsoleMode runs");
    check(result == 1U, "SetConsoleMode succeeds");
    fixture.reset();
    check(fixture.invoke("GetConsoleMode",
                         {wincompat::runtime::kStdOutputHandle, Fixture::kBufferC},
                         result),
          "GetConsoleMode again runs");
    check(fixture.memory.read32(Fixture::kBufferC, mode) && mode == 0U,
          "mode change persisted");

    fixture.reset();
    check(fixture.invoke("SetConsoleMode",
                         {wincompat::runtime::kStdOutputHandle, 0xFFFFU}, result),
          "invalid mode runs");
    check(result == 0U && fixture.environment.lastError() == 87U,
          "invalid mode sets error 87");

    // SetStdHandle redirects GetStdHandle.
    fixture.reset();
    check(fixture.invoke("SetStdHandle",
                         {wincompat::runtime::kStdOutputHandle, 0x40U}, result),
          "SetStdHandle runs");
    check(result == 1U, "SetStdHandle succeeds");
    fixture.reset();
    check(fixture.invoke("GetStdHandle",
                         {wincompat::runtime::kStdOutputHandle}, result),
          "GetStdHandle after redirect runs");
    check(result == 0x40U, "redirect observed");

    // AllocConsole / FreeConsole flip the flag and clear the buffers.
    fixture.reset();
    check(fixture.invoke("AllocConsole", {}, result), "AllocConsole runs");
    check(result == 1U && console.allocated, "console allocated");
    console.standardOutput = {1U, 2U, 3U};
    fixture.reset();
    check(fixture.invoke("FreeConsole", {}, result), "FreeConsole runs");
    check(result == 1U && !console.allocated, "console freed");
    check(console.standardOutput.empty(), "buffers cleared on free");

    // Bounded buffer: the oldest bytes are dropped, not the newest.
    wincompat::runtime::GuestConsole bounded;
    bounded.maximumBytes = 4U;
    bounded.append(wincompat::runtime::kStdOutputHandle, {1U, 2U, 3U});
    bounded.append(wincompat::runtime::kStdOutputHandle, {4U, 5U});
    check(bounded.standardOutput.size() == 4U, "buffer stays bounded");
    check(bounded.standardOutput.front() == 2U && bounded.standardOutput.back() == 5U,
          "oldest bytes dropped");

    // kernelbase mirroring.
    fixture.reset();
    check(fixture.invokeKernelbase("GetStdHandle",
                                   {wincompat::runtime::kStdOutputHandle}, result),
          "kernelbase console resolves");
    check(result == 0x40U, "kernelbase respects redirect");

    const auto again = wincompat::runtime::registerConsoleWin32Apis(
        fixture.registry, fixture.dispatcher, fixture.memory, fixture.environment,
        console, thunkBase + 0x100U);
    check(!again.success, "duplicate console install is rejected");

    return finish("Console Win32 API tests");
}
