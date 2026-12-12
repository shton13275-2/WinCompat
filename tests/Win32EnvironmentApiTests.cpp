#include "wincompat/runtime/Win32EnvironmentApi.hpp"
#include "Harness.hpp"

#include <cstdint>
#include <string>

using namespace harness;

int main() {
    Fixture fixture;
    wincompat::runtime::Win32EnvironmentStore store;
    store.applyDefaults();
    const std::uint32_t thunkBase = 0x6F200000U;

    const auto installed = wincompat::runtime::registerEnvironmentWin32Apis(
        fixture.registry, fixture.dispatcher, fixture.memory, fixture.environment,
        store, thunkBase);
    check(installed.success, "environment APIs install");
    check(installed.apiCount == 8U, "eight environment APIs installed");

    std::uint32_t result = 0U;

    // Defaults are present and case insensitive.
    const std::uint32_t nameA = fixture.writeAnsi(Fixture::kBufferA, "PATH");
    const std::uint32_t nameLower = fixture.writeAnsi(Fixture::kBufferB, "windir");
    fixture.reset();
    check(fixture.invoke("GetEnvironmentVariableA",
                         {nameA, Fixture::kBufferC, 64U}, result),
          "GetEnvironmentVariableA runs");
    check(result == 30U, "PATH length excluding terminator");
    check(fixture.readAnsi(Fixture::kBufferC, 32U) ==
              "C:\\Windows\\System32;C:\\Windows",
          "PATH value");

    fixture.reset();
    check(fixture.invoke("GetEnvironmentVariableA",
                         {nameLower, Fixture::kBufferC, 64U}, result),
          "lower-case lookup runs");
    check(fixture.readAnsi(Fixture::kBufferC, 16U) == "C:\\Windows", "WINDIR value");

    // Size query with a null buffer reports the size including the terminator.
    fixture.reset();
    check(fixture.invoke("GetEnvironmentVariableA", {nameA, 0U, 0U}, result),
          "size query runs");
    check(result == 31U, "size query includes terminator");

    // A non-null undersized buffer returns the required capacity, including NUL.
    fixture.reset();
    check(fixture.invoke("GetEnvironmentVariableA", {nameA, Fixture::kBufferC, 1U}, result),
          "undersized environment buffer call runs");
    check(result == 31U && fixture.environment.lastError() == 122U,
          "undersized environment buffer reports required size and error 122");

    // Missing variables report ERROR_ENVVAR_NOT_FOUND.
    const std::uint32_t missing = fixture.writeAnsi(Fixture::kBufferA, "NOPE_NOT_SET");
    fixture.reset();
    check(fixture.invoke("GetEnvironmentVariableA", {missing, 0U, 0U}, result),
          "missing lookup runs");
    check(result == 0U && fixture.environment.lastError() == 203U,
          "missing sets error 203");

    // Set then get round trip.
    const std::uint32_t setName = fixture.writeAnsi(Fixture::kBufferA, "WINCOMPAT_TEST");
    const std::uint32_t setValue = fixture.writeAnsi(Fixture::kBufferB, "hello world");
    fixture.reset();
    check(fixture.invoke("SetEnvironmentVariableA", {setName, setValue}, result),
          "SetEnvironmentVariableA runs");
    check(result == 1U, "set succeeds");
    fixture.reset();
    check(fixture.invoke("GetEnvironmentVariableA", {setName, Fixture::kBufferC, 32U},
                         result),
          "get after set runs");
    check(fixture.readAnsi(Fixture::kBufferC, 16U) == "hello world", "value round trip");
    const std::string* storedValue = store.find("wincompat_test");
    check(storedValue != nullptr, "stored variable is present");
    if (storedValue != nullptr) {
        check(*storedValue == "hello world", "stored case insensitively");
    }

    // Deleting is idempotent and succeeds.
    fixture.reset();
    check(fixture.invoke("SetEnvironmentVariableA", {setName, 0U}, result),
          "delete runs");
    check(result == 1U, "delete succeeds");
    check(store.find("WINCOMPAT_TEST") == nullptr, "variable removed");
    fixture.reset();
    check(fixture.invoke("SetEnvironmentVariableA", {setName, 0U}, result),
          "second delete runs");
    check(result == 1U, "second delete is idempotent");

    // '=' in a name is rejected, as Windows does.
    const std::uint32_t badName = fixture.writeAnsi(Fixture::kBufferA, "A=B");
    fixture.reset();
    check(fixture.invoke("SetEnvironmentVariableA", {badName, setValue}, result),
          "invalid name runs");
    check(result == 0U && fixture.environment.lastError() == 87U,
          "invalid name sets error 87");

    // Wide variant reads the same store.
    const std::uint32_t wideName =
        fixture.writeWide(Fixture::kBufferA, "PATH");
    fixture.reset();
    check(fixture.invoke("GetEnvironmentVariableW",
                         {wideName, Fixture::kBufferC, 64U}, result),
          "GetEnvironmentVariableW runs");
    check(result == 30U, "wide PATH length");
    check(fixture.readWideAscii(Fixture::kBufferC, 32U).rfind("C:\\Windows", 0) == 0U,
          "wide PATH value");

    // W environment values preserve UTF-16 even when ACP cannot represent them.
    const std::uint32_t wideSetName = fixture.writeWide(Fixture::kBufferA, "WINCOMPAT_WIDE");
    const std::uint32_t wideSetValue = Fixture::kBufferB;
    check(fixture.memory.write8(wideSetValue, 0xE5U), "write Japanese UTF-16 low byte");
    check(fixture.memory.write8(wideSetValue + 1U, 0x65U), "write Japanese UTF-16 high byte");
    check(fixture.memory.write8(wideSetValue + 2U, 0x2CU), "write second Japanese UTF-16 low byte");
    check(fixture.memory.write8(wideSetValue + 3U, 0x67U), "write second Japanese UTF-16 high byte");
    check(fixture.memory.write8(wideSetValue + 4U, 0U), "write wide value terminator low byte");
    check(fixture.memory.write8(wideSetValue + 5U, 0U), "write wide value terminator high byte");
    fixture.reset();
    check(fixture.invoke("SetEnvironmentVariableW", {wideSetName, wideSetValue}, result),
          "SetEnvironmentVariableW Japanese value runs");
    check(result == 1U, "SetEnvironmentVariableW Japanese value succeeds");
    fixture.reset();
    check(fixture.invoke("GetEnvironmentVariableW",
                         {wideSetName, Fixture::kBufferC, 8U}, result),
          "GetEnvironmentVariableW Japanese value runs");
    check(result == 2U, "wide Japanese value reports two UTF-16 units");
    std::uint8_t japaneseByte = 0U;
    check(fixture.memory.read8(Fixture::kBufferC, japaneseByte) && japaneseByte == 0xE5U,
          "wide Japanese value preserves first UTF-16 unit");
    check(fixture.memory.read8(Fixture::kBufferC + 1U, japaneseByte) && japaneseByte == 0x65U,
          "wide Japanese value preserves second byte");
    check(fixture.memory.read8(Fixture::kBufferC + 2U, japaneseByte) && japaneseByte == 0x2CU,
          "wide Japanese value preserves second character");

    // GetCommandLineA returns a stable pointer into the scratch block.
    fixture.reset();
    check(fixture.invoke("GetCommandLineA", {}, result), "GetCommandLineA runs");
    const std::uint32_t commandLineAddress = result;
    check(commandLineAddress != 0U, "command line address is non-null");
    check(fixture.readAnsi(commandLineAddress, 64U) == store.commandLine,
          "command line text");
    fixture.reset();
    check(fixture.invoke("GetCommandLineA", {}, result), "second GetCommandLineA runs");
    check(result == commandLineAddress, "command line pointer is stable");

    // Current directory: default, set, relative resolution, query.
    fixture.reset();
    check(fixture.invoke("GetCurrentDirectoryA", {64U, Fixture::kBufferC}, result),
          "GetCurrentDirectoryA runs");
    check(fixture.readAnsi(Fixture::kBufferC, 16U) == "C:\\", "default directory");

    const std::uint32_t newDir = fixture.writeAnsi(Fixture::kBufferA, "C:\\Games");
    fixture.reset();
    check(fixture.invoke("SetCurrentDirectoryA", {newDir}, result),
          "SetCurrentDirectoryA runs");
    check(result == 1U && store.currentDirectory == "C:\\Games", "directory changed");

    const std::uint32_t relative = fixture.writeAnsi(Fixture::kBufferB, "Saves");
    fixture.reset();
    check(fixture.invoke("SetCurrentDirectoryA", {relative}, result),
          "relative set runs");
    check(store.currentDirectory == "C:\\Games\\Saves", "relative path resolved");

    fixture.reset();
    check(fixture.invoke("GetCurrentDirectoryA", {0U, 0U}, result), "size query runs");
    check(result == 15U, "size includes terminator");

    // ExpandEnvironmentStringsA resolves %, keeps unknown names, folds %%.
    const std::uint32_t expandSource =
        fixture.writeAnsi(Fixture::kBufferA, "%WINDIR%\\%NOPE%\\%%x");
    fixture.reset();
    check(fixture.invoke("ExpandEnvironmentStringsA",
                         {expandSource, Fixture::kBufferC, 128U}, result),
          "ExpandEnvironmentStringsA runs");
    const std::string expanded = fixture.readAnsi(Fixture::kBufferC, 128U);
    check(expanded == "C:\\Windows\\%NOPE%\\%x", "expansion result");

    fixture.reset();
    check(fixture.invoke("ExpandEnvironmentStringsA", {expandSource, 0U, 0U}, result),
          "expansion size query runs");
    check(result == static_cast<std::uint32_t>(expanded.size()) + 1U,
          "expansion size includes terminator");

    fixture.reset();
    check(fixture.invoke("ExpandEnvironmentStringsA",
                         {expandSource, Fixture::kBufferC, 1U}, result),
          "undersized expansion buffer call runs");
    check(result == static_cast<std::uint32_t>(expanded.size()) + 1U,
          "undersized expansion buffer reports required capacity");

    // kernelbase mirroring.
    fixture.reset();
    const std::uint32_t freshPath = fixture.writeAnsi(Fixture::kBufferA, "PATH");
    check(fixture.invokeKernelbase("GetEnvironmentVariableA",
                                   {freshPath, Fixture::kBufferC, 64U}, result),
          "kernelbase environment resolves");
    check(result == 30U, "kernelbase returns same length");

    const auto again = wincompat::runtime::registerEnvironmentWin32Apis(
        fixture.registry, fixture.dispatcher, fixture.memory, fixture.environment,
        store, thunkBase + 0x100U);
    check(!again.success, "duplicate environment install is rejected");

    return finish("Environment Win32 API tests");
}
