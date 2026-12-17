#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace {
constexpr wchar_t kPath[] = L"C:\\WinCompatFileSmokeTest.tmp";
constexpr char kExpected[] = "WC-FILE-64";

int fail(HANDLE file, int code) {
    if (file != INVALID_HANDLE_VALUE) {
        CloseHandle(file);
    }
    return code;
}
} // namespace

// A CRT-free x64 integration test for the guest file API.
// Expected process exit code: 0x57460001.
extern "C" int entry() {
    HANDLE file = CreateFileW(
        kPath, GENERIC_READ | GENERIC_WRITE, 0U, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return 0x5746E001;

    DWORD written = 0U;
    if (!WriteFile(file, kExpected, static_cast<DWORD>(sizeof(kExpected)),
                   &written, nullptr) ||
        written != static_cast<DWORD>(sizeof(kExpected))) {
        return fail(file, 0x5746E002);
    }

    if (SetFilePointer(file, 0L, nullptr, FILE_BEGIN) != 0U) {
        return fail(file, 0x5746E003);
    }

    char actual[sizeof(kExpected)]{};
    DWORD read = 0U;
    if (!ReadFile(file, actual, static_cast<DWORD>(sizeof(actual)),
                  &read, nullptr) ||
        read != static_cast<DWORD>(sizeof(actual))) {
        return fail(file, 0x5746E004);
    }

    for (DWORD index = 0U; index < static_cast<DWORD>(sizeof(kExpected)); ++index) {
        if (actual[index] != kExpected[index]) {
            return fail(file, 0x5746E005);
        }
    }

    if (!CloseHandle(file)) return 0x5746E006;
    if (!DeleteFileW(kPath)) return 0x5746E007;
    return 0x57460001;
}
