#include "wincompat/runtime/GuestProcessEnvironment.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>

namespace {

using wincompat::cpu::Memory32;
using wincompat::cpu::Stack32;
using wincompat::runtime::GuestProcessEnvironment32;
using wincompat::runtime::GuestProcessEnvironmentOptions32;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

std::uint16_t readU16(
    const Memory32& memory, std::uint32_t address) {
    std::uint8_t low = 0U;
    std::uint8_t high = 0U;
    if (!memory.read8(address, low) || !memory.read8(address + 1U, high)) {
        return 0U;
    }
    return static_cast<std::uint16_t>(low) |
        static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(high) << 8U);
}

} // namespace

int main() {
    bool ok = true;
    Memory32 memory(128U * 1024U);
    Stack32 stack(memory, 0x70000000U, 0x10000U);
    ok &= expect(stack.valid(), "maps a primary guest stack");

    const auto initialRegionCount = memory.regionCount();
    {
        GuestProcessEnvironment32 environment(memory);
        std::uint32_t error = 0U;
        ok &= expect(environment.initialize(
                         0x00400000U, 1234U, 55U, stack,
                         "C:\\Apps\\Demo.exe",
                         "\"C:\\Apps\\Demo.exe\" --self-test",
                         "C:\\Apps", error) &&
                         error == 0U && environment.initialized(),
                     "maps and initializes the x86 PEB, primary TEB and process parameters");
        ok &= expect(memory.regionCount() == initialRegionCount + 3U,
                     "maps PEB, TEB and process parameters as separate guest pages");

        std::uint32_t imageBase = 0U;
        std::uint32_t self = 0U;
        std::uint32_t processId = 0U;
        std::uint32_t threadId = 0U;
        std::uint32_t pebPointer = 0U;
        std::uint32_t stackBase = 0U;
        std::uint32_t stackLimit = 0U;
        ok &= expect(
            memory.read32(
                environment.pebAddress() +
                    wincompat::runtime::kGuestPeb32ImageBaseOffset,
                imageBase) &&
                imageBase == 0x00400000U &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32SelfOffset,
                    self) &&
                self == environment.primaryTebAddress() &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32ClientIdProcessOffset,
                    processId) &&
                processId == 1234U &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32ClientIdThreadOffset,
                    threadId) &&
                threadId == 55U &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32ProcessEnvironmentBlockOffset,
                    pebPointer) &&
                pebPointer == environment.pebAddress() &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32StackBaseOffset,
                    stackBase) &&
                stackBase == stack.top() &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32StackLimitOffset,
                    stackLimit) &&
                stackLimit == stack.base(),
            "stores image, process, thread, self, PEB and stack pointers");
        const auto processParameters =
            environment.processParametersAddress();
        std::uint32_t pebParameters = 0U;
        std::uint32_t processParameterMaximumLength = 0U;
        std::uint32_t processParameterLength = 0U;
        std::uint32_t processParameterFlags = 0U;
        std::uint32_t currentDirectoryBuffer = 0U;
        std::uint32_t imagePathBuffer = 0U;
        std::uint32_t commandLineBuffer = 0U;
        std::uint32_t environmentBuffer = 0U;
        std::uint32_t emptyEnvironment = 1U;
        std::uint8_t firstImagePathCharacter = 0U;
        std::uint8_t firstCommandLineCharacter = 0U;
        std::uint8_t firstCurrentDirectoryCharacter = 0U;
        ok &= expect(
            processParameters != 0U &&
                memory.read32(
                    environment.pebAddress() +
                        wincompat::runtime::kGuestPeb32ProcessParametersOffset,
                    pebParameters) &&
                pebParameters == processParameters &&
                !memory.canExecute(
                    processParameters,
                    wincompat::runtime::kGuestEnvironmentPageSize32) &&
                memory.read32(
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32MaximumLengthOffset,
                    processParameterMaximumLength) &&
                processParameterMaximumLength ==
                    wincompat::runtime::kGuestEnvironmentPageSize32 &&
                memory.read32(
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32LengthOffset,
                    processParameterLength) &&
                processParameterLength >=
                    wincompat::runtime::kGuestProcessParameters32FixedSize &&
                processParameterLength <= processParameterMaximumLength &&
                memory.read32(
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32FlagsOffset,
                    processParameterFlags) &&
                processParameterFlags ==
                    wincompat::runtime::kGuestProcessParameters32Normalized &&
                memory.read32(
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32CurrentDirectoryOffset +
                        wincompat::runtime::kGuestUnicodeString32BufferOffset,
                    currentDirectoryBuffer) &&
                memory.read32(
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32ImagePathOffset +
                        wincompat::runtime::kGuestUnicodeString32BufferOffset,
                    imagePathBuffer) &&
                memory.read32(
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32CommandLineOffset +
                        wincompat::runtime::kGuestUnicodeString32BufferOffset,
                    commandLineBuffer) &&
                memory.read32(
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32EnvironmentOffset,
                    environmentBuffer) &&
                memory.read32(environmentBuffer, emptyEnvironment) &&
                environmentBuffer > processParameters &&
                environmentBuffer - processParameters == processParameterLength &&
                emptyEnvironment == 0U &&
                memory.read8(currentDirectoryBuffer,
                             firstCurrentDirectoryCharacter) &&
                firstCurrentDirectoryCharacter == 'C' &&
                memory.read8(imagePathBuffer, firstImagePathCharacter) &&
                firstImagePathCharacter == 'C' &&
                memory.read8(commandLineBuffer, firstCommandLineCharacter) &&
                firstCommandLineCharacter == '"' &&
                readU16(memory,
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32ImagePathOffset) == 32U &&
                readU16(memory,
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32ImagePathOffset + 2U) == 34U &&
                readU16(memory,
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32CommandLineOffset) != 0U &&
                readU16(memory,
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32CommandLineOffset + 2U) ==
                    readU16(memory,
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32CommandLineOffset) + 2U &&
                readU16(memory, imagePathBuffer + 32U) == 0U &&
                readU16(memory, commandLineBuffer +
                    readU16(memory, processParameters +
                        wincompat::runtime::kGuestProcessParameters32CommandLineOffset)) == 0U,
            "stores normalized process parameters and absolute UTF-16 string pointers");

        ok &= expect(
            environment.initialize(
                0x00400000U, 1234U, 55U, stack,
                "C:\\Apps\\Demo.exe",
                "\"C:\\Apps\\Demo.exe\" --self-test",
                "C:\\Apps", error),
            "allows idempotent initialization with matching process identity and strings");
        ok &= expect(
            !environment.initialize(0x00500000U, 1234U, 55U, stack, error) &&
                error == 87U,
            "rejects reinitialization with a different image identity");
    }
    ok &= expect(memory.regionCount() == initialRegionCount,
                 "unmaps the PEB, TEB and process-parameters pages when the owner is destroyed");

    {
        GuestProcessEnvironment32 environment(memory);
        const std::string unicodeImagePath =
            std::string("C:\\Apps\\") +
            "\xE3\x83\x86\xE3\x82\xB9\xE3\x83\x88\xF0\x9F\x98\x80.exe";
        std::uint32_t error = 0U;
        std::uint32_t imagePathBuffer = 0U;
        ok &= expect(environment.initialize(
                         0x00400000U, 2U, 2U, stack,
                         unicodeImagePath, unicodeImagePath, "C:\\Apps", error) &&
                         error == 0U &&
                         memory.read32(
                             environment.processParametersAddress() +
                                 wincompat::runtime::kGuestProcessParameters32ImagePathOffset +
                                 wincompat::runtime::kGuestUnicodeString32BufferOffset,
                             imagePathBuffer) &&
                         readU16(memory, imagePathBuffer + 16U) == 0x30C6U &&
                         readU16(memory, imagePathBuffer + 18U) == 0x30B9U &&
                         readU16(memory, imagePathBuffer + 20U) == 0x30C8U &&
                         readU16(memory, imagePathBuffer + 22U) == 0xD83DU &&
                         readU16(memory, imagePathBuffer + 24U) == 0xDE00U,
                     "encodes non-ASCII image paths as UTF-16 surrogate-safe code units");
    }

    {
        GuestProcessEnvironment32 environment(memory);
        std::uint32_t error = 0U;
        std::uint32_t currentDirectoryBuffer = 0U;
        ok &= expect(environment.initialize(
                         0x00400000U, 6U, 6U, stack,
                         "D:\\Apps\\Demo.exe", {}, {}, error) &&
                         error == 0U &&
                         memory.read32(
                             environment.processParametersAddress() +
                                 wincompat::runtime::kGuestProcessParameters32CurrentDirectoryOffset +
                                 wincompat::runtime::kGuestUnicodeString32BufferOffset,
                             currentDirectoryBuffer) &&
                         readU16(memory, currentDirectoryBuffer) == 'D' &&
                         readU16(memory, currentDirectoryBuffer + 2U) == ':' &&
                         readU16(memory, currentDirectoryBuffer + 12U) == 's',
                     "derives the default current directory from the executable path");
    }

    {
        GuestProcessEnvironment32 environment(memory);
        const std::string invalidUtf8("\xC0\xAF", 2U);
        std::uint32_t error = 0U;
        ok &= expect(!environment.initialize(
                         0x00400000U, 3U, 3U, stack,
                         invalidUtf8, invalidUtf8, {}, error) &&
                         error == 87U &&
                         memory.regionCount() == initialRegionCount,
                     "rejects invalid UTF-8 before mapping process environment pages");
    }

    {
        GuestProcessEnvironmentOptions32 parametersCollisionOptions{};
        parametersCollisionOptions.processParametersAddress = 0x70000000U;
        GuestProcessEnvironment32 environment(memory, parametersCollisionOptions);
        std::uint32_t error = 0U;
        ok &= expect(!environment.initialize(
                         0x00400000U, 4U, 4U, stack,
                         "C:\\Apps\\Demo.exe", {}, {}, error) &&
                         error == 8U &&
                         memory.regionCount() == initialRegionCount,
                     "rolls back PEB and TEB mappings if the process-parameters page collides");
    }

    {
        GuestProcessEnvironment32 environment(memory);
        const std::string oversizedCommandLine(2048U, 'A');
        std::uint32_t error = 0U;
        ok &= expect(!environment.initialize(
                         0x00400000U, 5U, 5U, stack,
                         "C:\\Apps\\Demo.exe",
                         oversizedCommandLine, "C:\\Apps", error) &&
                         error == 87U &&
                         memory.regionCount() == initialRegionCount,
                     "rejects process parameters that do not fit the bounded guest page");
    }

    {
        GuestProcessEnvironmentOptions32 collisionOptions{};
        collisionOptions.pebAddress = 0x70000000U;
        GuestProcessEnvironment32 environment(memory, collisionOptions);
        std::uint32_t error = 0U;
        ok &= expect(!environment.initialize(
                         0x00400000U, 1U, 1U, stack, error) &&
                         error == 8U && !environment.initialized() &&
                         memory.regionCount() == initialRegionCount,
                     "rejects a PEB address that overlaps the primary stack");
    }

    {
        GuestProcessEnvironmentOptions32 invalidOptions{};
        invalidOptions.primaryTebAddress += 1U;
        GuestProcessEnvironment32 environment(memory, invalidOptions);
        std::uint32_t error = 0U;
        ok &= expect(!environment.initialize(
                         0x00400000U, 1U, 1U, stack, error) &&
                         error == 87U && memory.regionCount() == initialRegionCount,
                     "rejects unaligned environment-block addresses without mapping memory");
    }

    if (!ok) {
        return EXIT_FAILURE;
    }
    std::cout << "All guest process environment tests passed.\n";
    return EXIT_SUCCESS;
}
