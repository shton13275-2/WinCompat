#include "wincompat/runtime/GuestProcessRuntime.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <span>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kPeOffset = 0x80U;
constexpr std::size_t kOptionalOffset = 0x98U;
constexpr std::size_t kSectionOffset = kOptionalOffset + 0xE0U;

void writeU16(std::vector<std::uint8_t>& bytes,
              std::size_t offset,
              std::uint16_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1U] =
        static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
}

void writeU32(std::vector<std::uint8_t>& bytes,
              std::size_t offset,
              std::uint32_t value) {
    for (unsigned int index = 0U; index < 4U; ++index) {
        bytes[offset + index] =
            static_cast<std::uint8_t>((value >> (index * 8U)) & 0xFFU);
    }
}

std::vector<std::uint8_t> makePE32(
    std::span<const std::uint8_t> code) {
    std::vector<std::uint8_t> bytes(0x400U, 0U);
    bytes[0] = 'M';
    bytes[1] = 'Z';
    writeU32(bytes, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1U] = 'E';
    writeU16(bytes, kPeOffset + 4U, 0x014CU);
    writeU16(bytes, kPeOffset + 6U, 1U);
    writeU16(bytes, kPeOffset + 20U, 0x00E0U);
    writeU16(bytes, kPeOffset + 22U, 0x010FU);

    writeU16(bytes, kOptionalOffset, 0x010BU);
    writeU32(bytes, kOptionalOffset + 16U, 0x1000U);
    writeU32(bytes, kOptionalOffset + 28U, 0x00400000U);
    writeU32(bytes, kOptionalOffset + 32U, 0x1000U);
    writeU32(bytes, kOptionalOffset + 36U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 56U, 0x2000U);
    writeU32(bytes, kOptionalOffset + 60U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 92U, 16U);

    const std::string name = ".text";
    for (std::size_t index = 0U; index < name.size(); ++index) {
        bytes[kSectionOffset + index] =
            static_cast<std::uint8_t>(name[index]);
    }
    writeU32(bytes, kSectionOffset + 8U, 0x0200U);
    writeU32(bytes, kSectionOffset + 12U, 0x1000U);
    writeU32(bytes, kSectionOffset + 16U, 0x0200U);
    writeU32(bytes, kSectionOffset + 20U, 0x0200U);
    writeU32(bytes, kSectionOffset + 36U, 0x60000020U);

    if (code.size() <= 0x200U) {
        std::copy(code.begin(), code.end(), bytes.begin() + 0x200);
    }
    return bytes;
}

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

bool initializeProcess(
    wincompat::runtime::GuestProcessAddressSpace32& addressSpace,
    wincompat::runtime::GuestProcessRuntime32& runtime) {
    if (!runtime.initialize()) {
        return false;
    }
    const auto imports =
        runtime.loadMainExecutableDependencies(addressSpace, "sample.exe");
    return imports.valid;
}

} // namespace

int main() {
    bool ok = true;

    {
        const std::array<std::uint8_t, 1> placeholder{0xC3U};
        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 8U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x7FF00000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        wincompat::runtime::GuestProcessAddressSpace32 addressSpace(
            addressOptions);
        const auto executable = makePE32(placeholder);
        ok &= expect(addressSpace.loadExecutable(executable),
                     "maps a minimal PE32 main executable");

        std::vector<wincompat::runtime::GuestCodeRegion32> regions;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & 0x20000000U) != 0U &&
                section.mappedSize != 0U) {
                regions.push_back({section.base, section.mappedSize});
            }
        }

        wincompat::runtime::VirtualFileSystem fileSystem;
        wincompat::runtime::GuestProcessRuntimeOptions32 runtimeOptions{};
        runtimeOptions.processId = 4242U;
        runtimeOptions.primaryThreadId = 77U;
        wincompat::runtime::GuestProcessRuntime32 runtime(
            addressSpace.memory(), *addressSpace.primaryStack(), fileSystem,
            regions, runtimeOptions);
        ok &= expect(initializeProcess(addressSpace, runtime),
                     "initializes APIs, process environment, and imports");

        wincompat::pe::ImportedSymbol symbol{};
        symbol.name = "GetCurrentProcessId";
        const auto api = runtime.apiRegistry().resolve("kernel32.dll", symbol);
        ok &= expect(api.status == wincompat::runtime::ApiLookupStatus::found,
                     "resolves the process-ID API thunk");

        if (api.status == wincompat::runtime::ApiLookupStatus::found) {
            const auto nextInstruction =
                addressSpace.mainImage().entryPoint + 5U;
            const auto displacement =
                static_cast<std::int64_t>(api.guestAddress) -
                static_cast<std::int64_t>(nextInstruction);
            ok &= expect(
                displacement >= std::numeric_limits<std::int32_t>::min() &&
                    displacement <= std::numeric_limits<std::int32_t>::max(),
                "fits the API thunk in an x86 relative CALL");

            if (displacement >= std::numeric_limits<std::int32_t>::min() &&
                displacement <= std::numeric_limits<std::int32_t>::max()) {
                std::vector<std::uint8_t> code{
                    0xE8U, 0U, 0U, 0U, 0U, // call GetCurrentProcessId thunk
                    0xC3U                  // ret to process continuation
                };
                writeU32(
                    code, 1U,
                    static_cast<std::uint32_t>(
                        static_cast<std::int32_t>(displacement)));

                const auto& section = addressSpace.mainImage().sections.front();
                auto& memory = addressSpace.memory();
                const bool writable = memory.protect(
                    section.base, section.mappedSize,
                    wincompat::cpu::MemoryPermissions{true, true, false});
                ok &= expect(writable, "temporarily enables test-code writes");
                if (writable) {
                    ok &= expect(memory.writeBytes(section.base, code),
                                 "installs the API-call test program");
                    ok &= expect(memory.protect(
                                     section.base, section.mappedSize,
                                     wincompat::cpu::MemoryPermissions{
                                         true, false, true}),
                                 "restores executable read-only permissions");
                }
            }
        }

        const auto execution = runtime.runMainExecutable(addressSpace, 100U);
        ok &= expect(execution.completed(),
                     "executes the main entry point to its return continuation");
        ok &= expect(execution.state.eip ==
                         wincompat::runtime::
                             kGuestMainExecutableReturnAddress32,
                     "stops at the synthetic process return continuation");
        ok &= expect(execution.state.registers[
                         static_cast<std::size_t>(
                             wincompat::cpu::Register32::eax)] == 4242U,
                     "dispatches GetCurrentProcessId from main EXE code");
        ok &= expect(addressSpace.primaryStack()->stackPointer() ==
                         addressSpace.primaryStack()->top(),
                     "balances the primary guest stack when EXE entry returns");
        ok &= expect(execution.state.fsBase ==
                         runtime.processEnvironment().threadTebAddress(77U),
                     "starts the EXE with the primary thread TEB in FS");
    }

    {
        const std::array<std::uint8_t, 2> loop{0xEBU, 0xFEU};
        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 8U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x7FF00000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        wincompat::runtime::GuestProcessAddressSpace32 addressSpace(
            addressOptions);
        const auto executable = makePE32(loop);
        ok &= expect(addressSpace.loadExecutable(executable),
                     "maps a loop-only PE32 executable");

        std::vector<wincompat::runtime::GuestCodeRegion32> regions;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & 0x20000000U) != 0U &&
                section.mappedSize != 0U) {
                regions.push_back({section.base, section.mappedSize});
            }
        }
        wincompat::runtime::VirtualFileSystem fileSystem;
        wincompat::runtime::GuestProcessRuntime32 runtime(
            addressSpace.memory(), *addressSpace.primaryStack(), fileSystem,
            regions);
        ok &= expect(initializeProcess(addressSpace, runtime),
                     "initializes the bounded-loop process");
        const auto execution = runtime.runMainExecutable(addressSpace, 7U);
        ok &= expect(execution.reason ==
                         wincompat::cpu::StopReason::instructionLimit,
                     "stops main EXE execution at the global instruction limit");
        ok &= expect(execution.instructionsExecuted == 7U,
                     "never exceeds the main EXE instruction budget");
    }

    if (!ok) {
        return EXIT_FAILURE;
    }
    std::cout << "All main executable execution tests passed.\n";
    return EXIT_SUCCESS;
}
