#include "wincompat/runtime/GuestProcessRuntime.hpp"
#include "wincompat/runtime/GuestSeh.hpp"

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
        // The child EXE faults; its first frame handler faults again. An
        // outer child-thread frame repairs the interrupted handler CONTEXT,
        // after which the original exception is handled and the thread exits.
        std::vector<std::uint8_t> code(0x200U, 0x90U);
        const std::array<std::uint8_t, 20U> childCode{
            0xB8U, 0xEFU, 0xBEU, 0xADU, 0xDEU, // mov eax, 0xDEADBEEF
            0xBBU, 0x01U, 0x00U, 0x00U, 0x00U, // mov ebx, 1
            0x89U, 0x18U,                     // mov [eax], ebx (original write AV)
            0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U, // recovery: mov eax, 42
            0xC2U, 0x04U, 0x00U                // ret 4
        };
        std::copy(childCode.begin(), childCode.end(), code.begin());

        constexpr std::uint32_t firstHandlerAddress = 0x00401100U;
        constexpr std::uint32_t nestedHandlerAddress = 0x00401120U;
        constexpr std::uint32_t outerHandlerAddress = 0x00401160U;
        const std::array<std::uint8_t, 14U> firstHandler{
            0x8BU, 0x05U, 0xEFU, 0xBEU, 0xADU, 0xDEU, // mov eax, [0xDEADBEEF]
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U,       // ContinueSearch
            0xC2U, 0x10U, 0x00U
        };
        const std::array<std::uint8_t, 42U> nestedHandler{
            0x8BU, 0x44U, 0x24U, 0x04U,             // mov eax, [esp+4]
            0x8BU, 0x40U, 0x04U,                    // mov eax, [eax+4] flags
            0x85U, 0xC0U,                           // test eax, eax
            0x74U, 0x17U,                           // jz original-exception path
            0x8BU, 0x44U, 0x24U, 0x0CU,            // mov eax, [esp+12] CONTEXT
            0xBBU, 0x06U, 0x11U, 0x40U, 0x00U,    // first handler + 6
            0x89U, 0x98U, 0xB8U, 0x00U, 0x00U, 0x00U,
            0xB8U, 0x00U, 0x00U, 0x00U, 0x00U,    // ContinueExecution
            0xC2U, 0x10U, 0x00U,
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U,    // original: ContinueSearch
            0xC2U, 0x10U, 0x00U
        };
        const std::array<std::uint8_t, 23U> outerHandler{
            0x8BU, 0x44U, 0x24U, 0x0CU,             // mov eax, [esp+12] CONTEXT
            0xBBU, 0x0CU, 0x10U, 0x40U, 0x00U,    // child recovery at 0x0040100C
            0x89U, 0x98U, 0xB8U, 0x00U, 0x00U, 0x00U,
            0xB8U, 0x00U, 0x00U, 0x00U, 0x00U,    // ContinueExecution
            0xC2U, 0x10U, 0x00U
        };
        std::copy(firstHandler.begin(), firstHandler.end(), code.begin() + 0x100);
        std::copy(nestedHandler.begin(), nestedHandler.end(), code.begin() + 0x120);
        std::copy(outerHandler.begin(), outerHandler.end(), code.begin() + 0x160);

        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 8U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x7FF00000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        wincompat::runtime::GuestProcessAddressSpace32 addressSpace(addressOptions);
        const auto executable = makePE32(code);
        ok &= expect(addressSpace.loadExecutable(executable),
                     "maps a PE32 image for child-thread nested SEH dispatch");

        std::vector<wincompat::runtime::GuestCodeRegion32> regions;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & 0x20000000U) != 0U &&
                section.mappedSize != 0U) {
                regions.push_back({section.base, section.mappedSize});
            }
        }
        wincompat::runtime::VirtualFileSystem fileSystem;
        wincompat::runtime::GuestProcessRuntimeOptions32 runtimeOptions{};
        runtimeOptions.processId = 5155U;
        runtimeOptions.primaryThreadId = 93U;
        wincompat::runtime::GuestProcessRuntime32 runtime(
            addressSpace.memory(), *addressSpace.primaryStack(), fileSystem,
            regions, runtimeOptions);
        ok &= expect(initializeProcess(addressSpace, runtime),
                     "initializes the process before child-thread nested SEH");

        std::uint32_t childHandle = 0U;
        std::uint32_t createError = 0U;
        ok &= expect(
            runtime.threadScheduler().createThread(
                0x00401000U, 0x12345678U, childHandle, createError),
            "creates the child thread for recursive SEH testing");

        const auto childTeb =
            runtime.processEnvironment().threadTebAddress(childHandle);
        auto* childStack = runtime.threadScheduler().threadStack(childHandle);
        const auto firstFrame = childStack != nullptr
            ? childStack->base() + 0x100U : 0U;
        const auto nestedFrame = childStack != nullptr
            ? childStack->base() + 0x110U : 0U;
        const auto outerFrame = childStack != nullptr
            ? childStack->base() + 0x120U : 0U;
        auto& memory = addressSpace.memory();
        ok &= expect(
            childTeb != 0U && childStack != nullptr &&
                memory.write32(
                    childTeb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    firstFrame) &&
                memory.write32(firstFrame, nestedFrame) &&
                memory.write32(firstFrame + 4U, firstHandlerAddress) &&
                memory.write32(nestedFrame, outerFrame) &&
                memory.write32(nestedFrame + 4U, nestedHandlerAddress) &&
                memory.write32(
                    outerFrame,
                    wincompat::runtime::kGuestSehNoExceptionList32) &&
                memory.write32(outerFrame + 4U, outerHandlerAddress),
            "registers nested-fault and original-fault handlers on the child TEB");

        const auto step = runtime.threadScheduler().runNextQuantum(500U);
        wincompat::runtime::GuestThreadInfo32 info{};
        std::uint32_t infoError = 0U;
        const bool gotInfo = runtime.threadScheduler().getThreadInfo(
            childHandle, info, infoError);
        if (!gotInfo || info.state !=
                wincompat::runtime::GuestThreadState32::terminated) {
            std::cerr << "Child nested SEH diagnostic: stepState="
                      << static_cast<int>(step.state)
                      << " error=" << step.error;
            if (gotInfo) {
                std::cerr << " threadState=" << static_cast<int>(info.state)
                          << " threadError=" << info.error
                          << " exitCode=" << info.exitCode;
            }
            std::cerr << '\n';
        }
        ok &= expect(
            step.ranThread && step.threadId == childHandle &&
                step.state == wincompat::runtime::GuestThreadState32::terminated &&
                gotInfo &&
                info.state == wincompat::runtime::GuestThreadState32::terminated &&
                info.exitCode == 42U,
            "dispatches a handler-generated nested fault and resumes the child thread");
        ok &= expect(
            childStack != nullptr &&
                childStack->stackPointer() == childStack->top(),
            "restores the child stack after recursive nested SEH and thread return");
    }

    {
        std::vector<std::uint8_t> code(0x200U, 0x90U);
        const std::array<std::uint8_t, 20U> childCode{
            0xB8U, 0xEFU, 0xBEU, 0xADU, 0xDEU, // mov eax, 0xDEADBEEF
            0xBBU, 0x01U, 0x00U, 0x00U, 0x00U, // mov ebx, 1
            0x89U, 0x18U,                     // mov [eax], ebx (write AV)
            0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U, // recovery: mov eax, 42
            0xC2U, 0x04U, 0x00U                // ret 4
        };
        std::copy(childCode.begin(), childCode.end(), code.begin());

        constexpr std::uint32_t childStartAddress = 0x00401000U;
        constexpr std::uint32_t handlerAddress = 0x00401100U;
        const std::array<std::uint8_t, 23U> handlerCode{
            0x8BU, 0x44U, 0x24U, 0x0CU,         // mov eax, [esp+12] (CONTEXT*)
            0xBBU, 0x0CU, 0x10U, 0x40U, 0x00U, // mov ebx, child recovery at 0x0040100C
            0x89U, 0x98U, 0xB8U, 0x00U, 0x00U, 0x00U, // mov [eax+184], ebx
            0xB8U, 0x00U, 0x00U, 0x00U, 0x00U, // ExceptionContinueExecution
            0xC2U, 0x10U, 0x00U                // ret 16
        };
        std::copy(handlerCode.begin(), handlerCode.end(), code.begin() + 0x100);

        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 8U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x7FF00000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        wincompat::runtime::GuestProcessAddressSpace32 addressSpace(addressOptions);
        const auto executable = makePE32(code);
        ok &= expect(addressSpace.loadExecutable(executable),
                     "maps an executable for child-thread SEH dispatch");

        std::vector<wincompat::runtime::GuestCodeRegion32> regions;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & 0x20000000U) != 0U &&
                section.mappedSize != 0U) {
                regions.push_back({section.base, section.mappedSize});
            }
        }
        wincompat::runtime::VirtualFileSystem fileSystem;
        wincompat::runtime::GuestProcessRuntimeOptions32 runtimeOptions{};
        runtimeOptions.processId = 5154U;
        runtimeOptions.primaryThreadId = 92U;
        wincompat::runtime::GuestProcessRuntime32 runtime(
            addressSpace.memory(), *addressSpace.primaryStack(), fileSystem,
            regions, runtimeOptions);
        ok &= expect(initializeProcess(addressSpace, runtime),
                     "initializes the process before child-thread SEH dispatch");

        std::uint32_t childHandle = 0U;
        std::uint32_t createError = 0U;
        ok &= expect(
            runtime.threadScheduler().createThread(
                childStartAddress, 0x12345678U,
                childHandle, createError),
            "creates a child thread with its own TEB and stack");

        const auto childTeb = runtime.processEnvironment().threadTebAddress(childHandle);
        auto* childStack = runtime.threadScheduler().threadStack(childHandle);
        const auto frameAddress = childStack != nullptr
            ? childStack->base() + 0x100U : 0U;
        auto& memory = addressSpace.memory();
        ok &= expect(
            childTeb != 0U && childStack != nullptr &&
                memory.write32(
                    childTeb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    frameAddress) &&
                memory.write32(
                    frameAddress,
                    wincompat::runtime::kGuestSehNoExceptionList32) &&
                memory.write32(frameAddress + 4U, handlerAddress),
            "registers the SEH handler in the child thread's own TEB chain");

        const auto step = runtime.threadScheduler().runNextQuantum(200U);
        wincompat::runtime::GuestThreadInfo32 info{};
        std::uint32_t infoError = 0U;
        const bool gotInfo = runtime.threadScheduler().getThreadInfo(
            childHandle, info, infoError);
        ok &= expect(
            step.ranThread && step.threadId == childHandle &&
                step.state == wincompat::runtime::GuestThreadState32::terminated &&
                gotInfo && info.state == wincompat::runtime::GuestThreadState32::terminated &&
                info.exitCode == 42U,
            "dispatches child-thread access violations and resumes at the handler-selected CONTEXT.Eip");
        ok &= expect(
            childStack != nullptr &&
                childStack->stackPointer() == childStack->top(),
            "restores the child thread stack after SEH dispatch and thread return");
    }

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
        // Main code faults on a write, then its first SEH frame advances EIP
        // in CONTEXT so the process can continue after the exception.
        std::vector<std::uint8_t> code(0x120U, 0x90U);
        const std::array<std::uint8_t, 18U> mainCode{
            0xB8U, 0xEFU, 0xBEU, 0xADU, 0xDEU, // mov eax, 0xDEADBEEF
            0xBBU, 0x01U, 0x00U, 0x00U, 0x00U, // mov ebx, 1
            0x89U, 0x18U,                     // mov [eax], ebx (AV)
            0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U, // mov eax, 42
            0xC3U                              // ret
        };
        std::copy(mainCode.begin(), mainCode.end(), code.begin());

        constexpr std::uint32_t handlerAddress = 0x00401100U;
        const std::array<std::uint8_t, 23U> handlerCode{
            0x8BU, 0x44U, 0x24U, 0x0CU,       // mov eax, [esp+12] (CONTEXT*)
            0xBBU, 0x0CU, 0x10U, 0x40U, 0x00U, // mov ebx, 0x0040100C
            0x89U, 0x98U, 0xB8U, 0x00U, 0x00U, 0x00U, // mov [eax+184], ebx
            0xB8U, 0x00U, 0x00U, 0x00U, 0x00U, // ExceptionContinueExecution
            0xC2U, 0x10U, 0x00U                // ret 16
        };
        std::copy(
            handlerCode.begin(), handlerCode.end(),
            code.begin() + 0x100);

        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 8U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x7FF00000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        wincompat::runtime::GuestProcessAddressSpace32 addressSpace(
            addressOptions);
        const auto executable = makePE32(code);
        ok &= expect(addressSpace.loadExecutable(executable),
                     "maps an executable with an SEH recovery handler");

        std::vector<wincompat::runtime::GuestCodeRegion32> regions;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & 0x20000000U) != 0U &&
                section.mappedSize != 0U) {
                regions.push_back({section.base, section.mappedSize});
            }
        }
        wincompat::runtime::VirtualFileSystem fileSystem;
        wincompat::runtime::GuestProcessRuntimeOptions32 runtimeOptions{};
        runtimeOptions.processId = 5150U;
        runtimeOptions.primaryThreadId = 88U;
        wincompat::runtime::GuestProcessRuntime32 runtime(
            addressSpace.memory(), *addressSpace.primaryStack(), fileSystem,
            regions, runtimeOptions);
        ok &= expect(initializeProcess(addressSpace, runtime),
                     "initializes the process before SEH recovery");

        const auto tebAddress =
            runtime.processEnvironment().threadTebAddress(88U);
        const auto frameAddress = addressSpace.primaryStack()->base() + 0x100U;
        auto& memory = addressSpace.memory();
        ok &= expect(
            memory.write32(
                tebAddress +
                    wincompat::runtime::kGuestTeb32ExceptionListOffset,
                frameAddress) &&
                memory.write32(
                    frameAddress,
                    wincompat::runtime::kGuestSehNoExceptionList32) &&
                memory.write32(frameAddress + 4U, handlerAddress),
            "registers the executable SEH handler in the primary TEB chain");

        const auto execution = runtime.runMainExecutable(addressSpace, 100U);
        ok &= expect(
            execution.completed() &&
                execution.state.eip ==
                    wincompat::runtime::kGuestMainExecutableReturnAddress32,
            "resumes the main executable after its SEH handler edits CONTEXT.Eip");
        ok &= expect(
            execution.state.registers[
                static_cast<std::size_t>(wincompat::cpu::Register32::eax)] == 42U,
            "continues at the handler-selected recovery instruction");
        ok &= expect(
            addressSpace.primaryStack()->stackPointer() ==
                addressSpace.primaryStack()->top(),
            "restores the primary stack after SEH handler execution");
    }

    {
        // The EXE first faults on a write. Its SEH handler then faults on a
        // read; the runner must surface the second fault rather than erasing it.
        std::vector<std::uint8_t> code(0x120U, 0x90U);
        const std::array<std::uint8_t, 18U> mainCode{
            0xB8U, 0xEFU, 0xBEU, 0xADU, 0xDEU, // mov eax, 0xDEADBEEF
            0xBBU, 0x01U, 0x00U, 0x00U, 0x00U, // mov ebx, 1
            0x89U, 0x18U,                     // mov [eax], ebx (write AV)
            0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U, // mov eax, 42
            0xC3U
        };
        std::copy(mainCode.begin(), mainCode.end(), code.begin());
        constexpr std::uint32_t handlerAddress = 0x00401100U;
        const std::array<std::uint8_t, 6U> nestedFaultingHandler{
            0x8BU, 0x05U, 0xEFU, 0xBEU, 0xADU, 0xDEU // mov eax, [0xDEADBEEF]
        };
        std::copy(
            nestedFaultingHandler.begin(), nestedFaultingHandler.end(),
            code.begin() + 0x100);

        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 8U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x7FF00000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        wincompat::runtime::GuestProcessAddressSpace32 addressSpace(
            addressOptions);
        const auto executable = makePE32(code);
        ok &= expect(addressSpace.loadExecutable(executable),
                     "maps an executable whose SEH handler raises a second fault");

        std::vector<wincompat::runtime::GuestCodeRegion32> regions;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & 0x20000000U) != 0U &&
                section.mappedSize != 0U) {
                regions.push_back({section.base, section.mappedSize});
            }
        }
        wincompat::runtime::VirtualFileSystem fileSystem;
        wincompat::runtime::GuestProcessRuntimeOptions32 runtimeOptions{};
        runtimeOptions.processId = 5151U;
        runtimeOptions.primaryThreadId = 89U;
        wincompat::runtime::GuestProcessRuntime32 runtime(
            addressSpace.memory(), *addressSpace.primaryStack(), fileSystem,
            regions, runtimeOptions);
        ok &= expect(initializeProcess(addressSpace, runtime),
                     "initializes the process before testing a handler-side fault");

        const auto tebAddress = runtime.processEnvironment().threadTebAddress(89U);
        const auto frameAddress = addressSpace.primaryStack()->base() + 0x100U;
        auto& memory = addressSpace.memory();
        ok &= expect(
            memory.write32(
                tebAddress + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                frameAddress) &&
                memory.write32(
                    frameAddress, wincompat::runtime::kGuestSehNoExceptionList32) &&
                memory.write32(frameAddress + 4U, handlerAddress),
            "registers the faulting handler in the primary TEB chain");

        const auto execution = runtime.runMainExecutable(addressSpace, 100U);
        ok &= expect(
            execution.reason == wincompat::cpu::StopReason::memoryAccessViolation &&
                execution.memoryFault.has_value() &&
                execution.memoryFault->instructionAddress == handlerAddress &&
                execution.memoryFault->faultAddress == 0xDEADBEEFU &&
                execution.memoryFault->access == wincompat::cpu::MemoryAccessKind32::read &&
                execution.error.find("Nested guest memory access violation") !=
                    std::string::npos,
            "surfaces the handler-side read fault as structured process execution state");
    }

    {
        // The first handler faults. The next frame handles that nested fault,
        // resumes the interrupted handler, and a later frame recovers the EXE.
        std::vector<std::uint8_t> code(0x200U, 0x90U);
        const std::array<std::uint8_t, 18U> mainCode{
            0xB8U, 0xEFU, 0xBEU, 0xADU, 0xDEU, // mov eax, 0xDEADBEEF
            0xBBU, 0x01U, 0x00U, 0x00U, 0x00U, // mov ebx, 1
            0x89U, 0x18U,                     // mov [eax], ebx (original write AV)
            0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U, // mov eax, 42
            0xC3U
        };
        std::copy(mainCode.begin(), mainCode.end(), code.begin());

        constexpr std::uint32_t firstHandlerAddress = 0x00401100U;
        constexpr std::uint32_t nestedHandlerAddress = 0x00401120U;
        constexpr std::uint32_t outerHandlerAddress = 0x00401160U;
        const std::array<std::uint8_t, 14U> firstHandler{
            0x8BU, 0x05U, 0xEFU, 0xBEU, 0xADU, 0xDEU, // mov eax, [0xDEADBEEF] (nested read AV)
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U,       // mov eax, ExceptionContinueSearch
            0xC2U, 0x10U, 0x00U                       // ret 16
        };
        const std::array<std::uint8_t, 43U> nestedHandler{
            0x8BU, 0x44U, 0x24U, 0x04U,             // mov eax, [esp+4] (EXCEPTION_RECORD*)
            0x8BU, 0x40U, 0x04U,                    // mov eax, [eax+4] (ExceptionFlags)
            0x85U, 0xC0U,                              // test eax, eax (any exception flags?)
            0x74U, 0x17U,                            // jz original exception path
            0x8BU, 0x44U, 0x24U, 0x0CU,             // mov eax, [esp+12] (CONTEXT*)
            0xBBU, 0x06U, 0x11U, 0x40U, 0x00U,     // mov ebx, firstHandlerAddress+6
            0x89U, 0x98U, 0xB8U, 0x00U, 0x00U, 0x00U, // mov [eax+184], ebx (resume first handler)
            0xB8U, 0x00U, 0x00U, 0x00U, 0x00U,     // mov eax, ExceptionContinueExecution
            0xC2U, 0x10U, 0x00U,                    // ret 16
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U,     // original exception: ContinueSearch
            0xC2U, 0x10U, 0x00U                     // ret 16
        };
        const std::array<std::uint8_t, 24U> outerHandler{
            0x8BU, 0x44U, 0x24U, 0x0CU,             // mov eax, [esp+12] (CONTEXT*)
            0xBBU, 0x0CU, 0x10U, 0x40U, 0x00U,     // mov ebx, main recovery at 0x0040100C
            0x89U, 0x98U, 0xB8U, 0x00U, 0x00U, 0x00U, // mov [eax+184], ebx
            0xB8U, 0x00U, 0x00U, 0x00U, 0x00U,     // mov eax, ExceptionContinueExecution
            0xC2U, 0x10U, 0x00U                     // ret 16
        };
        std::copy(firstHandler.begin(), firstHandler.end(), code.begin() + 0x100);
        std::copy(nestedHandler.begin(), nestedHandler.end(), code.begin() + 0x120);
        std::copy(outerHandler.begin(), outerHandler.end(), code.begin() + 0x160);

        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 8U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x7FF00000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        wincompat::runtime::GuestProcessAddressSpace32 addressSpace(addressOptions);
        const auto executable = makePE32(code);
        ok &= expect(addressSpace.loadExecutable(executable),
                     "maps an executable for recursive nested SEH dispatch");

        std::vector<wincompat::runtime::GuestCodeRegion32> regions;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & 0x20000000U) != 0U &&
                section.mappedSize != 0U) {
                regions.push_back({section.base, section.mappedSize});
            }
        }
        wincompat::runtime::VirtualFileSystem fileSystem;
        wincompat::runtime::GuestProcessRuntimeOptions32 runtimeOptions{};
        runtimeOptions.processId = 5152U;
        runtimeOptions.primaryThreadId = 90U;
        wincompat::runtime::GuestProcessRuntime32 runtime(
            addressSpace.memory(), *addressSpace.primaryStack(), fileSystem,
            regions, runtimeOptions);
        ok &= expect(initializeProcess(addressSpace, runtime),
                     "initializes the nested SEH test process");

        const auto tebAddress = runtime.processEnvironment().threadTebAddress(90U);
        auto& memory = addressSpace.memory();
        const auto firstFrame = addressSpace.primaryStack()->base() + 0x100U;
        const auto nestedFrame = addressSpace.primaryStack()->base() + 0x110U;
        const auto outerFrame = addressSpace.primaryStack()->base() + 0x120U;
        ok &= expect(
            memory.write32(
                tebAddress + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                firstFrame) &&
                memory.write32(firstFrame, nestedFrame) &&
                memory.write32(firstFrame + 4U, firstHandlerAddress) &&
                memory.write32(nestedFrame, outerFrame) &&
                memory.write32(nestedFrame + 4U, nestedHandlerAddress) &&
                memory.write32(outerFrame,
                    wincompat::runtime::kGuestSehNoExceptionList32) &&
                memory.write32(outerFrame + 4U, outerHandlerAddress),
            "registers inner, nested-fault, and outer recovery handlers");

        const auto execution = runtime.runMainExecutable(addressSpace, 500U);
        if (!execution.completed()) {
            std::cerr << "Nested SEH diagnostic: reason="
                      << static_cast<int>(execution.reason)
                      << " eip=0x" << std::hex << execution.state.eip
                      << " esp=0x" << execution.state.registers[
                          static_cast<std::size_t>(wincompat::cpu::Register32::esp)]
                      << " stack=0x" << addressSpace.primaryStack()->stackPointer()
                      << std::dec << " instructions=" << execution.instructionsExecuted
                      << " error=" << execution.error;
            if (execution.memoryFault.has_value()) {
                std::cerr << " faultEip=0x" << std::hex
                          << execution.memoryFault->instructionAddress
                          << " faultAddress=0x" << execution.memoryFault->faultAddress
                          << std::dec << " access="
                          << static_cast<int>(execution.memoryFault->access);
            }
            std::cerr << '\n';
        }
        ok &= expect(
            execution.completed() &&
                execution.state.eip ==
                    wincompat::runtime::kGuestMainExecutableReturnAddress32,
            "automatically dispatches a handler-side fault and resumes the original EXE");
        ok &= expect(
            execution.state.registers[
                static_cast<std::size_t>(wincompat::cpu::Register32::eax)] == 42U,
            "returns from the resumed handler and continues the original executable");
        ok &= expect(
            addressSpace.primaryStack()->stackPointer() ==
                addressSpace.primaryStack()->top(),
            "restores the primary stack after nested exception dispatch");
    }

    {
        // ExceptionNestedException marks only the bounded registration region
        // named through DispatcherContext.RegistrationPointer.
        std::vector<std::uint8_t> code(0x200U, 0x90U);
        const std::array<std::uint8_t, 18U> mainCode{
            0xB8U, 0xEFU, 0xBEU, 0xADU, 0xDEU, // mov eax, 0xDEADBEEF
            0xBBU, 0x01U, 0x00U, 0x00U, 0x00U, // mov ebx, 1
            0x89U, 0x18U,                     // mov [eax], ebx (write AV)
            0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U, // mov eax, 42
            0xC3U
        };
        std::copy(mainCode.begin(), mainCode.end(), code.begin());

        constexpr std::uint32_t firstHandlerAddress = 0x00401100U;
        constexpr std::uint32_t nestedBoundaryHandlerAddress = 0x00401120U;
        constexpr std::uint32_t outerHandlerAddress = 0x00401160U;
        const std::array<std::uint8_t, 19U> nestedDispositionHandler{
            0x8BU, 0x44U, 0x24U, 0x10U,             // mov eax, [esp+16] (dispatcher slot)
            0xBBU, 0x10U, 0x01U, 0xF0U, 0x7FU,     // mov ebx, nested boundary frame
            0x89U, 0x18U,                            // mov [eax], ebx
            0xB8U, 0x02U, 0x00U, 0x00U, 0x00U,     // mov eax, ExceptionNestedException
            0xC2U, 0x10U, 0x00U                     // ret 16
        };
        const std::array<std::uint8_t, 27U> verifyNestedFlagHandler{
            0x8BU, 0x44U, 0x24U, 0x04U,             // mov eax, [esp+4] (record)
            0x8BU, 0x58U, 0x04U,                    // mov ebx, [eax+4] (flags)
            0x85U, 0xDBU,                            // test ebx, ebx
            0x74U, 0x08U,                            // jz fail: nested flag was not set
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U,     // mov eax, ExceptionContinueSearch
            0xC2U, 0x10U, 0x00U,                    // ret 16
            0xB8U, 0xFFU, 0xFFU, 0xFFU, 0xFFU,     // fail with invalid disposition
            0xC2U, 0x10U, 0x00U
        };
        const std::array<std::uint8_t, 42U> verifyClearedFlagAndRecoverHandler{
            0x8BU, 0x44U, 0x24U, 0x04U,             // mov eax, [esp+4] (record)
            0x8BU, 0x58U, 0x04U,                    // mov ebx, [eax+4] (flags)
            0x85U, 0xDBU,                            // test ebx, ebx
            0x75U, 0x17U,                            // jnz fail: nested flag was not cleared
            0x8BU, 0x44U, 0x24U, 0x0CU,             // mov eax, [esp+12] (CONTEXT*)
            0xBBU, 0x0CU, 0x10U, 0x40U, 0x00U,     // mov ebx, main recovery at 0x0040100C
            0x89U, 0x98U, 0xB8U, 0x00U, 0x00U, 0x00U, // mov [eax+184], ebx
            0xB8U, 0x00U, 0x00U, 0x00U, 0x00U,     // mov eax, ExceptionContinueExecution
            0xC2U, 0x10U, 0x00U,                    // ret 16
            0xB8U, 0xFFU, 0xFFU, 0xFFU, 0xFFU,     // fail with invalid disposition
            0xC2U, 0x10U, 0x00U
        };
        std::copy(
            nestedDispositionHandler.begin(), nestedDispositionHandler.end(),
            code.begin() + 0x100);
        std::copy(
            verifyNestedFlagHandler.begin(), verifyNestedFlagHandler.end(),
            code.begin() + 0x120);
        std::copy(
            verifyClearedFlagAndRecoverHandler.begin(),
            verifyClearedFlagAndRecoverHandler.end(), code.begin() + 0x160);

        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 8U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x7FF00000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        wincompat::runtime::GuestProcessAddressSpace32 addressSpace(addressOptions);
        const auto executable = makePE32(code);
        ok &= expect(addressSpace.loadExecutable(executable),
                     "maps an executable for ExceptionNestedException dispatch");

        std::vector<wincompat::runtime::GuestCodeRegion32> regions;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & 0x20000000U) != 0U &&
                section.mappedSize != 0U) {
                regions.push_back({section.base, section.mappedSize});
            }
        }
        wincompat::runtime::VirtualFileSystem fileSystem;
        wincompat::runtime::GuestProcessRuntimeOptions32 runtimeOptions{};
        runtimeOptions.processId = 5153U;
        runtimeOptions.primaryThreadId = 91U;
        wincompat::runtime::GuestProcessRuntime32 runtime(
            addressSpace.memory(), *addressSpace.primaryStack(), fileSystem,
            regions, runtimeOptions);
        ok &= expect(initializeProcess(addressSpace, runtime),
                     "initializes the ExceptionNestedException test process");

        const auto tebAddress = runtime.processEnvironment().threadTebAddress(91U);
        auto& memory = addressSpace.memory();
        const auto firstFrame = addressSpace.primaryStack()->base() + 0x100U;
        const auto nestedBoundaryFrame = addressSpace.primaryStack()->base() + 0x110U;
        const auto outerFrame = addressSpace.primaryStack()->base() + 0x120U;
        ok &= expect(
            memory.write32(
                tebAddress + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                firstFrame) &&
                memory.write32(firstFrame, nestedBoundaryFrame) &&
                memory.write32(firstFrame + 4U, firstHandlerAddress) &&
                memory.write32(nestedBoundaryFrame, outerFrame) &&
                memory.write32(
                    nestedBoundaryFrame + 4U, nestedBoundaryHandlerAddress) &&
                memory.write32(outerFrame,
                    wincompat::runtime::kGuestSehNoExceptionList32) &&
                memory.write32(outerFrame + 4U, outerHandlerAddress),
            "registers the nested-exception boundary and outer recovery handlers");

        const auto execution = runtime.runMainExecutable(addressSpace, 500U);
        ok &= expect(
            execution.completed() &&
                execution.state.eip ==
                    wincompat::runtime::kGuestMainExecutableReturnAddress32 &&
                execution.state.registers[
                    static_cast<std::size_t>(wincompat::cpu::Register32::eax)] == 42U,
            "sets and clears EXCEPTION_NESTED_CALL around the designated registration region");
        ok &= expect(
            addressSpace.primaryStack()->stackPointer() ==
                addressSpace.primaryStack()->top(),
            "restores the primary stack after ExceptionNestedException dispatch");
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

    {
        // The child-thread unwind entry point must use the child's TEB and
        // stack, and must preserve validated collided-unwind cursor redirects.
        wincompat::runtime::GuestProcessRuntimeOptions32 runtimeOptions{};
        runtimeOptions.processId = 5156U;
        runtimeOptions.primaryThreadId = 94U;
        runtimeOptions.firstThreadStackBase = 0x70000000U;

        constexpr std::uint32_t unwindHandlerAddress = 0x00401100U;
        constexpr std::uint32_t skippedHandlerAddress = 0x00401120U;
        constexpr std::uint32_t targetHandlerAddress = 0x00401140U;
        constexpr std::uint32_t expectedStackBase = 0x70000000U;
        constexpr std::uint32_t firstFrameOffset = 0x100U;
        constexpr std::uint32_t skippedFrameOffset = 0x110U;
        constexpr std::uint32_t targetFrameOffset = 0x120U;
        constexpr std::uint32_t expectedSkippedFrame =
            expectedStackBase + skippedFrameOffset;

        const std::array<std::uint8_t, 8U> continueSearchHandler{
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, // mov eax, ExceptionContinueSearch
            0xC2U, 0x10U, 0x00U                // ret 16
        };
        std::array<std::uint8_t, 19U> collidedHandler{
            0x8BU, 0x44U, 0x24U, 0x10U,             // mov eax, [esp+16]
            0xBBU, 0U, 0U, 0U, 0U,                  // mov ebx, skipped frame
            0x89U, 0x18U,                            // mov [eax], ebx
            0xB8U, 0x03U, 0x00U, 0x00U, 0x00U,     // mov eax, ExceptionCollidedUnwind
            0xC2U, 0x10U, 0x00U                     // ret 16
        };
        for (std::size_t index = 0U; index < 4U; ++index) {
            collidedHandler[5U + index] =
                static_cast<std::uint8_t>(
                    (expectedSkippedFrame >> (index * 8U)) & 0xFFU);
        }

        // Build all handler bytes before the PE image is mapped read/execute.
        std::vector<std::uint8_t> code(0x200U, 0x90U);
        std::copy(
            collidedHandler.begin(), collidedHandler.end(),
            code.begin() + 0x100);
        std::copy(
            continueSearchHandler.begin(), continueSearchHandler.end(),
            code.begin() + 0x120);
        std::copy(
            continueSearchHandler.begin(), continueSearchHandler.end(),
            code.begin() + 0x140);

        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 8U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x7FF00000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        wincompat::runtime::GuestProcessAddressSpace32 addressSpace(
            addressOptions);
        const auto executable = makePE32(code);
        ok &= expect(
            addressSpace.loadExecutable(executable),
            "maps a PE32 image for child-thread SEH unwind");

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
            regions, runtimeOptions);
        ok &= expect(
            initializeProcess(addressSpace, runtime),
            "initializes the process before child-thread SEH unwind");

        std::uint32_t childThreadId = 0U;
        std::uint32_t createError = 0U;
        ok &= expect(
            runtime.threadScheduler().createThread(
                0x00401000U, 0U, childThreadId, createError),
            "creates a managed child thread for unwind");

        auto* childStack =
            runtime.threadScheduler().threadStack(childThreadId);
        const auto childTeb =
            runtime.processEnvironment().threadTebAddress(childThreadId);
        const auto primaryTeb =
            runtime.processEnvironment().primaryTebAddress();
        const auto firstFrame = childStack != nullptr
            ? childStack->base() + firstFrameOffset : 0U;
        const auto skippedFrame = childStack != nullptr
            ? childStack->base() + skippedFrameOffset : 0U;
        const auto targetFrame = childStack != nullptr
            ? childStack->base() + targetFrameOffset : 0U;
        const auto childStackPointerBefore = childStack != nullptr
            ? childStack->stackPointer() : 0U;
        auto& memory = addressSpace.memory();

        const bool installedHandlers =
            childStack != nullptr &&
            childStack->base() == expectedStackBase &&
            skippedFrame == expectedSkippedFrame &&
            memory.canExecute(unwindHandlerAddress, collidedHandler.size()) &&
            memory.canExecute(
                skippedHandlerAddress, continueSearchHandler.size()) &&
            memory.canExecute(
                targetHandlerAddress, continueSearchHandler.size());

        const auto heapHandle =
            runtime.memoryManager().processHeapHandle();
        std::uint32_t packetAddress = 0U;
        const bool packetAllocated = runtime.memoryManager().heapAlloc(
            heapHandle, 0U,
            static_cast<std::uint32_t>(
                0x100U + wincompat::runtime::kGuestContext32Size),
            packetAddress);
        const auto contextAddress = packetAddress + 0x100U;
        std::vector<std::uint8_t> exceptionRecord(
            wincompat::runtime::kGuestExceptionRecord32Size, 0U);
        std::vector<std::uint8_t> context(
            wincompat::runtime::kGuestContext32Size, 0U);
        writeU32(
            exceptionRecord, 0U,
            wincompat::runtime::kGuestExceptionAccessViolation32);
        writeU32(
            context, 0U,
            wincompat::runtime::kGuestContextI386Integer32);
        const bool packetReady = packetAllocated &&
            memory.writeBytes(packetAddress, exceptionRecord) &&
            memory.writeBytes(contextAddress, context);

        wincompat::runtime::GuestExceptionPacket32 packet{};
        packet.exceptionRecordAddress = packetAddress;
        packet.contextAddress = contextAddress;
        packet.exceptionCode =
            wincompat::runtime::kGuestExceptionAccessViolation32;

        std::uint32_t primaryHeadBefore = 0U;
        ok &= expect(
            installedHandlers && packetReady && childStack != nullptr &&
                childTeb != 0U && primaryTeb != 0U &&
                memory.read32(
                    primaryTeb +
                        wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    primaryHeadBefore) &&
                memory.write32(
                    childTeb +
                        wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    firstFrame) &&
                memory.write32(firstFrame, skippedFrame) &&
                memory.write32(firstFrame + 4U, unwindHandlerAddress) &&
                memory.write32(skippedFrame, targetFrame) &&
                memory.write32(
                    skippedFrame + 4U, skippedHandlerAddress) &&
                memory.write32(
                    targetFrame,
                    wincompat::runtime::kGuestSehNoExceptionList32) &&
                memory.write32(
                    targetFrame + 4U, targetHandlerAddress),
            "installs a child-only three-frame SEH chain and bounded unwind packet");

        wincompat::cpu::CpuState32 initialState{};
        initialState.eip = 0x00401000U;
        initialState.fsBase = childTeb;
        if (childStack != nullptr) {
            initialState.registers[
                static_cast<std::size_t>(
                    wincompat::cpu::Register32::esp)] =
                childStackPointerBefore;
        }
        const auto unwind = runtime.unwindGuestThreadSeh(
            childThreadId, targetFrame, packet, initialState, 1000U);
        std::uint32_t childHeadAfter = 0U;
        std::uint32_t primaryHeadAfter = 0U;
        std::uint32_t unwindFlags = 0U;
        ok &= expect(
            unwind.succeeded() && unwind.handlersInvoked == 1U &&
                unwind.collidedUnwindRestarts == 1U &&
                unwind.state.fsBase == childTeb &&
                childStack != nullptr &&
                childStack->stackPointer() == childStackPointerBefore &&
                memory.read32(
                    childTeb +
                        wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    childHeadAfter) &&
                childHeadAfter == targetFrame &&
                memory.read32(
                    primaryTeb +
                        wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    primaryHeadAfter) &&
                primaryHeadAfter == primaryHeadBefore &&
                memory.read32(packetAddress + 4U, unwindFlags) &&
                (unwindFlags &
                    wincompat::runtime::kGuestExceptionUnwindingFlag32) != 0U &&
                (unwindFlags &
                    wincompat::runtime::kGuestExceptionExitUnwindFlag32) == 0U,
            "runs collided unwind callbacks on the child TEB, skips covered frames, and preserves the primary TEB");

        const auto rejectedTarget = runtime.unwindGuestThreadSeh(
            childThreadId, firstFrame, packet, initialState, 1000U);
        std::uint32_t childHeadAfterRejectedTarget = 0U;
        ok &= expect(
            !rejectedTarget.succeeded() &&
                rejectedTarget.status ==
                    wincompat::runtime::GuestSehUnwindExecutionStatus32::invalidPlan &&
                memory.read32(
                    childTeb +
                        wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    childHeadAfterRejectedTarget) &&
                childHeadAfterRejectedTarget == targetFrame,
            "rejects an unwind target outside the child chain without changing TEB.ExceptionList");

        if (packetAllocated) {
            static_cast<void>(
                runtime.memoryManager().heapFree(heapHandle, 0U, packetAddress));
        }
    }

    {
        // The first unwind callback faults. Its outer exception handler also
        // faults, and a still-older handler repairs that handler's CONTEXT.
        // Both interrupted handlers must resume before the unwind commits.
        wincompat::runtime::GuestProcessRuntimeOptions32 runtimeOptions{};
        runtimeOptions.processId = 5157U;
        runtimeOptions.primaryThreadId = 95U;
        runtimeOptions.firstThreadStackBase = 0x70000000U;

        constexpr std::uint32_t unwindHandlerAddress = 0x00401100U;
        constexpr std::uint32_t outerHandlerAddress = 0x00401120U;
        constexpr std::uint32_t outermostHandlerAddress = 0x00401160U;
        constexpr std::uint32_t targetHandlerAddress = 0x00401190U;
        constexpr std::uint32_t expectedStackBase = 0x70000000U;

        const std::array<std::uint8_t, 14U> unwindHandler{
            0x8BU, 0x05U, 0xEFU, 0xBEU, 0xADU, 0xDEU, // fault: mov eax, [0xDEADBEEF]
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U,       // resumed: ContinueSearch
            0xC2U, 0x10U, 0x00U                      // ret 16
        };
        const std::array<std::uint8_t, 52U> outerHandler{
            0x8BU, 0x44U, 0x24U, 0x04U,             // mov eax, [esp+4] EXCEPTION_RECORD*
            0x8BU, 0x48U, 0x04U,                    // mov ecx, [eax+4] ExceptionFlags
            0xBAU, 0x10U, 0x00U, 0x00U, 0x00U,    // mov edx, EXCEPTION_NESTED_CALL
            0x85U, 0xD1U,                           // test ecx, edx
            0x74U, 0x1CU,                            // jz ordinary unwind callback
            0x8BU, 0x44U, 0x24U, 0x0CU,            // mov eax, [esp+12] CONTEXT*
            0x8BU, 0xF8U,                           // mov edi, eax
            0x8BU, 0x05U, 0xEFU, 0xBEU, 0xADU, 0xDEU, // fault inside nested handler
            0xBBU, 0x06U, 0x11U, 0x40U, 0x00U,    // resume original unwind callback
            0x89U, 0x9FU, 0xB8U, 0x00U, 0x00U, 0x00U, // mov [edi+184], ebx
            0x31U, 0xC0U,                           // ContinueExecution
            0xC2U, 0x10U, 0x00U,                    // ret 16
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U,    // ordinary unwind: ContinueSearch
            0xC2U, 0x10U, 0x00U                     // ret 16
        };
        const std::array<std::uint8_t, 44U> outermostHandler{
            0x8BU, 0x44U, 0x24U, 0x04U,             // mov eax, [esp+4] EXCEPTION_RECORD*
            0x8BU, 0x48U, 0x04U,                    // mov ecx, [eax+4] ExceptionFlags
            0xBAU, 0x10U, 0x00U, 0x00U, 0x00U,    // mov edx, EXCEPTION_NESTED_CALL
            0x85U, 0xD1U,                           // test ecx, edx
            0x74U, 0x14U,                            // jz ordinary unwind callback
            0x8BU, 0x44U, 0x24U, 0x0CU,            // mov eax, [esp+12] CONTEXT*
            0xBBU, 0x3CU, 0x11U, 0x40U, 0x00U,    // resume outer handler after its fault
            0x89U, 0x98U, 0xB8U, 0x00U, 0x00U, 0x00U, // mov [eax+184], ebx
            0x31U, 0xC0U,                           // ContinueExecution
            0xC2U, 0x10U, 0x00U,                    // ret 16
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U,    // ordinary unwind: ContinueSearch
            0xC2U, 0x10U, 0x00U                     // ret 16
        };
        const std::array<std::uint8_t, 8U> targetHandler{
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, // ContinueSearch
            0xC2U, 0x10U, 0x00U
        };

        std::vector<std::uint8_t> code(0x200U, 0x90U);
        std::copy(
            unwindHandler.begin(), unwindHandler.end(),
            code.begin() + 0x100);
        std::copy(
            outerHandler.begin(), outerHandler.end(),
            code.begin() + 0x120);
        std::copy(
            outermostHandler.begin(), outermostHandler.end(),
            code.begin() + 0x160);
        std::copy(
            targetHandler.begin(), targetHandler.end(),
            code.begin() + 0x190);

        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 8U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x7FF00000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        wincompat::runtime::GuestProcessAddressSpace32 addressSpace(
            addressOptions);
        const auto executable = makePE32(code);
        ok &= expect(
            addressSpace.loadExecutable(executable),
            "maps a PE32 image for recursive nested exceptions during child SEH unwind");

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
            regions, runtimeOptions);
        ok &= expect(
            initializeProcess(addressSpace, runtime),
            "initializes the process before recursive nested unwind testing");

        std::uint32_t childThreadId = 0U;
        std::uint32_t createError = 0U;
        ok &= expect(
            runtime.threadScheduler().createThread(
                0x00401000U, 0U, childThreadId, createError),
            "creates a child thread for recursive unwind-handler exceptions");

        auto* childStack =
            runtime.threadScheduler().threadStack(childThreadId);
        const auto childTeb =
            runtime.processEnvironment().threadTebAddress(childThreadId);
        const auto primaryTeb =
            runtime.processEnvironment().primaryTebAddress();
        const auto firstFrame = childStack != nullptr
            ? childStack->base() + 0x100U : 0U;
        const auto outerFrame = childStack != nullptr
            ? childStack->base() + 0x110U : 0U;
        const auto outermostFrame = childStack != nullptr
            ? childStack->base() + 0x120U : 0U;
        const auto targetFrame = childStack != nullptr
            ? childStack->base() + 0x130U : 0U;
        const auto childStackPointerBefore = childStack != nullptr
            ? childStack->stackPointer() : 0U;
        auto& memory = addressSpace.memory();

        constexpr auto kExceptionPacketSize =
            static_cast<std::uint32_t>(
                wincompat::runtime::kGuestExceptionRecord32Size +
                wincompat::runtime::kGuestContext32Size);
        const auto heapHandle =
            runtime.memoryManager().processHeapHandle();
        std::uint32_t packetAddress = 0U;
        const bool packetAllocated = runtime.memoryManager().heapAlloc(
            heapHandle, wincompat::runtime::kHeapZeroMemory,
            kExceptionPacketSize, packetAddress);
        const auto contextAddress =
            packetAddress +
            static_cast<std::uint32_t>(
                wincompat::runtime::kGuestExceptionRecord32Size);
        std::vector<std::uint8_t> exceptionRecord(
            wincompat::runtime::kGuestExceptionRecord32Size, 0U);
        std::vector<std::uint8_t> context(
            wincompat::runtime::kGuestContext32Size, 0U);
        writeU32(
            exceptionRecord, 0U,
            wincompat::runtime::kGuestExceptionAccessViolation32);
        writeU32(
            context, 0U,
            wincompat::runtime::kGuestContextI386Integer32);
        const bool packetReady = packetAllocated &&
            memory.writeBytes(packetAddress, exceptionRecord) &&
            memory.writeBytes(contextAddress, context);

        wincompat::runtime::GuestExceptionPacket32 packet{};
        packet.exceptionRecordAddress = packetAddress;
        packet.contextAddress = contextAddress;
        packet.exceptionCode =
            wincompat::runtime::kGuestExceptionAccessViolation32;

        std::uint32_t primaryHeadBefore = 0U;
        ok &= expect(
            childStack != nullptr &&
                childStack->base() == expectedStackBase &&
                childTeb != 0U && primaryTeb != 0U && packetReady &&
                memory.canExecute(
                    unwindHandlerAddress, unwindHandler.size()) &&
                memory.canExecute(
                    outerHandlerAddress, outerHandler.size()) &&
                memory.canExecute(
                    outermostHandlerAddress, outermostHandler.size()) &&
                memory.canExecute(
                    targetHandlerAddress, targetHandler.size()) &&
                memory.read32(
                    primaryTeb +
                        wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    primaryHeadBefore) &&
                memory.write32(
                    childTeb +
                        wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    firstFrame) &&
                memory.write32(firstFrame, outerFrame) &&
                memory.write32(firstFrame + 4U, unwindHandlerAddress) &&
                memory.write32(outerFrame, outermostFrame) &&
                memory.write32(outerFrame + 4U, outerHandlerAddress) &&
                memory.write32(outermostFrame, targetFrame) &&
                memory.write32(
                    outermostFrame + 4U, outermostHandlerAddress) &&
                memory.write32(
                    targetFrame,
                    wincompat::runtime::kGuestSehNoExceptionList32) &&
                memory.write32(
                    targetFrame + 4U, targetHandlerAddress),
            "installs the child thread's unwind, nested-fault, outer, and target frames");

        wincompat::cpu::CpuState32 initialState{};
        initialState.eip = 0x00401000U;
        initialState.fsBase = childTeb;
        if (childStack != nullptr) {
            initialState.registers[
                static_cast<std::size_t>(
                    wincompat::cpu::Register32::esp)] =
                childStackPointerBefore;
        }

        const auto unwind = runtime.unwindGuestThreadSeh(
            childThreadId, targetFrame, packet, initialState, 3000U);
        std::uint32_t childHeadAfter = 0U;
        std::uint32_t primaryHeadAfter = 0U;
        std::uint32_t parentFlags = 0U;
        ok &= expect(
            unwind.succeeded() &&
                unwind.handlersInvoked == 3U &&
                unwind.nestedHandlersInvoked == 2U &&
                unwind.nestedExceptionsRecovered == 2U &&
                unwind.state.fsBase == childTeb &&
                childStack != nullptr &&
                childStack->stackPointer() == childStackPointerBefore &&
                memory.read32(
                    childTeb +
                        wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    childHeadAfter) &&
                childHeadAfter == targetFrame &&
                memory.read32(
                    primaryTeb +
                        wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    primaryHeadAfter) &&
                primaryHeadAfter == primaryHeadBefore &&
                memory.read32(packetAddress + 4U, parentFlags) &&
                (parentFlags &
                    wincompat::runtime::kGuestExceptionUnwindingFlag32) != 0U &&
                (parentFlags &
                    wincompat::runtime::kGuestExceptionExitUnwindFlag32) == 0U,
            "recursively recovers two nested handler faults before committing only the child TEB");

        // Without an outer frame, a callback fault must leave the registration
        // chain intact rather than committing a partial unwind.
        ok &= expect(
            memory.write32(
                childTeb +
                    wincompat::runtime::kGuestTeb32ExceptionListOffset,
                firstFrame) &&
                memory.write32(
                    firstFrame,
                    wincompat::runtime::kGuestSehNoExceptionList32),
            "prepares an unhandled unwind-callback fault on a single-frame chain");
        const auto unhandled = runtime.unwindGuestThreadSeh(
            childThreadId,
            wincompat::runtime::kGuestSehNoExceptionList32,
            packet, initialState, 1000U);
        std::uint32_t childHeadAfterUnhandled = 0U;
        ok &= expect(
            !unhandled.succeeded() &&
                unhandled.status ==
                    wincompat::runtime::GuestSehUnwindExecutionStatus32::handlerFailure &&
                memory.read32(
                    childTeb +
                        wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    childHeadAfterUnhandled) &&
                childHeadAfterUnhandled == firstFrame &&
                childStack != nullptr &&
                childStack->stackPointer() == childStackPointerBefore,
            "keeps TEB.ExceptionList unchanged when an unwind callback fault has no outer handler");

        if (packetAllocated) {
            static_cast<void>(
                runtime.memoryManager().heapFree(heapHandle, 0U, packetAddress));
        }
    }

    if (!ok) {
        return EXIT_FAILURE;
    }
    std::cout << "All main executable execution tests passed.\n";
    return EXIT_SUCCESS;
}
