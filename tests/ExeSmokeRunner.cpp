#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/platform/GuiBridge.hpp"
#include "wincompat/runtime/GuestProcessRuntime64.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {
constexpr std::uint64_t kDefaultExpectedExitCode = 0x57430001ULL;
constexpr std::uint64_t kMemoryCapacity = 64ULL * 1024ULL * 1024ULL;
constexpr std::uint64_t kInstructionBudget = 10000ULL;
constexpr std::size_t kMaximumQuanta = 10000U;
constexpr std::string_view kStagedDllPath = "C:/app/SampleDependency.dll";

bool readExecutable(const std::string& path, std::vector<std::uint8_t>& bytes) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        std::cerr << "Could not open EXE: " << path << '\\n';
        return false;
    }
    bytes.assign(std::istreambuf_iterator<char>(input),
                 std::istreambuf_iterator<char>());
    if (bytes.empty()) {
        std::cerr << "EXE is empty: " << path << '\\n';
        return false;
    }
    return true;
}
} // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argc > 4) {
        std::cerr << "Usage: wincompat_exe_smoke_runner <exe-path> [expected-exit-code]\n";
        return 2;
    }

    std::uint64_t expectedExitCode = kDefaultExpectedExitCode;
    if (argc >= 3) {
        try {
            expectedExitCode = std::stoull(argv[2], nullptr, 0);
        } catch (...) {
            std::cerr << "Invalid expected exit code: " << argv[2] << '\\n';
            return 2;
        }
    }

    const bool closeGui = argc == 4 && std::string(argv[3]) == "--close-gui";
    if (argc == 4 && !closeGui) {
        std::cerr << "Unknown runner option: " << argv[3] << '\n';
        return 2;
    }

    std::vector<std::uint8_t> executable;
    if (!readExecutable(argv[1], executable)) return 2;

    wincompat::cpu::Memory64 memory(kMemoryCapacity);
    wincompat::runtime::VirtualFileSystem fileSystem;
    if (!dependencyDllPath.empty() && !stageDependency(fileSystem, dependencyDllPath)) {
        return 1;
    }
    wincompat::runtime::GuestProcessRuntime64 runtime(memory, fileSystem);

    if (!runtime.initialize()) {
        std::cerr << "Runtime initialization failed: " << runtime.error() << '\\n';
        return 1;
    }

    const auto loaded = runtime.loadProcess(executable, "C:/app/smoke.exe");
    if (!loaded.success) {
        std::cerr << "EXE load failed: " << loaded.error << '\\n';
        static_cast<void>(runtime.shutdown());
        return 1;
    }

    bool completed = false;
    bool sawWindow = false;
    bool sawDrawing = false;
    bool closePosted = false;
    std::uint64_t guiWindowId = 0U;
    std::uint64_t actualExitCode = 0U;
    for (std::size_t quantum = 0U; quantum < kMaximumQuanta; ++quantum) {
        const auto step = runtime.runNextQuantum(kInstructionBudget);
        if (closeGui) {
            wincompat::platform::GuiCommand command{};
            while (runtime.guiBridge().poll(command)) {
                if (command.type == wincompat::platform::GuiCommandType::createWindow) {
                    sawWindow = true;
                    guiWindowId = command.windowId;
                }
                if (command.type == wincompat::platform::GuiCommandType::drawText) {
                    sawDrawing = true;
                }
            }
            if (sawWindow && !closePosted) {
                closePosted = runtime.guiBridge().postInput({
                    wincompat::platform::GuiInputType::close, guiWindowId, 0, 0});
            }
        }
        if (!step.error.empty() ||
            step.primary.state == wincompat::runtime::GuestProcessExecutionState64::failed) {
            std::cerr << "EXE execution failed: "
                      << (step.error.empty() ? step.primary.error : step.error) << '\\n';
            static_cast<void>(runtime.shutdown());
            return 1;
        }
        if (runtime.state() == wincompat::runtime::GuestProcessRuntimeState64::completed) {
            completed = true;
            actualExitCode = step.primary.exitCode;
            break;
        }
    }

    if (!completed) {
        std::cerr << "EXE did not complete within " << kMaximumQuanta
                  << " execution quanta\n";
        static_cast<void>(runtime.shutdown());
        return 1;
    }

    if (closeGui && (!sawWindow || !sawDrawing || !closePosted)) {
        std::cerr << "GUI smoke test did not create, draw, and close its window\n";
        static_cast<void>(runtime.shutdown());
        return 1;
    }

    const auto shutdown = runtime.shutdown();
    if (!shutdown.success) {
        std::cerr << "Runtime shutdown failed: " << shutdown.error << '\\n';
        return 1;
    }

    std::cout << "EXE completed; exit code=0x" << std::hex << actualExitCode
              << ", expected=0x" << expectedExitCode << std::dec << '\\n';
    if (actualExitCode != expectedExitCode) {
        std::cerr << "Unexpected EXE exit code\n";
        return 1;
    }
    if (memory.mappedBytes() != 0U) {
        std::cerr << "Guest memory was not fully released after shutdown\n";
        return 1;
    }

    std::cout << "WinCompat EXE smoke test passed\n";
    return 0;
}
