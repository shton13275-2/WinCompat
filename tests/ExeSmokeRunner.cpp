#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/platform/GuiBridge.hpp"
#include "wincompat/runtime/GuestProcessRuntime64.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {
constexpr std::uint64_t kDefaultExpectedExitCode = 0x57430001ULL;
constexpr std::uint64_t kMemoryCapacity = 64ULL * 1024ULL * 1024ULL;
constexpr std::uint64_t kInstructionBudget = 10000ULL;
constexpr std::size_t kMaximumQuanta = 10000U;
constexpr std::string_view kStagedDllPath = "C:/app/SampleDependency.dll";

bool readBinaryFile(const std::string& path,
                    std::vector<std::uint8_t>& bytes,
                    std::string_view description) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        std::cerr << "Could not open " << description << ": " << path << '\n';
        return false;
    }
    bytes.assign(std::istreambuf_iterator<char>(input),
                 std::istreambuf_iterator<char>());
    if (bytes.empty()) {
        std::cerr << description << " is empty: " << path << '\n';
        return false;
    }
    return true;
}

bool stageDependency(wincompat::runtime::VirtualFileSystem& fileSystem,
                     const std::string& path) {
    std::vector<std::uint8_t> bytes;
    if (!readBinaryFile(path, bytes, "dependency DLL")) {
        return false;
    }

    std::uint32_t handle = 0U;
    std::uint32_t error = 0U;
    if (!fileSystem.createFile(
            kStagedDllPath, wincompat::runtime::kGenericWrite, 0U,
            wincompat::runtime::kCreateAlways, handle, error)) {
        std::cerr << "Could not stage dependency DLL (error " << error << ")\n";
        return false;
    }

    std::uint32_t bytesWritten = 0U;
    const bool written = fileSystem.writeFile(
        handle, std::span<const std::uint8_t>(bytes), bytesWritten, error);
    const bool closed = fileSystem.closeHandle(handle, error);
    if (!written || !closed || bytesWritten != bytes.size()) {
        std::cerr << "Could not fully stage dependency DLL (error "
                  << error << ")\n";
        return false;
    }
    std::cout << "Staged dependency DLL: " << kStagedDllPath << '\n';
    return true;
}
} // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argc > 5) {
        std::cerr << "Usage: wincompat_exe_smoke_runner <exe-path> "
                     "[expected-exit-code] [--close-gui | --dll <dll-path>]\n";
        return 2;
    }

    std::uint64_t expectedExitCode = kDefaultExpectedExitCode;
    if (argc >= 3) {
        try {
            expectedExitCode = std::stoull(argv[2], nullptr, 0);
        } catch (...) {
            std::cerr << "Invalid expected exit code: " << argv[2] << '\n';
            return 2;
        }
    }

    bool closeGui = false;
    std::string dependencyDllPath;
    if (argc >= 4) {
        const std::string option(argv[3]);
        if (option == "--close-gui" && argc == 4) {
            closeGui = true;
        } else if (option == "--dll" && argc == 5) {
            dependencyDllPath = argv[4];
        } else {
            std::cerr << "Invalid runner option: " << option << '\n';
            return 2;
        }
    }

    std::vector<std::uint8_t> executable;
    if (!readBinaryFile(argv[1], executable, "EXE")) {
        return 2;
    }

    wincompat::cpu::Memory64 memory(kMemoryCapacity);
    wincompat::runtime::VirtualFileSystem fileSystem;
    if (!dependencyDllPath.empty() &&
        !stageDependency(fileSystem, dependencyDllPath)) {
        return 1;
    }
    wincompat::runtime::GuestProcessRuntime64 runtime(memory, fileSystem);

    if (!runtime.initialize()) {
        std::cerr << "Runtime initialization failed: " << runtime.error() << '\n';
        return 1;
    }

    const auto loaded = runtime.loadProcess(executable, "C:/app/smoke.exe");
    if (!loaded.success) {
        std::cerr << "EXE load failed: " << loaded.error << '\n';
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
            step.primary.state ==
                wincompat::runtime::GuestProcessExecutionState64::failed) {
            std::cerr << "EXE execution failed: "
                      << (step.error.empty() ? step.primary.error : step.error)
                      << '\n';
            static_cast<void>(runtime.shutdown());
            return 1;
        }
        if (runtime.state() ==
            wincompat::runtime::GuestProcessRuntimeState64::completed) {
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
        std::cerr << "Runtime shutdown failed: " << shutdown.error << '\n';
        return 1;
    }

    std::cout << "EXE completed; exit code=0x" << std::hex << actualExitCode
              << ", expected=0x" << expectedExitCode << std::dec << '\n';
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
