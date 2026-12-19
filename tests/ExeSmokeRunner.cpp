#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/platform/GuiBridge.hpp"
#include "wincompat/runtime/GuestProcessRuntime64.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"

#include <cstdint>
#include <filesystem>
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
                     const std::string& hostPath) {
    const std::filesystem::path hostFile(hostPath);
    const std::string fileName = hostFile.filename().string();
    if (fileName.empty() || fileName == "." || fileName == "..") {
        std::cerr << "Invalid dependency DLL path: " << hostPath << '\n';
        return false;
    }

    std::vector<std::uint8_t> bytes;
    if (!readBinaryFile(hostPath, bytes, "dependency DLL")) {
        return false;
    }

    const std::string guestPath = "C:/app/" + fileName;
    std::uint32_t handle = 0U;
    std::uint32_t error = 0U;
    if (!fileSystem.createFile(
            guestPath, wincompat::runtime::kGenericWrite, 0U,
            wincompat::runtime::kCreateAlways, handle, error)) {
        std::cerr << "Could not stage dependency DLL " << guestPath
                  << " (error " << error << ")\n";
        return false;
    }

    std::uint32_t bytesWritten = 0U;
    const bool written = fileSystem.writeFile(
        handle, std::span<const std::uint8_t>(bytes), bytesWritten, error);
    const bool closed = fileSystem.closeHandle(handle, error);
    if (!written || !closed || bytesWritten != bytes.size()) {
        std::cerr << "Could not fully stage dependency DLL " << guestPath
                  << " (error " << error << ")\n";
        return false;
    }
    std::cout << "Staged dependency DLL: " << guestPath << '\n';
    return true;
}
} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: wincompat_exe_smoke_runner <exe-path> "
                     "[expected-exit-code] [--close-gui] [--dll <dll-path> ...] "
                     "[--arg <guest-argument> ...]\n";
        return 2;
    }

    std::uint64_t expectedExitCode = kDefaultExpectedExitCode;
    bool expectedExitCodeProvided = false;
    bool closeGui = false;
    std::vector<std::string> dependencyDllPaths;
    std::vector<std::string> guestArguments;
    for (int index = 2; index < argc; ++index) {
        const std::string option(argv[index]);
        if (option == "--close-gui") {
            closeGui = true;
        } else if (option == "--dll") {
            if (index + 1 >= argc) {
                std::cerr << "--dll requires a path\n";
                return 2;
            }
            dependencyDllPaths.emplace_back(argv[++index]);
        } else if (option == "--arg") {
            if (index + 1 >= argc) {
                std::cerr << "--arg requires a guest argument\n";
                return 2;
            }
            guestArguments.emplace_back(argv[++index]);
        } else if (!expectedExitCodeProvided && option.rfind("--", 0U) != 0U) {
            try {
                expectedExitCode = std::stoull(option, nullptr, 0);
                expectedExitCodeProvided = true;
            } catch (...) {
                std::cerr << "Invalid expected exit code: " << option << '\n';
                return 2;
            }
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
    for (const auto& dependencyDllPath : dependencyDllPaths) {
        if (!stageDependency(fileSystem, dependencyDllPath)) {
            return 1;
        }
    }
    wincompat::runtime::GuestProcessRuntime64 runtime(memory, fileSystem);

    if (!runtime.initialize()) {
        std::cerr << "Runtime initialization failed: " << runtime.error() << '\n';
        return 1;
    }

    const auto loaded = runtime.loadProcess(
        executable, "C:/app/smoke.exe", guestArguments);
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
