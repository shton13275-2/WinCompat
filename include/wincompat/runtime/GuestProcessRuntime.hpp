#pragma once

#include "wincompat/runtime/GuestThreadScheduler.hpp"
#include "wincompat/runtime/GuestProcessAddressSpace.hpp"
#include "wincompat/runtime/GuestProcessEnvironment.hpp"
#include "wincompat/runtime/Win32Api.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"
#include "wincompat/runtime/Win32MemoryApi.hpp"
#include "wincompat/runtime/Win32ModuleApi.hpp"
#include "wincompat/runtime/Win32ProcessApi.hpp"
#include "wincompat/runtime/Win32SyncObjects.hpp"
#include "wincompat/runtime/Win32ThreadApi.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace wincompat::runtime {

inline constexpr std::uint32_t kProcessRuntimeApiThunkSpacing32 = 0x1000U;
inline constexpr std::size_t kProcessRuntimeApiSetCount32 = 7U;
inline constexpr std::size_t kProcessRuntimeApiCount32 =
    kCoreWin32ApiCount +
    kMemoryWin32ApiCount +
    kSyncObjectWin32ApiCount +
    kProcessWin32ApiCount +
    kFileWin32ApiCount +
    kModuleWin32ApiCount +
    kThreadWin32ApiCount;
inline constexpr std::uint32_t kGuestProcessEntryReturnAddress32 = 0xFFFFFFF0U;

struct GuestProcessExecutionResult32 {
    cpu::ExecutionResult execution{};
    bool processTerminated{false};
    bool returnedFromEntryPoint{false};
    std::uint32_t exitCode{0U};

    [[nodiscard]] bool completed() const noexcept {
        return execution.completed();
    }
};

struct GuestProcessRuntimeOptions32 {
    std::uint32_t processId{1U};
    std::uint32_t primaryThreadId{1U};
    std::uint32_t firstApiThunkBase{0x6F000000U};
    std::uint32_t memoryAllocationBase{0x10000000U};
    std::uint32_t defaultThreadStackSize{64U * 1024U};
    std::uint32_t firstThreadStackBase{0x70000000U};
    std::uint64_t dllEntryInstructionLimit{10000U};
    GuestProcessEnvironmentOptions32 processEnvironment{};
};

// Owns the mutable Win32 runtime state belonging to one PE32 process. The
// guest memory, primary stack, and virtual file system are supplied by the
// process host; API registries, dispatch handlers, process managers, and
// child-thread state are private to this runtime instance. The supplied VFS
// may be shared, so its file namespace and open handles are host-owned.
class GuestProcessRuntime32 {
public:
    GuestProcessRuntime32(
        cpu::Memory32& memory,
        cpu::Stack32& primaryStack,
        VirtualFileSystem& fileSystem,
        std::span<const GuestCodeRegion32> executableRegions,
        const GuestProcessRuntimeOptions32& options = {});

    ~GuestProcessRuntime32();

    GuestProcessRuntime32(const GuestProcessRuntime32&) = delete;
    GuestProcessRuntime32& operator=(const GuestProcessRuntime32&) = delete;
    GuestProcessRuntime32(GuestProcessRuntime32&&) = delete;
    GuestProcessRuntime32& operator=(GuestProcessRuntime32&&) = delete;

    // Installs every currently implemented Win32 API family. Initialization
    // is one-shot because an individual API registrar may already have mapped
    // thunks before a later family reports an error.
    [[nodiscard]] bool initialize();

    // Loads the main executable's imported DLLs and binds its IAT using this
    // runtime's own registry and module manager. The address space must use
    // the same guest memory and primary stack supplied to this runtime.
    [[nodiscard]] ImportBindResult loadMainExecutableDependencies(
        GuestProcessAddressSpace32& addressSpace,
        std::string_view executablePath,
        std::string_view commandLine = {},
        std::string_view currentDirectory = {});

    // Executes the mapped PE32 main entry point after imports and the process
    // environment are ready. The entry point runs with a bounded instruction
    // budget and may return through a synthetic process-start return address.
    [[nodiscard]] GuestProcessExecutionResult32 runMainExecutable(
        GuestProcessAddressSpace32& addressSpace,
        std::uint64_t instructionLimit = 100000U);

    // Maps the x86 PEB, primary TEB, and normalized process-parameters block.
    [[nodiscard]] bool initializeProcessEnvironment(
        GuestProcessAddressSpace32& addressSpace,
        std::string_view executablePath,
        std::string_view commandLine,
        std::string_view currentDirectory,
        std::uint32_t& error);

    // Copies the active thread's mapped TEB address into CpuState32.fsBase.
    // Call this before entering guest execution for a process-owned CPU state.
    [[nodiscard]] bool prepareCpuStateForCurrentThread(
        cpu::CpuState32& state) const noexcept;

    // Releases the main executable's imported DLL references before this
    // runtime is destroyed.
    [[nodiscard]] bool releaseMainExecutableDependencies(
        GuestProcessAddressSpace32& addressSpace,
        std::uint32_t& error);

    [[nodiscard]] bool initialized() const noexcept;
    [[nodiscard]] const std::string& initializationError() const noexcept;
    [[nodiscard]] std::size_t registeredApiCount() const noexcept;
    [[nodiscard]] std::uint32_t loaderDataRefreshError() const noexcept;

    [[nodiscard]] ApiRegistry& apiRegistry() noexcept;
    [[nodiscard]] const ApiRegistry& apiRegistry() const noexcept;
    [[nodiscard]] GuestApiDispatcher& dispatcher() noexcept;
    [[nodiscard]] const GuestApiDispatcher& dispatcher() const noexcept;
    [[nodiscard]] Win32ApiEnvironment& environment() noexcept;
    [[nodiscard]] const Win32ApiEnvironment& environment() const noexcept;
    [[nodiscard]] GuestMemoryManager& memoryManager() noexcept;
    [[nodiscard]] GuestSyncObjectManager& syncObjects() noexcept;
    [[nodiscard]] GuestProcessManager32& processManager() noexcept;
    [[nodiscard]] GuestThreadScheduler32& threadScheduler() noexcept;
    [[nodiscard]] GuestModuleManager& moduleManager() noexcept;

    [[nodiscard]] GuestProcessEnvironment32& processEnvironment() noexcept;
    [[nodiscard]] const GuestProcessEnvironment32& processEnvironment() const noexcept;

private:
    [[nodiscard]] bool fail(std::string message);
    void refreshProcessLoaderData() noexcept;

    GuestProcessRuntimeOptions32 options_;
    cpu::Memory32* memory_{nullptr};
    cpu::Stack32* primaryStack_{nullptr};
    VirtualFileSystem* fileSystem_{nullptr};

    ApiRegistry registry_;
    GuestApiDispatcher dispatcher_;
    Win32ApiEnvironment environment_;
    GuestMemoryManager memoryManager_;
    GuestSyncObjectManager syncObjects_;
    GuestProcessManager32 processManager_;
    GuestThreadScheduler32 threadScheduler_;
    GuestModuleManager moduleManager_;

    GuestProcessEnvironment32 processEnvironment_;
    GuestLoaderModule32 mainExecutableLoaderModule_{};
    bool mainExecutableLoaderModuleSet_{false};
    std::uint32_t loaderDataRefreshError_{0U};

    std::string initializationError_;
    std::size_t registeredApiCount_{0U};
    bool initializationAttempted_{false};
    bool initialized_{false};
    bool mainExecutableExecutionAttempted_{false};
};

} // namespace wincompat::runtime
