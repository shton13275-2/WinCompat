#pragma once

#include "wincompat/runtime/GuestThreadScheduler.hpp"
#include "wincompat/runtime/GuestSeh.hpp"
#include "wincompat/runtime/GuestProcessAddressSpace.hpp"
#include "wincompat/runtime/GuestProcessEnvironment.hpp"
#include "wincompat/runtime/Win32Api.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"
#include "wincompat/runtime/Win32MemoryApi.hpp"
#include "wincompat/runtime/Win32ModuleApi.hpp"
#include "wincompat/runtime/Win32ProcessApi.hpp"
#include "wincompat/runtime/Win32SyncObjects.hpp"
#include "wincompat/runtime/Win32ThreadApi.hpp"
#include "wincompat/runtime/Win32SystemApi.hpp"
#include "wincompat/runtime/Win32StringApi.hpp"
#include "wincompat/runtime/Win32ConsoleApi.hpp"
#include "wincompat/runtime/Win32EnvironmentApi.hpp"

#include <cstddef>
#include <array>
#include <cstdint>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <span>
#include <string>
#include <string_view>

namespace wincompat::runtime {

inline constexpr std::uint32_t kProcessRuntimeApiThunkSpacing32 = 0x1000U;
inline constexpr std::size_t kProcessRuntimeApiSetCount32 = 12U;
inline constexpr std::uint32_t kGuestMainExecutableReturnAddress32 =
    0xFFFFFFF0U;
inline constexpr std::size_t kProcessRuntimeApiCount32 =
    kCoreWin32ApiCount +
    kMemoryWin32ApiCount +
    kSyncObjectWin32ApiCount +
    kProcessWin32ApiCount +
    kFileWin32ApiCount +
    kModuleWin32ApiCount +
    kThreadWin32ApiCount +
    1U + // RtlUnwind
    kSystemWin32ApiCount +
    kStringWin32ApiCount +
    kConsoleWin32ApiCount +
    kEnvironmentWin32ApiCount;


inline constexpr std::size_t kGuestStaticTlsMaximumModules32 = 64U;
inline constexpr std::uint32_t kGuestStaticTlsMaximumBlockBytes32 = 1024U * 1024U;

// Initializes bounded PE32 static TLS data blocks and the per-thread TLS
// pointer array for the main EXE and registered DLLs. TLS callback dispatch
// remains a separate loader lifecycle feature.
class GuestStaticTlsManager32 {
public:
    GuestStaticTlsManager32(
        cpu::Memory32& memory,
        GuestMemoryManager& memoryManager) noexcept;
    ~GuestStaticTlsManager32();

    GuestStaticTlsManager32(const GuestStaticTlsManager32&) = delete;
    GuestStaticTlsManager32& operator=(const GuestStaticTlsManager32&) = delete;

    [[nodiscard]] bool registerThread(
        std::uint32_t threadId, std::uint32_t tebAddress, std::uint32_t& error);
    void releaseThread(std::uint32_t threadId) noexcept;
    [[nodiscard]] bool registerModule(
        std::uint32_t imageBase, const pe::TlsDirectory32& directory,
        std::uint32_t& index, std::uint32_t& error);
    [[nodiscard]] bool unregisterModule(
        std::uint32_t imageBase, std::uint32_t& error) noexcept;
    void clear() noexcept;

    [[nodiscard]] std::uint32_t threadTlsArrayAddress(
        std::uint32_t threadId) const noexcept;
    [[nodiscard]] std::uint32_t threadTlsBlockAddress(
        std::uint32_t threadId, std::uint32_t moduleImageBase) const noexcept;
    [[nodiscard]] std::uint32_t moduleTlsIndex(
        std::uint32_t moduleImageBase) const noexcept;

private:
    struct Module {
        std::uint32_t imageBase{0U};
        std::uint32_t indexAddress{0U};
        std::uint32_t index{0U};
        std::vector<std::uint8_t> initialData;
        bool active{false};
    };
    struct Thread {
        std::uint32_t tebAddress{0U};
        std::uint32_t tlsArrayAddress{0U};
        std::array<std::uint32_t, kGuestStaticTlsMaximumModules32> blocks{};
    };
    struct PendingThreadAllocation {
        std::uint32_t threadId{0U};
        std::uint32_t tlsArrayAddress{0U};
        std::uint32_t blockAddress{0U};
        bool createdArray{false};
    };

    [[nodiscard]] bool allocateGuestBlock(
        std::uint32_t size, std::uint32_t& address) noexcept;
    void releaseGuestBlock(std::uint32_t address) noexcept;

    cpu::Memory32* memory_{nullptr};
    GuestMemoryManager* memoryManager_{nullptr};
    std::uint32_t heapHandle_{0U};
    std::array<Module, kGuestStaticTlsMaximumModules32> modules_{};
    std::unordered_map<std::uint32_t, Thread> threads_;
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

    // Runs bounded SEH unwind callbacks against one managed thread's own
    // TEB and stack. This is a runtime primitive for future guest-facing
    // non-local control-transfer APIs; it is not itself RtlUnwind.
    [[nodiscard]] GuestSehUnwindExecutionResult32 unwindGuestThreadSeh(
        std::uint32_t threadId,
        std::uint32_t targetFrame,
        const GuestExceptionPacket32& packet,
        cpu::CpuState32 initialState,
        std::uint64_t instructionBudget = 100000U);

    // Runs the main PE32 entry point with bounded EXE/DLL code routing and
    // registered Win32 API dispatch. Imports and process environment must be ready.
    [[nodiscard]] cpu::ExecutionResult runMainExecutable(
        GuestProcessAddressSpace32& addressSpace,
        std::uint64_t instructionLimit = 1000000U);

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
    [[nodiscard]] bool runMainTlsCallbacks(
        GuestProcessAddressSpace32& addressSpace,
        std::uint32_t reason,
        std::uint32_t threadId,
        std::uint32_t& error);
    [[nodiscard]] bool dispatchChildThreadAccessViolation(
        std::uint32_t threadId,
        cpu::ExecutionResult& execution,
        cpu::Stack32& stack,
        std::uint64_t instructionBudget);
    [[nodiscard]] bool dispatchGuestRtlUnwind(
        cpu::CpuState32& state,
        cpu::Memory32& memory,
        const cpu::Stack32& stack);

    GuestProcessRuntimeOptions32 options_;
    cpu::Memory32* memory_{nullptr};
    cpu::Stack32* primaryStack_{nullptr};
    VirtualFileSystem* fileSystem_{nullptr};

    ApiRegistry registry_;
    GuestApiDispatcher dispatcher_;
    Win32ApiEnvironment environment_;
    GuestMemoryManager memoryManager_;
    GuestStaticTlsManager32 staticTlsManager_;
    GuestSyncObjectManager syncObjects_;
    GuestProcessManager32 processManager_;
    GuestThreadScheduler32 threadScheduler_;
    GuestModuleManager moduleManager_;
    GuestConsole console_;
    Win32EnvironmentStore environmentStore_;

    GuestProcessEnvironment32 processEnvironment_;
    GuestProcessAddressSpace32* mainExecutableAddressSpace_{nullptr};
    GuestLoaderModule32 mainExecutableLoaderModule_{};
    bool mainExecutableLoaderModuleSet_{false};
    std::uint32_t loaderDataRefreshError_{0U};

    std::string initializationError_;
    std::size_t registeredApiCount_{0U};
    bool initializationAttempted_{false};
    bool initialized_{false};
    bool mainExecutionAttempted_{false};
    std::size_t mainTlsAttachedCallbackCount_{0U};
    std::size_t mainTlsDetachedCallbackCount_{0U};
    std::unordered_set<std::uint32_t> mainTlsAttachedThreads_;
    bool mainTlsCallbacksInitialized_{false};
    bool sehUnwindActive_{false};
};

} // namespace wincompat::runtime
