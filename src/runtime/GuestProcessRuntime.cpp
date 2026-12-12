#include "wincompat/runtime/GuestProcessRuntime.hpp"
#include "wincompat/runtime/GuestSeh.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace wincompat::runtime {
namespace {

constexpr std::uint32_t kWin32ErrorNotEnoughMemory = 8U;
constexpr std::uint32_t kWin32ErrorDllInitFailed = 1114U;
constexpr std::uint32_t kWin32ErrorBusy = 170U;
constexpr std::uint32_t kDllProcessDetach = 0U;
constexpr std::uint32_t kDllProcessAttach = 1U;
constexpr std::uint32_t kDllThreadAttach = 2U;
constexpr std::uint32_t kDllThreadDetach = 3U;
constexpr std::uint32_t kSectionMemExecute = 0x20000000U;

} // namespace


GuestStaticTlsManager32::GuestStaticTlsManager32(
    cpu::Memory32& memory,
    GuestMemoryManager& memoryManager) noexcept
    : memory_(&memory),
      memoryManager_(&memoryManager),
      heapHandle_(memoryManager.processHeapHandle()) {}

GuestStaticTlsManager32::~GuestStaticTlsManager32() {
    clear();
}

bool GuestStaticTlsManager32::allocateGuestBlock(
    std::uint32_t size,
    std::uint32_t& address) noexcept {
    address = 0U;
    if (memoryManager_ == nullptr || heapHandle_ == 0U) {
        return false;
    }
    return memoryManager_->heapAlloc(
        heapHandle_, kHeapZeroMemory, std::max(size, 1U), address);
}

void GuestStaticTlsManager32::releaseGuestBlock(
    std::uint32_t address) noexcept {
    if (memoryManager_ != nullptr && heapHandle_ != 0U && address != 0U) {
        static_cast<void>(memoryManager_->heapFree(heapHandle_, 0U, address));
    }
}

bool GuestStaticTlsManager32::registerThread(
    std::uint32_t threadId,
    std::uint32_t tebAddress,
    std::uint32_t& error) {
    error = 0U;
    const auto tlsPointerAddress64 =
        static_cast<std::uint64_t>(tebAddress) +
        kGuestTeb32ThreadLocalStoragePointerOffset;
    if (memory_ == nullptr || threadId == 0U || tebAddress == 0U ||
        tlsPointerAddress64 > std::numeric_limits<std::uint32_t>::max() ||
        !memory_->canWrite(static_cast<std::uint32_t>(tlsPointerAddress64), 4U)) {
        error = kGuestErrorInvalidParameter;
        return false;
    }
    const auto existing = threads_.find(threadId);
    if (existing != threads_.end()) {
        if (existing->second.tebAddress == tebAddress) {
            return true;
        }
        error = kGuestErrorInvalidParameter;
        return false;
    }

    Thread thread{};
    thread.tebAddress = tebAddress;
    bool hasModule = false;
    for (const auto& module : modules_) {
        hasModule = hasModule || module.active;
    }
    if (hasModule) {
        if (!allocateGuestBlock(
                static_cast<std::uint32_t>(
                    kGuestStaticTlsMaximumModules32 * sizeof(std::uint32_t)),
                thread.tlsArrayAddress)) {
            error = kGuestErrorNotEnoughMemory;
            return false;
        }
        for (std::size_t slot = 0U; slot < modules_.size(); ++slot) {
            const auto& module = modules_[slot];
            if (!module.active) {
                continue;
            }
            std::uint32_t block = 0U;
            if (!allocateGuestBlock(
                    static_cast<std::uint32_t>(module.initialData.size()), block) ||
                !memory_->writeBytes(block, module.initialData) ||
                !memory_->write32(
                    thread.tlsArrayAddress +
                        static_cast<std::uint32_t>(slot * 4U), block)) {
                releaseGuestBlock(block);
                for (const auto allocated : thread.blocks) {
                    releaseGuestBlock(allocated);
                }
                releaseGuestBlock(thread.tlsArrayAddress);
                error = kGuestErrorNotEnoughMemory;
                return false;
            }
            thread.blocks[slot] = block;
        }
    }

    if (!memory_->write32(
            static_cast<std::uint32_t>(tlsPointerAddress64),
            thread.tlsArrayAddress)) {
        for (const auto allocated : thread.blocks) {
            releaseGuestBlock(allocated);
        }
        releaseGuestBlock(thread.tlsArrayAddress);
        error = kGuestErrorInvalidParameter;
        return false;
    }
    try {
        threads_.emplace(threadId, std::move(thread));
    } catch (...) {
        static_cast<void>(memory_->write32(
            static_cast<std::uint32_t>(tlsPointerAddress64), 0U));
        for (const auto allocated : thread.blocks) {
            releaseGuestBlock(allocated);
        }
        releaseGuestBlock(thread.tlsArrayAddress);
        error = kGuestErrorNotEnoughMemory;
        return false;
    }
    return true;
}

void GuestStaticTlsManager32::releaseThread(
    std::uint32_t threadId) noexcept {
    const auto found = threads_.find(threadId);
    if (found == threads_.end()) {
        return;
    }
    auto& thread = found->second;
    if (memory_ != nullptr && thread.tebAddress != 0U) {
        static_cast<void>(memory_->write32(
            thread.tebAddress +
                kGuestTeb32ThreadLocalStoragePointerOffset, 0U));
    }
    for (const auto block : thread.blocks) {
        releaseGuestBlock(block);
    }
    releaseGuestBlock(thread.tlsArrayAddress);
    threads_.erase(found);
}

bool GuestStaticTlsManager32::registerModule(
    std::uint32_t imageBase,
    const pe::TlsDirectory32& directory,
    std::uint32_t& index,
    std::uint32_t& error) {
    index = 0xFFFFFFFFU;
    error = 0U;
    if (memory_ == nullptr || imageBase == 0U ||
        directory.addressOfIndexRva == 0U) {
        error = kGuestErrorInvalidParameter;
        return false;
    }
    for (const auto& module : modules_) {
        if (module.active && module.imageBase == imageBase) {
            index = module.index;
            return true;
        }
    }

    const auto totalSize64 =
        static_cast<std::uint64_t>(directory.rawDataSize) +
        directory.zeroFillSize;
    const auto indexAddress64 =
        static_cast<std::uint64_t>(imageBase) +
        directory.addressOfIndexRva;
    const auto rawAddress64 =
        static_cast<std::uint64_t>(imageBase) + directory.rawDataRva;
    if (totalSize64 > kGuestStaticTlsMaximumBlockBytes32 ||
        totalSize64 > std::numeric_limits<std::uint32_t>::max() ||
        indexAddress64 > std::numeric_limits<std::uint32_t>::max() ||
        (directory.rawDataSize != 0U &&
         (rawAddress64 > std::numeric_limits<std::uint32_t>::max() ||
          !memory_->canRead(
              static_cast<std::uint32_t>(rawAddress64),
              directory.rawDataSize))) ||
        !memory_->canWrite(static_cast<std::uint32_t>(indexAddress64), 4U)) {
        error = kGuestErrorInvalidParameter;
        return false;
    }

    std::size_t freeSlot = modules_.size();
    for (std::size_t slot = 0U; slot < modules_.size(); ++slot) {
        if (!modules_[slot].active) {
            freeSlot = slot;
            break;
        }
    }
    if (freeSlot == modules_.size()) {
        error = kGuestErrorNotEnoughMemory;
        return false;
    }

    Module pending{};
    pending.imageBase = imageBase;
    pending.indexAddress = static_cast<std::uint32_t>(indexAddress64);
    pending.index = static_cast<std::uint32_t>(freeSlot);
    pending.active = true;
    try {
        pending.initialData.assign(static_cast<std::size_t>(totalSize64), 0U);
    } catch (...) {
        error = kGuestErrorNotEnoughMemory;
        return false;
    }
    if (directory.rawDataSize != 0U) {
        const std::span<std::uint8_t> destination(
            pending.initialData.data(), directory.rawDataSize);
        if (!memory_->readBytes(
                static_cast<std::uint32_t>(rawAddress64), destination)) {
            error = kGuestErrorInvalidParameter;
            return false;
        }
    }

    std::vector<PendingThreadAllocation> allocations;
    try {
        allocations.reserve(threads_.size());
    } catch (...) {
        error = kGuestErrorNotEnoughMemory;
        return false;
    }

    const auto rollback = [this, freeSlot, &allocations]() noexcept {
        for (const auto& allocation : allocations) {
            const auto thread = threads_.find(allocation.threadId);
            if (allocation.tlsArrayAddress != 0U && memory_ != nullptr) {
                static_cast<void>(memory_->write32(
                    allocation.tlsArrayAddress +
                        static_cast<std::uint32_t>(freeSlot * 4U), 0U));
            }
            releaseGuestBlock(allocation.blockAddress);
            if (allocation.createdArray) {
                if (thread != threads_.end() && memory_ != nullptr) {
                    static_cast<void>(memory_->write32(
                        thread->second.tebAddress +
                            kGuestTeb32ThreadLocalStoragePointerOffset, 0U));
                }
                releaseGuestBlock(allocation.tlsArrayAddress);
            }
        }
    };

    for (const auto& [threadId, thread] : threads_) {
        std::uint32_t tlsArray = thread.tlsArrayAddress;
        const bool createdArray = tlsArray == 0U;
        if (createdArray &&
            !allocateGuestBlock(
                static_cast<std::uint32_t>(
                    kGuestStaticTlsMaximumModules32 * sizeof(std::uint32_t)),
                tlsArray)) {
            rollback();
            error = kGuestErrorNotEnoughMemory;
            return false;
        }
        std::uint32_t block = 0U;
        if (!allocateGuestBlock(
                static_cast<std::uint32_t>(pending.initialData.size()), block) ||
            !memory_->writeBytes(block, pending.initialData) ||
            !memory_->write32(
                tlsArray + static_cast<std::uint32_t>(freeSlot * 4U), block)) {
            releaseGuestBlock(block);
            if (createdArray) {
                releaseGuestBlock(tlsArray);
            }
            rollback();
            error = kGuestErrorNotEnoughMemory;
            return false;
        }
        allocations.push_back(PendingThreadAllocation{
            threadId, tlsArray, block, createdArray});
    }

    if (!memory_->write32(
            pending.indexAddress, static_cast<std::uint32_t>(freeSlot))) {
        rollback();
        error = kGuestErrorInvalidParameter;
        return false;
    }

    modules_[freeSlot] = std::move(pending);
    for (const auto& allocation : allocations) {
        auto thread = threads_.find(allocation.threadId);
        if (thread == threads_.end()) {
            continue;
        }
        thread->second.tlsArrayAddress = allocation.tlsArrayAddress;
        thread->second.blocks[freeSlot] = allocation.blockAddress;
        if (allocation.createdArray) {
            static_cast<void>(memory_->write32(
                thread->second.tebAddress +
                    kGuestTeb32ThreadLocalStoragePointerOffset,
                allocation.tlsArrayAddress));
        }
    }
    index = static_cast<std::uint32_t>(freeSlot);
    return true;
}

bool GuestStaticTlsManager32::unregisterModule(
    std::uint32_t imageBase,
    std::uint32_t& error) noexcept {
    error = 0U;
    auto module = std::find_if(
        modules_.begin(), modules_.end(),
        [imageBase](const Module& candidate) {
            return candidate.active && candidate.imageBase == imageBase;
        });
    if (module == modules_.end()) {
        return true;
    }
    if (memory_ != nullptr && module->indexAddress != 0U &&
        !memory_->write32(module->indexAddress, 0U)) {
        error = kGuestErrorInvalidParameter;
        return false;
    }

    const auto slot = module->index;
    for (auto& [threadId, thread] : threads_) {
        static_cast<void>(threadId);
        if (thread.tlsArrayAddress != 0U) {
            static_cast<void>(memory_->write32(
                thread.tlsArrayAddress + slot * 4U, 0U));
        }
        releaseGuestBlock(thread.blocks[slot]);
        thread.blocks[slot] = 0U;
    }
    *module = Module{};
    return true;
}

void GuestStaticTlsManager32::clear() noexcept {
    while (!threads_.empty()) {
        releaseThread(threads_.begin()->first);
    }
    for (auto& module : modules_) {
        if (module.active && memory_ != nullptr &&
            module.indexAddress != 0U) {
            static_cast<void>(memory_->write32(module.indexAddress, 0U));
        }
        module = Module{};
    }
}

std::uint32_t GuestStaticTlsManager32::threadTlsArrayAddress(
    std::uint32_t threadId) const noexcept {
    const auto thread = threads_.find(threadId);
    return thread == threads_.end() ? 0U : thread->second.tlsArrayAddress;
}

std::uint32_t GuestStaticTlsManager32::threadTlsBlockAddress(
    std::uint32_t threadId,
    std::uint32_t moduleImageBase) const noexcept {
    const auto thread = threads_.find(threadId);
    if (thread == threads_.end()) {
        return 0U;
    }
    const auto module = std::find_if(
        modules_.begin(), modules_.end(),
        [moduleImageBase](const Module& candidate) {
            return candidate.active && candidate.imageBase == moduleImageBase;
        });
    if (module == modules_.end()) {
        return 0U;
    }
    const auto slot = static_cast<std::size_t>(module - modules_.begin());
    return thread->second.blocks[slot];
}

std::uint32_t GuestStaticTlsManager32::moduleTlsIndex(
    std::uint32_t moduleImageBase) const noexcept {
    const auto module = std::find_if(
        modules_.begin(), modules_.end(),
        [moduleImageBase](const Module& candidate) {
            return candidate.active && candidate.imageBase == moduleImageBase;
        });
    return module == modules_.end() ? 0xFFFFFFFFU : module->index;
}

GuestProcessRuntime32::GuestProcessRuntime32(
    cpu::Memory32& memory,
    cpu::Stack32& primaryStack,
    VirtualFileSystem& fileSystem,
    std::span<const GuestCodeRegion32> executableRegions,
    const GuestProcessRuntimeOptions32& options)
    : options_(options),
      memory_(&memory),
      primaryStack_(&primaryStack),
      fileSystem_(&fileSystem),
      environment_(options.processId, options.primaryThreadId),
      memoryManager_(memory, options.memoryAllocationBase,
                     options.processEnvironment.processHeapAddress),
      staticTlsManager_(memory, memoryManager_),
      processManager_(options.processId),
      threadScheduler_(
          memory, dispatcher_, executableRegions, options.primaryThreadId,
          options.defaultThreadStackSize, options.firstThreadStackBase),
      moduleManager_(memory, fileSystem, registry_),
      processEnvironment_(memory, options.processEnvironment) {
    environmentStore_.applyDefaults();
    moduleManager_.setModuleListChangedCallback(
        [this]() { refreshProcessLoaderData(); });
    moduleManager_.setModuleStaticTlsCallbacks(
        [this](
            std::uint32_t imageBase,
            const pe::TlsDirectory32& tlsDirectory,
            std::uint32_t& index,
            std::uint32_t& error) {
            return staticTlsManager_.registerModule(
                imageBase, tlsDirectory, index, error);
        },
        [this](std::uint32_t imageBase) {
            std::uint32_t error = 0U;
            static_cast<void>(
                staticTlsManager_.unregisterModule(imageBase, error));
        });
    threadScheduler_.setCurrentThreadChangedCallback(
        [this](std::uint32_t threadId) {
            environment_.setThreadId(threadId);
            static_cast<void>(processEnvironment_.setThreadLastError(
                threadId, environment_.lastError()));
        });
    threadScheduler_.setThreadCreatedCallback(
        [this](
            std::uint32_t threadId,
            std::uint32_t stackBase,
            std::uint32_t stackTop,
            std::uint32_t& error) {
            if (!processEnvironment_.initialized()) {
                error = kGuestErrorInvalidParameter;
                return false;
            }
            if (!environment_.registerThreadContext(threadId)) {
                error = kGuestErrorNotEnoughMemory;
                return false;
            }

            const auto previousThreadId = environment_.threadId();
            bool environmentThreadSwitched = false;
            try {
                std::uint32_t tebAddress = 0U;
                if (!processEnvironment_.createThreadTeb(
                        threadId, stackBase, stackTop, tebAddress, error)) {
                    processEnvironment_.releaseThreadTeb(threadId);
                    environment_.releaseThreadContext(threadId);
                    return false;
                }
                if (!staticTlsManager_.registerThread(threadId, tebAddress, error)) {
                    processEnvironment_.releaseThreadTeb(threadId);
                    environment_.releaseThreadContext(threadId);
                    return false;
                }
                if (!threadScheduler_.setThreadFsBase(threadId, tebAddress)) {
                    staticTlsManager_.releaseThread(threadId);
                    processEnvironment_.releaseThreadTeb(threadId);
                    environment_.releaseThreadContext(threadId);
                    error = kGuestErrorInvalidParameter;
                    return false;
                }

                environment_.setThreadId(threadId);
                environmentThreadSwitched = true;
                const bool dllAttachSucceeded =
                    moduleManager_.notifyThreadAttached(threadId, error);
                const bool mainTlsAttachSucceeded =
                    dllAttachSucceeded && mainExecutableAddressSpace_ != nullptr &&
                            mainTlsCallbacksInitialized_
                        ? runMainTlsCallbacks(
                              *mainExecutableAddressSpace_,
                              kDllThreadAttach, threadId, error)
                        : dllAttachSucceeded;
                if (dllAttachSucceeded && !mainTlsAttachSucceeded) {
                    // The DLL notifications were delivered first. Undo them
                    // if the main EXE's TLS callbacks could not complete.
                    moduleManager_.notifyThreadDetached(threadId);
                }
                environment_.setThreadId(previousThreadId);
                environmentThreadSwitched = false;
                if (!dllAttachSucceeded || !mainTlsAttachSucceeded) {
                    staticTlsManager_.releaseThread(threadId);
                    processEnvironment_.releaseThreadTeb(threadId);
                    environment_.releaseThreadContext(threadId);
                    if (error == 0U) {
                        error = kErrorDllInitFailed;
                    }
                    return false;
                }
                return true;
            } catch (...) {
                if (environmentThreadSwitched) {
                    environment_.setThreadId(previousThreadId);
                }
                staticTlsManager_.releaseThread(threadId);
                processEnvironment_.releaseThreadTeb(threadId);
                environment_.releaseThreadContext(threadId);
                error = kGuestErrorNotEnoughMemory;
                return false;
            }
        });
    threadScheduler_.setThreadTerminatedCallback(
        [this](std::uint32_t threadId) {
            const auto previousThreadId = environment_.threadId();
            environment_.setThreadId(threadId);
            // Process termination uses DLL_PROCESS_DETACH rather than
            // per-thread DLL_THREAD_DETACH notifications.
            if (!dispatcher_.processTerminationRequested()) {
                if (mainExecutableAddressSpace_ != nullptr &&
                    mainTlsCallbacksInitialized_) {
                    std::uint32_t ignoredError = 0U;
                    static_cast<void>(runMainTlsCallbacks(
                        *mainExecutableAddressSpace_, kDllThreadDetach,
                        threadId, ignoredError));
                }
                // Main EXE callbacks were attached after DLL callbacks, so
                // detach the EXE first and DLLs second.
                moduleManager_.notifyThreadDetached(threadId);
            }
            environment_.setThreadId(previousThreadId);
            staticTlsManager_.releaseThread(threadId);
            processEnvironment_.releaseThreadTeb(threadId);
            environment_.releaseThreadContext(threadId);
        });
    environment_.setLastErrorChangedCallback(
        [this](std::uint32_t threadId, std::uint32_t value) {
            static_cast<void>(
                processEnvironment_.setThreadLastError(threadId, value));
        });
    threadScheduler_.setThreadFaultHandler(
        [this](
            std::uint32_t threadId,
            cpu::ExecutionResult& execution,
            cpu::Stack32& stack,
            std::uint64_t instructionBudget) {
            return dispatchChildThreadAccessViolation(
                threadId, execution, stack, instructionBudget);
        });
}

GuestProcessRuntime32::~GuestProcessRuntime32() {
    moduleManager_.setModuleListChangedCallback({});
    moduleManager_.setModuleStaticTlsCallbacks({}, {});
    threadScheduler_.setCurrentThreadChangedCallback({});
    threadScheduler_.setThreadCreatedCallback({});
    threadScheduler_.setThreadTerminatedCallback({});
    threadScheduler_.setThreadFaultHandler({});
    threadScheduler_.setTlsValueChangedCallback({});
    environment_.setLastErrorChangedCallback({});
    staticTlsManager_.clear();
}

bool GuestProcessRuntime32::fail(std::string message) {
    initializationError_ = std::move(message);
    initialized_ = false;
    return false;
}

bool GuestProcessRuntime32::initialize() {
    if (initializationAttempted_) {
        return initialized_;
    }
    initializationAttempted_ = true;

    if (memory_ == nullptr || primaryStack_ == nullptr ||
        fileSystem_ == nullptr || !primaryStack_->valid() ||
        !primaryStack_->usesMemory(*memory_)) {
        return fail("Process runtime requires a valid primary guest stack");
    }
    if (!threadScheduler_.valid()) {
        return fail(
            "Process runtime could not initialize the guest thread scheduler: " +
            threadScheduler_.initializationError());
    }

    if (!memoryManager_.processHeapReady()) {
        return fail("Process runtime could not map its guest process-heap anchor");
    }
    if (!environment_.registerThreadContext(
            threadScheduler_.primaryThreadId())) {
        return fail("Process runtime could not initialize the primary thread error context");
    }
    environment_.setThreadId(threadScheduler_.primaryThreadId());

    const auto thunkBase = static_cast<std::uint64_t>(
        options_.firstApiThunkBase);
    const auto thunkEnd = thunkBase +
        static_cast<std::uint64_t>(kProcessRuntimeApiSetCount32) *
            kProcessRuntimeApiThunkSpacing32;
    const auto addressSpaceEnd =
        static_cast<std::uint64_t>(
            std::numeric_limits<std::uint32_t>::max()) + 1ULL;
    if ((options_.firstApiThunkBase %
            kProcessRuntimeApiThunkSpacing32) != 0U ||
        thunkEnd > addressSpaceEnd) {
        return fail("Process runtime API thunk address range is invalid");
    }

    const auto baseForSet = [this](std::size_t index) {
        return options_.firstApiThunkBase +
            static_cast<std::uint32_t>(index) *
                kProcessRuntimeApiThunkSpacing32;
    };
    const auto acceptInstall = [this](
        const char* family, const Win32ApiInstallResult& result) {
        if (!result.success) {
            return fail(
                std::string(family) + " API installation failed: " +
                result.error);
        }
        registeredApiCount_ += result.apiCount;
        return true;
    };

    auto result = registerCoreWin32Apis(
        registry_, dispatcher_, *memory_, environment_, baseForSet(0U));
    if (!acceptInstall("Core Win32", result)) {
        return false;
    }

    result = registerMemoryWin32Apis(
        registry_, dispatcher_, *memory_, environment_, memoryManager_,
        baseForSet(1U));
    if (!acceptInstall("Memory", result)) {
        return false;
    }

    result = registerSyncObjectWin32Apis(
        registry_, dispatcher_, *memory_, environment_, syncObjects_,
        baseForSet(2U), &threadScheduler_);
    if (!acceptInstall("Synchronization", result)) {
        return false;
    }

    result = registerProcessWin32Apis(
        registry_, dispatcher_, *memory_, environment_, processManager_,
        baseForSet(3U));
    if (!acceptInstall("Process", result)) {
        return false;
    }

    result = registerFileWin32Apis(
        registry_, dispatcher_, *memory_, environment_, *fileSystem_,
        baseForSet(4U), &threadScheduler_, &syncObjects_, &processManager_);
    if (!acceptInstall("File", result)) {
        return false;
    }

    result = registerModuleWin32Apis(
        registry_, dispatcher_, *memory_, environment_, moduleManager_,
        baseForSet(5U));
    if (!acceptInstall("Module", result)) {
        return false;
    }

    result = registerThreadWin32Apis(
        registry_, dispatcher_, *memory_, environment_, threadScheduler_,
        baseForSet(6U), &syncObjects_);
    if (!acceptInstall("Thread", result)) {
        return false;
    }

    result = registerRtlUnwindWin32Api(
        registry_, dispatcher_, *memory_,
        [this](
            cpu::CpuState32& state,
            cpu::Memory32& guestMemory,
            const cpu::Stack32& guestStack) {
            return dispatchGuestRtlUnwind(state, guestMemory, guestStack);
        },
        baseForSet(7U));
    if (!acceptInstall("RtlUnwind", result)) {
        return false;
    }

    result = registerSystemWin32Apis(
        registry_, dispatcher_, *memory_, environment_, baseForSet(8U));
    if (!acceptInstall("System", result)) {
        return false;
    }

    result = registerStringWin32Apis(
        registry_, dispatcher_, *memory_, environment_, baseForSet(9U));
    if (!acceptInstall("String", result)) return false;

    result = registerConsoleWin32Apis(
        registry_, dispatcher_, *memory_, environment_, console_, baseForSet(10U));
    if (!acceptInstall("Console", result)) return false;

    result = registerEnvironmentWin32Apis(
        registry_, dispatcher_, *memory_, environment_, environmentStore_,
        baseForSet(11U));
    if (!acceptInstall("Environment", result)) return false;

    // Thread API registration installs synchronization cleanup callbacks.
    // Reapply the process-runtime callbacks afterward so the scheduler keeps
    // both mutex abandonment and per-thread TEB/LastError lifecycle handling.
    threadScheduler_.setCurrentThreadChangedCallback(
        [this](std::uint32_t threadId) {
            environment_.setThreadId(threadId);
            static_cast<void>(processEnvironment_.setThreadLastError(
                threadId, environment_.lastError()));
        });
    threadScheduler_.setThreadTerminatedCallback(
        [this](std::uint32_t threadId) {
            syncObjects_.abandonMutexesOwnedBy(threadId);
            const auto previousThreadId = environment_.threadId();
            environment_.setThreadId(threadId);
            // Process termination uses DLL_PROCESS_DETACH rather than
            // per-thread DLL_THREAD_DETACH notifications.
            if (!dispatcher_.processTerminationRequested()) {
                if (mainExecutableAddressSpace_ != nullptr &&
                    mainTlsCallbacksInitialized_) {
                    std::uint32_t ignoredError = 0U;
                    static_cast<void>(runMainTlsCallbacks(
                        *mainExecutableAddressSpace_, kDllThreadDetach,
                        threadId, ignoredError));
                }
                // Main EXE callbacks were attached after DLL callbacks, so
                // detach the EXE first and DLLs second.
                moduleManager_.notifyThreadDetached(threadId);
            }
            environment_.setThreadId(previousThreadId);
            staticTlsManager_.releaseThread(threadId);
            processEnvironment_.releaseThreadTeb(threadId);
            environment_.releaseThreadContext(threadId);
        });
    threadScheduler_.setTlsValueChangedCallback(
        [this](
            std::uint32_t threadId,
            std::uint32_t index,
            std::uint32_t value) {
            if (memory_ == nullptr ||
                index >= kGuestTlsMaximumSlots) {
                return;
            }
            const auto tebAddress =
                processEnvironment_.threadTebAddress(threadId);
            if (tebAddress == 0U) {
                return;
            }
            const auto slotAddress =
                tebAddress + kGuestTeb32TlsSlotsOffset + index * 4U;
            static_cast<void>(memory_->write32(slotAddress, value));
        });

    if (!moduleManager_.configureDllEntryExecution(
            *primaryStack_, dispatcher_,
            options_.dllEntryInstructionLimit,
            [this]() {
                return processEnvironment_.threadTebAddress(
                    environment_.threadId());
            },
            [this]() -> cpu::Stack32* {
                const auto threadId = environment_.threadId();
                return threadId == threadScheduler_.primaryThreadId()
                    ? primaryStack_
                    : threadScheduler_.threadStack(threadId);
            })) {
        return fail("Could not configure bounded DLL entry-point execution");
    }

    initialized_ = true;
    return true;
}

ImportBindResult GuestProcessRuntime32::loadMainExecutableDependencies(
    GuestProcessAddressSpace32& addressSpace,
    std::string_view executablePath,
    std::string_view commandLine,
    std::string_view currentDirectory) {
    ImportBindResult result{};
    if (!initialized_) {
        result.error =
            "Process runtime must be initialized before binding executable imports";
        return result;
    }
    if (memory_ == nullptr || primaryStack_ == nullptr ||
        fileSystem_ == nullptr ||
        &addressSpace.memory() != memory_ ||
        addressSpace.primaryStack() != primaryStack_ ||
        (mainExecutableAddressSpace_ != nullptr &&
         mainExecutableAddressSpace_ != &addressSpace)) {
        result.error =
            "Main executable address space does not belong to this process runtime";
        return result;
    }
    if (!addressSpace.ready()) {
        result.error = "Main executable address space is not loaded";
        return result;
    }
    std::uint32_t environmentError = 0U;
    if (!initializeProcessEnvironment(
            addressSpace, executablePath, commandLine,
            currentDirectory, environmentError)) {
        result.error = "Could not initialize the guest process environment (Win32 error " +
            std::to_string(environmentError) + ")";
        return result;
    }
    if (addressSpace.mainTlsDirectory().present) {
        std::uint32_t staticTlsIndex = 0xFFFFFFFFU;
        if (!staticTlsManager_.registerModule(
                addressSpace.mainImage().imageBase,
                addressSpace.mainTlsDirectory().tls,
                staticTlsIndex, environmentError)) {
            result.error =
                "Could not initialize main EXE static TLS (Win32 error " +
                std::to_string(environmentError) + ")";
            return result;
        }
    }
    result = addressSpace.loadDependenciesAndBindImports(
        *fileSystem_, moduleManager_, executablePath, registry_);
    if (!result.valid) {
        return result;
    }
    if (processEnvironment_.loaderDataInitialized()) {
        mainExecutableAddressSpace_ = &addressSpace;
        return result;
    }

    try {
        std::string mainFullName(executablePath);
        if (mainFullName.empty()) {
            mainFullName = "main.exe";
        }
        const auto separator = mainFullName.find_last_of("/\\");
        const auto mainBaseName = separator == std::string::npos
            ? mainFullName
            : mainFullName.substr(separator + 1U);
        if (mainBaseName.empty()) {
            result.valid = false;
            result.error = "The main executable path has no file name";
            return result;
        }

        GuestLoaderModule32 mainModule{
            mainBaseName,
            mainFullName,
            addressSpace.mainImage().imageBase,
            addressSpace.mainImage().hasEntryPoint
                ? addressSpace.mainImage().entryPoint : 0U,
            addressSpace.mainImageSize(),
            true
        };
        std::vector<GuestLoaderModule32> loaderModules;
        const auto loadedModules = moduleManager_.snapshotLoadedModules();
        loaderModules.reserve(loadedModules.size() + 1U);
        loaderModules.push_back(mainModule);
        for (const auto& module : loadedModules) {
            loaderModules.push_back(GuestLoaderModule32{
                module.baseName,
                module.fullName,
                module.imageBase,
                module.entryPoint,
                module.imageSize,
                false
            });
        }

        if (!processEnvironment_.initializeLoaderData(
                loaderModules, environmentError)) {
            result.valid = false;
            result.error =
                "Could not initialize the guest PEB loader lists (Win32 error " +
                std::to_string(environmentError) + ")";
            return result;
        }
        mainExecutableLoaderModule_ = std::move(mainModule);
        mainExecutableLoaderModuleSet_ = true;
        mainExecutableAddressSpace_ = &addressSpace;
        loaderDataRefreshError_ = 0U;
    } catch (...) {
        result.valid = false;
        result.error = "Could not prepare the guest PEB loader-module snapshot";
        return result;
    }
    return result;
}

void GuestProcessRuntime32::refreshProcessLoaderData() noexcept {
    if (!mainExecutableLoaderModuleSet_ ||
        !processEnvironment_.loaderDataInitialized()) {
        return;
    }

    try {
        std::vector<GuestLoaderModule32> loaderModules;
        const auto loadedModules = moduleManager_.snapshotLoadedModules();
        loaderModules.reserve(loadedModules.size() + 1U);
        loaderModules.push_back(mainExecutableLoaderModule_);
        for (const auto& module : loadedModules) {
            loaderModules.push_back(GuestLoaderModule32{
                module.baseName,
                module.fullName,
                module.imageBase,
                module.entryPoint,
                module.imageSize,
                false
            });
        }

        std::uint32_t error = 0U;
        if (!processEnvironment_.refreshLoaderData(loaderModules, error)) {
            loaderDataRefreshError_ = error;
            return;
        }
        loaderDataRefreshError_ = 0U;
    } catch (...) {
        loaderDataRefreshError_ = kWin32ErrorNotEnoughMemory;
    }
}

bool GuestProcessRuntime32::initializeProcessEnvironment(
    GuestProcessAddressSpace32& addressSpace,
    std::string_view executablePath,
    std::string_view commandLine,
    std::string_view currentDirectory,
    std::uint32_t& error) {
    error = 0U;
    if (!initialized_ || memory_ == nullptr || primaryStack_ == nullptr ||
        &addressSpace.memory() != memory_ ||
        addressSpace.primaryStack() != primaryStack_ ||
        !addressSpace.ready()) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    if (!processEnvironment_.initialize(
            addressSpace.mainImage().imageBase,
            environment_.processId(),
            threadScheduler_.primaryThreadId(),
            *primaryStack_, executablePath, commandLine,
            currentDirectory, error,
            memoryManager_.processHeapHandle())) {
        return false;
    }

    if (!commandLine.empty()) {
        environmentStore_.commandLine.assign(commandLine);
    } else {
        environmentStore_.commandLine.assign(executablePath);
    }
    if (!currentDirectory.empty()) {
        environmentStore_.currentDirectory.assign(currentDirectory);
    }
    static_cast<void>(processEnvironment_.setThreadLastError(
        threadScheduler_.primaryThreadId(), environment_.lastError()));
    const auto primaryTeb =
        processEnvironment_.threadTebAddress(threadScheduler_.primaryThreadId());
    if (primaryTeb == 0U ||
        !threadScheduler_.setThreadFsBase(
            threadScheduler_.primaryThreadId(), primaryTeb) ||
        !staticTlsManager_.registerThread(
            threadScheduler_.primaryThreadId(), primaryTeb, error)) {
        if (error == 0U) {
            error = kWin32ErrorInvalidParameter;
        }
        return false;
    }
    return true;
}

bool GuestProcessRuntime32::prepareCpuStateForCurrentThread(
    cpu::CpuState32& state) const noexcept {
    if (!processEnvironment_.initialized()) {
        return false;
    }
    const auto tebAddress =
        processEnvironment_.threadTebAddress(environment_.threadId());
    if (tebAddress == 0U) {
        return false;
    }
    state.fsBase = tebAddress;
    return true;
}

bool GuestProcessRuntime32::runMainTlsCallbacks(
    GuestProcessAddressSpace32& addressSpace,
    std::uint32_t reason,
    std::uint32_t threadId,
    std::uint32_t& error) {
    error = 0U;
    const bool processNotification =
        reason == kDllProcessAttach || reason == kDllProcessDetach;
    const bool threadAttach = reason == kDllThreadAttach;
    const bool threadDetach = reason == kDllThreadDetach;
    if (!processNotification && !threadAttach && !threadDetach) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    const auto primaryThreadId = threadScheduler_.primaryThreadId();
    if (threadId == 0U ||
        (processNotification && threadId != primaryThreadId)) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    // Windows does not send THREAD_ATTACH/THREAD_DETACH to the process's
    // initial thread. Its TLS callbacks receive PROCESS_ATTACH/PROCESS_DETACH.
    if ((threadAttach || threadDetach) && threadId == primaryThreadId) {
        return true;
    }
    if (threadAttach && !mainTlsCallbacksInitialized_) {
        // The main image has not completed PROCESS_ATTACH yet.
        return true;
    }

    const auto& tlsDirectory = addressSpace.mainTlsDirectory();
    if (!tlsDirectory.valid) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }
    if (!tlsDirectory.present || tlsDirectory.tls.callbackRvas.empty()) {
        if (reason == kDllProcessAttach) {
            mainTlsCallbacksInitialized_ = true;
        } else if (reason == kDllProcessDetach) {
            mainTlsCallbacksInitialized_ = false;
            mainTlsAttachedCallbackCount_ = 0U;
            mainTlsDetachedCallbackCount_ = 0U;
        }
        return true;
    }

    const auto& callbacks = tlsDirectory.tls.callbackRvas;
    if (processNotification &&
        mainTlsAttachedCallbackCount_ > callbacks.size()) {
        error = kWin32ErrorDllInitFailed;
        return false;
    }
    if (reason == kDllProcessAttach &&
        (mainTlsCallbacksInitialized_ ||
         mainTlsAttachedCallbackCount_ != 0U)) {
        error = kWin32ErrorBusy;
        return false;
    }
    if (reason == kDllProcessDetach &&
        mainTlsAttachedCallbackCount_ == 0U) {
        mainTlsDetachedCallbackCount_ = 0U;
        mainTlsCallbacksInitialized_ = false;
        return true;
    }
    if (threadAttach && mainTlsAttachedThreads_.contains(threadId)) {
        error = kWin32ErrorBusy;
        return false;
    }
    if (threadDetach && !mainTlsAttachedThreads_.contains(threadId)) {
        return true;
    }

    auto* callbackStack = threadId == primaryThreadId
        ? primaryStack_
        : threadScheduler_.threadStack(threadId);
    const auto tebAddress =
        processEnvironment_.threadTebAddress(threadId);
    if (memory_ == nullptr || callbackStack == nullptr ||
        !callbackStack->valid() ||
        !callbackStack->usesMemory(*memory_) ||
        tebAddress == 0U || !processEnvironment_.initialized() ||
        dispatcher_.processTerminationRequested()) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    std::vector<GuestCodeRegion32> executableRegions;
    try {
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & kSectionMemExecute) != 0U &&
                section.mappedSize != 0U) {
                executableRegions.push_back(
                    GuestCodeRegion32{section.base, section.mappedSize});
            }
        }
        const auto dllRegions = moduleManager_.snapshotExecutableCodeRegions();
        executableRegions.insert(
            executableRegions.end(), dllRegions.begin(), dllRegions.end());
        std::sort(
            executableRegions.begin(), executableRegions.end(),
            [](const GuestCodeRegion32& left,
               const GuestCodeRegion32& right) {
                return left.base < right.base;
            });
    } catch (...) {
        error = kWin32ErrorNotEnoughMemory;
        return false;
    }

    const auto containsAddress = [&executableRegions](std::uint32_t address) {
        return std::any_of(
            executableRegions.begin(), executableRegions.end(),
            [address](const GuestCodeRegion32& region) {
                const auto end =
                    static_cast<std::uint64_t>(region.base) + region.size;
                return address >= region.base &&
                    static_cast<std::uint64_t>(address) < end;
            });
    };
    if (containsAddress(kGuestMainExecutableReturnAddress32)) {
        error = kWin32ErrorDllInitFailed;
        return false;
    }
    for (const auto callbackRva : callbacks) {
        const auto callbackAddress =
            static_cast<std::uint64_t>(addressSpace.mainImage().imageBase) +
            callbackRva;
        if (callbackAddress > std::numeric_limits<std::uint32_t>::max() ||
            !containsAddress(static_cast<std::uint32_t>(callbackAddress))) {
            error = kWin32ErrorDllInitFailed;
            return false;
        }
    }

    const auto invokeCallback = [
        this, &addressSpace, &executableRegions, callbackStack, tebAddress](
        std::uint32_t callbackRva,
        std::uint32_t callbackReason) {
        const auto callbackAddress64 =
            static_cast<std::uint64_t>(addressSpace.mainImage().imageBase) +
            callbackRva;
        if (callbackAddress64 > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        const auto callbackAddress =
            static_cast<std::uint32_t>(callbackAddress64);
        const auto savedStackPointer = callbackStack->stackPointer();
        const auto imageBase = addressSpace.mainImage().imageBase;
        if (!callbackStack->push32(0U) ||
            !callbackStack->push32(callbackReason) ||
            !callbackStack->push32(imageBase) ||
            !callbackStack->push32(kGuestMainExecutableReturnAddress32)) {
            static_cast<void>(
                callbackStack->setStackPointer(savedStackPointer));
            return false;
        }

        cpu::CpuState32 callbackState{};
        callbackState.eip = callbackAddress;
        callbackState.registers[
            static_cast<std::size_t>(cpu::Register32::esp)] =
            callbackStack->stackPointer();
        callbackState.fsBase = tebAddress;

        cpu::ExecutionResult execution{};
        try {
            execution = run32WithApiDispatch(
                *memory_, *callbackStack, executableRegions, callbackState,
                dispatcher_, kGuestMainExecutableReturnAddress32,
                options_.dllEntryInstructionLimit);
        } catch (...) {
            static_cast<void>(
                callbackStack->setStackPointer(savedStackPointer));
            return false;
        }

        const auto finalStackPointer = callbackStack->stackPointer();
        const bool stackRestored =
            callbackStack->setStackPointer(savedStackPointer);
        return execution.completed() &&
            execution.state.eip == kGuestMainExecutableReturnAddress32 &&
            finalStackPointer == savedStackPointer && stackRestored &&
            !dispatcher_.processTerminationRequested();
    };

    if (reason == kDllProcessAttach) {
        for (std::size_t index = mainTlsAttachedCallbackCount_;
             index < callbacks.size(); ++index) {
            if (!invokeCallback(callbacks[index], kDllProcessAttach)) {
                error = kWin32ErrorDllInitFailed;
                // TLS callbacks are invoked in callback-array order for every
                // reason, including rollback after a failed PROCESS_ATTACH.
                mainTlsDetachedCallbackCount_ = 0U;
                while (mainTlsDetachedCallbackCount_ <
                       mainTlsAttachedCallbackCount_) {
                    const auto rollbackIndex = mainTlsDetachedCallbackCount_;
                    if (!invokeCallback(
                            callbacks[rollbackIndex], kDllProcessDetach)) {
                        break;
                    }
                    ++mainTlsDetachedCallbackCount_;
                }
                if (mainTlsDetachedCallbackCount_ ==
                    mainTlsAttachedCallbackCount_) {
                    mainTlsAttachedCallbackCount_ = 0U;
                    mainTlsDetachedCallbackCount_ = 0U;
                }
                mainTlsCallbacksInitialized_ = false;
                return false;
            }
            ++mainTlsAttachedCallbackCount_;
        }
        mainTlsDetachedCallbackCount_ = 0U;
        mainTlsCallbacksInitialized_ = true;
        return true;
    }

    if (reason == kDllProcessDetach) {
        // The PE callback array specifies invocation order for detach too.
        while (mainTlsDetachedCallbackCount_ <
               mainTlsAttachedCallbackCount_) {
            const auto callbackIndex = mainTlsDetachedCallbackCount_;
            if (!invokeCallback(
                    callbacks[callbackIndex], kDllProcessDetach)) {
                error = kWin32ErrorDllInitFailed;
                return false;
            }
            ++mainTlsDetachedCallbackCount_;
        }
        mainTlsAttachedCallbackCount_ = 0U;
        mainTlsDetachedCallbackCount_ = 0U;
        mainTlsCallbacksInitialized_ = false;
        return true;
    }

    if (threadAttach) {
        std::size_t completedCallbacks = 0U;
        for (; completedCallbacks < callbacks.size(); ++completedCallbacks) {
            if (!invokeCallback(
                    callbacks[completedCallbacks], kDllThreadAttach)) {
                error = kWin32ErrorDllInitFailed;
                break;
            }
        }
        if (completedCallbacks != callbacks.size()) {
            // Undo the callbacks that completed before the failed callback.
            for (std::size_t index = 0U;
                 index < completedCallbacks; ++index) {
                static_cast<void>(
                    invokeCallback(callbacks[index], kDllThreadDetach));
            }
            return false;
        }
        try {
            mainTlsAttachedThreads_.insert(threadId);
        } catch (...) {
            for (const auto callbackRva : callbacks) {
                static_cast<void>(
                    invokeCallback(callbackRva, kDllThreadDetach));
            }
            error = kWin32ErrorNotEnoughMemory;
            return false;
        }
        return true;
    }

    bool detached = true;
    for (const auto callbackRva : callbacks) {
        if (!invokeCallback(callbackRva, kDllThreadDetach)) {
            detached = false;
        }
    }
    mainTlsAttachedThreads_.erase(threadId);
    if (!detached) {
        error = kWin32ErrorDllInitFailed;
        return false;
    }
    return true;
}

bool GuestProcessRuntime32::dispatchGuestRtlUnwind(
    cpu::CpuState32& state,
    cpu::Memory32& memory,
    const cpu::Stack32& callStack) {
    if (!initialized_ || memory_ != &memory ||
        !callStack.valid() || !callStack.usesMemory(memory)) {
        return false;
    }

    const auto threadId = threadScheduler_.currentThreadId();
    if (threadId == 0U || environment_.threadId() != threadId) {
        return false;
    }
    auto* activeStack = threadId == threadScheduler_.primaryThreadId()
        ? primaryStack_
        : threadScheduler_.threadStack(threadId);
    const auto tebAddress = processEnvironment_.threadTebAddress(threadId);
    if (activeStack == nullptr || tebAddress == 0U ||
        activeStack->stackPointer() != callStack.stackPointer() ||
        activeStack->base() != callStack.base() ||
        activeStack->top() != callStack.top()) {
        return false;
    }

    const auto readArgument = [&memory, &callStack](
        std::size_t index, std::uint32_t& value) {
        const auto address = static_cast<std::uint64_t>(
            callStack.stackPointer()) + 4ULL +
            static_cast<std::uint64_t>(index) * 4ULL;
        return address <= std::numeric_limits<std::uint32_t>::max() &&
            memory.read32(static_cast<std::uint32_t>(address), value);
    };

    std::uint32_t targetFrame = 0U;
    std::uint32_t targetIp = 0U;
    std::uint32_t exceptionRecordAddress = 0U;
    std::uint32_t returnValue = 0U;
    if (!readArgument(0U, targetFrame) ||
        !readArgument(1U, targetIp) ||
        !readArgument(2U, exceptionRecordAddress) ||
        !readArgument(3U, returnValue) ||
        targetFrame == kGuestSehNoExceptionList32) {
        return false;
    }
    const bool exitUnwind = targetFrame == 0U;
    const auto plannedTargetFrame = exitUnwind
        ? kGuestSehNoExceptionList32
        : targetFrame;

    const auto codeRegions = threadScheduler_.executableRegions();
    if (!exitUnwind) {
        const bool validTargetIp = std::any_of(
            codeRegions.begin(), codeRegions.end(),
            [targetIp](const GuestCodeRegion32& region) {
                const auto regionEnd =
                    static_cast<std::uint64_t>(region.base) + region.size;
                return region.size != 0U && targetIp >= region.base &&
                    static_cast<std::uint64_t>(targetIp) < regionEnd;
            });
        if (targetIp == 0U || !validTargetIp ||
            !memory.canExecute(targetIp, 1U)) {
            return false;
        }
    }

    std::uint32_t returnAddress = 0U;
    if (!memory.read32(callStack.stackPointer(), returnAddress) ||
        !memory.canExecute(returnAddress, 1U)) {
        return false;
    }
    const auto resumedStack64 = exitUnwind
        ? static_cast<std::uint64_t>(activeStack->top())
        : static_cast<std::uint64_t>(callStack.stackPointer()) + 20ULL;
    if (resumedStack64 > activeStack->top() ||
        resumedStack64 > std::numeric_limits<std::uint32_t>::max() ||
        resumedStack64 < activeStack->base()) {
        return false;
    }
    const auto resumedStack = static_cast<std::uint32_t>(resumedStack64);

    constexpr std::uint32_t kStatusExitUnwind32 = 0xC0000026U;
    constexpr std::uint32_t kStatusUnwind32 = 0xC0000027U;
    const auto heapHandle = memoryManager_.processHeapHandle();
    std::uint32_t generatedRecordAddress = 0U;
    std::uint32_t contextAddress = 0U;
    const auto releaseAllocations = [this, heapHandle,
                                     &generatedRecordAddress,
                                     &contextAddress]() {
        if (contextAddress != 0U) {
            static_cast<void>(memoryManager_.heapFree(
                heapHandle, 0U, contextAddress));
        }
        if (generatedRecordAddress != 0U) {
            static_cast<void>(memoryManager_.heapFree(
                heapHandle, 0U, generatedRecordAddress));
        }
    };

    if (exceptionRecordAddress == 0U) {
        if (!memoryManager_.heapAlloc(
                heapHandle, kHeapZeroMemory, kGuestExceptionRecord32Size,
                generatedRecordAddress)) {
            return false;
        }
        exceptionRecordAddress = generatedRecordAddress;
        const auto unwindStatus =
            exitUnwind ? kStatusExitUnwind32 : kStatusUnwind32;
        if (!memory.write32(exceptionRecordAddress, unwindStatus) ||
            !memory.write32(exceptionRecordAddress + 12U, returnAddress)) {
            releaseAllocations();
            return false;
        }
    } else if (!memory.canRead(
                   exceptionRecordAddress, kGuestExceptionRecord32Size) ||
               !memory.canWrite(
                   exceptionRecordAddress, kGuestExceptionRecord32Size)) {
        return false;
    }

    std::uint32_t exceptionCode = 0U;
    std::uint32_t exceptionAddress = 0U;
    if (!memory.read32(exceptionRecordAddress, exceptionCode) ||
        !memory.read32(exceptionRecordAddress + 12U, exceptionAddress) ||
        !memoryManager_.heapAlloc(
            heapHandle, kHeapZeroMemory, kGuestContext32Size,
            contextAddress)) {
        releaseAllocations();
        return false;
    }

    auto capturedState = state;
    capturedState.eip = returnAddress;
    capturedState.registers[
        static_cast<std::size_t>(cpu::Register32::esp)] = resumedStack;
    capturedState.fsBase = tebAddress;

    constexpr std::array<
        std::pair<std::size_t, std::uint32_t>, 8U> kContextRegisterOffsets{{
        {static_cast<std::size_t>(cpu::Register32::edi), 156U},
        {static_cast<std::size_t>(cpu::Register32::esi), 160U},
        {static_cast<std::size_t>(cpu::Register32::ebx), 164U},
        {static_cast<std::size_t>(cpu::Register32::edx), 168U},
        {static_cast<std::size_t>(cpu::Register32::ecx), 172U},
        {static_cast<std::size_t>(cpu::Register32::eax), 176U},
        {static_cast<std::size_t>(cpu::Register32::ebp), 180U},
        {static_cast<std::size_t>(cpu::Register32::esp), 196U}
    }};
    bool contextWritten = memory.write32(
        contextAddress, kGuestContextI386Integer32);
    for (const auto& [registerIndex, offset] : kContextRegisterOffsets) {
        contextWritten = contextWritten && memory.write32(
            contextAddress + offset,
            capturedState.registers[registerIndex]);
    }
    contextWritten = contextWritten &&
        memory.write32(contextAddress + 184U, capturedState.eip) &&
        memory.write32(contextAddress + 192U, capturedState.eflags);
    if (!contextWritten) {
        releaseAllocations();
        return false;
    }

    const GuestExceptionPacket32 packet{
        exceptionRecordAddress, contextAddress, exceptionCode,
        exceptionAddress, 0U, 0U};
    const auto unwind = unwindGuestThreadSeh(
        threadId, plannedTargetFrame, packet, capturedState, 100000U);
    releaseAllocations();
    if (!unwind.succeeded()) {
        return false;
    }

    // RtlUnwind never returns through its API thunk. A normal unwind resumes
    // at TargetIp with the captured call-site state; an exit unwind ignores
    // TargetIp and completes the current guest thread instead.
    state = capturedState;
    state.eip = exitUnwind ? kGuestApiThreadExitAddress : targetIp;
    state.registers[
        static_cast<std::size_t>(cpu::Register32::esp)] =
        exitUnwind ? activeStack->top() : resumedStack;
    state.registers[
        static_cast<std::size_t>(cpu::Register32::eax)] = returnValue;
    return true;
}

GuestSehUnwindExecutionResult32 GuestProcessRuntime32::unwindGuestThreadSeh(
    std::uint32_t threadId,
    std::uint32_t targetFrame,
    const GuestExceptionPacket32& packet,
    cpu::CpuState32 initialState,
    std::uint64_t instructionBudget) {
    GuestSehUnwindExecutionResult32 result{};
    result.state = initialState;

    const auto reject = [&result](std::string message) {
        result.status = GuestSehUnwindExecutionStatus32::invalidPlan;
        result.error = std::move(message);
        return result;
    };

    if (!initialized_ || memory_ == nullptr || threadId == 0U ||
        instructionBudget == 0U || sehUnwindActive_) {
        return reject(
            "SEH unwind requires an initialized runtime, a valid thread, a nonzero budget, and no active unwind");
    }
    sehUnwindActive_ = true;
    struct SehUnwindActivityGuard32 {
        bool& active;
        ~SehUnwindActivityGuard32() { active = false; }
    } activityGuard{sehUnwindActive_};

    auto* threadStack = threadId == threadScheduler_.primaryThreadId()
        ? primaryStack_
        : threadScheduler_.threadStack(threadId);
    const auto tebAddress = processEnvironment_.threadTebAddress(threadId);
    if (threadStack == nullptr || tebAddress == 0U ||
        !threadStack->valid() || !threadStack->usesMemory(*memory_)) {
        return reject(
            "The requested guest thread has no matching TEB or valid guest stack");
    }

    const auto codeRegions = threadScheduler_.executableRegions();
    if (codeRegions.empty()) {
        return reject(
            "SEH unwind has no registered executable guest code regions");
    }

    // Frame handlers must observe the TEB belonging to the selected thread,
    // even when the host invokes this primitive while another thread is active.
    initialState.fsBase = tebAddress;

    const auto plan = prepareGuestSehUnwind32(
        *memory_, tebAddress, targetFrame);
    if (!plan.valid()) {
        return reject(
            "Could not prepare the selected thread's SEH unwind: " +
            plan.error);
    }

    const auto recoverUnwindHandlerFault =
        [this, threadStack, tebAddress, codeRegions, &plan, &packet](
            std::size_t faultingFrameIndex,
            const GuestSehHandlerInvokeResult32& faultingInvocation,
            std::uint64_t remainingBudget) {
            using Recovery = GuestSehUnwindFaultRecoveryResult32;

            const auto recoverNestedFault =
                [&](auto&& self,
                    std::size_t faultingIndex,
                    const GuestSehHandlerInvokeResult32& interruptedInvocation,
                    std::uint64_t availableBudget,
                    const GuestExceptionPacket32& parentPacket,
                    std::size_t nestedDepth) -> Recovery {
                    Recovery recovery{};
                    const auto fail = [&recovery](
                        std::string message,
                        GuestSehUnwindExecutionStatus32 status) {
                        recovery.error = std::move(message);
                        recovery.failureStatus = status;
                        return recovery;
                    };

                    if (memory_ == nullptr ||
                        interruptedInvocation.status !=
                            GuestSehHandlerInvokeStatus32::guestMemoryFault ||
                        !interruptedInvocation.memoryFault.has_value() ||
                        !interruptedInvocation.interruptedState.has_value() ||
                        faultingIndex >= plan.chainFrameCount) {
                        return fail(
                            "The unwind callback did not provide a recoverable guest memory fault",
                            GuestSehUnwindExecutionStatus32::handlerFailure);
                    }
                    if (nestedDepth >=
                        kGuestExceptionMaximumNestedRecords32) {
                        return fail(
                            "The nested exception depth limit was reached during unwind callback recovery",
                            GuestSehUnwindExecutionStatus32::handlerFailure);
                    }
                    if (availableBudget == 0U) {
                        return fail(
                            "The shared instruction budget was exhausted before nested unwind-handler dispatch",
                            GuestSehUnwindExecutionStatus32::instructionLimit);
                    }
                    if (faultingIndex + 1U >= plan.chainFrameCount) {
                        return fail(
                            "An unwind callback faulted and no outer SEH registration remains to handle it",
                            GuestSehUnwindExecutionStatus32::handlerFailure);
                    }

                    const auto originalStackPointer64 =
                        static_cast<std::uint64_t>(
                            interruptedInvocation.dispatcherStateAddress) + 4U;
                    const auto interruptedState =
                        *interruptedInvocation.interruptedState;
                    const auto interruptedStackPointer =
                        interruptedState.registers[
                            static_cast<std::size_t>(cpu::Register32::esp)];
                    if (interruptedInvocation.dispatcherStateAddress == 0U ||
                        originalStackPointer64 > threadStack->top() ||
                        originalStackPointer64 < threadStack->base() ||
                        interruptedStackPointer < threadStack->base() ||
                        interruptedStackPointer > originalStackPointer64 ||
                        (interruptedStackPointer & 3U) != 0U) {
                        return fail(
                            "The interrupted unwind callback stack state is outside the selected guest thread stack",
                            GuestSehUnwindExecutionStatus32::handlerFailure);
                    }
                    const auto originalStackPointer =
                        static_cast<std::uint32_t>(originalStackPointer64);

                    constexpr auto kNestedPacketBytes =
                        static_cast<std::uint32_t>(
                            kGuestExceptionRecord32Size +
                            kGuestContext32Size);
                    const auto heapHandle =
                        memoryManager_.processHeapHandle();
                    std::uint32_t nestedPacketAddress = 0U;
                    if (!memoryManager_.heapAlloc(
                            heapHandle, kHeapZeroMemory, kNestedPacketBytes,
                            nestedPacketAddress)) {
                        return fail(
                            "Could not allocate guest memory for a nested exception raised during SEH unwind",
                            GuestSehUnwindExecutionStatus32::handlerFailure);
                    }

                    struct NestedPacketGuard32 {
                        GuestMemoryManager* manager{nullptr};
                        std::uint32_t heapHandle{0U};
                        std::uint32_t address{0U};
                        ~NestedPacketGuard32() {
                            if (manager != nullptr && heapHandle != 0U &&
                                address != 0U) {
                                static_cast<void>(
                                    manager->heapFree(heapHandle, 0U, address));
                            }
                        }
                    } packetGuard{
                        &memoryManager_, heapHandle, nestedPacketAddress};

                    const auto nestedContextAddress =
                        nestedPacketAddress +
                        static_cast<std::uint32_t>(
                            kGuestExceptionRecord32Size);
                    cpu::ExecutionResult nestedFaultExecution{};
                    nestedFaultExecution.state = interruptedState;
                    nestedFaultExecution.reason =
                        cpu::StopReason::memoryAccessViolation;
                    nestedFaultExecution.memoryFault =
                        interruptedInvocation.memoryFault;

                    GuestExceptionPacket32 nestedPacket{};
                    std::string nestedPacketError;
                    if (!buildGuestNestedAccessViolationPacket32(
                            nestedFaultExecution, *memory_, nestedPacketAddress,
                            nestedContextAddress, parentPacket, nestedPacket,
                            nestedPacketError)) {
                        return fail(
                            "Could not build nested unwind exception packet: " +
                                nestedPacketError,
                            GuestSehUnwindExecutionStatus32::handlerFailure);
                    }

                    if (!threadStack->setStackPointer(
                            interruptedStackPointer)) {
                        return fail(
                            "Could not restore the interrupted unwind callback stack for nested dispatch",
                            GuestSehUnwindExecutionStatus32::handlerFailure);
                    }
                    struct StackPointerGuard32 {
                        cpu::Stack32* stack{nullptr};
                        std::uint32_t original{0U};
                        ~StackPointerGuard32() {
                            if (stack != nullptr) {
                                static_cast<void>(
                                    stack->setStackPointer(original));
                            }
                        }
                    } stackGuard{threadStack, originalStackPointer};

                    const auto remaining = [&]() {
                        return availableBudget > recovery.instructionsExecuted
                            ? availableBudget - recovery.instructionsExecuted
                            : 0U;
                    };

                    const auto readNestedResumeContext = [&](
                        cpu::CpuState32& resumedState,
                        std::string& error) {
                        error.clear();
                        std::uint32_t contextFlags = 0U;
                        if (nestedPacket.contextAddress == 0U ||
                            !memory_->canRead(
                                nestedPacket.contextAddress,
                                kGuestContext32Size) ||
                            !memory_->read32(
                                nestedPacket.contextAddress, contextFlags) ||
                            contextFlags != kGuestContextI386Integer32) {
                            error =
                                "The nested unwind exception handler left an invalid x86 CONTEXT";
                            return false;
                        }

                        constexpr std::array<
                            std::pair<std::size_t, std::uint32_t>, 8U>
                            kContextRegisterOffsets{{
                                {static_cast<std::size_t>(cpu::Register32::edi), 156U},
                                {static_cast<std::size_t>(cpu::Register32::esi), 160U},
                                {static_cast<std::size_t>(cpu::Register32::ebx), 164U},
                                {static_cast<std::size_t>(cpu::Register32::edx), 168U},
                                {static_cast<std::size_t>(cpu::Register32::ecx), 172U},
                                {static_cast<std::size_t>(cpu::Register32::eax), 176U},
                                {static_cast<std::size_t>(cpu::Register32::ebp), 180U},
                                {static_cast<std::size_t>(cpu::Register32::esp), 196U}
                            }};
                        resumedState = interruptedState;
                        for (const auto& [registerIndex, offset] :
                             kContextRegisterOffsets) {
                            std::uint32_t value = 0U;
                            if (!memory_->read32(
                                    nestedPacket.contextAddress + offset,
                                    value)) {
                                error =
                                    "The nested unwind exception CONTEXT has an unreadable integer register";
                                return false;
                            }
                            resumedState.registers[registerIndex] = value;
                        }

                        std::uint32_t resumedEip = 0U;
                        std::uint32_t resumedEflags = 0U;
                        if (!memory_->read32(
                                nestedPacket.contextAddress + 184U,
                                resumedEip) ||
                            !memory_->read32(
                                nestedPacket.contextAddress + 192U,
                                resumedEflags)) {
                            error =
                                "The nested unwind exception CONTEXT has unreadable control state";
                            return false;
                        }
                        const auto resumedEsp = resumedState.registers[
                            static_cast<std::size_t>(cpu::Register32::esp)];
                        const bool executableResume = std::any_of(
                            codeRegions.begin(), codeRegions.end(),
                            [resumedEip](const GuestCodeRegion32& region) {
                                const auto regionEnd =
                                    static_cast<std::uint64_t>(region.base) +
                                    region.size;
                                return region.size != 0U &&
                                    resumedEip >= region.base &&
                                    static_cast<std::uint64_t>(resumedEip) <
                                        regionEnd;
                            });
                        if (!executableResume ||
                            !memory_->canExecute(resumedEip, 1U) ||
                            resumedEsp < threadStack->base() ||
                            resumedEsp > originalStackPointer ||
                            (resumedEsp & 3U) != 0U) {
                            error =
                                "The nested unwind exception handler supplied an invalid CONTEXT resume address or stack";
                            return false;
                        }

                        constexpr std::uint32_t kRestorableEflags =
                            cpu::flags::carry | cpu::flags::parity |
                            cpu::flags::auxiliaryCarry | cpu::flags::zero |
                            cpu::flags::sign | cpu::flags::overflow;
                        resumedState.eip = resumedEip;
                        resumedState.eflags =
                            (resumedEflags & kRestorableEflags) |
                            cpu::flags::reserved;
                        resumedState.fsBase = tebAddress;
                        return true;
                    };

                    for (std::size_t frameIndex = faultingIndex + 1U;
                         frameIndex < plan.chainFrameCount; ++frameIndex) {
                        if (remaining() == 0U) {
                            return fail(
                                "The shared instruction budget was exhausted during nested unwind exception dispatch",
                                GuestSehUnwindExecutionStatus32::instructionLimit);
                        }
                        const auto handlerLimit = std::min(
                            remaining(),
                            kGuestSehHandlerMaximumInstructionLimit32);
                        auto outerInvocation = invokeGuestSehHandler32(
                            *memory_, *threadStack, tebAddress,
                            plan.chainFrames[frameIndex], nestedPacket,
                            codeRegions, interruptedState, dispatcher_,
                            handlerLimit);
                        recovery.instructionsExecuted +=
                            outerInvocation.instructionsExecuted;
                        ++recovery.handlersInvoked;

                        if (outerInvocation.status ==
                            GuestSehHandlerInvokeStatus32::guestMemoryFault) {
                            auto deeperRecovery = self(
                                self, frameIndex, outerInvocation, remaining(),
                                nestedPacket, nestedDepth + 1U);
                            recovery.handlersInvoked +=
                                deeperRecovery.handlersInvoked;
                            recovery.nestedExceptionsRecovered +=
                                deeperRecovery.nestedExceptionsRecovered;
                            if (deeperRecovery.instructionsExecuted >
                                    remaining() ||
                                (deeperRecovery.recovered &&
                                 deeperRecovery.invocation.instructionsExecuted >
                                    remaining() -
                                        deeperRecovery.instructionsExecuted)) {
                                return fail(
                                    "Recursive nested exception recovery exceeded the shared instruction budget",
                                    GuestSehUnwindExecutionStatus32::instructionLimit);
                            }
                            recovery.instructionsExecuted +=
                                deeperRecovery.instructionsExecuted;
                            if (!deeperRecovery.recovered ||
                                !deeperRecovery.invocation.succeeded()) {
                                return fail(
                                    deeperRecovery.error.empty()
                                        ? "An outer unwind exception handler faulted and could not be recovered"
                                        : deeperRecovery.error,
                                    deeperRecovery.failureStatus);
                            }
                            // The recursively resumed outer handler belongs
                            // to this nested search, not the original callback.
                            recovery.instructionsExecuted +=
                                deeperRecovery.invocation.instructionsExecuted;
                            outerInvocation =
                                std::move(deeperRecovery.invocation);
                        }

                        if (!outerInvocation.succeeded()) {
                            const auto status =
                                outerInvocation.status ==
                                    GuestSehHandlerInvokeStatus32::instructionLimit
                                ? GuestSehUnwindExecutionStatus32::instructionLimit
                                : GuestSehUnwindExecutionStatus32::handlerFailure;
                            return fail(
                                outerInvocation.error.empty()
                                    ? "An outer SEH handler failed while processing an unwind callback fault"
                                    : "An outer SEH handler failed while processing an unwind callback fault: " +
                                        outerInvocation.error,
                                status);
                        }

                        if (outerInvocation.disposition ==
                            GuestSehHandlerDisposition32::continueSearch) {
                            continue;
                        }
                        if (outerInvocation.disposition ==
                            GuestSehHandlerDisposition32::nestedException) {
                            bool boundaryFound = false;
                            for (std::size_t candidate = frameIndex + 1U;
                                 candidate < plan.chainFrameCount; ++candidate) {
                                if (plan.chainFrames[candidate].frameAddress ==
                                    outerInvocation.dispatcherValue) {
                                    boundaryFound = true;
                                    break;
                                }
                            }
                            if (!boundaryFound) {
                                return fail(
                                    "ExceptionNestedException returned a frame outside the remaining SEH chain during unwind recovery",
                                    GuestSehUnwindExecutionStatus32::handlerFailure);
                            }
                            continue;
                        }
                        if (outerInvocation.disposition !=
                            GuestSehHandlerDisposition32::continueExecution) {
                            return fail(
                                "Only ExceptionContinueSearch, ExceptionNestedException, or ExceptionContinueExecution is valid during nested unwind exception search",
                                GuestSehUnwindExecutionStatus32::handlerFailure);
                        }

                        cpu::CpuState32 resumedState{};
                        std::string contextError;
                        if (!readNestedResumeContext(resumedState, contextError)) {
                            return fail(
                                contextError,
                                GuestSehUnwindExecutionStatus32::handlerFailure);
                        }
                        if (remaining() == 0U) {
                            return fail(
                                "The shared instruction budget was exhausted before resuming the interrupted unwind callback",
                                GuestSehUnwindExecutionStatus32::instructionLimit);
                        }
                        const auto resumeLimit = std::min(
                            remaining(),
                            kGuestSehHandlerMaximumInstructionLimit32);
                        auto resumedInvocation = resumeGuestSehHandler32(
                            *memory_, *threadStack, tebAddress,
                            interruptedInvocation, resumedState, codeRegions,
                            dispatcher_, resumeLimit);

                        if (resumedInvocation.status ==
                            GuestSehHandlerInvokeStatus32::guestMemoryFault) {
                            recovery.instructionsExecuted +=
                                resumedInvocation.instructionsExecuted;
                            auto resumedRecovery = self(
                                self, faultingIndex, resumedInvocation,
                                remaining(), nestedPacket, nestedDepth + 1U);
                            recovery.handlersInvoked +=
                                resumedRecovery.handlersInvoked;
                            recovery.nestedExceptionsRecovered +=
                                resumedRecovery.nestedExceptionsRecovered;
                            if (resumedRecovery.instructionsExecuted >
                                    remaining() ||
                                (resumedRecovery.recovered &&
                                 resumedRecovery.invocation.instructionsExecuted >
                                    remaining() -
                                        resumedRecovery.instructionsExecuted)) {
                                return fail(
                                    "Repeated faults while resuming an unwind callback exceeded the shared instruction budget",
                                    GuestSehUnwindExecutionStatus32::instructionLimit);
                            }
                            recovery.instructionsExecuted +=
                                resumedRecovery.instructionsExecuted;
                            if (!resumedRecovery.recovered ||
                                !resumedRecovery.invocation.succeeded()) {
                                return fail(
                                    resumedRecovery.error.empty()
                                        ? "The unwind callback faulted again and could not be recovered"
                                        : resumedRecovery.error,
                                    resumedRecovery.failureStatus);
                            }
                            recovery.recovered = true;
                            recovery.invocation =
                                std::move(resumedRecovery.invocation);
                            recovery.nestedExceptionsRecovered += 1U;
                            recovery.error.clear();
                            return recovery;
                        }

                        if (!resumedInvocation.succeeded()) {
                            const auto status =
                                resumedInvocation.status ==
                                    GuestSehHandlerInvokeStatus32::instructionLimit
                                ? GuestSehUnwindExecutionStatus32::instructionLimit
                                : GuestSehUnwindExecutionStatus32::handlerFailure;
                            return fail(
                                resumedInvocation.error.empty()
                                    ? "The interrupted unwind callback did not resume successfully"
                                    : resumedInvocation.error,
                                status);
                        }

                        recovery.recovered = true;
                        recovery.invocation = std::move(resumedInvocation);
                        recovery.nestedExceptionsRecovered += 1U;
                        recovery.error.clear();
                        return recovery;
                    }

                    return fail(
                        "No outer SEH handler resumed the unwind callback after its nested access violation",
                        GuestSehUnwindExecutionStatus32::handlerFailure);
                };

            return recoverNestedFault(
                recoverNestedFault, faultingFrameIndex, faultingInvocation,
                remainingBudget, packet, 1U);
        };

    result = executeGuestSehUnwindHandlers32(
        *memory_, *threadStack, plan, packet, codeRegions,
        initialState, dispatcher_, instructionBudget,
        recoverUnwindHandlerFault);
    if (result.succeeded()) {
        result.state.fsBase = tebAddress;
    }
    return result;
}


bool GuestProcessRuntime32::dispatchChildThreadAccessViolation(
    std::uint32_t threadId,
    cpu::ExecutionResult& execution,
    cpu::Stack32& stack,
    std::uint64_t instructionBudget) {
    if (memory_ == nullptr || threadId == 0U ||
        threadId == threadScheduler_.primaryThreadId() ||
        execution.reason != cpu::StopReason::memoryAccessViolation ||
        !execution.memoryFault.has_value() || instructionBudget == 0U ||
        !stack.valid() || !stack.usesMemory(*memory_)) {
        return false;
    }

    const auto tebAddress = processEnvironment_.threadTebAddress(threadId);
    if (tebAddress == 0U || threadScheduler_.threadStack(threadId) != &stack) {
        execution.error =
            "The faulting guest thread has no matching TEB or scheduler stack";
        return false;
    }

    const auto codeRegions = threadScheduler_.executableRegions();
    if (codeRegions.empty()) {
        execution.error = "Child-thread SEH dispatch has no executable code regions";
        return false;
    }

    const auto chain = inspectGuestSehChain32(*memory_, tebAddress);
    if (!chain.valid()) {
        execution.reason = cpu::StopReason::apiDispatchFailed;
        execution.error =
            "Could not inspect the child thread's SEH chain: " + chain.error;
        return false;
    }

    struct ChildSehDispatchOutcome {
        bool resumed{false};
        cpu::CpuState32 state{};
        cpu::StopReason reason{cpu::StopReason::memoryAccessViolation};
        bool hasMemoryFault{false};
        cpu::MemoryAccessFault32 memoryFault{};
        std::string error;
    };

    std::uint64_t totalInstructions = execution.instructionsExecuted;
    const auto dispatchException =
        [&](auto&& self,
            const GuestExceptionPacket32& activePacket,
            std::size_t firstFrameIndex,
            const cpu::CpuState32& faultState,
            const cpu::MemoryAccessFault32& activeFault,
            std::size_t recordDepth) -> ChildSehDispatchOutcome {
            const auto failure = [](
                cpu::StopReason reason,
                const cpu::CpuState32& state,
                const cpu::MemoryAccessFault32* memoryFault,
                std::string message) {
                ChildSehDispatchOutcome result{};
                result.reason = reason;
                result.state = state;
                result.error = std::move(message);
                if (memoryFault != nullptr) {
                    result.hasMemoryFault = true;
                    result.memoryFault = *memoryFault;
                }
                return result;
            };

            if (firstFrameIndex > chain.frameCount) {
                return failure(
                    cpu::StopReason::apiDispatchFailed, faultState,
                    &activeFault,
                    "The nested child-thread SEH dispatcher received an invalid frame index");
            }

            constexpr std::uint32_t kExceptionFlagsOffset = 4U;
            std::uint32_t exceptionFlags = 0U;
            if (activePacket.exceptionRecordAddress >
                    std::numeric_limits<std::uint32_t>::max() -
                        kExceptionFlagsOffset ||
                !memory_->canWrite(
                    activePacket.exceptionRecordAddress +
                        kExceptionFlagsOffset,
                    sizeof(std::uint32_t)) ||
                !memory_->read32(
                    activePacket.exceptionRecordAddress +
                        kExceptionFlagsOffset,
                    exceptionFlags)) {
                return failure(
                    cpu::StopReason::apiDispatchFailed, faultState, nullptr,
                    "The active child-thread EXCEPTION_RECORD flags are not writable");
            }

            const bool packetIsNested =
                (exceptionFlags & kGuestExceptionNestedCallFlag32) != 0U;
            auto exceptionFlagsWithoutNested =
                exceptionFlags & ~kGuestExceptionNestedCallFlag32;
            auto nestedBoundaryIndex = chain.frameCount;

            for (std::size_t frameIndex = firstFrameIndex;
                 frameIndex < chain.frameCount; ++frameIndex) {
                if (totalInstructions >= instructionBudget) {
                    return failure(
                        cpu::StopReason::instructionLimit, faultState, nullptr,
                        "The child-thread instruction budget was exhausted during nested SEH dispatch");
                }

                const auto visibleFlags = exceptionFlagsWithoutNested |
                    ((packetIsNested ||
                      nestedBoundaryIndex != chain.frameCount)
                         ? kGuestExceptionNestedCallFlag32
                         : 0U);
                if (!memory_->write32(
                        activePacket.exceptionRecordAddress +
                            kExceptionFlagsOffset,
                        visibleFlags)) {
                    return failure(
                        cpu::StopReason::apiDispatchFailed, faultState, nullptr,
                        "Could not publish child-thread EXCEPTION_NESTED_CALL state");
                }

                const auto handlerBudget = std::min(
                    instructionBudget - totalInstructions,
                    kGuestSehHandlerMaximumInstructionLimit32);
                auto invocation = invokeGuestSehHandler32(
                    *memory_, stack, tebAddress, chain.frames[frameIndex],
                    activePacket, codeRegions, faultState, dispatcher_,
                    handlerBudget);
                totalInstructions += invocation.instructionsExecuted;

                // If a frame handler itself faults, construct a child record
                // linked to the current packet and search only older frames.
                while (invocation.status ==
                           GuestSehHandlerInvokeStatus32::guestMemoryFault &&
                       invocation.memoryFault.has_value() &&
                       invocation.interruptedState.has_value()) {
                    const auto interruptedState =
                        *invocation.interruptedState;
                    const auto interruptedEsp = interruptedState.registers[
                        static_cast<std::size_t>(cpu::Register32::esp)];
                    const auto interruptedOriginalStack =
                        static_cast<std::uint64_t>(
                            invocation.dispatcherStateAddress) + 4U;

                    if (recordDepth >=
                            kGuestExceptionMaximumNestedRecords32 ||
                        frameIndex + 1U >= chain.frameCount) {
                        if (interruptedOriginalStack <=
                            std::numeric_limits<std::uint32_t>::max()) {
                            static_cast<void>(stack.setStackPointer(
                                static_cast<std::uint32_t>(
                                    interruptedOriginalStack)));
                        }
                        return failure(
                            cpu::StopReason::memoryAccessViolation,
                            interruptedState, &*invocation.memoryFault,
                            recordDepth >=
                                    kGuestExceptionMaximumNestedRecords32
                                ? "Child-thread nested SEH exception depth limit reached"
                                : "Nested child-thread access violation is unhandled: no outer SEH frame remains");
                    }

                    constexpr std::uint32_t kNestedPacketBytes =
                        static_cast<std::uint32_t>(
                            kGuestExceptionRecord32Size +
                            kGuestContext32Size);
                    const auto heapHandle = memoryManager_.processHeapHandle();
                    std::uint32_t nestedPacketAddress = 0U;
                    if (!memoryManager_.heapAlloc(
                            heapHandle, kHeapZeroMemory, kNestedPacketBytes,
                            nestedPacketAddress)) {
                        if (interruptedOriginalStack <=
                            std::numeric_limits<std::uint32_t>::max()) {
                            static_cast<void>(stack.setStackPointer(
                                static_cast<std::uint32_t>(
                                    interruptedOriginalStack)));
                        }
                        return failure(
                            cpu::StopReason::apiDispatchFailed,
                            interruptedState, nullptr,
                            "Could not allocate a nested child-thread SEH packet");
                    }
                    const auto releaseNestedPacket =
                        [this, heapHandle, nestedPacketAddress]() {
                            return memoryManager_.heapFree(
                                heapHandle, 0U, nestedPacketAddress);
                        };

                    cpu::ExecutionResult nestedFaultExecution{};
                    nestedFaultExecution.state = interruptedState;
                    nestedFaultExecution.reason =
                        cpu::StopReason::memoryAccessViolation;
                    nestedFaultExecution.memoryFault = invocation.memoryFault;

                    GuestExceptionPacket32 nestedPacket{};
                    std::string nestedPacketError;
                    const auto nestedContextAddress =
                        nestedPacketAddress +
                        static_cast<std::uint32_t>(
                            kGuestExceptionRecord32Size);
                    if (!buildGuestNestedAccessViolationPacket32(
                            nestedFaultExecution, *memory_,
                            nestedPacketAddress, nestedContextAddress,
                            activePacket, nestedPacket, nestedPacketError)) {
                        static_cast<void>(releaseNestedPacket());
                        if (interruptedOriginalStack <=
                            std::numeric_limits<std::uint32_t>::max()) {
                            static_cast<void>(stack.setStackPointer(
                                static_cast<std::uint32_t>(
                                    interruptedOriginalStack)));
                        }
                        return failure(
                            cpu::StopReason::apiDispatchFailed,
                            interruptedState, nullptr,
                            "Could not build nested child-thread exception packet: " +
                                nestedPacketError);
                    }

                    if (!stack.setStackPointer(interruptedEsp)) {
                        static_cast<void>(releaseNestedPacket());
                        if (interruptedOriginalStack <=
                            std::numeric_limits<std::uint32_t>::max()) {
                            static_cast<void>(stack.setStackPointer(
                                static_cast<std::uint32_t>(
                                    interruptedOriginalStack)));
                        }
                        return failure(
                            cpu::StopReason::stackFault,
                            interruptedState, nullptr,
                            "Could not restore the interrupted child handler stack for nested dispatch");
                    }

                    const auto nestedOutcome = self(
                        self, nestedPacket, frameIndex + 1U,
                        interruptedState, *invocation.memoryFault,
                        recordDepth + 1U);
                    static_cast<void>(releaseNestedPacket());
                    if (!nestedOutcome.resumed) {
                        if (interruptedOriginalStack <=
                            std::numeric_limits<std::uint32_t>::max()) {
                            static_cast<void>(stack.setStackPointer(
                                static_cast<std::uint32_t>(
                                    interruptedOriginalStack)));
                        }
                        return nestedOutcome;
                    }

                    if (totalInstructions >= instructionBudget) {
                        if (interruptedOriginalStack <=
                            std::numeric_limits<std::uint32_t>::max()) {
                            static_cast<void>(stack.setStackPointer(
                                static_cast<std::uint32_t>(
                                    interruptedOriginalStack)));
                        }
                        return failure(
                            cpu::StopReason::instructionLimit,
                            interruptedState, nullptr,
                            "The child-thread instruction budget was exhausted before resuming a nested handler");
                    }

                    const auto resumeLimit = std::min(
                        instructionBudget - totalInstructions,
                        kGuestSehHandlerMaximumInstructionLimit32);
                    invocation = resumeGuestSehHandler32(
                        *memory_, stack, tebAddress, invocation,
                        nestedOutcome.state, codeRegions, dispatcher_,
                        resumeLimit);
                    totalInstructions += invocation.instructionsExecuted;
                }

                if (!invocation.succeeded()) {
                    const auto reason =
                        invocation.status ==
                                GuestSehHandlerInvokeStatus32::instructionLimit
                            ? cpu::StopReason::instructionLimit
                            : (invocation.status ==
                                   GuestSehHandlerInvokeStatus32::guestMemoryFault
                                ? cpu::StopReason::memoryAccessViolation
                                : cpu::StopReason::apiDispatchFailed);
                    return failure(
                        reason, invocation.state,
                        invocation.memoryFault.has_value()
                            ? &*invocation.memoryFault : nullptr,
                        "Child-thread SEH handler invocation failed: " +
                            invocation.error);
                }

                if (!memory_->read32(
                        activePacket.exceptionRecordAddress +
                            kExceptionFlagsOffset,
                        exceptionFlags)) {
                    return failure(
                        cpu::StopReason::apiDispatchFailed,
                        invocation.state, nullptr,
                        "The child-thread SEH handler corrupted EXCEPTION_RECORD flags");
                }
                exceptionFlagsWithoutNested =
                    exceptionFlags & ~kGuestExceptionNestedCallFlag32;
                if (nestedBoundaryIndex == frameIndex) {
                    nestedBoundaryIndex = chain.frameCount;
                }

                if (invocation.disposition ==
                    GuestSehHandlerDisposition32::nestedException) {
                    std::size_t boundaryIndex = chain.frameCount;
                    for (std::size_t candidate = frameIndex + 1U;
                         candidate < chain.frameCount; ++candidate) {
                        if (chain.frames[candidate].frameAddress ==
                            invocation.dispatcherValue) {
                            boundaryIndex = candidate;
                            break;
                        }
                    }
                    if (boundaryIndex == chain.frameCount) {
                        return failure(
                            cpu::StopReason::apiDispatchFailed,
                            invocation.state, nullptr,
                            "ExceptionNestedException returned a frame outside the remaining child-thread SEH chain");
                    }
                    if (nestedBoundaryIndex == chain.frameCount ||
                        boundaryIndex > nestedBoundaryIndex) {
                        nestedBoundaryIndex = boundaryIndex;
                    }
                    continue;
                }

                if (invocation.disposition ==
                    GuestSehHandlerDisposition32::continueSearch) {
                    continue;
                }
                if (invocation.disposition !=
                    GuestSehHandlerDisposition32::continueExecution) {
                    return failure(
                        cpu::StopReason::apiDispatchFailed,
                        invocation.state, nullptr,
                        "ExceptionCollidedUnwind is valid only during child-thread SEH unwind");
                }

                constexpr std::array<
                    std::pair<std::size_t, std::uint32_t>, 8U>
                    kContextRegisterOffsets{{
                        {static_cast<std::size_t>(cpu::Register32::edi), 156U},
                        {static_cast<std::size_t>(cpu::Register32::esi), 160U},
                        {static_cast<std::size_t>(cpu::Register32::ebx), 164U},
                        {static_cast<std::size_t>(cpu::Register32::edx), 168U},
                        {static_cast<std::size_t>(cpu::Register32::ecx), 172U},
                        {static_cast<std::size_t>(cpu::Register32::eax), 176U},
                        {static_cast<std::size_t>(cpu::Register32::ebp), 180U},
                        {static_cast<std::size_t>(cpu::Register32::esp), 196U}
                    }};
                cpu::CpuState32 resumedState = faultState;
                for (const auto& [registerIndex, offset] :
                     kContextRegisterOffsets) {
                    std::uint32_t value = 0U;
                    if (!memory_->read32(
                            activePacket.contextAddress + offset, value)) {
                        return failure(
                            cpu::StopReason::apiDispatchFailed,
                            invocation.state, nullptr,
                            "The child-thread SEH handler left an unreadable CONTEXT register");
                    }
                    resumedState.registers[registerIndex] = value;
                }

                std::uint32_t resumedEip = 0U;
                std::uint32_t resumedEflags = 0U;
                if (!memory_->read32(
                        activePacket.contextAddress + 184U, resumedEip) ||
                    !memory_->read32(
                        activePacket.contextAddress + 192U, resumedEflags)) {
                    return failure(
                        cpu::StopReason::apiDispatchFailed,
                        invocation.state, nullptr,
                        "The child-thread SEH handler left unreadable CONTEXT control state");
                }

                const auto resumedEsp = resumedState.registers[
                    static_cast<std::size_t>(cpu::Register32::esp)];
                const bool executableResume = std::any_of(
                    codeRegions.begin(), codeRegions.end(),
                    [resumedEip](const GuestCodeRegion32& region) {
                        const auto regionEnd =
                            static_cast<std::uint64_t>(region.base) +
                            region.size;
                        return region.size != 0U &&
                            resumedEip >= region.base &&
                            static_cast<std::uint64_t>(resumedEip) < regionEnd;
                    });
                if (!executableResume ||
                    !memory_->canExecute(resumedEip, 1U) ||
                    resumedEsp < stack.base() || resumedEsp > stack.top() ||
                    (resumedEsp & 3U) != 0U ||
                    !stack.setStackPointer(resumedEsp)) {
                    return failure(
                        cpu::StopReason::apiDispatchFailed,
                        invocation.state, nullptr,
                        "The child-thread SEH handler supplied an invalid CONTEXT resume address or stack");
                }

                constexpr std::uint32_t kRestorableEflags =
                    cpu::flags::carry | cpu::flags::parity |
                    cpu::flags::auxiliaryCarry | cpu::flags::zero |
                    cpu::flags::sign | cpu::flags::overflow;
                resumedState.eip = resumedEip;
                resumedState.eflags =
                    (resumedEflags & kRestorableEflags) |
                    cpu::flags::reserved;
                resumedState.fsBase = tebAddress;

                ChildSehDispatchOutcome result{};
                result.resumed = true;
                result.state = resumedState;
                return result;
            }

            return failure(
                cpu::StopReason::memoryAccessViolation,
                faultState, &activeFault,
                "Unhandled child-thread access violation: no SEH frame resumed execution");
        };

    while (execution.reason == cpu::StopReason::memoryAccessViolation &&
           execution.memoryFault.has_value()) {
        constexpr std::uint32_t kPacketBytes =
            static_cast<std::uint32_t>(
                kGuestExceptionRecord32Size + kGuestContext32Size);
        const auto heapHandle = memoryManager_.processHeapHandle();
        std::uint32_t packetAddress = 0U;
        if (!memoryManager_.heapAlloc(
                heapHandle, kHeapZeroMemory, kPacketBytes, packetAddress)) {
            execution.reason = cpu::StopReason::apiDispatchFailed;
            execution.instructionsExecuted = totalInstructions;
            execution.error =
                "Could not allocate guest memory for a child-thread SEH packet";
            return false;
        }
        const auto releasePacket = [this, heapHandle, packetAddress]() {
            return memoryManager_.heapFree(heapHandle, 0U, packetAddress);
        };

        GuestExceptionPacket32 packet{};
        std::string packetError;
        const auto contextAddress =
            packetAddress + static_cast<std::uint32_t>(
                kGuestExceptionRecord32Size);
        if (!buildGuestAccessViolationPacket32(
                execution, *memory_, packetAddress, contextAddress,
                packet, packetError)) {
            static_cast<void>(releasePacket());
            execution.reason = cpu::StopReason::apiDispatchFailed;
            execution.instructionsExecuted = totalInstructions;
            execution.error =
                "Could not build the child-thread SEH packet: " + packetError;
            return false;
        }

        const auto outcome = dispatchException(
            dispatchException, packet, 0U, execution.state,
            *execution.memoryFault, 1U);
        static_cast<void>(releasePacket());
        if (!outcome.resumed) {
            execution.state = outcome.state;
            execution.reason = outcome.reason;
            execution.error = outcome.error;
            if (outcome.hasMemoryFault) {
                execution.memoryFault = outcome.memoryFault;
            } else {
                execution.memoryFault.reset();
            }
            execution.instructionsExecuted = totalInstructions;
            return outcome.reason == cpu::StopReason::instructionLimit;
        }

        if (totalInstructions >= instructionBudget) {
            execution.state = outcome.state;
            execution.reason = cpu::StopReason::instructionLimit;
            execution.instructionsExecuted = totalInstructions;
            execution.memoryFault.reset();
            execution.error.clear();
            return true;
        }

        execution = run32WithApiDispatch(
            *memory_, stack, codeRegions, outcome.state, dispatcher_,
            kGuestThreadReturnAddress,
            instructionBudget - totalInstructions);
        totalInstructions += execution.instructionsExecuted;
        execution.instructionsExecuted = totalInstructions;
    }

    return execution.reason == cpu::StopReason::completed ||
        execution.reason == cpu::StopReason::instructionLimit;
}


cpu::ExecutionResult GuestProcessRuntime32::runMainExecutable(
    GuestProcessAddressSpace32& addressSpace,
    std::uint64_t instructionLimit) {
    const auto failure = [](
        cpu::CpuState32 state,
        cpu::StopReason reason,
        std::string message) {
        cpu::ExecutionResult result{};
        result.state = state;
        result.reason = reason;
        result.error = std::move(message);
        return result;
    };

    if (!initialized_ || memory_ == nullptr || primaryStack_ == nullptr ||
        &addressSpace.memory() != memory_ ||
        addressSpace.primaryStack() != primaryStack_ ||
        !addressSpace.executionReady() ||
        !processEnvironment_.initialized() ||
        threadScheduler_.currentThreadId() !=
            threadScheduler_.primaryThreadId() ||
        instructionLimit == 0U || mainExecutionAttempted_ ||
        dispatcher_.processTerminationRequested()) {
        return failure(
            {}, cpu::StopReason::invalidState,
            "Main executable is not ready for a first bounded execution");
    }

    try {
        constexpr std::uint32_t kSectionMemExecute = 0x20000000U;
        std::vector<GuestCodeRegion32> executableRegions;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & kSectionMemExecute) != 0U &&
                section.mappedSize != 0U) {
                executableRegions.push_back(
                    GuestCodeRegion32{section.base, section.mappedSize});
            }
        }
        auto dllRegions = moduleManager_.snapshotExecutableCodeRegions();
        executableRegions.insert(
            executableRegions.end(), dllRegions.begin(), dllRegions.end());
        std::sort(
            executableRegions.begin(), executableRegions.end(),
            [](const GuestCodeRegion32& left,
               const GuestCodeRegion32& right) {
                return left.base < right.base;
            });

        bool entryPointExecutable = false;
        for (const auto& region : executableRegions) {
            const auto end =
                static_cast<std::uint64_t>(region.base) + region.size;
            if (addressSpace.mainImage().entryPoint >= region.base &&
                static_cast<std::uint64_t>(
                    addressSpace.mainImage().entryPoint) < end) {
                entryPointExecutable = true;
            }
            if (kGuestMainExecutableReturnAddress32 >= region.base &&
                static_cast<std::uint64_t>(
                    kGuestMainExecutableReturnAddress32) < end) {
                return failure(
                    {}, cpu::StopReason::invalidState,
                    "Synthetic process return address overlaps guest code");
            }
        }
        if (!entryPointExecutable) {
            return failure(
                {}, cpu::StopReason::memoryAccessViolation,
                "Main executable entry point is not in an executable region");
        }

        auto initialState = addressSpace.initialCpuState();
        if (!prepareCpuStateForCurrentThread(initialState)) {
            return failure(
                initialState, cpu::StopReason::invalidState,
                "Could not initialize the primary thread FS/TEB context");
        }

        mainExecutionAttempted_ = true;
        std::uint32_t tlsCallbackError = 0U;
        if (!runMainTlsCallbacks(
                addressSpace, kDllProcessAttach,
                threadScheduler_.primaryThreadId(), tlsCallbackError)) {
            return failure(
                initialState, cpu::StopReason::apiDispatchFailed,
                "Main EXE TLS process-attach callback failed (Win32 error " +
                    std::to_string(tlsCallbackError) + ")");
        }

        const auto savedStackPointer = primaryStack_->stackPointer();
        if (!primaryStack_->push32(kGuestMainExecutableReturnAddress32)) {
            return failure(
                initialState, cpu::StopReason::stackFault,
                "Could not place the process return continuation on the guest stack");
        }
        initialState.registers[
            static_cast<std::size_t>(cpu::Register32::esp)] =
            primaryStack_->stackPointer();

        auto execution = run32WithApiDispatch(
            *memory_, *primaryStack_, executableRegions, initialState,
            dispatcher_, kGuestMainExecutableReturnAddress32,
            instructionLimit);
        std::uint64_t totalInstructions = execution.instructionsExecuted;

        // Convert interpreter access violations into bounded x86 SEH dispatch.
        // Exception packets live in the process heap, never on the guest stack.
        while (execution.reason == cpu::StopReason::memoryAccessViolation &&
               execution.memoryFault.has_value()) {
            if (totalInstructions >= instructionLimit) {
                execution.instructionsExecuted = totalInstructions;
                execution.reason = cpu::StopReason::instructionLimit;
                execution.error =
                    "Main executable instruction budget exhausted during SEH dispatch";
                return execution;
            }

            constexpr std::uint32_t kExceptionPacketBytes =
                static_cast<std::uint32_t>(
                    kGuestExceptionRecord32Size + kGuestContext32Size);
            const auto heapHandle = memoryManager_.processHeapHandle();
            std::uint32_t packetAddress = 0U;
            if (!memoryManager_.heapAlloc(
                    heapHandle, kHeapZeroMemory, kExceptionPacketBytes,
                    packetAddress)) {
                return failure(
                    execution.state, cpu::StopReason::apiDispatchFailed,
                    "Could not allocate guest memory for an SEH exception packet");
            }
            const auto releasePacket = [this, heapHandle, packetAddress]() {
                return memoryManager_.heapFree(heapHandle, 0U, packetAddress);
            };

            GuestExceptionPacket32 packet{};
            std::string packetError;
            const auto contextAddress =
                packetAddress + static_cast<std::uint32_t>(
                    kGuestExceptionRecord32Size);
            if (!buildGuestAccessViolationPacket32(
                    execution, *memory_, packetAddress, contextAddress,
                    packet, packetError)) {
                static_cast<void>(releasePacket());
                return failure(
                    execution.state, cpu::StopReason::apiDispatchFailed,
                    "Could not build the guest SEH packet: " + packetError);
            }

            const auto tebAddress = processEnvironment_.threadTebAddress(
                threadScheduler_.primaryThreadId());
            const auto chain = inspectGuestSehChain32(*memory_, tebAddress);
            if (!chain.valid()) {
                static_cast<void>(releasePacket());
                return failure(
                    execution.state, cpu::StopReason::apiDispatchFailed,
                    "Could not inspect the active guest SEH chain: " + chain.error);
            }


            struct SehDispatchOutcome {
                bool resumed{false};
                cpu::CpuState32 state{};
                cpu::StopReason reason{cpu::StopReason::memoryAccessViolation};
                bool hasMemoryFault{false};
                cpu::MemoryAccessFault32 memoryFault{};
                std::string error;
            };

            const auto readResumeContext =
                [this, &executableRegions, tebAddress](
                    const GuestExceptionPacket32& activePacket,
                    const cpu::CpuState32& faultState,
                    cpu::CpuState32& resumedState,
                    std::string& contextError) {
                    constexpr std::array<
                        std::pair<std::size_t, std::uint32_t>, 8U>
                        kContextRegisterOffsets{{
                            {static_cast<std::size_t>(cpu::Register32::edi), 156U},
                            {static_cast<std::size_t>(cpu::Register32::esi), 160U},
                            {static_cast<std::size_t>(cpu::Register32::ebx), 164U},
                            {static_cast<std::size_t>(cpu::Register32::edx), 168U},
                            {static_cast<std::size_t>(cpu::Register32::ecx), 172U},
                            {static_cast<std::size_t>(cpu::Register32::eax), 176U},
                            {static_cast<std::size_t>(cpu::Register32::ebp), 180U},
                            {static_cast<std::size_t>(cpu::Register32::esp), 196U}
                        }};
                    resumedState = faultState;
                    for (const auto& [registerIndex, offset] :
                         kContextRegisterOffsets) {
                        std::uint32_t value = 0U;
                        if (!memory_->read32(
                                activePacket.contextAddress + offset, value)) {
                            contextError =
                                "The guest SEH handler left an unreadable x86 CONTEXT register";
                            return false;
                        }
                        resumedState.registers[registerIndex] = value;
                    }

                    std::uint32_t resumedEip = 0U;
                    std::uint32_t resumedEflags = 0U;
                    if (!memory_->read32(
                            activePacket.contextAddress + 184U, resumedEip) ||
                        !memory_->read32(
                            activePacket.contextAddress + 192U, resumedEflags)) {
                        contextError =
                            "The guest SEH handler left an unreadable x86 CONTEXT control state";
                        return false;
                    }

                    const auto resumedEsp = resumedState.registers[
                        static_cast<std::size_t>(cpu::Register32::esp)];
                    const bool executableResume = std::any_of(
                        executableRegions.begin(), executableRegions.end(),
                        [resumedEip](const GuestCodeRegion32& region) {
                            const auto end =
                                static_cast<std::uint64_t>(region.base) +
                                region.size;
                            return region.size != 0U &&
                                resumedEip >= region.base &&
                                static_cast<std::uint64_t>(resumedEip) < end;
                        });
                    if (!executableResume ||
                        !memory_->canExecute(resumedEip, 1U) ||
                        resumedEsp < primaryStack_->base() ||
                        resumedEsp > primaryStack_->top() ||
                        (resumedEsp & 3U) != 0U ||
                        !primaryStack_->setStackPointer(resumedEsp)) {
                        contextError =
                            "The guest SEH handler supplied an invalid CONTEXT resume address or stack";
                        return false;
                    }

                    constexpr std::uint32_t kRestorableEflags =
                        cpu::flags::carry | cpu::flags::parity |
                        cpu::flags::auxiliaryCarry | cpu::flags::zero |
                        cpu::flags::sign | cpu::flags::overflow;
                    resumedState.eip = resumedEip;
                    resumedState.eflags =
                        (resumedEflags & kRestorableEflags) |
                        cpu::flags::reserved;
                    resumedState.fsBase = tebAddress;
                    contextError.clear();
                    return true;
                };

            const auto dispatchException =
                [&](auto&& self,
                    const GuestExceptionPacket32& activePacket,
                    std::size_t firstFrameIndex,
                    const cpu::CpuState32& faultState,
                    const cpu::MemoryAccessFault32& activeFault,
                    std::size_t recordDepth) -> SehDispatchOutcome {
                    const auto failure = [](
                        cpu::StopReason reason,
                        const cpu::CpuState32& state,
                        const cpu::MemoryAccessFault32* memoryFault,
                        std::string message) {
                        SehDispatchOutcome result{};
                        result.reason = reason;
                        result.state = state;
                        result.error = std::move(message);
                        if (memoryFault != nullptr) {
                            result.hasMemoryFault = true;
                            result.memoryFault = *memoryFault;
                        }
                        return result;
                    };

                    if (firstFrameIndex > chain.frameCount) {
                        return failure(
                            cpu::StopReason::apiDispatchFailed, faultState,
                            &activeFault,
                            "The nested SEH dispatcher received an invalid frame index");
                    }

                    constexpr auto kExceptionFlagsOffset = 4U;
                    std::uint32_t exceptionFlags = 0U;
                    if (activePacket.exceptionRecordAddress >
                            std::numeric_limits<std::uint32_t>::max() -
                                kExceptionFlagsOffset ||
                        !memory_->canWrite(
                            activePacket.exceptionRecordAddress +
                                kExceptionFlagsOffset,
                            sizeof(std::uint32_t)) ||
                        !memory_->read32(
                            activePacket.exceptionRecordAddress +
                                kExceptionFlagsOffset,
                            exceptionFlags)) {
                        return failure(
                            cpu::StopReason::apiDispatchFailed, faultState,
                            nullptr,
                            "The active EXCEPTION_RECORD flags are not writable");
                    }
                    const bool packetIsNested =
                        (exceptionFlags &
                         kGuestExceptionNestedCallFlag32) != 0U;
                    auto exceptionFlagsWithoutNested =
                        exceptionFlags & ~kGuestExceptionNestedCallFlag32;
                    // ExceptionNestedException returns a registration frame
                    // that bounds how long EXCEPTION_NESTED_CALL is visible.
                    auto nestedBoundaryIndex = chain.frameCount;

                    for (std::size_t frameIndex = firstFrameIndex;
                         frameIndex < chain.frameCount; ++frameIndex) {
                        if (totalInstructions >= instructionLimit) {
                            return failure(
                                cpu::StopReason::instructionLimit, faultState,
                                nullptr,
                                "The global instruction budget was exhausted during nested SEH dispatch");
                        }

                        const auto remaining =
                            instructionLimit - totalInstructions;
                        const auto handlerLimit = std::min(
                            remaining,
                            kGuestSehHandlerMaximumInstructionLimit32);
                        const bool nestedCallActive = packetIsNested ||
                            nestedBoundaryIndex != chain.frameCount;
                        const auto visibleExceptionFlags =
                            exceptionFlagsWithoutNested |
                            (nestedCallActive
                                ? kGuestExceptionNestedCallFlag32
                                : 0U);
                        if (!memory_->write32(
                                activePacket.exceptionRecordAddress +
                                    kExceptionFlagsOffset,
                                visibleExceptionFlags)) {
                            return failure(
                                cpu::StopReason::apiDispatchFailed, faultState,
                                nullptr,
                                "Could not publish EXCEPTION_NESTED_CALL state");
                        }
                        auto invocation = invokeGuestSehHandler32(
                            *memory_, *primaryStack_, tebAddress,
                            chain.frames[frameIndex], activePacket,
                            executableRegions, faultState, dispatcher_,
                            handlerLimit);
                        totalInstructions += invocation.instructionsExecuted;

                        // A handler fault becomes a child exception packet.
                        // Search starts after the frame whose handler faulted.
                        while (invocation.status ==
                                   GuestSehHandlerInvokeStatus32::guestMemoryFault &&
                               invocation.memoryFault.has_value() &&
                               invocation.interruptedState.has_value()) {
                            const auto interruptedState =
                                *invocation.interruptedState;
                            const auto interruptedEsp = interruptedState.registers[
                                static_cast<std::size_t>(cpu::Register32::esp)];
                            const auto interruptedOriginalStack =
                                static_cast<std::uint64_t>(
                                    invocation.dispatcherStateAddress) + 4U;

                            if (recordDepth >=
                                    kGuestExceptionMaximumNestedRecords32 ||
                                frameIndex + 1U >= chain.frameCount) {
                                if (interruptedOriginalStack <=
                                        std::numeric_limits<std::uint32_t>::max()) {
                                    static_cast<void>(primaryStack_->setStackPointer(
                                        static_cast<std::uint32_t>(
                                            interruptedOriginalStack)));
                                }
                                return failure(
                                    cpu::StopReason::memoryAccessViolation,
                                    interruptedState, &*invocation.memoryFault,
                                    recordDepth >=
                                            kGuestExceptionMaximumNestedRecords32
                                        ? "Nested SEH exception depth limit reached"
                                        : "Nested guest memory access violation is unhandled: no outer SEH frame remains");
                            }

                            constexpr std::uint32_t kNestedPacketBytes =
                                static_cast<std::uint32_t>(
                                    kGuestExceptionRecord32Size +
                                    kGuestContext32Size);
                            const auto heapHandle =
                                memoryManager_.processHeapHandle();
                            std::uint32_t nestedPacketAddress = 0U;
                            if (!memoryManager_.heapAlloc(
                                    heapHandle, kHeapZeroMemory,
                                    kNestedPacketBytes,
                                    nestedPacketAddress)) {
                                if (interruptedOriginalStack <=
                                        std::numeric_limits<std::uint32_t>::max()) {
                                    static_cast<void>(primaryStack_->setStackPointer(
                                        static_cast<std::uint32_t>(
                                            interruptedOriginalStack)));
                                }
                                return failure(
                                    cpu::StopReason::apiDispatchFailed,
                                    interruptedState, nullptr,
                                    "Could not allocate guest memory for a nested SEH packet");
                            }

                            const auto releaseNestedPacket = [this, heapHandle,
                                nestedPacketAddress]() {
                                return memoryManager_.heapFree(
                                    heapHandle, 0U, nestedPacketAddress);
                            };

                            cpu::ExecutionResult nestedFaultExecution{};
                            nestedFaultExecution.state = interruptedState;
                            nestedFaultExecution.reason =
                                cpu::StopReason::memoryAccessViolation;
                            nestedFaultExecution.memoryFault =
                                invocation.memoryFault;

                            GuestExceptionPacket32 nestedPacket{};
                            std::string nestedPacketError;
                            const auto nestedContextAddress =
                                nestedPacketAddress +
                                static_cast<std::uint32_t>(
                                    kGuestExceptionRecord32Size);
                            if (!buildGuestNestedAccessViolationPacket32(
                                    nestedFaultExecution, *memory_,
                                    nestedPacketAddress,
                                    nestedContextAddress, activePacket,
                                    nestedPacket, nestedPacketError)) {
                                static_cast<void>(releaseNestedPacket());
                                if (interruptedOriginalStack <=
                                        std::numeric_limits<std::uint32_t>::max()) {
                                    static_cast<void>(primaryStack_->setStackPointer(
                                        static_cast<std::uint32_t>(
                                            interruptedOriginalStack)));
                                }
                                return failure(
                                    cpu::StopReason::apiDispatchFailed,
                                    interruptedState, nullptr,
                                    "Could not build nested guest exception packet: " +
                                        nestedPacketError);
                            }

                            if (!primaryStack_->setStackPointer(interruptedEsp)) {
                                static_cast<void>(releaseNestedPacket());
                                if (interruptedOriginalStack <=
                                        std::numeric_limits<std::uint32_t>::max()) {
                                    static_cast<void>(primaryStack_->setStackPointer(
                                        static_cast<std::uint32_t>(
                                            interruptedOriginalStack)));
                                }
                                return failure(
                                    cpu::StopReason::stackFault,
                                    interruptedState, nullptr,
                                    "Could not restore the interrupted SEH handler stack for nested dispatch");
                            }

                            const auto nestedOutcome = self(
                                self, nestedPacket, frameIndex + 1U,
                                interruptedState, *invocation.memoryFault,
                                recordDepth + 1U);
                            static_cast<void>(releaseNestedPacket());
                            if (!nestedOutcome.resumed) {
                                if (interruptedOriginalStack <=
                                        std::numeric_limits<std::uint32_t>::max()) {
                                    static_cast<void>(primaryStack_->setStackPointer(
                                        static_cast<std::uint32_t>(
                                            interruptedOriginalStack)));
                                }
                                return nestedOutcome;
                            }

                            if (totalInstructions >= instructionLimit) {
                                if (interruptedOriginalStack <=
                                        std::numeric_limits<std::uint32_t>::max()) {
                                    static_cast<void>(primaryStack_->setStackPointer(
                                        static_cast<std::uint32_t>(
                                            interruptedOriginalStack)));
                                }
                                return failure(
                                    cpu::StopReason::instructionLimit,
                                    interruptedState, nullptr,
                                    "The global instruction budget was exhausted before resuming a nested SEH handler");
                            }

                            const auto resumeLimit = std::min(
                                instructionLimit - totalInstructions,
                                kGuestSehHandlerMaximumInstructionLimit32);
                            invocation = resumeGuestSehHandler32(
                                *memory_, *primaryStack_, tebAddress,
                                invocation, nestedOutcome.state,
                                executableRegions, dispatcher_, resumeLimit);
                            totalInstructions += invocation.instructionsExecuted;
                        }

                        if (!invocation.succeeded()) {
                            return failure(
                                invocation.status ==
                                        GuestSehHandlerInvokeStatus32::instructionLimit
                                    ? cpu::StopReason::instructionLimit
                                    : cpu::StopReason::apiDispatchFailed,
                                invocation.state, nullptr,
                                "Guest SEH handler invocation failed: " +
                                    invocation.error);
                        }
                        if (!memory_->read32(
                                activePacket.exceptionRecordAddress +
                                    kExceptionFlagsOffset,
                                exceptionFlags)) {
                            return failure(
                                cpu::StopReason::apiDispatchFailed,
                                invocation.state, nullptr,
                                "The SEH handler corrupted its EXCEPTION_RECORD flags");
                        }
                        exceptionFlagsWithoutNested =
                            exceptionFlags & ~kGuestExceptionNestedCallFlag32;
                        if (nestedBoundaryIndex == frameIndex) {
                            nestedBoundaryIndex = chain.frameCount;
                        }

                        if (invocation.disposition ==
                            GuestSehHandlerDisposition32::nestedException) {
                            std::size_t boundaryIndex = chain.frameCount;
                            for (std::size_t candidate = frameIndex + 1U;
                                 candidate < chain.frameCount; ++candidate) {
                                if (chain.frames[candidate].frameAddress ==
                                    invocation.dispatcherValue) {
                                    boundaryIndex = candidate;
                                    break;
                                }
                            }
                            if (boundaryIndex == chain.frameCount) {
                                return failure(
                                    cpu::StopReason::apiDispatchFailed,
                                    invocation.state, nullptr,
                                    "ExceptionNestedException returned a dispatcher frame outside the remaining active SEH chain");
                            }
                            if (nestedBoundaryIndex == chain.frameCount ||
                                boundaryIndex > nestedBoundaryIndex) {
                                nestedBoundaryIndex = boundaryIndex;
                            }
                            continue;
                        }
                        if (invocation.disposition ==
                            GuestSehHandlerDisposition32::continueSearch) {
                            continue;
                        }
                        if (invocation.disposition !=
                            GuestSehHandlerDisposition32::continueExecution) {
                            return failure(
                                cpu::StopReason::apiDispatchFailed,
                                invocation.state, nullptr,
                                "ExceptionCollidedUnwind is valid only during an SEH unwind");
                        }

                        cpu::CpuState32 resumedState{};
                        std::string contextError;
                        if (!readResumeContext(
                                activePacket, faultState,
                                resumedState, contextError)) {
                            return failure(
                                cpu::StopReason::apiDispatchFailed,
                                faultState, nullptr, contextError);
                        }

                        SehDispatchOutcome result{};
                        result.resumed = true;
                        result.state = resumedState;
                        result.error.clear();
                        return result;
                    }

                    return failure(
                        cpu::StopReason::memoryAccessViolation,
                        faultState, &activeFault,
                        "Unhandled guest access violation: no SEH frame resumed execution");
                };

            const auto dispatchOutcome = dispatchException(
                dispatchException, packet, 0U, execution.state,
                *execution.memoryFault, 1U);
            static_cast<void>(releasePacket());
            if (!dispatchOutcome.resumed) {
                execution.state = dispatchOutcome.state;
                execution.reason = dispatchOutcome.reason;
                execution.error = dispatchOutcome.error;
                if (dispatchOutcome.hasMemoryFault) {
                    execution.memoryFault = dispatchOutcome.memoryFault;
                } else {
                    execution.memoryFault.reset();
                }
                execution.instructionsExecuted = totalInstructions;
                return execution;
            }

            execution.state = dispatchOutcome.state;
            execution.memoryFault.reset();
            execution.error.clear();
            const auto remainingInstructions =
                instructionLimit - totalInstructions;
            execution = run32WithApiDispatch(
                *memory_, *primaryStack_, executableRegions, execution.state,
                dispatcher_, kGuestMainExecutableReturnAddress32,
                remainingInstructions);
            totalInstructions += execution.instructionsExecuted;
        }
        execution.instructionsExecuted = totalInstructions;
        if (!execution.completed()) {
            return execution;
        }

        if (dispatcher_.processTerminationRequested()) {
            if (execution.state.eip != kGuestApiProcessExitAddress) {
                return failure(
                    execution.state, cpu::StopReason::invalidState,
                    "Process termination completed at an unexpected guest address");
            }
            return execution;
        }

        if (execution.state.eip != kGuestMainExecutableReturnAddress32 ||
            primaryStack_->stackPointer() != savedStackPointer) {
            return failure(
                execution.state, cpu::StopReason::stackFault,
                "Main executable did not return through its process continuation");
        }
        return execution;
    } catch (...) {
        return failure(
            {}, cpu::StopReason::invalidState,
            "Could not prepare bounded main executable execution");
    }
}

bool GuestProcessRuntime32::releaseMainExecutableDependencies(
    GuestProcessAddressSpace32& addressSpace,
    std::uint32_t& error) {
    error = 0U;
    if (!initialized_ || memory_ == nullptr ||
        &addressSpace.memory() != memory_ ||
        addressSpace.primaryStack() != primaryStack_) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }
    if (!mainTlsAttachedThreads_.empty()) {
        if (!dispatcher_.processTerminationRequested()) {
            error = kWin32ErrorBusy;
            return false;
        }
        // Process shutdown does not send per-thread detach notifications.
        mainTlsAttachedThreads_.clear();
    }
    if (!runMainTlsCallbacks(
            addressSpace, kDllProcessDetach,
            threadScheduler_.primaryThreadId(), error)) {
        return false;
    }
    if (!addressSpace.releaseImportedDependencies(
            moduleManager_, error)) {
        return false;
    }
    if (!staticTlsManager_.unregisterModule(
            addressSpace.mainImage().imageBase, error)) {
        return false;
    }
    if (mainExecutableAddressSpace_ == &addressSpace) {
        mainExecutableAddressSpace_ = nullptr;
    }
    return true;
}

bool GuestProcessRuntime32::initialized() const noexcept {
    return initialized_;
}

const std::string& GuestProcessRuntime32::initializationError() const noexcept {
    return initializationError_;
}

std::size_t GuestProcessRuntime32::registeredApiCount() const noexcept {
    return registeredApiCount_;
}

std::uint32_t GuestProcessRuntime32::loaderDataRefreshError() const noexcept {
    return loaderDataRefreshError_;
}

ApiRegistry& GuestProcessRuntime32::apiRegistry() noexcept {
    return registry_;
}

const ApiRegistry& GuestProcessRuntime32::apiRegistry() const noexcept {
    return registry_;
}

GuestApiDispatcher& GuestProcessRuntime32::dispatcher() noexcept {
    return dispatcher_;
}

const GuestApiDispatcher& GuestProcessRuntime32::dispatcher() const noexcept {
    return dispatcher_;
}

Win32ApiEnvironment& GuestProcessRuntime32::environment() noexcept {
    return environment_;
}

const Win32ApiEnvironment& GuestProcessRuntime32::environment() const noexcept {
    return environment_;
}

GuestMemoryManager& GuestProcessRuntime32::memoryManager() noexcept {
    return memoryManager_;
}

GuestSyncObjectManager& GuestProcessRuntime32::syncObjects() noexcept {
    return syncObjects_;
}

GuestProcessManager32& GuestProcessRuntime32::processManager() noexcept {
    return processManager_;
}

GuestThreadScheduler32& GuestProcessRuntime32::threadScheduler() noexcept {
    return threadScheduler_;
}

GuestModuleManager& GuestProcessRuntime32::moduleManager() noexcept {
    return moduleManager_;
}

GuestProcessEnvironment32&
GuestProcessRuntime32::processEnvironment() noexcept {
    return processEnvironment_;
}

const GuestProcessEnvironment32&
GuestProcessRuntime32::processEnvironment() const noexcept {
    return processEnvironment_;
}

} // namespace wincompat::runtime
