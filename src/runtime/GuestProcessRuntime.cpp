#include "wincompat/runtime/GuestProcessRuntime.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace wincompat::runtime {
namespace {

constexpr std::uint32_t kWin32ErrorNotEnoughMemory = 8U;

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
        static_cast<void>(memoryManager_->heapFree(
            heapHandle_, 0U, address));
    }
}

bool GuestStaticTlsManager32::registerThread(
    std::uint32_t threadId,
    std::uint32_t tebAddress,
    std::uint32_t& error) {
    error = 0U;
    if (memory_ == nullptr || threadId == 0U || tebAddress == 0U ||
        !memory_->canWrite(
            tebAddress + kGuestTeb32ThreadLocalStoragePointerOffset, 4U)) {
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
                    static_cast<std::uint32_t>(module.initialData.size()),
                    block) ||
                !memory_->writeBytes(block, module.initialData) ||
                !memory_->write32(
                    thread.tlsArrayAddress +
                        static_cast<std::uint32_t>(slot * 4U),
                    block)) {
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
            tebAddress + kGuestTeb32ThreadLocalStoragePointerOffset,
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
            tebAddress + kGuestTeb32ThreadLocalStoragePointerOffset, 0U));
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
                kGuestTeb32ThreadLocalStoragePointerOffset,
            0U));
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
        static_cast<std::uint64_t>(imageBase) +
        directory.rawDataRva;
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
        pending.initialData.assign(
            static_cast<std::size_t>(totalSize64), 0U);
    } catch (...) {
        error = kGuestErrorNotEnoughMemory;
        return false;
    }
    if (directory.rawDataSize != 0U) {
        std::span<std::uint8_t> rawDestination(
            pending.initialData.data(), directory.rawDataSize);
        if (!memory_->readBytes(
                static_cast<std::uint32_t>(rawAddress64), rawDestination)) {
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
            if (thread != threads_.end()) {
                if (memory_ != nullptr && allocation.tlsArrayAddress != 0U) {
                    static_cast<void>(memory_->write32(
                        allocation.tlsArrayAddress +
                            static_cast<std::uint32_t>(freeSlot * 4U),
                        0U));
                }
            }
            releaseGuestBlock(allocation.blockAddress);
            if (allocation.createdArray) {
                if (thread != threads_.end()) {
                    if (memory_ != nullptr) {
                        static_cast<void>(memory_->write32(
                            thread->second.tebAddress +
                                kGuestTeb32ThreadLocalStoragePointerOffset,
                            0U));
                    }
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
    for (auto thread = threads_.begin(); thread != threads_.end();) {
        const auto id = thread->first;
        ++thread;
        releaseThread(id);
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
    const auto found = threads_.find(threadId);
    return found == threads_.end() ? 0U : found->second.tlsArrayAddress;
}

std::uint32_t GuestStaticTlsManager32::threadTlsBlockAddress(
    std::uint32_t threadId,
    std::uint32_t moduleImageBase) const noexcept {
    const auto thread = threads_.find(threadId);
    if (thread == threads_.end()) {
        return 0U;
    }
    const auto slot = std::find_if(
        modules_.begin(), modules_.end(),
        [moduleImageBase](const Module& module) {
            return module.active && module.imageBase == moduleImageBase;
        });
    if (slot == modules_.end()) {
        return 0U;
    }
    return thread->second.blocks[
        static_cast<std::size_t>(slot - modules_.begin())];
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
    moduleManager_.setModuleListChangedCallback(
        [this]() { refreshProcessLoaderData(); });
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

            try {
                std::uint32_t tebAddress = 0U;
                if (!processEnvironment_.createThreadTeb(
                        threadId, stackBase, stackTop, tebAddress, error)) {
                    processEnvironment_.releaseThreadTeb(threadId);
                    environment_.releaseThreadContext(threadId);
                    return false;
                }
                if (!staticTlsManager_.registerThread(
                        threadId, tebAddress, error)) {
                    processEnvironment_.releaseThreadTeb(threadId);
                    environment_.releaseThreadContext(threadId);
                    return false;
                }
                if (!threadScheduler_.setThreadFsBase(threadId, tebAddress)) {
                    processEnvironment_.releaseThreadTeb(threadId);
                    environment_.releaseThreadContext(threadId);
                    error = kGuestErrorInvalidParameter;
                    return false;
                }
                return true;
            } catch (...) {
                processEnvironment_.releaseThreadTeb(threadId);
                environment_.releaseThreadContext(threadId);
                error = kGuestErrorNotEnoughMemory;
                return false;
            }
        });
    threadScheduler_.setThreadTerminatedCallback(
        [this](std::uint32_t threadId) {
            staticTlsManager_.releaseThread(threadId);
            processEnvironment_.releaseThreadTeb(threadId);
            environment_.releaseThreadContext(threadId);
        });
    environment_.setLastErrorChangedCallback(
        [this](std::uint32_t threadId, std::uint32_t value) {
            static_cast<void>(
                processEnvironment_.setThreadLastError(threadId, value));
        });
}

GuestProcessRuntime32::~GuestProcessRuntime32() {
    moduleManager_.setModuleListChangedCallback({});
    threadScheduler_.setCurrentThreadChangedCallback({});
    threadScheduler_.setThreadCreatedCallback({});
    threadScheduler_.setThreadTerminatedCallback({});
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
            options_.dllEntryInstructionLimit)) {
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
        addressSpace.primaryStack() != primaryStack_) {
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
                "Could not initialize the main executable static TLS (Win32 error " +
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
        loaderDataRefreshError_ = 0U;
    } catch (...) {
        result.valid = false;
        result.error = "Could not prepare the guest PEB loader-module snapshot";
        return result;
    }
    return result;
}

GuestProcessExecutionResult32
GuestProcessRuntime32::runMainExecutable(
    GuestProcessAddressSpace32& addressSpace,
    std::uint64_t instructionLimit) {
    const auto failure = [](cpu::StopReason reason, const char* message) {
        GuestProcessExecutionResult32 result{};
        result.execution.reason = reason;
        result.execution.error = message;
        return result;
    };

    if (!initialized_ || memory_ == nullptr || primaryStack_ == nullptr ||
        &addressSpace.memory() != memory_ ||
        addressSpace.primaryStack() != primaryStack_ ||
        !addressSpace.executionReady() ||
        !processEnvironment_.initialized()) {
        return failure(
            cpu::StopReason::invalidState,
            "Main executable, imports, and process environment must be ready before execution");
    }
    if (mainExecutableExecutionAttempted_) {
        return failure(
            cpu::StopReason::invalidState,
            "The main executable entry point can be run only once per process runtime");
    }
    if (instructionLimit == 0U) {
        return failure(
            cpu::StopReason::invalidState,
            "Main executable instruction budget must be nonzero");
    }

    std::vector<GuestCodeRegion32> codeRegions;
    try {
        constexpr std::uint32_t kSectionMemoryExecute = 0x20000000U;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & kSectionMemoryExecute) != 0U &&
                section.mappedSize != 0U) {
                codeRegions.push_back(
                    GuestCodeRegion32{section.base, section.mappedSize});
            }
        }

        auto dependencyRegions = moduleManager_.snapshotExecutableCodeRegions();
        codeRegions.insert(
            codeRegions.end(), dependencyRegions.begin(), dependencyRegions.end());
    } catch (...) {
        return failure(
            cpu::StopReason::programTooLarge,
            "Could not allocate the bounded executable-region list");
    }
    if (codeRegions.empty() || codeRegions.size() > 4096U) {
        return failure(
            cpu::StopReason::invalidState,
            "The process has no supported executable guest-code regions");
    }

    auto& stack = *primaryStack_;
    if (!stack.setStackPointer(stack.top()) ||
        !stack.push32(kGuestProcessEntryReturnAddress32)) {
        return failure(
            cpu::StopReason::stackFault,
            "Could not prepare the main executable entry stack");
    }

    auto state = addressSpace.initialCpuState();
    state.registers[static_cast<std::size_t>(cpu::Register32::esp)] =
        stack.stackPointer();
    if (!prepareCpuStateForCurrentThread(state)) {
        return failure(
            cpu::StopReason::invalidState,
            "Could not bind the primary guest thread TEB to the x86 FS segment");
    }

    mainExecutableExecutionAttempted_ = true;
    GuestProcessExecutionResult32 result{};
    result.execution = run32WithApiDispatch(
        *memory_, stack, codeRegions, state, dispatcher_,
        kGuestProcessEntryReturnAddress32, instructionLimit);
    result.processTerminated = dispatcher_.processTerminationRequested();
    result.returnedFromEntryPoint =
        result.execution.completed() && !result.processTerminated &&
        result.execution.state.eip == kGuestProcessEntryReturnAddress32;
    result.exitCode = result.processTerminated
        ? dispatcher_.processExitCode()
        : result.execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::eax)];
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
    if (!addressSpace.releaseImportedDependencies(
            moduleManager_, error)) {
        return false;
    }
    if (!staticTlsManager_.unregisterModule(
            addressSpace.mainImage().imageBase, error)) {
        return false;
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
