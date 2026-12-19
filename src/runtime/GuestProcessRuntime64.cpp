#include "wincompat/runtime/GuestProcessRuntime64.hpp"

#include "wincompat/pe/PEImage.hpp"
#include "wincompat/runtime/GuestProcessEnvironment64.hpp"
#include "wincompat/runtime/GuestTlsStorage64.hpp"
#include "wincompat/runtime/Win32FileApi64.hpp"
#include "wincompat/runtime/Win32CrtApi64.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <limits>
#include <utility>

namespace wincompat::runtime {

GuestProcessRuntime64::GuestProcessRuntime64(
    cpu::Memory64& memory,
    VirtualFileSystem& fileSystem,
    const GuestProcessRuntimeOptions64& options)
    : options_(options), memory_(&memory), fileSystem_(&fileSystem),
      environment_(options.processId, options.primaryThreadId),
      moduleManager_(memory, fileSystem, registry_),
      memoryManager_(memory) {
    options_.bootstrap.processId = options.processId;
    options_.bootstrap.threadId = options.primaryThreadId;
}

GuestProcessRuntime64::~GuestProcessRuntime64() {
    // Do not run guest callbacks from a C++ destructor. The host must call
    // shutdown() while it can still observe and handle a failure result.
}

bool GuestProcessRuntime64::fail(std::string message) {
    moduleManager_.clearMainExecutable();
    error_ = std::move(message);
    state_ = GuestProcessRuntimeState64::failed;
    return false;
}

bool GuestProcessRuntime64::initialize() {
    if (state_ != GuestProcessRuntimeState64::uninitialized) {
        return state_ == GuestProcessRuntimeState64::initialized;
    }
    if (memory_ == nullptr || fileSystem_ == nullptr ||
        options_.processId == 0U || options_.primaryThreadId == 0U) {
        return fail("The x64 process runtime requires valid host resources and IDs");
    }
    const auto installed = registerCoreWin32Apis64(
        registry_, dispatcher_, *memory_, environment_,
        options_.coreThunkBase, static_cast<std::size_t>(-1), &memoryManager_);
    if (!installed.success) {
        return fail("Core x64 Win32 API installation failed: " + installed.error);
    }
    registeredApiCount_ += installed.apiCount;
    coreThunksMapped_ = true;
    const auto moduleApis = registerModuleWin32Apis64(
        registry_, dispatcher_, *memory_, environment_, moduleManager_,
        options_.moduleThunkBase);
    if (!moduleApis.success) {
        std::string cleanupError;
        static_cast<void>(releaseApiSurface(cleanupError));
        return fail("x64 module API installation failed: " + moduleApis.error +
            (cleanupError.empty() ? std::string{} : "; cleanup also failed: " + cleanupError));
    }
    registeredApiCount_ += moduleApis.apiCount;
    moduleThunksMapped_ = true;
    const auto memoryApis = registerMemoryWin32Apis64(
        registry_, dispatcher_, *memory_, environment_, memoryManager_,
        options_.memoryThunkBase);
    if (!memoryApis.success) {
        std::string cleanupError;
        static_cast<void>(releaseApiSurface(cleanupError));
        return fail("x64 memory API installation failed: " + memoryApis.error +
            (cleanupError.empty() ? std::string{} : "; cleanup also failed: " + cleanupError));
    }
    registeredApiCount_ += memoryApis.apiCount;
    memoryThunksMapped_ = true;
    crtExecutionContext_.codeRegions = &codeRegions_;
    guiExecutionContext_.codeRegions = &codeRegions_;
    guiExecutionContext_.exitAddress = &bootstrap_.exitAddress;
    const auto guiApis = registerGuiWin32Apis64(
        registry_, dispatcher_, *memory_, environment_, guiBridge_,
        options_.guiThunkBase, &guiExecutionContext_);
    if (!guiApis.success) {
        std::string cleanupError;
        static_cast<void>(releaseApiSurface(cleanupError));
        return fail("x64 GUI API installation failed: " + guiApis.error +
            (cleanupError.empty() ? std::string{} : "; cleanup also failed: " + cleanupError));
    }
    registeredApiCount_ += guiApis.apiCount;
    guiThunksMapped_ = true;
    const auto threadApis = registerThreadWin32Apis64(
        registry_, dispatcher_, *memory_, environment_,
        GuestThreadSchedulerProvider64{
            [this]() { return scheduler_.get(); }},
        options_.threadThunkBase, static_cast<std::size_t>(-1), fileSystem_);
    if (!threadApis.success) {
        std::string cleanupError;
        static_cast<void>(releaseApiSurface(cleanupError));
        return fail("x64 thread API installation failed: " + threadApis.error +
            (cleanupError.empty() ? std::string{} : "; cleanup also failed: " + cleanupError));
    }
    registeredApiCount_ += threadApis.apiCount;
    threadThunksMapped_ = true;
    const auto fileApis = registerFileWin32Apis64(
        registry_, dispatcher_, *memory_, environment_, *fileSystem_,
        options_.fileThunkBase);
    if (!fileApis.success) {
        std::string cleanupError;
        static_cast<void>(releaseApiSurface(cleanupError));
        return fail("x64 file API installation failed: " + fileApis.error +
            (cleanupError.empty() ? std::string{} : "; cleanup also failed: " + cleanupError));
    }
    registeredApiCount_ += fileApis.apiCount;
    fileThunksMapped_ = true;
    const auto crtApis = registerCrtWin32Apis64(
        registry_, dispatcher_, *memory_, environment_, memoryManager_,
        options_.crtThunkBase, &crtExecutionContext_);
    if (!crtApis.success) {
        std::string cleanupError;
        static_cast<void>(releaseApiSurface(cleanupError));
        return fail("x64 C runtime API installation failed: " + crtApis.error +
            (cleanupError.empty() ? std::string{} : "; cleanup also failed: " + cleanupError));
    }
    registeredApiCount_ += crtApis.apiCount;
    crtThunksMapped_ = true;
    crtDataMapped_ = true;

    // Register empty system-DLL namespaces so import binding can report the
    // exact unresolved symbols. These are diagnostic namespaces, not stubs:
    // no import is considered resolved until a real export is installed.
    constexpr std::array<std::string_view, 5U> diagnosticModules{
        "comdlg32.dll", "oleaut32.dll", "ole32.dll",
        "advapi32.dll", "shell32.dll"
    };
    for (const auto moduleName : diagnosticModules) {
        if (!registry_.registerModule(moduleName)) {
            std::string cleanupError;
            static_cast<void>(releaseApiSurface(cleanupError));
            return fail("Could not register diagnostic system-DLL namespace: " +
                std::string(moduleName) +
                (cleanupError.empty() ? std::string{} :
                    "; cleanup also failed: " + cleanupError));
        }
    }
    state_ = GuestProcessRuntimeState64::initialized;
    return true;
}

GuestProcessRuntimeLoadResult64 GuestProcessRuntime64::loadProcess(
    std::span<const std::uint8_t> executableFile,
    std::string_view executablePath,
    std::span<const std::string> commandLineArguments) {
    GuestProcessRuntimeLoadResult64 result{};
    if (state_ != GuestProcessRuntimeState64::initialized) {
        result.error = "Initialize the x64 process runtime before loading an image";
        return result;
    }
    if (executableFile.empty() || executablePath.empty()) {
        result.error = "The primary executable file and path are required";
        fail(result.error);
        return result;
    }
    constexpr std::uint64_t commandLineOffset =
        kCrtWin32Api64DataOffset + 0x100U;
    constexpr std::uint64_t wideCommandLineOffset =
        kCrtWin32Api64DataOffset + 0x200U;
    if (executablePath.size() >= kCrtWin32Api64DataBytes - 0x200U) {
        result.error = "The executable path exceeds the CRT command-line buffer";
        fail(result.error);
        return result;
    }
    std::vector<std::uint8_t> commandLineBytes;
    std::vector<std::uint8_t> wideCommandLineBytes;
    try {
        commandLineBytes.reserve(executablePath.size() + 1U);
        for (const char value : executablePath) {
            commandLineBytes.push_back(static_cast<std::uint8_t>(
                static_cast<unsigned char>(value)));
        }
        commandLineBytes.push_back(0U);
        const auto quoteArgument = [](std::string_view value) {
            const bool quote = value.empty() || value.find_first_of(" \t\n\v\"") != std::string_view::npos;
            if (!quote) return std::string(value);
            std::string result(1U, '"');
            for (const char ch : value) {
                if (ch == '"') result.push_back(static_cast<char>(92));
                result.push_back(ch);
            }
            result.push_back('"');
            return result;
        };
        std::string rawCommandLine = quoteArgument(executablePath);
        for (const auto& value : commandLineArguments) {
            rawCommandLine.push_back(' ');
            rawCommandLine += quoteArgument(value);
        }
        for (const auto& character : rawCommandLine) {
            const auto codepoint = static_cast<std::uint32_t>(character);
            wideCommandLineBytes.push_back(static_cast<std::uint8_t>(codepoint));
            wideCommandLineBytes.push_back(static_cast<std::uint8_t>(codepoint >> 8U));
        }
        wideCommandLineBytes.push_back(0U);
        wideCommandLineBytes.push_back(0U);
        if (wideCommandLineBytes.size() > kCrtWin32Api64DataBytes - 0x200U) {
            result.error = "The Windows command line exceeds the guest CRT data buffer";
            fail(result.error);
            return result;
        }
        crtExecutionContext_.executablePath.assign(executablePath);
        crtExecutionContext_.commandLineArguments.assign(
            commandLineArguments.begin(), commandLineArguments.end());
    } catch (...) {
        result.error = "Could not allocate the CRT command-line buffer";
        fail(result.error);
        return result;
    }
    if (!memory_->writeBytes(options_.crtThunkBase + commandLineOffset,
                             commandLineBytes) ||
        !memory_->writeBytes(options_.crtThunkBase + wideCommandLineOffset,
                             wideCommandLineBytes)) {
        result.error = "Could not publish the command line to the guest CRT";
        fail(result.error);
        return result;
    }
    environment_.setCommandLineAddress(
        options_.crtThunkBase + wideCommandLineOffset);

    bootstrap_ = bootstrapPE32PlusProcess(
        executableFile, executablePath, *memory_, moduleManager_,
        options_.bootstrap);
    if (!bootstrap_.valid) {
        result.error = bootstrap_.error.empty()
            ? "Could not bootstrap the PE32+ process image" : bootstrap_.error;
        fail(result.error);
        return result;
    }

    const auto processHeap = memoryManager_.processHeapHandle();
    if (processHeap == 0U || !memory_->write64(
            bootstrap_.pebBase + kGuestPeb64ProcessHeapOffset, processHeap)) {
        result.error = "Could not publish the x64 process heap in the PEB";
        fail(result.error);
        return result;
    }

    if (!environment_.bindThreadTebLastErrorSlot(
            options_.primaryThreadId, *memory_, bootstrap_.tebBase)) {
        result.error = "Could not bind the primary thread LastErrorValue to its TEB";
        fail(result.error);
        return result;
    }
    environment_.setThreadId(options_.primaryThreadId);

    const auto metadata = pe::loadMetadata(executableFile);
    if (!metadata.valid) {
        result.error = metadata.error;
        fail(result.error);
        return result;
    }
    const auto tls = pe::loadTlsDirectory64(executableFile, metadata.image);
    if (!tls.valid) {
        result.error = tls.error;
        fail(result.error);
        return result;
    }
    auto separator = executablePath.find_last_of("/\\");
    executable_.baseName = std::string(executablePath.substr(
        separator == std::string_view::npos ? 0U : separator + 1U));
    std::transform(executable_.baseName.begin(), executable_.baseName.end(),
        executable_.baseName.begin(), [](unsigned char value) {
            return static_cast<char>(std::tolower(value));
        });
    executable_.fullName = std::string(executablePath);
    executable_.imageBase = bootstrap_.image.imageBase;
    executable_.entryPoint = bootstrap_.image.entryPoint;
    executable_.imageSize = metadata.image.sizeOfImage;
    executable_.hasTlsDirectory = tls.present;
    if (tls.present) executable_.tlsDirectory = tls.tls;
    moduleManager_.registerMainExecutable(executable_);

    try {
        dependencyFirstDlls_ = moduleManager_.snapshotInitializationOrder();
        moduleTlsLayout_.clear();
        moduleTlsLayout_.reserve(dependencyFirstDlls_.size() + 1U);
        moduleTlsLayout_.push_back(GuestTlsModuleLayout64{
            executable_.baseName, executable_.imageBase,
            executable_.hasTlsDirectory, executable_.tlsDirectory});
        for (const auto& dll : dependencyFirstDlls_) {
            moduleTlsLayout_.push_back(GuestTlsModuleLayout64{
                dll.baseName, dll.imageBase,
                dll.hasTlsDirectory, dll.tlsDirectory});
        }
        codeRegions_ = bootstrap_.codeRegions;
        const auto dllRegions = moduleManager_.snapshotExecutableRegions();
        for (const auto& region : dllRegions) {
            const auto duplicate = std::find_if(
                codeRegions_.begin(), codeRegions_.end(),
                [&region](const GuestCodeRegion64& existing) {
                    return existing.base == region.base &&
                           existing.size == region.size;
                });
            if (duplicate == codeRegions_.end()) codeRegions_.push_back(region);
        }

        crtExecutionContext_.tebBase = bootstrap_.tebBase;
        crtExecutionContext_.stackBase = options_.crtInvocationStackBase;
        crtExecutionContext_.stackSize = options_.crtInvocationStackSize;
        crtExecutionContext_.exitAddress = bootstrap_.exitAddress;
        crtExecutionContext_.instructionLimit = options_.guestInitializationInstructionLimit;

        scheduler_ = std::make_unique<GuestThreadScheduler64>(
            *memory_, dispatcher_, codeRegions_, bootstrap_.exitAddress,
            options_.primaryThreadId, options_.workerStackSize,
            options_.firstWorkerStackBase);
        if (!scheduler_->valid()) {
            result.error = "Could not initialize x64 worker scheduler: " +
                scheduler_->initializationError();
            fail(result.error);
            return result;
        }
        scheduler_->setCurrentThreadContextChangedCallback(
            [this](std::uint32_t id, std::uint64_t gsBase) {
                environment_.setThreadId(id);
                static_cast<void>(environment_.bindThreadTebLastErrorSlot(
                    id, *memory_, gsBase));
            });

        threadTls_ = std::make_unique<GuestThreadTlsSchedulerAdapter64>(
            *memory_, moduleTlsLayout_, dependencyFirstDlls_, executable_,
            codeRegions_, dispatcher_, bootstrap_.exitAddress,
            options_.processId, bootstrap_.pebBase,
            options_.tebMinimumAddress, options_.tebMaximumAddressExclusive,
            options_.tlsMinimumAddress, options_.tlsMaximumAddressExclusive);
        threadTls_->bind(*scheduler_);

        auto startup = processStartup_.initializeFromImage(
            *memory_, bootstrap_, executableFile, executablePath, moduleManager_,
            options_.tlsMinimumAddress, options_.tlsMaximumAddressExclusive,
            dispatcher_, bootstrap_.stackBase, bootstrap_.stackSize,
            bootstrap_.exitAddress, options_.guestInitializationInstructionLimit);
        if (!startup.success) {
            result.error = startup.error.empty()
                ? "Could not initialize x64 DLL and TLS process state" : startup.error;
            fail(result.error);
            return result;
        }
        startup_ = std::move(startup);

        execution_ = std::make_unique<GuestProcessExecutionSession64>(startup_);
        if (!execution_->valid()) {
            result.error = "Could not create the primary x64 execution session";
            fail(result.error);
            return result;
        }
        coordinator_ = std::make_unique<GuestProcessThreadCoordinator64>(
            *execution_, *scheduler_, *memory_, codeRegions_, dispatcher_,
            bootstrap_.exitAddress);
    } catch (...) {
        result.error = "Could not allocate x64 process execution state";
        fail(result.error);
        return result;
    }

    state_ = GuestProcessRuntimeState64::running;
    result.success = true;
    result.bootstrap = bootstrap_;
    return result;
}

GuestProcessCoordinatorStep64 GuestProcessRuntime64::runNextQuantum(
    std::uint64_t instructionBudget) {
    GuestProcessCoordinatorStep64 result{};
    if (state_ != GuestProcessRuntimeState64::running ||
        coordinator_ == nullptr) {
        result.error = "The x64 process runtime is not in the running state";
        return result;
    }
    result = coordinator_->runNextQuantum(instructionBudget);
    if (!result.error.empty()) {
        error_ = result.error;
        return result;
    }
    if (result.primary.state == GuestProcessExecutionState64::completed &&
        scheduler_ != nullptr && scheduler_->threadCount() == 0U) {
        state_ = GuestProcessRuntimeState64::completed;
    }
    return result;
}

bool GuestProcessRuntime64::advanceVirtualTime(
    std::uint64_t elapsedMilliseconds) noexcept {
    return coordinator_ != nullptr &&
        coordinator_->advanceVirtualTime(elapsedMilliseconds);
}

GuestProcessLifecycleResult64 GuestProcessRuntime64::shutdown(
    bool processTerminating) {
    GuestProcessLifecycleResult64 result{};
    if (state_ == GuestProcessRuntimeState64::released) {
        result.success = true;
        result.state = GuestProcessLifecycleState64::released;
        return result;
    }
    // A failed load can leave a partially prepared image or dependency set,
    // but no process callbacks need to run unless startup completed.
    if (coordinator_ == nullptr) {
        std::string shutdownError;
        if (scheduler_ != nullptr && !scheduler_->shutdown(shutdownError)) {
            result.error = shutdownError.empty()
                ? "Could not stop the partially initialized x64 scheduler"
                : shutdownError;
            result.state = GuestProcessLifecycleState64::failed;
            error_ = result.error;
            state_ = GuestProcessRuntimeState64::failed;
            return result;
        }
        if (threadTls_ != nullptr && !threadTls_->shutdown(shutdownError)) {
            result.error = shutdownError.empty()
                ? "Could not release partially initialized x64 thread TLS state"
                : shutdownError;
            result.state = GuestProcessLifecycleState64::failed;
            error_ = result.error;
            state_ = GuestProcessRuntimeState64::failed;
            return result;
        }

        if (startup_.success &&
            processTeardown_.state() != GuestProcessTeardownState64::released) {
            if (dependencyFirstDlls_.empty()) {
                dependencyFirstDlls_ = moduleManager_.snapshotInitializationOrder();
            }
            if (codeRegions_.empty()) {
                codeRegions_ = bootstrap_.codeRegions;
                const auto moduleRegions = moduleManager_.snapshotExecutableRegions();
                codeRegions_.insert(codeRegions_.end(),
                                    moduleRegions.begin(), moduleRegions.end());
            }
            const auto detached = processTeardown_.teardown(
                *memory_, startup_, dependencyFirstDlls_, executable_,
                codeRegions_, dispatcher_, bootstrap_.stackBase,
                bootstrap_.stackSize, bootstrap_.exitAddress, processTerminating);
            if (!detached.success) {
                result.error = detached.error.empty()
                    ? "Could not detach the partially initialized x64 process"
                    : detached.error;
                result.state = GuestProcessLifecycleState64::failed;
                error_ = result.error;
                state_ = GuestProcessRuntimeState64::failed;
                return result;
            }
        }

        std::string moduleError;
        if (!moduleManager_.unloadAllModules(moduleError)) {
            result.error = moduleError.empty()
                ? "Could not unload partially initialized PE32+ modules"
                : moduleError;
            result.state = GuestProcessLifecycleState64::failed;
            error_ = result.error;
            state_ = GuestProcessRuntimeState64::shuttingDown;
            return result;
        }
        if (bootstrap_.valid && !releaseGuestProcessBootstrap64(*memory_, bootstrap_)) {
            result.error = "Could not release partially initialized x64 process mappings";
            result.state = GuestProcessLifecycleState64::failed;
            error_ = result.error;
            state_ = GuestProcessRuntimeState64::shuttingDown;
            return result;
        }
        std::string apiError;
        if (!releaseApiSurface(apiError)) {
            result.error = apiError;
            result.state = GuestProcessLifecycleState64::active;
            error_ = apiError;
            state_ = GuestProcessRuntimeState64::shuttingDown;
            return result;
        }
        moduleManager_.clearMainExecutable();
        bootstrap_ = {};
        result.success = true;
        result.state = GuestProcessLifecycleState64::released;
        state_ = GuestProcessRuntimeState64::released;
        return result;
    }
    if (threadTls_ == nullptr || !startup_.success || !bootstrap_.valid) {
        result.error = "The x64 process has not reached a safely detachable state";
        result.state = GuestProcessLifecycleState64::failed;
        return result;
    }
    state_ = GuestProcessRuntimeState64::shuttingDown;
    result = lifecycle_.shutdown(
        *memory_, *coordinator_, *threadTls_, processTeardown_, startup_,
        moduleManager_, bootstrap_, executable_, dispatcher_,
        processTerminating);
    if (!result.success) {
        error_ = result.error;
        state_ = result.state == GuestProcessLifecycleState64::failed
            ? GuestProcessRuntimeState64::failed
            : GuestProcessRuntimeState64::shuttingDown;
        return result;
    }
    std::string apiError;
    if (!releaseApiSurface(apiError)) {
        result.success = false;
        result.error = apiError;
        error_ = apiError;
        state_ = GuestProcessRuntimeState64::shuttingDown;
        return result;
    }
    moduleManager_.clearMainExecutable();
    state_ = GuestProcessRuntimeState64::released;
    return result;
}

bool GuestProcessRuntime64::releaseApiSurface(std::string& error) {
    constexpr std::uint64_t thunkStride = 16U;
    const auto releaseRange = [this, &error](
        std::uint64_t base, std::size_t count, bool& mapped) {
        if (!mapped) return true;
        const auto bytes = static_cast<std::uint64_t>(count) * thunkStride;
        if (!memory_->unmap(base, bytes)) {
            error = "Could not unmap a process-owned x64 API thunk range";
            return false;
        }
        for (std::size_t index = 0U; index < count; ++index) {
            static_cast<void>(dispatcher_.unregisterHandler(
                base + static_cast<std::uint64_t>(index) * thunkStride));
        }
        mapped = false;
        return true;
    };
    if (crtDataMapped_ && !memory_->unmap(
            options_.crtThunkBase + kCrtWin32Api64DataOffset,
            kCrtWin32Api64DataBytes)) {
        error = "Could not unmap the process-owned x64 C runtime data range";
        return false;
    }
    crtDataMapped_ = false;
    if (!releaseRange(options_.threadThunkBase, kThreadWin32Api64Count,
                      threadThunksMapped_) ||
        !releaseRange(options_.crtThunkBase, kCrtWin32Api64Count,
                      crtThunksMapped_) ||
        !releaseRange(options_.fileThunkBase, kFileWin32Api64Count,
                      fileThunksMapped_) ||
        !releaseRange(options_.guiThunkBase, kGuiWin32Api64Count,
                      guiThunksMapped_) ||
        !releaseRange(options_.memoryThunkBase, kMemoryWin32Api64Count,
                      memoryThunksMapped_) ||
        !releaseRange(options_.moduleThunkBase, kModuleWin32Api64Count,
                      moduleThunksMapped_) ||
        !releaseRange(options_.coreThunkBase, kCoreWin32Api64Count,
                      coreThunksMapped_)) {
        return false;
    }
    if (!memoryManager_.release(error)) return false;
    if (!user32RegistryReleased_) {
        if (registry_.hasModule("user32.dll") &&
            !registry_.unregisterModule("user32.dll")) {
            error = "Could not unregister the process user32 API namespace";
            return false;
        }
        user32RegistryReleased_ = true;
    }
    if (!gdi32RegistryReleased_) {
        if (registry_.hasModule("gdi32.dll") &&
            !registry_.unregisterModule("gdi32.dll")) {
            error = "Could not unregister the process gdi32 API namespace";
            return false;
        }
        gdi32RegistryReleased_ = true;
    }
    if (!comctl32RegistryReleased_) {
        if (registry_.hasModule("comctl32.dll") &&
            !registry_.unregisterModule("comctl32.dll")) {
            error = "Could not unregister the process comctl32 API namespace";
            return false;
        }
        comctl32RegistryReleased_ = true;
    }
    if (registry_.hasModule("msvcrt.dll") &&
        !registry_.unregisterModule("msvcrt.dll")) {
        error = "Could not unregister the process msvcrt API namespace";
        return false;
    }
    constexpr std::array<std::string_view, 5U> diagnosticModules{
        "comdlg32.dll", "oleaut32.dll", "ole32.dll",
        "advapi32.dll", "shell32.dll"
    };
    for (const auto moduleName : diagnosticModules) {
        if (registry_.hasModule(moduleName) &&
            !registry_.unregisterModule(moduleName)) {
            error = "Could not unregister the process diagnostic API namespace: " +
                std::string(moduleName);
            return false;
        }
    }
    if (!kernel32RegistryReleased_) {
        if (registry_.hasModule("kernel32.dll") &&
            !registry_.unregisterModule("kernel32.dll")) {
            error = "Could not unregister the process kernel32 API namespace";
            return false;
        }
        kernel32RegistryReleased_ = true;
    }
    if (!kernelbaseRegistryReleased_) {
        if (registry_.hasModule("kernelbase.dll") &&
            !registry_.unregisterModule("kernelbase.dll")) {
            error = "Could not unregister the process kernelbase API namespace";
            return false;
        }
        kernelbaseRegistryReleased_ = true;
    }
    return true;
}

GuestProcessRuntimeState64 GuestProcessRuntime64::state() const noexcept {
    return state_;
}
const std::string& GuestProcessRuntime64::error() const noexcept { return error_; }
std::size_t GuestProcessRuntime64::registeredApiCount() const noexcept {
    return registeredApiCount_;
}
ApiRegistry& GuestProcessRuntime64::apiRegistry() noexcept { return registry_; }
GuestApiDispatcher64& GuestProcessRuntime64::dispatcher() noexcept { return dispatcher_; }
Win32ApiEnvironment64& GuestProcessRuntime64::environment() noexcept { return environment_; }
GuestModuleManager64& GuestProcessRuntime64::moduleManager() noexcept { return moduleManager_; }
platform::GuiBridge& GuestProcessRuntime64::guiBridge() noexcept { return guiBridge_; }
const GuestProcessBootstrapResult64& GuestProcessRuntime64::bootstrap() const noexcept {
    return bootstrap_;
}
const GuestProcessStartupResult64& GuestProcessRuntime64::startup() const noexcept {
    return startup_;
}

} // namespace wincompat::runtime
