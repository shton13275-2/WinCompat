#include "wincompat/runtime/GuestProcessStartup64.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <limits>
#include <utility>

namespace wincompat::runtime {

bool releaseGuestProcessTls64(
    cpu::Memory64& memory, GuestProcessStartupResult64& startup) {
    if (startup.tlsBlockBases.size() != startup.tlsBlockSizes.size()) {
        return false;
    }

    if (startup.tlsVectorBase != 0U) {
        std::uint64_t publishedVector = 0U;
        if (startup.tebBase == 0U ||
            !memory.read64(startup.tebBase + 0x58U, publishedVector)) {
            return false;
        }
        if (publishedVector == startup.tlsVectorBase &&
            !memory.write64(startup.tebBase + 0x58U, 0U)) {
            return false;
        }
    }

    for (std::size_t index = startup.tlsBlockBases.size(); index > 0U; --index) {
        const auto slot = index - 1U;
        if (!memory.unmap(startup.tlsBlockBases[slot],
                          startup.tlsBlockSizes[slot])) {
            return false;
        }
        startup.tlsBlockBases.erase(
            startup.tlsBlockBases.begin() + static_cast<std::ptrdiff_t>(slot));
        startup.tlsBlockSizes.erase(
            startup.tlsBlockSizes.begin() + static_cast<std::ptrdiff_t>(slot));
    }

    if (startup.tlsVectorBase != 0U) {
        if (startup.tlsVectorSize == 0U ||
            !memory.unmap(startup.tlsVectorBase, startup.tlsVectorSize)) {
            return false;
        }
    }

    startup.tlsVectorBase = 0U;
    startup.tlsVectorSize = 0U;
    startup.tebBase = 0U;
    startup.success = false;
    return true;
}

GuestProcessStartupResult64 GuestProcessStartup64::initialize(
    cpu::Memory64& memory,
    const GuestProcessBootstrapResult64& bootstrap,
    std::span<const GuestLoadedModuleInfo64> dependencyFirstDlls,
    const GuestLoadedModuleInfo64& executable,
    std::uint64_t tlsMinimumAddress,
    std::uint64_t tlsMaximumAddressExclusive,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t invocationStackBase,
    std::uint64_t invocationStackSize,
    std::uint64_t invocationExitAddress,
    std::uint64_t instructionLimit) {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != GuestProcessStartupState64::uninitialized) {
            GuestProcessStartupResult64 rejected{};
            rejected.error = state_ == GuestProcessStartupState64::initializing
                ? "Process startup initialization is already in progress"
                : state_ == GuestProcessStartupState64::ready
                    ? "Process startup initialization has already completed"
                    : "Process startup initialization previously failed";
            return rejected;
        }
        state_ = GuestProcessStartupState64::initializing;
    }

    GuestProcessStartupResult64 result{};
    const auto fail = [this, &result](std::string module,
                                      std::string message) {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            state_ = GuestProcessStartupState64::failed;
        }
        result.success = false;
        result.failedModule = std::move(module);
        result.error = std::move(message);
        return result;
    };

    if (!bootstrap.valid || bootstrap.image.imageBase == 0U ||
        bootstrap.image.entryPoint == 0U || executable.imageBase == 0U ||
        executable.entryPoint != bootstrap.image.entryPoint ||
        executable.baseName.empty() || bootstrap.tebBase == 0U ||
        codeRegions.empty()) {
        return fail(executable.baseName,
                    "Process bootstrap or primary executable metadata is invalid");
    }

    std::vector<GuestLoadedModuleInfo64> allModules;
    std::vector<GuestTlsModuleLayout64> layouts;
    try {
        allModules.reserve(dependencyFirstDlls.size() + 1U);
        layouts.reserve(dependencyFirstDlls.size() + 1U);
        // The primary EXE owns static TLS index zero. DLL indices follow it;
        // callback/DllMain execution order remains dependency-first below.
        allModules.push_back(executable);
        for (const auto& dll : dependencyFirstDlls) {
            if (dll.baseName.empty() || dll.imageBase == 0U ||
                dll.imageSize == 0U) {
                return fail(dll.baseName, "A DLL snapshot entry is invalid");
            }
            allModules.push_back(dll);
        }
        for (const auto& module : allModules) {
            layouts.push_back(GuestTlsModuleLayout64{
                module.baseName, module.imageBase, module.hasTlsDirectory,
                module.tlsDirectory});
        }
    } catch (...) {
        return fail({}, "Could not allocate process startup metadata");
    }

    auto storage = allocateGuestTlsStorage64(
        memory, layouts, tlsMinimumAddress, tlsMaximumAddressExclusive);
    if (!storage.valid) {
        return fail({}, storage.error);
    }

    const auto releaseStorage = [&]() {
        std::size_t blockIndex = 0U;
        for (const auto& module : allModules) {
            if (!module.hasTlsDirectory ||
                blockIndex >= storage.blockBases.size()) {
                continue;
            }
            const auto size =
                static_cast<std::uint64_t>(module.tlsDirectory.rawDataSize) +
                static_cast<std::uint64_t>(module.tlsDirectory.zeroFillSize);
            static_cast<void>(memory.unmap(
                storage.blockBases[blockIndex], size == 0U ? 1U : size));
            ++blockIndex;
        }
        const auto vectorSize = static_cast<std::uint64_t>(
            storage.blockBases.size()) * sizeof(std::uint64_t);
        if (storage.vectorBase != 0U && vectorSize != 0U) {
            static_cast<void>(memory.unmap(storage.vectorBase, vectorSize));
        }
        std::uint64_t published = 0U;
        if (storage.vectorBase != 0U &&
            memory.read64(bootstrap.tebBase + 0x58U, published) &&
            published == storage.vectorBase) {
            static_cast<void>(memory.write64(bootstrap.tebBase + 0x58U, 0U));
        }
    };

    struct AttachNotification {
        bool isDllMain{false};
        GuestLoadedModuleInfo64 dll;
        GuestTlsCallback64 tlsCallback;
    };
    std::vector<AttachNotification> completedNotifications;
    std::size_t callbackCapacity = 0U;
    for (const auto& module : layouts) {
        if (module.tlsDirectory.callbackRvas.size() >
            std::numeric_limits<std::size_t>::max() - callbackCapacity) {
            releaseStorage();
            return fail(module.baseName,
                "TLS callback rollback metadata size overflows");
        }
        callbackCapacity += module.tlsDirectory.callbackRvas.size();
    }
    if (dependencyFirstDlls.size() >
        std::numeric_limits<std::size_t>::max() - callbackCapacity) {
        releaseStorage();
        return fail({}, "DLL rollback metadata size overflows");
    }
    try {
        completedNotifications.reserve(
            callbackCapacity + dependencyFirstDlls.size());
    } catch (...) {
        releaseStorage();
        return fail({}, "Could not allocate process attach rollback metadata");
    }
    const auto rollbackAttachNotifications = [&]() {
        for (auto notification = completedNotifications.rbegin();
             notification != completedNotifications.rend(); ++notification) {
            if (notification->isDllMain) {
                static_cast<void>(executeGuestDllMain64(
                    memory, bootstrap.tebBase, notification->dll,
                    codeRegions, dispatcher, invocationStackBase,
                    invocationStackSize, invocationExitAddress,
                    instructionLimit, 0U));
            } else {
                static_cast<void>(executeGuestTlsCallbacks64(
                    memory, bootstrap.tebBase,
                    std::span<const GuestTlsCallback64>(
                        &notification->tlsCallback, 1U),
                    codeRegions, dispatcher, invocationStackBase,
                    invocationStackSize, invocationExitAddress,
                    instructionLimit, 0U));
            }
        }
        completedNotifications.clear();
    };

    auto tls = initializeGuestTlsForThread64(
        memory, bootstrap.tebBase, storage.vectorBase, layouts,
        storage.blockBases, true);
    if (!tls.valid) {
        releaseStorage();
        return fail({}, tls.error.empty()
            ? "Could not initialize the process static TLS layout" : tls.error);
    }

    for (const auto& dll : dependencyFirstDlls) {
        std::vector<GuestTlsCallback64> callbacks;
        for (const auto& callback : tls.callbacks) {
            if (callback.moduleName == dll.baseName) {
                callbacks.push_back(callback);
            }
        }
        if (!callbacks.empty()) {
            const auto callbackResult = executeGuestTlsCallbacks64(
                memory, bootstrap.tebBase, callbacks, codeRegions, dispatcher,
                invocationStackBase, invocationStackSize,
                invocationExitAddress, instructionLimit);
            result.callbacksExecuted += callbackResult.callbacksExecuted;
            for (std::size_t index = 0U;
                 index < callbackResult.callbacksExecuted; ++index) {
                completedNotifications.push_back(
                    AttachNotification{false, {}, callbacks[index]});
            }
            if (!callbackResult.success) {
                rollbackAttachNotifications();
                releaseStorage();
                return fail(callbackResult.failedModule,
                    callbackResult.error.empty()
                        ? "A DLL TLS callback failed" : callbackResult.error);
            }
        }

        const auto entry = executeGuestDllMain64(
            memory, bootstrap.tebBase, dll, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize,
            invocationExitAddress, instructionLimit);
        if (!entry.success) {
            rollbackAttachNotifications();
            releaseStorage();
            return fail(entry.failedModule.empty()
                    ? dll.baseName : entry.failedModule,
                entry.error.empty() ? "A DLL DllMain failed" : entry.error);
        }
        completedNotifications.push_back(
            AttachNotification{true, dll, {}});
        ++result.dllsInitialized;
    }

    std::vector<GuestTlsCallback64> executableCallbacks;
    for (const auto& callback : tls.callbacks) {
        if (callback.moduleName == executable.baseName) {
            executableCallbacks.push_back(callback);
        }
    }
    if (!executableCallbacks.empty()) {
        const auto callbackResult = executeGuestTlsCallbacks64(
            memory, bootstrap.tebBase, executableCallbacks, codeRegions,
            dispatcher, invocationStackBase, invocationStackSize,
            invocationExitAddress, instructionLimit);
        result.callbacksExecuted += callbackResult.callbacksExecuted;
        for (std::size_t index = 0U;
             index < callbackResult.callbacksExecuted; ++index) {
            completedNotifications.push_back(
                AttachNotification{false, {}, executableCallbacks[index]});
        }
        if (!callbackResult.success) {
            rollbackAttachNotifications();
            releaseStorage();
            return fail(callbackResult.failedModule.empty()
                    ? executable.baseName : callbackResult.failedModule,
                callbackResult.error.empty()
                    ? "The primary EXE TLS callback failed"
                    : callbackResult.error);
        }
    }

    try {
        result.tlsBlockSizes.reserve(allModules.size());
        for (const auto& module : allModules) {
            if (!module.hasTlsDirectory) continue;
            const auto size =
                static_cast<std::uint64_t>(module.tlsDirectory.rawDataSize) +
                static_cast<std::uint64_t>(module.tlsDirectory.zeroFillSize);
            result.tlsBlockSizes.push_back(size == 0U ? 1U : size);
        }
        result.tlsBlockBases = tls.blockBases;
    } catch (...) {
        rollbackAttachNotifications();
        releaseStorage();
        return fail({}, "Could not retain process TLS ownership metadata");
    }
    result.success = true;
    result.tebBase = bootstrap.tebBase;
    result.tlsVectorBase = tls.vectorBase;
    result.tlsVectorSize = tls.blockBases.size() *
        static_cast<std::uint64_t>(sizeof(std::uint64_t));
    result.initialState = bootstrap.initialState;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestProcessStartupState64::ready;
    }
    return result;
}

GuestProcessStartupResult64 GuestProcessStartup64::initializeFromImage(
    cpu::Memory64& memory,
    const GuestProcessBootstrapResult64& bootstrap,
    std::span<const std::uint8_t> executableFile,
    std::string_view executablePath,
    GuestModuleManager64& moduleManager,
    std::uint64_t tlsMinimumAddress,
    std::uint64_t tlsMaximumAddressExclusive,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t invocationStackBase,
    std::uint64_t invocationStackSize,
    std::uint64_t invocationExitAddress,
    std::uint64_t instructionLimit) {
    const auto metadata = pe::loadMetadata(executableFile);
    if (!metadata.valid || metadata.image.architecture != pe::Architecture::x64) {
        GuestProcessStartupResult64 failed{};
        failed.error = metadata.valid
            ? "Primary executable metadata is not PE32+ x64"
            : metadata.error;
        return failed;
    }
    const auto tls = pe::loadTlsDirectory64(executableFile, metadata.image);
    if (!tls.valid) {
        GuestProcessStartupResult64 failed{};
        failed.error = tls.error;
        return failed;
    }
    if (executablePath.empty() || !bootstrap.valid ||
        bootstrap.image.imageBase == 0U || bootstrap.image.entryPoint == 0U ||
        metadata.image.entryPointRva == 0U ||
        bootstrap.image.imageBase >
            std::numeric_limits<std::uint64_t>::max() -
                metadata.image.entryPointRva ||
        bootstrap.image.entryPoint != bootstrap.image.imageBase +
            metadata.image.entryPointRva) {
        GuestProcessStartupResult64 failed{};
        failed.error = "Primary executable path or bootstrap metadata is invalid";
        return failed;
    }

    auto separator = executablePath.find_last_of("/\\");
    auto baseName = std::string(executablePath.substr(
        separator == std::string_view::npos ? 0U : separator + 1U));
    std::transform(baseName.begin(), baseName.end(), baseName.begin(),
        [](unsigned char value) {
            return static_cast<char>(std::tolower(value));
        });
    if (baseName.empty()) {
        GuestProcessStartupResult64 failed{};
        failed.error = "Primary executable path has no file name";
        return failed;
    }

    GuestLoadedModuleInfo64 executable{};
    executable.baseName = baseName;
    executable.fullName = std::string(executablePath);
    executable.imageBase = bootstrap.image.imageBase;
    executable.entryPoint = bootstrap.image.entryPoint;
    executable.imageSize = metadata.image.sizeOfImage;
    executable.hasTlsDirectory = tls.present;
    if (tls.present) {
        executable.tlsDirectory = tls.tls;
    }

    auto codeRegions = bootstrap.codeRegions;
    const auto dllRegions = moduleManager.snapshotExecutableRegions();
    // bootstrapPE32PlusProcess already adds imported DLL executable sections
    // after resolving imports. Keep this overload safe for callers that pass a
    // bootstrap containing those sections: append only regions not already
    // represented, otherwise the execution validator sees overlapping ranges.
    for (const auto& region : dllRegions) {
        const auto duplicate = std::find_if(
            codeRegions.begin(), codeRegions.end(),
            [&region](const GuestCodeRegion64& existing) {
                return existing.base == region.base &&
                       existing.size == region.size;
            });
        if (duplicate == codeRegions.end()) codeRegions.push_back(region);
    }
    const auto dlls = moduleManager.snapshotInitializationOrder();
    return initialize(memory, bootstrap, dlls, executable,
        tlsMinimumAddress, tlsMaximumAddressExclusive, codeRegions,
        dispatcher, invocationStackBase, invocationStackSize,
        invocationExitAddress, instructionLimit);
}

GuestProcessStartupState64 GuestProcessStartup64::state() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return state_;
}

} // namespace wincompat::runtime
