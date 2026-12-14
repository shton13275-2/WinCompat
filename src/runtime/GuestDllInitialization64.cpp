#include "wincompat/runtime/GuestDllInitialization64.hpp"

#include "wincompat/runtime/GuestTlsStorage64.hpp"

namespace wincompat::runtime {

GuestDllInitializationResult64
GuestDllInitialization64::initializeProcessAttach(
    cpu::Memory64& memory,
    std::span<const GuestLoadedModuleInfo64> dependencyFirstModules,
    std::uint64_t tebBase, std::uint64_t tlsVectorBase,
    std::span<const std::uint64_t> tlsBlockBases,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t stackBase, std::uint64_t stackSize,
    std::uint64_t exitAddress, std::uint64_t instructionLimit) {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != GuestDllInitializationState64::uninitialized) {
            GuestDllInitializationResult64 rejected{};
            rejected.error =
                state_ == GuestDllInitializationState64::initializing
                    ? "DLL initialization is already in progress"
                    : state_ == GuestDllInitializationState64::initialized
                        ? "DLL process attach has already completed"
                        : "DLL initialization previously failed; retry is not permitted";
            return rejected;
        }
        state_ = GuestDllInitializationState64::initializing;
    }

    GuestDllInitializationResult64 result{};
    const auto failAndLatch = [this, &result](const std::string& module,
                                             const std::string& message) {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            state_ = GuestDllInitializationState64::failed;
        }
        result.success = false;
        result.failedModule = module;
        result.error = message;
        return result;
    };

    if (dependencyFirstModules.empty()) {
        return failAndLatch({}, "No loaded modules were supplied for initialization");
    }

    std::vector<GuestTlsModuleLayout64> tlsLayouts;
    tlsLayouts.reserve(dependencyFirstModules.size());
    for (const auto& module : dependencyFirstModules) {
        if (module.baseName.empty() || module.imageBase == 0U ||
            module.imageSize == 0U) {
            return failAndLatch(module.baseName,
                                "Module snapshot contains invalid image metadata");
        }
        tlsLayouts.push_back(GuestTlsModuleLayout64{
            module.baseName, module.imageBase, module.hasTlsDirectory,
            module.tlsDirectory});
    }

    auto tls = initializeGuestTlsForThread64(
        memory, tebBase, tlsVectorBase, tlsLayouts, tlsBlockBases);
    if (!tls.valid) {
        return failAndLatch({}, tls.error.empty()
            ? "Static TLS initialization failed" : tls.error);
    }

    result.tlsBlockBases = tls.blockBases;
    result.tlsVectorBase = tls.vectorBase;

    for (const auto& module : dependencyFirstModules) {
        std::vector<GuestTlsCallback64> moduleCallbacks;
        for (const auto& callback : tls.callbacks) {
            if (callback.moduleName == module.baseName) {
                moduleCallbacks.push_back(callback);
            }
        }

        if (!moduleCallbacks.empty()) {
            const auto callbacks = executeGuestTlsCallbacks64(
                memory, tebBase, moduleCallbacks, codeRegions, dispatcher,
                stackBase, stackSize, exitAddress, instructionLimit);
            result.callbacksExecuted += callbacks.callbacksExecuted;
            if (!callbacks.success) {
                return failAndLatch(
                    callbacks.failedModule.empty()
                        ? module.baseName : callbacks.failedModule,
                    callbacks.error.empty()
                        ? "TLS callback execution failed" : callbacks.error);
            }
        }

        const auto entry = executeGuestDllMain64(
            memory, tebBase, module, codeRegions, dispatcher,
            stackBase, stackSize, exitAddress, instructionLimit);
        if (!entry.success) {
            return failAndLatch(
                entry.failedModule.empty() ? module.baseName : entry.failedModule,
                entry.error.empty() ? "DllMain execution failed" : entry.error);
        }
        ++result.modulesInitialized;
    }

    {
        const std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestDllInitializationState64::initialized;
    }
    result.success = true;
    return result;
}

GuestDllInitializationResult64
GuestDllInitialization64::initializeProcessAttach(
    cpu::Memory64& memory,
    std::span<const GuestLoadedModuleInfo64> dependencyFirstModules,
    std::uint64_t tebBase,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t stackBase, std::uint64_t stackSize,
    std::uint64_t exitAddress, std::uint64_t minimumTlsAddress,
    std::uint64_t maximumTlsAddressExclusive,
    std::uint64_t instructionLimit) {
    std::vector<GuestTlsModuleLayout64> layouts;
    try {
        layouts.reserve(dependencyFirstModules.size());
        for (const auto& module : dependencyFirstModules) {
            layouts.push_back(GuestTlsModuleLayout64{
                module.baseName, module.imageBase, module.hasTlsDirectory,
                module.tlsDirectory});
        }
    } catch (...) {
        GuestDllInitializationResult64 result{};
        result.error = "Could not prepare TLS module allocation metadata";
        return result;
    }

    auto storage = allocateGuestTlsStorage64(
        memory, layouts, minimumTlsAddress, maximumTlsAddressExclusive);
    if (!storage.valid) {
        GuestDllInitializationResult64 result{};
        result.error = storage.error;
        return result;
    }
    auto initialized = initializeProcessAttach(
        memory, dependencyFirstModules, tebBase, storage.vectorBase,
        storage.blockBases, codeRegions, dispatcher, stackBase, stackSize,
        exitAddress, instructionLimit);
    if (!initialized.success) {
        // The auto-allocation overload owns these reservations until success.
        // Clear the published TEB pointer before releasing its backing storage.
        std::uint64_t publishedVector = 0U;
        if (storage.vectorBase != 0U &&
            memory.read64(tebBase + 0x58U, publishedVector) &&
            publishedVector == storage.vectorBase) {
            static_cast<void>(memory.write64(tebBase + 0x58U, 0U));
        }
        for (std::size_t index = 0U;
             index < storage.blockBases.size(); ++index) {
            const auto& tls = dependencyFirstModules[
                [&dependencyFirstModules, index]() {
                    std::size_t current = 0U;
                    for (std::size_t moduleIndex = 0U;
                         moduleIndex < dependencyFirstModules.size();
                         ++moduleIndex) {
                        if (!dependencyFirstModules[moduleIndex].hasTlsDirectory) {
                            continue;
                        }
                        if (current == index) return moduleIndex;
                        ++current;
                    }
                    return dependencyFirstModules.size();
                }()].tlsDirectory;
            const auto size = static_cast<std::uint64_t>(tls.rawDataSize) +
                static_cast<std::uint64_t>(tls.zeroFillSize);
            static_cast<void>(memory.unmap(
                storage.blockBases[index], size == 0U ? 1U : size));
        }
        const auto vectorSize = static_cast<std::uint64_t>(
            storage.blockBases.size()) * sizeof(std::uint64_t);
        if (storage.vectorBase != 0U && vectorSize != 0U) {
            static_cast<void>(memory.unmap(storage.vectorBase, vectorSize));
        }
    }
    return initialized;
}

GuestDllInitializationState64
GuestDllInitialization64::state() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return state_;
}

} // namespace wincompat::runtime
