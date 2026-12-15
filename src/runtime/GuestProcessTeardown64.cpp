#include "wincompat/runtime/GuestProcessTeardown64.hpp"

#include <limits>
#include <utility>
#include <vector>

namespace wincompat::runtime {

GuestProcessTeardownResult64 GuestProcessTeardown64::teardown(
    cpu::Memory64& memory,
    GuestProcessStartupResult64& startup,
    std::span<const GuestLoadedModuleInfo64> dependencyFirstDlls,
    const GuestLoadedModuleInfo64& executable,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t invocationStackBase,
    std::uint64_t invocationStackSize,
    std::uint64_t invocationExitAddress,
    bool processTerminating,
    std::uint64_t instructionLimit) {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != GuestProcessTeardownState64::uninitialized) {
            GuestProcessTeardownResult64 rejected{};
            rejected.error = state_ == GuestProcessTeardownState64::detaching
                ? "Process teardown is already in progress"
                : state_ == GuestProcessTeardownState64::released
                    ? "Process teardown has already completed"
                    : "Process teardown previously failed";
            return rejected;
        }
        state_ = GuestProcessTeardownState64::detaching;
    }

    GuestProcessTeardownResult64 result{};
    const auto fail = [this, &result](
        std::string module, std::string message) {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            state_ = GuestProcessTeardownState64::failed;
        }
        result.success = false;
        result.failedModule = std::move(module);
        result.error = std::move(message);
        return result;
    };

    if (!startup.success || startup.tebBase == 0U ||
        executable.baseName.empty() || executable.imageBase == 0U ||
        codeRegions.empty() || invocationStackBase == 0U ||
        invocationStackSize == 0U || invocationExitAddress == 0U ||
        instructionLimit == 0U) {
        return fail(executable.baseName,
                    "Process teardown metadata or startup state is invalid");
    }

    const auto runModuleCallbacks = [&](
        const GuestLoadedModuleInfo64& module) -> bool {
        if (!module.hasTlsDirectory ||
            module.tlsDirectory.callbackRvas.empty()) {
            return true;
        }
        std::vector<GuestTlsCallback64> callbacks;
        try {
            callbacks.reserve(module.tlsDirectory.callbackRvas.size());
            for (const auto callbackRva : module.tlsDirectory.callbackRvas) {
                if (module.imageBase >
                    std::numeric_limits<std::uint64_t>::max() - callbackRva) {
                    result.failedModule = module.baseName;
                    result.error = "A TLS callback address overflows";
                    return false;
                }
                callbacks.push_back({
                    module.baseName, module.imageBase,
                    module.imageBase + callbackRva});
            }
        } catch (...) {
            result.failedModule = module.baseName;
            result.error = "Could not allocate TLS detach callback metadata";
            return false;
        }
        const auto callbacksResult = executeGuestTlsCallbacks64(
            memory, startup.tebBase, callbacks, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize, invocationExitAddress,
            instructionLimit, 0U);
        result.callbacksExecuted += callbacksResult.callbacksExecuted;
        if (!callbacksResult.success) {
            result.failedModule = callbacksResult.failedModule.empty()
                ? module.baseName : callbacksResult.failedModule;
            result.error = callbacksResult.error.empty()
                ? "A TLS process-detach callback failed"
                : callbacksResult.error;
            return false;
        }
        return true;
    };

    // The primary EXE has no DllMain, but its TLS callbacks receive detach.
    if (!runModuleCallbacks(executable)) {
        return fail(result.failedModule, result.error);
    }

    for (auto it = dependencyFirstDlls.rbegin();
         it != dependencyFirstDlls.rend(); ++it) {
        const auto& dll = *it;
        if (dll.baseName.empty() || dll.imageBase == 0U ||
            dll.imageSize == 0U) {
            return fail(dll.baseName, "A DLL teardown snapshot entry is invalid");
        }
        if (!runModuleCallbacks(dll)) {
            return fail(result.failedModule, result.error);
        }
        const auto entry = executeGuestDllMain64(
            memory, startup.tebBase, dll, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize, invocationExitAddress,
            instructionLimit, 0U, processTerminating ? 1U : 0U);
        if (!entry.success) {
            return fail(entry.failedModule.empty() ? dll.baseName : entry.failedModule,
                entry.error.empty() ? "A DLL process-detach entry point failed"
                                    : entry.error);
        }
        ++result.dllsDetached;
    }

    if (!releaseGuestProcessTls64(memory, startup)) {
        return fail({}, "Could not release all process-owned TLS mappings");
    }

    result.success = true;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestProcessTeardownState64::released;
    }
    return result;
}

GuestProcessTeardownState64 GuestProcessTeardown64::state() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return state_;
}

} // namespace wincompat::runtime
