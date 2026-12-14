#include "wincompat/runtime/GuestProcessLifecycle64.hpp"

#include <algorithm>
#include <utility>
#include <vector>

namespace wincompat::runtime {

GuestProcessLifecycleResult64 GuestProcessLifecycle64::shutdown(
    cpu::Memory64& memory,
    GuestProcessThreadCoordinator64& coordinator,
    GuestThreadTlsSchedulerAdapter64& threadTls,
    GuestProcessTeardown64& processTeardown,
    GuestProcessStartupResult64& startup,
    GuestModuleManager64& modules,
    GuestProcessBootstrapResult64& bootstrap,
    const GuestLoadedModuleInfo64& executable,
    const GuestApiDispatcher64& dispatcher,
    bool processTerminating) {
    const std::lock_guard<std::mutex> lock(mutex_);
    GuestProcessLifecycleResult64 result{};
    result.state = state_;
    const auto fail = [this, &result](std::string message, bool latch) {
        result.success = false;
        result.error = std::move(message);
        if (latch) state_ = GuestProcessLifecycleState64::failed;
        result.state = state_;
        return result;
    };

    if (state_ == GuestProcessLifecycleState64::released) {
        result.success = true;
        return result;
    }
    if (state_ == GuestProcessLifecycleState64::failed) {
        return fail("Process lifecycle previously failed during guest shutdown", false);
    }

    std::vector<GuestLoadedModuleInfo64> dependencyFirstDlls;
    std::vector<GuestCodeRegion64> codeRegions;
    if (state_ == GuestProcessLifecycleState64::active ||
        state_ == GuestProcessLifecycleState64::workersStopped) {
        try {
            dependencyFirstDlls = modules.snapshotInitializationOrder();
            codeRegions = bootstrap.codeRegions;
            const auto moduleRegions = modules.snapshotExecutableRegions();
            for (const auto& region : moduleRegions) {
                const auto duplicate = std::find_if(
                    codeRegions.begin(), codeRegions.end(),
                    [&region](const GuestCodeRegion64& existing) {
                        return existing.base == region.base &&
                               existing.size == region.size;
                    });
                if (duplicate == codeRegions.end()) codeRegions.push_back(region);
            }
        } catch (...) {
            return fail("Could not snapshot process modules and executable regions", false);
        }
    }

    if (state_ == GuestProcessLifecycleState64::active) {
        std::string error;
        if (!coordinator.shutdown(error)) {
            return fail(error.empty()
                ? "Could not stop the x64 process thread coordinator" : error, true);
        }
        if (!threadTls.shutdown(error)) {
            return fail(error.empty()
                ? "Could not release all worker TEB/TLS state" : error, true);
        }
        state_ = GuestProcessLifecycleState64::workersStopped;
        result.state = state_;
    }

    if (state_ == GuestProcessLifecycleState64::workersStopped) {
        const auto detached = processTeardown.teardown(
            memory, startup, dependencyFirstDlls, executable, codeRegions,
            dispatcher, bootstrap.stackBase, bootstrap.stackSize,
            bootstrap.exitAddress, processTerminating);
        if (!detached.success) {
            return fail(detached.error.empty()
                ? "Could not detach the primary process TLS/DLL state"
                : detached.error, true);
        }
        state_ = GuestProcessLifecycleState64::processDetached;
        result.state = state_;
    }

    if (state_ == GuestProcessLifecycleState64::processDetached) {
        std::string error;
        if (!modules.unloadAllModules(error)) {
            return fail(error.empty()
                ? "Could not unload all process DLL images" : error, false);
        }
        state_ = GuestProcessLifecycleState64::modulesUnloaded;
        result.state = state_;
    }

    if (state_ == GuestProcessLifecycleState64::modulesUnloaded) {
        if (!releaseGuestProcessBootstrap64(memory, bootstrap)) {
            return fail("Could not release all primary EXE/process bootstrap mappings", false);
        }
        state_ = GuestProcessLifecycleState64::released;
        result.state = state_;
    }

    result.success = state_ == GuestProcessLifecycleState64::released;
    return result;
}

GuestProcessLifecycleState64 GuestProcessLifecycle64::state() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return state_;
}

} // namespace wincompat::runtime
