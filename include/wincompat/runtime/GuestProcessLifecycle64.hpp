#pragma once

#include "wincompat/runtime/GuestModuleManager64.hpp"
#include "wincompat/runtime/GuestProcessExecution64.hpp"
#include "wincompat/runtime/GuestProcessTeardown64.hpp"
#include "wincompat/runtime/GuestThreadTlsSchedulerAdapter64.hpp"

#include <mutex>
#include <string>

namespace wincompat::runtime {

enum class GuestProcessLifecycleState64 {
    active,
    workersStopped,
    processDetached,
    modulesUnloaded,
    released,
    failed
};

struct GuestProcessLifecycleResult64 {
    bool success{false};
    GuestProcessLifecycleState64 state{GuestProcessLifecycleState64::active};
    std::string error;
};

// Coordinates the final ownership transitions of one x64 guest process.
// Guest notifications are one-shot; a failure there is latched. Pure resource
// release stages remain retryable because their owners retain failed ranges.
class GuestProcessLifecycle64 {
public:
    [[nodiscard]] GuestProcessLifecycleResult64 shutdown(
        cpu::Memory64& memory,
        GuestProcessThreadCoordinator64& coordinator,
        GuestThreadTlsSchedulerAdapter64& threadTls,
        GuestProcessTeardown64& processTeardown,
        GuestProcessStartupResult64& startup,
        GuestModuleManager64& modules,
        GuestProcessBootstrapResult64& bootstrap,
        const GuestLoadedModuleInfo64& executable,
        const GuestApiDispatcher64& dispatcher,
        bool processTerminating = true);

    [[nodiscard]] GuestProcessLifecycleState64 state() const;

private:
    mutable std::mutex mutex_;
    GuestProcessLifecycleState64 state_{GuestProcessLifecycleState64::active};
};

} // namespace wincompat::runtime
