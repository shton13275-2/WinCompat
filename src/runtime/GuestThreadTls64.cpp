#include "wincompat/runtime/GuestThreadTls64.hpp"

#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

namespace wincompat::runtime {
namespace {

bool runThreadTlsCallbacks(
    cpu::Memory64& memory,
    std::uint64_t tebBase,
    const GuestLoadedModuleInfo64& module,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t stackBase,
    std::uint64_t stackSize,
    std::uint64_t exitAddress,
    std::uint64_t instructionLimit,
    std::uint32_t reason,
    GuestThreadTlsResult64& result) {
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
                result.error = "A TLS notification callback address overflows";
                return false;
            }
            callbacks.push_back({
                module.baseName, module.imageBase,
                module.imageBase + callbackRva});
        }
    } catch (...) {
        result.failedModule = module.baseName;
        result.error = "Could not allocate TLS notification metadata";
        return false;
    }

    const auto invoked = executeGuestTlsCallbacks64(
        memory, tebBase, callbacks, codeRegions, dispatcher,
        stackBase, stackSize, exitAddress, instructionLimit, reason);
    result.callbacksExecuted += invoked.callbacksExecuted;
    if (!invoked.success) {
        result.failedModule = invoked.failedModule.empty()
            ? module.baseName : invoked.failedModule;
        result.error = invoked.error.empty()
            ? "A TLS notification callback failed" : invoked.error;
        return false;
    }
    return true;
}

bool moduleLayoutsMatch(
    std::span<const GuestTlsModuleLayout64> expected,
    std::span<const GuestTlsModuleLayout64> supplied) {
    if (expected.size() != supplied.size()) return false;
    for (std::size_t index = 0U; index < expected.size(); ++index) {
        if (expected[index].baseName != supplied[index].baseName ||
            expected[index].imageBase != supplied[index].imageBase ||
            expected[index].hasTlsDirectory != supplied[index].hasTlsDirectory) {
            return false;
        }
    }
    return true;
}

} // namespace

GuestThreadTlsResult64 GuestThreadTls64::attach(
    cpu::Memory64& memory,
    std::uint64_t tebBase,
    std::span<const GuestTlsModuleLayout64> processModuleLayout,
    std::span<const GuestLoadedModuleInfo64> dependencyFirstDlls,
    const GuestLoadedModuleInfo64& executable,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t invocationStackBase,
    std::uint64_t invocationStackSize,
    std::uint64_t invocationExitAddress,
    std::uint64_t tlsMinimumAddress,
    std::uint64_t tlsMaximumAddressExclusive,
    std::uint64_t instructionLimit) {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != GuestThreadTlsState64::uninitialized) {
            GuestThreadTlsResult64 rejected{};
            rejected.error = "Thread TLS has already been initialized or attempted";
            return rejected;
        }
        state_ = GuestThreadTlsState64::attaching;
    }

    GuestThreadTlsResult64 result{};
    const auto fail = [this, &result](
        std::string module, std::string message) {
        const std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestThreadTlsState64::failed;
        result.success = false;
        result.failedModule = std::move(module);
        result.error = std::move(message);
        return result;
    };

    if (tebBase == 0U || processModuleLayout.empty() ||
        executable.baseName.empty() || executable.imageBase == 0U ||
        codeRegions.empty() || invocationStackBase == 0U ||
        invocationStackSize == 0U || invocationExitAddress == 0U ||
        instructionLimit == 0U) {
        return fail({}, "Thread TLS attach metadata is invalid");
    }

    std::vector<GuestTlsModuleLayout64> expectedLayout;
    std::vector<GuestTlsModuleLayout64> ownedLayout;
    try {
        expectedLayout.reserve(dependencyFirstDlls.size() + 1U);
        expectedLayout.push_back({
            executable.baseName, executable.imageBase,
            executable.hasTlsDirectory, executable.tlsDirectory});
        for (const auto& dll : dependencyFirstDlls) {
            if (dll.baseName.empty() || dll.imageBase == 0U ||
                dll.imageSize == 0U) {
                return fail(dll.baseName, "A DLL thread-attach snapshot entry is invalid");
            }
            expectedLayout.push_back({
                dll.baseName, dll.imageBase,
                dll.hasTlsDirectory, dll.tlsDirectory});
        }
        ownedLayout.assign(processModuleLayout.begin(), processModuleLayout.end());
    } catch (...) {
        return fail({}, "Could not validate the process TLS module layout");
    }
    if (!moduleLayoutsMatch(expectedLayout, processModuleLayout)) {
        return fail({}, "Thread TLS module order differs from process startup");
    }

    const auto allocation = allocateGuestTlsStorage64(
        memory, ownedLayout, tlsMinimumAddress, tlsMaximumAddressExclusive);
    if (!allocation.valid) {
        return fail({}, allocation.error);
    }

    GuestProcessStartupResult64 ownedStorage{};
    try {
        ownedStorage.tlsBlockSizes.reserve(allocation.blockBases.size());
        for (const auto& module : ownedLayout) {
            if (!module.hasTlsDirectory) continue;
            const auto raw = static_cast<std::uint64_t>(
                module.tlsDirectory.rawDataSize);
            const auto zero = static_cast<std::uint64_t>(
                module.tlsDirectory.zeroFillSize);
            if (raw > std::numeric_limits<std::uint64_t>::max() - zero) {
                throw std::overflow_error("TLS block size overflow");
            }
            const auto size = raw + zero;
            ownedStorage.tlsBlockSizes.push_back(size == 0U ? 1U : size);
        }
        ownedStorage.tlsBlockBases = allocation.blockBases;
    } catch (...) {
        for (std::size_t index = 0U;
             index < allocation.blockBases.size(); ++index) {
            if (index < ownedStorage.tlsBlockSizes.size()) {
                static_cast<void>(memory.unmap(
                    allocation.blockBases[index],
                    ownedStorage.tlsBlockSizes[index]));
            }
        }
        if (allocation.vectorBase != 0U) {
            const auto vectorSize = static_cast<std::uint64_t>(
                allocation.blockBases.size()) * sizeof(std::uint64_t);
            static_cast<void>(memory.unmap(allocation.vectorBase, vectorSize));
        }
        return fail({}, "Could not retain thread TLS ownership metadata");
    }

    auto tls = initializeGuestTlsForThread64(
        memory, tebBase, allocation.vectorBase, ownedLayout,
        allocation.blockBases, true);
    if (!tls.valid) {
        for (std::size_t index = 0U;
             index < allocation.blockBases.size(); ++index) {
            static_cast<void>(memory.unmap(
                allocation.blockBases[index],
                ownedStorage.tlsBlockSizes[index]));
        }
        if (allocation.vectorBase != 0U) {
            const auto vectorSize = static_cast<std::uint64_t>(
                allocation.blockBases.size()) * sizeof(std::uint64_t);
            static_cast<void>(memory.unmap(allocation.vectorBase, vectorSize));
        }
        return fail({}, tls.error);
    }

    ownedStorage.success = true;
    ownedStorage.tebBase = tebBase;
    ownedStorage.tlsVectorBase = tls.vectorBase;
    ownedStorage.tlsVectorSize = tls.vectorSize;
    ownedStorage.tlsBlockBases = std::move(tls.blockBases);
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        storage_ = std::move(ownedStorage);
    }

    // Windows thread notifications are sent in module initialization order:
    // each DLL receives its TLS callbacks before its DllMain notification.
    for (const auto& dll : dependencyFirstDlls) {
        if (!runThreadTlsCallbacks(
                memory, tebBase, dll, codeRegions, dispatcher,
                invocationStackBase, invocationStackSize,
                invocationExitAddress, instructionLimit, 2U, result)) {
            return fail(result.failedModule, result.error);
        }
        const auto entry = executeGuestDllMain64(
            memory, tebBase, dll, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize,
            invocationExitAddress, instructionLimit, 2U, 0U);
        if (!entry.success) {
            return fail(entry.failedModule.empty()
                    ? dll.baseName : entry.failedModule,
                entry.error.empty()
                    ? "A DLL rejected DLL_THREAD_ATTACH" : entry.error);
        }
        ++result.dllsNotified;
    }

    if (!runThreadTlsCallbacks(
            memory, tebBase, executable, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize,
            invocationExitAddress, instructionLimit, 2U, result)) {
        return fail(result.failedModule, result.error);
    }

    {
        const std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestThreadTlsState64::attached;
    }
    result.success = true;
    return result;
}

GuestThreadTlsResult64 GuestThreadTls64::detach(
    cpu::Memory64& memory,
    std::span<const GuestLoadedModuleInfo64> dependencyFirstDlls,
    const GuestLoadedModuleInfo64& executable,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t invocationStackBase,
    std::uint64_t invocationStackSize,
    std::uint64_t invocationExitAddress,
    std::uint64_t instructionLimit) {
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != GuestThreadTlsState64::attached) {
            GuestThreadTlsResult64 rejected{};
            rejected.error = "Thread TLS is not in the attached state";
            return rejected;
        }
        state_ = GuestThreadTlsState64::detaching;
    }

    GuestThreadTlsResult64 result{};
    const auto fail = [this, &result](
        std::string module, std::string message) {
        const std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestThreadTlsState64::failed;
        result.success = false;
        result.failedModule = std::move(module);
        result.error = std::move(message);
        return result;
    };

    if (!storage_.success || storage_.tebBase == 0U ||
        codeRegions.empty() || invocationStackBase == 0U ||
        invocationStackSize == 0U || invocationExitAddress == 0U ||
        instructionLimit == 0U || executable.baseName.empty() ||
        executable.imageBase == 0U) {
        return fail({}, "Thread TLS detach metadata is invalid");
    }

    if (!runThreadTlsCallbacks(
            memory, storage_.tebBase, executable, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize,
            invocationExitAddress, instructionLimit, 3U, result)) {
        return fail(result.failedModule, result.error);
    }

    for (auto it = dependencyFirstDlls.rbegin();
         it != dependencyFirstDlls.rend(); ++it) {
        const auto& dll = *it;
        if (!runThreadTlsCallbacks(
                memory, storage_.tebBase, dll, codeRegions, dispatcher,
                invocationStackBase, invocationStackSize,
                invocationExitAddress, instructionLimit, 3U, result)) {
            return fail(result.failedModule, result.error);
        }
        const auto entry = executeGuestDllMain64(
            memory, storage_.tebBase, dll, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize,
            invocationExitAddress, instructionLimit, 3U, 0U);
        if (!entry.success) {
            return fail(entry.failedModule.empty()
                    ? dll.baseName : entry.failedModule,
                entry.error.empty()
                    ? "A DLL_THREAD_DETACH notification failed" : entry.error);
        }
        ++result.dllsNotified;
    }

    if (!releaseGuestProcessTls64(memory, storage_)) {
        return fail({}, "Could not release thread TLS storage");
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestThreadTlsState64::detached;
    }
    result.success = true;
    return result;
}

bool GuestThreadTls64::releaseAfterFailure(cpu::Memory64& memory) {
    const std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != GuestThreadTlsState64::failed || !storage_.success) {
        return false;
    }
    if (!releaseGuestProcessTls64(memory, storage_)) {
        return false;
    }
    state_ = GuestThreadTlsState64::detached;
    return true;
}

GuestThreadTlsState64 GuestThreadTls64::state() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return state_;
}

std::uint64_t GuestThreadTls64::vectorBase() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return storage_.tlsVectorBase;
}

} // namespace wincompat::runtime
