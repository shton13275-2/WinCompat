#include "wincompat/runtime/GuestThreadTls64.hpp"

#include <limits>
#include <utility>
#include <vector>

namespace wincompat::runtime {
namespace {

std::vector<GuestTlsCallback64> callbacksForModule(
    std::span<const GuestTlsCallback64> callbacks,
    const GuestLoadedModuleInfo64& module) {
    std::vector<GuestTlsCallback64> selected;
    for (const auto& callback : callbacks) {
        if (callback.moduleName == module.baseName) {
            selected.push_back(callback);
        }
    }
    return selected;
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
    const auto reject = [this, &result](const std::string& message) {
        const std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestThreadTlsState64::failed;
        result.error = message;
        return result;
    };
    if (tebBase == 0U || processModuleLayout.empty() ||
        executable.baseName.empty() || executable.imageBase == 0U ||
        codeRegions.empty() || invocationStackBase == 0U ||
        invocationStackSize == 0U || invocationExitAddress == 0U ||
        instructionLimit == 0U) {
        return reject("Thread TLS attach metadata is invalid");
    }

    std::vector<GuestTlsModuleLayout64> expectedLayout;
    std::vector<GuestTlsModuleLayout64> ownedLayout;
    try {
        expectedLayout.reserve(dependencyFirstDlls.size() + 1U);
        expectedLayout.push_back({
            executable.baseName, executable.imageBase,
            executable.hasTlsDirectory, executable.tlsDirectory});
        for (const auto& dll : dependencyFirstDlls) {
            expectedLayout.push_back({
                dll.baseName, dll.imageBase,
                dll.hasTlsDirectory, dll.tlsDirectory});
        }
        ownedLayout.assign(processModuleLayout.begin(), processModuleLayout.end());
    } catch (...) {
        return reject("Could not allocate thread TLS module metadata");
    }

    if (expectedLayout.size() != processModuleLayout.size()) {
        return reject("Thread TLS module layout differs from process startup");
    }
    for (std::size_t i = 0U; i < expectedLayout.size(); ++i) {
        if (expectedLayout[i].baseName != processModuleLayout[i].baseName ||
            expectedLayout[i].imageBase != processModuleLayout[i].imageBase ||
            expectedLayout[i].hasTlsDirectory != processModuleLayout[i].hasTlsDirectory) {
            return reject("Thread TLS module order differs from process startup");
        }
    }

    GuestTlsStorageAllocation64 allocation{};
    try {
        allocation = allocateGuestTlsStorage64(
            memory, ownedLayout, tlsMinimumAddress,
            tlsMaximumAddressExclusive);
    } catch (...) {
        return reject("Could not allocate thread TLS storage metadata");
    }
    if (!allocation.valid) {
        return reject(allocation.error);
    }

    std::vector<std::uint64_t> blockSizes;
    try {
        blockSizes.reserve(allocation.blockBases.size());
        for (const auto& module : processModuleLayout) {
            if (!module.hasTlsDirectory) continue;
            const auto size = static_cast<std::uint64_t>(
                module.tlsDirectory.rawDataSize) +
                module.tlsDirectory.zeroFillSize;
            blockSizes.push_back(size == 0U ? 1U : size);
        }
    } catch (...) {
        std::size_t index = 0U;
        for (const auto& module : processModuleLayout) {
            if (!module.hasTlsDirectory || index >= allocation.blockBases.size()) continue;
            const auto size = static_cast<std::uint64_t>(
                module.tlsDirectory.rawDataSize) +
                module.tlsDirectory.zeroFillSize;
            static_cast<void>(memory.unmap(
                allocation.blockBases[index], size == 0U ? 1U : size));
            ++index;
        }
        if (allocation.vectorBase != 0U) {
            static_cast<void>(memory.unmap(
                allocation.vectorBase,
                allocation.blockBases.size() * sizeof(std::uint64_t)));
        }
        return reject("Could not retain thread TLS block sizes");
    }

    const auto freeAllocation = [&]() {
        std::size_t index = 0U;
        for (const auto& module : processModuleLayout) {
            if (!module.hasTlsDirectory || index >= allocation.blockBases.size()) continue;
            static_cast<void>(memory.unmap(
                allocation.blockBases[index], blockSizes[index]));
            ++index;
        }
        if (allocation.vectorBase != 0U) {
            static_cast<void>(memory.unmap(
                allocation.vectorBase,
                allocation.blockBases.size() * sizeof(std::uint64_t)));
        }
    };

    auto tls = initializeGuestTlsForThread64(
        memory, tebBase, allocation.vectorBase, processModuleLayout,
        allocation.blockBases, true);
    if (!tls.valid) {
        freeAllocation();
        return reject(tls.error);
    }

    {
        const std::lock_guard<std::mutex> lock(mutex_);
        storage_.success = true;
        storage_.tebBase = tebBase;
        storage_.tlsVectorBase = tls.vectorBase;
        storage_.tlsVectorSize = tls.vectorSize;
        storage_.tlsBlockBases = tls.blockBases;
        storage_.tlsBlockSizes = blockSizes;
    }
    const auto rollback = [&]() {
        const std::lock_guard<std::mutex> lock(mutex_);
        static_cast<void>(releaseGuestProcessTls64(memory, storage_));
    };

    for (const auto& dll : dependencyFirstDlls) {
        const auto callbacks = callbacksForModule(tls.callbacks, dll);
        if (!callbacks.empty()) {
            const auto invoked = executeGuestTlsCallbacks64(
                memory, tebBase, callbacks, codeRegions, dispatcher,
                invocationStackBase, invocationStackSize,
                invocationExitAddress, instructionLimit, 2U);
            result.callbacksExecuted += invoked.callbacksExecuted;
            if (!invoked.success) {
                rollback();
                std::lock_guard<std::mutex> lock(mutex_);
                state_ = GuestThreadTlsState64::failed;
                result.failedModule = invoked.failedModule;
                result.error = invoked.error;
                return result;
            }
        }
        const auto entry = executeGuestDllMain64(
            memory, tebBase, dll, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize,
            invocationExitAddress, instructionLimit, 2U, 0U);
        if (!entry.success) {
            rollback();
            std::lock_guard<std::mutex> lock(mutex_);
            state_ = GuestThreadTlsState64::failed;
            result.failedModule = entry.failedModule;
            result.error = entry.error;
            return result;
        }
        ++result.dllsNotified;
    }

    const auto exeCallbacks = callbacksForModule(tls.callbacks, executable);
    if (!exeCallbacks.empty()) {
        const auto invoked = executeGuestTlsCallbacks64(
            memory, tebBase, exeCallbacks, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize,
            invocationExitAddress, instructionLimit, 2U);
        result.callbacksExecuted += invoked.callbacksExecuted;
        if (!invoked.success) {
            rollback();
            std::lock_guard<std::mutex> lock(mutex_);
            state_ = GuestThreadTlsState64::failed;
            result.failedModule = invoked.failedModule;
            result.error = invoked.error;
            return result;
        }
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
        result.failedModule = std::move(module);
        result.error = std::move(message);
        return result;
    };
    if (codeRegions.empty() || invocationStackBase == 0U ||
        invocationStackSize == 0U || invocationExitAddress == 0U ||
        instructionLimit == 0U) {
        return fail({}, "Thread TLS detach metadata is invalid");
    }

    const auto runCallbacks = [&](const GuestLoadedModuleInfo64& module) {
        if (!module.hasTlsDirectory) return true;
        std::vector<GuestTlsCallback64> callbacks;
        try {
            callbacks.reserve(module.tlsDirectory.callbackRvas.size());
            for (const auto rva : module.tlsDirectory.callbackRvas) {
                if (module.imageBase >
                    std::numeric_limits<std::uint64_t>::max() - rva) {
                    result.failedModule = module.baseName;
                    result.error = "A TLS detach callback address overflows";
                    return false;
                }
                callbacks.push_back({
                    module.baseName, module.imageBase, module.imageBase + rva});
            }
        } catch (...) {
            result.failedModule = module.baseName;
            result.error = "Could not allocate TLS detach callback metadata";
            return false;
        }
        if (callbacks.empty()) return true;
        const auto invoked = executeGuestTlsCallbacks64(
            memory, storage_.tebBase, callbacks, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize,
            invocationExitAddress, instructionLimit, 3U);
        result.callbacksExecuted += invoked.callbacksExecuted;
        if (!invoked.success) {
            result.failedModule = invoked.failedModule;
            result.error = invoked.error;
            return false;
        }
        return true;
    };

    if (!runCallbacks(executable)) {
        return fail(result.failedModule, result.error);
    }
    for (auto it = dependencyFirstDlls.rbegin();
         it != dependencyFirstDlls.rend(); ++it) {
        const auto& dll = *it;
        if (!runCallbacks(dll)) {
            return fail(result.failedModule, result.error);
        }
        const auto entry = executeGuestDllMain64(
            memory, storage_.tebBase, dll, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize,
            invocationExitAddress, instructionLimit, 3U, 0U);
        if (!entry.success) {
            return fail(entry.failedModule, entry.error);
        }
        ++result.dllsNotified;
    }

    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!releaseGuestProcessTls64(memory, storage_)) {
            state_ = GuestThreadTlsState64::failed;
            result.error = "Could not release thread TLS storage";
            return result;
        }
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
