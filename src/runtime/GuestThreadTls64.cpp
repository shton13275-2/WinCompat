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
        if (callback.moduleName == module.baseName) selected.push_back(callback);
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
    const auto fail = [this, &result](
        std::string module, std::string message) {
        if (storage_.success) {
            static_cast<void>(releaseGuestProcessTls64(
                *static_cast<cpu::Memory64*>(nullptr), storage_));
        }
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            state_ = GuestThreadTlsState64::failed;
        }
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
        std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestThreadTlsState64::failed;
        result.error = "Thread TLS attach metadata is invalid";
        return result;
    }

    std::vector<GuestTlsModuleLayout64> expectedLayout;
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
    } catch (...) {
        std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestThreadTlsState64::failed;
        result.error = "Could not validate process TLS module layout";
        return result;
    }
    if (expectedLayout.size() != processModuleLayout.size()) {
        std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestThreadTlsState64::failed;
        result.error = "Thread TLS module layout differs from process startup";
        return result;
    }
    for (std::size_t i = 0U; i < expectedLayout.size(); ++i) {
        if (expectedLayout[i].baseName != processModuleLayout[i].baseName ||
            expectedLayout[i].imageBase != processModuleLayout[i].imageBase ||
            expectedLayout[i].hasTlsDirectory != processModuleLayout[i].hasTlsDirectory) {
            std::lock_guard<std::mutex> lock(mutex_);
            state_ = GuestThreadTlsState64::failed;
            result.error = "Thread TLS module order differs from process startup";
            return result;
        }
    }

    const auto allocation = allocateGuestTlsStorage64(
        memory, std::vector<GuestTlsModuleLayout64>(
            processModuleLayout.begin(), processModuleLayout.end()),
        tlsMinimumAddress, tlsMaximumAddressExclusive);
    if (!allocation.valid) {
        std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestThreadTlsState64::failed;
        result.error = allocation.error;
        return result;
    }

    auto tls = initializeGuestTlsForThread64(
        memory, tebBase, allocation.vectorBase, processModuleLayout,
        allocation.blockBases, true);
    if (!tls.valid) {
        for (const auto base : allocation.blockBases) {
            // Block sizes are known from the validated module layout.
            for (const auto& module : processModuleLayout) {
                if (module.hasTlsDirectory) {
                    const auto size = static_cast<std::uint64_t>(
                        module.tlsDirectory.rawDataSize) +
                        module.tlsDirectory.zeroFillSize;
                    if (base == allocation.blockBases.front()) {
                        static_cast<void>(memory.unmap(base, size == 0U ? 1U : size));
                        break;
                    }
                }
            }
        }
        if (allocation.vectorBase != 0U) {
            static_cast<void>(memory.unmap(
                allocation.vectorBase,
                allocation.blockBases.size() * sizeof(std::uint64_t)));
        }
        std::lock_guard<std::mutex> lock(mutex_);
        state_ = GuestThreadTlsState64::failed;
        result.error = tls.error;
        return result;
    }

    const auto rollback = [&]() {
        std::uint64_t published = 0U;
        if (memory.read64(tebBase + 0x58U, published) &&
            published == allocation.vectorBase) {
            static_cast<void>(memory.write64(tebBase + 0x58U, 0U));
        }
        std::size_t blockIndex = 0U;
        for (const auto& module : processModuleLayout) {
            if (!module.hasTlsDirectory) continue;
            const auto size = static_cast<std::uint64_t>(
                module.tlsDirectory.rawDataSize) +
                module.tlsDirectory.zeroFillSize;
            if (blockIndex < allocation.blockBases.size()) {
                static_cast<void>(memory.unmap(
                    allocation.blockBases[blockIndex], size == 0U ? 1U : size));
            }
            ++blockIndex;
        }
        if (allocation.vectorBase != 0U) {
            static_cast<void>(memory.unmap(
                allocation.vectorBase,
                allocation.blockBases.size() * sizeof(std::uint64_t)));
        }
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

    storage_.success = true;
    storage_.tebBase = tebBase;
    storage_.tlsVectorBase = tls.vectorBase;
    storage_.tlsVectorSize = tls.vectorSize;
    storage_.tlsBlockBases = tls.blockBases;
    std::size_t blockIndex = 0U;
    for (const auto& module : processModuleLayout) {
        if (!module.hasTlsDirectory) continue;
        const auto size = static_cast<std::uint64_t>(
            module.tlsDirectory.rawDataSize) + module.tlsDirectory.zeroFillSize;
        storage_.tlsBlockSizes.push_back(size == 0U ? 1U : size);
        ++blockIndex;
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
        std::lock_guard<std::mutex> lock(mutex_);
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

    // Reconstruct callback addresses from the same module snapshot.
    const auto runCallbacks = [&](const GuestLoadedModuleInfo64& module) {
        if (!module.hasTlsDirectory) return true;
        std::vector<GuestTlsCallback64> callbacks;
        for (const auto rva : module.tlsDirectory.callbackRvas) {
            if (module.imageBase >
                std::numeric_limits<std::uint64_t>::max() - rva) {
                result.failedModule = module.baseName;
                result.error = "A TLS detach callback address overflows";
                return false;
            }
            callbacks.push_back({module.baseName, module.imageBase,
                                 module.imageBase + rva});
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

    if (!runCallbacks(executable)) return fail(result.failedModule, result.error);
    for (auto it = dependencyFirstDlls.rbegin();
         it != dependencyFirstDlls.rend(); ++it) {
        const auto& dll = *it;
        if (!runCallbacks(dll)) return fail(result.failedModule, result.error);
        const auto entry = executeGuestDllMain64(
            memory, storage_.tebBase, dll, codeRegions, dispatcher,
            invocationStackBase, invocationStackSize,
            invocationExitAddress, instructionLimit, 3U, 0U);
        if (!entry.success) {
            return fail(entry.failedModule, entry.error);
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

GuestThreadTlsState64 GuestThreadTls64::state() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return state_;
}

std::uint64_t GuestThreadTls64::vectorBase() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return storage_.tlsVectorBase;
}

} // namespace wincompat::runtime
