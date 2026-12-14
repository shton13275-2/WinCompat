#include "wincompat/runtime/GuestThreadTlsSchedulerAdapter64.hpp"

#include <utility>

namespace wincompat::runtime {

GuestThreadTlsSchedulerAdapter64::GuestThreadTlsSchedulerAdapter64(
    cpu::Memory64& memory,
    std::vector<GuestTlsModuleLayout64> processModuleLayout,
    std::vector<GuestLoadedModuleInfo64> dependencyFirstDlls,
    GuestLoadedModuleInfo64 executable,
    std::vector<GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t invocationExitAddress,
    std::uint32_t processId,
    std::uint64_t pebBase,
    std::uint64_t tebMinimumAddress,
    std::uint64_t tebMaximumAddressExclusive,
    std::uint64_t tlsMinimumAddress,
    std::uint64_t tlsMaximumAddressExclusive)
    : memory_(&memory), processModuleLayout_(std::move(processModuleLayout)),
      dependencyFirstDlls_(std::move(dependencyFirstDlls)),
      executable_(std::move(executable)), codeRegions_(std::move(codeRegions)),
      dispatcher_(&dispatcher), invocationExitAddress_(invocationExitAddress),
      processId_(processId), pebBase_(pebBase), tebMinimumAddress_(tebMinimumAddress),
      tebMaximumAddressExclusive_(tebMaximumAddressExclusive),
      tlsMinimumAddress_(tlsMinimumAddress),
      tlsMaximumAddressExclusive_(tlsMaximumAddressExclusive) {}

void GuestThreadTlsSchedulerAdapter64::bind(GuestThreadScheduler64& scheduler) {
    scheduler.setThreadCreatedCallback(
        [this](std::uint32_t id, std::uint64_t stackBase,
               std::uint64_t stackSize, cpu::CpuState64& state,
               std::uint32_t& error) {
            return attach(id, stackBase, stackSize, state, error);
        });
    scheduler.setThreadTerminatedCallback(
        [this](std::uint32_t id, cpu::CpuState64& state, std::string& error) {
            return detach(id, state, error);
        });
}

bool GuestThreadTlsSchedulerAdapter64::attach(
    std::uint32_t threadId, std::uint64_t stackBase,
    std::uint64_t stackSize, cpu::CpuState64& state, std::uint32_t& error) {
    error = 0U;
    if (memory_ == nullptr || dispatcher_ == nullptr || threadId == 0U ||
        stackBase == 0U || stackSize == 0U || pebBase_ == 0U ||
        stackSize > UINT64_MAX - stackBase || invocationExitAddress_ == 0U ||
        records_.contains(threadId)) {
        error = kGuestThreadErrorInvalidParameter64;
        return false;
    }

    std::uint64_t tebBase = 0U;
    if (!memory_->mapFirstAvailable(
            0x1000U, 0x1000U, tebMinimumAddress_,
            tebMaximumAddressExclusive_,
            cpu::MemoryPermissions64{true, true, false}, tebBase)) {
        error = kGuestThreadErrorNotEnoughMemory64;
        return false;
    }

    // Minimal x64 TEB fields used by the guest ABI: NT_TIB.Self,
    // ClientId.UniqueProcess/UniqueThread, and ThreadLocalStoragePointer.
    const bool tebInitialized =
        memory_->write64(tebBase + 0x08U, stackBase + stackSize) &&
        memory_->write64(tebBase + 0x10U, stackBase) &&
        memory_->write64(tebBase + 0x30U, tebBase) &&
        memory_->write64(tebBase + 0x40U, processId_) &&
        memory_->write64(tebBase + 0x48U, threadId) &&
        memory_->write64(tebBase + 0x58U, 0U) &&
        memory_->write64(tebBase + 0x60U, pebBase_);
    if (!tebInitialized) {
        static_cast<void>(memory_->unmap(tebBase, 0x1000U));
        error = kGuestThreadErrorNotEnoughMemory64;
        return false;
    }

    std::unique_ptr<GuestThreadTls64> tls;
    try { tls = std::make_unique<GuestThreadTls64>(); }
    catch (...) {
        static_cast<void>(memory_->unmap(tebBase, 0x1000U));
        error = kGuestThreadErrorNotEnoughMemory64;
        return false;
    }
    const auto initialized = tls->attach(
        *memory_, tebBase, processModuleLayout_, dependencyFirstDlls_,
        executable_, codeRegions_, *dispatcher_, stackBase, stackSize,
        invocationExitAddress_, tlsMinimumAddress_,
        tlsMaximumAddressExclusive_);
    if (!initialized.success) {
        static_cast<void>(tls->releaseAfterFailure(*memory_));
        static_cast<void>(memory_->unmap(tebBase, 0x1000U));
        error = kGuestThreadErrorInvalidParameter64;
        return false;
    }

    decltype(records_)::iterator inserted;
    try {
        const auto result = records_.try_emplace(threadId);
        if (!result.second) {
            static_cast<void>(tls->detach(
                *memory_, dependencyFirstDlls_, executable_, codeRegions_,
                *dispatcher_, stackBase, stackSize, invocationExitAddress_));
            static_cast<void>(memory_->unmap(tebBase, 0x1000U));
            error = kGuestThreadErrorInvalidParameter64;
            return false;
        }
        inserted = result.first;
    } catch (...) {
        const auto detached = tls->detach(
            *memory_, dependencyFirstDlls_, executable_, codeRegions_,
            *dispatcher_, stackBase, stackSize, invocationExitAddress_);
        if (!detached.success) static_cast<void>(tls->releaseAfterFailure(*memory_));
        static_cast<void>(memory_->unmap(tebBase, 0x1000U));
        error = kGuestThreadErrorNotEnoughMemory64;
        return false;
    }
    inserted->second = Record{tebBase, stackBase, stackSize, std::move(tls)};
    state.gsBase = tebBase;
    return true;
}

bool GuestThreadTlsSchedulerAdapter64::detach(
    std::uint32_t threadId, cpu::CpuState64& state, std::string& error) {
    const auto it = records_.find(threadId);
    if (it == records_.end()) {
        error = "No TEB/TLS record exists for the terminating x64 thread";
        return false;
    }
    auto& record = it->second;
    if (state.gsBase != record.tebBase) {
        error = "The terminating x64 thread has an unexpected GS base";
        return false;
    }
    const auto tlsState = record.tls->state();
    if (tlsState == GuestThreadTlsState64::failed) {
        error = "Thread TLS detach previously failed; guest mappings are retained";
        return false;
    }
    if (tlsState == GuestThreadTlsState64::attached) {
        const auto detached = record.tls->detach(
            *memory_, dependencyFirstDlls_, executable_, codeRegions_,
            *dispatcher_, record.stackBase, record.stackSize,
            invocationExitAddress_);
        if (!detached.success) {
            // Do not force-release TLS/TEB here. The scheduler will retain the
            // worker stack too, and the process owner must decide how to recover.
            error = detached.error.empty() ? "Thread TLS detach failed" : detached.error;
            return false;
        }
    } else if (tlsState != GuestThreadTlsState64::detached) {
        error = "Thread TLS is not in a detachable state";
        return false;
    }
    if (!memory_->unmap(record.tebBase, 0x1000U)) {
        error = "Could not release the detached thread TEB";
        return false;
    }
    records_.erase(it);
    return true;
}

bool GuestThreadTlsSchedulerAdapter64::shutdown(std::string& error) {
    error.clear();
    while (!records_.empty()) {
        auto it = records_.begin();
        cpu::CpuState64 state{};
        state.gsBase = it->second.tebBase;
        if (!detach(it->first, state, error)) return false;
    }
    return true;
}

std::uint64_t GuestThreadTlsSchedulerAdapter64::tebForThread(
    std::uint32_t threadId) const noexcept {
    const auto it = records_.find(threadId);
    return it == records_.end() ? 0U : it->second.tebBase;
}
std::size_t GuestThreadTlsSchedulerAdapter64::attachedThreadCount() const noexcept {
    return records_.size();
}

} // namespace wincompat::runtime
