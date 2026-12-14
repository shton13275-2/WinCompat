#pragma once

#include "wincompat/runtime/GuestThreadScheduler64.hpp"
#include "wincompat/runtime/GuestThreadTls64.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace wincompat::runtime {

// Concrete bridge between the scheduler lifecycle hooks and per-thread
// TEB/static-TLS ownership. The adapter must outlive all scheduled workers;
// call shutdown while their guest stacks are still mapped.
class GuestThreadTlsSchedulerAdapter64 {
public:
    GuestThreadTlsSchedulerAdapter64(
        cpu::Memory64& memory,
        std::vector<GuestTlsModuleLayout64> processModuleLayout,
        std::vector<GuestLoadedModuleInfo64> dependencyFirstDlls,
        GuestLoadedModuleInfo64 executable,
        std::vector<GuestCodeRegion64> codeRegions,
        const GuestApiDispatcher64& dispatcher,
        std::uint64_t invocationExitAddress,
        std::uint32_t processId,
        std::uint64_t pebBase,
        std::uint64_t tebMinimumAddress = 0x0000000076000000ULL,
        std::uint64_t tebMaximumAddressExclusive = 0x000000007F000000ULL,
        std::uint64_t tlsMinimumAddress = 0x0000000060000000ULL,
        std::uint64_t tlsMaximumAddressExclusive = 0x0000800000000000ULL);

    GuestThreadTlsSchedulerAdapter64(const GuestThreadTlsSchedulerAdapter64&) = delete;
    GuestThreadTlsSchedulerAdapter64& operator=(const GuestThreadTlsSchedulerAdapter64&) = delete;

    void bind(GuestThreadScheduler64& scheduler);
    [[nodiscard]] bool shutdown(std::string& error);
    [[nodiscard]] std::uint64_t tebForThread(std::uint32_t threadId) const noexcept;
    [[nodiscard]] std::size_t attachedThreadCount() const noexcept;

private:
    struct Record {
        std::uint64_t tebBase{0U};
        std::uint64_t stackBase{0U};
        std::uint64_t stackSize{0U};
        std::unique_ptr<GuestThreadTls64> tls;
    };

    [[nodiscard]] bool attach(
        std::uint32_t threadId, std::uint64_t stackBase,
        std::uint64_t stackSize, cpu::CpuState64& state,
        std::uint32_t& error);
    [[nodiscard]] bool detach(
        std::uint32_t threadId, cpu::CpuState64& state,
        std::string& error);

    cpu::Memory64* memory_;
    std::vector<GuestTlsModuleLayout64> processModuleLayout_;
    std::vector<GuestLoadedModuleInfo64> dependencyFirstDlls_;
    GuestLoadedModuleInfo64 executable_;
    std::vector<GuestCodeRegion64> codeRegions_;
    const GuestApiDispatcher64* dispatcher_;
    std::uint64_t invocationExitAddress_;
    std::uint32_t processId_;
    std::uint64_t pebBase_;
    std::uint64_t tebMinimumAddress_;
    std::uint64_t tebMaximumAddressExclusive_;
    std::uint64_t tlsMinimumAddress_;
    std::uint64_t tlsMaximumAddressExclusive_;
    std::map<std::uint32_t, Record> records_;
};

} // namespace wincompat::runtime
