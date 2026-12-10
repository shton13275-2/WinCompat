#include "wincompat/runtime/GuestProcessEnvironment.hpp"

#include <cstdint>
#include <limits>

namespace wincompat::runtime {
namespace {

constexpr std::uint32_t kErrorInvalidParameter = 87U;
constexpr std::uint32_t kErrorNotEnoughMemory = 8U;
constexpr std::uint32_t kErrorNoAccess = 998U;
constexpr std::uint32_t kNoExceptionList = 0xFFFFFFFFU;

bool validPageAddress(std::uint32_t address) noexcept {
    const auto end = static_cast<std::uint64_t>(address) +
        kGuestEnvironmentPageSize32;
    return (address % kGuestEnvironmentPageSize32) == 0U &&
        end <= static_cast<std::uint64_t>(
            std::numeric_limits<std::uint32_t>::max()) + 1ULL;
}

} // namespace

GuestProcessEnvironment32::GuestProcessEnvironment32(
    cpu::Memory32& memory,
    const GuestProcessEnvironmentOptions32& options) noexcept
    : memory_(&memory), options_(options) {}

GuestProcessEnvironment32::~GuestProcessEnvironment32() {
    releaseMappings();
}

void GuestProcessEnvironment32::releaseMappings() noexcept {
    if (memory_ != nullptr) {
        if (tebMapped_) {
            static_cast<void>(memory_->unmap(
                options_.primaryTebAddress, kGuestEnvironmentPageSize32));
            tebMapped_ = false;
        }
        if (pebMapped_) {
            static_cast<void>(memory_->unmap(
                options_.pebAddress, kGuestEnvironmentPageSize32));
            pebMapped_ = false;
        }
    }
    initialized_ = false;
}

bool GuestProcessEnvironment32::initialize(
    std::uint32_t imageBase,
    std::uint32_t processId,
    std::uint32_t primaryThreadId,
    const cpu::Stack32& primaryStack,
    std::uint32_t& error) {
    error = 0U;
    if (initialized_) {
        if (imageBase == imageBase_ && processId == processId_ &&
            primaryThreadId == primaryThreadId_) {
            return true;
        }
        error = kErrorInvalidParameter;
        error_ = "The guest process environment is already initialized differently";
        return false;
    }

    if (memory_ == nullptr || imageBase == 0U || processId == 0U ||
        primaryThreadId == 0U || !primaryStack.valid() ||
        !primaryStack.usesMemory(*memory_) ||
        primaryStack.base() >= primaryStack.top() ||
        !validPageAddress(options_.pebAddress) ||
        !validPageAddress(options_.primaryTebAddress) ||
        options_.pebAddress == options_.primaryTebAddress) {
        error = kErrorInvalidParameter;
        error_ = "The guest PEB/TEB configuration or primary stack is invalid";
        return false;
    }

    if (!memory_->map(
            options_.pebAddress, kGuestEnvironmentPageSize32,
            cpu::MemoryPermissions{true, true, false})) {
        error = kErrorNotEnoughMemory;
        error_ = "Could not map the guest PEB page";
        return false;
    }
    pebMapped_ = true;

    if (!memory_->map(
            options_.primaryTebAddress, kGuestEnvironmentPageSize32,
            cpu::MemoryPermissions{true, true, false})) {
        releaseMappings();
        error = kErrorNotEnoughMemory;
        error_ = "Could not map the primary guest TEB page";
        return false;
    }
    tebMapped_ = true;

    const auto pebInitialized =
        memory_->write8(
            options_.pebAddress + kGuestPeb32BeingDebuggedOffset, 0U) &&
        memory_->write32(
            options_.pebAddress + kGuestPeb32ImageBaseOffset, imageBase);
    const auto tebInitialized =
        memory_->write32(
            options_.primaryTebAddress + kGuestTeb32ExceptionListOffset,
            kNoExceptionList) &&
        memory_->write32(
            options_.primaryTebAddress + kGuestTeb32StackBaseOffset,
            primaryStack.top()) &&
        memory_->write32(
            options_.primaryTebAddress + kGuestTeb32StackLimitOffset,
            primaryStack.base()) &&
        memory_->write32(
            options_.primaryTebAddress + kGuestTeb32SelfOffset,
            options_.primaryTebAddress) &&
        memory_->write32(
            options_.primaryTebAddress + kGuestTeb32ClientIdProcessOffset,
            processId) &&
        memory_->write32(
            options_.primaryTebAddress + kGuestTeb32ClientIdThreadOffset,
            primaryThreadId) &&
        memory_->write32(
            options_.primaryTebAddress +
                kGuestTeb32ProcessEnvironmentBlockOffset,
            options_.pebAddress) &&
        memory_->write32(
            options_.primaryTebAddress + kGuestTeb32LastErrorValueOffset, 0U);

    if (!pebInitialized || !tebInitialized) {
        releaseMappings();
        error = kErrorNoAccess;
        error_ = "Could not initialize the guest PEB/TEB fields";
        return false;
    }

    imageBase_ = imageBase;
    processId_ = processId;
    primaryThreadId_ = primaryThreadId;
    initialized_ = true;
    error_.clear();
    return true;
}

bool GuestProcessEnvironment32::initialized() const noexcept {
    return initialized_;
}

std::uint32_t GuestProcessEnvironment32::pebAddress() const noexcept {
    return initialized_ ? options_.pebAddress : 0U;
}

std::uint32_t GuestProcessEnvironment32::primaryTebAddress() const noexcept {
    return initialized_ ? options_.primaryTebAddress : 0U;
}

const std::string& GuestProcessEnvironment32::error() const noexcept {
    return error_;
}

} // namespace wincompat::runtime
