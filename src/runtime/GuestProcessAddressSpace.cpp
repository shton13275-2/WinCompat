#include "wincompat/runtime/GuestProcessAddressSpace.hpp"

#include "wincompat/cpu/X86Interpreter.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

namespace wincompat::runtime {

GuestProcessAddressSpace32::GuestProcessAddressSpace32(
    const GuestProcessAddressSpaceOptions32& options)
    : options_(options),
      memory_(options.memoryCapacityBytes) {}

bool GuestProcessAddressSpace32::loadExecutable(
    std::span<const std::uint8_t> executableBytes) {
    if (loadAttempted_) {
        error_ = "A process address space can load only one executable";
        return false;
    }
    loadAttempted_ = true;

    if (executableBytes.empty()) {
        error_ = "The executable image is empty";
        return false;
    }

    try {
        executableBytes_.assign(executableBytes.begin(), executableBytes.end());
    } catch (...) {
        error_ = "Could not retain the executable bytes for import resolution";
        return false;
    }

    mainImage_ = pe::loadPE32(
        executableBytes, memory_, options_.imageOptions);
    if (!mainImage_.valid) {
        error_ = mainImage_.error.empty()
            ? "Could not map the PE32 main image"
            : mainImage_.error;
        return false;
    }

    const auto stackEnd =
        static_cast<std::uint64_t>(options_.primaryStackBase) +
        static_cast<std::uint64_t>(options_.primaryStackSize);
    if (options_.primaryStackSize < 4096U ||
        stackEnd > std::numeric_limits<std::uint32_t>::max()) {
        error_ = "The primary guest stack range is invalid";
        return false;
    }

    try {
        primaryStack_ = std::make_unique<cpu::Stack32>(
            memory_, options_.primaryStackBase, options_.primaryStackSize);
    } catch (...) {
        error_ = "Could not allocate the primary guest stack";
        return false;
    }
    if (!primaryStack_->valid()) {
        primaryStack_.reset();
        error_ = "The primary guest stack overlaps mapped memory or exceeds capacity";
        return false;
    }

    error_.clear();
    return true;
}

ImportBindResult GuestProcessAddressSpace32::bindImports(
    const ApiRegistry& registry) {
    ImportBindResult result{};
    if (!ready()) {
        result.error = "Cannot bind imports before the process image and stack are ready";
        error_ = result.error;
        return result;
    }
    if (importsBound_) {
        result.valid = true;
        result.boundCount = boundImportCount_;
        return result;
    }

    result = bindPE32Imports(
        executableBytes_, mainImage_, registry, memory_);
    if (!result.valid) {
        error_ = result.error.empty()
            ? "Could not resolve the main executable imports"
            : result.error;
        return result;
    }

    importsBound_ = true;
    boundImportCount_ = result.boundCount;
    error_.clear();
    return result;
}

bool GuestProcessAddressSpace32::ready() const noexcept {
    return mainImage_.valid && primaryStack_ != nullptr &&
        primaryStack_->valid();
}

bool GuestProcessAddressSpace32::executionReady() const noexcept {
    return ready() && mainImage_.hasEntryPoint && importsBound_;
}

bool GuestProcessAddressSpace32::importsBound() const noexcept {
    return importsBound_;
}

std::size_t GuestProcessAddressSpace32::boundImportCount() const noexcept {
    return boundImportCount_;
}

bool GuestProcessAddressSpace32::loadAttempted() const noexcept {
    return loadAttempted_;
}

const std::string& GuestProcessAddressSpace32::error() const noexcept {
    return error_;
}

cpu::Memory32& GuestProcessAddressSpace32::memory() noexcept {
    return memory_;
}

const cpu::Memory32& GuestProcessAddressSpace32::memory() const noexcept {
    return memory_;
}

cpu::Stack32* GuestProcessAddressSpace32::primaryStack() noexcept {
    return primaryStack_.get();
}

const cpu::Stack32* GuestProcessAddressSpace32::primaryStack() const noexcept {
    return primaryStack_.get();
}

const pe::LoadedImage32& GuestProcessAddressSpace32::mainImage() const noexcept {
    return mainImage_;
}

cpu::CpuState32 GuestProcessAddressSpace32::initialCpuState() const noexcept {
    cpu::CpuState32 state{};
    if (!ready()) {
        return state;
    }

    state.eip = mainImage_.entryPoint;
    state.registers[static_cast<std::size_t>(cpu::Register32::esp)] =
        primaryStack_->stackPointer();
    return state;
}

} // namespace wincompat::runtime
