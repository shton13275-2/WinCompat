#include "wincompat/runtime/GuestProcessBootstrap64.hpp"

#include "wincompat/pe/PEImage.hpp"
#include "wincompat/runtime/GuestModuleManager64.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace wincompat::runtime {
namespace {

constexpr std::uint16_t kImageFileDll = 0x2000U;
constexpr std::uint32_t kSectionMemExecute = 0x20000000U;
constexpr std::uint64_t kMaximumUserAddress = 0x00007FFFFFFFFFFFULL;

void unmapImage(cpu::Memory64& memory,
                const pe::LoadedImage64& image,
                std::uint32_t headerSize) noexcept {
    if (image.imageBase != 0U && headerSize != 0U) {
        static_cast<void>(memory.unmap(image.imageBase, headerSize));
    }
    for (const auto& section : image.sections) {
        if (section.mappedSize != 0U) {
            static_cast<void>(memory.unmap(section.base, section.mappedSize));
        }
    }
}

GuestProcessBootstrapResult64 failure(std::string message) {
    GuestProcessBootstrapResult64 result{};
    result.error = std::move(message);
    return result;
}

} // namespace

static GuestProcessBootstrapResult64 bootstrapPE32PlusProcessImpl(
    std::span<const std::uint8_t> file,
    cpu::Memory64& memory,
    const GuestProcessBootstrapOptions64& options,
    GuestModuleManager64* moduleManager,
    std::string_view imagePath) {
    const auto metadata = pe::loadMetadata(file);
    if (!metadata.valid) {
        return failure(metadata.error);
    }
    if (metadata.image.architecture != pe::Architecture::x64) {
        return failure("Process bootstrap requires a PE32+ x64 image");
    }
    if ((metadata.image.fileCharacteristics & kImageFileDll) != 0U) {
        return failure("A DLL cannot be used as the primary process image");
    }
    if (metadata.image.entryPointRva == 0U) {
        return failure("The PE32+ EXE has no entry point");
    }

    const auto imports = pe::loadImports(file, metadata.image);
    if (!imports.valid) {
        return failure(imports.error);
    }
    if (!imports.modules.empty() && moduleManager == nullptr) {
        return failure(
            "PE32+ EXE imports require the DLL-aware process bootstrap overload");
    }

    if (options.stackBase == 0U || options.stackSize < 0x1000U ||
        options.stackSize > static_cast<std::uint64_t>(
            std::numeric_limits<std::size_t>::max()) ||
        options.stackSize > std::numeric_limits<std::uint64_t>::max() -
            options.stackBase ||
        options.stackBase > kMaximumUserAddress ||
        options.stackBase + options.stackSize > kMaximumUserAddress + 1U ||
        (options.stackBase & 0xFULL) != 0U ||
        (options.stackSize & 0xFULL) != 0U ||
        options.exitAddress == 0U ||
        options.exitAddress > kMaximumUserAddress) {
        return failure("The x64 process stack or exit sentinel is invalid");
    }

    auto loaded = pe::loadPE32Plus(file, memory);
    if (!loaded.valid) {
        return failure(loaded.error);
    }

    const auto rollback = [&memory, &loaded, &metadata]() {
        unmapImage(memory, loaded, metadata.image.sizeOfHeaders);
    };

    if (!loaded.hasEntryPoint ||
        loaded.entryPoint != loaded.imageBase +
            static_cast<std::uint64_t>(metadata.image.entryPointRva) ||
        !memory.canExecute(loaded.entryPoint, 1U)) {
        rollback();
        return failure("Mapped PE32+ entry point is not executable");
    }

    std::vector<GuestCodeRegion64> codeRegions;
    for (const auto& section : loaded.sections) {
        if ((section.characteristics & kSectionMemExecute) == 0U ||
            section.mappedSize == 0U) {
            continue;
        }
        if (!memory.canExecute(section.base, section.mappedSize)) {
            rollback();
            return failure("An executable PE32+ section is not executable in guest memory");
        }
        codeRegions.push_back(GuestCodeRegion64{
            section.base, section.mappedSize
        });
    }
    if (codeRegions.empty()) {
        rollback();
        return failure("The PE32+ EXE has no executable sections");
    }

    const auto stackTop = options.stackBase + options.stackSize;
    const auto initialRsp = stackTop - 8U;
    const bool exitOverlapsImage = std::any_of(
        codeRegions.begin(), codeRegions.end(),
        [&options](const GuestCodeRegion64& region) {
            return options.exitAddress >= region.base &&
                options.exitAddress - region.base < region.size;
        });
    if (exitOverlapsImage ||
        (options.exitAddress >= options.stackBase &&
         options.exitAddress < stackTop)) {
        rollback();
        return failure("The x64 process exit sentinel overlaps a mapped region");
    }

    if (!memory.map(options.stackBase, options.stackSize,
                    cpu::MemoryPermissions64{true, true, false})) {
        rollback();
        return failure("Could not reserve the x64 process stack");
    }
    if (!memory.write64(initialRsp, options.exitAddress)) {
        static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
        rollback();
        return failure("Could not initialize the x64 process entry stack");
    }

    if (moduleManager != nullptr) {
        std::string dependencyError;
        if (!moduleManager->loadDependenciesForImage(
                imagePath, file, loaded, dependencyError)) {
            static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
            rollback();
            return failure(dependencyError);
        }
        auto dependencyRegions = moduleManager->snapshotExecutableRegions();
        codeRegions.insert(codeRegions.end(),
                           dependencyRegions.begin(),
                           dependencyRegions.end());
    }

    GuestProcessBootstrapResult64 result{};
    result.valid = true;
    result.image = std::move(loaded);
    result.codeRegions = std::move(codeRegions);
    result.stackBase = options.stackBase;
    result.stackSize = options.stackSize;
    result.exitAddress = options.exitAddress;
    result.initialState.rip = result.image.entryPoint;
    result.initialState.registers[
        cpu::registerIndex(cpu::Register64::rsp)] = initialRsp;
    result.initialState.rflags = cpu::flags64::reserved;
    return result;
}

GuestProcessBootstrapResult64 bootstrapPE32PlusProcess(
    std::span<const std::uint8_t> file,
    cpu::Memory64& memory,
    const GuestProcessBootstrapOptions64& options) {
    return bootstrapPE32PlusProcessImpl(
        file, memory, options, nullptr, {});
}

GuestProcessBootstrapResult64 bootstrapPE32PlusProcess(
    std::span<const std::uint8_t> file,
    std::string_view imagePath,
    cpu::Memory64& memory,
    GuestModuleManager64& moduleManager,
    const GuestProcessBootstrapOptions64& options) {
    return bootstrapPE32PlusProcessImpl(
        file, memory, options, &moduleManager, imagePath);
}

} // namespace wincompat::runtime
