#include "wincompat/runtime/GuestProcessBootstrap64.hpp"

#include "wincompat/pe/PEImage.hpp"
#include "wincompat/runtime/GuestModuleManager64.hpp"
#include "wincompat/runtime/GuestProcessEnvironment64.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <string>
#include <vector>
#include <utility>

namespace wincompat::runtime {
namespace {

constexpr std::uint16_t kImageFileDll = 0x2000U;
constexpr std::uint32_t kSectionMemExecute = 0x20000000U;
constexpr std::uint64_t kMaximumUserAddress = 0x00007FFFFFFFFFFFULL;
constexpr std::uint64_t kEnvironmentPageSize = 0x1000ULL;
constexpr std::uint64_t kPebBeingDebuggedOffset = 0x02ULL;
constexpr std::uint64_t kPebImageBaseOffset = 0x10ULL;
constexpr std::uint64_t kTebStackBaseOffset = 0x08ULL;
constexpr std::uint64_t kTebStackLimitOffset = 0x10ULL;
constexpr std::uint64_t kTebSelfOffset = 0x30ULL;
constexpr std::uint64_t kTebClientIdOffset = 0x40ULL;
constexpr std::uint64_t kTebPebOffset = 0x60ULL;
constexpr std::uint64_t kTebLastErrorOffset = 0x68ULL;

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


bool writeMemory32(cpu::Memory64& memory, std::uint64_t address,
                    std::uint32_t value) noexcept {
    const std::array<std::uint8_t, 4U> bytes{
        static_cast<std::uint8_t>(value & 0xFFU),
        static_cast<std::uint8_t>((value >> 8U) & 0xFFU),
        static_cast<std::uint8_t>((value >> 16U) & 0xFFU),
        static_cast<std::uint8_t>((value >> 24U) & 0xFFU)};
    return memory.writeBytes(address, bytes);
}

bool appendUtf16(std::string_view input, std::vector<std::uint8_t>& output) {
    output.clear();
    for (std::size_t index = 0U; index < input.size();) {
        const auto first = static_cast<std::uint8_t>(input[index]);
        std::uint32_t codePoint = 0U;
        std::size_t count = 0U;
        if (first <= 0x7FU) { codePoint = first; count = 1U; }
        else if (first >= 0xC2U && first <= 0xDFU) { codePoint = first & 0x1FU; count = 2U; }
        else if (first >= 0xE0U && first <= 0xEFU) { codePoint = first & 0x0FU; count = 3U; }
        else if (first >= 0xF0U && first <= 0xF4U) { codePoint = first & 0x07U; count = 4U; }
        else return false;
        if (count > input.size() - index) return false;
        for (std::size_t part = 1U; part < count; ++part) {
            const auto next = static_cast<std::uint8_t>(input[index + part]);
            if ((next & 0xC0U) != 0x80U) return false;
            codePoint = (codePoint << 6U) | (next & 0x3FU);
        }
        if ((count == 2U && codePoint < 0x80U) ||
            (count == 3U && codePoint < 0x800U) ||
            (count == 4U && codePoint < 0x10000U) ||
            codePoint == 0U || codePoint > 0x10FFFFU ||
            (codePoint >= 0xD800U && codePoint <= 0xDFFFU)) return false;
        const auto append16 = [&output](std::uint16_t value) {
            output.push_back(static_cast<std::uint8_t>(value & 0xFFU));
            output.push_back(static_cast<std::uint8_t>(value >> 8U));
        };
        if (codePoint <= 0xFFFFU) append16(static_cast<std::uint16_t>(codePoint));
        else {
            codePoint -= 0x10000U;
            append16(static_cast<std::uint16_t>(0xD800U + (codePoint >> 10U)));
            append16(static_cast<std::uint16_t>(0xDC00U + (codePoint & 0x3FFU)));
        }
        index += count;
    }
    return true;
}

bool writeUnicodeString64(cpu::Memory64& memory, std::uint64_t structure,
                          std::uint64_t buffer, std::string_view value) {
    std::vector<std::uint8_t> encoded;
    try {
        if (!appendUtf16(value, encoded) ||
            encoded.size() > 0xFFFCU) return false;
    } catch (...) { return false; }
    const auto length = static_cast<std::uint16_t>(encoded.size());
    const auto maximum = static_cast<std::uint16_t>(encoded.size() + 2U);
    encoded.push_back(0U);
    encoded.push_back(0U);
    const std::array<std::uint8_t, 4U> lengths{
        static_cast<std::uint8_t>(length & 0xFFU),
        static_cast<std::uint8_t>(length >> 8U),
        static_cast<std::uint8_t>(maximum & 0xFFU),
        static_cast<std::uint8_t>(maximum >> 8U)};
    return memory.writeBytes(buffer, encoded) &&
        memory.writeBytes(structure, lengths) &&
        memory.write64(structure + kGuestUnicodeString64BufferOffset, buffer);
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
        options.exitAddress > kMaximumUserAddress ||
        options.pebBase == 0U || options.tebBase == 0U ||
        (options.pebBase % kEnvironmentPageSize) != 0U ||
        (options.tebBase % kEnvironmentPageSize) != 0U ||
        options.pebBase > kMaximumUserAddress - kEnvironmentPageSize + 1U ||
        options.tebBase > kMaximumUserAddress - kEnvironmentPageSize + 1U ||
        options.processParametersBase == 0U ||
        (options.processParametersBase % kEnvironmentPageSize) != 0U ||
        options.processParametersBase > kMaximumUserAddress - kEnvironmentPageSize + 1U ||
        options.loaderDataBase == 0U ||
        (options.loaderDataBase % kEnvironmentPageSize) != 0U ||
        options.loaderDataBase > kMaximumUserAddress - kEnvironmentPageSize + 1U ||
        options.processId == 0U || options.threadId == 0U) {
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

    const auto overlaps = [](std::uint64_t firstBase,
                             std::uint64_t firstSize,
                             std::uint64_t secondBase,
                             std::uint64_t secondSize) {
        return firstBase < secondBase + secondSize &&
            secondBase < firstBase + firstSize;
    };
    if (overlaps(options.pebBase, kEnvironmentPageSize,
                 options.tebBase, kEnvironmentPageSize) ||
        overlaps(options.pebBase, kEnvironmentPageSize,
                 options.stackBase, options.stackSize) ||
        overlaps(options.tebBase, kEnvironmentPageSize,
                 options.stackBase, options.stackSize) ||
        overlaps(options.processParametersBase, kEnvironmentPageSize,
                 options.stackBase, options.stackSize) ||
        overlaps(options.processParametersBase, kEnvironmentPageSize,
                 options.pebBase, kEnvironmentPageSize) ||
        overlaps(options.processParametersBase, kEnvironmentPageSize,
                 options.tebBase, kEnvironmentPageSize) ||
        overlaps(options.loaderDataBase, kEnvironmentPageSize,
                 options.stackBase, options.stackSize) ||
        overlaps(options.loaderDataBase, kEnvironmentPageSize,
                 options.pebBase, kEnvironmentPageSize) ||
        overlaps(options.loaderDataBase, kEnvironmentPageSize,
                 options.tebBase, kEnvironmentPageSize) ||
        overlaps(options.loaderDataBase, kEnvironmentPageSize,
                 options.processParametersBase, kEnvironmentPageSize) ||
        overlaps(options.processParametersBase, kEnvironmentPageSize,
                 options.exitAddress, 1U) ||
        overlaps(options.pebBase, kEnvironmentPageSize,
                 options.exitAddress, 1U) ||
        overlaps(options.tebBase, kEnvironmentPageSize,
                 options.exitAddress, 1U) ||
        std::any_of(codeRegions.begin(), codeRegions.end(),
            [&overlaps, &options](const GuestCodeRegion64& region) {
                return overlaps(options.pebBase, kEnvironmentPageSize,
                                region.base, region.size) ||
                    overlaps(options.tebBase, kEnvironmentPageSize,
                             region.base, region.size) ||
                    overlaps(options.processParametersBase, kEnvironmentPageSize,
                             region.base, region.size) ||
                    overlaps(options.loaderDataBase, kEnvironmentPageSize,
                             region.base, region.size);
            })) {
        static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
        rollback();
        return failure("The x64 PEB/TEB mappings overlap another process region");
    }

    const cpu::MemoryPermissions64 environmentPermissions{true, true, false};
    if (!memory.map(options.pebBase, kEnvironmentPageSize,
                    environmentPermissions)) {
        static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
        rollback();
        return failure("Could not reserve the x64 process PEB");
    }
    if (!memory.map(options.tebBase, kEnvironmentPageSize,
                    environmentPermissions)) {
        static_cast<void>(memory.unmap(options.pebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
        rollback();
        return failure("Could not reserve the x64 process TEB");
    }

    if (!memory.map(options.processParametersBase, kEnvironmentPageSize,
                    environmentPermissions)) {
        static_cast<void>(memory.unmap(options.tebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.pebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
        rollback();
        return failure("Could not reserve x64 process parameters");
    }

    const std::string effectiveImagePath = imagePath.empty()
        ? std::string("C:\\program.exe") : std::string(imagePath);
    const std::string commandLine = effectiveImagePath;
    const auto imagePathBuffer = options.processParametersBase + 0x200U;
    const auto commandLineBuffer = options.processParametersBase + 0x400U;
    const auto currentDirectoryBuffer = options.processParametersBase + 0x600U;
    const auto separator = effectiveImagePath.find_last_of("/\\");
    const std::string currentDirectory = separator == std::string::npos
        ? std::string("C:\\") : effectiveImagePath.substr(0U, separator + 1U);
    const bool parametersInitialized =
        writeMemory32(memory, options.processParametersBase +
                           kGuestProcessParameters64MaximumLengthOffset,
                       static_cast<std::uint32_t>(kGuestProcessParameters64MinimumSize)) &&
        writeMemory32(memory, options.processParametersBase +
                           kGuestProcessParameters64LengthOffset,
                       static_cast<std::uint32_t>(kGuestProcessParameters64MinimumSize)) &&
        writeMemory32(memory, options.processParametersBase +
                           kGuestProcessParameters64FlagsOffset, 1U) &&
        writeUnicodeString64(memory, options.processParametersBase +
                                 kGuestProcessParameters64CurrentDirectoryOffset,
                             currentDirectoryBuffer, currentDirectory) &&
        writeUnicodeString64(memory, options.processParametersBase +
                                 kGuestProcessParameters64ImagePathOffset,
                             imagePathBuffer, effectiveImagePath) &&
        writeUnicodeString64(memory, options.processParametersBase +
                                 kGuestProcessParameters64CommandLineOffset,
                             commandLineBuffer, commandLine) &&
        memory.write64(options.pebBase + kGuestPeb64ProcessParametersOffset,
                       options.processParametersBase);
    if (!parametersInitialized) {
        static_cast<void>(memory.unmap(options.processParametersBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.tebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.pebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
        rollback();
        return failure("Could not initialize x64 process parameters");
    }

    const std::uint8_t notDebugged = 0U;
    const bool pebInitialized =
        memory.writeBytes(options.pebBase + kPebBeingDebuggedOffset,
                          std::span<const std::uint8_t>(&notDebugged, 1U)) &&
        memory.write64(options.pebBase + kPebImageBaseOffset,
                       loaded.imageBase);
    const bool tebInitialized =
        memory.write64(options.tebBase + kTebStackBaseOffset, stackTop) &&
        memory.write64(options.tebBase + kTebStackLimitOffset,
                       options.stackBase) &&
        memory.write64(options.tebBase + kTebSelfOffset, options.tebBase) &&
        memory.write64(options.tebBase + kTebClientIdOffset,
                       options.processId) &&
        memory.write64(options.tebBase + kTebClientIdOffset + 8U,
                       options.threadId) &&
        memory.write64(options.tebBase + kTebPebOffset, options.pebBase) &&
        memory.write64(options.tebBase + kTebLastErrorOffset, 0U);
    if (!pebInitialized || !tebInitialized) {
        static_cast<void>(memory.unmap(options.processParametersBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.tebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.pebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
        rollback();
        return failure("Could not initialize the x64 process PEB/TEB");
    }

    if (moduleManager != nullptr) {
        std::string dependencyError;
        if (!moduleManager->loadDependenciesForImage(
                imagePath, file, loaded, dependencyError)) {
            static_cast<void>(memory.unmap(options.processParametersBase, kEnvironmentPageSize));
            static_cast<void>(memory.unmap(options.tebBase, kEnvironmentPageSize));
            static_cast<void>(memory.unmap(options.pebBase, kEnvironmentPageSize));
            static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
            rollback();
            return failure(dependencyError);
        }
        auto dependencyRegions = moduleManager->snapshotExecutableRegions();
        codeRegions.insert(codeRegions.end(),
                           dependencyRegions.begin(),
                           dependencyRegions.end());
    }

    if (!memory.map(options.loaderDataBase, kEnvironmentPageSize,
                    environmentPermissions)) {
        static_cast<void>(memory.unmap(options.processParametersBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.tebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.pebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
        rollback();
        return failure("Could not reserve x64 loader data");
    }
    const auto loadHead = options.loaderDataBase + kGuestPebLdrData64InLoadOrderOffset;
    const auto memoryHead = options.loaderDataBase + kGuestPebLdrData64InMemoryOrderOffset;
    const auto initHead = options.loaderDataBase + kGuestPebLdrData64InInitializationOrderOffset;
    struct LoaderEntry {
        std::string fullName;
        std::string baseName;
        std::uint64_t imageBase{0U};
        std::uint64_t entryPoint{0U};
        std::uint32_t imageSize{0U};
    };
    std::vector<LoaderEntry> loaderEntries;
    try {
        const auto slash = effectiveImagePath.find_last_of("/\\");
        auto mainBaseName = slash == std::string::npos
            ? effectiveImagePath : effectiveImagePath.substr(slash + 1U);
        if (mainBaseName.empty()) mainBaseName = "program.exe";
        loaderEntries.push_back(LoaderEntry{
            effectiveImagePath, mainBaseName, loaded.imageBase,
            loaded.entryPoint, metadata.image.sizeOfImage});
        if (moduleManager != nullptr) {
            for (const auto& module : moduleManager->snapshotLoadedModules()) {
                loaderEntries.push_back(LoaderEntry{
                    module.fullName, module.baseName, module.imageBase,
                    module.entryPoint, module.imageSize});
            }
        }
    } catch (...) {
        static_cast<void>(memory.unmap(options.loaderDataBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.processParametersBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.tebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.pebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
        rollback();
        return failure("Could not collect x64 loader entries");
    }
    constexpr std::uint64_t loaderEntryStart = 0x100U;
    const auto loaderEntryBytes =
        static_cast<std::uint64_t>(loaderEntries.size()) *
        kGuestLdrEntry64MinimumSize;
    std::uint64_t loaderCursor = loaderEntryStart + loaderEntryBytes;
    std::vector<std::array<std::uint64_t, 2U>> loaderNameBuffers;
    try {
        loaderNameBuffers.reserve(loaderEntries.size());
        for (const auto& entry : loaderEntries) {
            std::vector<std::uint8_t> fullName;
            std::vector<std::uint8_t> baseName;
            if (!appendUtf16(entry.fullName, fullName) ||
                !appendUtf16(entry.baseName, baseName) ||
                fullName.size() > 0xFFFCU || baseName.size() > 0xFFFCU) {
                loaderCursor = kEnvironmentPageSize + 1U;
                break;
            }
            loaderNameBuffers.push_back({loaderCursor, loaderCursor + fullName.size() + 2U});
            loaderCursor += fullName.size() + baseName.size() + 4U;
        }
    } catch (...) {
        loaderCursor = kEnvironmentPageSize + 1U;
    }
    const std::uint8_t ldrInitialized = 1U;
    bool loaderInitialized = loaderCursor <= kEnvironmentPageSize &&
        writeMemory32(memory, options.loaderDataBase + kGuestPebLdrData64LengthOffset,
                      static_cast<std::uint32_t>(kGuestPebLdrData64MinimumSize)) &&
        memory.writeBytes(options.loaderDataBase + kGuestPebLdrData64InitializedOffset,
                          std::span<const std::uint8_t>(&ldrInitialized, 1U));
    const std::array<std::uint64_t, 3U> listHeads{loadHead, memoryHead, initHead};
    const std::array<std::uint64_t, 3U> linkOffsets{
        kGuestLdrEntry64InLoadOrderLinksOffset,
        kGuestLdrEntry64InMemoryOrderLinksOffset,
        kGuestLdrEntry64InInitializationOrderLinksOffset};
    for (std::size_t list = 0U; loaderInitialized && list < listHeads.size(); ++list) {
        const auto head = listHeads[list];
        const auto first = loaderEntries.empty()
            ? head : options.loaderDataBase + loaderEntryStart + linkOffsets[list];
        const auto last = loaderEntries.empty()
            ? head : options.loaderDataBase + loaderEntryStart +
                (loaderEntries.size() - 1U) * kGuestLdrEntry64MinimumSize +
                linkOffsets[list];
        loaderInitialized = memory.write64(head, first) &&
            memory.write64(head + 8U, last);
        for (std::size_t index = 0U; loaderInitialized && index < loaderEntries.size(); ++index) {
            const auto link = options.loaderDataBase + loaderEntryStart +
                index * kGuestLdrEntry64MinimumSize + linkOffsets[list];
            const auto next = index + 1U < loaderEntries.size()
                ? link + kGuestLdrEntry64MinimumSize : head;
            const auto previous = index > 0U
                ? link - kGuestLdrEntry64MinimumSize : head;
            loaderInitialized = memory.write64(link, next) &&
                memory.write64(link + 8U, previous);
        }
    }
    loaderCursor = loaderEntryStart + loaderEntryBytes;
    for (std::size_t index = 0U; loaderInitialized && index < loaderEntries.size(); ++index) {
        const auto& entryData = loaderEntries[index];
        const auto entry = options.loaderDataBase + loaderEntryStart +
            index * kGuestLdrEntry64MinimumSize;
        const auto fullBuffer = options.loaderDataBase + loaderNameBuffers[index][0U];
        const auto baseBuffer = options.loaderDataBase + loaderNameBuffers[index][1U];
        loaderInitialized =
            writeUnicodeString64(memory, entry + kGuestLdrEntry64FullDllNameOffset,
                                 fullBuffer, entryData.fullName) &&
            writeUnicodeString64(memory, entry + kGuestLdrEntry64BaseDllNameOffset,
                                 baseBuffer, entryData.baseName) &&
            memory.write64(entry + kGuestLdrEntry64DllBaseOffset, entryData.imageBase) &&
            memory.write64(entry + kGuestLdrEntry64EntryPointOffset, entryData.entryPoint) &&
            writeMemory32(memory, entry + kGuestLdrEntry64SizeOfImageOffset,
                          entryData.imageSize);
    }
    loaderInitialized = loaderInitialized &&
        memory.write64(options.pebBase + kGuestPeb64LdrOffset, options.loaderDataBase);
    if (!loaderInitialized) {
        static_cast<void>(memory.unmap(options.loaderDataBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.processParametersBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.tebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.pebBase, kEnvironmentPageSize));
        static_cast<void>(memory.unmap(options.stackBase, options.stackSize));
        rollback();
        return failure("Could not initialize x64 loader lists");
    }
    GuestProcessBootstrapResult64 result{};
    result.valid = true;
    result.headerSize = metadata.image.sizeOfHeaders;
    result.image = std::move(loaded);
    result.codeRegions = std::move(codeRegions);
    result.stackBase = options.stackBase;
    result.stackSize = options.stackSize;
    result.exitAddress = options.exitAddress;
    result.pebBase = options.pebBase;
    result.tebBase = options.tebBase;
    result.processParametersBase = options.processParametersBase;
    result.loaderDataBase = options.loaderDataBase;
    result.initialState.rip = result.image.entryPoint;
    result.initialState.gsBase = options.tebBase;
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


bool releaseGuestProcessBootstrap64(
    cpu::Memory64& memory, GuestProcessBootstrapResult64& bootstrap) {
    if (bootstrap.headerSize != 0U && bootstrap.image.imageBase != 0U) {
        if (!memory.unmap(bootstrap.image.imageBase, bootstrap.headerSize)) {
            return false;
        }
        bootstrap.headerSize = 0U;
    }

    for (std::size_t index = bootstrap.image.sections.size(); index > 0U; --index) {
        const auto slot = index - 1U;
        const auto section = bootstrap.image.sections[slot];
        if (section.mappedSize != 0U &&
            !memory.unmap(section.base, section.mappedSize)) {
            return false;
        }
        bootstrap.image.sections.erase(
            bootstrap.image.sections.begin() +
            static_cast<std::ptrdiff_t>(slot));
    }

    if (bootstrap.stackSize != 0U && bootstrap.stackBase != 0U) {
        if (!memory.unmap(bootstrap.stackBase, bootstrap.stackSize)) {
            return false;
        }
        bootstrap.stackBase = 0U;
        bootstrap.stackSize = 0U;
    }

    constexpr std::uint64_t environmentPageSize = 0x1000U;
    if (bootstrap.loaderDataBase != 0U) {
        if (!memory.unmap(bootstrap.loaderDataBase, environmentPageSize)) return false;
        bootstrap.loaderDataBase = 0U;
    }
    if (bootstrap.processParametersBase != 0U) {
        if (!memory.unmap(bootstrap.processParametersBase, environmentPageSize)) {
            return false;
        }
        bootstrap.processParametersBase = 0U;
    }
    if (bootstrap.tebBase != 0U) {
        if (!memory.unmap(bootstrap.tebBase, environmentPageSize)) {
            return false;
        }
        bootstrap.tebBase = 0U;
    }
    if (bootstrap.pebBase != 0U) {
        if (!memory.unmap(bootstrap.pebBase, environmentPageSize)) {
            return false;
        }
        bootstrap.pebBase = 0U;
    }

    bootstrap.image.imageBase = 0U;
    bootstrap.image.entryPoint = 0U;
    bootstrap.image.hasEntryPoint = false;
    bootstrap.image.valid = false;
    bootstrap.codeRegions.clear();
    bootstrap.exitAddress = 0U;
    bootstrap.valid = false;
    bootstrap.initialState = {};
    return true;
}

} // namespace wincompat::runtime
