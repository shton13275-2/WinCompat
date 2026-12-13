#include "wincompat/runtime/GuestProcessEnvironment.hpp"

#include <algorithm>
#include <cctype>
#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <span>
#include <string_view>
#include <vector>
#include <utility>

namespace wincompat::runtime {
namespace {

constexpr std::uint32_t kErrorInvalidParameter = 87U;
constexpr std::uint32_t kErrorNotEnoughMemory = 8U;
constexpr std::uint32_t kErrorNoAccess = 998U;
constexpr std::uint32_t kErrorFilenameExcedRange = 206U;
constexpr std::uint32_t kNoExceptionList = 0xFFFFFFFFU;
constexpr std::uint32_t kProcessParametersStringOffset = 0x100U;
constexpr std::size_t kMaximumLoaderModules = 129U;
constexpr std::uint32_t kMaximumLoaderDataBytes = 1024U * 1024U;
constexpr std::size_t kMaximumInputUtf8Bytes = 2048U;

bool validPageAddress(std::uint32_t address) noexcept {
    const auto end = static_cast<std::uint64_t>(address) +
        kGuestEnvironmentPageSize32;
    return (address % kGuestEnvironmentPageSize32) == 0U &&
        end <= static_cast<std::uint64_t>(
            std::numeric_limits<std::uint32_t>::max()) + 1ULL;
}

bool environmentNameEqual(
    std::string_view left,
    std::string_view right) noexcept {
    if (left.size() != right.size()) {
        return false;
    }
    for (std::size_t index = 0U; index < left.size(); ++index) {
        if (std::tolower(static_cast<unsigned char>(left[index])) !=
            std::tolower(static_cast<unsigned char>(right[index]))) {
            return false;
        }
    }
    return true;
}

bool environmentNameLess(
    std::string_view left,
    std::string_view right) noexcept {
    const auto common = std::min(left.size(), right.size());
    for (std::size_t index = 0U; index < common; ++index) {
        const auto leftByte = std::tolower(
            static_cast<unsigned char>(left[index]));
        const auto rightByte = std::tolower(
            static_cast<unsigned char>(right[index]));
        if (leftByte != rightByte) {
            return leftByte < rightByte;
        }
    }
    return left.size() < right.size();
}


void store16(std::span<std::uint8_t> bytes,
             std::size_t offset,
             std::uint16_t value) noexcept {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1U] = static_cast<std::uint8_t>(value >> 8U);
}

void store32(std::span<std::uint8_t> bytes,
             std::size_t offset,
             std::uint32_t value) noexcept {
    for (std::size_t index = 0U; index < 4U; ++index) {
        bytes[offset + index] = static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xFFU);
    }
}

bool writeMemory16(
    cpu::Memory32& memory,
    std::uint32_t address,
    std::uint16_t value) noexcept {
    return memory.write8(address, static_cast<std::uint8_t>(value & 0xFFU)) &&
        memory.write8(address + 1U, static_cast<std::uint8_t>(value >> 8U));
}

bool encodeUtf8ToUtf16(std::string_view input,
                       std::vector<std::uint8_t>& output) {
    output.clear();
    if (input.size() > kMaximumInputUtf8Bytes) {
        return false;
    }

    for (std::size_t index = 0U; index < input.size();) {
        const auto first = static_cast<std::uint8_t>(input[index]);
        std::uint32_t codePoint = 0U;
        std::size_t sequenceLength = 0U;
        if (first <= 0x7FU) {
            codePoint = first;
            sequenceLength = 1U;
        } else if (first >= 0xC2U && first <= 0xDFU) {
            codePoint = first & 0x1FU;
            sequenceLength = 2U;
        } else if (first >= 0xE0U && first <= 0xEFU) {
            codePoint = first & 0x0FU;
            sequenceLength = 3U;
        } else if (first >= 0xF0U && first <= 0xF4U) {
            codePoint = first & 0x07U;
            sequenceLength = 4U;
        } else {
            return false;
        }

        if (sequenceLength > input.size() - index) {
            return false;
        }
        for (std::size_t continuation = 1U;
             continuation < sequenceLength; ++continuation) {
            const auto byte = static_cast<std::uint8_t>(
                input[index + continuation]);
            if ((byte & 0xC0U) != 0x80U) {
                return false;
            }
            codePoint = (codePoint << 6U) | (byte & 0x3FU);
        }

        const bool overlong =
            (sequenceLength == 2U && codePoint < 0x80U) ||
            (sequenceLength == 3U && codePoint < 0x800U) ||
            (sequenceLength == 4U && codePoint < 0x10000U);
        if (overlong || codePoint == 0U || codePoint > 0x10FFFFU ||
            (codePoint >= 0xD800U && codePoint <= 0xDFFFU)) {
            return false;
        }

        if (codePoint <= 0xFFFFU) {
            output.push_back(static_cast<std::uint8_t>(codePoint & 0xFFU));
            output.push_back(static_cast<std::uint8_t>(codePoint >> 8U));
        } else {
            codePoint -= 0x10000U;
            const auto high = static_cast<std::uint16_t>(
                0xD800U + (codePoint >> 10U));
            const auto low = static_cast<std::uint16_t>(
                0xDC00U + (codePoint & 0x3FFU));
            output.push_back(static_cast<std::uint8_t>(high & 0xFFU));
            output.push_back(static_cast<std::uint8_t>(high >> 8U));
            output.push_back(static_cast<std::uint8_t>(low & 0xFFU));
            output.push_back(static_cast<std::uint8_t>(low >> 8U));
        }
        index += sequenceLength;
    }
    return true;
}

bool appendUnicodeString(
    std::span<std::uint8_t> page,
    std::uint32_t guestPageBase,
    std::uint32_t descriptorOffset,
    std::string_view value,
    std::uint32_t& cursor,
    std::uint32_t* bufferAddressOutput = nullptr,
    std::uint16_t* maximumLengthOutput = nullptr) {
    if (bufferAddressOutput != nullptr) {
        *bufferAddressOutput = 0U;
    }
    if (maximumLengthOutput != nullptr) {
        *maximumLengthOutput = 0U;
    }
    if (value.empty()) {
        return true;
    }

    std::vector<std::uint8_t> utf16;
    if (!encodeUtf8ToUtf16(value, utf16) ||
        utf16.size() + 2U > std::numeric_limits<std::uint16_t>::max()) {
        return false;
    }
    const auto maximumLength =
        static_cast<std::uint16_t>(utf16.size() + 2U);
    const auto length = static_cast<std::uint16_t>(utf16.size());

    cursor = (cursor + 1U) & ~1U;
    const auto end = static_cast<std::uint64_t>(cursor) + maximumLength;
    if (end > page.size()) {
        return false;
    }
    const auto bufferAddress =
        static_cast<std::uint64_t>(guestPageBase) + cursor;
    if (bufferAddress > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }

    store16(page, descriptorOffset, length);
    store16(page, descriptorOffset + 2U, maximumLength);
    store32(
        page, descriptorOffset + kGuestUnicodeString32BufferOffset,
        static_cast<std::uint32_t>(bufferAddress));
    if (bufferAddressOutput != nullptr) {
        *bufferAddressOutput = static_cast<std::uint32_t>(bufferAddress);
    }
    if (maximumLengthOutput != nullptr) {
        *maximumLengthOutput = maximumLength;
    }
    std::copy(utf16.begin(), utf16.end(), page.begin() + cursor);
    cursor = static_cast<std::uint32_t>(end);
    // The page is zero-initialized, so the reserved WCHAR is the terminator.
    return true;
}

std::string deriveCurrentDirectory(std::string_view imagePath) {
    const auto separator = imagePath.find_last_of("/\\");
    if (separator == std::string_view::npos) {
        return {};
    }
    const auto length = separator == 2U &&
            imagePath.size() >= 3U && imagePath[1U] == ':'
        ? separator + 1U
        : separator;
    return std::string(imagePath.substr(0U, length));
}

bool buildProcessParametersPage(
    std::uint32_t guestPageBase,
    std::uint32_t environmentAddress,
    std::string_view imagePath,
    std::string_view commandLine,
    std::string_view currentDirectory,
    std::array<std::uint8_t, kGuestEnvironmentPageSize32>& page,
    std::uint32_t& currentDirectoryBufferAddress,
    std::uint16_t& currentDirectoryBufferCapacity,
    std::uint32_t& usedBytes) {
    page.fill(0U);
    std::uint32_t cursor = kProcessParametersStringOffset;

    const auto effectiveCommandLine =
        commandLine.empty() ? imagePath : commandLine;
    if (!appendUnicodeString(
            page, guestPageBase,
            kGuestProcessParameters32CurrentDirectoryOffset,
            currentDirectory, cursor, &currentDirectoryBufferAddress,
            &currentDirectoryBufferCapacity) ||
        !appendUnicodeString(
            page, guestPageBase,
            kGuestProcessParameters32ImagePathOffset,
            imagePath, cursor) ||
        !appendUnicodeString(
            page, guestPageBase,
            kGuestProcessParameters32CommandLineOffset,
            effectiveCommandLine, cursor)) {
        return false;
    }

    // Length covers the fixed structure and its inline UNICODE_STRING
    // buffers. Environment is separately referenced and excluded from Length.
    const auto processParametersLength = cursor;

    // An empty Windows environment block consists of two UTF-16 NULs.
    if (!validPageAddress(environmentAddress)) {
        return false;
    }
    store32(
        page, kGuestProcessParameters32EnvironmentOffset,
        environmentAddress);
    store32(
        page, kGuestProcessParameters32MaximumLengthOffset,
        kGuestEnvironmentPageSize32);
    store32(page, kGuestProcessParameters32LengthOffset, processParametersLength);
    store32(
        page, kGuestProcessParameters32FlagsOffset,
        kGuestProcessParameters32Normalized);
    usedBytes = cursor;
    return true;
}

bool buildLoaderDataBlob(
    std::uint32_t guestBase,
    std::span<const GuestLoaderModule32> modules,
    std::vector<std::uint8_t>& blob,
    std::uint32_t& mappedSize) {
    struct EncodedModule {
        std::vector<std::uint8_t> fullName;
        std::vector<std::uint8_t> baseName;
    };

    if (modules.empty() || modules.size() > kMaximumLoaderModules ||
        !modules.front().mainExecutable) {
        return false;
    }

    std::vector<EncodedModule> encoded;
    encoded.reserve(modules.size());
    std::uint32_t mainCount = 0U;
    std::uint64_t cursor = kGuestPebLdrData32Length +
        static_cast<std::uint64_t>(modules.size()) *
            kGuestLdrDataTableEntry32Size;

    for (std::size_t index = 0U; index < modules.size(); ++index) {
        const auto& module = modules[index];
        if (module.imageBase == 0U || module.imageSize == 0U ||
            module.baseName.empty() || module.fullName.empty() ||
            module.baseName.size() > 260U || module.fullName.size() > 2048U ||
            (index != 0U && module.mainExecutable)) {
            return false;
        }
        if (module.mainExecutable) {
            ++mainCount;
        }
        for (std::size_t previous = 0U; previous < index; ++previous) {
            if (modules[previous].imageBase == module.imageBase) {
                return false;
            }
        }

        EncodedModule item{};
        if (!encodeUtf8ToUtf16(module.fullName, item.fullName) ||
            !encodeUtf8ToUtf16(module.baseName, item.baseName) ||
            item.fullName.empty() || item.baseName.empty() ||
            item.fullName.size() + 2U >
                std::numeric_limits<std::uint16_t>::max() ||
            item.baseName.size() + 2U >
                std::numeric_limits<std::uint16_t>::max()) {
            return false;
        }
        cursor = (cursor + 1ULL) & ~1ULL;
        cursor += item.fullName.size() + 2ULL;
        cursor = (cursor + 1ULL) & ~1ULL;
        cursor += item.baseName.size() + 2ULL;
        if (cursor > kMaximumLoaderDataBytes) {
            return false;
        }
        encoded.push_back(std::move(item));
    }

    if (mainCount != 1U) {
        return false;
    }

    const auto roundedSize = (cursor + kGuestEnvironmentPageSize32 - 1ULL) &
        ~(static_cast<std::uint64_t>(kGuestEnvironmentPageSize32) - 1ULL);
    const auto addressEnd = static_cast<std::uint64_t>(guestBase) + roundedSize;
    if (roundedSize == 0U || roundedSize > kMaximumLoaderDataBytes ||
        addressEnd > static_cast<std::uint64_t>(
            std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
        return false;
    }

    try {
        blob.assign(static_cast<std::size_t>(roundedSize), 0U);
    } catch (...) {
        return false;
    }
    mappedSize = static_cast<std::uint32_t>(roundedSize);
    std::span<std::uint8_t> bytes(blob);

    // PEB_LDR_DATA: Length, Initialized, SsHandle, then three LIST_ENTRY heads.
    store32(bytes, 0U, kGuestPebLdrData32Length);
    bytes[4U] = 1U;

    const auto entryAddress = [guestBase](std::size_t index) {
        return guestBase + kGuestPebLdrData32Length +
            static_cast<std::uint32_t>(index) *
                kGuestLdrDataTableEntry32Size;
    };
    const auto buildList = [&](std::uint32_t headOffset,
                               std::uint32_t entryLinksOffset,
                               bool includeMain) {
        const auto head = guestBase + headOffset;
        std::vector<std::size_t> order;
        order.reserve(modules.size());
        for (std::size_t index = 0U; index < modules.size(); ++index) {
            if (includeMain || !modules[index].mainExecutable) {
                order.push_back(index);
            }
        }
        if (order.empty()) {
            store32(bytes, headOffset, head);
            store32(bytes, headOffset + 4U, head);
            return;
        }

        const auto firstLink = entryAddress(order.front()) + entryLinksOffset;
        const auto lastLink = entryAddress(order.back()) + entryLinksOffset;
        store32(bytes, headOffset, firstLink);
        store32(bytes, headOffset + 4U, lastLink);
        for (std::size_t position = 0U; position < order.size(); ++position) {
            const auto index = order[position];
            const auto link = entryAddress(index) + entryLinksOffset;
            const auto next = position + 1U < order.size()
                ? entryAddress(order[position + 1U]) + entryLinksOffset
                : head;
            const auto previous = position > 0U
                ? entryAddress(order[position - 1U]) + entryLinksOffset
                : head;
            const auto offset = static_cast<std::size_t>(
                link - guestBase);
            store32(bytes, offset, next);
            store32(bytes, offset + 4U, previous);
        }
    };

    buildList(kGuestLdrData32InLoadOrderOffset,
              kGuestLdrEntry32InLoadOrderLinksOffset, true);
    buildList(kGuestLdrData32InMemoryOrderOffset,
              kGuestLdrEntry32InMemoryOrderLinksOffset, true);
    // The process image is present in load/memory order, but not in init order.
    buildList(kGuestLdrData32InInitializationOrderOffset,
              kGuestLdrEntry32InInitializationOrderLinksOffset, false);

    cursor = kGuestPebLdrData32Length +
        static_cast<std::uint64_t>(modules.size()) *
            kGuestLdrDataTableEntry32Size;
    for (std::size_t index = 0U; index < modules.size(); ++index) {
        cursor = (cursor + 1ULL) & ~1ULL;
        const auto fullNameOffset = cursor;
        std::copy(encoded[index].fullName.begin(),
                  encoded[index].fullName.end(),
                  bytes.begin() + static_cast<std::ptrdiff_t>(cursor));
        cursor += encoded[index].fullName.size() + 2ULL;

        cursor = (cursor + 1ULL) & ~1ULL;
        const auto baseNameOffset = cursor;
        std::copy(encoded[index].baseName.begin(),
                  encoded[index].baseName.end(),
                  bytes.begin() + static_cast<std::ptrdiff_t>(cursor));
        cursor += encoded[index].baseName.size() + 2ULL;

        const auto entryOffset = static_cast<std::size_t>(
            kGuestPebLdrData32Length +
            static_cast<std::uint32_t>(index) *
                kGuestLdrDataTableEntry32Size);
        store32(bytes, entryOffset + kGuestLdrEntry32DllBaseOffset,
                modules[index].imageBase);
        store32(bytes, entryOffset + kGuestLdrEntry32EntryPointOffset,
                modules[index].entryPoint);
        store32(bytes, entryOffset + kGuestLdrEntry32SizeOfImageOffset,
                modules[index].imageSize);

        const auto fullLength = static_cast<std::uint16_t>(
            encoded[index].fullName.size());
        const auto fullMaximum = static_cast<std::uint16_t>(
            encoded[index].fullName.size() + 2U);
        store16(bytes, entryOffset + kGuestLdrEntry32FullDllNameOffset,
                fullLength);
        store16(bytes, entryOffset + kGuestLdrEntry32FullDllNameOffset + 2U,
                fullMaximum);
        store32(bytes, entryOffset + kGuestLdrEntry32FullDllNameOffset + 4U,
                guestBase + static_cast<std::uint32_t>(fullNameOffset));

        const auto baseLength = static_cast<std::uint16_t>(
            encoded[index].baseName.size());
        const auto baseMaximum = static_cast<std::uint16_t>(
            encoded[index].baseName.size() + 2U);
        store16(bytes, entryOffset + kGuestLdrEntry32BaseDllNameOffset,
                baseLength);
        store16(bytes, entryOffset + kGuestLdrEntry32BaseDllNameOffset + 2U,
                baseMaximum);
        store32(bytes, entryOffset + kGuestLdrEntry32BaseDllNameOffset + 4U,
                guestBase + static_cast<std::uint32_t>(baseNameOffset));
        store16(bytes, entryOffset + kGuestLdrEntry32LoadCountOffset,
                modules[index].mainExecutable ? 0xFFFFU : 1U);
    }
    return true;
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
        for (const auto& [threadId, address] : threadTebs_) {
            static_cast<void>(threadId);
            static_cast<void>(memory_->unmap(
                address, kGuestEnvironmentPageSize32));
        }
        threadTebs_.clear();
        nextThreadTebAddress_ = 0x7FFDA000U;
        if (loaderDataMapped_) {
            static_cast<void>(memory_->unmap(
                loaderDataAddress_, loaderDataSize_));
            loaderDataMapped_ = false;
            loaderDataSize_ = 0U;
            loaderDataAddress_ = 0U;
            loaderDataInitialized_ = false;
        }
        if (environmentMapped_) {
            static_cast<void>(memory_->unmap(
                options_.environmentAddress, kGuestEnvironmentPageSize32));
            environmentMapped_ = false;
        }
        if (commandLineAnsiMapped_) {
            static_cast<void>(memory_->unmap(
                options_.commandLineAnsiAddress,
                kGuestEnvironmentPageSize32));
            commandLineAnsiMapped_ = false;
        }
        if (processParametersMapped_) {
            static_cast<void>(memory_->unmap(
                options_.processParametersAddress,
                kGuestEnvironmentPageSize32));
            processParametersMapped_ = false;
        }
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
    processHeapAddress_ = 0U;
    currentDirectoryBufferAddress_ = 0U;
    currentDirectoryBufferCapacity_ = 0U;
    processParametersUsedBytes_ = 0U;
    environmentVariables_.clear();
    initialized_ = false;
}

bool GuestProcessEnvironment32::initialize(
    std::uint32_t imageBase,
    std::uint32_t processId,
    std::uint32_t primaryThreadId,
    const cpu::Stack32& primaryStack,
    std::uint32_t& error,
    std::uint32_t processHeapAddress) {
    return initialize(
        imageBase, processId, primaryThreadId, primaryStack,
        {}, {}, {}, error, processHeapAddress);
}

bool GuestProcessEnvironment32::initialize(
    std::uint32_t imageBase,
    std::uint32_t processId,
    std::uint32_t primaryThreadId,
    const cpu::Stack32& primaryStack,
    std::string_view imagePath,
    std::string_view commandLine,
    std::string_view currentDirectory,
    std::uint32_t& error,
    std::uint32_t processHeapAddress) {
    error = 0U;

    std::string effectiveCurrentDirectory;
    std::string effectiveCommandLine;
    try {
        effectiveCurrentDirectory = currentDirectory.empty()
            ? deriveCurrentDirectory(imagePath)
            : std::string(currentDirectory);
        effectiveCommandLine = commandLine.empty()
            ? std::string(imagePath)
            : std::string(commandLine);
    } catch (...) {
        error = kErrorNotEnoughMemory;
        error_ = "Could not retain the process image and command-line paths";
        return false;
    }

    if (initialized_) {
        if (imageBase == imageBase_ && processId == processId_ &&
            primaryThreadId == primaryThreadId_ &&
            processHeapAddress == processHeapAddress_ &&
            imagePath == imagePath_ &&
            effectiveCommandLine == commandLine_ &&
            effectiveCurrentDirectory == currentDirectory_) {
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
        (processHeapAddress != 0U &&
            ((processHeapAddress % kGuestEnvironmentPageSize32) != 0U ||
             !memory_->canRead(processHeapAddress, kGuestEnvironmentPageSize32) ||
             !memory_->canWrite(processHeapAddress, kGuestEnvironmentPageSize32) ||
             memory_->canExecute(processHeapAddress, kGuestEnvironmentPageSize32))) ||
        !validPageAddress(options_.pebAddress) ||
        !validPageAddress(options_.primaryTebAddress) ||
        !validPageAddress(options_.processParametersAddress) ||
        !validPageAddress(options_.environmentAddress) ||
        !validPageAddress(options_.commandLineAnsiAddress) ||
        !validPageAddress(options_.loaderDataAddress) ||
        static_cast<std::uint64_t>(options_.environmentAddress) +
                kGuestEnvironmentPageSize32 > options_.commandLineAnsiAddress ||
        static_cast<std::uint64_t>(options_.commandLineAnsiAddress) +
                kGuestEnvironmentPageSize32 > options_.loaderDataAddress ||
        options_.pebAddress == options_.primaryTebAddress ||
        options_.pebAddress == options_.processParametersAddress ||
        options_.pebAddress == options_.commandLineAnsiAddress ||
        options_.primaryTebAddress == options_.processParametersAddress ||
        options_.primaryTebAddress == options_.commandLineAnsiAddress ||
        options_.processParametersAddress == options_.commandLineAnsiAddress ||
        options_.environmentAddress == options_.pebAddress ||
        options_.environmentAddress == options_.primaryTebAddress ||
        options_.environmentAddress == options_.processParametersAddress ||
        options_.environmentAddress == options_.commandLineAnsiAddress ||
        (processHeapAddress != 0U &&
            (options_.environmentAddress == processHeapAddress ||
             options_.commandLineAnsiAddress == processHeapAddress))) {
        error = kErrorInvalidParameter;
        error_ = "The guest PEB/TEB/process-parameters configuration is invalid";
        return false;
    }

    std::array<std::uint8_t, kGuestEnvironmentPageSize32> parameterPage{};
    std::uint32_t currentDirectoryBufferAddress = 0U;
    std::uint16_t currentDirectoryBufferCapacity = 0U;
    std::uint32_t processParametersUsedBytes = 0U;
    try {
        if (!buildProcessParametersPage(
                options_.processParametersAddress, options_.environmentAddress,
                imagePath, effectiveCommandLine, effectiveCurrentDirectory,
                parameterPage, currentDirectoryBufferAddress,
                currentDirectoryBufferCapacity, processParametersUsedBytes)) {
            error = kErrorInvalidParameter;
            error_ = "The UTF-16 process parameters exceed the bounded guest page or contain invalid UTF-8";
            return false;
        }
        imagePath_.assign(imagePath.begin(), imagePath.end());
        commandLine_ = effectiveCommandLine;
        currentDirectory_ = effectiveCurrentDirectory;
        currentDirectoryBufferAddress_ = currentDirectoryBufferAddress;
        currentDirectoryBufferCapacity_ = currentDirectoryBufferCapacity;
        processParametersUsedBytes_ = processParametersUsedBytes;
    } catch (...) {
        error = kErrorNotEnoughMemory;
        error_ = "Could not build the guest process-parameters block";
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

    if (!memory_->map(
            options_.processParametersAddress, kGuestEnvironmentPageSize32,
            cpu::MemoryPermissions{true, true, false})) {
        releaseMappings();
        error = kErrorNotEnoughMemory;
        error_ = "Could not map the guest process-parameters page";
        return false;
    }
    processParametersMapped_ = true;

    if (!memory_->map(
            options_.environmentAddress, kGuestEnvironmentPageSize32,
            cpu::MemoryPermissions{true, true, false})) {
        releaseMappings();
        error = kErrorNotEnoughMemory;
        error_ = "Could not map the process environment block";
        return false;
    }
    environmentMapped_ = true;
    if (!memory_->write8(options_.environmentAddress, 0U) ||
        !memory_->write8(options_.environmentAddress + 1U, 0U)) {
        releaseMappings();
        error = kErrorNoAccess;
        error_ = "Could not initialize the process environment block";
        return false;
    }

    if (commandLine_.size() >= kGuestEnvironmentPageSize32 ||
        !memory_->map(
            options_.commandLineAnsiAddress, kGuestEnvironmentPageSize32,
            cpu::MemoryPermissions{true, true, false})) {
        releaseMappings();
        error = kErrorNotEnoughMemory;
        error_ = "Could not map the ANSI command-line buffer";
        return false;
    }
    commandLineAnsiMapped_ = true;
    const auto commandLineBytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(commandLine_.data()),
        commandLine_.size());
    if (!memory_->writeBytes(options_.commandLineAnsiAddress, commandLineBytes) ||
        !memory_->write8(
            options_.commandLineAnsiAddress +
                static_cast<std::uint32_t>(commandLine_.size()),
            0U)) {
        releaseMappings();
        error = kErrorNoAccess;
        error_ = "Could not initialize the ANSI command-line buffer";
        return false;
    }

    const auto pebInitialized =
        memory_->write8(
            options_.pebAddress + kGuestPeb32BeingDebuggedOffset, 0U) &&
        memory_->write32(
            options_.pebAddress + kGuestPeb32ImageBaseOffset, imageBase) &&
        memory_->write32(
            options_.pebAddress + kGuestPeb32ProcessParametersOffset,
            options_.processParametersAddress) &&
        memory_->write32(
            options_.pebAddress + kGuestPeb32ProcessHeapOffset,
            processHeapAddress);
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

    const auto parametersInitialized =
        memory_->writeBytes(options_.processParametersAddress, parameterPage);
    if (!pebInitialized || !tebInitialized || !parametersInitialized) {
        releaseMappings();
        error = kErrorNoAccess;
        error_ = "Could not initialize the guest PEB/TEB/process-parameters fields";
        return false;
    }

    imageBase_ = imageBase;
    processId_ = processId;
    primaryThreadId_ = primaryThreadId;
    processHeapAddress_ = processHeapAddress;
    initialized_ = true;
    error_.clear();
    return true;
}

bool GuestProcessEnvironment32::initializeLoaderData(
    std::span<const GuestLoaderModule32> modules,
    std::uint32_t& error) {
    error = 0U;
    if (memory_ == nullptr || !initialized_ || loaderDataInitialized_ ||
        !validPageAddress(options_.loaderDataAddress) ||
        options_.loaderDataAddress == options_.pebAddress ||
        options_.loaderDataAddress == options_.primaryTebAddress ||
        options_.loaderDataAddress == options_.processParametersAddress) {
        error = kErrorInvalidParameter;
        error_ = "The guest loader-data configuration is invalid";
        return false;
    }

    std::vector<std::uint8_t> blob;
    std::uint32_t mappedSize = 0U;
    try {
        if (!buildLoaderDataBlob(
                options_.loaderDataAddress, modules, blob, mappedSize)) {
            error = kErrorInvalidParameter;
            error_ = "The guest module snapshot is invalid or exceeds loader-data limits";
            return false;
        }
    } catch (...) {
        error = kErrorNotEnoughMemory;
        error_ = "Could not build the guest loader-data lists";
        return false;
    }

    if (!memory_->map(
            options_.loaderDataAddress, mappedSize,
            cpu::MemoryPermissions{true, true, false})) {
        error = kErrorNotEnoughMemory;
        error_ = "Could not map the guest loader-data pages";
        return false;
    }
    loaderDataMapped_ = true;
    loaderDataSize_ = mappedSize;
    loaderDataAddress_ = options_.loaderDataAddress;

    if (!memory_->writeBytes(loaderDataAddress_, blob) ||
        !memory_->write32(
            options_.pebAddress + kGuestPeb32LoaderDataOffset,
            loaderDataAddress_)) {
        static_cast<void>(memory_->unmap(
            loaderDataAddress_, mappedSize));
        loaderDataMapped_ = false;
        loaderDataSize_ = 0U;
        loaderDataAddress_ = 0U;
        error = kErrorNoAccess;
        error_ = "Could not initialize the guest PEB loader-data pointer";
        return false;
    }

    loaderDataInitialized_ = true;
    error_.clear();
    return true;
}

bool GuestProcessEnvironment32::refreshLoaderData(
    std::span<const GuestLoaderModule32> modules,
    std::uint32_t& error) {
    error = 0U;
    if (memory_ == nullptr || !initialized_ || !loaderDataInitialized_ ||
        !loaderDataMapped_ || loaderDataAddress_ == 0U ||
        loaderDataSize_ == 0U) {
        error = kErrorInvalidParameter;
        error_ = "The guest PEB loader data has not been initialized";
        return false;
    }

    std::vector<std::uint8_t> blob;
    std::uint32_t requiredSize = 0U;
    try {
        if (!buildLoaderDataBlob(
                loaderDataAddress_, modules, blob, requiredSize)) {
            error = kErrorInvalidParameter;
            error_ = "The refreshed guest module snapshot is invalid or exceeds loader-data limits";
            return false;
        }
    } catch (...) {
        error = kErrorNotEnoughMemory;
        error_ = "Could not rebuild the guest loader-data lists";
        return false;
    }

    const auto permissions = cpu::MemoryPermissions{true, true, false};
    if (requiredSize <= loaderDataSize_) {
        try {
            std::vector<std::uint8_t> replacement(loaderDataSize_, 0U);
            std::copy(blob.begin(), blob.end(), replacement.begin());
            if (!memory_->writeBytes(loaderDataAddress_, replacement)) {
                error = kErrorNoAccess;
                error_ = "Could not update the guest loader-data pages";
                return false;
            }
        } catch (...) {
            error = kErrorNotEnoughMemory;
            error_ = "Could not stage the refreshed guest loader-data pages";
            return false;
        }
        error_.clear();
        return true;
    }

    const auto mappedBytes = memory_->mappedBytes();
    if (mappedBytes < loaderDataSize_ ||
        requiredSize > memory_->capacityBytes() -
            (mappedBytes - loaderDataSize_)) {
        error = kErrorNotEnoughMemory;
        error_ = "The guest address space has insufficient capacity to grow PEB loader data";
        return false;
    }

    std::vector<std::uint8_t> previous;
    try {
        previous.resize(loaderDataSize_);
    } catch (...) {
        error = kErrorNotEnoughMemory;
        error_ = "Could not preserve the previous guest loader-data pages";
        return false;
    }
    const auto previousAddress = loaderDataAddress_;
    const auto previousSize = loaderDataSize_;
    if (!memory_->readBytes(previousAddress, previous)) {
        error = kErrorNoAccess;
        error_ = "Could not preserve the previous guest loader-data pages";
        return false;
    }
    if (!memory_->unmap(previousAddress, previousSize)) {
        error = kErrorNoAccess;
        error_ = "Could not replace the previous guest loader-data mapping";
        return false;
    }
    loaderDataMapped_ = false;

    const auto restorePreviousMapping = [&]() {
        if (!memory_->map(previousAddress, previousSize, permissions)) {
            return false;
        }
        if (!memory_->writeBytes(previousAddress, previous)) {
            static_cast<void>(memory_->unmap(previousAddress, previousSize));
            return false;
        }
        loaderDataAddress_ = previousAddress;
        loaderDataSize_ = previousSize;
        loaderDataMapped_ = true;
        return true;
    };

    std::uint32_t replacementAddress = 0U;
    bool replacementMapped = false;
    constexpr std::uint32_t kLoaderRelocationStart = 0x7F000000U;
    constexpr std::uint32_t kLoaderRelocationStep = 0x10000U;
    constexpr std::size_t kLoaderRelocationCandidates = 256U;
    for (std::size_t index = 0U;
         index < kLoaderRelocationCandidates; ++index) {
        const auto candidate = kLoaderRelocationStart -
            static_cast<std::uint32_t>(index) * kLoaderRelocationStep;
        if (candidate == previousAddress) {
            continue;
        }
        if (memory_->map(candidate, requiredSize, permissions)) {
            replacementAddress = candidate;
            replacementMapped = true;
            break;
        }
    }

    const auto restoreOrInvalidatePreviousMapping = [&]() {
        if (restorePreviousMapping()) {
            return true;
        }
        // Never advertise a loader-data address that is no longer mapped.
        loaderDataMapped_ = false;
        loaderDataInitialized_ = false;
        loaderDataAddress_ = 0U;
        loaderDataSize_ = 0U;
        static_cast<void>(memory_->write32(
            options_.pebAddress + kGuestPeb32LoaderDataOffset, 0U));
        return false;
    };

    if (!replacementMapped) {
        const bool restored = restoreOrInvalidatePreviousMapping();
        error = restored ? kErrorNotEnoughMemory : kErrorNoAccess;
        error_ = restored
            ? "Could not find a free guest range for expanded PEB loader data"
            : "Could not restore the previous PEB loader-data mapping";
        return false;
    }

    std::vector<std::uint8_t> relocatedBlob;
    std::uint32_t relocatedSize = 0U;
    try {
        if (!buildLoaderDataBlob(
                replacementAddress, modules,
                relocatedBlob, relocatedSize) ||
            relocatedSize != requiredSize) {
            static_cast<void>(memory_->unmap(
                replacementAddress, requiredSize));
            const bool restored = restoreOrInvalidatePreviousMapping();
            error = restored ? kErrorInvalidParameter : kErrorNoAccess;
            error_ = restored
                ? "Could not rebuild PEB loader lists at the relocated address"
                : "Could not restore the previous PEB loader-data mapping";
            return false;
        }
    } catch (...) {
        static_cast<void>(memory_->unmap(
            replacementAddress, requiredSize));
        const bool restored = restoreOrInvalidatePreviousMapping();
        error = restored ? kErrorNotEnoughMemory : kErrorNoAccess;
        error_ = restored
            ? "Could not allocate relocated PEB loader lists"
            : "Could not restore the previous PEB loader-data mapping";
        return false;
    }

    if (!memory_->writeBytes(replacementAddress, relocatedBlob) ||
        !memory_->write32(
            options_.pebAddress + kGuestPeb32LoaderDataOffset,
            replacementAddress)) {
        static_cast<void>(memory_->unmap(replacementAddress, requiredSize));
        const bool restored = restoreOrInvalidatePreviousMapping();
        error = kErrorNoAccess;
        error_ = restored
            ? "Could not publish the expanded PEB loader-data mapping"
            : "Could not restore the previous PEB loader-data mapping";
        return false;
    }

    loaderDataAddress_ = replacementAddress;
    loaderDataSize_ = requiredSize;
    loaderDataMapped_ = true;
    error_.clear();
    return true;
}

bool GuestProcessEnvironment32::createThreadTeb(
    std::uint32_t threadId,
    std::uint32_t stackBase,
    std::uint32_t stackTop,
    std::uint32_t& tebAddress,
    std::uint32_t& error) {
    tebAddress = 0U;
    error = 0U;
    if (memory_ == nullptr || !initialized_ || threadId == 0U ||
        threadId == primaryThreadId_ || stackBase == 0U ||
        stackTop <= stackBase || threadTebs_.contains(threadId)) {
        error = kErrorInvalidParameter;
        error_ = "The guest thread TEB request is invalid";
        return false;
    }

    constexpr std::size_t kMaximumThreadTebs = 64U;
    if (threadTebs_.size() >= kMaximumThreadTebs) {
        error = kErrorNotEnoughMemory;
        error_ = "The guest process has reached its TEB allocation limit";
        return false;
    }

    std::uint32_t candidate = 0U;
    constexpr std::size_t kMaximumAddressAttempts = 128U;
    for (std::size_t attempt = 0U;
         attempt < kMaximumAddressAttempts; ++attempt) {
        if (nextThreadTebAddress_ < kGuestEnvironmentPageSize32) {
            break;
        }
        candidate = nextThreadTebAddress_;
        nextThreadTebAddress_ -= kGuestEnvironmentPageSize32;
        if (memory_->map(
                candidate, kGuestEnvironmentPageSize32,
                cpu::MemoryPermissions{true, true, false})) {
            break;
        }
        candidate = 0U;
    }
    if (candidate == 0U) {
        error = kErrorNotEnoughMemory;
        error_ = "Could not map a guest TEB page for the new thread";
        return false;
    }

    const bool initialized =
        memory_->write32(candidate + kGuestTeb32ExceptionListOffset,
                         kNoExceptionList) &&
        memory_->write32(candidate + kGuestTeb32StackBaseOffset, stackTop) &&
        memory_->write32(candidate + kGuestTeb32StackLimitOffset, stackBase) &&
        memory_->write32(candidate + kGuestTeb32SelfOffset, candidate) &&
        memory_->write32(candidate + kGuestTeb32ClientIdProcessOffset,
                         processId_) &&
        memory_->write32(candidate + kGuestTeb32ClientIdThreadOffset,
                         threadId) &&
        memory_->write32(
            candidate + kGuestTeb32ProcessEnvironmentBlockOffset,
            options_.pebAddress) &&
        memory_->write32(candidate + kGuestTeb32LastErrorValueOffset, 0U);
    if (!initialized) {
        static_cast<void>(memory_->unmap(
            candidate, kGuestEnvironmentPageSize32));
        error = kErrorNoAccess;
        error_ = "Could not initialize the guest thread TEB fields";
        return false;
    }

    try {
        threadTebs_.emplace(threadId, candidate);
    } catch (...) {
        static_cast<void>(memory_->unmap(
            candidate, kGuestEnvironmentPageSize32));
        error = kErrorNotEnoughMemory;
        error_ = "Could not record the guest thread TEB mapping";
        return false;
    }

    tebAddress = candidate;
    error_.clear();
    return true;
}

void GuestProcessEnvironment32::releaseThreadTeb(
    std::uint32_t threadId) noexcept {
    const auto found = threadTebs_.find(threadId);
    if (found == threadTebs_.end()) {
        return;
    }
    if (memory_ != nullptr) {
        static_cast<void>(memory_->unmap(
            found->second, kGuestEnvironmentPageSize32));
    }
    threadTebs_.erase(found);
    nextThreadTebAddress_ = 0x7FFDA000U;
}

std::uint32_t GuestProcessEnvironment32::threadTebAddress(
    std::uint32_t threadId) const noexcept {
    if (threadId == primaryThreadId_ && tebMapped_) {
        return options_.primaryTebAddress;
    }
    const auto found = threadTebs_.find(threadId);
    return found == threadTebs_.end() ? 0U : found->second;
}

bool GuestProcessEnvironment32::setThreadLastError(
    std::uint32_t threadId,
    std::uint32_t value) noexcept {
    const auto address = threadTebAddress(threadId);
    return memory_ != nullptr && address != 0U &&
        memory_->write32(
            address + kGuestTeb32LastErrorValueOffset, value);
}

bool GuestProcessEnvironment32::initialized() const noexcept {
    return initialized_;
}

const std::string& GuestProcessEnvironment32::currentDirectory() const noexcept {
    return currentDirectory_;
}

bool GuestProcessEnvironment32::setCurrentDirectory(
    std::string_view path,
    std::uint32_t& error) {
    error = 0U;
    if (memory_ == nullptr || !initialized_ || path.empty() ||
        path.size() > kMaximumInputUtf8Bytes) {
        error = kErrorInvalidParameter;
        error_ = "The current-directory path is invalid";
        return false;
    }

    std::vector<std::uint8_t> utf16;
    std::string updatedPath;
    try {
        updatedPath.assign(path.begin(), path.end());
        if (!encodeUtf8ToUtf16(path, utf16) || utf16.empty()) {
            error = kErrorInvalidParameter;
            error_ = "The current-directory path is not valid UTF-8";
            return false;
        }
    } catch (...) {
        error = kErrorNotEnoughMemory;
        error_ = "Could not encode the current-directory path";
        return false;
    }

    const auto requiredLength = utf16.size();
    const auto requiredCapacity = requiredLength + 2U;
    if (requiredCapacity > std::numeric_limits<std::uint16_t>::max()) {
        error = kErrorFilenameExcedRange;
        error_ = "The current-directory path exceeds the UNICODE_STRING limit";
        return false;
    }

    auto bufferAddress = currentDirectoryBufferAddress_;
    auto bufferCapacity = currentDirectoryBufferCapacity_;
    auto nextUsedBytes = processParametersUsedBytes_;
    if (bufferAddress == 0U || requiredCapacity > bufferCapacity) {
        const auto cursor =
            (processParametersUsedBytes_ + 1U) & ~1U;
        const auto end = static_cast<std::uint64_t>(cursor) +
            requiredCapacity;
        if (end > kGuestEnvironmentPageSize32) {
            error = kErrorFilenameExcedRange;
            error_ = "The process-parameters page has no room for the new current directory";
            return false;
        }
        const auto address = static_cast<std::uint64_t>(
            options_.processParametersAddress) + cursor;
        if (address + requiredCapacity >
            static_cast<std::uint64_t>(
                std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
            error = kErrorNoAccess;
            error_ = "The current-directory buffer address overflows guest memory";
            return false;
        }
        bufferAddress = static_cast<std::uint32_t>(address);
        bufferCapacity = static_cast<std::uint16_t>(requiredCapacity);
        nextUsedBytes = static_cast<std::uint32_t>(end);
    }

    const auto descriptor = options_.processParametersAddress +
        kGuestProcessParameters32CurrentDirectoryOffset;
    if (bufferAddress == 0U ||
        !memory_->canWrite(bufferAddress, bufferCapacity) ||
        !memory_->canWrite(descriptor, kGuestUnicodeString32Size) ||
        !memory_->canWrite(
            options_.processParametersAddress +
                kGuestProcessParameters32LengthOffset,
            4U)) {
        error = kErrorNoAccess;
        error_ = "The current-directory process-parameters fields are not writable";
        return false;
    }

    if (!memory_->writeBytes(bufferAddress, utf16) ||
        !writeMemory16(
            *memory_,
            bufferAddress + static_cast<std::uint32_t>(requiredLength),
            0U) ||
        !writeMemory16(
            *memory_, descriptor,
            static_cast<std::uint16_t>(requiredLength)) ||
        !writeMemory16(
            *memory_, descriptor + 2U, bufferCapacity) ||
        !memory_->write32(
            descriptor + kGuestUnicodeString32BufferOffset,
            bufferAddress) ||
        (nextUsedBytes != processParametersUsedBytes_ &&
         !memory_->write32(
             options_.processParametersAddress +
                 kGuestProcessParameters32LengthOffset,
             nextUsedBytes))) {
        error = kErrorNoAccess;
        error_ = "Could not update the current-directory process parameters";
        return false;
    }

    currentDirectory_ = std::move(updatedPath);
    currentDirectoryBufferAddress_ = bufferAddress;
    currentDirectoryBufferCapacity_ = bufferCapacity;
    processParametersUsedBytes_ = nextUsedBytes;
    error_.clear();
    return true;
}

bool GuestProcessEnvironment32::loaderDataInitialized() const noexcept {
    return loaderDataInitialized_;
}

std::uint32_t GuestProcessEnvironment32::loaderDataAddress() const noexcept {
    return loaderDataInitialized_ ? loaderDataAddress_ : 0U;
}

std::uint32_t GuestProcessEnvironment32::loaderDataSize() const noexcept {
    return loaderDataInitialized_ ? loaderDataSize_ : 0U;
}

std::uint32_t GuestProcessEnvironment32::pebAddress() const noexcept {
    return initialized_ ? options_.pebAddress : 0U;
}

std::uint32_t GuestProcessEnvironment32::primaryTebAddress() const noexcept {
    return initialized_ ? options_.primaryTebAddress : 0U;
}

std::uint32_t GuestProcessEnvironment32::processParametersAddress() const noexcept {
    return initialized_ ? options_.processParametersAddress : 0U;
}

std::uint32_t GuestProcessEnvironment32::commandLineAnsiAddress() const noexcept {
    return initialized_ && commandLineAnsiMapped_
        ? options_.commandLineAnsiAddress
        : 0U;
}

std::uint32_t GuestProcessEnvironment32::environmentAddress() const noexcept {
    return initialized_ && environmentMapped_
        ? options_.environmentAddress
        : 0U;
}

bool GuestProcessEnvironment32::getEnvironmentVariable(
    std::string_view name,
    std::string& value) const {
    if (!initialized_ || name.empty()) {
        return false;
    }
    const auto found = std::find_if(
        environmentVariables_.begin(), environmentVariables_.end(),
        [name](const auto& entry) {
            return environmentNameEqual(entry.first, name);
        });
    if (found == environmentVariables_.end()) {
        return false;
    }
    try {
        value = found->second;
        return true;
    } catch (...) {
        return false;
    }
}

bool GuestProcessEnvironment32::setEnvironmentVariable(
    std::string_view name,
    std::optional<std::string_view> value,
    std::uint32_t& error) {
    error = 0U;
    if (!initialized_ || memory_ == nullptr || !environmentMapped_ ||
        name.empty() || name.size() > kMaximumInputUtf8Bytes ||
        name.find('=') != std::string_view::npos ||
        name.find('\0') != std::string_view::npos ||
        (value.has_value() &&
         value->size() > kMaximumInputUtf8Bytes)) {
        error = kErrorInvalidParameter;
        error_ = "The environment-variable name or value is invalid";
        return false;
    }

    std::vector<std::pair<std::string, std::string>> updated;
    std::vector<std::uint8_t> block;
    try {
        updated = environmentVariables_;
        const auto found = std::find_if(
            updated.begin(), updated.end(),
            [name](const auto& entry) {
                return environmentNameEqual(entry.first, name);
            });
        if (value.has_value()) {
            if (found == updated.end()) {
                updated.emplace_back(std::string(name), std::string(*value));
            } else {
                found->second.assign(value->begin(), value->end());
            }
        } else if (found != updated.end()) {
            updated.erase(found);
        }

        std::sort(
            updated.begin(), updated.end(),
            [](const auto& left, const auto& right) {
                return environmentNameLess(left.first, right.first);
            });
        block.reserve(kGuestEnvironmentPageSize32);
        for (const auto& entry : updated) {
            std::vector<std::uint8_t> encodedName;
            std::vector<std::uint8_t> encodedValue;
            if (!encodeUtf8ToUtf16(entry.first, encodedName) ||
                !encodeUtf8ToUtf16(entry.second, encodedValue)) {
                error = kErrorInvalidParameter;
                error_ = "An environment variable is not valid UTF-8";
                return false;
            }
            if (block.size() + encodedName.size() + 2U +
                    encodedValue.size() + 2U + 2U >
                kGuestEnvironmentPageSize32) {
                error = kErrorNotEnoughMemory;
                error_ = "The guest environment block exceeds its page";
                return false;
            }
            block.insert(block.end(), encodedName.begin(), encodedName.end());
            block.push_back(static_cast<std::uint8_t>('='));
            block.push_back(0U);
            block.insert(block.end(), encodedValue.begin(), encodedValue.end());
            block.push_back(0U);
            block.push_back(0U);
        }
        if (updated.empty()) {
            block.push_back(0U);
            block.push_back(0U);
        } else {
            block.push_back(0U);
            block.push_back(0U);
        }
    } catch (...) {
        error = kErrorNotEnoughMemory;
        error_ = "Could not build the guest environment block";
        return false;
    }

    std::array<std::uint8_t, kGuestEnvironmentPageSize32> page{};
    std::copy(block.begin(), block.end(), page.begin());
    if (!memory_->canWrite(
            options_.environmentAddress, kGuestEnvironmentPageSize32) ||
        !memory_->writeBytes(options_.environmentAddress, page)) {
        error = kErrorNoAccess;
        error_ = "Could not update the guest environment block";
        return false;
    }
    environmentVariables_.swap(updated);
    error_.clear();
    return true;
}

const std::string& GuestProcessEnvironment32::error() const noexcept {
    return error_;
}

} // namespace wincompat::runtime
