#include "wincompat/runtime/GuestProcessAddressSpace.hpp"

#include "wincompat/cpu/X86Interpreter.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"
#include "wincompat/runtime/Win32ModuleApi.hpp"

#include <algorithm>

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

    const auto imageMetadata = pe::loadMetadata(executableBytes);
    if (!imageMetadata.valid ||
        imageMetadata.image.architecture != pe::Architecture::x86) {
        error_ = imageMetadata.valid
            ? "The process address space supports PE32 x86 executables only"
            : imageMetadata.error;
        return false;
    }
    mainImageSize_ = imageMetadata.image.sizeOfImage;
    mainTlsDirectory_ = pe::loadTlsDirectory(
        executableBytes_, imageMetadata.image);
    if (!mainTlsDirectory_.valid) {
        error_ = mainTlsDirectory_.error.empty()
            ? "Could not validate the PE32 static TLS directory"
            : mainTlsDirectory_.error;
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


ImportBindResult GuestProcessAddressSpace32::loadDependenciesAndBindImports(
    VirtualFileSystem& fileSystem,
    GuestModuleManager& moduleManager,
    std::string_view executablePath,
    const ApiRegistry& registry) {
    ImportBindResult result{};
    if (!ready()) {
        result.error = "Cannot load executable dependencies before the process image is ready";
        error_ = result.error;
        return result;
    }
    if (dependencyReleaseCompleted_) {
        result.error = "Imported dependencies have already been released for this process";
        error_ = result.error;
        return result;
    }
    if (dependenciesLoadedAndBound_) {
        result.valid = true;
        result.boundCount = boundImportCount_;
        return result;
    }
    if (importsBound_) {
        result.error = "The main executable imports were bound before dependency loading";
        error_ = result.error;
        return result;
    }

    const auto metadata = pe::loadMetadata(executableBytes_);
    if (!metadata.valid || metadata.image.architecture != pe::Architecture::x86) {
        result.error = metadata.valid
            ? "Main executable dependency loading supports PE32 x86 only"
            : metadata.error;
        error_ = result.error;
        return result;
    }

    const auto imports = pe::loadImports(executableBytes_, metadata.image);
    if (!imports.valid) {
        result.error = imports.error;
        error_ = result.error;
        return result;
    }

    std::string executableDirectory;
    const auto pathSeparator = executablePath.find_last_of("/\\");
    if (pathSeparator != std::string_view::npos) {
        executableDirectory.assign(executablePath.substr(0U, pathSeparator + 1U));
    }

    std::vector<std::uint32_t> acquiredHandles;
    std::vector<std::string> loadedNames;
    const auto rollbackAcquired = [this, &moduleManager, &acquiredHandles]() {
        std::vector<std::uint32_t> remaining;
        for (auto handle = acquiredHandles.rbegin();
             handle != acquiredHandles.rend(); ++handle) {
            std::uint32_t ignoredError = 0U;
            if (!moduleManager.freeLibrary(*handle, ignoredError)) {
                remaining.push_back(*handle);
            }
        }
        std::reverse(remaining.begin(), remaining.end());
        importedModuleHandles_ = std::move(remaining);
    };

    for (const auto& importedModule : imports.modules) {
        if (importedModule.name.empty() ||
            importedModule.name.size() > 260U ||
            importedModule.name.find_first_of("/\\:") != std::string::npos) {
            result.error = "The main executable contains an invalid imported DLL name";
            rollbackAcquired();
            error_ = result.error;
            return result;
        }

        std::string dependencyName = importedModule.name;
        for (auto& character : dependencyName) {
            const auto byte = static_cast<unsigned char>(character);
            if (byte < 0x20U || byte == 0x7FU) {
                result.error = "The main executable contains an invalid imported DLL name";
                rollbackAcquired();
                error_ = result.error;
                return result;
            }
            if (byte >= static_cast<unsigned char>('A') &&
                byte <= static_cast<unsigned char>('Z')) {
                character = static_cast<char>(
                    byte + static_cast<unsigned char>('a' - 'A'));
            }
        }
        const bool hasDllExtension = dependencyName.size() >= 4U &&
            dependencyName.compare(dependencyName.size() - 4U, 4U, ".dll") == 0;
        if (!hasDllExtension) {
            dependencyName.append(".dll");
        }

        if (std::find(loadedNames.begin(), loadedNames.end(), dependencyName) !=
            loadedNames.end()) {
            continue;
        }

        std::string requestedPath = dependencyName;
        const bool isBuiltin = dependencyName == "kernel32.dll" ||
            dependencyName == "kernelbase.dll";
        if (!isBuiltin && !executableDirectory.empty()) {
            std::string siblingPath = executableDirectory;
            siblingPath.append(dependencyName);
            std::vector<std::uint8_t> siblingBytes;
            std::string normalizedSiblingPath;
            if (fileSystem.readWholeFile(
                    siblingPath, siblingBytes, normalizedSiblingPath)) {
                requestedPath = std::move(siblingPath);
            }
        }

        std::uint32_t moduleHandle = 0U;
        std::uint32_t moduleError = 0U;
        if (!moduleManager.loadLibrary(
                requestedPath, moduleHandle, moduleError)) {
            rollbackAcquired();
            result.error = "Could not load imported DLL '" +
                dependencyName + "' (Win32 error " +
                std::to_string(moduleError) + ")";
            error_ = result.error;
            return result;
        }

        bool handleStored = false;
        try {
            acquiredHandles.push_back(moduleHandle);
            handleStored = true;
            loadedNames.push_back(dependencyName);
        } catch (...) {
            if (handleStored) {
                acquiredHandles.pop_back();
            }
            std::uint32_t ignoredError = 0U;
            static_cast<void>(moduleManager.freeLibrary(moduleHandle, ignoredError));
            rollbackAcquired();
            result.error = "Could not retain imported DLL references";
            error_ = result.error;
            return result;
        }
    }

    result = bindImports(registry);
    if (!result.valid) {
        rollbackAcquired();
        return result;
    }

    importedModuleHandles_ = std::move(acquiredHandles);
    dependenciesLoadedAndBound_ = true;
    error_.clear();
    return result;
}

bool GuestProcessAddressSpace32::releaseImportedDependencies(
    GuestModuleManager& moduleManager,
    std::uint32_t& error) {
    error = 0U;
    std::vector<std::uint32_t> remaining;
    for (auto handle = importedModuleHandles_.rbegin();
         handle != importedModuleHandles_.rend(); ++handle) {
        std::uint32_t currentError = 0U;
        if (!moduleManager.freeLibrary(*handle, currentError)) {
            remaining.push_back(*handle);
            if (error == 0U) {
                error = currentError;
            }
        }
    }
    std::reverse(remaining.begin(), remaining.end());
    importedModuleHandles_ = std::move(remaining);
    if (error != 0U) {
        error_ = "Could not release one or more imported DLL references";
        return false;
    }
    dependencyReleaseCompleted_ = true;
    error_.clear();
    return true;
}

bool GuestProcessAddressSpace32::ready() const noexcept {
    return mainImage_.valid && primaryStack_ != nullptr &&
        primaryStack_->valid();
}

bool GuestProcessAddressSpace32::executionReady() const noexcept {
    return ready() && mainImage_.hasEntryPoint && importsBound_ &&
        !dependencyReleaseCompleted_;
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

std::uint32_t GuestProcessAddressSpace32::mainImageSize() const noexcept {
    return mainImageSize_;
}

const pe::TlsDirectoryResult&
GuestProcessAddressSpace32::mainTlsDirectory() const noexcept {
    return mainTlsDirectory_;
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
