#include "wincompat/platform/WinCompatCAPI.h"

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {
constexpr std::size_t kPeOffset = 0x80U;
constexpr std::size_t kOptionalOffset = 0x98U;
constexpr std::size_t kSectionOffset = kOptionalOffset + 0xF0U;

void write16(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint16_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value);
    bytes[offset + 1U] = static_cast<std::uint8_t>(value >> 8U);
}

void write32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    for (unsigned index = 0U; index < 4U; ++index) {
        bytes[offset + index] = static_cast<std::uint8_t>(value >> (index * 8U));
    }
}

void write64(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint64_t value) {
    for (unsigned index = 0U; index < 8U; ++index) {
        bytes[offset + index] = static_cast<std::uint8_t>(value >> (index * 8U));
    }
}

// A tiny PE32+ image whose entrypoint returns to the runtime exit thunk.
std::vector<std::uint8_t> makeMinimalExecutable() {
    std::vector<std::uint8_t> bytes(0x400U, 0U);
    bytes[0] = 'M';
    bytes[1] = 'Z';
    write32(bytes, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1U] = 'E';
    write16(bytes, kPeOffset + 4U, 0x8664U);
    write16(bytes, kPeOffset + 6U, 1U);
    write16(bytes, kPeOffset + 20U, 0xF0U);
    write16(bytes, kPeOffset + 22U, 0x0022U);
    write16(bytes, kOptionalOffset, 0x020BU);
    write32(bytes, kOptionalOffset + 16U, 0x1000U);
    write64(bytes, kOptionalOffset + 24U, 0x0000000140000000ULL);
    write32(bytes, kOptionalOffset + 32U, 0x1000U);
    write32(bytes, kOptionalOffset + 36U, 0x0200U);
    write32(bytes, kOptionalOffset + 56U, 0x2000U);
    write32(bytes, kOptionalOffset + 60U, 0x0200U);
    write32(bytes, kOptionalOffset + 108U, 16U);
    const std::string sectionName = ".text";
    for (std::size_t index = 0U; index < sectionName.size(); ++index) {
        bytes[kSectionOffset + index] = static_cast<std::uint8_t>(sectionName[index]);
    }
    write32(bytes, kSectionOffset + 8U, 0x0200U);
    write32(bytes, kSectionOffset + 12U, 0x1000U);
    write32(bytes, kSectionOffset + 16U, 0x0200U);
    write32(bytes, kSectionOffset + 20U, 0x0200U);
    write32(bytes, kSectionOffset + 36U, 0x60000020U);
    // mov eax, 42; ret — the process exit thunk captures the guest RAX value.
    bytes[0x200U] = 0xB8U;
    bytes[0x201U] = 42U;
    bytes[0x205U] = 0xC3U;
    return bytes;
}

// A PE32+ DLL exporting a tiny callable GetTickCount64 stub.
std::vector<std::uint8_t> makeSampleDll() {
    constexpr std::size_t dataSection = kSectionOffset + 40U;
    std::vector<std::uint8_t> bytes(0x600U, 0U);
    bytes[0] = 'M'; bytes[1] = 'Z';
    write32(bytes, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P'; bytes[kPeOffset + 1U] = 'E';
    write16(bytes, kPeOffset + 4U, 0x8664U);
    write16(bytes, kPeOffset + 6U, 2U);
    write16(bytes, kPeOffset + 20U, 0xF0U);
    write16(bytes, kPeOffset + 22U, 0x2022U);
    write16(bytes, kOptionalOffset, 0x020BU);
    write64(bytes, kOptionalOffset + 24U, 0x0000000180000000ULL);
    write32(bytes, kOptionalOffset + 32U, 0x1000U);
    write32(bytes, kOptionalOffset + 36U, 0x0200U);
    write32(bytes, kOptionalOffset + 56U, 0x3000U);
    write32(bytes, kOptionalOffset + 60U, 0x0200U);
    write32(bytes, kOptionalOffset + 108U, 16U);
    write32(bytes, kOptionalOffset + 112U, 0x2000U);
    write32(bytes, kOptionalOffset + 116U, 0x100U);
    const std::string textName = ".text";
    for (std::size_t i = 0U; i < textName.size(); ++i)
        bytes[kSectionOffset + i] = static_cast<std::uint8_t>(textName[i]);
    write32(bytes, kSectionOffset + 8U, 0x0200U);
    write32(bytes, kSectionOffset + 12U, 0x1000U);
    write32(bytes, kSectionOffset + 16U, 0x0200U);
    write32(bytes, kSectionOffset + 20U, 0x0200U);
    write32(bytes, kSectionOffset + 36U, 0x60000020U);
    const std::string dataName = ".rdata";
    for (std::size_t i = 0U; i < dataName.size(); ++i)
        bytes[dataSection + i] = static_cast<std::uint8_t>(dataName[i]);
    write32(bytes, dataSection + 8U, 0x0200U);
    write32(bytes, dataSection + 12U, 0x2000U);
    write32(bytes, dataSection + 16U, 0x0200U);
    write32(bytes, dataSection + 20U, 0x0400U);
    write32(bytes, dataSection + 36U, 0x40000040U);
    write32(bytes, 0x40CU, 0x2080U);
    write32(bytes, 0x410U, 1U);
    write32(bytes, 0x414U, 1U);
    write32(bytes, 0x418U, 1U);
    write32(bytes, 0x41CU, 0x2040U);
    write32(bytes, 0x420U, 0x2044U);
    write32(bytes, 0x424U, 0x2048U);
    write32(bytes, 0x440U, 0x1000U);
    write32(bytes, 0x444U, 0x2090U);
    write16(bytes, 0x448U, 0U);
    const std::string moduleName = "sample.dll";
    for (std::size_t i = 0U; i < moduleName.size(); ++i)
        bytes[0x480U + i] = static_cast<std::uint8_t>(moduleName[i]);
    const std::string exportName = "GetTickCount64";
    for (std::size_t i = 0U; i < exportName.size(); ++i)
        bytes[0x490U + i] = static_cast<std::uint8_t>(exportName[i]);
    bytes[0x200U] = 0xC3U;
    return bytes;
}

std::vector<std::uint8_t> makeImportingExecutable() {
    auto bytes = makeMinimalExecutable();
    write32(bytes, kOptionalOffset + 112U + 8U, 0x1100U);
    write32(bytes, kOptionalOffset + 112U + 12U, 40U);
    write32(bytes, 0x300U, 0x1140U);
    write32(bytes, 0x30CU, 0x1180U);
    write32(bytes, 0x310U, 0x1160U);
    write64(bytes, 0x340U, 0x1190U);
    write64(bytes, 0x348U, 0U);
    write64(bytes, 0x360U, 0x1190U);
    write64(bytes, 0x368U, 0U);
    const std::string moduleName = "sample.dll";
    for (std::size_t i = 0U; i < moduleName.size(); ++i)
        bytes[0x380U + i] = static_cast<std::uint8_t>(moduleName[i]);
    bytes[0x380U + moduleName.size()] = 0U;
    write16(bytes, 0x390U, 0U);
    const std::string functionName = "GetTickCount64";
    for (std::size_t i = 0U; i < functionName.size(); ++i)
        bytes[0x392U + i] = static_cast<std::uint8_t>(functionName[i]);
    bytes[0x392U + functionName.size()] = 0U;
    bytes[0x200U] = 0x0FU;
    bytes[0x201U] = 0x57U;
    bytes[0x202U] = 0xC0U;
    bytes[0x203U] = 0xFFU;
    bytes[0x204U] = 0x15U;
    write32(bytes, 0x205U, 0x157U);
    bytes[0x209U] = 0xC3U;
    return bytes;
}

}

int main() {
    char error[256]{};
    auto* runtime = wc_runtime_create(error, sizeof(error));
    if (runtime == nullptr) {
        std::cerr << "FAILED: C API runtime creation: " << error << '\\n';
        return 1;
    }

    wc_memory_stats initialMemory{};
    if (wc_runtime_get_memory_stats(runtime, &initialMemory) != WC_RUNTIME_OK ||
        initialMemory.capacity_bytes != 64U * 1024U * 1024U ||
        initialMemory.mapped_bytes > initialMemory.capacity_bytes ||
        initialMemory.region_count == 0U) {
        std::cerr << "FAILED: C API initial guest memory statistics\\n";
        wc_runtime_destroy(runtime);
        return 1;
    }

    const auto image = makeMinimalExecutable();
    const int loadResult = wc_runtime_load_executable(
        runtime, image.data(), image.size(), "C:/app/minimal.exe");
    if (loadResult != WC_RUNTIME_OK) {
        std::cerr << "FAILED: C API executable load: "
                  << wc_runtime_last_error(runtime) << '\\n';
        wc_runtime_destroy(runtime);
        return 1;
    }

    wc_memory_stats loadedMemory{};
    if (wc_runtime_get_memory_stats(runtime, &loadedMemory) != WC_RUNTIME_OK ||
        loadedMemory.mapped_bytes < initialMemory.mapped_bytes ||
        loadedMemory.region_count < initialMemory.region_count) {
        std::cerr << "FAILED: C API loaded guest memory statistics\\n";
        wc_runtime_destroy(runtime);
        return 1;
    }

    std::uint64_t exitCode = UINT64_MAX;
    const int firstRunResult = wc_runtime_run_quantum(runtime, 1U, &exitCode);
    if (firstRunResult != WC_RUNTIME_YIELDED) {
        std::cerr << "FAILED: C API first execution quantum: result="
                  << firstRunResult << " error="
                  << wc_runtime_last_error(runtime) << '\\n';
        wc_runtime_destroy(runtime);
        return 1;
    }

    const int runResult = wc_runtime_run_quantum(runtime, 1U, &exitCode);
    if (runResult != WC_RUNTIME_COMPLETED || exitCode != 42U) {
        std::cerr << "FAILED: C API executable run: result=" << runResult
                  << " exitCode=" << exitCode << " error="
                  << wc_runtime_last_error(runtime) << '\\n';
        wc_runtime_destroy(runtime);
        return 1;
    }

    // A repeated run after completion must preserve the guest-selected exit code.
    exitCode = UINT64_MAX;
    const int repeatedRunResult = wc_runtime_run_quantum(runtime, 1U, &exitCode);
    if (repeatedRunResult != WC_RUNTIME_COMPLETED || exitCode != 42U) {
        std::cerr << "FAILED: C API repeated completion: result="
                  << repeatedRunResult << " exitCode=" << exitCode << '\\n';
        wc_runtime_destroy(runtime);
        return 1;
    }

    if (wc_runtime_shutdown(runtime) != WC_RUNTIME_OK) {
        std::cerr << "FAILED: C API runtime shutdown: "
                  << wc_runtime_last_error(runtime) << '\\n';
        wc_runtime_destroy(runtime);
        return 1;
    }
    wc_runtime_destroy(runtime);

    {
        char importError[256]{};
        auto* importRuntime = wc_runtime_create(importError, sizeof(importError));
        if (importRuntime == nullptr) {
            std::cerr << "FAILED: C API import runtime creation: " << importError << '\\n';
            return 1;
        }
        const auto dll = makeSampleDll();
        if (wc_runtime_add_file(
                importRuntime, dll.data(), dll.size(), "C:/app/bin/sample.dll") != WC_RUNTIME_OK) {
            std::cerr << "FAILED: C API guest DLL registration: "
                      << wc_runtime_last_error(importRuntime) << '\\n';
            wc_runtime_destroy(importRuntime);
            return 1;
        }
        const auto importingImage = makeImportingExecutable();
        if (wc_runtime_load_executable(
                importRuntime, importingImage.data(), importingImage.size(),
                "C:/app/bin/importer.exe") != WC_RUNTIME_OK) {
            std::cerr << "FAILED: C API importing EXE load: "
                      << wc_runtime_last_error(importRuntime) << '\\n';
            wc_runtime_destroy(importRuntime);
            return 1;
        }
        std::uint64_t importedExitCode = UINT64_MAX;
        const int importedRun = wc_runtime_run_quantum(
            importRuntime, 32U, &importedExitCode);
        if (importedRun != WC_RUNTIME_COMPLETED || importedExitCode != 0U) {
            std::cerr << "FAILED: C API imported DLL execution: result="
                      << importedRun << " exitCode=" << importedExitCode
                      << " error=" << wc_runtime_last_error(importRuntime) << '\\n';
            wc_runtime_destroy(importRuntime);
            return 1;
        }
        if (wc_runtime_shutdown(importRuntime) != WC_RUNTIME_OK) {
            std::cerr << "FAILED: C API imported runtime shutdown: "
                      << wc_runtime_last_error(importRuntime) << '\\n';
            wc_runtime_destroy(importRuntime);
            return 1;
        }
        wc_runtime_destroy(importRuntime);
    }

    std::cout << "WinCompat C runtime API end-to-end test passed\\n";
    return 0;
}
