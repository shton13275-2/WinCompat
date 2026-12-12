#pragma once

// Shared harness for the module tests. Works against the masked core types in
// tests/mock and, unchanged, against the real wincompat_core when the files are
// copied into the repository, because it only uses Memory32, Stack32,
// ApiRegistry, GuestApiDispatcher, and Win32ApiEnvironment.

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"
#include "wincompat/runtime/GuestApiDispatcher.hpp"
#include "wincompat/runtime/Win32Api.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace harness {

using wincompat::cpu::CpuState32;
using wincompat::cpu::Memory32;
using wincompat::cpu::MemoryPermissions;
using wincompat::cpu::Register32;
using wincompat::cpu::Stack32;
using wincompat::pe::ImportedSymbol;
using wincompat::runtime::ApiRegistry;
using wincompat::runtime::GuestApiDispatcher;
using wincompat::runtime::Win32ApiEnvironment;

inline int& failures() {
    static int count = 0;
    return count;
}

inline void check(bool condition, const char* what) {
    if (!condition) {
        std::printf("FAIL: %s\n", what);
        ++failures();
    }
}

inline int finish(const char* suite) {
    if (failures() == 0) {
        std::printf("%s passed.\n", suite);
        return 0;
    }
    std::printf("%s: %d failure(s)\n", suite, failures());
    return 1;
}

inline std::uint32_t eax(const CpuState32& state) {
    return state.registers[static_cast<std::size_t>(Register32::eax)];
}

// A small guest process arena: stack plus a scratch region for string data.
struct Fixture {
    Memory32 memory{1024U * 1024U};
    Stack32 stack{memory, 0x30000U, 0x8000U};
    ApiRegistry registry;
    GuestApiDispatcher dispatcher;
    Win32ApiEnvironment environment;

    static constexpr std::uint32_t kDummyReturnAddress = 0xDEAD0000U;
    static constexpr std::uint32_t kStackTop = 0x30000U;
    static constexpr std::uint32_t kStackBase = 0x28000U;
    static constexpr std::uint32_t kDataBase = 0x100000U;
    static constexpr std::uint32_t kDataSize = 0x10000U;
    static constexpr std::uint32_t kBufferA = 0x104000U;
    static constexpr std::uint32_t kBufferB = 0x108000U;
    static constexpr std::uint32_t kBufferC = 0x10C000U;

    Fixture() {
        check(memory.map(kStackBase, 0x8000U, MemoryPermissions{true, true, false}),
              "stack maps");
        check(memory.map(kDataBase, kDataSize, MemoryPermissions{true, true, false}),
              "data maps");
    }

    void reset() {
        check(stack.setStackPointer(kStackTop), "stack resets");
        environment.setLastError(0U);
    }

    // Builds a stdcall frame the way a real call does it: the arguments are
    // pushed right to left, then the CALL pushes the return address last so
    // that ESP points at it and arg0 sits at ESP + 4 (which is what
    // readArgument in the API modules expects).
    bool buildFrame(const std::vector<std::uint32_t>& arguments,
                    std::uint32_t returnAddress) {
        if (!stack.setStackPointer(kStackTop)) return false;
        for (auto it = arguments.rbegin(); it != arguments.rend(); ++it) {
            if (!stack.push32(*it)) return false;
        }
        return stack.push32(returnAddress);
    }

    // Resolves a symbol and invokes it with the given stdcall arguments.
    bool invoke(const std::string& symbol,
                const std::vector<std::uint32_t>& arguments,
                std::uint32_t& result) {
        ImportedSymbol imported{};
        imported.name = symbol;
        const auto resolved = registry.resolve("kernel32.dll", imported);
        if (resolved.status != wincompat::runtime::ApiLookupStatus::found) {
            return false;
        }
        if (!buildFrame(arguments, resolved.guestAddress)) return false;
        CpuState32 state{};
        const auto dispatched = dispatcher.dispatch(
            resolved.guestAddress, state, memory, stack);
        if (!dispatched.success) return false;
        result = eax(state);
        return true;
    }

    bool invokeKernelbase(const std::string& symbol,
                          const std::vector<std::uint32_t>& arguments,
                          std::uint32_t& result) {
        ImportedSymbol imported{};
        imported.name = symbol;
        const auto resolved = registry.resolve("kernelbase.dll", imported);
        if (resolved.status != wincompat::runtime::ApiLookupStatus::found) {
            return false;
        }
        if (!buildFrame(arguments, resolved.guestAddress)) return false;
        CpuState32 state{};
        const auto dispatched = dispatcher.dispatch(
            resolved.guestAddress, state, memory, stack);
        if (!dispatched.success) return false;
        result = eax(state);
        return true;
    }

    // Writes a NUL-terminated narrow string and returns its guest address.
    std::uint32_t writeAnsi(std::uint32_t address, const std::string& text) {
        std::vector<std::uint8_t> bytes(text.begin(), text.end());
        bytes.push_back(0U);
        check(memory.writeBytes(address, bytes), "ansi string written");
        return address;
    }

    // Writes a NUL-terminated UTF-16 string and returns its guest address.
    std::uint32_t writeWide(std::uint32_t address, const std::string& asciiText) {
        std::vector<std::uint8_t> bytes;
        for (const char ch : asciiText) {
            bytes.push_back(static_cast<std::uint8_t>(ch));
            bytes.push_back(0U);
        }
        bytes.push_back(0U);
        bytes.push_back(0U);
        check(memory.writeBytes(address, bytes), "wide string written");
        return address;
    }

    std::string readAnsi(std::uint32_t address, std::size_t size) const {
        std::string out;
        out.reserve(size);
        for (std::size_t index = 0U; index < size; ++index) {
            std::uint8_t byte = 0U;
            if (!memory.read8(static_cast<std::uint32_t>(address + index), byte)) break;
            if (byte == 0U) break;
            out.push_back(static_cast<char>(byte));
        }
        return out;
    }

    std::string readWideAscii(std::uint32_t address, std::size_t chars) const {
        std::string out;
        out.reserve(chars);
        for (std::size_t index = 0U; index < chars; ++index) {
            std::uint8_t low = 0U;
            std::uint8_t high = 0U;
            const auto current = static_cast<std::uint32_t>(address + index * 2U);
            if (!memory.read8(current, low) || !memory.read8(current + 1U, high)) break;
            if (low == 0U && high == 0U) break;
            out.push_back(static_cast<char>(low));
        }
        return out;
    }

    std::vector<std::uint8_t> stream(const std::vector<std::uint8_t>& bytes) const {
        return bytes;
    }
};

} // namespace harness
