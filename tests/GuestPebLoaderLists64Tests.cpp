#include "wincompat/runtime/GuestPebLoaderLists64.hpp"
#include "wincompat/runtime/GuestProcessEnvironment64.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

int main() {
    using namespace wincompat;
    cpu::Memory64 memory(0x10000U);
    constexpr std::uint64_t base = 0x4000U;
    bool ok = memory.map(base, runtime::kGuestEnvironmentPageSize64);
    runtime::GuestPebLoaderLists64 lists;
    std::string error;
    const std::vector<runtime::GuestPebLoaderModule64> initial{
        {u"C:\\app\\main.exe", u"main.exe", 0x140000000ULL, 0x140001000ULL, 0x2000U, false},
        {u"C:\\app\\first.dll", u"first.dll", 0x180000000ULL, 0x180001000ULL, 0x2000U}};
    ok = ok && lists.initialize(memory, base, initial, error);
    const auto head = base + runtime::kGuestPebLdrData64InLoadOrderOffset;
    std::uint64_t first = 0U, last = 0U, next = 0U, back = 0U;
    ok = ok && memory.read64(head, first) && memory.read64(head + 8U, last) &&
        first != head && last != head && memory.read64(first, next) &&
        next == last && memory.read64(last + 8U, back) && back == first;
    const auto initHead = base + runtime::kGuestPebLdrData64InInitializationOrderOffset;
    std::uint64_t initFirst = 0U, initLast = 0U;
    std::array<std::uint8_t, 4U> loaderLength{};
    ok = ok && memory.read64(initHead, initFirst) &&
        memory.read64(initHead + 8U, initLast) &&
        initFirst == first + runtime::kGuestLdrEntry64MinimumSize +
            runtime::kGuestLdrEntry64InInitializationOrderLinksOffset &&
        initLast == initFirst &&
        memory.readBytes(base + runtime::kGuestPebLdrData64LengthOffset,
                         loaderLength) &&
        loaderLength[0U] == 0x58U && loaderLength[1U] == 0U &&
        loaderLength[2U] == 0U && loaderLength[3U] == 0U;
    const runtime::GuestPebLoaderModule64 second{
        u"C:\\app\\second.dll", u"second.dll",
        0x190000000ULL, 0x190001000ULL, 0x3000U};
    ok = ok && lists.insert(second, error) && lists.size() == 3U;
    ok = ok && memory.read64(last, next) && next != head &&
        memory.read64(next + 8U, back) && back == last;
    ok = ok && lists.remove(0x180000000ULL, error) && lists.size() == 2U;
    ok = ok && lists.remove(0x190000000ULL, error) && lists.size() == 1U;
    ok = ok && !lists.remove(0x190000000ULL, error);
    for (std::uint64_t index = 0U; index < 7U; ++index) {
        runtime::GuestPebLoaderModule64 item{
            u"C:\\app\\x.dll", u"x.dll", 0x200000000ULL + index * 0x10000ULL,
            0x200001000ULL + index * 0x10000ULL, 0x2000U};
        if (!lists.insert(item, error)) ok = false;
    }
    runtime::GuestPebLoaderModule64 overflow{
        u"C:\\app\\overflow.dll", u"overflow.dll", 0x300000000ULL,
        0x300001000ULL, 0x2000U};
    ok = ok && lists.size() == runtime::GuestPebLoaderLists64::kCapacity &&
        !lists.insert(overflow, error);
    if (!ok) std::cerr << "GuestPebLoaderLists64 test failed: " << error << '\n';
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
