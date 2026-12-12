// Standalone checks for the pure conversion layer. No guest memory involved, so
// this file also builds without the WinCompat core (see CMakeLists note).
#include "wincompat/runtime/InternalEncoding.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

int failures = 0;

void check(bool condition, const char* what) {
    if (!condition) {
        std::printf("FAIL: %s\n", what);
        ++failures;
    }
}

std::vector<std::uint8_t> bytesOf(const std::string& text) {
    return std::vector<std::uint8_t>(text.begin(), text.end());
}

std::string textOf(const std::vector<std::uint8_t>& bytes) {
    return std::string(bytes.begin(), bytes.end());
}

bool encode(const std::vector<std::uint16_t>& wide,
            wincompat::runtime::encoding::CodePage page,
            std::vector<std::uint8_t>& out,
            bool& usedDefault) {
    return wincompat::runtime::encoding::encodeNarrow(wide, page, out, usedDefault);
}

} // namespace

int main() {
    using namespace wincompat::runtime::encoding;

    // ACP aliasing: 0 and 1252 are the same page, as are 1 and 437.
    check(classifyCodePage(0U) == CodePage::cp1252, "0 is cp1252");
    check(classifyCodePage(1252U) == CodePage::cp1252, "1252 is cp1252");
    check(classifyCodePage(1U) == CodePage::cp437, "1 is cp437");
    check(classifyCodePage(437U) == CodePage::cp437, "437 is cp437");
    check(classifyCodePage(65001U) == CodePage::utf8, "65001 is utf8");
    check(!classifyCodePage(932U).has_value(), "932 unsupported");

    // ASCII round trip on every page.
    for (const CodePage page : {CodePage::cp1252, CodePage::cp437, CodePage::utf8}) {
        std::vector<std::uint16_t> wide;
        check(decodeNarrow(bytesOf("Hello, World"), page, wide), "ascii decodes");
        check(wide.size() == 12U, "ascii length");
        std::vector<std::uint8_t> back;
        bool usedDefault = true;
        check(encode(wide, page, back, usedDefault), "ascii encodes");
        check(!usedDefault, "ascii needs no default char");
        check(textOf(back) == "Hello, World", "ascii round trip");
    }

    // cp1252 0x80 is the euro sign; cp437 0x80 is C cedilla.
    {
        std::vector<std::uint16_t> wide;
        check(decodeNarrow(std::vector<std::uint8_t>{0x80U}, CodePage::cp1252, wide),
              "cp1252 0x80 decodes");
        check(wide.size() == 1U && wide[0] == 0x20ACU, "cp1252 0x80 is euro");

        check(decodeNarrow(std::vector<std::uint8_t>{0x80U}, CodePage::cp437, wide),
              "cp437 0x80 decodes");
        check(wide.size() == 1U && wide[0] == 0x00C7U, "cp437 0x80 is C cedilla");
    }

    // cp437 box drawing: 0xB0 is light shade, 0xDB is full block.
    {
        std::vector<std::uint16_t> wide;
        check(decodeNarrow(std::vector<std::uint8_t>{0xB0U, 0xDBU}, CodePage::cp437, wide),
              "cp437 box characters decode");
        check(wide.size() == 2U && wide[0] == 0x2591U && wide[1] == 0x2588U,
              "cp437 shade and block");
    }

    // A code point the page cannot express becomes '?' and reports it.
    {
        std::vector<std::uint8_t> out;
        bool usedDefault = false;
        check(encode(std::vector<std::uint16_t>{'A', 0x4E2DU}, CodePage::cp1252, out,
                     usedDefault),
              "cp1252 encodes with substitution");
        check(textOf(out) == "A?", "unrepresentable becomes question mark");
        check(usedDefault, "usedDefault is reported");
    }

    // The same code point survives a UTF-8 round trip.
    {
        std::vector<std::uint16_t> wide;
        check(decodeNarrow(bytesOf("\xE4\xB8\xAD"), CodePage::utf8, wide), "utf8 decodes CJK");
        check(wide.size() == 1U && wide[0] == 0x4E2DU, "utf8 CJK code point");
        std::vector<std::uint8_t> back;
        bool usedDefault = false;
        check(encode(wide, CodePage::utf8, back, usedDefault), "utf8 encodes CJK");
        check(textOf(back) == "\xE4\xB8\xAD", "utf8 CJK round trip");
        check(!usedDefault, "utf8 never substitutes");
    }

    // Astral plane: U+1F600 becomes a surrogate pair in UTF-16 and 4 UTF-8 bytes.
    {
        std::vector<std::uint16_t> wide;
        check(decodeNarrow(bytesOf("\xF0\x9F\x98\x80"), CodePage::utf8, wide),
              "utf8 astral decodes");
        check(wide.size() == 2U && wide[0] == 0xD83DU && wide[1] == 0xDE00U,
              "astral becomes surrogate pair");
        std::vector<std::uint8_t> back;
        bool usedDefault = false;
        check(encode(wide, CodePage::utf8, back, usedDefault), "astral re-encodes");
        check(textOf(back) == "\xF0\x9F\x98\x80", "astral round trip");
    }

    // UTF-8 rejection cases.
    {
        std::vector<std::uint16_t> wide;
        check(!decodeNarrow(std::vector<std::uint8_t>{0xC0U, 0x80U}, CodePage::utf8, wide),
              "overlong form rejected");
        check(!decodeNarrow(std::vector<std::uint8_t>{0xEDU, 0xA0U, 0x80U}, CodePage::utf8,
                            wide),
              "UTF-8 encoded surrogate rejected");
        check(!decodeNarrow(std::vector<std::uint8_t>{0xE4U, 0xB8U}, CodePage::utf8, wide),
              "truncated sequence rejected");
        check(!decodeNarrow(std::vector<std::uint8_t>{0xF8U}, CodePage::utf8, wide),
              "invalid lead byte rejected");
        check(!decodeNarrow(std::vector<std::uint8_t>{0xFFU}, CodePage::utf8, wide),
              "0xFF rejected");
    }

    // Unpaired surrogates in the input are rejected, not silently dropped.
    {
        std::vector<std::uint8_t> out;
        bool usedDefault = false;
        check(!encode(std::vector<std::uint16_t>{0xD800U}, CodePage::utf8, out, usedDefault),
              "lone high surrogate rejected");
        check(!encode(std::vector<std::uint16_t>{0xDC00U}, CodePage::cp1252, out,
                      usedDefault),
              "lone low surrogate rejected");
    }

    // Empty input is legal and produces empty output.
    {
        std::vector<std::uint16_t> wide;
        std::vector<std::uint8_t> out;
        bool usedDefault = true;
        check(decodeNarrow(std::vector<std::uint8_t>{}, CodePage::cp1252, wide),
              "empty decodes");
        check(wide.empty(), "empty stays empty");
        check(encode(wide, CodePage::utf8, out, usedDefault), "empty re-encodes");
        check(out.empty() && !usedDefault, "empty output is clean");
    }

    // Every representable cp1252 and cp437 byte round trips exactly.
    for (const CodePage page : {CodePage::cp1252, CodePage::cp437}) {
        for (unsigned byte = 0U; byte < 128U; ++byte) {
            const auto value = static_cast<std::uint8_t>(0x80U + byte);
            std::vector<std::uint16_t> wide;
            if (!decodeNarrow(std::vector<std::uint8_t>{value}, page, wide)) {
                check(false, "high byte decodes");
                continue;
            }
            std::vector<std::uint8_t> back;
            bool usedDefault = false;
            if (!encode(wide, page, back, usedDefault)) {
                check(false, "high byte re-encodes");
                continue;
            }
            // cp1252 has five unassigned slots; they still round trip because
            // the table maps them to the same value the decoder produced.
            check(back.size() == 1U && back[0] == value, "high byte round trip");
        }
    }

    if (failures == 0) std::printf("Encoding standalone tests passed.\n");
    return failures == 0 ? 0 : 1;
}
