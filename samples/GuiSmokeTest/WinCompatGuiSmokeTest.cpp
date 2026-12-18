#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace {
constexpr wchar_t kClassName[] = L"WinCompatGuiSmokeWindow";
constexpr wchar_t kWindowTitle[] = L"WinCompat GUI Input Smoke Test";
constexpr wchar_t kInitialText[] = L"WinCompat GUI drawing is alive";

bool g_clicked = false;
bool g_inputFocused = false;
wchar_t g_input[64] = {};
unsigned int g_inputLength = 0U;
unsigned int g_rightClicks = 0U;
int g_rightX = 0;
int g_rightY = 0;
int g_wheelDelta = 0;
int g_scrollSteps = 0;
unsigned int g_inputMessageCount = 0U;
unsigned int g_lastInputMessage = 0U;
HCURSOR g_arrowCursor = nullptr;
HCURSOR g_handCursor = nullptr;

int appendNumber(wchar_t* output, int value) {
    wchar_t reversed[16]{};
    int count = 0;
    unsigned int magnitude = value < 0
        ? static_cast<unsigned int>(-static_cast<long long>(value))
        : static_cast<unsigned int>(value);
    do {
        reversed[count++] = static_cast<wchar_t>(L'0' + magnitude % 10U);
        magnitude /= 10U;
    } while (magnitude != 0U && count < 15);
    int written = 0;
    if (value < 0) output[written++] = L'-';
    while (count > 0) output[written++] = reversed[--count];
    output[written] = L'\0';
    return written;
}

int appendLiteral(wchar_t* output, int offset, const wchar_t* text) {
    int index = 0;
    while (text[index] != L'\0') {
        output[offset++] = text[index++];
    }
    output[offset] = L'\0';
    return offset;
}

void drawText(HDC dc, int x, int y, const wchar_t* text) {
    int length = 0;
    while (text[length] != L'\0') ++length;
    TextOutW(dc, x, y, text, length);
}

LRESULT CALLBACK windowProcedure(HWND window, UINT message,
                                 WPARAM wParam, LPARAM lParam) {
    if (message == WM_MOUSEMOVE || message == WM_LBUTTONDOWN ||
        message == WM_RBUTTONDOWN || message == WM_MOUSEWHEEL ||
        message == WM_CHAR) {
        ++g_inputMessageCount;
        g_lastInputMessage = message;
    }
    switch (message) {
    case WM_SETCURSOR:
        // WinCompat synthesizes this before WM_MOUSEMOVE. The sample chooses
        // its cursor in WM_MOUSEMOVE, so consume the notification here.
        return 1;
    case WM_MOUSEMOVE: {
        const auto x = static_cast<int>(LOWORD(lParam));
        const auto y = static_cast<int>(HIWORD(lParam));
        const bool overInput = x >= 20 && x <= 430 && y >= 48 && y <= 104;
        SetCursor(overInput ? g_handCursor : g_arrowCursor);
        // Cursor motion does not change this smoke test's content.
        return 0;
    }
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = BeginPaint(window, &paint);
        if (dc != nullptr) {
            drawText(dc, 20, 16, kInitialText);
            Rectangle(dc, 20, 48, 430, 104);
            drawText(dc, 30, 56, L"Text input (tap here, then type):");
            drawText(dc, 30, 78, g_inputLength == 0U ? L"(empty)" : g_input);

            drawText(dc, 20, 122, L"Left click anywhere: ");
            drawText(dc, 190, 122, g_clicked ? L"received" : L"waiting");
            drawText(dc, 20, 150, L"Two-finger tap = right click");
            wchar_t rightLine[96] = {};
            int rightLength = appendLiteral(rightLine, 0, L"Right clicks: ");
            rightLength += appendNumber(rightLine + rightLength,
                                         static_cast<int>(g_rightClicks));
            rightLength = appendLiteral(rightLine, rightLength, L"  Last: ");
            rightLength += appendNumber(rightLine + rightLength, g_rightX);
            rightLength = appendLiteral(rightLine, rightLength, L", ");
            appendNumber(rightLine + rightLength, g_rightY);
            drawText(dc, 20, 178, rightLine);

            drawText(dc, 20, 208, L"Two-finger vertical swipe = scroll");
            wchar_t wheelLine[96] = {};
            int wheelLength = appendLiteral(wheelLine, 0, L"Wheel delta: ");
            wheelLength += appendNumber(wheelLine + wheelLength, g_wheelDelta);
            wheelLength = appendLiteral(wheelLine, wheelLength, L"  Scroll steps: ");
            appendNumber(wheelLine + wheelLength, g_scrollSteps);
            drawText(dc, 20, 236, wheelLine);
            wchar_t messageLine[96] = {};
            int messageLength = appendLiteral(messageLine, 0, L"WndProc input messages: ");
            messageLength += appendNumber(messageLine + messageLength,
                                           static_cast<int>(g_inputMessageCount));
            messageLength = appendLiteral(messageLine, messageLength, L"  Last: 0x");
            appendNumber(messageLine + messageLength,
                         static_cast<int>(g_lastInputMessage));
            drawText(dc, 20, 270, messageLine);
            drawText(dc, 20, 300, L"Tap the input box to focus. Backspace deletes.");
            EndPaint(window, &paint);
        }
        return 0;
    }
    case WM_LBUTTONDOWN:
        g_clicked = true;
        g_inputFocused = (LOWORD(lParam) >= 20U && LOWORD(lParam) <= 430U &&
                          HIWORD(lParam) >= 48U && HIWORD(lParam) <= 104U);
        InvalidateRect(window, nullptr, FALSE);
        return 0;
    case WM_CHAR:
        // This sample draws its input box itself and has no native EDIT child.
        // The iOS keyboard proxy therefore delivers WM_CHAR to the parent window;
        // accept it as the active manual-input target even if pointer focus was missed.
        g_inputFocused = true;
        if (wParam == 8U) {
            if (g_inputLength > 0U) g_input[--g_inputLength] = L'\\0';
        } else if (wParam >= 32U && wParam <= 0xffffU &&
                   g_inputLength + 1U < sizeof(g_input) / sizeof(g_input[0])) {
            g_input[g_inputLength++] = static_cast<wchar_t>(wParam);
            g_input[g_inputLength] = L'\\0';
        }
        InvalidateRect(window, nullptr, FALSE);
        return 0;
    case WM_RBUTTONDOWN:
        ++g_rightClicks;
        g_rightX = static_cast<short>(LOWORD(lParam));
        g_rightY = static_cast<short>(HIWORD(lParam));
        InvalidateRect(window, nullptr, FALSE);
        return 0;
    case WM_MOUSEWHEEL: {
        const int delta = static_cast<short>(HIWORD(wParam));
        g_wheelDelta += delta;
        g_scrollSteps += delta / WHEEL_DELTA;
        InvalidateRect(window, nullptr, FALSE);
        return 0;
    }
    case WM_CLOSE:
        DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(window, message, wParam, lParam);
    }
}
} // namespace

extern "C" void entry() {
    g_arrowCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    g_handCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32649));

    WNDCLASSEXW windowClass{};
    windowClass.cbSize = sizeof(windowClass);
    windowClass.lpfnWndProc = windowProcedure;
    windowClass.lpszClassName = kClassName;
    if (RegisterClassExW(&windowClass) == 0U) return;

    HWND window = CreateWindowExW(
        0U, kClassName, kWindowTitle, WS_OVERLAPPEDWINDOW,
        40, 40, 500, 390, nullptr, nullptr, nullptr, nullptr);
    if (window == nullptr) return;

    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);

    MSG message{};
    while (GetMessageW(&message, nullptr, 0U, 0U) > 0) {
        DispatchMessageW(&message);
    }
}
