#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace {
constexpr wchar_t kClassName[] = L"WinCompatGuiSmokeWindow";
constexpr wchar_t kWindowTitle[] = L"WinCompat GUI Smoke Test";
constexpr wchar_t kInitialText[] = L"WinCompat GUI drawing is alive";
constexpr wchar_t kClickedText[] = L"Mouse click received!";
bool g_clicked = false;

LRESULT CALLBACK windowProcedure(HWND window, UINT message,
                                 WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = BeginPaint(window, &paint);
        if (dc != nullptr) {
            const wchar_t* text = g_clicked ? kClickedText : kInitialText;
            const int length = g_clicked
                ? static_cast<int>(sizeof(kClickedText) / sizeof(wchar_t) - 1)
                : static_cast<int>(sizeof(kInitialText) / sizeof(wchar_t) - 1);
            TextOutW(dc, 20, 20, text, length);
            Rectangle(dc, 20, 60, 260, 150);
            TextOutW(dc, 36, 82, L"Tap inside the window", 21);
            EndPaint(window, &paint);
        }
        return 0;
    }
    case WM_LBUTTONDOWN:
        g_clicked = !g_clicked;
        InvalidateRect(window, nullptr, FALSE);
        return 0;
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
    WNDCLASSEXW windowClass{};
    windowClass.cbSize = sizeof(windowClass);
    windowClass.lpfnWndProc = windowProcedure;
    windowClass.lpszClassName = kClassName;
    if (RegisterClassExW(&windowClass) == 0U) return;

    HWND window = CreateWindowExW(
        0U, kClassName, kWindowTitle, WS_OVERLAPPEDWINDOW,
        40, 40, 520, 340, nullptr, nullptr, nullptr, nullptr);
    if (window == nullptr) return;

    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);

    MSG message{};
    while (GetMessageW(&message, nullptr, 0U, 0U) > 0) {
        DispatchMessageW(&message);
    }
}
