#include "wincompat/platform/WinCompatCAPI.h"

#include <iostream>

int main() {
    char error[256]{};
    auto* runtime = wc_runtime_create(error, sizeof(error));
    if (runtime == nullptr) {
        std::cerr << "FAILED: C API runtime creation: " << error << '\n';
        return 1;
    }
    if (wc_runtime_shutdown(runtime) != WC_RUNTIME_OK) {
        std::cerr << "FAILED: C API runtime shutdown: "
                  << wc_runtime_last_error(runtime) << '\n';
        wc_runtime_destroy(runtime);
        return 1;
    }
    wc_runtime_destroy(runtime);
    std::cout << "WinCompat C runtime API tests passed\n";
    return 0;
}
