// A minimal PE32+ DLL used to verify dependency loading and export binding.
// It intentionally has no CRT or Win32 API imports.
extern "C" int SampleDllEntry(void*, unsigned long, void*) {
    return 1;
}

extern "C" __declspec(dllexport) int SampleAdd(int left, int right) {
    return left + right;
}
