// A leaf PE32+ DLL used to exercise recursive dependency loading.
extern "C" int BaseDllEntry(void*, unsigned long, void*) {
    return 1;
}

extern "C" __declspec(dllexport) int BaseAdd(int left, int right) {
    return left + right;
}
