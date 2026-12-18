// This DLL imports BaseAdd from BaseDependency.dll and re-exports a wrapper.
extern "C" __declspec(dllimport) int BaseAdd(int left, int right);

extern "C" int SampleDllEntry(void*, unsigned long, void*) {
    return 1;
}

extern "C" __declspec(dllexport) int SampleAdd(int left, int right) {
    return BaseAdd(left, right);
}
