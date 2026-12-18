// A CRT-free PE32+ EXE that imports one function from SampleDependency.dll.
extern "C" __declspec(dllimport) int SampleAdd(int left, int right);

// Expected process exit code: 0x5744002A.
extern "C" int entry() {
    return SampleAdd(19, 23) == 42 ? 0x5744002A : 0x5744E001;
}
