
// ================================================================================
// --------------------------------------------------
// * Telegram Bot: @imguisource_bot
// * ImGui Source: t.me/ImGui_Source_FIXNEY
// * shit src 🧨: t.me/il2cpp_src
// --------------------------------------------------
// ================================================================================

// manualmapper - manual-map a native x64 DLL into a running process (bypasses LoadLibrary hooks)
// usage: manualmapper <dll path> [exe name, default standknife.exe]
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <winnt.h>
#include <stdio.h>
#include <string.h>
#include <vector>

static DWORD ImageRvaToOffset(const unsigned char* img, DWORD rva)
{
    if (rva < 0x1000) return rva;
    ULONG e_lfanew = *(ULONG*)(img + 0x3C);
    const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)(img + e_lfanew);
    const IMAGE_SECTION_HEADER* sec = (const IMAGE_SECTION_HEADER*)(img + e_lfanew + sizeof(IMAGE_NT_HEADERS64));
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + sec[i].Misc.VirtualSize)
            return rva - sec[i].VirtualAddress + sec[i].PointerToRawData;
    }
    return 0;
}

static bool ReadFileBytes(const char* path, std::vector<unsigned char>& out)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (h == INVALID_HANDLE_VALUE) { printf("open fail %lu\n", GetLastError()); return false; }
    DWORD sz = GetFileSize(h, 0);
    out.resize(sz);
    DWORD rd = 0;
    BOOL ok = ReadFile(h, out.data(), sz, &rd, 0);
    CloseHandle(h);
    return ok && rd == sz;
}

struct FindWinCtx { DWORD pid; BOOL found; };
static BOOL CALLBACK FindWinProc(HWND h, LPARAM lp) {
    FindWinCtx* c = (FindWinCtx*)lp;
    DWORD pid = 0; GetWindowThreadProcessId(h, &pid);
    if (pid == c->pid && IsWindowVisible(h)) { c->found = TRUE; return FALSE; }
    return TRUE;
}
static BOOL HasVisibleWindow(DWORD pid) {
    FindWinCtx c = { pid, FALSE };
    EnumWindows(FindWinProc, (LPARAM)&c);
    return c.found;
}
static DWORD FindPid(const char* exe)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    char upper[64]; size_t i = 0;
    for (; exe[i] && i < 63; i++) { char c = exe[i]; upper[i] = (c >= 'a' && c <= 'z') ? (c - 32) : c; }
    upper[i] = 0;
    PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
    DWORD bestWin = 0, bestAny = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            char w[64]; size_t n = 0;
            for (; pe.szExeFile[n] && n < 63; n++) {
                char c = (char)pe.szExeFile[n];
                w[n] = (c >= 'a' && c <= 'z') ? (c - 32) : c;
            }
            w[n] = 0;
            if (pe.th32ProcessID && strcmp(w, upper) == 0) {
                if (pe.th32ProcessID > bestAny) bestAny = pe.th32ProcessID;
                if (HasVisibleWindow(pe.th32ProcessID)) { bestWin = pe.th32ProcessID; break; }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return bestWin ? bestWin : bestAny;
}

static ULONGLONG GetRemoteModuleBase(DWORD pid, const wchar_t* name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W me; me.dwSize = sizeof(me);
    ULONGLONG base = 0;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, name) == 0) { base = (ULONGLONG)(ULONG_PTR)me.modBaseAddr; break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

static void* RemoteLoadLibraryA(DWORD pid)
{
    HMODULE localK32 = GetModuleHandleA("kernel32.dll");
    if (!localK32) return 0;
    FARPROC fn = GetProcAddress(localK32, "LoadLibraryA");
    if (!fn) return 0;
    ULONGLONG remBase = GetRemoteModuleBase(pid, L"kernel32.dll");
    if (!remBase) return 0;
    return (void*)((char*)fn + (remBase - (ULONGLONG)(ULONG_PTR)localK32));
}

static ULONGLONG EnsureRemoteModule(HANDLE proc, DWORD pid, const wchar_t* name)
{
    ULONGLONG base = GetRemoteModuleBase(pid, name);
    if (base) return base;
    void* loadLib = RemoteLoadLibraryA(pid);
    if (!loadLib) return 0;
    char mb[128]; size_t n = 0;
    for (const wchar_t* s = name; *s && n < 127; s++) mb[n++] = (char)*s;
    mb[n] = 0;
    void* mem = VirtualAllocEx(proc, 0, n + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) return 0;
    if (!WriteProcessMemory(proc, mem, mb, n + 1, 0)) { VirtualFreeEx(proc, mem, 0, MEM_RELEASE); return 0; }
    HANDLE th = CreateRemoteThread(proc, 0, 0, (LPTHREAD_START_ROUTINE)loadLib, mem, 0, 0);
    if (!th) { VirtualFreeEx(proc, mem, 0, MEM_RELEASE); return 0; }
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    VirtualFreeEx(proc, mem, 0, MEM_RELEASE);
    return GetRemoteModuleBase(pid, name);
}

static bool FindOwningModule(void* addr, wchar_t outName[128], ULONGLONG* outBase)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W me; me.dwSize = sizeof(me);
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            ULONGLONG b = (ULONGLONG)(ULONG_PTR)me.modBaseAddr;
            ULONGLONG sz = (ULONGLONG)me.modBaseSize;
            if ((ULONGLONG)(ULONG_PTR)addr >= b && (ULONGLONG)(ULONG_PTR)addr < b + sz) {
                wcscpy_s(outName, 128, me.szModule);
                *outBase = b;
                found = true;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

static void* ResolveRemote(HANDLE proc, DWORD pid, const char* dllName, const char* impFunc)
{
    HMODULE local = LoadLibraryA(dllName);
    if (!local) return 0;
    FARPROC fn = GetProcAddress(local, impFunc);
    if (!fn) return 0;
    wchar_t ownName[128] = L"";
    ULONGLONG ownBase = 0;
    if (FindOwningModule((void*)fn, ownName, &ownBase)) {
        ULONGLONG remBase = GetRemoteModuleBase(pid, ownName);
        if (!remBase) remBase = EnsureRemoteModule(proc, pid, ownName);
        if (!remBase) return 0;
        return (void*)((char*)fn + (remBase - ownBase));
    }
    return 0;
}

static void* ResolveRemoteOrd(HANDLE proc, DWORD pid, const char* dllName, ULONGLONG ord)
{
    HMODULE local = LoadLibraryA(dllName);
    if (!local) return 0;
    FARPROC fn = GetProcAddress(local, (LPCSTR)(ULONG_PTR)ord);
    if (!fn) return 0;
    wchar_t ownName[128] = L"";
    ULONGLONG ownBase = 0;
    if (FindOwningModule((void*)fn, ownName, &ownBase)) {
        ULONGLONG remBase = GetRemoteModuleBase(pid, ownName);
        if (!remBase) remBase = EnsureRemoteModule(proc, pid, ownName);
        if (!remBase) return 0;
        return (void*)((char*)fn + (remBase - ownBase));
    }
    return 0;
}

static bool MapImage(HANDLE proc, const std::vector<unsigned char>& img, void** outBase)
{
    const unsigned char* p = img.data();
    if (img.size() < 0x40) return false;
    if (*(unsigned short*)p != IMAGE_DOS_SIGNATURE) return false;
    ULONG e_lfanew = *(ULONG*)(p + 0x3C);
    if (e_lfanew + 0x100 > img.size()) return false;
    const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)(p + e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    ULONGLONG prefBase = nt->OptionalHeader.ImageBase;
    DWORD sizeOfImage = nt->OptionalHeader.SizeOfImage;
    WORD numSec = nt->FileHeader.NumberOfSections;

    void* dst = VirtualAllocEx(proc, 0, sizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!dst) { printf("VirtualAllocEx fail %lu\n", GetLastError()); return false; }
    ULONGLONG base = (ULONGLONG)(ULONG_PTR)dst;
    ULONGLONG delta = base - prefBase;

    if (!WriteProcessMemory(proc, dst, p, nt->OptionalHeader.SizeOfHeaders, 0)) {
        printf("wpm headers fail %lu\n", GetLastError()); VirtualFreeEx(proc, dst, 0, MEM_RELEASE); return false;
    }
    const IMAGE_SECTION_HEADER* sec = (const IMAGE_SECTION_HEADER*)(p + e_lfanew + sizeof(IMAGE_NT_HEADERS64));
    for (WORD i = 0; i < numSec; i++) {
        if (sec[i].SizeOfRawData && sec[i].PointerToRawData) {
            if (sec[i].PointerToRawData + sec[i].SizeOfRawData > img.size()) continue;
            void* va = (char*)dst + sec[i].VirtualAddress;
            if (!WriteProcessMemory(proc, va, p + sec[i].PointerToRawData, sec[i].SizeOfRawData, 0))
                printf("wpm section %d fail %lu\n", i, GetLastError());
        }
    }

    IMAGE_DATA_DIRECTORY rel = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (rel.VirtualAddress && rel.Size && delta) {
        ULONG off = 0;
        while (off < rel.Size) {
            IMAGE_BASE_RELOCATION* blk = (IMAGE_BASE_RELOCATION*)(p + ImageRvaToOffset(p, rel.VirtualAddress + off));
            if (!blk || blk->VirtualAddress == 0) break;
            size_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
            const unsigned short* entries = (const unsigned short*)((const unsigned char*)blk + sizeof(IMAGE_BASE_RELOCATION));
            for (size_t i = 0; i < cnt; i++) {
                unsigned short type = entries[i] >> 12;
                unsigned short vaddr = entries[i] & 0xFFF;
                if (type == IMAGE_REL_BASED_DIR64) {
                    ULONGLONG* target = (ULONGLONG*)((char*)dst + blk->VirtualAddress + vaddr);
                    ULONGLONG val = 0;
                    if (ReadProcessMemory(proc, target, &val, 8, 0)) {
                        val += delta;
                        WriteProcessMemory(proc, target, &val, 8, 0);
                    }
                } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                    ULONG* target = (ULONG*)((char*)dst + blk->VirtualAddress + vaddr);
                    ULONG val = 0;
                    if (ReadProcessMemory(proc, target, &val, 4, 0)) {
                        val += (ULONG)(delta & 0xFFFFFFFF);
                        WriteProcessMemory(proc, target, &val, 4, 0);
                    }
                }
            }
            off += blk->SizeOfBlock;
        }
    }

    DWORD pid = GetProcessId(proc);
    IMAGE_DATA_DIRECTORY imps = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imps.VirtualAddress && imps.Size) {
        ULONG off = 0;
        while (off < imps.Size) {
            IMAGE_IMPORT_DESCRIPTOR* d = (IMAGE_IMPORT_DESCRIPTOR*)(p + ImageRvaToOffset(p, imps.VirtualAddress + off));
            if (!d || d->Name == 0) break;
            const char* dllName = (const char*)(p + ImageRvaToOffset(p, d->Name));
            BYTE* iat = (BYTE*)dst + d->FirstThunk;
            DWORD ofn = d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk;
            const BYTE* oft = p + ImageRvaToOffset(p, ofn);
            for (int i = 0; i < 4096; i++) {
                ULONGLONG entry = *(ULONGLONG*)(oft + i * 8);
                if (!entry) break;
                void* fnAddr = 0;
                if (entry & IMAGE_ORDINAL_FLAG64)
                    fnAddr = ResolveRemoteOrd(proc, pid, dllName, entry & 0xFFFF);
                else {
                    const IMAGE_IMPORT_BY_NAME* ibn = (const IMAGE_IMPORT_BY_NAME*)(p + ImageRvaToOffset(p, (DWORD)entry));
                    fnAddr = ResolveRemote(proc, pid, dllName, (const char*)ibn->Name);
                }
                if (!fnAddr) { printf("import fail %s\n", dllName); break; }
                WriteProcessMemory(proc, iat + i * 8, &fnAddr, 8, 0);
            }
            off += sizeof(IMAGE_IMPORT_DESCRIPTOR);
        }
    }

    // flush instruction cache not needed on x86
    *outBase = dst;
    return true;
}

int main(int argc, char** argv)
{
    if (argc < 2) {
        printf("usage: manualmapper <dll path> [exe name]\n");
        return 1;
    }
    const char* exeName = argc >= 3 ? argv[2] : "standknife.exe";
    DWORD pid = FindPid(exeName);
    if (!pid) { printf("target process not found (%s)\n", exeName); return 1; }
    printf("pid = %lu\n", pid);
    std::vector<unsigned char> img;
    if (!ReadFileBytes(argv[1], img)) return 1;
    HANDLE proc = OpenProcess(PROCESS_ALL_ACCESS, 0, pid);
    if (!proc) { printf("OpenProcess fail %lu\n", GetLastError()); return 1; }
    void* base = 0;
    if (MapImage(proc, img, &base)) {
        printf("mapped at 0x%p\n", base);
        ULONG e_lfanew = *(ULONG*)(img.data() + 0x3C);
        const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)(img.data() + e_lfanew);
        LPVOID entry = (char*)base + nt->OptionalHeader.AddressOfEntryPoint;

        unsigned char stub[32];
        size_t o = 0;
        stub[o++] = 0x48; stub[o++] = 0xB9;                       // mov rcx, imm64 (module base)
        ULONGLONG basev = (ULONGLONG)(ULONG_PTR)base;
        for (int i = 0; i < 8; i++) stub[o++] = (unsigned char)((basev >> (i * 8)) & 0xFF);
        stub[o++] = 0xBA; stub[o++] = 1; stub[o++] = 0; stub[o++] = 0; stub[o++] = 0;  // mov edx, 1 (DLL_PROCESS_ATTACH)
        stub[o++] = 0x45; stub[o++] = 0x31; stub[o++] = 0xC0;     // xor r8d, r8d
        stub[o++] = 0x48; stub[o++] = 0xB8;                       // mov rax, imm64 (entry)
        ULONGLONG entryv = (ULONGLONG)(ULONG_PTR)entry;
        for (int i = 0; i < 8; i++) stub[o++] = (unsigned char)((entryv >> (i * 8)) & 0xFF);
        stub[o++] = 0xFF; stub[o++] = 0xE0;                       // jmp rax

        void* stubMem = VirtualAllocEx(proc, 0, sizeof(stub), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!stubMem) { printf("VirtualAllocEx(stub) fail %lu\n", GetLastError()); CloseHandle(proc); return 1; }
        if (!WriteProcessMemory(proc, stubMem, stub, sizeof(stub), 0)) {
            printf("wpm stub fail %lu\n", GetLastError()); VirtualFreeEx(proc, stubMem, 0, MEM_RELEASE); CloseHandle(proc); return 1;
        }
        HANDLE th = CreateRemoteThread(proc, 0, 0, (LPTHREAD_START_ROUTINE)stubMem, 0, 0, 0);
        if (th) {
            WaitForSingleObject(th, 2500);
            DWORD code = WAIT_TIMEOUT;
            GetExitCodeThread(th, &code);
            printf("thread exit code 0x%08X (0x103=still running)\n", code);
            CloseHandle(th);
        } else printf("CreateRemoteThread fail %lu\n", GetLastError());
        // deliberately do NOT free stubMem while the loader thread may still use it
    }
    CloseHandle(proc);
    return 0;
}
