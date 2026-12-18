
// ================================================================================
// ==================================================
//  Bot:     t.me/imguisource_bot
//  Channel: t.me/ImGui_Source_FIXNEY (ImGui Source)
//  Channel: t.me/il2cpp_src (shit src 🧨)
// ==================================================
// ================================================================================

// skdump probe - manual-mapped probe DLL. Logs memory map facts to a file.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <share.h>

static FILE* g_log;
static void L(const char* fmt, ...) {
    if (!g_log) return;
    va_list ap; va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fputc('\n', g_log); fflush(g_log);
}

typedef struct _PEB_LDR_DATA_X {
    ULONG Length; BOOLEAN Initialized; PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList, InMemoryOrderModuleList, InInitializationOrderModuleList;
} PEB_LDR_DATA_X;
typedef struct _LDR_DATA_TABLE_ENTRY_X {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    PVOID DllBase; PVOID EntryPoint; ULONG SizeOfImage;
    UNICODE_STRING FullDllName, BaseDllName;
} LDR_DATA_TABLE_ENTRY_X;

static void LogModules() {
    PEB_LDR_DATA_X* ldr = (PEB_LDR_DATA_X*)(*(uintptr_t*)(__readgsqword(0x60) + 0x18));
    if (!ldr) { L("no ldr"); return; }
    LIST_ENTRY* head = &ldr->InMemoryOrderModuleList;
    int n = 0;
    for (LIST_ENTRY* e = head->Flink; e != head && n < 200; e = e->Flink, n++) {
        LDR_DATA_TABLE_ENTRY_X* m = (LDR_DATA_TABLE_ENTRY_X*)((char*)e - offsetof(LDR_DATA_TABLE_ENTRY_X, InMemoryOrderLinks));
        char name[256] = {};
        int len = m->BaseDllName.Length / 2; if (len > 240) len = 240;
        for (int i = 0; i < len; i++) name[i] = (char)m->BaseDllName.Buffer[i];
        L("LDR %p size=%08lX %s", m->DllBase, m->SizeOfImage, name);
    }
}

static DWORD WINAPI Thread(LPVOID) {
    g_log = _fsopen("C:\\Users\\florixx\\AppData\\Local\\Temp\\skprobe.log", "w", _SH_DENYNO);
    L("probe attached pid=%lu", GetCurrentProcessId());
    L("exe base=%p", GetModuleHandleA(NULL));
    LogModules();
    HMODULE ga = GetModuleHandleA("GameAssembly.dll");
    HMODULE up = GetModuleHandleA("UnityPlayer.dll");
    L("GetModuleHandleA GameAssembly=%p UnityPlayer=%p", ga, up);
    if (ga) {
        L("GetProcAddress ga il2cpp_domain_get=%p class_from_name=%p class_get_name=%p field_get_offset=%p",
          GetProcAddress(ga, "il2cpp_domain_get"), GetProcAddress(ga, "il2cpp_class_from_name"),
          GetProcAddress(ga, "il2cpp_class_get_name"), GetProcAddress(ga, "il2cpp_field_get_offset"));
    }
    if (up) {
        L("GetProcAddress up il2cpp_domain_get=%p class_from_name=%p",
          GetProcAddress(up, "il2cpp_domain_get"), GetProcAddress(up, "il2cpp_class_from_name"));
    }
    L("probe done");
    return 0;
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        HANDLE t = CreateThread(nullptr, 0, Thread, nullptr, 0, nullptr);
        if (t) CloseHandle(t);
    }
    return TRUE;
}
