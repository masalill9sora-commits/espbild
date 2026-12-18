
// ================================================================================
// TG: @imguisource_bot | @ImGui_Source_FIXNEY | @il2cpp_src
// ================================================================================

// skicall - calls virtualized Unity icall stubs on main thread via WndProc subclass,
// dumps Camera.main + scene hierarchy with world positions. Resolves stubs dynamically
// through UnityPlayer's built-in icall name/function tables (ASLR-safe).
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <share.h>

static FILE* g_log;
static FILE* g_tree;
static void L(const char* fmt, ...) {
    if (!g_log) return;
    va_list ap; va_start(ap, fmt); vfprintf(g_log, fmt, ap); va_end(ap);
    fputc('\n', g_log); fflush(g_log);
}
static void T(const char* fmt, ...) {
    if (!g_tree) return;
    va_list ap; va_start(ap, fmt); vfprintf(g_tree, fmt, ap); va_end(ap);
    fputc('\n', g_tree);
}

typedef void* (*fn0)(void*);
typedef void* (*fn1)(void*, void*);
typedef void* (*fn_getchild)(void*, int, void*);
typedef void  (*fn_pos)(void*, float*, void*);
typedef void  (*fn_w2s)(void*, float*, float*, void*);
typedef void  (*fn_mat)(void*, float*, void*);
typedef void* (*fn_scene)(void*, void*);
typedef void* (*fn_root)(int, void*);

static int safe_read(const void* p, void* out, size_t n) {
    __try { memcpy(out, p, n); return 1; } __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}
static void read_wstr(void* strObj, char* out, int cap) {
    out[0] = 0;
    if (!strObj) return;
    int len = 0;
    if (!safe_read((char*)strObj + 0x10, &len, 4)) return;
    if (len < 0 || len > 200) { _snprintf(out, cap, "<len %d>", len); return; }
    wchar_t buf[201];
    if (!safe_read((char*)strObj + 0x14, buf, len * 2)) return;
    buf[len] = 0;
    int j = 0;
    for (int i = 0; i < len && j < cap - 1; i++) {
        wchar_t c = buf[i];
        out[j++] = (c >= 32 && c < 127) ? (char)c : '?';
    }
    out[j] = 0;
}

// ---- icall table resolver ----
struct IcallEnt { char* name; uintptr_t stub; };
static IcallEnt* g_ent = 0;
static int g_nent = 0;

static int is_readable(DWORD prot) {
    if (prot & PAGE_GUARD) return 0;
    DWORD p = prot & 0xFF;
    return p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}
static int is_cstr_ptr(uintptr_t va, char* buf, int cap) {
    if (va < 0x10000) return 0;
    SIZE_T got = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), (void*)va, buf, cap - 1, &got) || got < 4) return 0;
    buf[cap - 1] = 0;
    int len = 0;
    for (int i = 0; i < cap - 1 && buf[i]; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 32 || c > 126) return 0;
        len++;
    }
    if (len < 4 || len >= cap - 1) return 0;
    return (strstr(buf, "::") != 0);
}
static int looks_like_stub(uintptr_t va) {
    unsigned char b[24]; SIZE_T got = 0;
    if (va < 0x10000) return 0;
    if (!ReadProcessMemory(GetCurrentProcess(), (void*)va, b, 24, &got) || got < 23) return 0;
    return b[0] == 0x49 && b[1] == 0xBA && b[10] == 0x49 && b[11] == 0xBB && b[20] == 0x41 && b[21] == 0xFF && b[22] == 0xE3;
}

static uintptr_t S(const char* name);
#define CHUNK 0x400000

// try to interpret refVa as an entry of a large consecutive array of C-string pointers
static int try_ref(uintptr_t refVa, uintptr_t* outStart, uintptr_t* outEnd, int* outIdx) {
    char cb[256];
    uintptr_t start = refVa, end = refVa + 8;
    int ok = 0;
    for (int i = 0; i < 20000; i++) {
        uintptr_t v = 0;
        if (!ReadProcessMemory(GetCurrentProcess(), (void*)(start - 8), &v, 8, 0)) break;
        if (!is_cstr_ptr(v, cb, sizeof(cb))) break;
        start -= 8; ok++;
    }
    if (ok < 32) return 0;
    ok = 0;
    for (int i = 0; i < 20000; i++) {
        uintptr_t v = 0;
        if (!ReadProcessMemory(GetCurrentProcess(), (void*)end, &v, 8, 0)) break;
        if (!is_cstr_ptr(v, cb, sizeof(cb))) break;
        end += 8; ok++;
    }
    if (ok < 32) return 0;
    int count = (int)((end - start) / 8);
    int idx = (int)((refVa - start) / 8);
    // function array candidate = start - 0x6CC0
    uintptr_t cand = start - 0x6CC0 + idx * 8;
    uintptr_t sv = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), (void*)cand, &sv, 8, 0)) return 0;
    if (!looks_like_stub(sv)) return 0;
    *outStart = start; *outEnd = end; *outIdx = idx;
    L("try_ref: array %llX..%llX count=%d idx=%d stub[%d]=%llX", (unsigned long long)start, (unsigned long long)end, count, idx, idx, (unsigned long long)sv);
    return count;
}

static int resolve_icalls() {
    const char* target = "UnityEngine.Camera::get_main";
    size_t tlen = strlen(target);
    uintptr_t occ[16]; int nocc = 0;
    SYSTEM_INFO si; GetSystemInfo(&si);
    uintptr_t maxa = (uintptr_t)si.lpMaximumApplicationAddress;
    char* buf = (char*)VirtualAlloc(0, CHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return 0;
    // 1) all occurrences of target string
    uintptr_t addr = (uintptr_t)si.lpMinimumApplicationAddress;
    while (addr < maxa && nocc < 16) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((void*)addr, &mbi, sizeof(mbi))) break;
        uintptr_t base = (uintptr_t)mbi.BaseAddress, size = mbi.RegionSize;
        if (mbi.State == MEM_COMMIT && is_readable(mbi.Protect) && size <= 0x40000000) {
            for (uintptr_t off = 0; off < size; off += CHUNK) {
                SIZE_T want = (size - off > CHUNK) ? CHUNK : (SIZE_T)(size - off);
                SIZE_T got = 0;
                if (ReadProcessMemory(GetCurrentProcess(), (void*)(base + off), buf, want, &got) && got >= tlen) {
                    for (SIZE_T i = 0; i + tlen <= got; i++) {
                        if (buf[i] == 'U' && memcmp(buf + i, target, tlen) == 0) {
                            if (nocc < 16) occ[nocc++] = base + off + i;
                        }
                    }
                }
            }
        }
        addr = base + size;
    }
    L("resolve: string occurrences = %d", nocc);
    if (!nocc) { VirtualFree(buf, 0, MEM_RELEASE); return 0; }
    // 2) find pointer refs globally and test each against array layout
    uintptr_t farr = 0, start = 0, end = 0; int idx = 0;
    int triedRefs = 0;
    addr = (uintptr_t)si.lpMinimumApplicationAddress;
    while (addr < maxa && !farr) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((void*)addr, &mbi, sizeof(mbi))) break;
        uintptr_t base = (uintptr_t)mbi.BaseAddress, size = mbi.RegionSize;
        if (mbi.State == MEM_COMMIT && is_readable(mbi.Protect) && size <= 0x40000000 && (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED || mbi.Type == MEM_IMAGE)) {
            // skip executable code regions to speed up? pointers could be in data only; keep all readable.
            for (uintptr_t off = 0; off < size && !farr; off += CHUNK) {
                SIZE_T want = (size - off > CHUNK) ? CHUNK : (SIZE_T)(size - off);
                SIZE_T got = 0;
                if (!ReadProcessMemory(GetCurrentProcess(), (void*)(base + off), buf, want, &got)) continue;
                SIZE_T nq = got / 8;
                uintptr_t* q = (uintptr_t*)buf;
                for (SIZE_T i = 0; i < nq; i++) {
                    uintptr_t v = q[i];
                    int hit = 0;
                    for (int k = 0; k < nocc; k++) if (v == occ[k]) { hit = 1; break; }
                    if (!hit) continue;
                    uintptr_t refVa = base + off + i * 8;
                    triedRefs++;
                    int cnt = try_ref(refVa, &start, &end, &idx);
                    if (cnt > 0) {
                        uintptr_t cand = start - 0x6CC0;
                        uintptr_t sv = 0;
                        if (ReadProcessMemory(GetCurrentProcess(), (void*)(cand + idx * 8), &sv, 8, 0) && looks_like_stub(sv)) {
                            farr = cand;
                            break;
                        }
                    }
                }
            }
        }
        addr = base + size;
    }
    L("resolve: triedRefs=%d farr=%llX start=%llX idx=%d", triedRefs, (unsigned long long)farr, (unsigned long long)start, idx);
    if (!farr) { VirtualFree(buf, 0, MEM_RELEASE); return 0; }
    int count = (int)((end - start) / 8);
    g_ent = (IcallEnt*)calloc(count, sizeof(IcallEnt));
    if (!g_ent) { VirtualFree(buf, 0, MEM_RELEASE); return 0; }
    g_nent = 0;
    char cb[256];
    for (int i = 0; i < count; i++) {
        uintptr_t nv = 0, svv = 0;
        if (!ReadProcessMemory(GetCurrentProcess(), (void*)(start + i * 8), &nv, 8, 0)) break;
        if (!ReadProcessMemory(GetCurrentProcess(), (void*)(farr + i * 8), &svv, 8, 0)) break;
        if (!is_cstr_ptr(nv, cb, sizeof(cb))) continue;
        g_ent[g_nent].name = _strdup(cb);
        g_ent[g_nent].stub = svv;
        g_nent++;
    }
    L("resolve: collected %d icall entries (count=%d) stub(Camera::get_main)=%llX", g_nent, count, (unsigned long long)S("UnityEngine.Camera::get_main"));
    VirtualFree(buf, 0, MEM_RELEASE);
    return g_nent > 0;
}
static uintptr_t S(const char* name) {
    for (int i = 0; i < g_nent; i++) if (!strcmp(g_ent[i].name, name)) return g_ent[i].stub;
    L("MISSING icall %s", name);
    return 0;
}

static int g_nodes = 0;
static int g_work_done = 0;
static int g_work_finished = 0;
static WNDPROC g_oldProc;
static HWND g_hwnd = 0;

static void walk(void* go, void* tr, int depth) {
    if (!go || !tr || depth > 10 || g_nodes >= 20000) return;
    g_nodes++;
    char name[256];
    void* nm = ((fn1)S("UnityEngine.Object::GetName"))(go, 0);
    read_wstr(nm, name, sizeof(name));
    float pos[3] = { 0, 0, 0 };
    ((fn_pos)S("UnityEngine.Transform::get_position_Injected"))(tr, pos, 0);
    int r = (int)(intptr_t)((fn1)S("UnityEngine.Transform::get_childCount"))(tr, 0);
    int cc = r & 0x7FFFFFFF;
    T("%d\t%012llX\t%012llX\t%.3f\t%.3f\t%.3f\t%d\t%s", depth, (unsigned long long)(uintptr_t)go, (unsigned long long)(uintptr_t)tr,
      pos[0], pos[1], pos[2], cc, name);
    if (cc > 4096) cc = 4096;
    for (int i = 0; i < cc; i++) {
        void* ctr = ((fn_getchild)S("UnityEngine.Transform::GetChild"))(tr, i, 0);
        if (!ctr) continue;
        void* cgo = ((fn1)S("UnityEngine.Component::get_gameObject"))(ctr, 0);
        if (!cgo) continue;
        walk(cgo, ctr, depth + 1);
        if (g_nodes >= 20000) break;
    }
}

static void Work() {
    L("Work on main thread tid=%lu", GetCurrentThreadId());
    if (!resolve_icalls()) { L("icall resolve failed"); return; }
    fn0 p_getmain = (fn0)S("UnityEngine.Camera::get_main");
    fn1 p_getname = (fn1)S("UnityEngine.Object::GetName");
    fn1 p_comp_tr = (fn1)S("UnityEngine.Component::get_transform");
    fn1 p_comp_go = (fn1)S("UnityEngine.Component::get_gameObject");
    fn_getchild p_getchild = (fn_getchild)S("UnityEngine.Transform::GetChild");
    fn_mat p_w2c = (fn_mat)S("UnityEngine.Camera::get_worldToCameraMatrix_Injected");
    fn_mat p_proj = (fn_mat)S("UnityEngine.Camera::get_projectionMatrix_Injected");
    fn_mat p_l2w = (fn_mat)S("UnityEngine.Transform::get_localToWorldMatrix_Injected");

    void* cam = p_getmain(0);
    L("Camera.main = %p", cam);
    if (!cam) return;
    char cn[128]; void* nm = p_getname(cam, 0); read_wstr(nm, cn, sizeof(cn));
    void* camTr = p_comp_tr(cam, 0);
    float cp[3] = { 0, 0, 0 };
    if (camTr) ((fn_pos)S("UnityEngine.Transform::get_position_Injected"))(camTr, cp, 0);
    L("cam name='%s' tr=%p pos=(%.3f, %.3f, %.3f)", cn, camTr, cp[0], cp[1], cp[2]);
    if (cam && camTr) {
        float w2c[16] = { 0 }, proj[16] = { 0 }, l2w[16] = { 0 };
        p_w2c(cam, w2c, 0); p_proj(cam, proj, 0); p_l2w(camTr, l2w, 0);
        L("worldToCamera:");
        for (int r = 0; r < 4; r++) L("  %.6f %.6f %.6f %.6f", w2c[r*4], w2c[r*4+1], w2c[r*4+2], w2c[r*4+3]);
        L("projection:");
        for (int r = 0; r < 4; r++) L("  %.6f %.6f %.6f %.6f", proj[r*4], proj[r*4+1], proj[r*4+2], proj[r*4+3]);
    }
    uintptr_t tr_klass = 0, vtable_ref = 0;
    if (camTr) {
        safe_read(camTr, &tr_klass, 8);
        uintptr_t camNat = 0; safe_read((char*)camTr + 0x10, &camNat, 8);
        if (camNat) safe_read((void*)camNat, &vtable_ref, 8);
    }
    L("tr_klass=%llX vtable=%llX", (unsigned long long)tr_klass, (unsigned long long)vtable_ref);
    g_tree = _fsopen("C:\\Users\\florixx\\AppData\\Local\\Temp\\skicall_tree.txt", "w", _SH_DENYNO);
    if (tr_klass && tr_klass > 0x10000) {
        size_t cap = 4 * 1024 * 1024;
        unsigned char* buf = (unsigned char*)VirtualAlloc(0, cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!buf) return;
        static uintptr_t roots[60000]; int nroots = 0;
        SYSTEM_INFO si; GetSystemInfo(&si);
        uintptr_t addr = (uintptr_t)si.lpMinimumApplicationAddress, maxa = (uintptr_t)si.lpMaximumApplicationAddress;
        int scanned = 0;
        while (addr < maxa && nroots < 60000) {
            MEMORY_BASIC_INFORMATION mbi;
            if (!VirtualQuery((void*)addr, &mbi, sizeof(mbi))) break;
            uintptr_t base = (uintptr_t)mbi.BaseAddress, size = mbi.RegionSize;
            DWORD p = mbi.Protect & 0xFF;
            if (mbi.State == MEM_COMMIT && (p == PAGE_READWRITE || p == PAGE_READONLY || p == PAGE_WRITECOPY) && size <= 0x40000000 && mbi.Type == MEM_PRIVATE) {
                for (uintptr_t off = 0; off < size && nroots < 60000; off += cap) {
                    SIZE_T want = (size - off > cap) ? cap : (SIZE_T)(size - off);
                    SIZE_T got = 0;
                    if (!ReadProcessMemory(GetCurrentProcess(), (void*)(base + off), buf, want, &got)) continue;
                    SIZE_T n = got / 8;
                    uintptr_t* q = (uintptr_t*)buf;
                    for (SIZE_T i = 0; i + 2 < n; i++) {
                        if (q[i] == tr_klass && q[i + 1] == 0) {
                            uintptr_t nat = q[i + 2];
                            if (nat > 0x10000 && nat < 0x7FFFFFFFFFFF && (nat & 7) == 0) {
                                uintptr_t va = base + off + i * 8;
                                uintptr_t back = 0, selfp = 0, vt = 0, b8 = 0, parentp = 1;
                                if (safe_read((void*)(nat + 0x00), &vt, 8) && vt == vtable_ref &&
                                    safe_read((void*)(nat + 0x28), &back, 8) && back == va &&
                                    safe_read((void*)(nat + 0xA8), &selfp, 8) && selfp == nat &&
                                    safe_read((void*)(nat + 0xB8), &b8, 8) && b8 == nat - 0x10 &&
                                    safe_read((void*)(nat + 0x90), &parentp, 8) && parentp == 0) {
                                    scanned++;
                                    roots[nroots++] = va;
                                }
                            }
                        }
                    }
                }
            }
            addr = base + size;
        }
        VirtualFree(buf, 0, MEM_RELEASE);
        L("strict root candidates=%d", nroots);
        int targets = 0;
        for (int i = 0; i < nroots; i++) {
            void* tr = (void*)roots[i];
            void* go = p_comp_go(tr, 0);
            if (!go) continue;
            char rn[128]; void* sn = p_getname(go, 0); read_wstr(sn, rn, sizeof(rn));
            int interesting = (strstr(rn, "BipedMap") || strstr(rn, "_Agent") || strstr(rn, "Ragdoll")) ? 1 : 0;
            L("ROOTLIST %d tr=%p go=%p name='%s' interesting=%d", i, tr, go, rn, interesting);
            if (interesting) {
                targets++;
                T("ROOT_T %d %012llX", i, (unsigned long long)(uintptr_t)go);
                walk(go, tr, 0);
            }
        }
        L("targets=%d nodes=%d", targets, g_nodes);
    }
    if (g_tree) { fflush(g_tree); }
    L("Work done");
}

static LRESULT CALLBACK MyProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_APP + 0x123) {
        if (!g_work_done) {
            g_work_done = 1;
            Work();
            g_work_finished = 1;
        }
        return 0;
    }
    return CallWindowProcW(g_oldProc, hwnd, msg, wp, lp);
}

static DWORD WINAPI Thread(LPVOID) {
    g_log = _fsopen("C:\\Users\\florixx\\AppData\\Local\\Temp\\skicall.log", "w", _SH_DENYNO);
    L("skicall attached pid=%lu", GetCurrentProcessId());
    HWND target = 0;
    struct EC { DWORD pid; HWND best; } ec = { GetCurrentProcessId(), 0 };
    EnumWindows([](HWND h, LPARAM lp) -> BOOL {
        EC* e = (EC*)lp;
        DWORD pid = 0; GetWindowThreadProcessId(h, &pid);
        if (pid != e->pid) return TRUE;
        if (!IsWindowVisible(h)) return TRUE;
        char cls[128] = { 0 }; GetClassNameA(h, cls, 127);
        if (!strcmp(cls, "UnityWndClass")) { e->best = h; return FALSE; }
        if (!e->best) e->best = h;
        return TRUE;
    }, (LPARAM)&ec);
    target = ec.best;
    L("target hwnd = %p", target);
    if (target) {
        g_hwnd = target;
        g_oldProc = (WNDPROC)SetWindowLongPtrW(target, GWLP_WNDPROC, (LONG_PTR)MyProc);
        L("old wndproc = %p", g_oldProc);
        if (g_oldProc) {
            BOOL ok = PostMessageW(target, WM_APP + 0x123, 0, 0);
            L("PostMessage = %d err=%lu", ok, GetLastError());
            for (int i = 0; i < 600 && !g_work_finished; i++) Sleep(50);
            L("worker end finished=%d", g_work_finished);
            return 0;
        }
    }
    L("no hwnd/wndproc, direct call");
    Work();
    g_work_finished = 1;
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
