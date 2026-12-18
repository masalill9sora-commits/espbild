// ================================================================================
// skesp - internal overlay ESP for StandKnife 4.0 (manual-mapped DLL)
// Patched: ASCII+UTF16 scan, object-header targets, count>100 filter,
// dynamic farr search with is_executable(), ReadProcessMemory only.
// ================================================================================
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include <share.h>
#include <d3d11.h>
#include <dxgi.h>
#include "imgui/imgui.h"
#include "imgui/imgui_impl_dx11.h"
#include "imgui/imgui_impl_win32.h"

static FILE* g_log;
static CRITICAL_SECTION g_cs;
static HANDLE g_singleMutex = NULL;

static void L(const char* fmt, ...) {
    if (!g_log) return;
    EnterCriticalSection(&g_cs);
    va_list ap; va_start(ap, fmt); vfprintf(g_log, fmt, ap); va_end(ap);
    fputc('\n', g_log); fflush(g_log);
    LeaveCriticalSection(&g_cs);
}

static int safe_read(const void* p, void* out, size_t n) {
    if (!p || !out || n == 0) return 0;
    SIZE_T got = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), p, out, n, &got)) return 0;
    return got == n;
}

static void read_wstr(void* strObj, char* out, int cap) {
    out[0] = 0;
    if (!strObj) return;
    int len = 0;
    if (!safe_read((char*)strObj + 0x10, &len, 4)) return;
    if (len < 0 || len > 200) return;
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

// ================= icall resolver =================
struct IcallEnt { char* name; uintptr_t stub; };
static IcallEnt* g_ent = 0;
static int g_nent = 0;
static uintptr_t g_occ[128];
static int g_nocc = 0;

static uintptr_t g_stubs[20000];
static int g_nstubs = 0;

typedef void* (*il2cpp_resolve_icall_t)(const char*);
static il2cpp_resolve_icall_t p_il2cpp_resolve_icall = nullptr;
static int g_use_export = 0;

static int is_readable(DWORD prot) {
    if (prot & PAGE_GUARD) return 0;
    DWORD p = prot & 0xFF;
    return p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
           p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

static int is_executable(uintptr_t addr) {
    if (addr < 0x10000) return 0;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery((void*)addr, &mbi, sizeof(mbi))) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    DWORD p = mbi.Protect & 0xFF;
    return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ ||
           p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

static int is_ascii_str(uintptr_t va, char* buf, int cap) {
    if (va < 0x10000 || !buf || cap < 4) return 0;
    buf[0] = 0;
    int total = 0;
    uintptr_t cur = va;
    while (total < cap - 1) {
        int pageRem = 0x1000 - (int)(cur & 0xFFF);
        int want = cap - 1 - total;
        if (want > pageRem) want = pageRem;
        if (want > 64) want = 64;
        SIZE_T got = 0;
        if (!ReadProcessMemory(GetCurrentProcess(), (void*)cur, buf + total, want, &got) || got == 0)
            return 0;
        for (SIZE_T i = 0; i < got; i++) {
            char c = buf[total + i];
            if (c == 0) {
                buf[total + i] = 0;
                return (total + (int)i >= 3);
            }
            if ((unsigned char)c < 32 || (unsigned char)c > 126) return 0;
        }
        total += (int)got;
        cur += got;
        if (got < (SIZE_T)want) return 0;
    }
    buf[cap - 1] = 0;
    return (total >= 3);
}

static int read_name_ptr(uintptr_t va, char* out, int cap) {
    out[0] = 0;
    if (va < 0x10000) return 0;
    if (is_ascii_str(va, out, cap)) return 1;
    char tmp[256];
    read_wstr((void*)va, tmp, sizeof(tmp));
    if (tmp[0] && strlen(tmp) >= 3) {
        strncpy(out, tmp, cap - 1);
        out[cap - 1] = 0;
        return 1;
    }
    return 0;
}

static int looks_like_stub(uintptr_t va) {
    unsigned char b[24];
    if (va < 0x10000) return 0;
    if (!safe_read((void*)va, b, 23)) return 0;
    if (b[0] == 0x49 && b[1] == 0xBA && b[10] == 0x49 && b[11] == 0xBB &&
        b[20] == 0x41 && b[21] == 0xFF && b[22] == 0xE3)
        return 1;
    if (b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0)
        return 2;
    return 0;
}

#define CHUNK 0x400000

static int try_ref(uintptr_t refVa, uintptr_t* outStart, uintptr_t* outEnd, int* outIdx) {
    char cb[256];
    uintptr_t start = refVa;
    int back = 0;
    for (int i = 0; i < 20000; i++) {
        uintptr_t v = 0;
        if (!safe_read((void*)(start - 8), &v, 8)) break;
        if (!read_name_ptr(v, cb, sizeof(cb))) break;
        start -= 8; back++;
    }
    uintptr_t end = refVa + 8;
    int fwd = 0;
    for (int i = 0; i < 20000; i++) {
        uintptr_t v = 0;
        if (!safe_read((void*)end, &v, 8)) break;
        if (!read_name_ptr(v, cb, sizeof(cb))) break;
        end += 8; fwd++;
    }
    int total = back + 1 + fwd;
    if (total < 8) return 0;
    *outStart = start;
    *outEnd = end;
    *outIdx = back;
    return total;
}

static int cmp_u64(const void* a, const void* b) {
    uintptr_t x = *(const uintptr_t*)a, y = *(const uintptr_t*)b;
    return (x < y) ? -1 : (x > y) ? 1 : 0;
}

static int is_stub_addr(uintptr_t v) {
    int lo = 0, hi = g_nstubs - 1;
    while (lo <= hi) {
        int mid = (lo + hi) >> 1;
        uintptr_t midv = g_stubs[mid];
        if (midv == v) return 1;
        if (midv < v) lo = mid + 1; else hi = mid - 1;
    }
    return 0;
}

static void scan_buffer_for_stubs(unsigned char* buf, SIZE_T size, uintptr_t base) {
    if (size < 23) return;
    for (SIZE_T i = 0; i + 23 <= size; i++) {
        if (buf[i] != 0x49 && buf[i] != 0x48) continue;
        if (buf[i] == 0x49 && buf[i + 1] == 0xBA) {
            if (buf[i + 10] != 0x49 || buf[i + 11] != 0xBB) continue;
            if (buf[i + 20] != 0x41 || buf[i + 21] != 0xFF || buf[i + 22] != 0xE3) continue;
        } else if (buf[i] == 0x48 && buf[i + 1] == 0xB8) {
            if (buf[i + 10] != 0xFF || buf[i + 11] != 0xE0) continue;
        } else continue;
        uintptr_t va = base + i;
        if (looks_like_stub(va)) {
            if (g_nstubs < 20000) g_stubs[g_nstubs++] = va;
        }
    }
}

static int scan_region_for_stubs(uintptr_t base, uintptr_t size, char* buf) {
    int before = g_nstubs;
    for (uintptr_t off = 0; off < size; off += CHUNK) {
        SIZE_T want = (size - off > CHUNK) ? CHUNK : (SIZE_T)(size - off);
        SIZE_T got = 0;
        if (!ReadProcessMemory(GetCurrentProcess(), (void*)(base + off), buf, want, &got) || got < 23) continue;
        scan_buffer_for_stubs((unsigned char*)buf, got, base + off);
    }
    return g_nstubs - before;
}

static int try_ref_stub(uintptr_t refVa, uintptr_t* outStart, uintptr_t* outEnd, int* outIdx) {
    uintptr_t start = refVa;
    int back = 0;
    for (int i = 0; i < 20000; i++) {
        uintptr_t v = 0;
        if (!safe_read((void*)(start - 8), &v, 8)) break;
        if (!is_stub_addr(v)) break;
        start -= 8; back++;
    }
    uintptr_t end = refVa + 8;
    int fwd = 0;
    for (int i = 0; i < 20000; i++) {
        uintptr_t v = 0;
        if (!safe_read((void*)end, &v, 8)) break;
        if (!is_stub_addr(v)) break;
        end += 8; fwd++;
    }
    int total = back + 1 + fwd;
    if (total < 8) return 0;
    *outStart = start;
    *outEnd = end;
    *outIdx = back;
    return total;
}

static int try_find_farr_from_stubs(uintptr_t base, uintptr_t size, char* buf,
                                    uintptr_t* outFarr, int* outCount) {
    for (uintptr_t off = 0; off < size; off += CHUNK) {
        SIZE_T want = (size - off > CHUNK) ? CHUNK : (SIZE_T)(size - off);
        SIZE_T got = 0;
        if (!ReadProcessMemory(GetCurrentProcess(), (void*)(base + off), buf, want, &got) || got < 8) continue;
        SIZE_T nq = got / 8;
        uintptr_t* q = (uintptr_t*)buf;
        for (SIZE_T i = 0; i < nq; i++) {
            if (!is_stub_addr(q[i])) continue;
            uintptr_t refVa = base + off + i * 8;
            uintptr_t start = 0, end = 0; int idx = 0;
            int total = try_ref_stub(refVa, &start, &end, &idx);
            if (total >= 8) {
                *outFarr = start;
                *outCount = total;
                L("stub-resolve: FOUND farr=%p count=%d (hit at %p idx=%d)",
                  (void*)start, total, (void*)refVa, idx);
                return 1;
            }
        }
    }
    return 0;
}

static int check_name_array(uintptr_t nameArr, int count) {
    if (nameArr < 0x10000) return 0;
    int good = 0, checked = 0;
    for (int i = 0; i < 16 && i < count; i++) {
        uintptr_t nv = 0;
        if (!safe_read((void*)(nameArr + i * 8), &nv, 8)) break;
        char cb[256];
        if (read_name_ptr(nv, cb, sizeof(cb))) good++;
        checked++;
    }
    return (checked > 0 && good >= (checked * 2) / 3);
}

static int find_name_array_near_farr(uintptr_t farr, int count, uintptr_t* outNameArr) {
    uintptr_t candidates[4] = {
        farr + (uintptr_t)count * 8 + 8,
        farr + 0x6CC0,
        farr + (uintptr_t)count * 8,
        farr + 0x6CB8
    };
    for (int i = 0; i < 4; i++) {
        if (check_name_array(candidates[i], count)) {
            *outNameArr = candidates[i];
            L("stub-resolve: nameArr=%p (candidate %d)", (void*)candidates[i], i);
            return 1;
        }
    }
    uintptr_t low = (farr > 0x40000) ? (farr - 0x40000) : 0x10000;
    uintptr_t high = farr + 0x40000;
    for (uintptr_t addr = low; addr < high; addr += 8) {
        uintptr_t v = 0;
        if (!safe_read((void*)addr, &v, 8)) continue;
        char cb[256];
        if (!read_name_ptr(v, cb, sizeof(cb))) continue;
        uintptr_t start = 0, end = 0; int idx = 0;
        int total = try_ref(addr, &start, &end, &idx);
        if (total >= count - 10 && total <= count + 100) {
            if (check_name_array(start, total)) {
                *outNameArr = start;
                L("stub-resolve: nameArr=%p (scan, total=%d)", (void*)start, total);
                return 1;
            }
        }
    }
    return 0;
}

static int resolve_via_stubs(uintptr_t* outFarr, uintptr_t* outNameArr, int* outCount) {
    if (g_nstubs < 8) return 0;
    qsort(g_stubs, g_nstubs, sizeof(uintptr_t), cmp_u64);
    L("stub-resolve: %d stubs collected", g_nstubs);
    SYSTEM_INFO si; GetSystemInfo(&si);
    uintptr_t maxa = (uintptr_t)si.lpMaximumApplicationAddress;
    char* buf = (char*)VirtualAlloc(0, CHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return 0;
    uintptr_t farr = 0; int count = 0;

    uintptr_t addr = (uintptr_t)si.lpMinimumApplicationAddress;
    while (addr < maxa && !farr) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((void*)addr, &mbi, sizeof(mbi))) break;
        uintptr_t base = (uintptr_t)mbi.BaseAddress, size = mbi.RegionSize;
        DWORD p = mbi.Protect & 0xFF;
        if (mbi.State == MEM_COMMIT &&
            (p == PAGE_EXECUTE_READWRITE || p == PAGE_READWRITE || p == PAGE_EXECUTE_READ) &&
            size <= 0x40000000) {
            if (try_find_farr_from_stubs(base, size, buf, &farr, &count)) break;
        }
        addr = base + size;
    }
    if (!farr) { L("stub-resolve: farr not found"); VirtualFree(buf, 0, MEM_RELEASE); return 0; }
    uintptr_t nameArr = 0;
    if (!find_name_array_near_farr(farr, count, &nameArr)) {
        L("stub-resolve: nameArr not found");
        VirtualFree(buf, 0, MEM_RELEASE);
        return 0;
    }
    *outFarr = farr; *outNameArr = nameArr; *outCount = count;
    VirtualFree(buf, 0, MEM_RELEASE);
    return 1;
}

static void FreeIcalls() {
    if (g_ent) {
        for (int i = 0; i < g_nent; i++) free(g_ent[i].name);
        free(g_ent);
        g_ent = 0;
    }
    g_nent = 0;
}

static int build_from_arrays(uintptr_t nameArr, uintptr_t farr, int count) {
    g_ent = (IcallEnt*)calloc(count, sizeof(IcallEnt));
    if (!g_ent) return 0;
    g_nent = 0;
    char cb[256];
    for (int i = 0; i < count; i++) {
        uintptr_t nv = 0, svv = 0;
        if (!safe_read((void*)(nameArr + i * 8), &nv, 8)) break;
        if (!safe_read((void*)(farr + i * 8), &svv, 8)) break;
        if (!read_name_ptr(nv, cb, sizeof(cb))) continue;
        if (!is_executable(svv) && !looks_like_stub(svv)) continue;
        g_ent[g_nent].name = _strdup(cb);
        g_ent[g_nent].stub = svv;
        g_nent++;
    }
    L("build_from_arrays: nent=%d count=%d", g_nent, count);
    return g_nent > 0;
}

static int resolve_icalls() {
    FreeIcalls();
    g_nocc = 0;
    g_nstubs = 0;
    g_use_export = 0;

    HMODULE hUnity = GetModuleHandleW(L"GameAssembly.dll");
    if (!hUnity) hUnity = GetModuleHandleW(L"UnityPlayer.dll");
    if (hUnity) {
        p_il2cpp_resolve_icall = (il2cpp_resolve_icall_t)GetProcAddress(hUnity, "il2cpp_resolve_icall");
        L("resolve: GameAssembly/UnityPlayer=%p il2cpp_resolve_icall=%p",
          (void*)hUnity, (void*)p_il2cpp_resolve_icall);
        if (p_il2cpp_resolve_icall) {
            void* test = p_il2cpp_resolve_icall("UnityEngine.Camera::get_main");
            L("resolve: il2cpp_resolve_icall test -> %p", test);
            if (test) {
                g_use_export = 1;
                L("resolve: USING il2cpp_resolve_icall export");
                return 1;
            }
        }
    } else {
        L("resolve: GameAssembly/UnityPlayer module not found");
    }

    SYSTEM_INFO si; GetSystemInfo(&si);
    uintptr_t maxa = (uintptr_t)si.lpMaximumApplicationAddress;
    char* buf = (char*)VirtualAlloc(0, CHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) { L("resolve: VirtualAlloc failed"); return 0; }

    L("resolve: scanning RWX/RW/RX for stubs...");
    ULONGLONG t0 = GetTickCount64();
    uintptr_t addr = (uintptr_t)si.lpMinimumApplicationAddress;
    while (addr < maxa && g_nstubs < 15000 && GetTickCount64() - t0 < 8000) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((void*)addr, &mbi, sizeof(mbi))) break;
        uintptr_t base = (uintptr_t)mbi.BaseAddress, size = mbi.RegionSize;
        DWORD p = mbi.Protect & 0xFF;
        if (mbi.State == MEM_COMMIT &&
            (p == PAGE_EXECUTE_READWRITE || p == PAGE_READWRITE || p == PAGE_EXECUTE_READ) &&
            size <= 0x40000000) {
            int added = scan_region_for_stubs(base, size, buf);
            if (added > 0) L("resolve: stubs region %p +%d (total=%d)", (void*)base, added, g_nstubs);
        }
        addr = base + size;
    }
    L("resolve: stubs done total=%d in %llums", g_nstubs, GetTickCount64() - t0);

    if (g_nstubs >= 8) {
        uintptr_t farr = 0, nameArr = 0; int count = 0;
        if (resolve_via_stubs(&farr, &nameArr, &count)) {
            if (build_from_arrays(nameArr, farr, count)) {
                VirtualFree(buf, 0, MEM_RELEASE);
                L("resolve: SUCCESS via stubs nent=%d count=%d", g_nent, count);
                return 1;
            }
        }
    }

    L("resolve: fallback to string scan...");
    char target[64]; int tl = 0;
    {
        const char* p1 = "UnityEngine.";
        const char* p2 = "Camera::get_main";
        for (int i = 0; p1[i]; i++) target[tl++] = p1[i];
        for (int i = 0; p2[i]; i++) target[tl++] = p2[i];
        target[tl] = 0;
    }
    size_t tlen = (size_t)tl;

    wchar_t wtarget[64]; int wl = 0;
    for (int i = 0; i < tl; i++) wtarget[wl++] = (wchar_t)target[i];
    wtarget[wl] = 0;
    size_t wlen = (size_t)wl * 2;

    ULONGLONG scanStart = GetTickCount64();
    uintptr_t occ[128]; int nocc = 0;
    addr = (uintptr_t)si.lpMinimumApplicationAddress;
    while (addr < maxa && nocc < 128) {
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
                            if (nocc < 128) occ[nocc++] = base + off + i;
                        }
                    }
                    for (SIZE_T i = 0; i + wlen <= got; i += 2) {
                        if (memcmp(buf + i, wtarget, wlen) == 0) {
                            if (nocc < 128) occ[nocc++] = base + off + i;
                        }
                    }
                }
            }
        }
        addr = base + size;
        if (GetTickCount64() - scanStart > 15000) { L("resolve: string scan time limit"); break; }
    }
    L("resolve: nocc=%d (string scan %llums)", nocc, GetTickCount64() - scanStart);

    for (int i = 0; i < nocc && i < 128; i++) {
        g_occ[i] = occ[i];
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((void*)occ[i], &mbi, sizeof(mbi))) {
            L("resolve: occ[%d]=%p base=%p size=%llX type=%lu prot=%08lX",
              i, (void*)occ[i], mbi.BaseAddress,
              (unsigned long long)mbi.RegionSize, mbi.Type, mbi.Protect);
        }
    }
    g_nocc = nocc;
    if (!nocc) { VirtualFree(buf, 0, MEM_RELEASE); return 0; }

    uintptr_t targets[128 * 2]; int ntargets = 0;
    for (int i = 0; i < nocc; i++) {
        targets[ntargets++] = occ[i];
        if (occ[i] > 0x14) targets[ntargets++] = occ[i] - 0x14;
    }

    L("resolve: full pointer scan...");
    uintptr_t farr = 0, start = 0, end = 0; int idx = 0;
    int hits = 0;
    ULONGLONG t1 = GetTickCount64();
    addr = (uintptr_t)si.lpMinimumApplicationAddress;
    while (addr < maxa && !farr) {
        if (GetTickCount64() - t1 > 20000) { L("resolve: full scan time limit"); break; }
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((void*)addr, &mbi, sizeof(mbi))) break;
        uintptr_t base = (uintptr_t)mbi.BaseAddress, size = mbi.RegionSize;
        if (mbi.State == MEM_COMMIT && is_readable(mbi.Protect) && size <= 0x40000000) {
            for (uintptr_t off = 0; off < size && !farr; off += CHUNK) {
                SIZE_T want = (size - off > CHUNK) ? CHUNK : (SIZE_T)(size - off);
                SIZE_T got = 0;
                if (!ReadProcessMemory(GetCurrentProcess(), (void*)(base + off), buf, want, &got) || got < 8) continue;
                SIZE_T nq = got / 8;
                uintptr_t* q = (uintptr_t*)buf;
                for (SIZE_T i = 0; i < nq && !farr; i++) {
                    uintptr_t v = q[i];
                    int hit = 0;
                    for (int k = 0; k < ntargets; k++) if (v == targets[k]) { hit = 1; break; }
                    if (!hit) continue;
                    hits++;
                    uintptr_t refVa = base + off + i * 8;
                    if (hits <= 20) {
                        L("resolve: HIT refVa=%p val=%p (region %p)", (void*)refVa, (void*)v, (void*)base);
                        uintptr_t dump[16];
                        if (safe_read((void*)(refVa - 0x40), dump, sizeof(dump))) {
                            L("  dump: %016llX %016llX %016llX %016llX",
                              (unsigned long long)dump[0], (unsigned long long)dump[1],
                              (unsigned long long)dump[2], (unsigned long long)dump[3]);
                            L("  dump2: %016llX %016llX %016llX %016llX",
                              (unsigned long long)dump[4], (unsigned long long)dump[5],
                              (unsigned long long)dump[6], (unsigned long long)dump[7]);
                        }
                    }
                    int cnt = try_ref(refVa, &start, &end, &idx);
                    if (cnt > 0) {
                        int count = (int)((end - start) / 8);
                        if (count > 20) L("resolve: ref=%p count=%d idx=%d start=%p end=%p",
                                          (void*)refVa, count, idx, (void*)start, (void*)end);
                        if (count > 100) {
                            if (start > 0x6CC0) {
                                uintptr_t classic = start - 0x6CC0;
                                uintptr_t sv = 0;
                                if (safe_read((void*)(classic + (uintptr_t)idx * 8), &sv, 8) &&
                                    (looks_like_stub(sv) || is_executable(sv))) {
                                    farr = classic;
                                    L("resolve: FOUND classic farr=%p", (void*)farr);
                                    break;
                                }
                            }
                            uintptr_t low = (start > (uintptr_t)count * 8 + 0x40000)
                                                ? (start - (uintptr_t)count * 8 - 0x40000)
                                                : 0x10000;
                            for (uintptr_t cand = start - 8; cand >= low; cand -= 8) {
                                if (cand < 16) break;
                                uintptr_t sv = 0;
                                if (!safe_read((void*)(cand + (uintptr_t)idx * 8), &sv, 8)) continue;
                                if (!looks_like_stub(sv) && !is_executable(sv)) continue;
                                int good = 0, checked = 0;
                                for (int k = 0; k < 32 && k < count; k++) {
                                    uintptr_t s2 = 0;
                                    if (safe_read((void*)(cand + (uintptr_t)k * 8), &s2, 8) &&
                                        (looks_like_stub(s2) || is_executable(s2))) good++;
                                    checked++;
                                }
                                if (checked > 0 && good >= (checked * 2) / 3) {
                                    farr = cand;
                                    L("resolve: FOUND dynamic farr=%p offset=0x%llX",
                                      (void*)farr, (unsigned long long)(start - farr));
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        addr = base + size;
    }
    L("resolve: full scan hits=%d took=%llums", hits, GetTickCount64() - t1);

    if (farr) {
        int count = (int)((end - start) / 8);
        if (build_from_arrays(start, farr, count)) {
            VirtualFree(buf, 0, MEM_RELEASE);
            L("resolve: SUCCESS via strings nent=%d count=%d", g_nent, count);
            return 1;
        }
    }

    VirtualFree(buf, 0, MEM_RELEASE);
    L("resolve: FAILED all methods");
    return 0;
}

static uintptr_t S(const char* name) {
    for (int i = 0; i < g_nent; i++) if (!strcmp(g_ent[i].name, name)) return g_ent[i].stub;
    return 0;
}

// ================= icall typedefs & cached pointers =================
typedef void* (*fn0)(void*);
typedef void* (*fn1)(void*, void*);
typedef void* (*fn_getchild)(void*, int, void*);
typedef void  (*fn_pos)(void*, float*, void*);
typedef void  (*fn_mat)(void*, float*, void*);

static fn0 p_getmain;
static fn1 p_getname, p_comp_tr, p_comp_go, p_childcount, p_getroot, p_activeinh;
static fn_getchild p_getchild;
static fn_pos p_getpos;
static fn_mat p_w2c, p_proj, p_l2w;

static void* g_gameHwnd;
static DWORD g_mainTid = 0;
static WNDPROC g_oldProc;
static volatile LONG g_init_done = 0;
static volatile LONG g_update_req = 0;
static volatile LONG g_update_busy = 0;

// ================= shared snapshot =================
#define MAX_AGENTS 32
#define MAX_BONES 20
struct AgentSh {
    int active, team, local, hasSkel;
    float feet[3];
    float bones[MAX_BONES][3];
    char label[24];
};
struct SharedSnapshot {
    LONG seq;
    float w2c[16];
    float proj[16];
    float camPos[3];
    int sw, sh;
    int localTeam;
    int nAgents;
    AgentSh agents[MAX_AGENTS];
};
static SharedSnapshot g_sh;

// ================= main-thread state =================
struct AgentRec {
    void* go; void* tr;
    int team;
    int local;
    int charIdx;
    char label[24];
};
struct BoneRec { void* tr; char name[32]; };
struct CharRec {
    void* go; void* tr;
    int isActive;
    int nBones;
    BoneRec bones[MAX_BONES];
};
static AgentRec g_agents[MAX_AGENTS];
static int g_nAgents = 0;
static CharRec g_chars[24];
static int g_nChars = 0;
static void* g_localRootTr = 0;
static int g_localTeam = 0;
static uintptr_t g_tr_klass = 0, g_vtable_ref = 0;
static int g_ok = 0;
static int g_inMatch = 0;
static int g_tickCount = 0;

static const char* g_boneNames[MAX_BONES] = {
    "Hips", "Spine", "Spine1", "Spine2", "Neck", "Head",
    "LeftShoulder", "LeftArm", "LeftForeArm", "LeftHand",
    "RightShoulder", "RightArm", "RightForeArm", "RightHand",
    "LeftUpLeg", "LeftLeg", "LeftFoot",
    "RightUpLeg", "RightLeg", "RightFoot"
};

static int bone_index(const char* n) {
    for (int i = 0; i < MAX_BONES; i++) if (!strcmp(n, g_boneNames[i])) return i;
    return -1;
}

static const int g_skelPairs[][2] = {
    {0,1},{1,2},{2,3},{3,4},{4,5},
    {3,6},{6,7},{7,8},{8,9},
    {3,10},{10,11},{11,12},{12,13},
    {0,14},{14,15},{15,16},
    {0,17},{17,18},{18,19}
};
static const int g_nSkelPairs = sizeof(g_skelPairs)/sizeof(g_skelPairs[0]);

static void collect_bones(void* go, void* tr, int depth, CharRec* cr) {
    if (!go || !tr || depth > 12 || cr->nBones >= MAX_BONES) return;
    char nm[128];
    void* sn = p_getname(go, 0);
    read_wstr(sn, nm, sizeof(nm));
    int bi = bone_index(nm);
    if (bi >= 0 && !cr->bones[bi].tr) {
        cr->bones[bi].tr = tr;
        strncpy(cr->bones[bi].name, nm, 31);
    }
    int cc = (int)(intptr_t)p_childcount(tr, 0) & 0x7FFFFFFF;
    if (cc > 256) cc = 256;
    for (int i = 0; i < cc; i++) {
        void* ctr = p_getchild(tr, i, 0);
        if (!ctr) continue;
        void* cgo = p_comp_go(ctr, 0);
        if (!cgo) continue;
        collect_bones(cgo, ctr, depth + 1, cr);
    }
}

static int validate_transform(void* tr) {
    if (!tr) return 0;
    uintptr_t klass = 0; if (!safe_read(tr, &klass, 8) || klass != g_tr_klass) return 0;
    uintptr_t mon = 0; if (!safe_read((char*)tr + 8, &mon, 8) || mon != 0) return 0;
    uintptr_t nat = 0; if (!safe_read((char*)tr + 0x10, &nat, 8) || nat < 0x10000) return 0;
    uintptr_t vt = 0, back = 0, selfp = 0;
    if (!safe_read((void*)nat, &vt, 8) || vt != g_vtable_ref) return 0;
    if (!safe_read((void*)(nat + 0x28), &back, 8) || back != (uintptr_t)tr) return 0;
    if (!safe_read((void*)(nat + 0xA8), &selfp, 8) || selfp != nat) return 0;
    return 1;
}

static uintptr_t g_knownRoots[60000];
static int g_nKnown = 0;
static uintptr_t g_bgScan[60000];
static volatile LONG g_bgScanCount = 0;
static volatile LONG g_bgReady = 0;
static volatile LONG g_scanReq = 0;
static volatile LONG g_scanBusy = 0;
static volatile LONG g_bgProcessing = 0;
static int g_bgPos = 0;

static int is_known_root(uintptr_t va) {
    for (int i = 0; i < g_nKnown; i++) if (g_knownRoots[i] == va) return 1;
    return 0;
}

static int FindRootTransforms(uintptr_t* out, int maxout) {
    uintptr_t tk = g_tr_klass, tv = g_vtable_ref;
    if (!tk || !tv) return 0;
    int nroots = 0;
    size_t cap = 4 * 1024 * 1024;
    unsigned char* buf = (unsigned char*)VirtualAlloc(0, cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return 0;
    SYSTEM_INFO si; GetSystemInfo(&si);
    uintptr_t addr = (uintptr_t)si.lpMinimumApplicationAddress, maxa = (uintptr_t)si.lpMaximumApplicationAddress;
    while (addr < maxa && nroots < maxout) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((void*)addr, &mbi, sizeof(mbi))) break;
        uintptr_t base = (uintptr_t)mbi.BaseAddress, size = mbi.RegionSize;
        DWORD p = mbi.Protect & 0xFF;
        if (mbi.State == MEM_COMMIT && (p == PAGE_READWRITE || p == PAGE_EXECUTE_READWRITE) &&
            size >= 0x10000 && size <= 0x40000000) {
            for (uintptr_t off = 0; off < size && nroots < maxout; off += cap) {
                SIZE_T want = (size - off > cap) ? cap : (SIZE_T)(size - off);
                SIZE_T got = 0;
                if (!ReadProcessMemory(GetCurrentProcess(), (void*)(base + off), buf, want, &got)) continue;
                SIZE_T n = got / 8;
                uintptr_t* q = (uintptr_t*)buf;
                for (SIZE_T i = 0; i + 2 < n; i++) {
                    if (q[i] == tk && q[i + 1] == 0) {
                        uintptr_t nat = q[i + 2];
                        if (nat > 0x10000 && nat < 0x7FFFFFFFFFFF && (nat & 7) == 0) {
                            uintptr_t va = base + off + i * 8;
                            uintptr_t vt = 0, back = 0, parent = 0;
                            if (safe_read((void*)(nat + 0x00), &vt, 8) && vt == tv &&
                                safe_read((void*)(nat + 0x28), &back, 8) && back == va &&
                                safe_read((void*)(nat + 0x90), &parent, 8) && parent == 0) {
                                out[nroots++] = va;
                                if (nroots >= maxout) break;
                            }
                        }
                    }
                }
            }
        }
        addr = base + size;
    }
    VirtualFree(buf, 0, MEM_RELEASE);
    return nroots;
}

static void AddRootClassify(uintptr_t rva) {
    void* tr = (void*)rva;
    void* go = p_comp_go(tr, 0);
    if (!go) return;
    char rn[128];
    void* sn = p_getname(go, 0);
    read_wstr(sn, rn, sizeof(rn));
    if (strstr(rn, "Agent") || strstr(rn, "Bot") || strstr(rn, "BipedMap") ||
        strstr(rn, "RoleModel") || strstr(rn, "Spectator")) {
        L("TRNAME '%s'", rn);
    }
    if (!strcmp(rn, "Ct_Agent") || !strcmp(rn, "Tr_Agent")) {
        for (int i = 0; i < g_nAgents; i++) if (g_agents[i].tr == tr) return;
        if (g_nAgents < MAX_AGENTS) {
            AgentRec* a = &g_agents[g_nAgents++];
            memset(a, 0, sizeof(*a));
            a->go = go; a->tr = tr;
            a->team = (rn[0] == 'C') ? 0 : 1;
            a->local = 0;
            a->charIdx = -1;
            strncpy(a->label, rn, sizeof(a->label) - 1);
        }
    } else if (!strcmp(rn, "Character_BipedMap")) {
        for (int i = 0; i < g_nChars; i++) if (g_chars[i].tr == tr) return;
        if (g_nChars < 24) {
            CharRec* cr = &g_chars[g_nChars++];
            memset(cr, 0, sizeof(*cr));
            cr->go = go; cr->tr = tr;
            cr->isActive = 1;
            if (p_activeinh) cr->isActive = ((int)(intptr_t)p_activeinh(go, 0)) & 1;
            collect_bones(go, tr, 0, cr);
        }
    }
}

static void PairChars() {
    float apos[MAX_AGENTS][3]; float cpos[24][3];
    for (int i = 0; i < g_nAgents; i++) {
        apos[i][0] = apos[i][1] = apos[i][2] = 0;
        p_getpos(g_agents[i].tr, apos[i], 0);
    }
    for (int i = 0; i < g_nChars; i++) {
        cpos[i][0] = cpos[i][1] = cpos[i][2] = 0;
        p_getpos(g_chars[i].tr, cpos[i], 0);
        g_chars[i].isActive = 1;
        if (p_activeinh) g_chars[i].isActive = ((int)(intptr_t)p_activeinh(g_chars[i].go, 0)) & 1;
    }
    for (int i = 0; i < g_nAgents; i++) {
        float best = 2.5f; int bi = -1;
        float bestAny = 2.5f; int biAny = -1;
        for (int j = 0; j < g_nChars; j++) {
            float dx = apos[i][0] - cpos[j][0];
            float dy = apos[i][1] - cpos[j][1];
            float dz = apos[i][2] - cpos[j][2];
            float d = sqrtf(dx * dx + dy * dy + dz * dz);
            if (d < bestAny) { bestAny = d; biAny = j; }
            if (g_chars[j].isActive && d < best) { best = d; bi = j; }
        }
        g_agents[i].charIdx = (bi >= 0) ? bi : biAny;
    }
}

static void RequestRescan() {
    g_nAgents = 0;
    g_nChars = 0;
    g_nKnown = 0;
    g_bgPos = 0;
    InterlockedExchange(&g_bgScanCount, 0);
    InterlockedExchange(&g_bgReady, 0);
    InterlockedExchange(&g_scanReq, 1);
}

static void ScanRoots() {
    if (!g_tr_klass || !g_vtable_ref) return;
    void* cam = p_getmain ? p_getmain(0) : 0;
    void* ctr = (cam && p_comp_tr) ? p_comp_tr(cam, 0) : 0;
    void* lrt = (ctr && p_getroot) ? p_getroot(ctr, 0) : 0;
    void* lgo = lrt ? p_comp_go(lrt, 0) : 0;
    if (lrt) g_localRootTr = lrt;

    g_inMatch = 0;
    if (lgo) {
        char lrn[128] = {0};
        void* lsn = p_getname(lgo, 0);
        read_wstr(lsn, lrn, sizeof(lrn));
        g_localTeam = !strcmp(lrn, "Tr_Agent") ? 1 : 0;
        g_inMatch = (!strcmp(lrn, "Ct_Agent") || !strcmp(lrn, "Tr_Agent")) ? 1 : 0;
        L("ScanRoots: camera root name='%s'", lrn);
    }
    L("ScanRoots: localRootTr=%p localTeam=%d inMatch=%d", g_localRootTr, g_localTeam, g_inMatch);
    RequestRescan();
}

static void ProcessBgScan() {
    if (InterlockedCompareExchange(&g_bgProcessing, 1, 0) != 0) return;
    if (!g_bgReady) { InterlockedExchange(&g_bgProcessing, 0); return; }

    int cnt = g_bgScanCount;
    if (cnt < 0) cnt = 0;
    if (cnt > 60000) cnt = 60000;

    int added = 0, processed = 0;
    while (g_bgPos < cnt && processed < 24) {
        uintptr_t va = g_bgScan[g_bgPos++];
        processed++;
        if (is_known_root(va)) continue;
        if (g_nKnown < 60000) g_knownRoots[g_nKnown++] = va;
        int before = g_nAgents + g_nChars;
        AddRootClassify(va);
        if (g_nAgents + g_nChars > before) added++;
    }

    if (g_bgPos >= cnt) {
        PairChars();
        L("bg scan done cnt=%d added=%d agents=%d chars=%d", cnt, added, g_nAgents, g_nChars);
        g_bgPos = 0;
        InterlockedExchange(&g_bgScanCount, 0);
        InterlockedExchange(&g_bgReady, 0);
    }
    InterlockedExchange(&g_bgProcessing, 0);
}

static void InitMain() {
    g_mainTid = GetCurrentThreadId();
    L("InitMain tid=%lu", g_mainTid);

    if (!g_ent && !g_use_export) { L("icalls not resolved yet"); return; }

    static int resolved = 0;
    if (!resolved) {
        if (g_use_export && p_il2cpp_resolve_icall) {
            p_getmain = (fn0)p_il2cpp_resolve_icall("UnityEngine.Camera::get_main");
            p_getname = (fn1)p_il2cpp_resolve_icall("UnityEngine.Object::GetName");
            p_comp_tr = (fn1)p_il2cpp_resolve_icall("UnityEngine.Component::get_transform");
            p_comp_go = (fn1)p_il2cpp_resolve_icall("UnityEngine.Component::get_gameObject");
            p_activeinh = (fn1)p_il2cpp_resolve_icall("UnityEngine.GameObject::get_activeInHierarchy");
            p_childcount = (fn1)p_il2cpp_resolve_icall("UnityEngine.Transform::get_childCount");
            p_getchild = (fn_getchild)p_il2cpp_resolve_icall("UnityEngine.Transform::GetChild");
            p_getroot = (fn1)p_il2cpp_resolve_icall("UnityEngine.Transform::GetRoot");
            p_getpos = (fn_pos)p_il2cpp_resolve_icall("UnityEngine.Transform::get_position_Injected");
            p_w2c = (fn_mat)p_il2cpp_resolve_icall("UnityEngine.Camera::get_worldToCameraMatrix_Injected");
            p_proj = (fn_mat)p_il2cpp_resolve_icall("UnityEngine.Camera::get_projectionMatrix_Injected");
            p_l2w = (fn_mat)p_il2cpp_resolve_icall("UnityEngine.Transform::get_localToWorldMatrix_Injected");
            L("resolved via il2cpp_resolve_icall export");
        } else {
            p_getmain = (fn0)S("UnityEngine.Camera::get_main");
            p_getname = (fn1)S("UnityEngine.Object::GetName");
            p_comp_tr = (fn1)S("UnityEngine.Component::get_transform");
            p_comp_go = (fn1)S("UnityEngine.Component::get_gameObject");
            p_activeinh = (fn1)S("UnityEngine.GameObject::get_activeInHierarchy");
            p_childcount = (fn1)S("UnityEngine.Transform::get_childCount");
            p_getchild = (fn_getchild)S("UnityEngine.Transform::GetChild");
            p_getroot = (fn1)S("UnityEngine.Transform::GetRoot");
            p_getpos = (fn_pos)S("UnityEngine.Transform::get_position_Injected");
            p_w2c = (fn_mat)S("UnityEngine.Camera::get_worldToCameraMatrix_Injected");
            p_proj = (fn_mat)S("UnityEngine.Camera::get_projectionMatrix_Injected");
            p_l2w = (fn_mat)S("UnityEngine.Transform::get_localToWorldMatrix_Injected");
        }
        L("resolved pointers: getmain=%p getname=%p compt=%p compgo=%p getpos=%p",
          (void*)p_getmain, (void*)p_getname, (void*)p_comp_tr, (void*)p_comp_go, (void*)p_getpos);
        if (!p_getmain || !p_comp_go || !p_getpos) { L("missing core icalls"); return; }
        resolved = 1;
    }

    void* cam = p_getmain(0);
    if (!cam) { L("Camera.main null, will retry"); return; }
    void* camTr = p_comp_tr(cam, 0);
    if (!camTr) { L("camTr null, will retry"); return; }
    g_localRootTr = p_getroot(camTr, 0);
    safe_read(camTr, &g_tr_klass, 8);
    uintptr_t camNat = 0;
    safe_read((char*)camTr + 0x10, &camNat, 8);
    if (camNat) safe_read((void*)camNat, &g_vtable_ref, 8);

    void* rgo = g_localRootTr ? p_comp_go((void*)g_localRootTr, 0) : 0;
    g_localTeam = 0;
    if (rgo) {
        char rn[128] = {0};
        void* sn = p_getname(rgo, 0);
        read_wstr(sn, rn, sizeof(rn));
        if (!strcmp(rn, "Tr_Agent")) g_localTeam = 1;
        L("camera root name='%s' localTeam=%d", rn, g_localTeam);
    }
    L("tr_klass=%llX vtable=%llX", (unsigned long long)g_tr_klass, (unsigned long long)g_vtable_ref);
    if (!g_tr_klass || !g_vtable_ref) return;

    ScanRoots();
    g_ok = 1;
    InterlockedExchange(&g_init_done, 1);
    L("InitMain: setup complete");
}

static int w2s(const float* M, const float* P, int sw, int sh, const float* p, float* outX, float* outY) {
    float cx = p[0]*M[0] + p[1]*M[4] + p[2]*M[8] + M[12];
    float cy = p[0]*M[1] + p[1]*M[5] + p[2]*M[9] + M[13];
    float cz = p[0]*M[2] + p[1]*M[6] + p[2]*M[10] + M[14];
    float cw = p[0]*M[3] + p[1]*M[7] + p[2]*M[11] + M[15];
    float ox = cx*P[0] + cy*P[4] + cz*P[8] + cw*P[12];
    float oy = cx*P[1] + cy*P[5] + cz*P[9] + cw*P[13];
    float ow = cx*P[3] + cy*P[7] + cz*P[11] + cw*P[15];
    if (ow <= 0.001f) return 0;
    float nx = ox / ow, ny = oy / ow;
    *outX = (nx * 0.5f + 0.5f) * (float)sw;
    *outY = (1.0f - (ny * 0.5f + 0.5f)) * (float)sh;
    return 1;
}

static void FillShared() {
    void* cam = p_getmain(0);
    if (!cam) return;
    void* camTr = p_comp_tr(cam, 0);
    if (!camTr) return;

    if ((g_tickCount % 16) == 0) {
        void* rt = p_getroot(camTr, 0);
        if (rt) {
            void* rgo = p_comp_go(rt, 0);
            if (rgo) {
                char rn[128] = {0};
                void* sn = p_getname(rgo, 0);
                read_wstr(sn, rn, sizeof(rn));
                int was = g_inMatch;
                g_inMatch = (!strcmp(rn, "Ct_Agent") || !strcmp(rn, "Tr_Agent")) ? 1 : 0;
                g_localTeam = !strcmp(rn, "Tr_Agent") ? 1 : 0;
                if (rt != g_localRootTr) g_localRootTr = rt;
                if (g_inMatch && !was) {
                    L("entered match -> rescan");
                    ScanRoots();
                }
            }
        }
    }

    float w2c[16] = {0}, proj[16] = {0}, camPos[3] = {0,0,0};
    p_w2c(cam, w2c, 0);
    p_proj(cam, proj, 0);
    p_getpos(camTr, camPos, 0);

    RECT rc; GetClientRect((HWND)g_gameHwnd, &rc);
    int sw = rc.right - rc.left, sh = rc.bottom - rc.top;
    if (sw < 100 || sh < 100) { sw = 1920; sh = 1080; }

    static AgentSh tmp[MAX_AGENTS];
    memset(tmp, 0, sizeof(tmp));
    int na = 0, activeNow = 0;

    for (int i = 0; i < g_nAgents && na < MAX_AGENTS; i++) {
        AgentRec* a = &g_agents[i];
        if (!validate_transform(a->tr)) continue;

        int agActive = 1;
        if (p_activeinh && a->go) agActive = ((int)(intptr_t)p_activeinh(a->go, 0)) & 1;

        AgentSh* o = &tmp[na];
        o->active = 0;
        o->team = a->team;
        o->local = (a->local || (void*)a->tr == g_localRootTr) ? 1 : 0;
        strncpy(o->label, a->label, sizeof(o->label) - 1);
        p_getpos(a->tr, o->feet, 0);

        if (a->charIdx >= 0 && a->charIdx < g_nChars) {
            CharRec* cr = &g_chars[a->charIdx];
            int nb = 0;
            for (int k = 0; k < MAX_BONES; k++) {
                if (cr->bones[k].tr && validate_transform(cr->bones[k].tr)) {
                    p_getpos(cr->bones[k].tr, o->bones[k], 0);
                    nb++;
                }
            }
            o->hasSkel = (nb >= 6) ? 1 : 0;
        }
        o->active = agActive ? 1 : 0;
        if (o->active) activeNow++;
        na++;
    }

    InterlockedIncrement(&g_sh.seq);
    memcpy(g_sh.w2c, w2c, 64);
    memcpy(g_sh.proj, proj, 64);
    memcpy(g_sh.camPos, camPos, 12);
    g_sh.sw = sw; g_sh.sh = sh; g_sh.localTeam = g_localTeam; g_sh.nAgents = na;
    memcpy(g_sh.agents, tmp, sizeof(AgentSh) * na);
    InterlockedIncrement(&g_sh.seq);

    static DWORD zeroSince = 0;
    if (g_inMatch && (na == 0 || activeNow == 0)) {
        DWORD now = GetTickCount();
        if (zeroSince == 0) zeroSince = now;
        else if (now - zeroSince > 4000) {
            zeroSince = 0;
            L("no active agents (na=%d) -> request rescan", na);
            RequestRescan();
        }
    } else {
        zeroSince = 0;
    }
}

static void UpdateMain() {
    if (!g_ok) return;
    g_tickCount++;
    if ((GetAsyncKeyState(VK_F8) & 1) != 0) { L("F8: rescan"); ScanRoots(); }
    ProcessBgScan();
    DWORD t0 = GetTickCount();
    FillShared();
    DWORD dt = GetTickCount() - t0;
    if ((g_tickCount % 512) == 0) L("update #%d agents=%d took=%lums", g_tickCount, g_sh.nAgents, dt);
}

// ================= rendering =================
static int g_haveSnap = 0;
static SharedSnapshot g_draw;

static void ReadSnapshot() {
    for (int tries = 0; tries < 4; tries++) {
        LONG s1 = g_sh.seq;
        if (s1 & 1) { Sleep(0); continue; }
        int n = g_sh.nAgents;
        if (n < 0) n = 0;
        if (n > MAX_AGENTS) n = MAX_AGENTS;
        memcpy(g_draw.w2c, g_sh.w2c, 64);
        memcpy(g_draw.proj, g_sh.proj, 64);
        memcpy(g_draw.camPos, g_sh.camPos, 12);
        g_draw.sw = g_sh.sw; g_draw.sh = g_sh.sh;
        g_draw.localTeam = g_sh.localTeam;
        g_draw.nAgents = n;
        memcpy(g_draw.agents, g_sh.agents, sizeof(AgentSh) * n);
        LONG s2 = g_sh.seq;
        if (s1 == s2 && !(s2 & 1)) { g_haveSnap = 1; return; }
    }
}

static LRESULT CALLBACK GameProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_APP + 0x300) {
        if (!g_init_done) InitMain();
        return 0;
    }
    if (msg == WM_APP + 0x301) {
        InterlockedExchange(&g_update_req, 0);
        if (InterlockedExchange(&g_update_busy, 1) == 0) {
            UpdateMain();
            InterlockedExchange(&g_update_busy, 0);
        }
        return 0;
    }
    return CallWindowProcW(g_oldProc, hwnd, msg, wp, lp);
}

// ================= ImGui + DX11 Present hook =================
static bool g_cfgSkel = true, g_cfgName = true, g_cfgTracers = false;
static float g_cfgWidth = 0.55f;
static volatile LONG g_menuVisible = 0;
static volatile LONG g_imguiReady = 0;
static volatile LONG g_inHook = 0;
static volatile LONG g_imguiTried = 0;

typedef HRESULT (STDMETHODCALLTYPE *PresentFn)(IDXGISwapChain*, UINT, UINT);
static PresentFn g_origPresent = 0;
static ID3D11Device* g_idev = 0;
static ID3D11DeviceContext* g_ictx = 0;
static ID3D11RenderTargetView* g_rtv = 0;
static ID3D11Texture2D* g_bb = 0;
static bool g_imguiInited = false;

static LRESULT CALLBACK DummyProc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcA(h, m, w, l); }
static HRESULT STDMETHODCALLTYPE HookPresent(IDXGISwapChain* sc, UINT sync, UINT flags);

static int InstallPresentHook() {
    WNDCLASSEXA wc; memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = DummyProc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "SKESPDummy";
    RegisterClassExA(&wc);

    HWND dw = CreateWindowExA(0, "SKESPDummy", "", WS_POPUP, 0, 0, 8, 8, NULL, NULL, wc.hInstance, NULL);
    if (!dw) { L("dummy window failed"); return 0; }

    DXGI_SWAP_CHAIN_DESC sd; memset(&sd, 0, sizeof(sd));
    sd.BufferCount = 1;
    sd.BufferDesc.Width = 8;
    sd.BufferDesc.Height = 8;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = dw;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    IDXGISwapChain* sc = 0; ID3D11Device* dev = 0; ID3D11DeviceContext* ctx = 0;
    HRESULT hr = D3D11CreateDeviceAndSwapChain(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0,
                                               D3D11_SDK_VERSION, &sd, &sc, &dev, NULL, &ctx);
    if (FAILED(hr) || !sc) { L("dummy swapchain failed hr=%08X", (unsigned)hr); DestroyWindow(dw); return 0; }

    void** vt = *(void***)sc;
    g_origPresent = (PresentFn)vt[8];
    DWORD oldp = 0;
    if (VirtualProtect(&vt[8], sizeof(void*), PAGE_EXECUTE_READWRITE, &oldp)) {
        vt[8] = (void*)&HookPresent;
        VirtualProtect(&vt[8], sizeof(void*), oldp, &oldp);
        L("Present hook installed: orig=%p hook=%p", g_origPresent, &HookPresent);
    } else {
        L("VirtualProtect vtable failed err=%lu", GetLastError());
    }

    sc->Release(); dev->Release(); ctx->Release();
    DestroyWindow(dw);
    return 1;
}

static void RenderImGuiFrame(IDXGISwapChain* sc) {
    if (!g_idev) {
        if (FAILED(sc->GetDevice(__uuidof(ID3D11Device), (void**)&g_idev)) || !g_idev) return;
        g_idev->GetImmediateContext(&g_ictx);
        if (!g_ictx) return;
        L("present: device=%p ctx=%p", g_idev, g_ictx);
    }

    ID3D11Texture2D* bb = 0;
    if (FAILED(sc->GetBuffer(0, __uuidof(ID3D11Texture2D), (void**)&bb)) || !bb) return;
    if (bb != g_bb) {
        if (g_rtv) { g_rtv->Release(); g_rtv = 0; }
        if (g_bb) g_bb->Release();
        g_bb = bb;
        if (FAILED(g_idev->CreateRenderTargetView(g_bb, NULL, &g_rtv))) g_rtv = 0;
    } else {
        bb->Release();
    }
    if (!g_rtv) return;

    if (!g_imguiInited) {
        if (InterlockedExchange(&g_imguiTried, 1) != 0) return;
        IMGUI_CHECKVERSION();
        ImGui::CreateContext();
        ImGuiIO& io = ImGui::GetIO();
        io.IniFilename = NULL;
        io.LogFilename = NULL;
        ImGui::StyleColorsDark();
        if (GetFileAttributesA("C:\\Windows\\Fonts\\segoeui.ttf") != INVALID_FILE_ATTRIBUTES)
            io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeui.ttf", 18.0f);
        ImGui_ImplDX11_Init(g_idev, g_ictx);
        g_imguiInited = true;
        InterlockedExchange(&g_imguiReady, 1);
        L("imgui initialized");
    }
    if (!g_imguiInited) return;

    static bool prevIns = false;
    bool ins = (GetAsyncKeyState(VK_INSERT) & 0x8000) != 0;
    if (ins && !prevIns) {
        InterlockedXor(&g_menuVisible, 1);
        L("menu visible=%ld", g_menuVisible);
    }
    prevIns = ins;

    ImGuiIO& io = ImGui::GetIO();
    RECT rc; GetClientRect((HWND)g_gameHwnd, &rc);
    io.DisplaySize = ImVec2((float)(rc.right - rc.left), (float)(rc.bottom - rc.top));

    static LARGE_INTEGER freq = {0}, last = {0};
    if (!freq.QuadPart) { QueryPerformanceFrequency(&freq); QueryPerformanceCounter(&last); }
    LARGE_INTEGER now; QueryPerformanceCounter(&now);
    io.DeltaTime = (float)(now.QuadPart - last.QuadPart) / (float)freq.QuadPart;
    if (io.DeltaTime <= 0.0001f || io.DeltaTime > 0.2f) io.DeltaTime = 0.016f;
    last = now;

    POINT mp; GetCursorPos(&mp); ScreenToClient((HWND)g_gameHwnd, &mp);
    io.AddMousePosEvent((float)mp.x, (float)mp.y);
    bool curL = (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
    bool curR = (GetAsyncKeyState(VK_RBUTTON) & 0x8000) != 0;
    io.AddMouseButtonEvent(0, curL);
    io.AddMouseButtonEvent(1, curR);
    io.MouseDrawCursor = g_menuVisible ? true : false;

    static bool loggedTid = false;
    if (!loggedTid) {
        loggedTid = true;
        L("present tid=%lu mainTid=%lu", GetCurrentThreadId(), g_mainTid);
    }

    static DWORD lastUpd = 0;
    if (g_mainTid && GetCurrentThreadId() == g_mainTid && g_ok) {
        DWORD nu = GetTickCount();
        if (nu - lastUpd >= 16) { lastUpd = nu; UpdateMain(); }
    }

    ImGui_ImplDX11_NewFrame();
    ImGui::NewFrame();

    ReadSnapshot();
    if (g_haveSnap && g_draw.nAgents > 0) {
        ImDrawList* dl = ImGui::GetBackgroundDrawList();
        int W = (int)io.DisplaySize.x, H = (int)io.DisplaySize.y;
        if (W > 100 && H > 100) {
            for (int i = 0; i < g_draw.nAgents; i++) {
                AgentSh* a = &g_draw.agents[i];
                if (!a->active || a->local) continue;

                int enemy = (a->team != g_draw.localTeam);
                ImU32 col = enemy ? IM_COL32(255, 60, 60, 255) : IM_COL32(80, 170, 255, 255);

                float pFeet[3] = { a->feet[0], a->feet[1], a->feet[2] };
                float pHead[3] = { a->feet[0], a->feet[1] + 1.75f, a->feet[2] };
                float fx, fy, hx, hy;
                int okF = w2s(g_draw.w2c, g_draw.proj, W, H, pFeet, &fx, &fy);
                int okH = w2s(g_draw.w2c, g_draw.proj, W, H, pHead, &hx, &hy);
                if (!okF || !okH) continue;

                float top = hy < fy ? hy : fy;
                float bot = hy < fy ? fy : hy;
                if (bot - top < 4) bot = top + 4;
                float bw = (bot - top) * g_cfgWidth;
                if (bw < 10) bw = 10;
                float left = hx - bw * 0.5f, right = hx + bw * 0.5f;
                if (right < -1000 || left > W + 1000 || bot < -1000 || top > H + 1000) continue;

                dl->AddRect(ImVec2(left, top), ImVec2(right, bot), col, 0.0f, 0, 2.0f);

                if (g_cfgSkel && a->hasSkel) {
                    float bx[MAX_BONES], by[MAX_BONES]; int bv[MAX_BONES];
                    for (int k = 0; k < MAX_BONES; k++)
                        bv[k] = w2s(g_draw.w2c, g_draw.proj, W, H, a->bones[k], &bx[k], &by[k]);
                    for (int e = 0; e < g_nSkelPairs; e++) {
                        int a0 = g_skelPairs[e][0], b0 = g_skelPairs[e][1];
                        if (bv[a0] && bv[b0])
                            dl->AddLine(ImVec2(bx[a0], by[a0]), ImVec2(bx[b0], by[b0]),
                                        IM_COL32(255, 255, 255, 220), 1.2f);
                    }
                }
                if (g_cfgTracers) {
                    dl->AddLine(ImVec2((float)W * 0.5f, (float)H), ImVec2(hx, hy),
                                IM_COL32((col >> 0) & 0xFF, (col >> 8) & 0xFF, (col >> 16) & 0xFF, 180), 1.5f);
                }
                if (g_cfgName) {
                    float ddx = a->feet[0] - g_draw.camPos[0];
                    float ddy = a->feet[1] - g_draw.camPos[1];
                    float ddz = a->feet[2] - g_draw.camPos[2];
                    int dist = (int)(sqrtf(ddx*ddx + ddy*ddy + ddz*ddz) + 0.5f);
                    char txt[64];
                    if (enemy) _snprintf(txt, sizeof(txt), "%s %dm", a->team == 0 ? "CT" : "T", dist);
                    else _snprintf(txt, sizeof(txt), "TEAM %dm", dist);
                    dl->AddText(ImVec2(left, top - 18), col, txt);
                }
            }
        }
    }

    if (g_menuVisible) {
        ImGui::SetNextWindowSize(ImVec2(280, 0), ImGuiCond_FirstUseEver);
        if (ImGui::Begin("StandKnife ESP", NULL, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoCollapse)) {
            ImGui::TextUnformatted("Insert - toggle menu");
            ImGui::Separator();
            ImGui::Checkbox("Skeleton", &g_cfgSkel);
            ImGui::Checkbox("Show Name", &g_cfgName);
            ImGui::Checkbox("Tracers", &g_cfgTracers);
            ImGui::SliderFloat("Width", &g_cfgWidth, 0.20f, 1.00f, "%.2f");
            ImGui::Separator();
            ImGui::Text("Tracked: %d", g_draw.nAgents);
            ImGui::Text("F8 - rescan");
        }
        ImGui::End();
    }

    ImGui::Render();
    ID3D11RenderTargetView* rtv = g_rtv;
    g_ictx->OMSetRenderTargets(1, &rtv, NULL);
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
}

static HRESULT STDMETHODCALLTYPE HookPresent(IDXGISwapChain* sc, UINT sync, UINT flags) {
    if (InterlockedCompareExchange(&g_inHook, 1, 0) == 0) {
        RenderImGuiFrame(sc);
        InterlockedExchange(&g_inHook, 0);
    }
    return g_origPresent(sc, sync, flags);
}

static DWORD WINAPI Worker(LPVOID) {
    HWND game = 0;
    for (int tries = 0; tries < 600 && !game; tries++) {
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
        game = ec.best;
        if (!game) Sleep(100);
    }
    if (!game) { L("no game window"); return 0; }

    g_gameHwnd = game;
    g_oldProc = (WNDPROC)SetWindowLongPtrW(game, GWLP_WNDPROC, (LONG_PTR)GameProc);
    L("worker: game hwnd=%p oldproc=%p", game, g_oldProc);
    if (!g_oldProc) return 0;

    EnumWindows([](HWND h, LPARAM) -> BOOL {
        DWORD pid = 0; GetWindowThreadProcessId(h, &pid);
        if (pid != GetCurrentProcessId()) return TRUE;
        char cls[64] = {0}; GetClassNameA(h, cls, 63);
        if (!strcmp(cls, "SKESPOverlay")) ShowWindow(h, SW_HIDE);
        return TRUE;
    }, 0);

    InstallPresentHook();
    PostMessageW(game, WM_APP + 0x300, 0, 0);

    DWORD lastInitTry = 0, lastPost = 0, lastHook = 0, lastResolveTry = 0;
    L("worker: waiting init");

    while (1) {
        DWORD now = GetTickCount();

        if (!g_ent && !g_use_export && now - lastResolveTry >= 2000) {
            lastResolveTry = now;
            L("worker: resolve_icalls try...");
            if (resolve_icalls()) {
                L("worker: resolved %d icalls", g_nent);
            }
        }

        if (!g_init_done && (g_ent || g_use_export) && now - lastInitTry >= 1000) {
            lastInitTry = now;
            PostMessageW(game, WM_APP + 0x300, 0, 0);
        }

        if (InterlockedExchange(&g_scanReq, 0) != 0) {
            if (!g_bgReady && InterlockedExchange(&g_scanBusy, 1) == 0) {
                static uintptr_t tmpBuf[60000];
                DWORD t0 = GetTickCount();
                int n = FindRootTransforms(tmpBuf, 60000);
                memcpy(g_bgScan, tmpBuf, (size_t)n * sizeof(uintptr_t));
                InterlockedExchange(&g_bgScanCount, n);
                g_bgPos = 0;
                InterlockedExchange(&g_bgReady, 1);
                InterlockedExchange(&g_scanBusy, 0);
                L("worker: bg scan done n=%d took=%lums", n, GetTickCount() - t0);
            } else {
                InterlockedExchange(&g_scanReq, 1);
            }
        }

        if (now - lastHook >= 200) {
            lastHook = now;
            if (!IsWindow(game)) {
                struct EC2 { DWORD pid; HWND best; } e2 = { GetCurrentProcessId(), 0 };
                EnumWindows([](HWND h, LPARAM lp) -> BOOL {
                    EC2* e = (EC2*)lp;
                    DWORD pid = 0; GetWindowThreadProcessId(h, &pid);
                    if (pid != e->pid || !IsWindowVisible(h)) return TRUE;
                    char cls[128] = { 0 }; GetClassNameA(h, cls, 127);
                    if (!strcmp(cls, "UnityWndClass")) { e->best = h; return FALSE; }
                    if (!e->best) e->best = h;
                    return TRUE;
                }, (LPARAM)&e2);
                if (e2.best) { game = e2.best; g_gameHwnd = game; L("window reacquired %p", game); }
            }
            if (IsWindow(game)) {
                LONG_PTR cur = GetWindowLongPtrW(game, GWLP_WNDPROC);
                if (cur != (LONG_PTR)GameProc) {
                    WNDPROC prev = (WNDPROC)SetWindowLongPtrW(game, GWLP_WNDPROC, (LONG_PTR)GameProc);
                    g_oldProc = prev;
                    L("wndproc rehooked cur=%p prev=%p", (void*)cur, (void*)prev);
                }
            }
        }

        if (g_init_done && (now - lastPost) >= 50) {
            lastPost = now;
            InterlockedExchange(&g_update_req, 0);
            PostMessageW(game, WM_APP + 0x301, 0, 0);
        }

        Sleep(6);
    }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);

        g_singleMutex = CreateMutexA(NULL, FALSE, "Local\\SKESP_SINGLE_INSTANCE");
        if (g_singleMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
            CloseHandle(g_singleMutex);
            g_singleMutex = NULL;
            return TRUE;
        }

        InitializeCriticalSection(&g_cs);
        char tmppath[MAX_PATH] = {0}, logpath[MAX_PATH] = {0};
        GetTempPathA(MAX_PATH, tmppath);
        _snprintf(logpath, MAX_PATH, "%sskesp.log", tmppath);
        g_log = _fsopen(logpath, "w", _SH_DENYNO);

        HANDLE t = CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr);
        if (t) CloseHandle(t);
    }
    return TRUE;
}
