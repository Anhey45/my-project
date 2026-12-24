// =====================================================================
// inject.exe — manual-map DLL injector for GenshinImpact.exe.
//
// Bypasses mhypbase module scan by NEVER calling LoadLibraryA in the
// target. Instead:
//   1. CreateProcessA suspended
//   2. Read genshin_cheat.dll bytes locally
//   3. VirtualAllocEx target memory  -> remote_base
//   4. Apply relocations locally for remote_base
//   5. Resolve imports locally using GetProcAddress in our own process
//      (kernel32/ntdll/psapi are shared system DLLs at same VA per boot)
//   6. WriteProcessMemory the prepared image
//   7. Build shellcode that calls DllMain(remote_base, DLL_PROCESS_ATTACH, NULL)
//   8. CreateRemoteThread on shellcode
//   9. Wait, zero the PE header to hide
//   10. ResumeThread
//
// The DLL never appears in PEB Loader. mhypbase's module-list scan misses
// it entirely. The memory is just an anonymous RWX allocation.
// =====================================================================
#include <Windows.h>
#include <TlHelp32.h>
#include <Sddl.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <filesystem>

#pragma comment(lib, "Advapi32.lib")

static FILE* g_logf = nullptr;
static void open_log() {
    CreateDirectoryA("C:\\Temp", nullptr);
    fopen_s(&g_logf, "C:\\Temp\\inject.log", "w");
    if (g_logf) setvbuf(g_logf, nullptr, _IOLBF, 4096);
}
static void say(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    char buf[2048];
    _vsnprintf_s(buf, _countof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    fputs(buf, stdout); fputc('\n', stdout);
    if (g_logf) { fputs(buf, g_logf); fputc('\n', g_logf); fflush(g_logf); }
    OutputDebugStringA(buf); OutputDebugStringA("\n");
}

static bool is_admin() {
    BOOL ok = FALSE; PSID sid = nullptr;
    SID_IDENTIFIER_AUTHORITY auth = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS, 0,0,0,0,0,0, &sid)) {
        CheckTokenMembership(nullptr, sid, &ok);
        FreeSid(sid);
    }
    return ok == TRUE;
}

// ─── PE manual-map ────────────────────────────────────────────────────────
struct ManualMapResult {
    uint64_t remote_base;
    uint64_t dllmain_rva;
    bool ok;
};

static bool resolve_import(HMODULE local_mod, const char* func_name, WORD ordinal,
                           uint64_t* out_va) {
    if (!local_mod) return false;
    FARPROC p = func_name ? GetProcAddress(local_mod, func_name)
                          : GetProcAddress(local_mod, (LPCSTR)(uintptr_t)ordinal);
    if (!p) return false;
    *out_va = (uint64_t)p;
    return true;
}

static ManualMapResult manual_map(HANDLE target, const std::vector<uint8_t>& dll_bytes) {
    ManualMapResult r = {};
    const uint8_t* data = dll_bytes.data();
    auto* dos = (IMAGE_DOS_HEADER*)data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { say("not a DOS file"); return r; }
    auto* nt  = (IMAGE_NT_HEADERS64*)(data + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) { say("not a PE"); return r; }
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) { say("not x64"); return r; }

    SIZE_T img_size = nt->OptionalHeader.SizeOfImage;
    // 1. allocate in target as RW initially. We'll change permissions
    // per section after writing.  Avoid RWX everywhere — that's a YARA
    // signature mhypbase scans for.
    void* remote = VirtualAllocEx(target, nullptr, img_size,
                                   MEM_COMMIT | MEM_RESERVE,
                                   PAGE_READWRITE);
    if (!remote) { say("VirtualAllocEx(image) failed: %lu", GetLastError()); return r; }
    say("manual map: remote_base = %p  size=0x%zX", remote, img_size);

    // 2. build local image
    std::vector<uint8_t> img(img_size, 0);
    memcpy(img.data(), data, nt->OptionalHeader.SizeOfHeaders);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].SizeOfRawData)
            memcpy(img.data() + sec[i].VirtualAddress,
                   data + sec[i].PointerToRawData,
                   sec[i].SizeOfRawData);
    }

    // 3. relocations
    uint64_t delta = (uint64_t)remote - nt->OptionalHeader.ImageBase;
    auto& reloc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (reloc_dir.Size && delta) {
        auto* base = (IMAGE_BASE_RELOCATION*)(img.data() + reloc_dir.VirtualAddress);
        auto* end  = (IMAGE_BASE_RELOCATION*)((uint8_t*)base + reloc_dir.Size);
        size_t n_relocs = 0;
        while (base < end && base->SizeOfBlock) {
            DWORD count = (base->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            auto* entries = (WORD*)(base + 1);
            for (DWORD k = 0; k < count; ++k) {
                WORD type   = entries[k] >> 12;
                WORD offset = entries[k] & 0xFFF;
                if (type == IMAGE_REL_BASED_DIR64) {
                    uint64_t* p = (uint64_t*)(img.data() + base->VirtualAddress + offset);
                    *p += delta;
                    ++n_relocs;
                }
            }
            base = (IMAGE_BASE_RELOCATION*)((uint8_t*)base + base->SizeOfBlock);
        }
        say("relocations applied: %zu", n_relocs);
    }

    // 4. imports — resolve via GetProcAddress in OUR process (kernel32, ntdll,
    // psapi are shared system DLLs at same VA per boot)
    auto& imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.Size) {
        auto* imp = (IMAGE_IMPORT_DESCRIPTOR*)(img.data() + imp_dir.VirtualAddress);
        size_t n_imports = 0;
        for (; imp->Name; ++imp) {
            const char* dll_name = (const char*)(img.data() + imp->Name);
            HMODULE m = LoadLibraryA(dll_name);
            if (!m) { say("LoadLibrary(%s) failed locally: %lu", dll_name, GetLastError()); }
            auto* ilt = (IMAGE_THUNK_DATA*)(img.data() + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
            auto* iat = (IMAGE_THUNK_DATA*)(img.data() + imp->FirstThunk);
            for (; ilt->u1.AddressOfData; ++ilt, ++iat) {
                uint64_t va = 0;
                if (IMAGE_SNAP_BY_ORDINAL64(ilt->u1.Ordinal)) {
                    resolve_import(m, nullptr, (WORD)IMAGE_ORDINAL64(ilt->u1.Ordinal), &va);
                } else {
                    auto* by_name = (IMAGE_IMPORT_BY_NAME*)(img.data() + ilt->u1.AddressOfData);
                    resolve_import(m, by_name->Name, 0, &va);
                }
                iat->u1.Function = va;
                ++n_imports;
            }
        }
        say("imports resolved: %zu", n_imports);
    }

    // 5. write to target
    SIZE_T wrote = 0;
    if (!WriteProcessMemory(target, remote, img.data(), img_size, &wrote) || wrote != img_size) {
        say("WriteProcessMemory(image) failed: %lu  (wrote=%zu/%zu)", GetLastError(), wrote, img_size);
        VirtualFreeEx(target, remote, 0, MEM_RELEASE);
        return r;
    }
    say("image written to target");

    // 5a. apply per-section permissions so the image looks like a real module
    //     - .text  -> PAGE_EXECUTE_READ
    //     - others -> PAGE_READWRITE or PAGE_READONLY
    auto perm_for = [](DWORD characteristics) -> DWORD {
        bool x = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        bool w = (characteristics & IMAGE_SCN_MEM_WRITE)   != 0;
        bool rd = (characteristics & IMAGE_SCN_MEM_READ)   != 0;
        if (x && w) return PAGE_EXECUTE_READWRITE;
        if (x)      return PAGE_EXECUTE_READ;
        if (w)      return PAGE_READWRITE;
        return PAGE_READONLY;
    };
    DWORD old_perm;
    // headers page: PAGE_READONLY
    VirtualProtectEx(target, remote, 0x1000, PAGE_READONLY, &old_perm);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        DWORD perm = perm_for(sec[i].Characteristics);
        void* va = (uint8_t*)remote + sec[i].VirtualAddress;
        SIZE_T sz = sec[i].Misc.VirtualSize;
        if (sz == 0) continue;
        if (!VirtualProtectEx(target, va, sz, perm, &old_perm))
            say("VirtualProtectEx(sec %u perm=0x%X) failed: %lu", i, perm, GetLastError());
    }
    say("per-section permissions applied");

    r.remote_base   = (uint64_t)remote;
    r.dllmain_rva   = nt->OptionalHeader.AddressOfEntryPoint;
    r.ok = true;
    return r;
}

// Build shellcode that calls DllMain(remote_base, DLL_PROCESS_ATTACH, NULL).
static std::vector<uint8_t> build_loader_shellcode(uint64_t dllmain, uint64_t remote_base) {
    std::vector<uint8_t> sc;
    // sub rsp, 0x28           (shadow + alignment)
    sc.push_back(0x48); sc.push_back(0x83); sc.push_back(0xEC); sc.push_back(0x28);
    // mov rcx, remote_base    (HINSTANCE for DllMain)
    sc.push_back(0x48); sc.push_back(0xB9);
    for (int i = 0; i < 8; ++i) sc.push_back((remote_base >> (i*8)) & 0xFF);
    // mov edx, 1              (DLL_PROCESS_ATTACH)
    sc.push_back(0xBA); sc.push_back(0x01); sc.push_back(0x00); sc.push_back(0x00); sc.push_back(0x00);
    // xor r8d, r8d            (lpReserved = NULL)
    sc.push_back(0x45); sc.push_back(0x31); sc.push_back(0xC0);
    // mov rax, dllmain
    sc.push_back(0x48); sc.push_back(0xB8);
    for (int i = 0; i < 8; ++i) sc.push_back((dllmain >> (i*8)) & 0xFF);
    // call rax
    sc.push_back(0xFF); sc.push_back(0xD0);
    // add rsp, 0x28
    sc.push_back(0x48); sc.push_back(0x83); sc.push_back(0xC4); sc.push_back(0x28);
    // xor eax, eax
    sc.push_back(0x31); sc.push_back(0xC0);
    // ret
    sc.push_back(0xC3);
    return sc;
}

static DWORD wait_for_pid(const char* exename, DWORD timeout_ms = 30000) {
    DWORD start = GetTickCount();
    for (;;) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return 0;
        PROCESSENTRY32 pe = {sizeof(pe)};
        if (Process32First(snap, &pe)) {
            do {
                if (_stricmp(pe.szExeFile, exename) == 0) {
                    CloseHandle(snap);
                    return pe.th32ProcessID;
                }
            } while (Process32Next(snap, &pe));
        }
        CloseHandle(snap);
        if (GetTickCount() - start > timeout_ms) return 0;
        Sleep(200);
    }
}

int main(int argc, char* argv[]) {
    open_log();
    say("inject.exe (manual-map) started, argc=%d", argc);
    for (int i = 0; i < argc; ++i) say("  argv[%d] = %s", i, argv[i]);
    if (!is_admin()) { say("[!] please run as administrator"); system("pause"); return 1; }

    const char* default_path = "D:\\Genshin\\HoYoPlay\\games\\Genshin Impact game\\GenshinImpact.exe;
    std::string game_path = (argc > 1) ? argv[1] : default_path;
    if (GetFileAttributesA(game_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        say("[!] game .exe not found: %s", game_path.c_str()); system("pause"); return 2;
    }
    say("game: %s", game_path.c_str());

    // Locate payload DLL
    char our_exe[MAX_PATH]; GetModuleFileNameA(nullptr, our_exe, MAX_PATH);
    auto our_dir = std::filesystem::path(our_exe).parent_path();
    auto dll_path = our_dir / "genshin_cheat.dll";
    if (!std::filesystem::exists(dll_path)) {
        say("[!] genshin_cheat.dll not found: %s", dll_path.string().c_str());
        system("pause"); return 3;
    }

    // Read DLL bytes
    std::vector<uint8_t> dll_bytes;
    {
        FILE* f = nullptr; fopen_s(&f, dll_path.string().c_str(), "rb");
        if (!f) { say("[!] can't open DLL"); system("pause"); return 3; }
        fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
        dll_bytes.resize(sz);
        fread(dll_bytes.data(), 1, sz, f);
        fclose(f);
    }
    say("payload: %s  size=%zu", dll_path.string().c_str(), dll_bytes.size());

    DeleteFileA("C:\\Temp\\genshin_offsets.h");
    DeleteFileA("C:\\Temp\\genshin_offsets.done");
    DeleteFileA("C:\\Temp\\genshin_offsets.log");

    // Grant SeDebugPrivilege FIRST (before spawning) — needed both for
    // PROC_THREAD_ATTRIBUTE_PARENT_PROCESS (opening explorer.exe with
    // PROCESS_ALL_ACCESS) and cross-process memory ops afterwards.
    HANDLE our_tok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(),
                         TOKEN_ALL_ACCESS, &our_tok)) {
        LUID luid; TOKEN_PRIVILEGES tp = {};
        if (LookupPrivilegeValueA(nullptr, "SeDebugPrivilege", &luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(our_tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
            say("SeDebugPrivilege enabled (err=%lu)", GetLastError());
        }
    }

    // Find explorer.exe — we'll reparent Genshin under it.
    DWORD explorer_pid = 0;
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe = {sizeof(pe)};
            if (Process32First(snap, &pe)) {
                do {
                    if (_stricmp(pe.szExeFile, "explorer.exe") == 0) {
                        explorer_pid = pe.th32ProcessID;
                        break;
                    }
                } while (Process32Next(snap, &pe));
            }
            CloseHandle(snap);
        }
    }
    if (!explorer_pid) { say("[!] explorer.exe not found"); system("pause"); return 4; }
    say("explorer.exe pid=%lu (parent for Genshin)", explorer_pid);

    HANDLE explorer_h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, explorer_pid);
    if (!explorer_h) {
        say("[!] OpenProcess(explorer): %lu", GetLastError());
        system("pause"); return 4;
    }

    // Build PROC_THREAD_ATTRIBUTE_LIST with PROC_THREAD_ATTRIBUTE_PARENT_PROCESS
    // — this is the key trick from Akebi-GC. mhypbase reads the game's parent
    // process; if it's explorer.exe ("user double-clicked") the AC behaves
    // like a normal launch. If it's our inject.exe, the AC silent-kills.
    SIZE_T attr_size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
    std::vector<uint8_t> attr_buf(attr_size);
    auto* attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)attr_buf.data();
    InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_size);
    if (!UpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
                                   &explorer_h, sizeof(HANDLE), nullptr, nullptr)) {
        say("[!] UpdateProcThreadAttribute: %lu", GetLastError());
        system("pause"); return 4;
    }

    STARTUPINFOEXA si = {};
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = attr_list;
    PROCESS_INFORMATION pi = {};
    std::string cmd = "\"" + game_path + "\"";
    auto cwd = std::filesystem::path(game_path).parent_path().string();
    if (!CreateProcessAsUserA(our_tok, game_path.c_str(), &cmd[0],
                              nullptr, nullptr, FALSE,
                              EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
                              nullptr, cwd.c_str(),
                              (LPSTARTUPINFOA)&si, &pi)) {
        say("[!] CreateProcessAsUserA: %lu", GetLastError());
        DeleteProcThreadAttributeList(attr_list);
        CloseHandle(explorer_h);
        system("pause"); return 4;
    }
    DeleteProcThreadAttributeList(attr_list);
    CloseHandle(explorer_h);
    if (our_tok) CloseHandle(our_tok);
    say("spawned suspended pid=%lu tid=%lu (parent=explorer pid=%lu)",
        pi.dwProcessId, pi.dwThreadId, explorer_pid);

    // ── LoadLibraryA injection (Akebi-GC style) ──────────────────────────
    // Now that parent process is spoofed to explorer.exe, we don't need
    // the manual-map stealth. Plain LoadLibraryA gets us a fully-initialised
    // DLL with proper CRT, working CreateThread inside DllMain, and the
    // image registered in PEB Loader — which makes file I/O reliable.
    std::string dll_path_str = dll_path.string();
    SIZE_T path_len = dll_path_str.size() + 1;
    void* remote_path = VirtualAllocEx(pi.hProcess, nullptr, path_len,
                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_path) {
        say("[!] VirtualAllocEx(path): %lu", GetLastError());
        TerminateProcess(pi.hProcess, 1); return 5;
    }
    SIZE_T pw = 0;
    if (!WriteProcessMemory(pi.hProcess, remote_path,
                             dll_path_str.c_str(), path_len, &pw) || pw != path_len) {
        say("[!] WriteProcessMemory(path): %lu (wrote=%zu/%zu)",
            GetLastError(), pw, path_len);
        TerminateProcess(pi.hProcess, 1); return 5;
    }
    say("dll path written to target @ %p (\"%s\")", remote_path, dll_path_str.c_str());

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    auto p_LoadLibraryA = (LPTHREAD_START_ROUTINE)GetProcAddress(k32, "LoadLibraryA");
    if (!p_LoadLibraryA) {
        say("[!] GetProcAddress(LoadLibraryA): %lu", GetLastError());
        TerminateProcess(pi.hProcess, 1); return 6;
    }

    HANDLE th = CreateRemoteThread(pi.hProcess, nullptr, 0,
                                   p_LoadLibraryA, remote_path, 0, nullptr);
    if (!th) {
        say("[!] CreateRemoteThread(LoadLibraryA): %lu", GetLastError());
        TerminateProcess(pi.hProcess, 1); return 7;
    }
    WaitForSingleObject(th, 30000);
    DWORD ret = 0; GetExitCodeThread(th, &ret); CloseHandle(th);
    say("LoadLibraryA returned 0x%lX in target", ret);
    if (!ret) {
        say("[!] LoadLibraryA failed in target — DLL did not load");
        TerminateProcess(pi.hProcess, 1); return 8;
    }

    // Don't free remote_path immediately — LoadLibraryA might still be
    // referencing it on slower systems. It'll be cleaned up when process exits.

    // Akebi-GC sleeps 2000 ms here before ResumeThread; both ShimmyImpact
    // (5000) and Akebi (2000) agree this gap is required. Purpose: give
    // the just-injected DLL a chance to run its DllMain worker thread
    // BEFORE the game's main thread fires off and the anti-cheat init
    // kicks in.
    say("sleeping 2s before resume (matches Akebi-GC injector)");
    Sleep(2000);

    // Resume game
    say("resuming game...");
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    // Poll for done marker
    say("waiting for C:\\Temp\\genshin_offsets.done (up to 5 minutes)");
    DWORD start = GetTickCount();
    while (GetTickCount() - start < 5 * 60 * 1000) {
        Sleep(2000);
        if (GetFileAttributesA("C:\\Temp\\genshin_offsets.done") != INVALID_FILE_ATTRIBUTES) {
            say("DONE — offsets written:");
            say("  C:\\Temp\\genshin_offsets.h");
            say("  C:\\Temp\\genshin_offsets.log");
            CloseHandle(pi.hProcess);
            return 0;
        }
    }
    say("[!] timeout. Check C:\\Temp\\genshin_offsets.log");
    CloseHandle(pi.hProcess);
    return 9;
}
