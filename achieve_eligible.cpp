// Achievement Eligible - standalone TesmioLoader plugin for WRSR 1.2.0.9.
//
// Keeps Steam achievements eligible when a save was flagged ineligible. Nothing
// is written to the save. Built against TesmioLoader API 4.
//
// This is a separate local mod derived from the GPL-3.0 Workshop plugin
// "Achievement Unlocker (TesmioLoader Mod)" by oimicum (item 3814944519).
// Patch sites were re-derived for SOVIET64.exe PE TimeDateStamp 0x6B05A574.

#include "tesmio_plugin.h"

#define PLUGIN_NAME    "achieve_eligible"
#define PLUGIN_VERSION "1.0.1"
#define LOG_PREFIX     "achieve_eligible  "

// WRSR 1.2.0.9 (TesmioLoader 0.4.6).
#define TARGET_PE_TIMESTAMP 0x6B05A574u
#define TARGET_SIZE_OF_IMAGE 0x00AE9000u

// Eligibility flag bytes in the exe image (.data / BSS). Cleared as a word.
#define FLAG_F09 0x00A2C3B9u
#define FLAG_F0A 0x00A2C3BAu
#define FLAG_X62 0x00A3342Au
#define FLAG_X63 0x00A3342Bu

// SOVIET_AchievementControl::Unlock - achievement count is 0x14 on 1.2.0.9.
#define P_UNLOCK_RVA 0x00053810u

// Conditional branches that bail out when the ineligibility flags (f09/f0A) are
// set. Each site is the 6-byte jnz after `cmp byte ptr [flag], 0`.
//
// Do NOT nop the nearby jz on FLAG_X63 (rva 0x5398D). That flag reads as a
// readiness / allow bit (exit when clear). Forcing that path open with the
// bit still zero was associated with ACCESS_VIOLATIONs in play (v1.0.0).
#define P_GATE_F09_A 0x00053980u
#define P_GATE_F09_B 0x00053A07u
#define P_GATE_F0A_A 0x000541DAu
#define P_GATE_F0A_B 0x00054280u

// Eligibility notice colour / caption immediates inside the status UI.
#define P_REL_COL_BOTH   0x003574A1u
#define P_REL_ID_BOTH    0x003574A8u
#define P_REL_COL_CHEAT  0x003574B3u
#define P_REL_ID_CHEAT   0x003574BAu
#define P_REL_COL_SET    0x003574D2u
#define P_REL_ID_SET     0x003574D9u
#define P_REL_COL_NONE   0x003574EEu
#define P_REL_ID_NONE    0x003574F5u

static const BYTE kGateF09A[] = { 0x0F, 0x85, 0x01, 0x0D, 0x00, 0x00 }; // jnz
static const BYTE kGateF09B[] = { 0x0F, 0x85, 0x7A, 0x0C, 0x00, 0x00 }; // jnz
static const BYTE kGateF0AA[] = { 0x0F, 0x85, 0xA7, 0x04, 0x00, 0x00 }; // jnz
static const BYTE kGateF0AB[] = { 0x0F, 0x85, 0x01, 0x04, 0x00, 0x00 }; // jnz
static const BYTE kNops6[]    = { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };

// cmp edx, 0x14; jz +0x40; push rbx; sub rsp, 0x20; movsxd rax, edx; mov rbx, rcx
static const BYTE kUnlockPro[] = {
    0x83, 0xFA, 0x14, 0x74, 0x40, 0x53, 0x48, 0x83,
    0xEC, 0x20, 0x48, 0x63, 0xC2, 0x48, 0x8B, 0xD9
};

static const BYTE kColRed[]  = { 0xC7, 0x45, 0x80, 0xAA, 0x00, 0x00, 0xFF };
static const BYTE kColGrn[]  = { 0xC7, 0x45, 0x80, 0x00, 0xAA, 0x00, 0xFF };
static const BYTE kColNot[]  = { 0xC7, 0x45, 0x80, 0x00, 0x00, 0xAA, 0xFF };
static const BYTE kIdBoth[]  = { 0xBA, 0x4C, 0xEE, 0x00, 0x00 };
static const BYTE kIdCheat[] = { 0xBA, 0x4A, 0xEE, 0x00, 0x00 };
static const BYTE kIdSet[]   = { 0xBA, 0x4B, 0xEE, 0x00, 0x00 };
static const BYTE kIdNone[]  = { 0xBA, 0x49, 0xEE, 0x00, 0x00 };
static const BYTE kIdElig[]  = { 0xBA, 0x48, 0xEE, 0x00, 0x00 };

static int g_enabled     = 1;
static int g_force_push  = 1;
static int g_clear_flags = 1;
static int g_relabel     = 1;
static int g_log_unlock  = 1;
static int g_probe       = 0;
static int g_log_budget  = 64;

typedef void (*t_Unlock)(void* self, int id);
static t_Unlock o_Unlock;

static bool ExeMatchesTarget()
{
    if (!g_exeBase || g_exeSize < 0x1000) return false;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)g_exeBase;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(g_exeBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->FileHeader.TimeDateStamp != TARGET_PE_TIMESTAMP) {
        Logf(LOG_PREFIX "REJECT: PE TimeDateStamp 0x%08X (want 0x%08X)",
             nt->FileHeader.TimeDateStamp, TARGET_PE_TIMESTAMP);
        return false;
    }
    if (nt->OptionalHeader.SizeOfImage != TARGET_SIZE_OF_IMAGE) {
        Logf(LOG_PREFIX "REJECT: SizeOfImage 0x%X (want 0x%X)",
             nt->OptionalHeader.SizeOfImage, TARGET_SIZE_OF_IMAGE);
        return false;
    }
    return true;
}

static void ProbeSite(DWORD rva, size_t n, const char* label)
{
    if (!g_probe || !g_exeBase) return;
    if (rva + n > g_exeSize) {
        Logf(LOG_PREFIX "probe %s: rva 0x%X past image end", label, rva);
        return;
    }
    BYTE* p = g_exeBase + rva;
    if (!ReadablePtr(p, n)) {
        Logf(LOG_PREFIX "probe %s: rva 0x%X unreadable", label, rva);
        return;
    }
    char buf[128];
    size_t pos = 0;
    for (size_t i = 0; i < n && pos + 4 < sizeof(buf); i++)
        pos += (size_t)_snprintf_s(buf + pos, sizeof(buf) - pos, _TRUNCATE, "%02X ", p[i]);
    Logf(LOG_PREFIX "probe %s: rva 0x%X bytes %s", label, rva, buf);
}

static bool PatchBytes(DWORD rva, const BYTE* expect, const BYTE* write, size_t n, const char* label)
{
    if (!g_exeBase || rva + n > g_exeSize) {
        Logf(LOG_PREFIX "%s: rva 0x%X out of range - refusing", label, rva);
        return false;
    }
    BYTE* p = g_exeBase + rva;
    if (!ReadablePtr(p, n)) {
        Logf(LOG_PREFIX "%s: rva 0x%X unreadable - refusing", label, rva);
        return false;
    }
    if (memcmp(p, expect, n) != 0) {
        Logf(LOG_PREFIX "%s: rva 0x%X is %02X %02X %02X %02X %02X %02X, not the expected branch - refusing",
             label, rva, p[0], p[1], p[2], p[3],
             n > 4 ? p[4] : 0, n > 5 ? p[5] : 0);
        return false;
    }

    DWORD oldProt = 0;
    if (!VirtualProtect(p, (SIZE_T)n, PAGE_EXECUTE_READWRITE, &oldProt)) {
        Logf(LOG_PREFIX "%s: VirtualProtect failed", label);
        return false;
    }
    memcpy(p, write, n);
    FlushInstructionCache(GetCurrentProcess(), p, (SIZE_T)n);
    VirtualProtect(p, (SIZE_T)n, oldProt, &oldProt);
    Logf(LOG_PREFIX "%s: gate removed (rva 0x%X)", label, rva);
    return true;
}

static bool PatchReplace(DWORD rva, const BYTE* expect, const BYTE* write, size_t n, const char* label)
{
    if (!g_exeBase || rva + n > g_exeSize) {
        Logf(LOG_PREFIX "relabel %s: rva 0x%X unexpected - refusing", label, rva);
        return false;
    }
    BYTE* p = g_exeBase + rva;
    if (!ReadablePtr(p, n) || memcmp(p, expect, n) != 0) {
        Logf(LOG_PREFIX "relabel %s: rva 0x%X is unexpected - refusing", label, rva);
        return false;
    }
    DWORD oldProt = 0;
    if (!VirtualProtect(p, (SIZE_T)n, PAGE_EXECUTE_READWRITE, &oldProt)) {
        Logf(LOG_PREFIX "relabel %s: VirtualProtect failed", label);
        return false;
    }
    memcpy(p, write, n);
    FlushInstructionCache(GetCurrentProcess(), p, (SIZE_T)n);
    VirtualProtect(p, (SIZE_T)n, oldProt, &oldProt);
    Logf(LOG_PREFIX "relabel %s: done (rva 0x%X)", label, rva);
    return true;
}

static void ClearEligibilityFlags()
{
    if (!g_exeBase || FLAG_F0A + 1 > g_exeSize) return;
    BYTE* p = g_exeBase + FLAG_F09;
    if (!ReadablePtr(p, 2)) {
        Logf(LOG_PREFIX "clear_flags: 0x%X unreadable", FLAG_F09);
        return;
    }
    DWORD oldProt = 0;
    if (!VirtualProtect(p, 2, PAGE_READWRITE, &oldProt)) {
        Logf(LOG_PREFIX "clear_flags: VirtualProtect failed");
        return;
    }
    p[0] = 0;
    p[1] = 0;
    VirtualProtect(p, 2, oldProt, &oldProt);
    Logf(LOG_PREFIX "cleared 0x%X/0x%X at start", FLAG_F09, FLAG_F0A);
}

static void DetourUnlock(void* self, int id)
{
    void* steam = nullptr;
    int pushByte = -1;

    if (self && ReadablePtr(self, 0x80)) {
        steam = *(void**)((BYTE*)self + 0x50);
        pushByte = *((BYTE*)self + 0x78);
    }

    if (g_log_unlock && g_log_budget > 0) {
        g_log_budget--;
        int f09 = 0, f0A = 0, x62 = 0, x63 = 0;
        if (g_exeBase && ReadablePtr(g_exeBase + FLAG_F09, 2)) {
            f09 = g_exeBase[FLAG_F09];
            f0A = g_exeBase[FLAG_F0A];
        }
        if (g_exeBase && ReadablePtr(g_exeBase + FLAG_X62, 2)) {
            x62 = g_exeBase[FLAG_X62];
            x63 = g_exeBase[FLAG_X63];
        }
        Logf(LOG_PREFIX "Unlock id=%d self=%p steam=%p this+0x78=%d  [f09=%d f0A=%d x62=%d x63=%d]",
             id, self, steam, pushByte, f09, f0A, x62, x63);
    }

    if (g_force_push && self && steam && ReadablePtr((BYTE*)self + 0x78, 1)) {
        BYTE* push = (BYTE*)self + 0x78;
        if (*push == 0)
            *push = 1;
    }

    if (o_Unlock)
        o_Unlock(self, id);
}

static void RemoveGates()
{
    ProbeSite(P_GATE_F09_A, 6, "main gate f09 A");
    ProbeSite(P_GATE_F09_B, 6, "main gate f09 B");
    ProbeSite(P_GATE_F0A_A, 6, "second gate f0A A");
    ProbeSite(P_GATE_F0A_B, 6, "second gate f0A B");

    PatchBytes(P_GATE_F09_A, kGateF09A, kNops6, 6, "main gate f09 A");
    PatchBytes(P_GATE_F09_B, kGateF09B, kNops6, 6, "main gate f09 B");
    PatchBytes(P_GATE_F0A_A, kGateF0AA, kNops6, 6, "second gate f0A A");
    PatchBytes(P_GATE_F0A_B, kGateF0AB, kNops6, 6, "second gate f0A B");
}

static void Relabel()
{
    ProbeSite(P_REL_COL_BOTH,  7, "colour cheats+setting");
    ProbeSite(P_REL_ID_BOTH,   5, "caption cheats+setting");
    ProbeSite(P_REL_COL_CHEAT, 7, "colour cheats");
    ProbeSite(P_REL_ID_CHEAT,  5, "caption cheats");
    ProbeSite(P_REL_COL_SET,   7, "colour setting");
    ProbeSite(P_REL_ID_SET,    5, "caption setting");
    ProbeSite(P_REL_COL_NONE,  7, "colour not-eligible");
    ProbeSite(P_REL_ID_NONE,   5, "caption not-eligible");

    PatchReplace(P_REL_COL_BOTH,  kColRed,  kColGrn, 7, "colour cheats+setting");
    PatchReplace(P_REL_ID_BOTH,   kIdBoth,  kIdElig, 5, "caption cheats+setting");
    PatchReplace(P_REL_COL_CHEAT, kColRed,  kColGrn, 7, "colour cheats");
    PatchReplace(P_REL_ID_CHEAT,  kIdCheat, kIdElig, 5, "caption cheats");
    PatchReplace(P_REL_COL_SET,   kColRed,  kColGrn, 7, "colour setting");
    PatchReplace(P_REL_ID_SET,    kIdSet,   kIdElig, 5, "caption setting");
    PatchReplace(P_REL_COL_NONE,  kColNot,  kColGrn, 7, "colour not-eligible");
    PatchReplace(P_REL_ID_NONE,   kIdNone,  kIdElig, 5, "caption not-eligible");
}

static void HookUnlock()
{
    ProbeSite(P_UNLOCK_RVA, sizeof(kUnlockPro), "unlock");
    void* target = g_exeBase + P_UNLOCK_RVA;
    void* tramp = nullptr;
    if (InstallInlineHook(target, (void*)DetourUnlock, &tramp, kUnlockPro, sizeof(kUnlockPro), "unlock")) {
        o_Unlock = (t_Unlock)tramp;
        Logf(LOG_PREFIX "Unlock hooked (logging every call)");
    } else {
        Logf(LOG_PREFIX "Unlock prologue mismatch - not hooked");
    }
}

extern "C" __declspec(dllexport) unsigned TsmPluginApiVersion(void)
{
    return TSM_API_VERSION;
}

extern "C" __declspec(dllexport) int TsmPluginInit(const TsmHost* host, TsmPluginInfo* info)
{
    TsmBind(host);
    info->name    = PLUGIN_NAME;
    info->version = PLUGIN_VERSION;

    const char* ini = "plugins\\achieve_eligible.ini";
    g_enabled     = H->configInt(ini, PLUGIN_NAME, "enabled", 1);
    g_force_push  = H->configInt(ini, PLUGIN_NAME, "force_push", 1);
    g_clear_flags = H->configInt(ini, PLUGIN_NAME, "clear_flags", 1);
    g_relabel     = H->configInt(ini, PLUGIN_NAME, "relabel", 1);
    g_log_unlock  = H->configInt(ini, PLUGIN_NAME, "log_unlock", 1);
    g_probe       = H->configInt(ini, PLUGIN_NAME, "probe", 0);

    if (!g_enabled) {
        Logf(LOG_PREFIX "disabled");
        return 1;
    }
    if (!ExeMatchesTarget())
        return 1;
    return 0;
}

extern "C" __declspec(dllexport) int TsmPluginStart(void)
{
    if (!g_enabled)
        return 1;

    int f09 = 0, f0A = 0, x62 = 0, x63 = 0;
    if (ReadablePtr(g_exeBase + FLAG_F09, 2)) {
        f09 = g_exeBase[FLAG_F09];
        f0A = g_exeBase[FLAG_F0A];
    }
    if (ReadablePtr(g_exeBase + FLAG_X62, 2)) {
        x62 = g_exeBase[FLAG_X62];
        x63 = g_exeBase[FLAG_X63];
    }
    Logf(LOG_PREFIX "flags at start: f09=%d f0A=%d x62=%d x63=%d", f09, f0A, x62, x63);

    RemoveGates();

    if (g_clear_flags)
        ClearEligibilityFlags();

    if (g_relabel)
        Relabel();

    if (g_force_push || g_log_unlock)
        HookUnlock();

    Logf(LOG_PREFIX "active v%s", PLUGIN_VERSION);
    return 0;
}
