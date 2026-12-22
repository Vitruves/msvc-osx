/*
 * crt_common.c — Minimal Pure-C Windows CRT Core (replaces Microsoft's 31 MB msvcrt.lib!).
 *
 * Provides C/C++ static initializer brackets (.CRT$XIA..XIZ, .CRT$XCA..XCZ), atexit LIFO stack,
 * /GS security cookie storage & EH forwarding handlers, _fltused, and automatic /DEFAULTLIB links.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

#pragma comment(linker, "/DEFAULTLIB:vcruntime.lib")
#pragma comment(linker, "/DEFAULTLIB:ucrt.lib")
#pragma comment(linker, "/DEFAULTLIB:kernel32.lib")

/* setjmp() is a compiler intrinsic that calls these; vcruntime140.dll exports them under another name */
#pragma comment(linker, "/ALTERNATENAME:_setjmpex=__intrinsic_setjmpex")
#ifdef _M_X64
#pragma comment(linker, "/ALTERNATENAME:_setjmp=__intrinsic_setjmp")
#endif

/* Floating-point marker required by MSVC codegen */
int _fltused = 0x9875;

/* /GS Stack Buffer Security Cookie (top 16 bits zero per Windows x64 ABI) */
uintptr_t __security_cookie = (uintptr_t)0x00002B992DDFA232ULL;
uintptr_t __security_cookie_complement = ~(uintptr_t)0x00002B992DDFA232ULL;

/* C/C++ Static Initializer Section Brackets */
typedef void (__cdecl *_PVFV)(void);
typedef int  (__cdecl *_PIFV)(void);

#pragma section(".CRT$XIA", long, read)
#pragma section(".CRT$XIZ", long, read)
#pragma section(".CRT$XCA", long, read)
#pragma section(".CRT$XCZ", long, read)
#pragma section(".CRT$XPA", long, read)
#pragma section(".CRT$XPZ", long, read)
#pragma section(".CRT$XTA", long, read)
#pragma section(".CRT$XTZ", long, read)

__declspec(allocate(".CRT$XIA")) _PIFV __xi_a[] = { 0 };
__declspec(allocate(".CRT$XIZ")) _PIFV __xi_z[] = { 0 };
__declspec(allocate(".CRT$XCA")) _PVFV __xc_a[] = { 0 };
__declspec(allocate(".CRT$XCZ")) _PVFV __xc_z[] = { 0 };
__declspec(allocate(".CRT$XPA")) _PVFV __xp_a[] = { 0 };
__declspec(allocate(".CRT$XPZ")) _PVFV __xp_z[] = { 0 };
__declspec(allocate(".CRT$XTA")) _PVFV __xt_a[] = { 0 };
__declspec(allocate(".CRT$XTZ")) _PVFV __xt_z[] = { 0 };

/* UCRT dynamic imports (from ucrtbase.dll via ucrt.lib) */
__declspec(dllimport) void __cdecl _initterm(_PVFV *first, _PVFV *last);
__declspec(dllimport) int  __cdecl _initterm_e(_PIFV *first, _PIFV *last);
__declspec(dllimport) int  __cdecl _configure_narrow_argv(int mode);
__declspec(dllimport) int  __cdecl _configure_wide_argv(int mode);
__declspec(dllimport) int  __cdecl _initialize_narrow_environment(void);
__declspec(dllimport) int  __cdecl _initialize_wide_environment(void);
__declspec(dllimport) uint64_t __stdcall GetTickCount64(void);
__declspec(dllimport) uint32_t __stdcall GetCurrentProcessId(void);
__declspec(dllimport) int __cdecl fflush(void *stream);

/* Minimal LIFO atexit/_onexit table (runs global C++ destructors in reverse order!) */
#define MAX_ATEXIT_FNS 2048
static _PVFV g_atexit_fns[MAX_ATEXIT_FNS];
static int   g_atexit_cnt = 0;

int __cdecl atexit(_PVFV fn) {
    if (!fn || g_atexit_cnt >= MAX_ATEXIT_FNS) return -1;
    g_atexit_fns[g_atexit_cnt++] = fn;
    return 0;
}

typedef int (__cdecl *_onexit_t)(void);
_onexit_t __cdecl _onexit(_onexit_t fn) {
    return (atexit((_PVFV)fn) == 0) ? fn : (_onexit_t)0;
}

void __cdecl __crt_mini_init(int wide) {
    /* Mix runtime entropy into __security_cookie (keep upper 16 bits zero!) */
    uint64_t seed = GetTickCount64() ^ ((uint64_t)GetCurrentProcessId() << 16) ^ 0x00002B992DDFA232ULL;
    seed &= 0x0000FFFFFFFFFFFFULL;
    if (seed == 0 || seed == 0x00002B992DDFA232ULL) seed = 0x00002B992DDFA233ULL;
    __security_cookie = (uintptr_t)seed;
    __security_cookie_complement = ~(uintptr_t)seed;

    if (wide) {
        _configure_wide_argv(1);
        _initialize_wide_environment();
    } else {
        _configure_narrow_argv(1);
        _initialize_narrow_environment();
    }
    _initterm_e(__xi_a, __xi_z);
    _initterm(__xc_a, __xc_z);
}

void __cdecl __crt_mini_fini(int code) {
    while (g_atexit_cnt > 0) {
        _PVFV fn = g_atexit_fns[--g_atexit_cnt];
        if (fn) fn();
    }
    _initterm(__xp_a, __xp_z);
    _initterm(__xt_a, __xt_z);
    fflush(0);
    exit(code);
}

/* Exception handling /GS forwarding shims */
typedef struct {
    uint32_t ExceptionCode;
    uint32_t ExceptionFlags;
} MINI_EXC_REC;

typedef struct {
    uint64_t _pad[7];
    void    *HandlerData;
} MINI_DISP_CTX;

__declspec(dllimport) int __cdecl __CxxFrameHandler3(void *er, void *ef, void *ctx, void *dc);
#ifdef _M_X64
__declspec(dllimport) int __cdecl __CxxFrameHandler4(void *er, void *ef, void *ctx, void *dc);
#endif
__declspec(dllimport) int __cdecl __C_specific_handler(void *er, void *ef, void *ctx, void *dc);

int __cdecl __GSHandlerCheck_EH(void *er, void *ef, void *ctx, void *dc) {
    MINI_EXC_REC *rec = (MINI_EXC_REC *)er;
    MINI_DISP_CTX *disp = (MINI_DISP_CTX *)dc;
    uint32_t gs_flags = ((uint32_t *)disp->HandlerData)[1];
    uint32_t mask = (rec->ExceptionFlags & 0x66u) ? 2u : 1u;
    if (gs_flags & mask) return __CxxFrameHandler3(er, ef, ctx, dc);
    return 1; /* ExceptionContinueSearch */
}

int __cdecl __GSHandlerCheck_EH4(void *er, void *ef, void *ctx, void *dc) {
    MINI_EXC_REC *rec = (MINI_EXC_REC *)er;
    MINI_DISP_CTX *disp = (MINI_DISP_CTX *)dc;
    uint32_t gs_flags = ((uint32_t *)disp->HandlerData)[1];
    uint32_t mask = (rec->ExceptionFlags & 0x66u) ? 2u : 1u;
#ifdef _M_X64
    if (gs_flags & mask) return __CxxFrameHandler4(er, ef, ctx, dc);
#else
    if (gs_flags & mask) return __CxxFrameHandler3(er, ef, ctx, dc);
#endif
    return 1; /* ExceptionContinueSearch */
}

int __cdecl __GSHandlerCheck_SEH(void *er, void *ef, void *ctx, void *dc) {
    return __C_specific_handler(er, ef, ctx, dc);
}

int __cdecl _purecall(void) {
    abort();
}

void __cdecl __report_rangecheckfailure(void) {
    abort();
}

void __cdecl _RTC_InitBase(void) {}
void __cdecl _RTC_Shutdown(void) {}

/* Optional STL CPU ISA / AVX2 weak symbols + Control Flow Guard (/guard:cf) function pointers */
int _Avx2WmemEnabledWeakValue = 0;
int __isa_enabled = 0;
int __isa_available = 0;
int __favor = 0;

extern void _guard_check_icall_nop(void);
extern void _guard_dispatch_icall_nop(void);
void *__guard_check_icall_fptr = (void *)&_guard_check_icall_nop;
void *__guard_dispatch_icall_fptr = (void *)&_guard_dispatch_icall_nop;
