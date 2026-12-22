/*
 * crt_tls.c — Minimal Windows PE32+ Thread-Local Storage Directory (_tls_used & _tls_index).
 * Enables C++11/20 `thread_local` and `__declspec(thread)` across main & std::thread workers!
 */
#include <stdint.h>

uint32_t _tls_index = 0;

#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
#pragma section(".CRT$XLA", long, read)
#pragma section(".CRT$XLZ", long, read)
#pragma section(".rdata$T", long, read)

__declspec(allocate(".tls")) char _tls_start = 0;
__declspec(allocate(".tls$ZZZ")) char _tls_end = 0;

typedef void (__stdcall *PIMAGE_TLS_CALLBACK_MINI)(void *, uint32_t, void *);
__declspec(allocate(".CRT$XLA")) PIMAGE_TLS_CALLBACK_MINI __xl_a = 0;
__declspec(allocate(".CRT$XLZ")) PIMAGE_TLS_CALLBACK_MINI __xl_z = 0;

typedef struct {
    const void *StartAddressOfRawData;
    const void *EndAddressOfRawData;
    const void *AddressOfIndex;
    const void *AddressOfCallBacks;
    uint32_t    SizeOfZeroFill;
    uint32_t    Characteristics;
} MINI_TLS_DIR64;

__declspec(allocate(".rdata$T"))
const MINI_TLS_DIR64 _tls_used = {
    &_tls_start,
    &_tls_end,
    &_tls_index,
    &__xl_a,
    0,
    0
};

/* Thread-safe C++11 magic statics (_Init_thread_epoch / _Init_thread_header / _Init_thread_footer) */
#include <intrin.h>
__declspec(dllimport) void __stdcall Sleep(uint32_t ms);

__declspec(thread) int _Init_thread_epoch = -2147483647 - 1; /* INT_MIN */
static volatile long g_init_thread_lock = 0;
static volatile long g_init_global_epoch = -2147483647 - 1;

static void init_lock(void) {
    while (_InterlockedCompareExchange(&g_init_thread_lock, 1, 0) != 0) Sleep(0);
}
static void init_unlock(void) {
    _InterlockedExchange(&g_init_thread_lock, 0);
}

void __cdecl _Init_thread_header(int *pOnce) {
    init_lock();
    for (;;) {
        if (*pOnce == 0) {
            *pOnce = -1;
            init_unlock();
            return;
        }
        if (*pOnce == -1) {
            init_unlock();
            Sleep(0);
            init_lock();
            continue;
        }
        _Init_thread_epoch = (int)g_init_global_epoch;
        init_unlock();
        return;
    }
}

void __cdecl _Init_thread_footer(int *pOnce) {
    init_lock();
    int ep = (int)_InterlockedIncrement(&g_init_global_epoch);
    *pOnce = ep;
    _Init_thread_epoch = ep;
    init_unlock();
}

void __cdecl _Init_thread_abort(int *pOnce) {
    init_lock();
    *pOnce = 0;
    init_unlock();
}
