#ifndef MSVC_OSX_TEB_PEB_H
#define MSVC_OSX_TEB_PEB_H

#include <stdint.h>
#include <stddef.h>
#include <pthread.h>

#define MAX_TLS_MODULES 64
#define MAX_TLS_SLOTS   1088
#define MAX_FLS_SLOTS   128

typedef struct _UNICODE_STRING {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t _pad;
    uint16_t *Buffer;
} UNICODE_STRING;

typedef struct _RTL_USER_PROCESS_PARAMETERS {
    uint8_t  Reserved1[0x38];
    UNICODE_STRING CurrentDirectoryPath;
    void    *CurrentDirectoryHandle;
    UNICODE_STRING DllPath;
    UNICODE_STRING ImagePathName;
    UNICODE_STRING CommandLine;
    void    *Environment;
} RTL_USER_PROCESS_PARAMETERS;

typedef struct _WIN_PEB {
    uint8_t  InheritedAddressSpace;
    uint8_t  ReadImageFileExecOptions;
    uint8_t  BeingDebugged;
    uint8_t  BitField;
    uint32_t _pad0;
    void    *Mutant;
    void    *ImageBaseAddress;          /* +0x10 */
    void    *Ldr;                       /* +0x18 */
    RTL_USER_PROCESS_PARAMETERS *ProcessParameters; /* +0x20 */
    void    *SubSystemData;             /* +0x28 */
    void    *ProcessHeap;               /* +0x30 */
    uint8_t  _pad1[0x100];
    uint32_t OSMajorVersion;
    uint32_t OSMinorVersion;
    uint16_t OSBuildNumber;
    uint16_t OSCSDVersion;
    uint32_t OSPlatformId;
} WIN_PEB;

/* Exact Windows ARM64 TEB layout at key offsets */
typedef struct _WIN_TEB {
    void    *ExceptionList;             /* +0x00 */
    void    *StackBase;                 /* +0x08 */
    void    *StackLimit;                /* +0x10 (read by __chkstk via [x18, #0x10]) */
    void    *SubSystemTib;              /* +0x18 */
    void    *FiberData;                 /* +0x20 */
    void    *ArbitraryUserPointer;      /* +0x28 */
    struct _WIN_TEB *Self;              /* +0x30 */
    void    *EnvironmentPointer;        /* +0x38 */
    uint64_t UniqueProcess;             /* +0x40 */
    uint64_t UniqueThread;              /* +0x48 */
    void    *ActiveRpcHandle;           /* +0x50 */
    void   **ThreadLocalStoragePointer; /* +0x58 (read by __declspec(thread) via [x18, #0x58]) */
    WIN_PEB *ProcessEnvironmentBlock;   /* +0x60 */
    uint32_t LastErrorValue;            /* +0x68 */
    uint32_t CountOfOwnedCriticalSections; /* +0x6C */
    uint8_t  _pad_to_1480[0x1480 - 0x70];
    void    *TlsSlots[64];              /* +0x1480 */
    uint8_t  _pad_to_1780[0x1780 - 0x1680];
    void   **TlsExpansionSlots;         /* +0x1780 */
    uint8_t  _pad_to_2000[0x2000 - 0x1788]; /* covers 0x1820 (ucrtbase CrtTls) and rest of Win11 TEB */

    /* Private storage appended after 8KB standard TEB */
    void    *ModuleTlsPtrs[MAX_TLS_MODULES];
    void    *FlsSlots[MAX_FLS_SLOTS];
} WIN_TEB;

_Static_assert(offsetof(WIN_TEB, StackBase) == 0x08, "TEB.StackBase offset");
_Static_assert(offsetof(WIN_TEB, StackLimit) == 0x10, "TEB.StackLimit offset");
_Static_assert(offsetof(WIN_TEB, Self) == 0x30, "TEB.Self offset");
_Static_assert(offsetof(WIN_TEB, ThreadLocalStoragePointer) == 0x58, "TEB.TLS offset");
_Static_assert(offsetof(WIN_TEB, ProcessEnvironmentBlock) == 0x60, "TEB.PEB offset");
_Static_assert(offsetof(WIN_TEB, LastErrorValue) == 0x68, "TEB.LastError offset");
_Static_assert(offsetof(WIN_TEB, TlsSlots) == 0x1480, "TEB.TlsSlots offset");
_Static_assert(offsetof(WIN_TEB, TlsExpansionSlots) == 0x1780, "TEB.TlsExpansionSlots offset");
_Static_assert(offsetof(WIN_TEB, ModuleTlsPtrs) == 0x2000, "TEB.ModuleTlsPtrs offset");
_Static_assert(offsetof(WIN_TEB, FlsSlots) == 0x2200, "TEB.FlsSlots offset");

extern pthread_key_t g_teb_tsd_key;
extern WIN_PEB g_peb;

WIN_TEB *win_teb_init_thread(void);
WIN_TEB *win_teb_current(void);
void     win_teb_alloc_module_tls(WIN_TEB *teb, uint32_t tls_index,
                                  const void *raw_data, size_t raw_size, size_t zero_size);

/* Windows ARM64 CONTEXT structure (exact Microsoft winnt.h layout, 912 bytes) */
typedef struct __attribute__((aligned(16))) _WIN_ARM64_NEON128 {
    uint64_t Low;
    int64_t  High;
} WIN_ARM64_NEON128;

typedef struct __attribute__((aligned(16))) _WIN_ARM64_CONTEXT {
    uint32_t ContextFlags;      /* +0x000 */
    uint32_t Cpsr;              /* +0x004 */
    uint64_t X[29];             /* +0x008 .. +0x0EC (X0..X28) */
    uint64_t Fp;                /* +0x0F0 (X29) */
    uint64_t Lr;                /* +0x0F8 (X30) */
    uint64_t Sp;                /* +0x100 */
    uint64_t Pc;                /* +0x108 */
    WIN_ARM64_NEON128 V[32];    /* +0x110 .. +0x30F */
    uint32_t Fpcr;              /* +0x310 */
    uint32_t Fpsr;              /* +0x314 */
    uint32_t Bcr[8];            /* +0x318 */
    uint64_t Bvr[8];            /* +0x338 */
    uint32_t Wcr[2];            /* +0x378 */
    uint64_t Wvr[2];            /* +0x380 */
} WIN_ARM64_CONTEXT;

_Static_assert(offsetof(WIN_ARM64_CONTEXT, Fp) == 0x0F0, "CONTEXT.Fp");
_Static_assert(offsetof(WIN_ARM64_CONTEXT, Lr) == 0x0F8, "CONTEXT.Lr");
_Static_assert(offsetof(WIN_ARM64_CONTEXT, Sp) == 0x100, "CONTEXT.Sp");
_Static_assert(offsetof(WIN_ARM64_CONTEXT, Pc) == 0x108, "CONTEXT.Pc");
_Static_assert(offsetof(WIN_ARM64_CONTEXT, V)  == 0x110, "CONTEXT.V");
_Static_assert(offsetof(WIN_ARM64_CONTEXT, Fpcr) == 0x310, "CONTEXT.Fpcr");

#endif /* MSVC_OSX_TEB_PEB_H */
