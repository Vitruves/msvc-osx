/*
 * arm64_syscalls.S — Pure Apple Silicon AArch64 Assembly Win32 Fast-Paths & Direct XNU Syscalls.
 *
 * Eliminates C/libc/pthread overhead on the hottest Win32 APIs called by cl.exe, c1xx.dll,
 * c2.dll, link.exe, and ucrtbase.dll:
 *   - Direct Darwin XNU syscalls via `svc #0x80` (SYS_exit, SYS_getpid, SYS_read, SYS_write,
 *     SYS_close, SYS_lseek, SYS_munmap, SYS_mprotect)
 *   - Direct ARM64 hardware counters (`mrs cntvct_el0`, `mrs cntfrq_el0`) for QPC/QPF
 *   - Direct Darwin TSD (`mrs tpidrro_el0`) TEB access for GetLastError/SetLastError/TLS/FLS
 *   - Lock-free ARM64 LL/SC (`ldaxr`/`stlxr`) atomics for Windows SLIST
 *   - Zero-overhead 2-instruction constants & pointer encoding
 */

.section __TEXT,__text,regular,pure_instructions
.p2align 4

/* Helper macro: load current thread's WIN_TEB* into \reg via Darwin tpidrro_el0 & _g_teb_tsd_key */
.macro LOAD_TEB reg, tmp
    adrp    \tmp, _g_teb_tsd_key@PAGE
    ldr     \tmp, [\tmp, _g_teb_tsd_key@PAGEOFF]
    mrs     \reg, tpidrro_el0
    bic     \reg, \reg, #7
    ldr     \reg, [\reg, \tmp, lsl #3]
.endm

/* ============================================================================
 * Direct Darwin XNU ARM64 Syscalls (`svc #0x80`, BSD syscall class)
 * On Darwin ARM64: x16 = syscall number, C flag = 1 on error (x0 = errno).
 * ============================================================================ */

/* uint32_t win_asm_GetCurrentProcessId(void) -> SYS_getpid (20) */
.globl _win_asm_GetCurrentProcessId
_win_asm_GetCurrentProcessId:
    movz    x16, #20
    svc     #0x80
    ret

/* void win_asm_sys_exit(int code) -> SYS_exit (1) */
.globl _win_asm_sys_exit
_win_asm_sys_exit:
    movz    x16, #1
    svc     #0x80
    brk     #0

/* ssize_t win_asm_sys_read(int fd, void *buf, size_t n) -> SYS_read (3); returns -errno on error */
.globl _win_asm_sys_read
_win_asm_sys_read:
    movz    x16, #3
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* ssize_t win_asm_sys_write(int fd, const void *buf, size_t n) -> SYS_write (4); returns -errno on error */
.globl _win_asm_sys_write
_win_asm_sys_write:
    movz    x16, #4
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_close(int fd) -> SYS_close (6) */
.globl _win_asm_sys_close
_win_asm_sys_close:
    movz    x16, #6
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* off_t win_asm_sys_lseek(int fd, off_t off, int whence) -> SYS_lseek (199) */
.globl _win_asm_sys_lseek
_win_asm_sys_lseek:
    movz    x16, #199
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_mprotect(void *addr, size_t len, int prot) -> SYS_mprotect (74) */
.globl _win_asm_sys_mprotect
_win_asm_sys_mprotect:
    movz    x16, #74
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_munmap(void *addr, size_t len) -> SYS_munmap (73) */
.globl _win_asm_sys_munmap
_win_asm_sys_munmap:
    movz    x16, #73
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_open(const char *path, int flags, int mode) -> SYS_open (5) */
.globl _win_asm_sys_open
_win_asm_sys_open:
    movz    x16, #5
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_unlink(const char *path) -> SYS_unlink (10) */
.globl _win_asm_sys_unlink
_win_asm_sys_unlink:
    movz    x16, #10
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_chdir(const char *path) -> SYS_chdir (12) */
.globl _win_asm_sys_chdir
_win_asm_sys_chdir:
    movz    x16, #12
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_rename(const char *oldp, const char *newp) -> SYS_rename (128) */
.globl _win_asm_sys_rename
_win_asm_sys_rename:
    movz    x16, #128
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_mkdir(const char *path, int mode) -> SYS_mkdir (136) */
.globl _win_asm_sys_mkdir
_win_asm_sys_mkdir:
    movz    x16, #136
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_rmdir(const char *path) -> SYS_rmdir (137) */
.globl _win_asm_sys_rmdir
_win_asm_sys_rmdir:
    movz    x16, #137
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_ftruncate(int fd, off_t len) -> SYS_ftruncate (201) */
.globl _win_asm_sys_ftruncate
_win_asm_sys_ftruncate:
    movz    x16, #201
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* size_t win_asm_wlen(const uint16_t *s) — fast AArch64 UTF-16LE strlen */
.globl _win_asm_wlen
_win_asm_wlen:
    cbz     x0, 2f
    mov     x9, x0
1:  ldrh    w10, [x9], #2
    cbnz    w10, 1b
    sub     x0, x9, x0
    sub     x0, x0, #2
    lsr     x0, x0, #1
    ret
2:  movz    x0, #0
    ret

/* ============================================================================
 * Direct ARM64 Hardware Counters (Zero Syscall — 1 CPU Cycle!)
 * ============================================================================ */

/* BOOL win_asm_QueryPerformanceCounter(int64_t *out) */
.globl _win_asm_QueryPerformanceCounter
_win_asm_QueryPerformanceCounter:
    cbz     x0, 1f
    mrs     x9, cntvct_el0
    str     x9, [x0]
1:  movz    w0, #1
    ret

/* BOOL win_asm_QueryPerformanceFrequency(int64_t *out) */
.globl _win_asm_QueryPerformanceFrequency
_win_asm_QueryPerformanceFrequency:
    cbz     x0, 1f
    mrs     x9, cntfrq_el0
    str     x9, [x0]
1:  movz    w0, #1
    ret

/* ============================================================================
 * Direct TEB Access via tpidrro_el0 (GetLastError, SetLastError, TLS, FLS)
 * ============================================================================ */

/* uint32_t win_asm_GetLastError(void) */
.globl _win_asm_GetLastError
_win_asm_GetLastError:
    LOAD_TEB x9, x10
    cbz     x9, 1f
    ldr     w0, [x9, #0x68]
    ret
1:  movz    w0, #0
    ret

/* void win_asm_SetLastError(uint32_t err) */
.globl _win_asm_SetLastError
_win_asm_SetLastError:
    LOAD_TEB x9, x10
    cbz     x9, 1f
    str     w0, [x9, #0x68]
1:  ret

/* void *win_asm_TlsGetValue(uint32_t idx) */
.globl _win_asm_TlsGetValue
_win_asm_TlsGetValue:
    LOAD_TEB x9, x10
    cbz     x9, 3f
    str     wzr, [x9, #0x68]        /* Clear LastError per Win32 spec */
    cmp     w0, #64
    b.hs    1f
    add     x9, x9, #0x1000
    add     x9, x9, #0x480          /* TEB.TlsSlots (+0x1480) */
    ldr     x0, [x9, w0, uxtw #3]
    ret
1:  cmp     w0, #1088               /* MAX_TLS_SLOTS */
    b.hs    3f
    add     x11, x9, #0x1000
    add     x11, x11, #0x780        /* TEB.TlsExpansionSlots (+0x1780) */
    ldr     x9, [x11]
    cbz     x9, 3f
    sub     w0, w0, #64
    ldr     x0, [x9, w0, uxtw #3]
    ret
3:  movz    x0, #0
    ret

/* BOOL win_asm_TlsSetValue(uint32_t idx, void *val) */
.globl _win_asm_TlsSetValue
_win_asm_TlsSetValue:
    LOAD_TEB x9, x10
    cbz     x9, 3f
    cmp     w0, #64
    b.hs    1f
    add     x9, x9, #0x1000
    add     x9, x9, #0x480
    str     x1, [x9, w0, uxtw #3]
    movz    w0, #1
    ret
1:  cmp     w0, #1088
    b.hs    3f
    add     x11, x9, #0x1000
    add     x11, x11, #0x780
    ldr     x9, [x11]
    cbz     x9, 3f
    sub     w0, w0, #64
    str     x1, [x9, w0, uxtw #3]
    movz    w0, #1
    ret
3:  movz    w0, #0
    ret

/* void *win_asm_FlsGetValue(uint32_t idx) */
.globl _win_asm_FlsGetValue
_win_asm_FlsGetValue:
    cmp     w0, #128                /* MAX_FLS_SLOTS */
    b.hs    1f
    LOAD_TEB x9, x10
    cbz     x9, 1f
    str     wzr, [x9, #0x68]
    add     x9, x9, #0x2000
    add     x9, x9, #0x200          /* offsetof(WIN_TEB, FlsSlots) == 0x2200 */
    ldr     x0, [x9, w0, uxtw #3]
    ret
1:  movz    x0, #0
    ret

/* BOOL win_asm_FlsSetValue(uint32_t idx, void *val) */
.globl _win_asm_FlsSetValue
_win_asm_FlsSetValue:
    cmp     w0, #128
    b.hs    1f
    LOAD_TEB x9, x10
    cbz     x9, 1f
    add     x9, x9, #0x2000
    add     x9, x9, #0x200
    str     x1, [x9, w0, uxtw #3]
    movz    w0, #1
    ret
1:  movz    w0, #0
    ret

/* ============================================================================
 * Lock-Free ARM64 SLIST Atomics (ldaxr/stlxr — Zero Mutex!)
 * Layout: [x0+0] = Head pointer, [x0+8] = Depth counter
 * ============================================================================ */

.globl _win_asm_InitializeSListHead
_win_asm_InitializeSListHead:
    stp     xzr, xzr, [x0]
    ret

.globl _win_asm_QueryDepthSList
_win_asm_QueryDepthSList:
    ldrh    w0, [x0, #8]
    ret

/* SLIST_ENTRY *win_asm_InterlockedPushEntrySList(SLIST_HEADER *hdr, SLIST_ENTRY *entry) */
.globl _win_asm_InterlockedPushEntrySList
_win_asm_InterlockedPushEntrySList:
1:  ldaxr   x9, [x0]                /* x9 = old Head */
    str     x9, [x1]                /* entry->Next = old Head */
    stlxr   w10, x1, [x0]           /* hdr->Head = entry */
    cbnz    w10, 1b
    /* Increment depth atomically */
    add     x13, x0, #8
2:  ldaxr   x11, [x13]
    add     x12, x11, #1
    stlxr   w10, x12, [x13]
    cbnz    w10, 2b
    mov     x0, x9
    ret

/* SLIST_ENTRY *win_asm_InterlockedFlushSList(SLIST_HEADER *hdr) */
.globl _win_asm_InterlockedFlushSList
_win_asm_InterlockedFlushSList:
1:  ldaxr   x9, [x0]
    stlxr   w10, xzr, [x0]
    cbnz    w10, 1b
    add     x13, x0, #8
    stlr    xzr, [x13]
    mov     x0, x9
    ret

/* ============================================================================
 * Ultra-Minimal Constant & Bitwise Win32 Shims (Pure ARM64 Assembly)
 * ============================================================================ */

.globl _win_asm_GetCurrentProcess
_win_asm_GetCurrentProcess:
    movn    x0, #0                  /* (HANDLE)-1 */
    ret

.globl _win_asm_GetCurrentThread
_win_asm_GetCurrentThread:
    movn    x0, #1                  /* (HANDLE)-2 */
    ret

.globl _win_asm_IsDebuggerPresent
_win_asm_IsDebuggerPresent:
    movz    w0, #0
    ret

.globl _win_asm_IsThreadAFiber
_win_asm_IsThreadAFiber:
    movz    w0, #0
    ret

.globl _win_asm_AreFileApisANSI
_win_asm_AreFileApisANSI:
    movz    w0, #1
    ret

.globl _win_asm_GetUTF8CP
_win_asm_GetUTF8CP:
    movz    w0, #65001              /* CP_UTF8 */
    ret

.globl _win_asm_EncodeDecodePointer
_win_asm_EncodeDecodePointer:
    movz    x9, #0x5A5A
    movk    x9, #0x5A5A, lsl #16
    movk    x9, #0x5A5A, lsl #32
    movk    x9, #0x5A5A, lsl #48
    eor     x0, x0, x9
    ret

.globl _win_asm_DebugBreak
_win_asm_DebugBreak:
    brk     #0xF000
    ret

/* Generic pure-ASM return helpers used by C/ASM DLL replacements (tbbmalloc, msvcdis140, mspdbcore) */
.globl _win_asm_ret0
_win_asm_ret0:
    movz    x0, #0
    ret

.globl _win_asm_ret1
_win_asm_ret1:
    movz    x0, #1
    ret

.globl _win_asm_nop
_win_asm_nop:
    ret

/* DIS::PvClient() const -> *(this + 8) */
.globl _win_asm_dis_pvclient_get
_win_asm_dis_pvclient_get:
    cbz     x0, 1f
    ldr     x0, [x0, #8]
    ret
1:  movz    x0, #0
    ret

/* DIS::PvClientSet(void *pv) -> swap *(this + 8) */
.globl _win_asm_dis_pvclient_set
_win_asm_dis_pvclient_set:
    cbz     x0, 1f
    ldr     x9, [x0, #8]
    str     x1, [x0, #8]
    mov     x0, x9
    ret
1:  movz    x0, #0
    ret

/* ============================================================================
 * Additional Direct Darwin XNU Syscalls (`svc #0x80`)
 * ============================================================================ */

/* int win_asm_sys_fsync(int fd) -> SYS_fsync (95) */
.globl _win_asm_sys_fsync
_win_asm_sys_fsync:
    movz    x16, #95
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_dup(int fd) -> SYS_dup (41) */
.globl _win_asm_sys_dup
_win_asm_sys_dup:
    movz    x16, #41
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_link(const char *oldp, const char *newp) -> SYS_link (9) */
.globl _win_asm_sys_link
_win_asm_sys_link:
    movz    x16, #9
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* int win_asm_sys_symlink(const char *target, const char *linkpath) -> SYS_symlink (57) */
.globl _win_asm_sys_symlink
_win_asm_sys_symlink:
    movz    x16, #57
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:  ret

/* ============================================================================
 * Zero-Syscall ARM64 Hardware Tick Counter & TEB Thread ID
 * ============================================================================ */

/* uint64_t win_asm_GetTickCount64(void) -> overflow-free (cntvct / cntfrq)*1000 + ((cntvct % cntfrq)*1000)/cntfrq */
.globl _win_asm_GetTickCount64
_win_asm_GetTickCount64:
    mrs     x9, cntvct_el0
    mrs     x10, cntfrq_el0
    cbz     x10, 1f
    udiv    x11, x9, x10            /* x11 = seconds */
    msub    x12, x11, x10, x9       /* x12 = remainder ticks */
    movz    x13, #1000
    mul     x11, x11, x13           /* seconds * 1000 */
    mul     x12, x12, x13           /* rem * 1000 */
    udiv    x12, x12, x10           /* (rem * 1000) / freq */
    add     x0, x11, x12
    ret
1:  movz    x0, #0
    ret

/* uint32_t win_asm_GetTickCount(void) */
.globl _win_asm_GetTickCount
_win_asm_GetTickCount:
    stp     x29, x30, [sp, #-16]!
    bl      _win_asm_GetTickCount64
    and     x0, x0, #0xFFFFFFFF
    ldp     x29, x30, [sp], #16
    ret

/* uint32_t win_asm_GetCurrentThreadId(void) -> TEB.UniqueThread (+0x48) via tpidrro_el0 */
.globl _win_asm_GetCurrentThreadId
_win_asm_GetCurrentThreadId:
    LOAD_TEB x9, x10
    cbz     x9, 1f
    ldr     w0, [x9, #0x48]
    ret
1:  movz    w0, #1
    ret

/* ============================================================================
 * Apple Silicon NEON SIMD UTF-8 <-> UTF-16LE Fast-Path Converters (16 chars/iter)
 * ============================================================================ */

/* size_t win_asm_utf8_to_utf16_ascii(const uint8_t *src, uint16_t *dst, size_t n)
 * Converts leading 16-byte ASCII blocks (all bytes < 0x80) at 16 chars per loop via NEON.
 * Returns number of bytes converted (multiple of 16). Caller handles tail/UTF-8. */
.globl _win_asm_utf8_to_utf16_ascii
_win_asm_utf8_to_utf16_ascii:
    mov     x9, x0                  /* save initial src */
    lsr     x10, x2, #4             /* x10 = n / 16 */
    cbz     x10, 2f
1:  ldr     q0, [x0]                /* load 16 bytes */
    cmlt    v1.16b, v0.16b, #0      /* 0xFF for any byte >= 0x80 */
    umaxv   b1, v1.16b
    umov    w11, v1.b[0]
    cbnz    w11, 2f                 /* non-ASCII encountered -> stop */
    uxtl    v2.8h, v0.8b            /* widen low 8 bytes -> 8 uint16_t */
    uxtl2   v3.8h, v0.16b           /* widen high 8 bytes -> 8 uint16_t */
    stp     q2, q3, [x1], #32       /* store 16 UTF-16LE code units */
    add     x0, x0, #16
    subs    x10, x10, #1
    b.ne    1b
2:  sub     x0, x0, x9
    ret

/* size_t win_asm_utf16_to_utf8_ascii(const uint16_t *src, uint8_t *dst, size_t n)
 * Converts leading 16-wchar ASCII blocks (all u16 < 0x80) at 16 chars per loop via NEON.
 * Returns number of uint16_t elements converted (multiple of 16). */
.globl _win_asm_utf16_to_utf8_ascii
_win_asm_utf16_to_utf8_ascii:
    mov     x9, x0                  /* save initial src */
    lsr     x10, x2, #4             /* x10 = n / 16 */
    cbz     x10, 2f
    movi    v4.8h, #0xFF, lsl #8    /* high mask 0xFF00 */
    movz    w11, #0xFF80
    dup     v4.8h, w11              /* mask for >= 0x80 */
1:  ldp     q0, q1, [x0]            /* load 16 uint16_t (32 bytes) */
    orr     v2.16b, v0.16b, v1.16b  /* bitwise OR of all 16 lanes folded into 8 */
    and     v2.16b, v2.16b, v4.16b  /* test if any code unit has bits >= 0x80 */
    umaxv   h2, v2.8h
    umov    w11, v2.h[0]
    cbnz    w11, 2f                 /* non-ASCII encountered -> stop */
    xtn     v3.8b, v0.8h            /* narrow low 8 uint16_t -> 8 bytes */
    xtn2    v3.16b, v1.8h           /* narrow high 8 uint16_t -> 8 bytes */
    str     q3, [x1], #16           /* store 16 ASCII bytes */
    add     x0, x0, #32
    subs    x10, x10, #1
    b.ne    1b
2:  sub     x0, x0, x9
    lsr     x0, x0, #1              /* bytes -> uint16_t count */
    ret

/* ============================================================================
 * Hardware ARMv8.1 CRC32C String Hash & Pure-ASM PE32+ Base Relocation Engine
 * ============================================================================ */

/* uint64_t win_asm_hash_str(const char *s, size_t len) — Apple Silicon hardware CRC32C */
.globl _win_asm_hash_str
_win_asm_hash_str:
    mov     w9, #0xFFFFFFFF
    mov     w10, #0x9E37
    movk    w10, #0x79B9, lsl #16
1:  cmp     x1, #8
    b.lo    2f
    ldr     x11, [x0], #8
    crc32cx w9, w9, x11
    crc32cx w10, w10, x11
    sub     x1, x1, #8
    b       1b
2:  cbz     x1, 3f
    ldrb    w11, [x0], #1
    crc32cb w9, w9, w11
    crc32cb w10, w10, w11
    subs    x1, x1, #1
    b.ne    2b
3:  orr     x0, x9, x10, lsl #32
    ret

/* uint32_t win_asm_apply_reloc_block(uint8_t *page_base, const uint16_t *ents, uint32_t nent, int64_t delta)
 * Applies a PE32+ IMAGE_BASE_RELOCATION block in pure AArch64 assembly.
 * Returns 0 on success, or the unhandled reloc type if an unknown type is encountered. */
.globl _win_asm_apply_reloc_block
_win_asm_apply_reloc_block:
    cbz     w2, 4f
1:  ldrh    w9, [x1], #2
    lsr     w10, w9, #12            /* type = ent >> 12 */
    and     x11, x9, #0xFFF         /* off  = ent & 0xFFF */
    cbz     w10, 3f                 /* IMAGE_REL_BASED_ABSOLUTE (0) */
    cmp     w10, #10                /* IMAGE_REL_BASED_DIR64 (10) */
    b.ne    2f
    ldr     x12, [x0, x11]
    add     x12, x12, x3
    str     x12, [x0, x11]
    b       3f
2:  cmp     w10, #3                 /* IMAGE_REL_BASED_HIGHLOW (3) */
    b.ne    5f
    ldr     w12, [x0, x11]
    add     w12, w12, w3
    str     w12, [x0, x11]
3:  subs    w2, w2, #1
    b.ne    1b
4:  movz    w0, #0
    ret
5:  mov     w0, w10
    ret
