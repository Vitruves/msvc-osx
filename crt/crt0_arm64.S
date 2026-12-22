/*
 * crt0_arm64.S — Minimal Windows ARM64 (0xAA64) CRT Security Cookie & Stack Probe Assembly.
 * Replaces Microsoft's 22.4 MB arm64/msvcrt.lib low-level runtime assembly in ~55 lines!
 */
    .text
    .p2align 4

/* void __security_push_cookie(void)
 * MSVC ARM64 /GS ABI: decrements SP by 16 and stores (SP - __security_cookie) at [SP, #8]. */
    .globl __security_push_cookie
__security_push_cookie:
    sub     sp, sp, #16
    adrp    x17, __security_cookie
    ldr     x17, [x17, :lo12:__security_cookie]
    sub     x17, sp, x17
    str     x17, [sp, #8]
    ret

/* void __security_pop_cookie(void)
 * MSVC ARM64 /GS ABI: validates (SP - [SP, #8]) == __security_cookie, then adds 16 to SP. */
    .globl __security_pop_cookie
__security_pop_cookie:
    adrp    x17, __security_cookie
    ldr     x16, [sp, #8]
    ldr     x17, [x17, :lo12:__security_cookie]
    sub     x16, sp, x16
    cmp     x16, x17
    b.ne    .Lgs_fail
    add     sp, sp, #16
    ret
.Lgs_fail:
    mov     x0, x16
    b       __report_gsfailure

/* void __security_check_cookie(uintptr_t cookie) */
    .globl __security_check_cookie
__security_check_cookie:
    adrp    x17, __security_cookie
    ldr     x17, [x17, :lo12:__security_cookie]
    cmp     x0, x17
    b.ne    __report_gsfailure
    ret

/* void __report_gsfailure(uintptr_t cookie) */
    .globl __report_gsfailure
__report_gsfailure:
    brk     #0xF001
    ret

/* void __chkstk(void)
 * Windows ARM64 ABI: x15 = allocation size in 16-byte units.
 * Probes every 4 KB page from SP down to (SP - x15*16) without clobbering SP or callee-saved regs. */
    .globl __chkstk
__chkstk:
    sub     x16, sp, x15, lsl #4
    mov     x17, sp
1:  sub     x17, x17, #0x1000
    cmp     x17, x16
    b.lo    2f
    ldr     xzr, [x17]
    b       1b
2:  ldr     xzr, [x16]
    ret

/* int __GSHandlerCheck(...) -> ExceptionContinueSearch (1) */
    .globl __GSHandlerCheck
__GSHandlerCheck:
    movz    w0, #1
    ret

/* Control Flow Guard (/guard:cf) indirect-call helpers required by precompiled STL .objs */
    .globl _guard_check_icall_nop
_guard_check_icall_nop:
    ret

    .globl _guard_dispatch_icall_nop
_guard_dispatch_icall_nop:
    br      x15

/* C++ EH array constructor/destructor MSVC ABI symbols */
    .globl "??_M@YAXPEAX_K1P6AX0@Z@Z"
    .globl "??_I@YAXPEAX_K1P6AX0@Z@Z"
"??_M@YAXPEAX_K1P6AX0@Z@Z":
"??_I@YAXPEAX_K1P6AX0@Z@Z":
    b       __crt_ehvec_dtor

    .globl "??_L@YAXPEAX_K1P6AX0@Z2@Z"
    .globl "??_H@YAXPEAX_K1P6APEAX0@Z@Z"
"??_L@YAXPEAX_K1P6AX0@Z2@Z":
"??_H@YAXPEAX_K1P6APEAX0@Z@Z":
    b       __crt_ehvec_ctor

/* ============================================================================
 * Lock-Free ARM64 LL/SC Interlocked Atomics for <atomic> (MSVC ARM64 ABI)
 * Uses full acquire-release ldaxr/stlxr barriers (valid for default, _acq, _rel, _nf).
 * ============================================================================ */

.macro DEF_INTERLOCKED_RMW base, suf, ld_op, st_op, alu_op, reg
    .globl \base\suf
    .globl \base\suf\()_acq
    .globl \base\suf\()_rel
    .globl \base\suf\()_nf
\base\suf:
\base\suf\()_acq:
\base\suf\()_rel:
\base\suf\()_nf:
1:  \ld_op  \reg\()9, [x0]
    \alu_op \reg\()10, \reg\()9, \reg\()1
    \st_op  w11, \reg\()10, [x0]
    cbnz    w11, 1b
    mov     \reg\()0, \reg\()9
    ret
.endm

.macro DEF_INTERLOCKED_XCHG base, suf, ld_op, st_op, reg
    .globl \base\suf
    .globl \base\suf\()_acq
    .globl \base\suf\()_rel
    .globl \base\suf\()_nf
\base\suf:
\base\suf\()_acq:
\base\suf\()_rel:
\base\suf\()_nf:
1:  \ld_op  \reg\()9, [x0]
    \st_op  w11, \reg\()1, [x0]
    cbnz    w11, 1b
    mov     \reg\()0, \reg\()9
    ret
.endm

/* MSVC signature: T _InterlockedCompareExchange(volatile T *dst [x0], T exch [x1], T cmp [x2]) */
.macro DEF_INTERLOCKED_CMPXCHG base, suf, ld_op, st_op, reg, mask_op
    .globl \base\suf
    .globl \base\suf\()_acq
    .globl \base\suf\()_rel
    .globl \base\suf\()_nf
\base\suf:
\base\suf\()_acq:
\base\suf\()_rel:
\base\suf\()_nf:
    \mask_op
1:  \ld_op  \reg\()9, [x0]
    cmp     \reg\()9, \reg\()2
    b.ne    2f
    \st_op  w11, \reg\()1, [x0]
    cbnz    w11, 1b
    b       3f
2:  clrex
3:  mov     \reg\()0, \reg\()9
    ret
.endm

DEF_INTERLOCKED_RMW _InterlockedExchangeAdd, 8,  ldaxrb, stlxrb, add, w
DEF_INTERLOCKED_RMW _InterlockedExchangeAdd, 16, ldaxrh, stlxrh, add, w
DEF_INTERLOCKED_RMW _InterlockedExchangeAdd, ,   ldaxr,  stlxr,  add, w
DEF_INTERLOCKED_RMW _InterlockedExchangeAdd, 64, ldaxr,  stlxr,  add, x

DEF_INTERLOCKED_RMW _InterlockedAnd, 8,  ldaxrb, stlxrb, and, w
DEF_INTERLOCKED_RMW _InterlockedAnd, 16, ldaxrh, stlxrh, and, w
DEF_INTERLOCKED_RMW _InterlockedAnd, ,   ldaxr,  stlxr,  and, w
DEF_INTERLOCKED_RMW _InterlockedAnd, 64, ldaxr,  stlxr,  and, x

DEF_INTERLOCKED_RMW _InterlockedOr, 8,  ldaxrb, stlxrb, orr, w
DEF_INTERLOCKED_RMW _InterlockedOr, 16, ldaxrh, stlxrh, orr, w
DEF_INTERLOCKED_RMW _InterlockedOr, ,   ldaxr,  stlxr,  orr, w
DEF_INTERLOCKED_RMW _InterlockedOr, 64, ldaxr,  stlxr,  orr, x

DEF_INTERLOCKED_RMW _InterlockedXor, 8,  ldaxrb, stlxrb, eor, w
DEF_INTERLOCKED_RMW _InterlockedXor, 16, ldaxrh, stlxrh, eor, w
DEF_INTERLOCKED_RMW _InterlockedXor, ,   ldaxr,  stlxr,  eor, w
DEF_INTERLOCKED_RMW _InterlockedXor, 64, ldaxr,  stlxr,  eor, x

DEF_INTERLOCKED_XCHG _InterlockedExchange, 8,  ldaxrb, stlxrb, w
DEF_INTERLOCKED_XCHG _InterlockedExchange, 16, ldaxrh, stlxrh, w
DEF_INTERLOCKED_XCHG _InterlockedExchange, ,   ldaxr,  stlxr,  w
DEF_INTERLOCKED_XCHG _InterlockedExchange, 64, ldaxr,  stlxr,  x

DEF_INTERLOCKED_CMPXCHG _InterlockedCompareExchange, 8,  ldaxrb, stlxrb, w, "and w2, w2, #0xFF"
DEF_INTERLOCKED_CMPXCHG _InterlockedCompareExchange, 16, ldaxrh, stlxrh, w, "and w2, w2, #0xFFFF"
DEF_INTERLOCKED_CMPXCHG _InterlockedCompareExchange, ,   ldaxr,  stlxr,  w, "nop"
DEF_INTERLOCKED_CMPXCHG _InterlockedCompareExchange, 64, ldaxr,  stlxr,  x, "nop"

DEF_INTERLOCKED_XCHG    _InterlockedExchangePointer, , ldaxr, stlxr, x
DEF_INTERLOCKED_CMPXCHG _InterlockedCompareExchangePointer, , ldaxr, stlxr, x, "nop"

/* These return the new value, not the old one */
.macro DEF_INTERLOCKED_NEW base, suf, ld_op, st_op, alu_op, reg, operand
    .globl \base\suf
    .globl \base\suf\()_acq
    .globl \base\suf\()_rel
    .globl \base\suf\()_nf
\base\suf:
\base\suf\()_acq:
\base\suf\()_rel:
\base\suf\()_nf:
1:  \ld_op  \reg\()9, [x0]
    \alu_op \reg\()9, \reg\()9, \operand
    \st_op  w11, \reg\()9, [x0]
    cbnz    w11, 1b
    mov     \reg\()0, \reg\()9
    ret
.endm

DEF_INTERLOCKED_NEW _InterlockedIncrement, 16, ldaxrh, stlxrh, add, w, #1
DEF_INTERLOCKED_NEW _InterlockedIncrement, ,   ldaxr,  stlxr,  add, w, #1
DEF_INTERLOCKED_NEW _InterlockedIncrement, 64, ldaxr,  stlxr,  add, x, #1
DEF_INTERLOCKED_NEW _InterlockedDecrement, 16, ldaxrh, stlxrh, sub, w, #1
DEF_INTERLOCKED_NEW _InterlockedDecrement, ,   ldaxr,  stlxr,  sub, w, #1
DEF_INTERLOCKED_NEW _InterlockedDecrement, 64, ldaxr,  stlxr,  sub, x, #1
DEF_INTERLOCKED_NEW _InterlockedAdd, ,   ldaxr, stlxr, add, w, w1
DEF_INTERLOCKED_NEW _InterlockedAdd, 64, ldaxr, stlxr, add, x, x1

/* uchar _InterlockedCompareExchange128(int64 *dst [x0], int64 high [x1], int64 low [x2], int64 *comparand [x3])
 * On a mismatch the old value is stored back: an exclusive pair is only read atomically if its store succeeds. */
    .globl _InterlockedCompareExchange128
    .globl _InterlockedCompareExchange128_acq
    .globl _InterlockedCompareExchange128_rel
    .globl _InterlockedCompareExchange128_nf
_InterlockedCompareExchange128:
_InterlockedCompareExchange128_acq:
_InterlockedCompareExchange128_rel:
_InterlockedCompareExchange128_nf:
    ldp     x12, x13, [x3]
1:  ldaxp   x9, x10, [x0]
    cmp     x9, x12
    ccmp    x10, x13, #0, eq
    csel    x14, x2, x9, eq
    csel    x15, x1, x10, eq
    stlxp   w11, x14, x15, [x0]
    cbnz    w11, 1b
    stp     x9, x10, [x3]
    cset    w0, eq
    ret
