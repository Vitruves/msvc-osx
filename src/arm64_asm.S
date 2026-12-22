/*
 * arm64_asm.S — Apple Silicon AArch64 assembly primitives for native Windows ARM64 PE execution.
 *
 * Provides:
 *   - _win_asm_call_entry:       invokes Windows PE entry point (x0=fn) with x18=TEB initialized
 *   - _win_asm_call_dllmain:     invokes Windows DllMain(hModule, reason, reserved)
 *   - _win_asm_capture_context:  exact Windows ARM64 RtlCaptureContext implementation
 *   - _win_asm_restore_context:  exact Windows ARM64 RtlRestoreContext / non-local unwind jump
 *   - _win_asm_missing_dispatch: common dispatcher for unresolved IAT stubs (stub_id in x16)
 */

.section __TEXT,__text,regular,pure_instructions
.p2align 4

/*
 * int64_t win_asm_call_entry(void *entry_fn, void *teb)
 * Calls a Windows ARM64 EXE entry point with x18 initialized to TEB.
 */
.globl _win_asm_call_entry
_win_asm_call_entry:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]

    mov     x16, x0
    mov     x18, x1
    mov     x0, #0
    blr     x16

    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

/*
 * int32_t win_asm_call_dllmain(void *dllmain, void *hinst, uint32_t reason, void *reserved, void *teb)
 */
.globl _win_asm_call_dllmain
_win_asm_call_dllmain:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]

    mov     x16, x0
    mov     x0, x1
    mov     w1, w2
    mov     x2, x3
    mov     x18, x4
    blr     x16

    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

/*
 * void win_asm_capture_context(WIN_ARM64_CONTEXT *ctx)
 * Captures caller's full AArch64 register state into a Windows ARM64 CONTEXT struct.
 */
.globl _win_asm_capture_context
_win_asm_capture_context:
    /* ContextFlags = CONTEXT_ARM64_FULL (0x00400007) */
    movz    w9, #0x0007
    movk    w9, #0x0040, lsl #16
    str     w9, [x0, #0x000]

    mrs     x9, nzcv
    str     w9, [x0, #0x004]

    stp     x0,  x1,  [x0, #0x008]
    stp     x2,  x3,  [x0, #0x018]
    stp     x4,  x5,  [x0, #0x028]
    stp     x6,  x7,  [x0, #0x038]
    stp     x8,  x9,  [x0, #0x048]
    stp     x10, x11, [x0, #0x058]
    stp     x12, x13, [x0, #0x068]
    stp     x14, x15, [x0, #0x078]
    stp     x16, x17, [x0, #0x088]
    stp     x18, x19, [x0, #0x098]
    stp     x20, x21, [x0, #0x0A8]
    stp     x22, x23, [x0, #0x0B8]
    stp     x24, x25, [x0, #0x0C8]
    stp     x26, x27, [x0, #0x0D8]
    str     x28,      [x0, #0x0E8]
    stp     x29, x30, [x0, #0x0F0]

    mov     x9, sp
    str     x9,  [x0, #0x100]       /* Sp */
    str     x30, [x0, #0x108]       /* Pc = return address (Lr) */

    add     x9, x0, #0x110
    stp     q0,  q1,  [x9, #0x000]
    stp     q2,  q3,  [x9, #0x020]
    stp     q4,  q5,  [x9, #0x040]
    stp     q6,  q7,  [x9, #0x060]
    stp     q8,  q9,  [x9, #0x080]
    stp     q10, q11, [x9, #0x0A0]
    stp     q12, q13, [x9, #0x0C0]
    stp     q14, q15, [x9, #0x0E0]
    stp     q16, q17, [x9, #0x100]
    stp     q18, q19, [x9, #0x120]
    stp     q20, q21, [x9, #0x140]
    stp     q22, q23, [x9, #0x160]
    stp     q24, q25, [x9, #0x180]
    stp     q26, q27, [x9, #0x1A0]
    stp     q28, q29, [x9, #0x1C0]
    stp     q30, q31, [x9, #0x1E0]

    mrs     x9, fpcr
    str     w9, [x0, #0x310]
    mrs     x9, fpsr
    str     w9, [x0, #0x314]
    ret

/*
 * void win_asm_restore_context(const WIN_ARM64_CONTEXT *ctx) __attribute__((noreturn))
 * Restores full AArch64 context and branches directly to ctx->Pc!
 * Used by RtlUnwindEx / SEH / C++ exception catch target dispatch.
 */
.globl _win_asm_restore_context
_win_asm_restore_context:
    mov     x16, x0

    /* Restore NEON / FP registers */
    ldr     w9, [x16, #0x310]
    msr     fpcr, x9
    ldr     w9, [x16, #0x314]
    msr     fpsr, x9

    add     x9, x16, #0x110
    ldp     q0,  q1,  [x9, #0x000]
    ldp     q2,  q3,  [x9, #0x020]
    ldp     q4,  q5,  [x9, #0x040]
    ldp     q6,  q7,  [x9, #0x060]
    ldp     q8,  q9,  [x9, #0x080]
    ldp     q10, q11, [x9, #0x0A0]
    ldp     q12, q13, [x9, #0x0C0]
    ldp     q14, q15, [x9, #0x0E0]
    ldp     q16, q17, [x9, #0x100]
    ldp     q18, q19, [x9, #0x120]
    ldp     q20, q21, [x9, #0x140]
    ldp     q22, q23, [x9, #0x160]
    ldp     q24, q25, [x9, #0x180]
    ldp     q26, q27, [x9, #0x1A0]
    ldp     q28, q29, [x9, #0x1C0]
    ldp     q30, q31, [x9, #0x1E0]

    /* Restore NZCV */
    ldr     w9, [x16, #0x004]
    msr     nzcv, x9

    /* Restore Sp and target Pc (in x17) */
    ldr     x9,  [x16, #0x100]
    mov     sp, x9
    ldr     x17, [x16, #0x108]

    /* Restore general-purpose registers (except x16, x17) */
    ldp     x0,  x1,  [x16, #0x008]
    ldp     x2,  x3,  [x16, #0x018]
    ldp     x4,  x5,  [x16, #0x028]
    ldp     x6,  x7,  [x16, #0x038]
    ldp     x8,  x9,  [x16, #0x048]
    ldp     x10, x11, [x16, #0x058]
    ldp     x12, x13, [x16, #0x068]
    ldp     x14, x15, [x16, #0x078]
    ldp     x18, x19, [x16, #0x098]
    ldp     x20, x21, [x16, #0x0A8]
    ldp     x22, x23, [x16, #0x0B8]
    ldp     x24, x25, [x16, #0x0C8]
    ldp     x26, x27, [x16, #0x0D8]
    ldr     x28,      [x16, #0x0E8]
    ldp     x29, x30, [x16, #0x0F0]

    br      x17

/*
 * void win_RaiseException(code, flags, nargs, args)
 * Captures the EXACT Windows caller CONTEXT before creating a host frame,
 * then calls win_RaiseException_with_ctx(code, flags, nargs, args, &ctx).
 */
.globl _win_RaiseException
_win_RaiseException:
    /* [sp+0..63]: saved regs; [sp+64..975]: WIN_ARM64_CONTEXT (912 bytes, 16-byte aligned) */
    sub     sp, sp, #976
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x29, x30, [sp, #32]

    /* Capture caller context into [sp + 64] */
    add     x0, sp, #64
    bl      _win_asm_capture_context

    /* Fix up Sp, Fp, Lr, Pc, and X0..X3 in captured context */
    add     x10, sp, #64
    ldp     x29, x30, [sp, #32]
    add     x9, sp, #976
    str     x29, [x10, #0x0F0]      /* Fp */
    str     x30, [x10, #0x0F8]      /* Lr */
    str     x9,  [x10, #0x100]      /* Sp = caller SP */
    str     x30, [x10, #0x108]      /* Pc = caller return address */

    ldp     x0, x1, [sp, #0]
    ldp     x2, x3, [sp, #16]
    stp     x0, x1, [x10, #0x008]
    stp     x2, x3, [x10, #0x018]

    mov     x4, x10
    bl      _win_RaiseException_with_ctx
    ldp     x29, x30, [sp, #32]
    add     sp, sp, #976
    ret

/*
 * void win_RtlUnwindEx(TargetFrame, TargetIp, ExcRec, RetVal, OrigCtx, HistTbl)
 * Captures caller CONTEXT cleanly, then calls win_RtlUnwindEx_with_ctx(..., &ctx).
 */
.globl _win_RtlUnwindEx
_win_RtlUnwindEx:
    sub     sp, sp, #992
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x29, x30, [sp, #48]

    add     x0, sp, #64
    bl      _win_asm_capture_context

    add     x10, sp, #64
    ldp     x29, x30, [sp, #48]
    add     x9, sp, #992
    str     x29, [x10, #0x0F0]
    str     x30, [x10, #0x0F8]
    str     x9,  [x10, #0x100]
    str     x30, [x10, #0x108]

    ldp     x0, x1, [sp, #0]
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    mov     x6, x10
    bl      _win_RtlUnwindEx_with_ctx
    ldp     x29, x30, [sp, #48]
    add     sp, sp, #992
    ret

/*
 * Unresolved import trampoline target:
 * Each generated stub sets x16 = stub_id and branches here.
 * Passes (stub_id, caller_lr, arg0, arg1) to C handler _win_on_missing_import.
 */
.globl _win_asm_missing_dispatch
_win_asm_missing_dispatch:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    mov     x3, x1
    mov     x2, x0
    mov     x1, x30
    mov     x0, x16
    bl      _win_on_missing_import
    ldp     x29, x30, [sp], #32
    ret
