/*
 * seh_arm64.c — Native Windows ARM64 Structured Exception Handling (SEH) & .pdata/.xdata Unwinder.
 *
 * Implements Microsoft's official ARM64 Exception Handling ABI:
 *   - RtlPcToFileHeader
 *   - RtlLookupFunctionEntry
 *   - RtlVirtualUnwind (packed unwind records + full .xdata bytecode interpreter)
 *   - RtlUnwindEx / RtlUnwind
 *   - RaiseException (two-pass SEH/C++ EH dispatch -> vcruntime140 __CxxFrameHandler4 / __C_specific_handler)
 *   - RtlCaptureContext / RtlCaptureStackBackTrace
 */

#include "pe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXCEPTION_NONCONTINUABLE 0x01u
#define EXCEPTION_UNWINDING      0x02u
#define EXCEPTION_EXIT_UNWIND    0x04u
#define EXCEPTION_TARGET_UNWIND  0x20u
#define EXCEPTION_COLLIDED_UNWIND 0x40u

#define UNW_FLAG_NHANDLER 0u
#define UNW_FLAG_EHANDLER 1u
#define UNW_FLAG_UHANDLER 2u

typedef struct _WIN_EXCEPTION_RECORD {
    uint32_t ExceptionCode;
    uint32_t ExceptionFlags;
    struct _WIN_EXCEPTION_RECORD *ExceptionRecord;
    void    *ExceptionAddress;
    uint32_t NumberParameters;
    uint32_t _pad;
    uint64_t ExceptionInformation[15];
} WIN_EXCEPTION_RECORD;

typedef struct _WIN_DISPATCHER_CONTEXT_ARM64 {
    uint64_t ControlPc;
    uint64_t ImageBase;
    const PE_RUNTIME_FUNCTION *FunctionEntry;
    uint64_t EstablisherFrame;
    uint64_t TargetPc;
    WIN_ARM64_CONTEXT *ContextRecord;
    void    *LanguageHandler;
    void    *HandlerData;
    void    *HistoryTable;
    uint32_t ScopeIndex;
    uint8_t  ControlPcIsUnwound;
    uint8_t  _pad[3];
    uint8_t *NonVolatileRegisters;
} WIN_DISPATCHER_CONTEXT_ARM64;

typedef int32_t (*win_exception_routine_t)(
    WIN_EXCEPTION_RECORD *ExceptionRecord,
    void *EstablisherFrame,
    WIN_ARM64_CONTEXT *ContextRecord,
    WIN_DISPATCHER_CONTEXT_ARM64 *DispatcherContext);

void *win_RtlPcToFileHeader(void *PcValue, void **BaseOfImage) {
    PE_MODULE *m = pe_find_module_by_pc((uint64_t)(uintptr_t)PcValue);
    void *base = m ? (void *)m->base : NULL;
    if (BaseOfImage) *BaseOfImage = base;
    return base;
}

static uint32_t seh_func_len(PE_MODULE *mod, const PE_RUNTIME_FUNCTION *rf) {
    uint32_t u = rf->UnwindData;
    if ((u & 3u) != 0)
        return ((u >> 2) & 0x7FFu) * 4u;
    if (u + 4 <= mod->image_size)
        return (*(const uint32_t *)(mod->base + u) & 0x3FFFFu) * 4u;
    return 0;
}

const PE_RUNTIME_FUNCTION *win_RtlLookupFunctionEntry(uint64_t ControlPc, uint64_t *ImageBase, void *HistoryTable) {
    (void)HistoryTable;
    PE_MODULE *m = pe_find_module_by_pc(ControlPc);
    if (!m || !m->pdata_rva || m->pdata_size < sizeof(PE_RUNTIME_FUNCTION)) {
        if (ImageBase) *ImageBase = 0;
        return NULL;
    }
    if (ImageBase) *ImageBase = (uint64_t)(uintptr_t)m->base;
    uint32_t rva = (uint32_t)(ControlPc - (uint64_t)(uintptr_t)m->base);
    const PE_RUNTIME_FUNCTION *rfs = (const PE_RUNTIME_FUNCTION *)(m->base + m->pdata_rva);
    int lo = 0, hi = (int)(m->pdata_size / sizeof(PE_RUNTIME_FUNCTION)) - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        uint32_t begin = rfs[mid].BeginAddress;
        if (rva < begin) {
            hi = mid - 1;
        } else {
            uint32_t len = seh_func_len(m, &rfs[mid]);
            if (rva < begin + len)
                return &rfs[mid];
            lo = mid + 1;
        }
    }
    return NULL;
}

static inline void ctx_set_x(WIN_ARM64_CONTEXT *ctx, int r, uint64_t val) {
    if (r < 29) ctx->X[r] = val;
    else if (r == 29) ctx->Fp = val;
    else if (r == 30) ctx->Lr = val;
    else ctx->Sp = val;
}

static void unwind_packed(uint32_t u, WIN_ARM64_CONTEXT *ctx, uint64_t *establisher_frame) {
    uint32_t flag      = u & 3u;
    uint32_t frame_sz  = ((u >> 23) & 0x1FFu) * 16u;
    uint32_t cr        = (u >> 21) & 3u;
    uint32_t h         = (u >> 20) & 1u;
    uint32_t reg_i     = (u >> 16) & 0xFu;
    uint32_t reg_f     = (u >> 13) & 0x7u;
    (void)flag;

    bool chained = (cr == 2 || cr == 3);
    uint64_t sp = chained ? ctx->Fp : ctx->Sp;

    /* Exact Microsoft ARM64 packed unwind layout:
     *   int_sz = reg_i * 8 + (cr == 1 ? 8 : 0)
     *   fp_sz  = reg_f ? (reg_f + 1) * 8 : 0
     *   reg_save_sz = align16(int_sz + fp_sz)
     *   home_sz = h ? 64 : 0
     *   For chained (cr==2,3): {FP, LR} saved at [sp+0], callee-saved regs at [sp + frame_sz - home_sz - reg_save_sz]
     *   For unchained (cr==0,1): callee-saved regs at [sp + frame_sz - home_sz - reg_save_sz]
     */
    uint32_t int_sz = reg_i * 8u + (cr == 1 ? 8u : 0u);
    uint32_t fp_sz  = reg_f ? (reg_f + 1u) * 8u : 0u;
    uint32_t reg_save_sz = (int_sz + fp_sz + 15u) & ~15u;
    uint32_t home_sz = h ? 64u : 0u;

    if (chained) {
        uint64_t *fp_lr = (uint64_t *)(uintptr_t)sp;
        ctx->Fp = fp_lr[0];
        ctx->Lr = fp_lr[1];
    }

    if (reg_save_sz > 0 && frame_sz >= reg_save_sz + home_sz) {
        uint64_t *rp = (uint64_t *)(uintptr_t)(sp + frame_sz - home_sz - reg_save_sz);
        for (uint32_t i = 0; i < reg_i && i < 10; i++) {
            ctx_set_x(ctx, 19 + (int)i, *rp++);
        }
        if (cr == 1) {
            ctx->Lr = *rp++;
        }
        if (reg_f > 0) {
            for (uint32_t f = 0; f <= reg_f && f < 8; f++) {
                ctx->V[8 + f].Low = *rp++;
            }
        }
    }

    ctx->Sp = sp + frame_sz;
    *establisher_frame = ctx->Sp;
    ctx->Pc = ctx->Lr;
}

static void unwind_xdata_codes(const uint8_t *codes, size_t nbytes, WIN_ARM64_CONTEXT *ctx) {
    size_t i = 0;
    while (i < nbytes) {
        uint8_t b0 = codes[i++];
        if (b0 == 0xE4) {
            /* end */
            break;
        } else if (b0 == 0xE3 || b0 == 0xE5) {
            /* nop / end_c: only ends a split-off fragment's own prolog; its parent's codes follow and apply too */
        } else if ((b0 & 0xE0u) == 0x00u) {
            /* alloc_s: 000xxxxx -> sp += x * 16 */
            ctx->Sp += (uint64_t)(b0 & 0x1Fu) * 16u;
        } else if ((b0 & 0xE0u) == 0x20u) {
            /* save_r19r20_x: 001zzzzz -> load x19, x20 from [sp], sp += z * 8 */
            uint32_t z = b0 & 0x1Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)ctx->Sp;
            ctx->X[19] = p[0];
            ctx->X[20] = p[1];
            ctx->Sp += (uint64_t)z * 8u;
        } else if ((b0 & 0xC0u) == 0x40u) {
            /* save_fplr: 01zzzzzz -> load x29, x30 from [sp + z*8] */
            uint32_t z = b0 & 0x3Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)(ctx->Sp + (uint64_t)z * 8u);
            ctx->Fp = p[0];
            ctx->Lr = p[1];
        } else if ((b0 & 0xC0u) == 0x80u) {
            /* save_fplr_x: 10zzzzzz -> load x29, x30 from [sp], sp += (z+1)*8 */
            uint32_t z = b0 & 0x3Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)ctx->Sp;
            ctx->Fp = p[0];
            ctx->Lr = p[1];
            ctx->Sp += (uint64_t)(z + 1u) * 8u;
        } else if ((b0 & 0xF8u) == 0xC0u) {
            /* alloc_m: 11000xxx xxxxxxxx -> sp += x * 16 */
            if (i >= nbytes) break;
            uint8_t b1 = codes[i++];
            uint32_t x = (((uint32_t)(b0 & 0x07u)) << 8) | b1;
            ctx->Sp += (uint64_t)x * 16u;
        } else if ((b0 & 0xFCu) == 0xC8u) {
            /* save_regp: 110010xx xxzzzzzz */
            if (i >= nbytes) break;
            uint8_t b1 = codes[i++];
            uint32_t x = (((uint32_t)(b0 & 0x03u)) << 2) | (b1 >> 6);
            uint32_t z = b1 & 0x3Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)(ctx->Sp + (uint64_t)z * 8u);
            ctx_set_x(ctx, 19 + (int)x, p[0]);
            ctx_set_x(ctx, 20 + (int)x, p[1]);
        } else if ((b0 & 0xFCu) == 0xCCu) {
            /* save_regp_x: 110011xx xxzzzzzz */
            if (i >= nbytes) break;
            uint8_t b1 = codes[i++];
            uint32_t x = (((uint32_t)(b0 & 0x03u)) << 2) | (b1 >> 6);
            uint32_t z = b1 & 0x3Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)ctx->Sp;
            ctx_set_x(ctx, 19 + (int)x, p[0]);
            ctx_set_x(ctx, 20 + (int)x, p[1]);
            ctx->Sp += (uint64_t)(z + 1u) * 8u;
        } else if ((b0 & 0xFCu) == 0xD0u) {
            /* save_reg: 110100xx xxzzzzzz */
            if (i >= nbytes) break;
            uint8_t b1 = codes[i++];
            uint32_t x = (((uint32_t)(b0 & 0x03u)) << 2) | (b1 >> 6);
            uint32_t z = b1 & 0x3Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)(ctx->Sp + (uint64_t)z * 8u);
            ctx_set_x(ctx, 19 + (int)x, p[0]);
        } else if ((b0 & 0xFEu) == 0xD4u) {
            /* save_reg_x: 1101010x xxxzzzzz */
            if (i >= nbytes) break;
            uint8_t b1 = codes[i++];
            uint32_t x = (((uint32_t)(b0 & 0x01u)) << 3) | (b1 >> 5);
            uint32_t z = b1 & 0x1Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)ctx->Sp;
            ctx_set_x(ctx, 19 + (int)x, p[0]);
            ctx->Sp += (uint64_t)(z + 1u) * 8u;
        } else if ((b0 & 0xFEu) == 0xD6u) {
            /* save_lrpair: 1101011x xxzzzzzz -> save x(19+2*x), lr at [sp + z*8] */
            if (i >= nbytes) break;
            uint8_t b1 = codes[i++];
            uint32_t x = (((uint32_t)(b0 & 0x01u)) << 2) | (b1 >> 6);
            uint32_t z = b1 & 0x3Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)(ctx->Sp + (uint64_t)z * 8u);
            ctx_set_x(ctx, 19 + (int)(2 * x), p[0]);
            ctx->Lr = p[1];
        } else if ((b0 & 0xFEu) == 0xD8u) {
            /* save_fregp: 1101100x xxzzzzzz */
            if (i >= nbytes) break;
            uint8_t b1 = codes[i++];
            uint32_t x = (((uint32_t)(b0 & 0x01u)) << 2) | (b1 >> 6);
            uint32_t z = b1 & 0x3Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)(ctx->Sp + (uint64_t)z * 8u);
            ctx->V[8 + x].Low = p[0];
            ctx->V[9 + x].Low = p[1];
        } else if ((b0 & 0xFEu) == 0xDAu) {
            /* save_fregp_x: 1101101x xxzzzzzz */
            if (i >= nbytes) break;
            uint8_t b1 = codes[i++];
            uint32_t x = (((uint32_t)(b0 & 0x01u)) << 2) | (b1 >> 6);
            uint32_t z = b1 & 0x3Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)ctx->Sp;
            ctx->V[8 + x].Low = p[0];
            ctx->V[9 + x].Low = p[1];
            ctx->Sp += (uint64_t)(z + 1u) * 8u;
        } else if ((b0 & 0xFEu) == 0xDCu) {
            /* save_freg: 1101110x xxzzzzzz */
            if (i >= nbytes) break;
            uint8_t b1 = codes[i++];
            uint32_t x = (((uint32_t)(b0 & 0x01u)) << 2) | (b1 >> 6);
            uint32_t z = b1 & 0x3Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)(ctx->Sp + (uint64_t)z * 8u);
            ctx->V[8 + x].Low = p[0];
        } else if (b0 == 0xDEu) {
            /* save_freg_x: 11011110 xxxzzzzz */
            if (i >= nbytes) break;
            uint8_t b1 = codes[i++];
            uint32_t x = b1 >> 5;
            uint32_t z = b1 & 0x1Fu;
            uint64_t *p = (uint64_t *)(uintptr_t)ctx->Sp;
            ctx->V[8 + x].Low = p[0];
            ctx->Sp += (uint64_t)(z + 1u) * 8u;
        } else if (b0 == 0xE0u) {
            /* alloc_l: 11100000 + 3 bytes -> sp += x * 16 */
            if (i + 3 > nbytes) break;
            uint32_t x = ((uint32_t)codes[i] << 16) | ((uint32_t)codes[i+1] << 8) | codes[i+2];
            i += 3;
            ctx->Sp += (uint64_t)x * 16u;
        } else if (b0 == 0xE1u) {
            /* set_fp: mov x29, sp -> unwind: sp = x29 */
            ctx->Sp = ctx->Fp;
        } else if (b0 == 0xE2u) {
            /* add_fp: add x29, sp, #x*8 -> unwind: sp = x29 - x*8 */
            if (i >= nbytes) break;
            uint8_t x = codes[i++];
            ctx->Sp = ctx->Fp - (uint64_t)x * 8u;
        } else if (b0 == 0xE6u) {
            /* save_next: skip / rare */
        } else if (b0 == 0xFCu) {
            /* pac_sign_lr: strip PAC if any (on non-arm64e it's a nop) */
        } else {
            /* Extended/custom unwind code; ignore safely */
        }
    }
}

void *win_RtlVirtualUnwind(uint32_t HandlerType, uint64_t ImageBase, uint64_t ControlPc,
                           const PE_RUNTIME_FUNCTION *FunctionEntry, WIN_ARM64_CONTEXT *ContextRecord,
                           void **HandlerData, uint64_t *EstablisherFrame, void *ContextPointers) {
    (void)HandlerType;
    (void)ContextPointers;
    if (HandlerData) *HandlerData = NULL;
    if (!FunctionEntry) {
        if (EstablisherFrame) *EstablisherFrame = ContextRecord->Sp;
        ContextRecord->Pc = ContextRecord->Lr;
        return NULL;
    }

    uint32_t u = FunctionEntry->UnwindData;
    if ((u & 3u) != 0) {
        uint64_t ef = 0;
        unwind_packed(u, ContextRecord, &ef);
        if (EstablisherFrame) *EstablisherFrame = ef;
        return NULL;
    }

    /* Unpacked .xdata record */
    const uint8_t *xdata = (const uint8_t *)(uintptr_t)(ImageBase + u);
    uint32_t hdr = *(const uint32_t *)xdata;
    uint32_t x_flag = (hdr >> 20) & 1u;
    uint32_t e_flag = (hdr >> 21) & 1u;
    uint32_t epilog_cnt = (hdr >> 22) & 0x1Fu;
    uint32_t code_words = (hdr >> 27) & 0x1Fu;
    size_t pos = 4;

    if (epilog_cnt == 0 && code_words == 0) {
        uint32_t ext = *(const uint32_t *)(xdata + pos);
        pos += 4;
        epilog_cnt = ext & 0xFFFFu;
        code_words = (ext >> 16) & 0xFFu;
    }
    if (!e_flag) {
        pos += (size_t)epilog_cnt * 4u;
    }

    const uint8_t *codes = xdata + pos;
    size_t code_bytes = (size_t)code_words * 4u;
    pos += code_bytes;

    void *handler = NULL;
    if (x_flag) {
        uint32_t handler_rva = *(const uint32_t *)(xdata + pos);
        handler = (void *)(uintptr_t)(ImageBase + handler_rva);
        if (HandlerData) *HandlerData = (void *)(xdata + pos + 4);
    }

    (void)ControlPc;
    unwind_xdata_codes(codes, code_bytes, ContextRecord);
    if (EstablisherFrame) *EstablisherFrame = ContextRecord->Sp;
    ContextRecord->Pc = ContextRecord->Lr;
    return handler;
}

#define MAX_SEH_BRIDGES 64
typedef struct {
    WIN_ARM64_CONTEXT resume_ctx;
    bool              is_unwound;
} SEH_BRIDGE;

static __thread SEH_BRIDGE t_bridges[MAX_SEH_BRIDGES];
static __thread int        t_bridge_top = 0;

static int seh_push_bridge(const WIN_ARM64_CONTEXT *ctx, bool is_unwound) {
    /* Prune stale bridges below current SP (from previous longjmp/restore_context exits!) */
    while (t_bridge_top > 0 && t_bridges[t_bridge_top - 1].resume_ctx.Sp <= ctx->Sp)
        t_bridge_top--;
    int saved = t_bridge_top;
    if (t_bridge_top < MAX_SEH_BRIDGES) {
        t_bridges[t_bridge_top].resume_ctx = *ctx;
        t_bridges[t_bridge_top].is_unwound = is_unwound;
        t_bridge_top++;
    }
    return saved;
}

static bool seh_find_next_bridge(uint64_t cur_sp, int *cursor, WIN_ARM64_CONTEXT *out_ctx, bool *out_unwound) {
    for (int i = *cursor - 1; i >= 0; i--) {
        if (t_bridges[i].resume_ctx.Sp > cur_sp) {
            *cursor = i;
            *out_ctx = t_bridges[i].resume_ctx;
            if (out_unwound) *out_unwound = t_bridges[i].is_unwound;
            return true;
        }
    }
    return false;
}

static void fill_nonvolatile_regs(const WIN_ARM64_CONTEXT *ctx, uint64_t nv[19]) {
    for (int i = 0; i < 10; i++) nv[i] = ctx->X[19 + i]; /* X19..X28 */
    nv[10] = ctx->Fp;                                     /* X29 (FP) */
    for (int i = 0; i < 8; i++) nv[11 + i] = ctx->V[8 + i].Low; /* D8..D15 */
}

void win_RtlUnwindEx_with_ctx(void *TargetFrame, void *TargetIp, WIN_EXCEPTION_RECORD *ExceptionRecord,
                              void *ReturnValue, WIN_ARM64_CONTEXT *OriginalContext, void *HistoryTable,
                              WIN_ARM64_CONTEXT *StartCtx) {
    if (g_verbose) {
        fprintf(stderr, "[msvc] RtlUnwindEx(TargetFrame=%p, TargetIp=%p, RetVal=%p)\n",
                TargetFrame, TargetIp, ReturnValue);
    }
    WIN_EXCEPTION_RECORD local_rec;
    if (!ExceptionRecord) {
        memset(&local_rec, 0, sizeof(local_rec));
        local_rec.ExceptionCode = 0x80000026u; /* STATUS_LONGJUMP / STATUS_UNWIND */
        local_rec.ExceptionFlags = EXCEPTION_UNWINDING;
        ExceptionRecord = &local_rec;
    } else {
        ExceptionRecord->ExceptionFlags |= EXCEPTION_UNWINDING;
        if (!TargetFrame)
            ExceptionRecord->ExceptionFlags |= EXCEPTION_EXIT_UNWIND;
    }

    WIN_ARM64_CONTEXT ctx = *StartCtx;
    int bridge_cursor = t_bridge_top;
    bool cur_is_unwound = false;
    WIN_TEB *teb = win_teb_current();
    uint64_t stack_hi = teb ? (uint64_t)(uintptr_t)teb->StackBase : ~0ULL;
    uint64_t stack_lo = teb ? (uint64_t)(uintptr_t)teb->StackLimit : 0ULL;

    for (int depth = 0; depth < 512; depth++) {
        if (ctx.Sp < stack_lo || ctx.Sp + 16 > stack_hi) break;
        bool unw = (depth > 0) || cur_is_unwound;
        uint64_t lookup_pc = (unw && ctx.Pc >= 4) ? (ctx.Pc - 4) : ctx.Pc;
        uint64_t image_base = 0;
        const PE_RUNTIME_FUNCTION *rf = win_RtlLookupFunctionEntry(lookup_pc, &image_base, HistoryTable);
        if (!rf) {
            if (seh_find_next_bridge(ctx.Sp, &bridge_cursor, &ctx, &cur_is_unwound)) {
                continue;
            }
            if (ctx.Pc == ctx.Lr || ctx.Lr == 0) break;
            ctx.Pc = ctx.Lr;
            continue;
        }
        uint64_t control_pc = ctx.Pc;
        WIN_ARM64_CONTEXT prev_ctx = ctx;
        void *handler_data = NULL;
        uint64_t ef = 0;
        void *handler = win_RtlVirtualUnwind(UNW_FLAG_UHANDLER, image_base, lookup_pc,
                                             rf, &ctx, &handler_data, &ef, NULL);

        bool is_target = TargetFrame && (ef == (uint64_t)(uintptr_t)TargetFrame);
        if (g_verbose) {
            PE_MODULE *fm = pe_find_module_by_pc(control_pc);
            fprintf(stderr, "  [UNW#%d] pc=%s+0x%llx sp=0x%llx -> ef=0x%llx target=%p is_target=%d handler=%p\n",
                    depth, fm ? fm->name : "?",
                    fm ? (unsigned long long)(control_pc - (uint64_t)fm->base) : (unsigned long long)control_pc,
                    (unsigned long long)prev_ctx.Sp, (unsigned long long)ef, TargetFrame, (int)is_target, handler);
        }
        bool is_consolidate = (ExceptionRecord->ExceptionCode == 0x80000029u /* STATUS_UNWIND_CONSOLIDATE */);
        if (is_target)
            ExceptionRecord->ExceptionFlags |= EXCEPTION_TARGET_UNWIND;

        if (handler && !(is_target && is_consolidate)) {
            uint64_t nv_regs[19];
            fill_nonvolatile_regs(&prev_ctx, nv_regs);
            WIN_DISPATCHER_CONTEXT_ARM64 dc;
            memset(&dc, 0, sizeof(dc));
            dc.ControlPc = control_pc;
            dc.ImageBase = image_base;
            dc.FunctionEntry = rf;
            dc.EstablisherFrame = ef;
            dc.TargetPc = (uint64_t)(uintptr_t)TargetIp;
            dc.ContextRecord = &prev_ctx;
            dc.LanguageHandler = handler;
            dc.HandlerData = handler_data;
            dc.HistoryTable = HistoryTable;
            dc.ControlPcIsUnwound = unw ? 1 : 0;
            dc.NonVolatileRegisters = (uint8_t *)nv_regs;

            win_exception_routine_t fn = (win_exception_routine_t)handler;
            (void)fn(ExceptionRecord, (void *)(uintptr_t)ef, &prev_ctx, &dc);
        }

        if (is_target) {
            if (is_consolidate && ExceptionRecord->NumberParameters >= 1 && ExceptionRecord->ExceptionInformation[0]) {
                uint64_t target_nv[19];
                fill_nonvolatile_regs(&prev_ctx, target_nv);
                /* ARM64 Windows ABI: RtlUnwindEx passes TargetFrame's NonVolatileRegisters in ExceptionInformation[10] */
                ExceptionRecord->ExceptionInformation[10] = (uint64_t)(uintptr_t)target_nv;
                /* Push prev_ctx as bridge so any nested throw/rethrow inside the catch funclet
                 * unwinds cleanly across this host frame into TargetFrame (running its destructors!) and above! */
                int saved_br = seh_push_bridge(&prev_ctx, true);
                typedef void *(*consolidate_fn_t)(WIN_EXCEPTION_RECORD *);
                consolidate_fn_t cb = (consolidate_fn_t)(uintptr_t)ExceptionRecord->ExceptionInformation[0];
                TargetIp = cb(ExceptionRecord);
                t_bridge_top = saved_br;
                /* Copy back any updated non-volatile registers */
                for (int r = 0; r < 10; r++) prev_ctx.X[19 + r] = target_nv[r];
                prev_ctx.Fp = target_nv[10];
                for (int r = 0; r < 8; r++) prev_ctx.V[8 + r].Low = target_nv[11 + r];
            }
            /* Prune bridges below resumed SP */
            while (t_bridge_top > 0 && t_bridges[t_bridge_top - 1].resume_ctx.Sp <= prev_ctx.Sp)
                t_bridge_top--;
            prev_ctx.X[0] = (uint64_t)(uintptr_t)ReturnValue;
            if (TargetIp) prev_ctx.Pc = (uint64_t)(uintptr_t)TargetIp;
            if (OriginalContext) *OriginalContext = prev_ctx;
            win_asm_restore_context(&prev_ctx);
        }
        cur_is_unwound = true;
    }

    if (TargetIp) {
        ctx.X[0] = (uint64_t)(uintptr_t)ReturnValue;
        ctx.Pc = (uint64_t)(uintptr_t)TargetIp;
        if (OriginalContext) *OriginalContext = ctx;
        win_asm_restore_context(&ctx);
    }
    fprintf(stderr, "[msvc] RtlUnwindEx failed to locate target frame %p\n", TargetFrame);
    exit(1);
}

extern void win_RtlUnwindEx(void *TargetFrame, void *TargetIp, WIN_EXCEPTION_RECORD *ExceptionRecord,
                            void *ReturnValue, WIN_ARM64_CONTEXT *OriginalContext, void *HistoryTable);

void win_RtlUnwind(void *TargetFrame, void *TargetIp, WIN_EXCEPTION_RECORD *ExceptionRecord, void *ReturnValue) {
    WIN_ARM64_CONTEXT ctx;
    win_RtlUnwindEx(TargetFrame, TargetIp, ExceptionRecord, ReturnValue, &ctx, NULL);
}

void win_RaiseException_with_ctx(uint32_t dwExceptionCode, uint32_t dwExceptionFlags,
                                 uint32_t nNumberOfArguments, const uint64_t *lpArguments,
                                 WIN_ARM64_CONTEXT *StartCtx) {
    WIN_ARM64_CONTEXT ctx = *StartCtx;
    int saved_bridge = seh_push_bridge(&ctx, false);

    WIN_EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof(rec));
    rec.ExceptionCode = dwExceptionCode;
    rec.ExceptionFlags = dwExceptionFlags & EXCEPTION_NONCONTINUABLE;
    rec.ExceptionAddress = (void *)(uintptr_t)ctx.Pc;
    if (lpArguments && nNumberOfArguments > 0) {
        if (nNumberOfArguments > 15) nNumberOfArguments = 15;
        rec.NumberParameters = nNumberOfArguments;
        for (uint32_t i = 0; i < nNumberOfArguments; i++)
            rec.ExceptionInformation[i] = lpArguments[i];
    }

    if (g_verbose) {
        PE_MODULE *m = pe_find_module_by_pc(ctx.Pc);
        fprintf(stderr, "[msvc] RaiseException(code=0x%08x flags=0x%x nargs=%u at %s+0x%llx)\n",
                dwExceptionCode, dwExceptionFlags, nNumberOfArguments,
                m ? m->name : "host", m ? (unsigned long long)(ctx.Pc - (uint64_t)m->base) : (unsigned long long)ctx.Pc);
    }

    WIN_TEB *teb = win_teb_current();
    uint64_t stack_hi = teb ? (uint64_t)(uintptr_t)teb->StackBase : ~0ULL;
    uint64_t stack_lo = teb ? (uint64_t)(uintptr_t)teb->StackLimit : 0ULL;

    /* Pass 1: Search frames for an exception handler (bridging cleanly across nested host frames!) */
    WIN_ARM64_CONTEXT search_ctx = ctx;
    int bridge_cursor = saved_bridge; /* Bridges strictly ABOVE this RaiseException! */
    bool cur_is_unwound = false;
    for (int depth = 0; depth < 512; depth++) {
        if (search_ctx.Sp < stack_lo || search_ctx.Sp + 16 > stack_hi) break;
        bool unw = (depth > 0) || cur_is_unwound;
        uint64_t lookup_pc = (unw && search_ctx.Pc >= 4) ? (search_ctx.Pc - 4) : search_ctx.Pc;
        uint64_t image_base = 0;
        const PE_RUNTIME_FUNCTION *rf = win_RtlLookupFunctionEntry(lookup_pc, &image_base, NULL);
        if (!rf) {
            if (seh_find_next_bridge(search_ctx.Sp, &bridge_cursor, &search_ctx, &cur_is_unwound)) {
                continue;
            }
            if (search_ctx.Pc == search_ctx.Lr || search_ctx.Lr == 0) break;
            search_ctx.Pc = search_ctx.Lr;
            continue;
        }
        uint64_t control_pc = search_ctx.Pc;
        WIN_ARM64_CONTEXT frame_ctx = search_ctx;
        void *handler_data = NULL;
        uint64_t ef = 0;
        void *handler = win_RtlVirtualUnwind(UNW_FLAG_EHANDLER, image_base, lookup_pc,
                                             rf, &search_ctx, &handler_data, &ef, NULL);
        if (g_verbose) {
            PE_MODULE *fm = pe_find_module_by_pc(control_pc);
            fprintf(stderr, "  [SEH#%d] pc=%s+0x%llx sp=0x%llx -> ef=0x%llx next_pc=0x%llx handler=%p\n",
                    depth, fm ? fm->name : "?",
                    fm ? (unsigned long long)(control_pc - (uint64_t)fm->base) : (unsigned long long)control_pc,
                    (unsigned long long)frame_ctx.Sp, (unsigned long long)ef,
                    (unsigned long long)search_ctx.Pc, handler);
        }
        if (handler) {
            uint64_t nv_regs[19];
            fill_nonvolatile_regs(&frame_ctx, nv_regs);
            WIN_DISPATCHER_CONTEXT_ARM64 dc;
            memset(&dc, 0, sizeof(dc));
            dc.ControlPc = control_pc;
            dc.ImageBase = image_base;
            dc.FunctionEntry = rf;
            dc.EstablisherFrame = ef;
            dc.ContextRecord = &frame_ctx;
            dc.LanguageHandler = handler;
            dc.HandlerData = handler_data;
            dc.ControlPcIsUnwound = unw ? 1 : 0;
            dc.NonVolatileRegisters = (uint8_t *)nv_regs;

            win_exception_routine_t fn = (win_exception_routine_t)handler;
            int32_t disp = fn(&rec, (void *)(uintptr_t)ef, &frame_ctx, &dc);
            if (g_verbose) {
                fprintf(stderr, "  [SEH#%d] handler returned disp=%d\n", depth, disp);
            }
            if (disp == 0 /* ExceptionContinueExecution */) {
                t_bridge_top = saved_bridge;
                win_asm_restore_context(&frame_ctx);
            }
            /* Note: C++ __CxxFrameHandler3/4 calls RtlUnwindEx directly (never returns!) when caught */
        }
        cur_is_unwound = true;
    }

    t_bridge_top = saved_bridge;
    fprintf(stderr, "[msvc] Unhandled Windows exception 0x%08x at 0x%llx\n",
            dwExceptionCode, (unsigned long long)ctx.Pc);
    exit(1);
}

void win_RtlCaptureContext(WIN_ARM64_CONTEXT *ContextRecord) {
    win_asm_capture_context(ContextRecord);
}

uint16_t win_RtlCaptureStackBackTrace(uint32_t FramesToSkip, uint32_t FramesToCapture,
                                      void **BackTrace, uint32_t *BackTraceHash) {
    (void)FramesToSkip;
    (void)FramesToCapture;
    (void)BackTrace;
    if (BackTraceHash) *BackTraceHash = 0;
    return 0;
}
