/*
 * arm64_linker.S — Pure Apple Silicon AArch64 Assembly Kernels for the Built-in PE32+ COFF Linker.
 *
 * Implements high-speed COFF relocation patching for both Windows ARM64 (0xAA64) and Windows x64 (0x8664),
 * PE import jump-thunk machine-code emission, and big-endian archive header byte-swapping.
 */

.section __TEXT,__text,regular,pure_instructions
.p2align 4

/* ============================================================================
 * int win_asm_patch_arm64_reloc(
 *     uint8_t  *loc,      // x0: pointer to location to patch inside output section
 *     uint32_t  type,     // w1: IMAGE_REL_ARM64_* relocation type
 *     uint64_t  S,        // x2: target symbol RVA
 *     uint64_t  P,        // x3: relocation site RVA
 *     uint64_t  img_base, // x4: PE ImageBase
 *     uint32_t  sec_off,  // w5: target offset within its output section (SECREL)
 *     uint16_t  sec_idx   // w6: 1-based output section index (SECTION)
 * ) -> returns 1 if a PE base reloc (DIR64) must be recorded, 0 if none, -1 if unsupported.
 * ============================================================================ */
.globl _win_asm_patch_arm64_reloc
_win_asm_patch_arm64_reloc:
    cbz     w1, .La64_none              /* 0: IMAGE_REL_ARM64_ABSOLUTE */

    cmp     w1, #2                      /* 2: IMAGE_REL_ARM64_ADDR32NB (32-bit RVA) */
    b.eq    .La64_addr32nb

    cmp     w1, #3                      /* 3: IMAGE_REL_ARM64_BRANCH26 (B/BL) */
    b.eq    .La64_branch26

    cmp     w1, #4                      /* 4: IMAGE_REL_ARM64_PAGEBASE_REL21 (ADRP) */
    b.eq    .La64_pagebase21

    cmp     w1, #6                      /* 6: IMAGE_REL_ARM64_PAGEOFFSET_12A (ADD) */
    b.eq    .La64_pageoff12a

    cmp     w1, #7                      /* 7: IMAGE_REL_ARM64_PAGEOFFSET_12L (LDR/STR) */
    b.eq    .La64_pageoff12l

    cmp     w1, #14                     /* 14: IMAGE_REL_ARM64_ADDR64 */
    b.eq    .La64_addr64

    cmp     w1, #1                      /* 1: IMAGE_REL_ARM64_ADDR32 */
    b.eq    .La64_addr32

    cmp     w1, #5                      /* 5: IMAGE_REL_ARM64_REL21 (ADR) */
    b.eq    .La64_rel21

    cmp     w1, #8                      /* 8: IMAGE_REL_ARM64_SECREL */
    b.eq    .La64_secrel

    cmp     w1, #9                      /* 9: IMAGE_REL_ARM64_SECREL_LOW12A */
    b.eq    .La64_secrel_low12a

    cmp     w1, #10                     /* 10: IMAGE_REL_ARM64_SECREL_HIGH12A */
    b.eq    .La64_secrel_high12a

    cmp     w1, #11                     /* 11: IMAGE_REL_ARM64_SECREL_LOW12L */
    b.eq    .La64_secrel_low12l

    cmp     w1, #13                     /* 13: IMAGE_REL_ARM64_SECTION */
    b.eq    .La64_section

    cmp     w1, #15                     /* 15: IMAGE_REL_ARM64_BRANCH19 */
    b.eq    .La64_branch19

    cmp     w1, #16                     /* 16: IMAGE_REL_ARM64_BRANCH14 */
    b.eq    .La64_branch14

    movn    w0, #0                      /* -1: unsupported */
    ret

.La64_none:
    movz    w0, #0
    ret

.La64_addr32:
    ldr     w9, [x0]
    add     x10, x2, x4                 /* S + img_base */
    add     w9, w9, w10
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_addr32nb:
    ldr     w9, [x0]
    add     w9, w9, w2                  /* existing addend + S (RVA) */
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_addr64:
    ldr     x9, [x0]
    add     x10, x2, x4                 /* S + img_base */
    add     x9, x9, x10
    str     x9, [x0]
    movz    w0, #1                      /* record DIR64 base relocation! */
    ret

.La64_branch26:
    /* delta_words = ((S - P) >> 2) + sign_extend_26(insn & 0x03FFFFFF) */
    ldr     w9, [x0]
    sbfx    x10, x9, #0, #26            /* existing signed imm26 word addend */
    sub     x11, x2, x3                 /* S - P (bytes) */
    asr     x11, x11, #2                /* words */
    add     x11, x11, x10
    bfi     w9, w11, #0, #26            /* insert low 26 bits */
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_pagebase21:
    /* ADRP: extract existing 21-bit signed page addend (immhi[23:5]:immlo[30:29])
     * Note: COFF PAGEBASE_REL21 may encode a byte offset in the ADRP imm21!
     * Per PE/COFF spec, existing ADRP imm21 is a signed BYTE addend to S before paging! */
    ldr     w9, [x0]
    ubfx    w10, w9, #29, #2            /* immlo = bits[30:29] */
    ubfx    w11, w9, #5, #19            /* immhi = bits[23:5] */
    orr     w10, w10, w11, lsl #2       /* 21-bit unsigned */
    sbfx    x10, x10, #0, #21           /* sign-extend 21-bit byte addend */
    add     x11, x2, x10                /* target = S + addend */
    and     x11, x11, #~0xFFF           /* Page(target) */
    and     x12, x3, #~0xFFF            /* Page(P) */
    sub     x11, x11, x12               /* Page(target) - Page(P) */
    asr     x11, x11, #12               /* page delta (signed 21-bit) */
    bfi     w9, w11, #29, #2            /* immlo = delta[1:0] -> bits[30:29] */
    lsr     x12, x11, #2
    bfi     w9, w12, #5, #19            /* immhi = delta[20:2] -> bits[23:5] */
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_rel21:
    /* ADR: 21-bit signed byte delta (S + addend - P) */
    ldr     w9, [x0]
    ubfx    w10, w9, #29, #2
    ubfx    w11, w9, #5, #19
    orr     w10, w10, w11, lsl #2
    sbfx    x10, x10, #0, #21
    add     x11, x2, x10
    sub     x11, x11, x3
    bfi     w9, w11, #29, #2
    lsr     x12, x11, #2
    bfi     w9, w12, #5, #19
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_pageoff12a:
    /* ADD imm12: existing imm12 at bits[21:10] (scaled by 12 if bit 22 == 1), add S, take low 12 bits */
    ldr     w9, [x0]
    ubfx    x10, x9, #10, #12           /* existing imm12 */
    tbz     w9, #22, 1f
    lsl     x10, x10, #12               /* if shift bit set (unlikely), scale */
1:  add     x10, x10, x2                /* S + addend */
    and     x10, x10, #0xFFF            /* page offset */
    bfi     w9, w10, #10, #12
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_pageoff12l:
    /* LDR/STR unsigned imm12: scale = size (bits[31:30]), except 128-bit FP/SIMD (size==0, V==1, opc[1]==1 -> scale=4) */
    ldr     w9, [x0]
    lsr     w10, w9, #30                /* w10 = size (0..3) */
    cbnz    w10, 1f
    movz    w12, #0x0480, lsl #16       /* bit 26 (V) and bit 23 (opc[1]) */
    and     w11, w9, w12
    cmp     w11, w12
    b.ne    1f
    movz    w10, #4                     /* 128-bit Q-register load/store -> 16-byte shift! */
1:  ubfx    x11, x9, #10, #12           /* existing scaled imm12 */
    lsl     x11, x11, x10               /* unscale to byte addend */
    add     x11, x11, x2                /* S + addend */
    and     x11, x11, #0xFFF            /* page offset */
    lsr     x11, x11, x10               /* re-scale by 1<<scale */
    bfi     w9, w11, #10, #12
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_secrel:
    ldr     w9, [x0]
    add     w9, w9, w5
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_secrel_low12a:
    ldr     w9, [x0]
    ubfx    w10, w9, #10, #12
    add     w10, w10, w5
    and     w10, w10, #0xFFF
    bfi     w9, w10, #10, #12
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_secrel_high12a:
    ldr     w9, [x0]
    ubfx    w10, w9, #10, #12
    lsl     w10, w10, #12
    add     w10, w10, w5
    lsr     w10, w10, #12
    and     w10, w10, #0xFFF
    bfi     w9, w10, #10, #12
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_secrel_low12l:
    ldr     w9, [x0]
    lsr     w10, w9, #30
    cbnz    w10, 1f
    movz    w12, #0x0480, lsl #16
    and     w11, w9, w12
    cmp     w11, w12
    b.ne    1f
    movz    w10, #4
1:  ubfx    w11, w9, #10, #12
    lsl     w11, w11, w10
    add     w11, w11, w5
    and     w11, w11, #0xFFF
    lsr     w11, w11, w10
    bfi     w9, w11, #10, #12
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_section:
    ldrh    w9, [x0]
    add     w9, w9, w6
    strh    w9, [x0]
    movz    w0, #0
    ret

.La64_branch19:
    ldr     w9, [x0]
    sbfx    x10, x9, #5, #19
    sub     x11, x2, x3
    asr     x11, x11, #2
    add     x11, x11, x10
    bfi     w9, w11, #5, #19
    str     w9, [x0]
    movz    w0, #0
    ret

.La64_branch14:
    ldr     w9, [x0]
    sbfx    x10, x9, #5, #14
    sub     x11, x2, x3
    asr     x11, x11, #2
    add     x11, x11, x10
    bfi     w9, w11, #5, #14
    str     w9, [x0]
    movz    w0, #0
    ret

/* ============================================================================
 * int win_asm_patch_x64_reloc(
 *     uint8_t  *loc,      // x0
 *     uint32_t  type,     // w1: IMAGE_REL_AMD64_*
 *     uint64_t  S,        // x2: target symbol RVA
 *     uint64_t  P,        // x3: relocation site RVA
 *     uint64_t  img_base, // x4: PE ImageBase
 *     uint32_t  sec_off,  // w5: SECREL
 *     uint16_t  sec_idx   // w6: SECTION
 * ) -> returns 1 if DIR64 base reloc needed, 0 if none, -1 if unsupported.
 * ============================================================================ */
.globl _win_asm_patch_x64_reloc
_win_asm_patch_x64_reloc:
    cbz     w1, .Lx64_none              /* 0: ABSOLUTE */

    cmp     w1, #4                      /* 4..9: REL32 .. REL32_5 */
    b.lo    .Lx64_low
    cmp     w1, #9
    b.hi    .Lx64_hi

    /* REL32_k where k = type - 4: *(i32*)loc += (S - (P + 4 + k)) */
    sub     w9, w1, #4                  /* k */
    add     x10, x3, #4
    add     x10, x10, x9                /* P + 4 + k */
    sub     x10, x2, x10                /* S - (P + 4 + k) */
    ldr     w11, [x0]
    add     w11, w11, w10
    str     w11, [x0]
    movz    w0, #0
    ret

.Lx64_low:
    cmp     w1, #1                      /* 1: ADDR64 */
    b.eq    .Lx64_addr64
    cmp     w1, #3                      /* 3: ADDR32NB */
    b.eq    .Lx64_addr32nb
    cmp     w1, #2                      /* 2: ADDR32 */
    b.eq    .Lx64_addr32
    movn    w0, #0
    ret

.Lx64_hi:
    cmp     w1, #10                     /* 10: SECTION */
    b.eq    .Lx64_section
    cmp     w1, #11                     /* 11: SECREL */
    b.eq    .Lx64_secrel
    movn    w0, #0
    ret

.Lx64_none:
    movz    w0, #0
    ret

.Lx64_addr64:
    ldr     x9, [x0]
    add     x10, x2, x4
    add     x9, x9, x10
    str     x9, [x0]
    movz    w0, #1                      /* record DIR64 base relocation! */
    ret

.Lx64_addr32:
    ldr     w9, [x0]
    add     x10, x2, x4
    add     w9, w9, w10
    str     w9, [x0]
    movz    w0, #0
    ret

.Lx64_addr32nb:
    ldr     w9, [x0]
    add     w9, w9, w2
    str     w9, [x0]
    movz    w0, #0
    ret

.Lx64_section:
    ldrh    w9, [x0]
    add     w9, w9, w6
    strh    w9, [x0]
    movz    w0, #0
    ret

.Lx64_secrel:
    ldr     w9, [x0]
    add     w9, w9, w5
    str     w9, [x0]
    movz    w0, #0
    ret

/* ============================================================================
 * Machine-Code Import Thunk Emitters (Pure AArch64 Assembly)
 * ============================================================================ */

/* void win_asm_emit_arm64_import_thunk(uint8_t *buf, uint64_t thunk_rva, uint64_t iat_rva)
 * Emits 12 bytes:
 *   adrp x16, page(iat_rva)
 *   ldr  x16, [x16, #off(iat_rva)]
 *   br   x16
 */
.globl _win_asm_emit_arm64_import_thunk
_win_asm_emit_arm64_import_thunk:
    and     x9, x2, #~0xFFF             /* page(iat) */
    and     x10, x1, #~0xFFF            /* page(thunk) */
    sub     x9, x9, x10
    asr     x9, x9, #12                 /* page delta */
    movz    w11, #0x9000, lsl #16
    orr     w11, w11, #16               /* adrp x16, #0 (0x90000010) */
    bfi     w11, w9, #29, #2            /* immlo */
    lsr     x12, x9, #2
    bfi     w11, w12, #5, #19           /* immhi */
    str     w11, [x0, #0]

    and     x13, x2, #0xFFF             /* byte offset in page */
    lsr     x13, x13, #3                /* / 8 for 64-bit ldr */
    movz    w11, #0x0210                /* (16 << 5) | 16 */
    movk    w11, #0xF940, lsl #16       /* ldr x16, [x16, #0] */
    bfi     w11, w13, #10, #12
    str     w11, [x0, #4]

    movz    w11, #0x0200
    movk    w11, #0xD61F, lsl #16       /* br x16 (0xD61F0200) */
    str     w11, [x0, #8]
    ret

/* void win_asm_emit_x64_import_thunk(uint8_t *buf, uint64_t thunk_rva, uint64_t iat_rva)
 * Emits 6 bytes: FF 25 <disp32>  (jmp qword ptr [rip + (iat_rva - (thunk_rva + 6))])
 */
.globl _win_asm_emit_x64_import_thunk
_win_asm_emit_x64_import_thunk:
    movz    w9, #0x25FF                 /* little-endian bytes FF 25 */
    strh    w9, [x0, #0]
    add     x10, x1, #6
    sub     x10, x2, x10                /* disp32 = iat_rva - (thunk_rva + 6) */
    str     w10, [x0, #2]
    ret

/* uint32_t win_asm_bswap32(uint32_t v) — hardware REV for COFF archive big-endian headers */
.globl _win_asm_bswap32
_win_asm_bswap32:
    rev     w0, w0
    ret
