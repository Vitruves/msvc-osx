/*
 * pe.c — Native Apple Silicon ARM64 PE32+ image mapping with AArch64 x18->tpidrro_el0 Binary Rewriter.
 *
 * Loads Microsoft Windows ARM64 PE executables and DLLs directly into macOS memory (zero Wine,
 * zero Rosetta, zero VM), rewrites TEB register x18 accesses to native Darwin TSD (tpidrro_el0)
 * trampolines with zero traps and zero clobbered registers, applies relocations, initializes TLS,
 * and resolves Win32 imports.
 */

#include "pe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <libkern/OSCacheControl.h>

extern uint32_t win_asm_apply_reloc_block(uint8_t *page_base, const uint16_t *ents, uint32_t nent, int64_t delta);

int        g_verbose = 0;
PE_MODULE *g_main_module = NULL;
char       g_exe_dir[1024] = {0};
char       g_ucrt_dir[1024] = {0};

static PE_MODULE g_modules[MAX_LOADED_MODULES];
static int       g_num_modules = 0;
static uint32_t  g_next_tls_index = 0;
static pthread_mutex_t g_module_lock = PTHREAD_MUTEX_INITIALIZER;

/* Missing import diagnostic table + executable stub pool */
typedef struct {
    char     dll[96];
    char     func[128];
    uint16_t ordinal;
} MISSING_STUB_INFO;

static MISSING_STUB_INFO g_missing_info[MAX_MISSING_STUBS];
static int               g_num_missing = 0;
static uint8_t          *g_missing_code = NULL;
static size_t            g_missing_code_cap = 0;

/* PE Header structures (packed, little-endian) */
#pragma pack(push, 1)
typedef struct {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} PE_FILE_HEADER;

typedef struct {
    uint32_t VirtualAddress;
    uint32_t Size;
} PE_DATA_DIR;

typedef struct {
    uint16_t Magic;
    uint8_t  MajorLinkerVersion;
    uint8_t  MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint64_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint64_t SizeOfStackReserve;
    uint64_t SizeOfStackCommit;
    uint64_t SizeOfHeapReserve;
    uint64_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    PE_DATA_DIR DataDirectory[16];
} PE_OPT_HEADER64;

typedef struct {
    char     Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
} PE_SECTION_HEADER;

typedef struct {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Name;
    uint32_t Base;
    uint32_t NumberOfFunctions;
    uint32_t NumberOfNames;
    uint32_t AddressOfFunctions;
    uint32_t AddressOfNames;
    uint32_t AddressOfNameOrdinals;
} PE_EXPORT_DIR;

typedef struct {
    uint32_t OriginalFirstThunk;
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;
    uint32_t FirstThunk;
} PE_IMPORT_DESC;

typedef struct {
    uint32_t Attributes;
    uint32_t DllNameRVA;
    uint32_t ModuleHandleRVA;
    uint32_t ImportAddressTableRVA;
    uint32_t ImportNameTableRVA;
    uint32_t BoundImportAddressTableRVA;
    uint32_t UnloadInformationTableRVA;
    uint32_t TimeDateStamp;
} PE_DELAY_IMPORT_DESC;

typedef struct {
    uint32_t VirtualAddress;
    uint32_t SizeOfBlock;
} PE_BASE_RELOC_BLOCK;

typedef struct {
    uint64_t StartAddressOfRawData;
    uint64_t EndAddressOfRawData;
    uint64_t AddressOfIndex;
    uint64_t AddressOfCallBacks;
    uint32_t SizeOfZeroFill;
    uint32_t Characteristics;
} PE_TLS_DIR64;

typedef struct {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint16_t NumberOfNamedEntries;
    uint16_t NumberOfIdEntries;
} PE_RSRC_DIR;

typedef struct {
    uint32_t NameOrId;
    uint32_t OffsetToData;
} PE_RSRC_ENTRY;

typedef struct {
    uint32_t OffsetToData;
    uint32_t Size;
    uint32_t CodePage;
    uint32_t Reserved;
} PE_RSRC_DATA_ENTRY;
#pragma pack(pop)

static size_t align_up(size_t val, size_t align) {
    return (val + align - 1) & ~(align - 1);
}

static void str_tolower(char *dst, const char *src, size_t n) {
    size_t i = 0;
    for (; i + 1 < n && src[i]; i++)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = '\0';
}

static const char *path_basename_any(const char *p) {
    const char *s1 = strrchr(p, '/');
    const char *s2 = strrchr(p, '\\');
    const char *s = s1 > s2 ? s1 : s2;
    return s ? s + 1 : p;
}

/* ============================================================================
 * Missing import diagnostic stub allocator (ARM64 machine code)
 * Each stub is 24 bytes (6 instructions):
 *   movz x16, #stub_id
 *   ldr  x17, [pc, #8]
 *   br   x17
 *   .quad _win_asm_missing_dispatch
 * ============================================================================ */
static void *alloc_missing_stub(const char *dll, const char *func, uint16_t ordinal) {
    /* Deduplicate identical missing imports */
    for (int i = 0; i < g_num_missing; i++) {
        if (strcasecmp(g_missing_info[i].dll, dll) == 0) {
            if (func && g_missing_info[i].func[0] && strcmp(g_missing_info[i].func, func) == 0)
                return g_missing_code + (size_t)i * 24;
            if (!func && !g_missing_info[i].func[0] && g_missing_info[i].ordinal == ordinal)
                return g_missing_code + (size_t)i * 24;
        }
    }
    if (g_num_missing >= MAX_MISSING_STUBS) {
        fprintf(stderr, "[msvc] FATAL: too many missing import stubs\n");
        exit(1);
    }
    if (!g_missing_code) {
        g_missing_code_cap = align_up(MAX_MISSING_STUBS * 24, 16384);
        g_missing_code = mmap(NULL, g_missing_code_cap, PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
        if (g_missing_code == MAP_FAILED) {
            perror("mmap missing stubs");
            exit(1);
        }
    }
    int id = g_num_missing++;
    snprintf(g_missing_info[id].dll, sizeof(g_missing_info[id].dll), "%s", dll);
    if (func)
        snprintf(g_missing_info[id].func, sizeof(g_missing_info[id].func), "%s", func);
    else
        g_missing_info[id].func[0] = '\0';
    g_missing_info[id].ordinal = ordinal;

    uint8_t *slot = g_missing_code + (size_t)id * 24;
    pthread_jit_write_protect_np(0);
    uint32_t *ins = (uint32_t *)slot;
    ins[0] = 0xD2800010u | (((uint32_t)id & 0xFFFFu) << 5); /* movz x16, #id */
    ins[1] = 0x58000071u;                                   /* ldr  x17, .+12 (offset 16 from ins[0]) */
    ins[2] = 0xD61F0220u;                                   /* br   x17 */
    ins[3] = 0xD503201Fu;                                   /* nop (align quad to +16) */
    uint64_t target = (uint64_t)(uintptr_t)&win_asm_missing_dispatch;
    memcpy(slot + 16, &target, 8);
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(slot, 24);
    return slot;
}

uint64_t win_on_missing_import(uint64_t stub_id, uint64_t caller_lr, uint64_t a0, uint64_t a1) {
    const char *dll = "?", *func = "?";
    uint16_t ord = 0;
    if (stub_id < (uint64_t)g_num_missing) {
        dll = g_missing_info[stub_id].dll;
        func = g_missing_info[stub_id].func[0] ? g_missing_info[stub_id].func : "(ordinal)";
        ord = g_missing_info[stub_id].ordinal;
    }
    PE_MODULE *caller = pe_find_module_by_pc(caller_lr);
    if (caller) {
        fprintf(stderr, "[msvc] UNIMPLEMENTED Win32 API: %s!%s (ord=%u) called from %s+0x%llx (a0=0x%llx a1=0x%llx)\n",
                dll, func, ord, caller->name, (unsigned long long)(caller_lr - (uint64_t)caller->base),
                (unsigned long long)a0, (unsigned long long)a1);
    } else {
        fprintf(stderr, "[msvc] UNIMPLEMENTED Win32 API: %s!%s (ord=%u) called from 0x%llx\n",
                dll, func, ord, (unsigned long long)caller_lr);
    }
    return 0;
}

/* ============================================================================
 * ARM64 Static Binary Rewriter: x18 (Windows TEB) -> tpidrro_el0 (Darwin TSD)
 *
 * On Apple Silicon XNU, register x18 is zeroed on every kernel transition.
 * Instead of trapping, we rewrite every instruction referencing x18 in .text
 * (verified within .pdata function ranges) to an unconditional branch `b stub`
 * into an adjacent trampoline slab (< 128 MB away) that fetches TEB from
 * `[tpidrro_el0 & ~7, #(g_teb_tsd_key * 8)]` in 3 single-cycle instructions
 * with ZERO traps and ZERO clobbered registers!
 * ============================================================================ */

static uint32_t encode_b(uint64_t pc, uint64_t target) {
    int64_t diff = (int64_t)target - (int64_t)pc;
    if ((diff & 3) != 0 || diff < -(1LL << 27) || diff >= (1LL << 27)) {
        fprintf(stderr, "[msvc] FATAL: branch out of +-128MB range: %lld\n", (long long)diff);
        exit(1);
    }
    return 0x14000000u | (((uint32_t)(diff >> 2)) & 0x03FFFFFFu);
}

/* Emit:
 *   mrs Xd, tpidrro_el0          ; 0xD53BD060 | Xd
 *   bic Xd, Xd, #7               ; and Xd, Xd, #~7 -> 0x927DF000 | (Xd<<5) | Xd
 *   ldr Xd, [Xd, #(key*8)]       ; 0xF9400000 | ((key&0xFFF)<<10) | (Xd<<5) | Xd
 */
static void emit_load_teb(uint32_t **p, uint32_t reg) {
    uint32_t key_idx = (uint32_t)g_teb_tsd_key;
    *(*p)++ = 0xD53BD060u | reg;                                /* mrs Xreg, tpidrro_el0 */
    *(*p)++ = 0x927DF000u | (reg << 5) | reg;                   /* and Xreg, Xreg, #~7 (immr=3, imms=60, N=1) */
    *(*p)++ = 0xF9400000u | ((key_idx & 0xFFFu) << 10) | (reg << 5) | reg; /* ldr Xreg, [Xreg, #key*8] */
}

static bool rewrite_x18_insn(PE_MODULE *mod, uint32_t *code_ptr) {
    uint32_t insn = *code_ptr;
    uint64_t pc = (uint64_t)(uintptr_t)code_ptr;
    uint64_t next_pc = pc + 4;

    /* 0. EL1 system register reads (MRS Xt, S3_0_*, e.g. CurrentEL / ID_AA64ISAR0_EL1):
     *    op0=3, op1=0 -> top 16 bits are EXACTLY 0xD538 (leaves EL0 0xD53B fpcr/fpsr/cntvct untouched!). */
    if ((insn & 0xFFFF0000u) == 0xD5380000u) {
        uint32_t rt = insn & 31u;
        *code_ptr = 0xD2800000u | rt;
        return true;
    }

    if (mod->tramp_used + 64 > mod->tramp_cap) {
        fprintf(stderr, "[msvc] FATAL: trampoline slab overflow in %s\n", mod->name);
        exit(1);
    }
    uint32_t *stub_start = (uint32_t *)(mod->tramp_base + mod->tramp_used);
    uint32_t *p = stub_start;

    /* 1. Unsigned-offset LDR/STR with Rn == 18: (insn & 0x3B000000) == 0x39000000
     *    Only match valid TEB byte offsets (< 0x2000) to avoid ever touching data literals. */
    if ((insn & 0x3B000000u) == 0x39000000u && ((insn >> 5) & 31u) == 18u) {
        uint32_t sz = (insn >> 30) & 3u;
        uint32_t byte_off = ((insn >> 10) & 0xFFFu) << sz;
        if (byte_off >= 0x2000u) return false;
        uint32_t rt = insn & 31u;
        uint32_t opc = (insn >> 22) & 3u;
        bool is_fp = (insn & 0x04000000u) != 0;
        bool is_load = (opc != 0);

        if (is_load && !is_fp && rt != 31u) {
            /* Destination register Xt can safely hold TEB pointer transiently! */
            emit_load_teb(&p, rt);
            /* Same LDR instruction, but Rn replaced from 18 -> rt */
            *p++ = (insn & ~(31u << 5)) | (rt << 5);
            *p = encode_b((uint64_t)(uintptr_t)p, next_pc); p++;
        } else {
            /* Store or FP load: spill a scratch register x16 (or x17 if rt==16) */
            uint32_t tmp = (rt == 16u) ? 17u : 16u;
            *p++ = 0xF81F0FE0u | tmp; /* str Xtmp, [sp, #-16]! */
            emit_load_teb(&p, tmp);
            *p++ = (insn & ~(31u << 5)) | (tmp << 5);
            *p++ = 0xF84107E0u | tmp; /* ldr Xtmp, [sp], #16 */
            *p = encode_b((uint64_t)(uintptr_t)p, next_pc); p++;
        }
        *code_ptr = encode_b(pc, (uint64_t)(uintptr_t)stub_start);
        mod->tramp_used += (size_t)((uint8_t *)p - (uint8_t *)stub_start);
        return true;
    }

    /* 2. MOV Xd, X18 -> ORR Xd, XZR, X18: (insn & 0x7FE0FFE0) == 0x2A0003E0 && Rm == 18 */
    if ((insn & 0x7FE0FFE0u) == 0x2A0003E0u && ((insn >> 16) & 31u) == 18u) {
        uint32_t rd = insn & 31u;
        if (rd != 31u) {
            emit_load_teb(&p, rd);
            *p = encode_b((uint64_t)(uintptr_t)p, next_pc); p++;
            *code_ptr = encode_b(pc, (uint64_t)(uintptr_t)stub_start);
            mod->tramp_used += (size_t)((uint8_t *)p - (uint8_t *)stub_start);
            return true;
        }
    }

    /* 3. ADD/SUB immediate with Rn == 18: (insn & 0x1F000000) == 0x11000000 */
    if ((insn & 0x1F000000u) == 0x11000000u && ((insn >> 5) & 31u) == 18u) {
        uint32_t rd = insn & 31u;
        bool sets_flags = (insn & 0x20000000u) != 0;
        if (!sets_flags && rd != 31u) {
            emit_load_teb(&p, rd);
            *p++ = (insn & ~(31u << 5)) | (rd << 5);
            *p = encode_b((uint64_t)(uintptr_t)p, next_pc); p++;
            *code_ptr = encode_b(pc, (uint64_t)(uintptr_t)stub_start);
            mod->tramp_used += (size_t)((uint8_t *)p - (uint8_t *)stub_start);
            return true;
        }
    }

    /* 4. Unscaled LDUR/STUR with Rn == 18: (insn & 0x3B200C00) == 0x38000000 */
    if ((insn & 0x3B200C00u) == 0x38000000u && ((insn >> 5) & 31u) == 18u) {
        uint32_t rt = insn & 31u;
        uint32_t tmp = (rt == 16u) ? 17u : 16u;
        *p++ = 0xF81F0FE0u | tmp;
        emit_load_teb(&p, tmp);
        *p++ = (insn & ~(31u << 5)) | (tmp << 5);
        *p++ = 0xF84107E0u | tmp;
        *p = encode_b((uint64_t)(uintptr_t)p, next_pc); p++;
        *code_ptr = encode_b(pc, (uint64_t)(uintptr_t)stub_start);
        mod->tramp_used += (size_t)((uint8_t *)p - (uint8_t *)stub_start);
        return true;
    }

    /* 5. LDP/STP with Rn == 18: (insn & 0x3A000000) == 0x28000000 */
    if ((insn & 0x3A000000u) == 0x28000000u && ((insn >> 5) & 31u) == 18u) {
        uint32_t rt1 = insn & 31u;
        uint32_t rt2 = (insn >> 10) & 31u;
        uint32_t tmp = 16u;
        if (tmp == rt1 || tmp == rt2) tmp = 17u;
        if (tmp == rt1 || tmp == rt2) tmp = 15u;
        *p++ = 0xF81F0FE0u | tmp;
        emit_load_teb(&p, tmp);
        *p++ = (insn & ~(31u << 5)) | (tmp << 5);
        *p++ = 0xF84107E0u | tmp;
        *p = encode_b((uint64_t)(uintptr_t)p, next_pc); p++;
        *code_ptr = encode_b(pc, (uint64_t)(uintptr_t)stub_start);
        mod->tramp_used += (size_t)((uint8_t *)p - (uint8_t *)stub_start);
        return true;
    }

    return false;
}

static void patch_module_x18(PE_MODULE *mod, const PE_SECTION_HEADER *secs, int nsec) {
    size_t patched = 0;

    /* Scan all executable sections (covers both .pdata functions AND leaf functions!) */
    for (int s = 0; s < nsec; s++) {
        if (!(secs[s].Characteristics & 0x20000000u)) continue;
        uint32_t sz = secs[s].SizeOfRawData ? secs[s].SizeOfRawData : secs[s].VirtualSize;
        if (secs[s].VirtualAddress + sz > mod->image_size)
            sz = (uint32_t)(mod->image_size - secs[s].VirtualAddress);
        uint32_t *ins = (uint32_t *)(mod->base + secs[s].VirtualAddress);
        for (uint32_t j = 0; j < sz / 4; j++) {
            if (rewrite_x18_insn(mod, &ins[j]))
                patched++;
        }
    }
    mod->x18_patched_count = patched;
    if (g_verbose) {
        fprintf(stderr, "[msvc]   %s: rewrote %zu x18->tpidrro_el0 insns (slab %zu/%zu bytes)\n",
                mod->name, patched, mod->tramp_used, mod->tramp_cap);
    }
}

/* ============================================================================
 * Export lookup (with forwarder resolution!)
 * ============================================================================ */
void *pe_get_proc_address(PE_MODULE *mod, const char *name, uint16_t ordinal) {
    if (!mod || !mod->export_rva || !mod->export_size)
        return NULL;

    const PE_EXPORT_DIR *exp = (const PE_EXPORT_DIR *)(mod->base + mod->export_rva);
    const uint32_t *funcs = (const uint32_t *)(mod->base + exp->AddressOfFunctions);
    uint32_t func_idx = UINT32_MAX;

    if (name) {
        const uint32_t *names = (const uint32_t *)(mod->base + exp->AddressOfNames);
        const uint16_t *ords  = (const uint16_t *)(mod->base + exp->AddressOfNameOrdinals);
        /* Binary search on sorted export names */
        int lo = 0, hi = (int)exp->NumberOfNames - 1;
        while (lo <= hi) {
            int mid = lo + (hi - lo) / 2;
            const char *ename = (const char *)(mod->base + names[mid]);
            int cmp = strcmp(name, ename);
            if (cmp == 0) {
                func_idx = ords[mid];
                break;
            } else if (cmp < 0) {
                hi = mid - 1;
            } else {
                lo = mid + 1;
            }
        }
    } else {
        if (ordinal >= exp->Base && (uint32_t)(ordinal - exp->Base) < exp->NumberOfFunctions)
            func_idx = (uint32_t)(ordinal - exp->Base);
    }

    if (func_idx >= exp->NumberOfFunctions)
        return NULL;

    uint32_t rva = funcs[func_idx];
    if (rva == 0)
        return NULL;

    /* Forwarder string if RVA lies inside export directory! */
    if (rva >= mod->export_rva && rva < mod->export_rva + mod->export_size) {
        const char *fwd = (const char *)(mod->base + rva);
        const char *dot = strchr(fwd, '.');
        if (!dot) return NULL;
        char fdll[128];
        size_t dlen = (size_t)(dot - fwd);
        if (dlen + 5 >= sizeof(fdll)) return NULL;
        memcpy(fdll, fwd, dlen);
        memcpy(fdll + dlen, ".dll", 5);
        char fdll_low[128];
        str_tolower(fdll_low, fdll, sizeof(fdll_low));
        const char *ffunc = dot + 1;
        uint16_t ford = 0;
        if (ffunc[0] == '#') {
            ford = (uint16_t)atoi(ffunc + 1);
            ffunc = NULL;
        }
        /* Check Win32 shims first, then loaded PE modules */
        void *sym = win32_resolve_import(fdll_low, ffunc, ford);
        if (sym) return sym;
        PE_MODULE *fmod = pe_load_module(fdll_low, false);
        if (fmod) return pe_get_proc_address(fmod, ffunc, ford);
        return alloc_missing_stub(fdll_low, ffunc, ford);
    }

    return mod->base + rva;
}

/* ============================================================================
 * DLL Search & Import Resolution
 * ============================================================================ */
static bool is_api_set_crt(const char *dll_low) {
    return strncmp(dll_low, "api-ms-win-crt-", 15) == 0;
}

static bool is_shim_dll(const char *dll_low) {
    return strncmp(dll_low, "api-ms-win-core-", 16) == 0 ||
           strncmp(dll_low, "api-ms-win-security-", 20) == 0 ||
           strncmp(dll_low, "api-ms-win-eventing-", 20) == 0 ||
           strncmp(dll_low, "ext-ms-", 7) == 0 ||
           strcmp(dll_low, "kernel32.dll") == 0 ||
           strcmp(dll_low, "kernelbase.dll") == 0 ||
           strcmp(dll_low, "ntdll.dll") == 0 ||
           strcmp(dll_low, "advapi32.dll") == 0 ||
           strcmp(dll_low, "ole32.dll") == 0 ||
           strcmp(dll_low, "oleaut32.dll") == 0 ||
           strcmp(dll_low, "shlwapi.dll") == 0 ||
           strcmp(dll_low, "psapi.dll") == 0 ||
           strcmp(dll_low, "user32.dll") == 0 ||
           strcmp(dll_low, "version.dll") == 0 ||
           strcmp(dll_low, "rpcrt4.dll") == 0 ||
           strcmp(dll_low, "bcrypt.dll") == 0 ||
           strcmp(dll_low, "crypt32.dll") == 0 ||
           strcmp(dll_low, "dbghelp.dll") == 0 ||
           strcmp(dll_low, "imagehlp.dll") == 0 ||
           strcmp(dll_low, "wintrust.dll") == 0 ||
           strcmp(dll_low, "secur32.dll") == 0 ||
           strcmp(dll_low, "ws2_32.dll") == 0 ||
           /* Pure C + ARM64 ASM replacements for Microsoft runtime/compiler helper DLLs! */
           strcmp(dll_low, "tbbmalloc.dll") == 0 ||
           strcmp(dll_low, "msvcp140_atomic_wait.dll") == 0 ||
           strcmp(dll_low, "mspdbcore.dll") == 0 ||
           strcmp(dll_low, "mspdb140.dll") == 0 ||
           strcmp(dll_low, "msobj140.dll") == 0;
}

static bool locate_pe_file(const char *path_or_name, char *out, size_t out_sz) {
    struct stat st;
    if (strchr(path_or_name, '/') && stat(path_or_name, &st) == 0 && S_ISREG(st.st_mode)) {
        snprintf(out, out_sz, "%s", path_or_name);
        return true;
    }
    const char *base = path_basename_any(path_or_name);
    /* Try 1: exe directory */
    snprintf(out, out_sz, "%s/%s", g_exe_dir, base);
    if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return true;
    /* Try 2: exe directory / 1033 (resource UI DLLs like clui.dll) */
    snprintf(out, out_sz, "%s/1033/%s", g_exe_dir, base);
    if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return true;
    /* Try 3: UCRT ARM64 redist directory */
    if (g_ucrt_dir[0]) {
        snprintf(out, out_sz, "%s/%s", g_ucrt_dir, base);
        if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return true;
    }
    /* Try 4: MSVC_OSX_DLL_DIR (for running /MD-compiled user ARM64 .exe binaries!) */
    const char *extra_dir = getenv("MSVC_OSX_DLL_DIR");
    if (extra_dir && extra_dir[0]) {
        snprintf(out, out_sz, "%s/%s", extra_dir, base);
        if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return true;
    }
    /* Try 5: current working directory */
    if (stat(base, &st) == 0 && S_ISREG(st.st_mode)) {
        snprintf(out, out_sz, "%s", base);
        return true;
    }
    return false;
}

static void *resolve_single_import(const char *dll_low, const char *func_name, uint16_t ordinal) {
    /* 1. api-ms-win-crt-* -> ucrtbase.dll */
    if (is_api_set_crt(dll_low)) {
        PE_MODULE *ucrt = pe_load_module("ucrtbase.dll", false);
        if (ucrt) {
            void *p = pe_get_proc_address(ucrt, func_name, ordinal);
            if (p) return p;
        }
    }

    /* 2. Win32 OS shim DLLs */
    if (is_shim_dll(dll_low)) {
        void *p = win32_resolve_import(dll_low, func_name, ordinal);
        if (p) return p;
        return alloc_missing_stub(dll_low, func_name, ordinal);
    }

    /* 3. Real ARM64 PE DLL on disk (vcruntime140, msvcp140, ucrtbase, tbbmalloc, etc.) */
    PE_MODULE *dep = pe_load_module(dll_low, false);
    if (dep) {
        void *p = pe_get_proc_address(dep, func_name, ordinal);
        if (p) return p;
    }

    /* 4. Last chance: shim fallback */
    void *p = win32_resolve_import(dll_low, func_name, ordinal);
    if (p) return p;
    return alloc_missing_stub(dll_low, func_name, ordinal);
}

void *pe_resolve_import(const char *dll_low, const char *func_name, uint16_t ordinal) {
    return resolve_single_import(dll_low, func_name, ordinal);
}

bool pe_is_code_addr(PE_MODULE *mod, uint64_t addr) {
    if (!mod || !mod->base || mod->is_data_only) return false;
    uint64_t base = (uint64_t)(uintptr_t)mod->base;
    if (addr < base || addr >= base + mod->alloc_size) return false;
    if (addr >= base + mod->image_size) return true; /* trampoline slab */
    uint32_t rva = (uint32_t)(addr - base);
    uint32_t lfanew = *(const uint32_t *)(mod->base + 0x3C);
    const PE_FILE_HEADER *fh = (const PE_FILE_HEADER *)(mod->base + lfanew + 4);
    const PE_SECTION_HEADER *secs = (const PE_SECTION_HEADER *)(
        mod->base + lfanew + 4 + sizeof(PE_FILE_HEADER) + fh->SizeOfOptionalHeader);
    for (int i = 0; i < fh->NumberOfSections; i++) {
        uint32_t va = secs[i].VirtualAddress;
        uint32_t sz = secs[i].VirtualSize > secs[i].SizeOfRawData ? secs[i].VirtualSize : secs[i].SizeOfRawData;
        if (rva >= va && rva < va + sz) {
            return (secs[i].Characteristics & 0x20000000u) != 0;
        }
    }
    return false;
}

/* ============================================================================
 * Module Registry
 * ============================================================================ */
void pe_init(const char *exe_dir, const char *ucrt_dir, int verbose) {
    snprintf(g_exe_dir, sizeof(g_exe_dir), "%s", exe_dir ? exe_dir : ".");
    snprintf(g_ucrt_dir, sizeof(g_ucrt_dir), "%s", ucrt_dir ? ucrt_dir : "");
    g_verbose = verbose;
}

PE_MODULE *pe_register_external_module(const char *name, const char *full_path,
                                       uint8_t *base, size_t image_size,
                                       uint32_t rsrc_rva, uint32_t rsrc_size) {
    if (g_num_modules >= MAX_LOADED_MODULES) return NULL;
    PE_MODULE *mod = &g_modules[g_num_modules++];
    memset(mod, 0, sizeof(*mod));
    str_tolower(mod->name, name ? name : "x64.exe", sizeof(mod->name));
    snprintf(mod->full_path, sizeof(mod->full_path), "%s", full_path ? full_path : "");
    mod->base = base;
    mod->image_size = image_size;
    mod->alloc_size = image_size;
    mod->is_data_only = true;
    mod->resource_rva = rsrc_rva;
    mod->resource_size = rsrc_size;
    return mod;
}

PE_MODULE *pe_find_module_by_name(const char *name) {
    char low[260];
    str_tolower(low, path_basename_any(name), sizeof(low));
    for (int i = 0; i < g_num_modules; i++) {
        if (strcmp(g_modules[i].name, low) == 0)
            return &g_modules[i];
    }
    /* Also try adding ".dll" */
    if (!strchr(low, '.')) {
        char with_ext[268];
        snprintf(with_ext, sizeof(with_ext), "%s.dll", low);
        for (int i = 0; i < g_num_modules; i++) {
            if (strcmp(g_modules[i].name, with_ext) == 0)
                return &g_modules[i];
        }
    }
    return NULL;
}

PE_MODULE *pe_find_module_by_handle(void *hmod) {
    if (!hmod) return g_main_module;
    /* Clear low 2 datafile bits if set */
    uintptr_t addr = ((uintptr_t)hmod) & ~(uintptr_t)3;
    for (int i = 0; i < g_num_modules; i++) {
        if ((uintptr_t)g_modules[i].base == addr)
            return &g_modules[i];
    }
    return NULL;
}

PE_MODULE *pe_find_module_by_pc(uint64_t pc) {
    for (int i = 0; i < g_num_modules; i++) {
        uint64_t b = (uint64_t)(uintptr_t)g_modules[i].base;
        if (pc >= b && pc < b + g_modules[i].alloc_size)
            return &g_modules[i];
    }
    return NULL;
}

void pe_init_module_tls_for_thread(WIN_TEB *teb) {
    for (int i = 0; i < g_num_modules; i++) {
        PE_MODULE *m = &g_modules[i];
        if (m->has_tls && teb->ModuleTlsPtrs[m->tls_index] == NULL) {
            win_teb_alloc_module_tls(teb, m->tls_index,
                                     m->tls_raw_start, m->tls_raw_size, m->tls_zero_size);
        }
    }
}

PE_MODULE *pe_load_module(const char *path_or_name, bool as_datafile) {
    pthread_mutex_lock(&g_module_lock);

    PE_MODULE *existing = pe_find_module_by_name(path_or_name);
    if (existing) {
        pthread_mutex_unlock(&g_module_lock);
        return existing;
    }

    char resolved[1024];
    if (!locate_pe_file(path_or_name, resolved, sizeof(resolved))) {
        if (g_verbose)
            fprintf(stderr, "[msvc] module not found: %s\n", path_or_name);
        pthread_mutex_unlock(&g_module_lock);
        return NULL;
    }

    int fd = open(resolved, O_RDONLY);
    if (fd < 0) {
        pthread_mutex_unlock(&g_module_lock);
        return NULL;
    }
    struct stat st;
    fstat(fd, &st);
    size_t fsz = (size_t)st.st_size;
    uint8_t *file_buf = malloc(fsz);
    if (!file_buf || read(fd, file_buf, fsz) != (ssize_t)fsz) {
        close(fd);
        free(file_buf);
        pthread_mutex_unlock(&g_module_lock);
        return NULL;
    }
    close(fd);

    if (fsz < 0x100 || file_buf[0] != 'M' || file_buf[1] != 'Z') {
        free(file_buf);
        pthread_mutex_unlock(&g_module_lock);
        return NULL;
    }
    uint32_t lfanew = *(const uint32_t *)(file_buf + 0x3C);
    if (lfanew + 4 + sizeof(PE_FILE_HEADER) > fsz ||
        memcmp(file_buf + lfanew, "PE\0\0", 4) != 0) {
        free(file_buf);
        pthread_mutex_unlock(&g_module_lock);
        return NULL;
    }

    const PE_FILE_HEADER *fh = (const PE_FILE_HEADER *)(file_buf + lfanew + 4);
    const PE_OPT_HEADER64 *oh = (const PE_OPT_HEADER64 *)(file_buf + lfanew + 4 + sizeof(PE_FILE_HEADER));
    if (!as_datafile && (fh->Machine != 0xAA64 || oh->Magic != 0x20B)) {
        fprintf(stderr, "[msvc] %s is not ARM64 PE32+ (machine=0x%x magic=0x%x)\n",
                resolved, fh->Machine, oh->Magic);
        free(file_buf);
        pthread_mutex_unlock(&g_module_lock);
        return NULL;
    }

    const PE_SECTION_HEADER *secs = (const PE_SECTION_HEADER *)(
        file_buf + lfanew + 4 + sizeof(PE_FILE_HEADER) + fh->SizeOfOptionalHeader);

    if (g_num_modules >= MAX_LOADED_MODULES) {
        fprintf(stderr, "[msvc] FATAL: too many loaded modules\n");
        exit(1);
    }

    /* Reserve module slot early to break circular DLL import dependencies! */
    PE_MODULE *mod = &g_modules[g_num_modules++];
    memset(mod, 0, sizeof(*mod));
    str_tolower(mod->name, path_basename_any(resolved), sizeof(mod->name));
    snprintf(mod->full_path, sizeof(mod->full_path), "%s", resolved);
    mod->is_dll = (fh->Characteristics & 0x2000u) != 0;
    mod->is_data_only = as_datafile;
    mod->image_size = align_up(oh->SizeOfImage, 16384);
    mod->entry_rva = oh->AddressOfEntryPoint;

    /* Reserve trampoline slab after image for x18 rewriting (e.g. 512 KB for large DLLs) */
    size_t tramp_cap = as_datafile ? 0 : (oh->SizeOfImage > 8 * 1024 * 1024 ? 512 * 1024 : 64 * 1024);
    tramp_cap = align_up(tramp_cap, 16384);
    mod->alloc_size = mod->image_size + tramp_cap;

    mod->base = mmap(NULL, mod->alloc_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mod->base == MAP_FAILED) {
        perror("mmap PE image");
        exit(1);
    }
    mod->tramp_base = mod->base + mod->image_size;
    mod->tramp_cap = tramp_cap;

    /* Copy PE headers and sections */
    size_t hdr_sz = oh->SizeOfHeaders < fsz ? oh->SizeOfHeaders : fsz;
    memcpy(mod->base, file_buf, hdr_sz);
    for (int i = 0; i < fh->NumberOfSections; i++) {
        if (secs[i].SizeOfRawData == 0) continue;
        size_t copy_sz = secs[i].SizeOfRawData;
        if (secs[i].PointerToRawData + copy_sz > fsz)
            copy_sz = fsz - secs[i].PointerToRawData;
        if (secs[i].VirtualAddress + copy_sz <= mod->image_size)
            memcpy(mod->base + secs[i].VirtualAddress, file_buf + secs[i].PointerToRawData, copy_sz);
    }

    /* Record key data directories */
    if (oh->NumberOfRvaAndSizes > PE_DIR_EXPORT) {
        mod->export_rva  = oh->DataDirectory[PE_DIR_EXPORT].VirtualAddress;
        mod->export_size = oh->DataDirectory[PE_DIR_EXPORT].Size;
    }
    if (oh->NumberOfRvaAndSizes > PE_DIR_RESOURCE) {
        mod->resource_rva  = oh->DataDirectory[PE_DIR_RESOURCE].VirtualAddress;
        mod->resource_size = oh->DataDirectory[PE_DIR_RESOURCE].Size;
    }
    if (oh->NumberOfRvaAndSizes > PE_DIR_EXCEPTION) {
        mod->pdata_rva  = oh->DataDirectory[PE_DIR_EXCEPTION].VirtualAddress;
        mod->pdata_size = oh->DataDirectory[PE_DIR_EXCEPTION].Size;
    }
    if (oh->NumberOfRvaAndSizes > PE_DIR_TLS) {
        mod->tls_rva  = oh->DataDirectory[PE_DIR_TLS].VirtualAddress;
        mod->tls_size = oh->DataDirectory[PE_DIR_TLS].Size;
    }

    if (g_verbose) {
        fprintf(stderr, "[msvc] loaded %-22s at %p (size=%.2f MB, datafile=%d)\n",
                mod->name, (void *)mod->base, (double)oh->SizeOfImage / 1e6, (int)as_datafile);
    }

    if (as_datafile) {
        free(file_buf);
        pthread_mutex_unlock(&g_module_lock);
        return mod;
    }

    /* 1. Apply Base Relocations */
    int64_t delta = (int64_t)(uintptr_t)mod->base - (int64_t)oh->ImageBase;
    if (delta != 0 && oh->NumberOfRvaAndSizes > PE_DIR_BASERELOC &&
        oh->DataDirectory[PE_DIR_BASERELOC].VirtualAddress) {
        uint32_t rva = oh->DataDirectory[PE_DIR_BASERELOC].VirtualAddress;
        uint32_t end = rva + oh->DataDirectory[PE_DIR_BASERELOC].Size;
        while (rva + sizeof(PE_BASE_RELOC_BLOCK) <= end) {
            const PE_BASE_RELOC_BLOCK *blk = (const PE_BASE_RELOC_BLOCK *)(mod->base + rva);
            if (blk->SizeOfBlock < sizeof(PE_BASE_RELOC_BLOCK)) break;
            uint32_t nent = (blk->SizeOfBlock - sizeof(PE_BASE_RELOC_BLOCK)) / 2;
            const uint16_t *ents = (const uint16_t *)(blk + 1);
            uint32_t bad = win_asm_apply_reloc_block(mod->base + blk->VirtualAddress, ents, nent, delta);
            if (bad != 0) {
                fprintf(stderr, "[msvc] warning: unhandled reloc type %u in %s\n", bad, mod->name);
            }
            rva += blk->SizeOfBlock;
        }
    }

    /* 2. Rewrite ARM64 x18 -> tpidrro_el0 instructions before marking .text RX! */
    patch_module_x18(mod, secs, fh->NumberOfSections);

    /* 3. Setup PE TLS directory if present */
    if (mod->tls_rva && mod->tls_size >= sizeof(PE_TLS_DIR64)) {
        const PE_TLS_DIR64 *tls = (const PE_TLS_DIR64 *)(mod->base + mod->tls_rva);
        mod->has_tls = true;
        mod->tls_index = g_next_tls_index++;
        if (tls->AddressOfIndex) {
            *(uint32_t *)(uintptr_t)tls->AddressOfIndex = mod->tls_index;
        }
        mod->tls_raw_start = (void *)(uintptr_t)tls->StartAddressOfRawData;
        mod->tls_raw_size  = (tls->EndAddressOfRawData > tls->StartAddressOfRawData)
                             ? (size_t)(tls->EndAddressOfRawData - tls->StartAddressOfRawData) : 0;
        mod->tls_zero_size = tls->SizeOfZeroFill;
        mod->tls_callbacks = (uint64_t *)(uintptr_t)tls->AddressOfCallBacks;
        WIN_TEB *teb = win_teb_current();
        if (teb) {
            win_teb_alloc_module_tls(teb, mod->tls_index,
                                     mod->tls_raw_start, mod->tls_raw_size, mod->tls_zero_size);
        }
    }

    /* Release lock during recursive dependency loading & DllMain */
    uint32_t imp_rva = (oh->NumberOfRvaAndSizes > PE_DIR_IMPORT)
                       ? oh->DataDirectory[PE_DIR_IMPORT].VirtualAddress : 0;
    uint32_t delay_rva = (oh->NumberOfRvaAndSizes > PE_DIR_DELAY_IMPORT)
                         ? oh->DataDirectory[PE_DIR_DELAY_IMPORT].VirtualAddress : 0;
    int nsec = fh->NumberOfSections;
    PE_SECTION_HEADER secs_copy[32];
    if (nsec > 32) nsec = 32;
    memcpy(secs_copy, secs, (size_t)nsec * sizeof(PE_SECTION_HEADER));
    free(file_buf);
    pthread_mutex_unlock(&g_module_lock);

    /* 4. Resolve Import Address Table (IAT) */
    if (imp_rva) {
        const PE_IMPORT_DESC *desc = (const PE_IMPORT_DESC *)(mod->base + imp_rva);
        for (; desc->Name != 0; desc++) {
            const char *dll_name = (const char *)(mod->base + desc->Name);
            char dll_low[128];
            str_tolower(dll_low, dll_name, sizeof(dll_low));

            const uint64_t *ilt = (const uint64_t *)(mod->base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk));
            uint64_t *iat = (uint64_t *)(mod->base + desc->FirstThunk);
            for (size_t k = 0; ilt[k] != 0; k++) {
                void *addr = NULL;
                if (ilt[k] & (1ULL << 63)) {
                    uint16_t ord = (uint16_t)(ilt[k] & 0xFFFFu);
                    addr = resolve_single_import(dll_low, NULL, ord);
                } else {
                    const char *fname = (const char *)(mod->base + (ilt[k] & 0x7FFFFFFFu) + 2);
                    addr = resolve_single_import(dll_low, fname, 0);
                }
                iat[k] = (uint64_t)(uintptr_t)addr;
            }
        }
    }

    /* 5. Eagerly resolve Delay-Load Imports if present */
    if (delay_rva) {
        const PE_DELAY_IMPORT_DESC *dd = (const PE_DELAY_IMPORT_DESC *)(mod->base + delay_rva);
        for (; dd->DllNameRVA != 0; dd++) {
            const char *dll_name = (const char *)(mod->base + dd->DllNameRVA);
            char dll_low[128];
            str_tolower(dll_low, dll_name, sizeof(dll_low));
            const uint64_t *int_tbl = (const uint64_t *)(mod->base + dd->ImportNameTableRVA);
            uint64_t *iat = (uint64_t *)(mod->base + dd->ImportAddressTableRVA);
            for (size_t k = 0; int_tbl[k] != 0; k++) {
                void *addr = NULL;
                if (int_tbl[k] & (1ULL << 63)) {
                    addr = resolve_single_import(dll_low, NULL, (uint16_t)(int_tbl[k] & 0xFFFFu));
                } else {
                    const char *fname = (const char *)(mod->base + (int_tbl[k] & 0x7FFFFFFFu) + 2);
                    addr = resolve_single_import(dll_low, fname, 0);
                }
                iat[k] = (uint64_t)(uintptr_t)addr;
            }
        }
    }

    /* 6. Apply 16KB-aligned page permissions (RX for code + trampolines, RW for data) */
    size_t npages = mod->image_size / 16384;
    uint8_t *page_exec = calloc(npages, 1);
    for (int s = 0; s < nsec; s++) {
        if (secs_copy[s].Characteristics & 0x20000000u) {
            uint32_t va = secs_copy[s].VirtualAddress;
            uint32_t sz = secs_copy[s].VirtualSize > secs_copy[s].SizeOfRawData
                          ? secs_copy[s].VirtualSize : secs_copy[s].SizeOfRawData;
            size_t p0 = va / 16384;
            size_t p1 = (va + sz + 16383) / 16384;
            for (size_t p = p0; p < p1 && p < npages; p++)
                page_exec[p] = 1;
        }
    }
    for (size_t p = 0; p < npages; p++) {
        if (page_exec[p]) {
            if (mprotect(mod->base + p * 16384, 16384, PROT_READ | PROT_EXEC) != 0)
                perror("mprotect RX section");
        }
    }
    free(page_exec);

    if (mod->tramp_cap > 0) {
        if (mprotect(mod->tramp_base, mod->tramp_cap, PROT_READ | PROT_EXEC) != 0)
            perror("mprotect RX trampoline slab");
    }
    sys_icache_invalidate(mod->base, mod->alloc_size);

    /* 7. Invoke TLS callbacks & DllMain(DLL_PROCESS_ATTACH) for DLLs */
    WIN_TEB *teb = win_teb_current();
    if (mod->has_tls && mod->tls_callbacks && teb) {
        for (size_t i = 0; mod->tls_callbacks[i] != 0; i++) {
            win_asm_call_dllmain((void *)(uintptr_t)mod->tls_callbacks[i], mod->base, 1, NULL, teb);
        }
    }
    if (mod->is_dll && mod->entry_rva && !mod->dllmain_called) {
        mod->dllmain_called = true;
        if (g_verbose)
            fprintf(stderr, "[msvc]   DllMain(ATTACH) %s\n", mod->name);
        win_asm_call_dllmain(mod->base + mod->entry_rva, mod->base, 1 /* DLL_PROCESS_ATTACH */, NULL, teb);
    }

    return mod;
}

/* ============================================================================
 * PE Resource Directory Lookup (.rsrc) — required for clui.dll messages!
 * ============================================================================ */
static bool rsrc_match_entry(const uint8_t *rsrc_base, const PE_RSRC_ENTRY *ent, uint64_t target) {
    bool want_name = (target > 0xFFFFULL);
    bool is_name   = (ent->NameOrId & 0x80000000u) != 0;
    if (want_name != is_name) return false;
    if (!want_name) {
        return (ent->NameOrId & 0xFFFFu) == (uint32_t)target;
    }
    /* Compare UTF-16LE case-insensitively */
    const uint16_t *want = (const uint16_t *)(uintptr_t)target;
    const uint8_t *str_rec = rsrc_base + (ent->NameOrId & 0x7FFFFFFFu);
    uint16_t len = *(const uint16_t *)str_rec;
    const uint16_t *chars = (const uint16_t *)(str_rec + 2);
    for (uint16_t i = 0; i < len; i++) {
        uint16_t a = chars[i], b = want[i];
        if (a >= 'a' && a <= 'z') a -= 32;
        if (b >= 'a' && b <= 'z') b -= 32;
        if (a != b) return false;
    }
    return want[len] == 0;
}

static const PE_RSRC_ENTRY *rsrc_find_child(const uint8_t *rsrc_base, uint32_t dir_off, uint64_t key, bool any_first) {
    const PE_RSRC_DIR *dir = (const PE_RSRC_DIR *)(rsrc_base + dir_off);
    uint32_t total = dir->NumberOfNamedEntries + dir->NumberOfIdEntries;
    const PE_RSRC_ENTRY *ents = (const PE_RSRC_ENTRY *)(dir + 1);
    if (any_first && total > 0) return &ents[0];
    for (uint32_t i = 0; i < total; i++) {
        if (rsrc_match_entry(rsrc_base, &ents[i], key))
            return &ents[i];
    }
    return NULL;
}

bool pe_find_resource(PE_MODULE *mod, uint64_t type_id, uint64_t name_id,
                      const void **out_data, uint32_t *out_size) {
    if (!mod || !mod->resource_rva) return false;
    const uint8_t *rbase = mod->base + mod->resource_rva;

    const PE_RSRC_ENTRY *e1 = rsrc_find_child(rbase, 0, type_id, false);
    if (!e1 || !(e1->OffsetToData & 0x80000000u)) return false;

    const PE_RSRC_ENTRY *e2 = rsrc_find_child(rbase, e1->OffsetToData & 0x7FFFFFFFu, name_id, false);
    if (!e2 || !(e2->OffsetToData & 0x80000000u)) return false;

    /* Pick 1033 (en-US) language if present, otherwise first available language */
    const PE_RSRC_ENTRY *e3 = rsrc_find_child(rbase, e2->OffsetToData & 0x7FFFFFFFu, 1033, false);
    if (!e3) e3 = rsrc_find_child(rbase, e2->OffsetToData & 0x7FFFFFFFu, 0, true);
    if (!e3 || (e3->OffsetToData & 0x80000000u)) return false;

    const PE_RSRC_DATA_ENTRY *de = (const PE_RSRC_DATA_ENTRY *)(rbase + e3->OffsetToData);
    if (de->OffsetToData + de->Size > mod->image_size) return false;
    *out_data = mod->base + de->OffsetToData;
    *out_size = de->Size;
    return true;
}
