/*
 * coff_linker.c — Native Apple Silicon Built-in PE32+ COFF Linker (x64 & ARM64),
 *                 COFF .lib Archiver (`msvc lib`), and PE/COFF Inspector (`msvc dumpbin`).
 *
 * ZERO link.exe, ZERO lib.exe, ZERO dumpbin.exe, ZERO Homebrew lld-link / LLVM dependencies!
 * Relocation kernels & import thunk machine-code emitters run in pure AArch64 assembly
 * (arm64_linker.S) with Apple Silicon hardware CRC32C symbol hashing (arm64_syscalls.S).
 */

#include "coff_linker.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <limits.h>
#include <time.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>

/* Built-in MSVC C++ symbol undecorator from msvc_demangle.c */
extern bool msvc_undecorate_symbol(const char *mangled, char *out, size_t out_sz);
extern void msvc_format_symbol(const char *mangled, char *out, size_t out_sz);

static double mono_now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static const char *short_path_name(const char *p) {
    if (!p) return "?";
    const char *s1 = strrchr(p, '/');
    const char *s2 = strrchr(p, '\\');
    const char *s = s1 > s2 ? s1 : s2;
    return s ? s + 1 : p;
}

/* Pure AArch64 assembly kernels from arm64_linker.S & arm64_syscalls.S */
extern uint64_t win_asm_hash_str(const char *s, size_t len);
extern int      win_asm_patch_arm64_reloc(uint8_t *loc, uint32_t type, uint64_t S, uint64_t P,
                                          uint64_t img_base, uint32_t sec_off, uint16_t sec_idx);
extern int      win_asm_patch_x64_reloc(uint8_t *loc, uint32_t type, uint64_t S, uint64_t P,
                                        uint64_t img_base, uint32_t sec_off, uint16_t sec_idx);
extern void     win_asm_emit_arm64_import_thunk(uint8_t *buf, uint64_t thunk_rva, uint64_t iat_rva);
extern void     win_asm_emit_x64_import_thunk(uint8_t *buf, uint64_t thunk_rva, uint64_t iat_rva);
extern uint32_t win_asm_bswap32(uint32_t v);

#define MACH_X64    0x8664u
#define MACH_ARM64  0xAA64u
#define MACH_ARM64EC 0xA641u

#define SCN_CNT_CODE        0x00000020u
#define SCN_CNT_INIT_DATA   0x00000040u
#define SCN_CNT_UNINIT_DATA 0x00000080u
#define SCN_LNK_REMOVE      0x00000800u
#define SCN_LNK_COMDAT      0x00001000u
#define SCN_LNK_NRELOC_OVFL 0x01000000u
#define SCN_MEM_DISCARDABLE 0x02000000u
#define SCN_MEM_EXECUTE     0x20000000u
#define SCN_MEM_READ        0x40000000u
#define SCN_MEM_WRITE       0x80000000u

static inline uint32_t rd_u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static inline uint32_t rd_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t rd_u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static inline void wr_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static inline void wr_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static inline void wr_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static inline uint64_t align_up64(uint64_t v, uint64_t a) {
    return a <= 1 ? v : (v + a - 1) & ~(a - 1);
}

static uint8_t *read_entire_file(const char *path, size_t *out_sz) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) { close(fd); return NULL; }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = malloc(sz + 4);
    if (!buf) { close(fd); return NULL; }
    size_t got = 0;
    while (got < sz) {
        ssize_t n = read(fd, buf + got, sz - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    buf[got] = 0; buf[got + 1] = 0;
    *out_sz = got;
    return buf;
}

static void win_to_posix_path(const char *in, char *out, size_t out_sz) {
    if (!in || !in[0]) { out[0] = '\0'; return; }
    const char *p = in;
    if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '?') &&
        (p[2] == '?' || p[2] == '.') && (p[3] == '\\' || p[3] == '/'))
        p += 4;
    size_t j = 0;
    if (isalpha((unsigned char)p[0]) && p[1] == ':') {
        p += 2;
        if (p[0] != '\\' && p[0] != '/' && j + 1 < out_sz) out[j++] = '/';
    }
    for (; *p && j + 1 < out_sz; p++)
        out[j++] = (*p == '\\') ? '/' : *p;
    out[j] = '\0';
}

/* ============================================================================
 * Fast Hardware-CRC32C Open-Addressing String Hash Table
 * ============================================================================ */
typedef struct {
    const char *key;
    uint64_t    hash;
    int32_t     val;
} HASH_SLOT;

typedef struct {
    HASH_SLOT *slots;
    size_t     cap;
    size_t     len;
} STR_MAP;

static void smap_init(STR_MAP *m, size_t init_cap) {
    size_t c = 64;
    while (c < init_cap) c <<= 1;
    m->slots = calloc(c, sizeof(HASH_SLOT));
    m->cap = c;
    m->len = 0;
}

static void smap_grow(STR_MAP *m) {
    size_t ncap = m->cap * 2;
    HASH_SLOT *ns = calloc(ncap, sizeof(HASH_SLOT));
    size_t mask = ncap - 1;
    for (size_t i = 0; i < m->cap; i++) {
        if (!m->slots[i].key) continue;
        size_t idx = (size_t)m->slots[i].hash & mask;
        while (ns[idx].key) idx = (idx + 1) & mask;
        ns[idx] = m->slots[i];
    }
    free(m->slots);
    m->slots = ns;
    m->cap = ncap;
}

static int32_t smap_get(const STR_MAP *m, const char *key) {
    if (!m->slots || !key) return -1;
    uint64_t h = win_asm_hash_str(key, strlen(key));
    size_t mask = m->cap - 1;
    size_t idx = (size_t)h & mask;
    while (m->slots[idx].key) {
        if (m->slots[idx].hash == h && strcmp(m->slots[idx].key, key) == 0)
            return m->slots[idx].val;
        idx = (idx + 1) & mask;
    }
    return -1;
}

static void smap_put(STR_MAP *m, const char *key, int32_t val) {
    if (m->len * 10 >= m->cap * 6) smap_grow(m);
    uint64_t h = win_asm_hash_str(key, strlen(key));
    size_t mask = m->cap - 1;
    size_t idx = (size_t)h & mask;
    while (m->slots[idx].key) {
        if (m->slots[idx].hash == h && strcmp(m->slots[idx].key, key) == 0) {
            m->slots[idx].val = val;
            return;
        }
        idx = (idx + 1) & mask;
    }
    m->slots[idx].key = key;
    m->slots[idx].hash = h;
    m->slots[idx].val = val;
    m->len++;
}

/* ============================================================================
 * Linker Data Structures
 * ============================================================================ */
typedef enum {
    OUT_NONE = 0,
    OUT_TEXT = 1,
    OUT_RDATA = 2,
    OUT_DATA = 3,
    OUT_PDATA = 4,
    OUT_TLS = 5,
} OUT_BUCKET;

typedef struct {
    char       *name;         /* full COFF section name, e.g. ".CRT$XCU" */
    char       *prefix;       /* part before '$' */
    char       *suffix;       /* part from '$' onward, or "" */
    const uint8_t *raw;       /* pointer into obj buffer (NULL for BSS) */
    uint32_t    raw_size;
    uint32_t    virt_size;
    uint32_t    chars;
    uint32_t    align;
    uint32_t    reloff;
    uint32_t    nrel;
    uint8_t     comdat_sel;
    uint32_t    assoc_sec;    /* 1-based associated section index in same obj */
    bool        discarded;
    bool        is_bss;
    OUT_BUCKET  bucket;
    uint32_t    out_off;      /* offset inside its output PE section */
    uint32_t    out_rva;      /* final PE RVA */
    uint16_t    out_sec_idx;  /* 1-based PE output section index */
} IN_SEC;

typedef struct {
    char    *name;
    uint32_t value;
    int32_t  sec_num;         /* 1-based in obj, 0=undef, -1=abs, -2=debug */
    uint8_t  sclass;
    int32_t  global_sym;      /* index into LNK->syms if external/weak */
} OBJ_SYM;

typedef struct {
    char    *name;
    uint8_t *buf;
    size_t   buf_sz;
    bool     owns_buf;
    bool     is_bigobj;
    IN_SEC  *secs;
    uint32_t nsec;
    OBJ_SYM *syms;
    uint32_t nsyms;
    const uint8_t *strtab;
    uint32_t strtab_sz;
} COFF_OBJ;

typedef enum {
    SYM_UNDEF = 0,
    SYM_DEFINED = 1,
    SYM_ABS = 2,
    SYM_IMPORT_IAT = 3,       /* __imp_foo -> IAT slot RVA */
    SYM_IMPORT_THUNK = 4,     /* foo -> jump thunk RVA in .text */
    SYM_SYNTH_ZERO = 5,       /* linker-synthesized zero data / image base */
    SYM_IMAGE_BASE = 6,       /* __ImageBase -> RVA 0 */
} SYM_KIND;

typedef struct {
    char    *name;
    SYM_KIND kind;
    int32_t  obj_idx;
    int32_t  sec_idx;         /* 0-based in obj */
    uint32_t offset;          /* offset inside sec, or absolute value */
    int32_t  imp_idx;         /* index into LNK->imports for SYM_IMPORT_* */
    int32_t  alias_sym;       /* fallback symbol index for weak / alternatename */
    bool     referenced;
    bool     is_comdat_def;
    const char *ref_obj;      /* first referencing object name (for LNK2019 / VERBOSE) */
    char    *ref_func;        /* enclosing function name in ref_obj (for LNK2019) */
    bool     ref_is_code;     /* true -> LNK2019, false -> LNK2001 */
    uint32_t final_rva;
    uint32_t final_sec_off;
    uint16_t final_sec_idx;
} GSYM;

typedef struct {
    char    *dll_name;        /* original case DLL name */
    char    *dll_low;         /* lowercase for grouping */
    char    *imp_name;        /* exported name (NULL if by ordinal) */
    uint16_t ordinal;
    uint16_t hint;
    bool     by_ordinal;
    bool     is_code;
    bool     iat_used;        /* __imp_ or thunk referenced */
    bool     thunk_used;      /* direct code symbol referenced */
    uint32_t iat_rva;
    uint32_t thunk_rva;
} IMP_ENTRY;

typedef struct {
    char    *path;
    uint8_t *buf;
    size_t   sz;
    const uint8_t *longnames;
    size_t   longnames_sz;
    bool     used_any;
    /* Set of member offsets already pulled */
    uint32_t *pulled_offs;
    size_t    pulled_len, pulled_cap;
} ARCHIVE;

typedef struct {
    int32_t  lib_idx;
    uint32_t member_off;      /* bit 31 = 1 -> index into L->ilib_ents; else COFF archive offset */
} ARCH_LOC;

typedef struct {
    int32_t  lib_idx;
    char    *dll_name;
    char    *sym_name;
    uint16_t imp_type;
    uint16_t name_type;
    uint16_t ord_hint;
} ILIB_ENT;

typedef struct {
    uint16_t  machine;        /* MACH_X64 or MACH_ARM64 */
    uint64_t  image_base;
    uint16_t  subsystem;      /* 3=CONSOLE, 2=WINDOWS */
    bool      is_dll;
    char      out_path[PATH_MAX];
    char      entry_sym[256];

    /* Search paths & loaded libs */
    char    **libpaths;
    size_t    n_libpaths, cap_libpaths;
    char    **defaultlibs;
    size_t    n_defaultlibs, cap_defaultlibs;
    STR_MAP   loaded_lib_names;

    /* Archives */
    ARCHIVE  *libs;
    size_t    n_libs, cap_libs;
    ARCH_LOC *arch_locs;
    size_t    n_arch_locs, cap_arch_locs;
    STR_MAP   arch_sym_map;   /* sym_name -> index in arch_locs */
    ILIB_ENT *ilib_ents;
    size_t    n_ilib_ents, cap_ilib_ents;

    /* Objects */
    COFF_OBJ **objs;
    size_t    n_objs, cap_objs;

    /* Global symbols */
    GSYM     *syms;
    size_t    n_syms, cap_syms;
    STR_MAP   sym_map;

    /* Undefined work queue (indices into syms) */
    int32_t  *undef_q;
    size_t    undef_head, undef_tail, undef_cap;

    /* Imports */
    IMP_ENTRY *imports;
    size_t     n_imports, cap_imports;
    STR_MAP    imp_map;       /* "dll_low\1name_or_#ord" -> imp_idx */

    /* Forced /INCLUDE:, /ALTERNATENAME:, and /EXPORT: */
    char    **force_syms;
    size_t    n_force_syms, cap_force_syms;
    struct { char *from; char *to; } *alt_names;
    size_t    n_alt_names, cap_alt_names;
    struct { char *exp_name; char *sym_name; } *exports;
    size_t    n_exports, cap_exports;

    /* Synthetic BSS for COMMON symbols & zero-data builtins */
    int32_t   synth_obj_idx;

    /* Output PE buffers & base relocs */
    uint32_t *reloc64_rvas;
    size_t    n_reloc64, cap_reloc64;

    /* Developer verbosity, strictness & diagnostic state (matching stock MSVC link.exe!) */
    bool      nologo;
    bool      verbose;
    bool      verbose_lib;
    bool      verbose_unused;
    bool      show_time;
    bool      wx_errors;       /* /WX: treat linker warnings as errors */
    bool      force_multiple;  /* /FORCE or /FORCE:MULTIPLE */
    bool      nodefaultlib_all;
    char    **nodefaultlibs;
    size_t    n_nodefaultlibs, cap_nodefaultlibs;
    uint32_t  ignored_warns[64];
    size_t    n_ignored_warns;
    int       n_warnings;
    int       n_dup_errors;
    int       n_mismatch_errors;
    bool      emit_map;
    char      map_path[PATH_MAX];
    struct { char *key; char *val; char *obj; } *mismatches;
    size_t    n_mismatches, cap_mismatches;
} LINKER;

static bool lnk_warn_ignored(const LINKER *L, uint32_t code) {
    for (size_t i = 0; i < L->n_ignored_warns; i++)
        if (L->ignored_warns[i] == code) return true;
    return false;
}

static void lnk_add_ignore(LINKER *L, const char *list) {
    char *cp = strdup(list), *sp = NULL;
    for (char *t = strtok_r(cp, ",", &sp); t; t = strtok_r(NULL, ",", &sp)) {
        uint32_t c = (uint32_t)strtoul(t, NULL, 10);
        if (c && L->n_ignored_warns < 64) L->ignored_warns[L->n_ignored_warns++] = c;
    }
    free(cp);
}

static bool lnk_is_nodefaultlib(const LINKER *L, const char *name) {
    if (L->nodefaultlib_all) return true;
    char clean[256];
    snprintf(clean, sizeof(clean), "%s", short_path_name(name));
    char *dot = strrchr(clean, '.');
    if (dot && strcasecmp(dot, ".lib") == 0) *dot = '\0';
    for (size_t i = 0; i < L->n_nodefaultlibs; i++) {
        if (strcasecmp(L->nodefaultlibs[i], clean) == 0) return true;
    }
    return false;
}

static void lnk_add_nodefaultlib(LINKER *L, const char *name) {
    char clean[256];
    snprintf(clean, sizeof(clean), "%s", short_path_name(name));
    char *dot = strrchr(clean, '.');
    if (dot && strcasecmp(dot, ".lib") == 0) *dot = '\0';
    if (L->n_nodefaultlibs == L->cap_nodefaultlibs) {
        L->cap_nodefaultlibs = L->cap_nodefaultlibs ? L->cap_nodefaultlibs * 2 : 16;
        L->nodefaultlibs = realloc(L->nodefaultlibs, L->cap_nodefaultlibs * sizeof(char *));
    }
    L->nodefaultlibs[L->n_nodefaultlibs++] = strdup(clean);
}

static void lnk_check_failifmismatch(LINKER *L, const char *spec, const char *obj_name) {
    const char *eq = strchr(spec, '=');
    if (!eq) return;
    char key[256];
    size_t kl = (size_t)(eq - spec);
    if (kl >= sizeof(key)) kl = sizeof(key) - 1;
    memcpy(key, spec, kl); key[kl] = '\0';
    const char *val = eq + 1;
    for (size_t i = 0; i < L->n_mismatches; i++) {
        if (strcmp(L->mismatches[i].key, key) == 0) {
            if (strcmp(L->mismatches[i].val, val) != 0) {
                fprintf(stderr, "%s : error LNK2038: mismatch detected for '%s': value '%s' doesn't match value '%s' in %s\n",
                        short_path_name(obj_name), key, val, L->mismatches[i].val, short_path_name(L->mismatches[i].obj));
                L->n_mismatch_errors++;
            }
            return;
        }
    }
    if (L->n_mismatches == L->cap_mismatches) {
        L->cap_mismatches = L->cap_mismatches ? L->cap_mismatches * 2 : 16;
        L->mismatches = realloc(L->mismatches, L->cap_mismatches * sizeof(*L->mismatches));
    }
    L->mismatches[L->n_mismatches].key = strdup(key);
    L->mismatches[L->n_mismatches].val = strdup(val);
    L->mismatches[L->n_mismatches].obj = strdup(obj_name ? obj_name : "?");
    L->n_mismatches++;
}

static void archive_member_name(const ARCHIVE *ar, uint32_t moff, char *out, size_t osz) {
    if (!ar || moff + 60 > ar->sz) { snprintf(out, osz, "0x%x", moff); return; }
    char raw[17]; memcpy(raw, ar->buf + moff, 16); raw[16] = '\0';
    for (int k = 15; k >= 0 && raw[k] == ' '; k--) raw[k] = '\0';
    if (raw[0] == '/' && raw[1] >= '0' && raw[1] <= '9' && ar->longnames) {
        size_t lo = (size_t)strtoull(raw + 1, NULL, 10);
        if (lo < ar->longnames_sz) {
            size_t e = lo;
            while (e < ar->longnames_sz && ar->longnames[e] != '\0' && ar->longnames[e] != '\n') e++;
            char full[512];
            size_t n = e - lo < sizeof(full) - 1 ? e - lo : sizeof(full) - 1;
            memcpy(full, ar->longnames + lo, n); full[n] = '\0';
            snprintf(out, osz, "%s", short_path_name(full));
            return;
        }
    }
    size_t l = strlen(raw);
    if (l > 0 && raw[l - 1] == '/') raw[l - 1] = '\0';
    snprintf(out, osz, "%s", raw[0] ? raw : "member.obj");
}

static void lnk_add_libpath(LINKER *L, const char *p) {
    char posix[PATH_MAX];
    win_to_posix_path(p, posix, sizeof(posix));
    if (!posix[0]) return;
    if (L->n_libpaths == L->cap_libpaths) {
        L->cap_libpaths = L->cap_libpaths ? L->cap_libpaths * 2 : 16;
        L->libpaths = realloc(L->libpaths, L->cap_libpaths * sizeof(char *));
    }
    L->libpaths[L->n_libpaths++] = strdup(posix);
}

static void lnk_push_undef(LINKER *L, int32_t sym_idx) {
    if (L->undef_tail == L->undef_cap) {
        L->undef_cap = L->undef_cap ? L->undef_cap * 2 : 4096;
        L->undef_q = realloc(L->undef_q, L->undef_cap * sizeof(int32_t));
    }
    L->undef_q[L->undef_tail++] = sym_idx;
}

static int32_t lnk_intern_sym(LINKER *L, const char *name) {
    int32_t id = smap_get(&L->sym_map, name);
    if (id >= 0) return id;
    if (L->n_syms == L->cap_syms) {
        L->cap_syms = L->cap_syms ? L->cap_syms * 2 : 8192;
        L->syms = realloc(L->syms, L->cap_syms * sizeof(GSYM));
    }
    id = (int32_t)L->n_syms++;
    GSYM *g = &L->syms[id];
    memset(g, 0, sizeof(*g));
    g->name = strdup(name);
    g->kind = SYM_UNDEF;
    g->obj_idx = -1;
    g->sec_idx = -1;
    g->imp_idx = -1;
    g->alias_sym = -1;
    smap_put(&L->sym_map, g->name, id);
    return id;
}

static void lnk_add_altname(LINKER *L, const char *from, const char *to) {
    if (L->n_alt_names == L->cap_alt_names) {
        L->cap_alt_names = L->cap_alt_names ? L->cap_alt_names * 2 : 64;
        L->alt_names = realloc(L->alt_names, L->cap_alt_names * sizeof(*L->alt_names));
    }
    L->alt_names[L->n_alt_names].from = strdup(from);
    L->alt_names[L->n_alt_names].to = strdup(to);
    L->n_alt_names++;
}

static void lnk_add_export(LINKER *L, const char *spec) {
    if (!spec || !spec[0]) return;
    /* Format: name[=internal][,@ord][,DATA][,PRIVATE] */
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", spec);
    char *comma = strchr(buf, ',');
    if (comma) *comma = '\0';
    char *eq = strchr(buf, '=');
    const char *ename = buf;
    const char *sname = buf;
    if (eq) { *eq = '\0'; sname = eq + 1; }
    for (size_t i = 0; i < L->n_exports; i++) {
        if (strcmp(L->exports[i].exp_name, ename) == 0) return;
    }
    if (L->n_exports == L->cap_exports) {
        L->cap_exports = L->cap_exports ? L->cap_exports * 2 : 32;
        L->exports = realloc(L->exports, L->cap_exports * sizeof(*L->exports));
    }
    L->exports[L->n_exports].exp_name = strdup(ename);
    L->exports[L->n_exports].sym_name = strdup(sname);
    L->n_exports++;
    int32_t id = lnk_intern_sym(L, sname);
    L->syms[id].referenced = true;
    lnk_push_undef(L, id);
}

static void lnk_add_defaultlib(LINKER *L, const char *name) {
    if (!name || !name[0]) return;
    if (L->n_defaultlibs == L->cap_defaultlibs) {
        L->cap_defaultlibs = L->cap_defaultlibs ? L->cap_defaultlibs * 2 : 32;
        L->defaultlibs = realloc(L->defaultlibs, L->cap_defaultlibs * sizeof(char *));
    }
    L->defaultlibs[L->n_defaultlibs++] = strdup(name);
}

static bool locate_lib_file(LINKER *L, const char *name, char *out, size_t out_sz) {
    char posix[PATH_MAX];
    win_to_posix_path(name, posix, sizeof(posix));
    struct stat st;
    if (stat(posix, &st) == 0 && S_ISREG(st.st_mode)) {
        snprintf(out, out_sz, "%s", posix);
        return true;
    }
    bool has_ext = (strrchr(posix, '.') != NULL);
    for (size_t i = 0; i < L->n_libpaths; i++) {
        snprintf(out, out_sz, "%s/%s", L->libpaths[i], posix);
        if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return true;
        if (!has_ext) {
            snprintf(out, out_sz, "%s/%s.lib", L->libpaths[i], posix);
            if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return true;
            snprintf(out, out_sz, "%s/%s.Lib", L->libpaths[i], posix);
            if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return true;
        }
        /* Case-insensitive filename match fallback (macOS APFS is usually CI, but be safe) */
        char low[256];
        size_t k = 0;
        for (; posix[k] && k + 5 < sizeof(low); k++) low[k] = (char)tolower((unsigned char)posix[k]);
        low[k] = '\0';
        snprintf(out, out_sz, "%s/%s%s", L->libpaths[i], low, has_ext ? "" : ".lib");
        if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return true;
    }
    return false;
}

static void lnk_register_arch_loc(LINKER *L, const char *sname, int32_t lib_idx, uint32_t moff) {
    if (smap_get(&L->arch_sym_map, sname) >= 0) return;
    if (L->n_arch_locs == L->cap_arch_locs) {
        L->cap_arch_locs = L->cap_arch_locs ? L->cap_arch_locs * 2 : 16384;
        L->arch_locs = realloc(L->arch_locs, L->cap_arch_locs * sizeof(ARCH_LOC));
    }
    int32_t loc_id = (int32_t)L->n_arch_locs++;
    L->arch_locs[loc_id].lib_idx = lib_idx;
    L->arch_locs[loc_id].member_off = moff;
    smap_put(&L->arch_sym_map, sname, loc_id);
}

/* ============================================================================
 * Parse COFF Archive (.lib) or Compact Uncompressed Import Library (!ILIB\n)
 * ============================================================================ */
static bool lnk_load_archive(LINKER *L, const char *name_or_path) {
    char path[PATH_MAX];
    if (!locate_lib_file(L, name_or_path, path, sizeof(path))) {
        return false;
    }
    char realp[PATH_MAX];
    const char *key = realpath(path, realp) ? realp : path;
    char lowkey[PATH_MAX];
    size_t kl = 0;
    for (; key[kl] && kl + 1 < sizeof(lowkey); kl++) lowkey[kl] = (char)tolower((unsigned char)key[kl]);
    lowkey[kl] = '\0';
    if (smap_get(&L->loaded_lib_names, lowkey) >= 0) return true;

    size_t sz = 0;
    uint8_t *buf = read_entire_file(path, &sz);
    if (!buf || sz < 8) { free(buf); return false; }

    bool is_ilib = (sz >= 6 && memcmp(buf, "!ILIB\n", 6) == 0);
    bool is_ar   = (memcmp(buf, "!<arch>\n", 8) == 0);
    if (!is_ilib && !is_ar) { free(buf); return false; }

    if (L->n_libs == L->cap_libs) {
        L->cap_libs = L->cap_libs ? L->cap_libs * 2 : 32;
        L->libs = realloc(L->libs, L->cap_libs * sizeof(ARCHIVE));
    }
    int32_t lib_idx = (int32_t)L->n_libs++;
    ARCHIVE *ar = &L->libs[lib_idx];
    memset(ar, 0, sizeof(*ar));
    ar->path = strdup(path);
    ar->buf = buf;
    ar->sz = sz;
    smap_put(&L->loaded_lib_names, strdup(lowkey), lib_idx);

    if (L->verbose || L->verbose_lib)
        printf("    Searching %s:\n", path);

    if (is_ilib) {
        /* Compact uncompressed import library (!ILIB\n<mach>\nD<dll>\n<t><n><hex>:<sym>\n...E\n[!<arch>\n]) */
        const char *p = (const char *)buf + 6;
        const char *end = (const char *)buf + sz;
        uint16_t mach = (uint16_t)strtoul(p, NULL, 16);
        if (!L->machine && mach) L->machine = mach;
        while (p < end && *p != '\n') p++;
        if (p < end) p++;

        char *cur_dll = NULL;
        while (p < end) {
            const char *nl = memchr(p, '\n', (size_t)(end - p));
            size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
            if (ll == 1 && p[0] == 'E') {
                p = nl ? nl + 1 : end;
                break;
            }
            if (ll > 1 && p[0] == 'D') {
                cur_dll = strndup(p + 1, ll - 1);
            } else if (ll > 3 && cur_dll) {
                uint16_t itype = (uint16_t)(p[0] - '0');
                uint16_t ntype = (uint16_t)(p[1] - '0');
                const char *col = memchr(p + 2, ':', ll - 2);
                if (col && col < p + ll) {
                    uint16_t oh = (uint16_t)strtoul(p + 2, NULL, 16);
                    char *sym = strndup(col + 1, (size_t)((p + ll) - (col + 1)));
                    if (L->n_ilib_ents == L->cap_ilib_ents) {
                        L->cap_ilib_ents = L->cap_ilib_ents ? L->cap_ilib_ents * 2 : 8192;
                        L->ilib_ents = realloc(L->ilib_ents, L->cap_ilib_ents * sizeof(ILIB_ENT));
                    }
                    uint32_t eid = (uint32_t)L->n_ilib_ents++;
                    L->ilib_ents[eid] = (ILIB_ENT){ lib_idx, cur_dll, sym, itype, ntype, oh };
                    uint32_t tag = 0x80000000u | eid;
                    /* Register __imp_<sym> and (if code) <sym> */
                    char *imp_nm = malloc(strlen(sym) + 8);
                    sprintf(imp_nm, "__imp_%s", sym);
                    lnk_register_arch_loc(L, imp_nm, lib_idx, tag);
                    if (itype == 0) lnk_register_arch_loc(L, sym, lib_idx, tag);
                }
            }
            p = nl ? nl + 1 : end;
        }
        /* Optional trailing standard !<arch>\n for real .obj members inside mixed libraries! */
        size_t rem = (size_t)(end - p);
        if (rem >= 8 && memcmp(p, "!<arch>\n", 8) == 0) {
            ar->buf = (uint8_t *)p;
            ar->sz = rem;
            buf = ar->buf;
            sz = ar->sz;
        } else {
            return true;
        }
    }

    /* Locate 1st, 2nd linker members ("/") and longnames ("//") */
    size_t pos = 8;
    const uint8_t *m1 = NULL, *m2 = NULL;
    size_t m1_sz = 0, m2_sz = 0;
    for (int k = 0; k < 4 && pos + 60 <= sz; k++) {
        char mname[17];
        memcpy(mname, buf + pos, 16); mname[16] = '\0';
        size_t msz = (size_t)strtoull((const char *)(buf + pos + 48), NULL, 10);
        if (mname[0] == '/' && mname[1] == ' ') {
            if (!m1) { m1 = buf + pos + 60; m1_sz = msz; }
            else if (!m2) { m2 = buf + pos + 60; m2_sz = msz; }
        } else if (mname[0] == '/' && mname[1] == '/' && mname[2] == ' ') {
            ar->longnames = buf + pos + 60;
            ar->longnames_sz = msz;
        } else if (mname[0] != '/') {
            break;
        }
        pos += 60 + msz + (msz & 1u);
    }

    if (m2 && m2_sz >= 8) {
        /* Second linker member (little-endian offsets + sorted strings; excludes ARM64EC!) */
        uint32_t n_mem = rd_u32(m2);
        if (4 + (size_t)n_mem * 4 + 4 <= m2_sz) {
            const uint8_t *mem_offs = m2 + 4;
            uint32_t n_syms = rd_u32(m2 + 4 + (size_t)n_mem * 4);
            const uint8_t *idx_arr = m2 + 8 + (size_t)n_mem * 4;
            const char *strs = (const char *)(idx_arr + (size_t)n_syms * 2);
            const char *end = (const char *)(m2 + m2_sz);
            for (uint32_t i = 0; i < n_syms && strs < end; i++) {
                const char *sname = strs;
                strs += strlen(sname) + 1;
                uint16_t mi = (uint16_t)rd_u16(idx_arr + (size_t)i * 2);
                if (mi == 0 || mi > n_mem) continue;
                uint32_t moff = rd_u32(mem_offs + (size_t)(mi - 1) * 4);
                if (smap_get(&L->arch_sym_map, sname) < 0) {
                    if (L->n_arch_locs == L->cap_arch_locs) {
                        L->cap_arch_locs = L->cap_arch_locs ? L->cap_arch_locs * 2 : 16384;
                        L->arch_locs = realloc(L->arch_locs, L->cap_arch_locs * sizeof(ARCH_LOC));
                    }
                    int32_t loc_id = (int32_t)L->n_arch_locs++;
                    L->arch_locs[loc_id].lib_idx = lib_idx;
                    L->arch_locs[loc_id].member_off = moff;
                    smap_put(&L->arch_sym_map, sname, loc_id);
                }
            }
        }
    } else if (m1 && m1_sz >= 4) {
        /* First linker member (big-endian offsets via ARM64 REV instruction!) */
        uint32_t n_syms = win_asm_bswap32(rd_u32(m1));
        if (4 + (size_t)n_syms * 4 <= m1_sz) {
            const uint8_t *offs = m1 + 4;
            const char *strs = (const char *)(m1 + 4 + (size_t)n_syms * 4);
            const char *end = (const char *)(m1 + m1_sz);
            for (uint32_t i = 0; i < n_syms && strs < end; i++) {
                const char *sname = strs;
                strs += strlen(sname) + 1;
                uint32_t moff = win_asm_bswap32(rd_u32(offs + (size_t)i * 4));
                if (smap_get(&L->arch_sym_map, sname) < 0) {
                    if (L->n_arch_locs == L->cap_arch_locs) {
                        L->cap_arch_locs = L->cap_arch_locs ? L->cap_arch_locs * 2 : 16384;
                        L->arch_locs = realloc(L->arch_locs, L->cap_arch_locs * sizeof(ARCH_LOC));
                    }
                    int32_t loc_id = (int32_t)L->n_arch_locs++;
                    L->arch_locs[loc_id].lib_idx = lib_idx;
                    L->arch_locs[loc_id].member_off = moff;
                    smap_put(&L->arch_sym_map, sname, loc_id);
                }
            }
        }
    }
    return true;
}

/* ============================================================================
 * Directive (.drectve) & Command-line Tokenizer
 * ============================================================================ */
static int split_quoted_tokens(const char *s, char ***out_toks) {
    size_t cap = 64, n = 0;
    char **toks = malloc(cap * sizeof(char *));
    const char *p = s;
    /* Skip UTF-8 BOM if present */
    if ((uint8_t)p[0] == 0xEF && (uint8_t)p[1] == 0xBB && (uint8_t)p[2] == 0xBF) p += 3;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        char buf[4096];
        size_t o = 0;
        bool in_q = false;
        while (*p && (in_q || (*p != ' ' && *p != '\t' && *p != '\r' && *p != '\n'))) {
            if (*p == '"') { in_q = !in_q; p++; }
            else { if (o + 1 < sizeof(buf)) buf[o++] = *p; p++; }
        }
        buf[o] = '\0';
        if (n == cap) { cap *= 2; toks = realloc(toks, cap * sizeof(char *)); }
        toks[n++] = strdup(buf);
    }
    *out_toks = toks;
    return (int)n;
}

static void parse_drectve(LINKER *L, const uint8_t *data, size_t sz, const char *obj_name) {
    char *tmp = malloc(sz + 1);
    memcpy(tmp, data, sz);
    tmp[sz] = '\0';
    char **toks = NULL;
    int nt = split_quoted_tokens(tmp, &toks);
    free(tmp);
    for (int i = 0; i < nt; i++) {
        const char *a = toks[i];
        if (a[0] == '/' || a[0] == '-') {
            const char *opt = a + 1;
            if (strncasecmp(opt, "DEFAULTLIB:", 11) == 0) {
                if (!lnk_is_nodefaultlib(L, opt + 11)) {
                    if (L->verbose) printf("Processed /DEFAULTLIB:%s\n", opt + 11);
                    lnk_add_defaultlib(L, opt + 11);
                }
            } else if (strncasecmp(opt, "FAILIFMISMATCH:", 15) == 0) {
                lnk_check_failifmismatch(L, opt + 15, obj_name);
            } else if (strncasecmp(opt, "ALTERNATENAME:", 14) == 0) {
                const char *eq = strchr(opt + 14, '=');
                if (eq) {
                    char from[512];
                    size_t fl = (size_t)(eq - (opt + 14));
                    if (fl >= sizeof(from)) fl = sizeof(from) - 1;
                    memcpy(from, opt + 14, fl); from[fl] = '\0';
                    lnk_add_altname(L, from, eq + 1);
                }
            } else if (strncasecmp(opt, "INCLUDE:", 8) == 0) {
                int32_t id = lnk_intern_sym(L, opt + 8);
                L->syms[id].referenced = true;
                if (!L->syms[id].ref_obj) L->syms[id].ref_obj = obj_name;
                lnk_push_undef(L, id);
            } else if (strncasecmp(opt, "EXPORT:", 7) == 0) {
                lnk_add_export(L, opt + 7);
            } else if (strncasecmp(opt, "ENTRY:", 6) == 0 && !L->entry_sym[0]) {
                snprintf(L->entry_sym, sizeof(L->entry_sym), "%s", opt + 6);
            } else if (strncasecmp(opt, "SUBSYSTEM:", 10) == 0) {
                if (strncasecmp(opt + 10, "WINDOWS", 7) == 0) L->subsystem = 2;
                else if (strncasecmp(opt + 10, "CONSOLE", 7) == 0) L->subsystem = 3;
            }
        }
        free(toks[i]);
    }
    free(toks);
}

/* ============================================================================
 * Parse Short Import Member (0x0000 0xFFFF, Version == 0)
 * ============================================================================ */
static void register_short_import_fields(LINKER *L, const char *dll_name, const char *sym_name,
                                         uint16_t imp_type, uint16_t name_type, uint16_t ord_hint) {
    char dll_low[256];
    size_t dl = 0;
    for (; dll_name[dl] && dl + 1 < sizeof(dll_low); dl++)
        dll_low[dl] = (char)tolower((unsigned char)dll_name[dl]);
    dll_low[dl] = '\0';

    char export_name[512] = {0};
    bool by_ord = (name_type == 0);
    if (!by_ord) {
        const char *p = sym_name;
        if ((name_type == 2 || name_type == 3) && (*p == '?' || *p == '@' || *p == '_')) p++;
        snprintf(export_name, sizeof(export_name), "%s", p);
        if (name_type == 3) {
            char *at = strchr(export_name, '@');
            if (at) *at = '\0';
        }
    }

    char imp_key[768];
    if (by_ord) snprintf(imp_key, sizeof(imp_key), "%s\x01#%u", dll_low, ord_hint);
    else snprintf(imp_key, sizeof(imp_key), "%s\x01%s", dll_low, export_name);

    int32_t imp_idx = smap_get(&L->imp_map, imp_key);
    if (imp_idx < 0) {
        if (L->n_imports == L->cap_imports) {
            L->cap_imports = L->cap_imports ? L->cap_imports * 2 : 512;
            L->imports = realloc(L->imports, L->cap_imports * sizeof(IMP_ENTRY));
        }
        imp_idx = (int32_t)L->n_imports++;
        IMP_ENTRY *ie = &L->imports[imp_idx];
        memset(ie, 0, sizeof(*ie));
        ie->dll_name = strdup(dll_name);
        ie->dll_low = strdup(dll_low);
        ie->imp_name = by_ord ? NULL : strdup(export_name);
        ie->ordinal = by_ord ? ord_hint : 0;
        ie->hint = by_ord ? 0 : ord_hint;
        ie->by_ordinal = by_ord;
        ie->is_code = (imp_type == 0);
        smap_put(&L->imp_map, strdup(imp_key), imp_idx);
    }

    char imp_sym[600];
    snprintf(imp_sym, sizeof(imp_sym), "__imp_%s", sym_name);
    int32_t id_iat = lnk_intern_sym(L, imp_sym);
    if (L->syms[id_iat].kind == SYM_UNDEF) {
        L->syms[id_iat].kind = SYM_IMPORT_IAT;
        L->syms[id_iat].imp_idx = imp_idx;
    }

    if (imp_type == 0) {
        int32_t id_code = lnk_intern_sym(L, sym_name);
        if (L->syms[id_code].kind == SYM_UNDEF) {
            L->syms[id_code].kind = SYM_IMPORT_THUNK;
            L->syms[id_code].imp_idx = imp_idx;
        }
    }
}

static void parse_short_import(LINKER *L, const uint8_t *b, size_t sz) {
    if (sz < 20) return;
    uint16_t mach = (uint16_t)rd_u16(b + 6);
    if (L->machine && mach != L->machine) return;
    if (!L->machine) L->machine = mach;
    uint16_t ord_hint = (uint16_t)rd_u16(b + 16);
    uint16_t type_word = (uint16_t)rd_u16(b + 18);
    uint16_t imp_type = type_word & 3u;       /* 0=CODE, 1=DATA, 2=CONST */
    uint16_t name_type = (type_word >> 2) & 7u;

    const char *sym_name = (const char *)(b + 20);
    size_t sl = strnlen(sym_name, sz - 20);
    if (20 + sl + 1 >= sz) return;
    const char *dll_name = sym_name + sl + 1;
    register_short_import_fields(L, dll_name, sym_name, imp_type, name_type, ord_hint);
}

/* ============================================================================
 * Parse COFF Object (.obj or BIGOBJ)
 * ============================================================================ */
static char *coff_read_name(const uint8_t *raw8, const uint8_t *strtab, uint32_t strtab_sz, bool is_sec) {
    if (is_sec && raw8[0] == '/') {
        char tmp[9]; memcpy(tmp, raw8 + 1, 7); tmp[7] = '\0';
        uint32_t off = (uint32_t)strtoul(tmp, NULL, 10);
        if (off < strtab_sz) return strdup((const char *)(strtab + off));
    }
    if (!is_sec && rd_u32(raw8) == 0) {
        uint32_t off = rd_u32(raw8 + 4);
        if (off < strtab_sz) return strdup((const char *)(strtab + off));
        return strdup("");
    }
    char tmp[9];
    memcpy(tmp, raw8, 8);
    tmp[8] = '\0';
    return strdup(tmp);
}

static OUT_BUCKET classify_section(const char *name, uint32_t chars) {
    if (strncmp(name, ".debug", 6) == 0 || strcmp(name, ".drectve") == 0 ||
        strncmp(name, ".llvm", 5) == 0 || strcmp(name, ".chks64") == 0 ||
        strncmp(name, ".gfids", 6) == 0 || strncmp(name, ".giats", 6) == 0 ||
        strncmp(name, ".gljmp", 6) == 0 || (chars & SCN_LNK_REMOVE) ||
        (chars & SCN_MEM_DISCARDABLE))
        return OUT_NONE;
    if (strncmp(name, ".pdata", 6) == 0) return OUT_PDATA;
    if (strncmp(name, ".tls", 4) == 0) return OUT_TLS;
    if ((chars & SCN_CNT_CODE) || (chars & SCN_MEM_EXECUTE) || strncmp(name, ".text", 5) == 0)
        return OUT_TEXT;
    if (strncmp(name, ".CRT", 4) == 0 || strncmp(name, ".xdata", 6) == 0 ||
        strncmp(name, ".rdata", 6) == 0 || strncmp(name, ".00cfg", 6) == 0 ||
        strncmp(name, ".rtc", 4) == 0 || strncmp(name, ".voltbl", 7) == 0)
        return OUT_RDATA;
    if ((chars & SCN_MEM_WRITE) || strncmp(name, ".data", 5) == 0 ||
        strncmp(name, ".bss", 4) == 0)
        return OUT_DATA;
    return OUT_RDATA;
}

static bool parse_coff_object(LINKER *L, const char *name, uint8_t *buf, size_t sz, bool owns_buf) {
    if (sz < 20) { if (owns_buf) free(buf); return false; }
    uint16_t sig1 = (uint16_t)rd_u16(buf);
    uint16_t sig2 = (uint16_t)rd_u16(buf + 2);
    bool is_bigobj = false;
    uint16_t mach = 0;
    uint32_t nsec = 0, symoff = 0, nsyms = 0, sec0 = 20;

    if (sig1 == 0 && sig2 == 0xFFFFu) {
        uint16_t ver = (uint16_t)rd_u16(buf + 4);
        if (ver == 0) {
            parse_short_import(L, buf, sz);
            if (owns_buf) free(buf);
            return true;
        }
        if (sz < 56) { if (owns_buf) free(buf); return false; }
        is_bigobj = true;
        mach = (uint16_t)rd_u16(buf + 6);
        nsec = rd_u32(buf + 44);
        symoff = rd_u32(buf + 48);
        nsyms = rd_u32(buf + 52);
        sec0 = 56;
    } else {
        mach = sig1;
        nsec = sig2;
        symoff = rd_u32(buf + 8);
        nsyms = rd_u32(buf + 12);
        uint16_t optsz = (uint16_t)rd_u16(buf + 16);
        sec0 = 20 + optsz;
    }

    if (mach == MACH_ARM64EC) {
        if (owns_buf) free(buf);
        return true; /* Ignore ARM64EC objects cleanly! */
    }
    if (L->machine && mach && mach != L->machine) { /* machine 0 fits every target (oldnames.lib) */
        fprintf(stderr, "%s : fatal error LNK1112: module machine type '%s' conflicts with target machine type '%s'\n",
                short_path_name(name),
                mach == MACH_X64 ? "x64" : (mach == MACH_ARM64 ? "ARM64" : "unknown"),
                L->machine == MACH_X64 ? "x64" : (L->machine == MACH_ARM64 ? "ARM64" : "unknown"));
        if (owns_buf) free(buf);
        return false;
    }
    if (!L->machine) L->machine = mach;

    size_t sym_stride = is_bigobj ? 20 : 18;
    uint32_t strtab_off = symoff + nsyms * (uint32_t)sym_stride;
    if (strtab_off + 4 > sz) { if (owns_buf) free(buf); return false; }
    const uint8_t *strtab = buf + strtab_off;
    uint32_t strtab_sz = rd_u32(strtab);
    if (strtab_off + strtab_sz > sz) strtab_sz = (uint32_t)(sz - strtab_off);

    COFF_OBJ *obj = calloc(1, sizeof(*obj));
    obj->name = strdup(name);
    obj->buf = buf;
    obj->buf_sz = sz;
    obj->owns_buf = owns_buf;
    obj->is_bigobj = is_bigobj;
    obj->nsec = nsec;
    obj->nsyms = nsyms;
    obj->strtab = strtab;
    obj->strtab_sz = strtab_sz;
    obj->secs = calloc(nsec + 1, sizeof(IN_SEC));
    obj->syms = calloc(nsyms + 1, sizeof(OBJ_SYM));

    if (L->n_objs == L->cap_objs) {
        L->cap_objs = L->cap_objs ? L->cap_objs * 2 : 128;
        L->objs = realloc(L->objs, L->cap_objs * sizeof(COFF_OBJ *));
    }
    int32_t obj_idx = (int32_t)L->n_objs++;
    L->objs[obj_idx] = obj;

    /* 1. Parse section headers */
    for (uint32_t i = 0; i < nsec; i++) {
        const uint8_t *sh = buf + sec0 + (size_t)i * 40;
        IN_SEC *s = &obj->secs[i];
        s->name = coff_read_name(sh, strtab, strtab_sz, true);
        const char *dol = strchr(s->name, '$');
        if (dol) {
            size_t pl = (size_t)(dol - s->name);
            s->prefix = malloc(pl + 1); memcpy(s->prefix, s->name, pl); s->prefix[pl] = '\0';
            s->suffix = strdup(dol);
        } else {
            s->prefix = strdup(s->name);
            s->suffix = strdup("");
        }
        uint32_t rsz = rd_u32(sh + 16);
        uint32_t rptr = rd_u32(sh + 20);
        uint32_t reloff = rd_u32(sh + 24);
        uint32_t nrel = rd_u16(sh + 32);
        uint32_t sch = rd_u32(sh + 36);
        if ((sch & SCN_LNK_NRELOC_OVFL) && reloff + 10 <= sz) {
            nrel = rd_u32(buf + reloff) - 1;
            reloff += 10;
        }
        s->chars = sch;
        uint32_t al_bits = (sch >> 20) & 0xFu;
        s->align = al_bits ? (1u << (al_bits - 1)) : 1u;
        if (s->align > 4096) s->align = 4096;
        s->reloff = reloff;
        s->nrel = nrel;

        if (strcmp(s->name, ".drectve") == 0 && rptr && rsz && rptr + rsz <= sz) {
            parse_drectve(L, buf + rptr, rsz, obj->name);
            s->discarded = true;
            s->bucket = OUT_NONE;
            continue;
        }

        s->bucket = classify_section(s->name, sch);
        if (s->bucket == OUT_NONE) {
            s->discarded = true;
            continue;
        }
        if (rptr == 0 || (sch & SCN_CNT_UNINIT_DATA)) {
            s->is_bss = true;
            s->raw = NULL;
            s->raw_size = 0;
            s->virt_size = rsz;
        } else {
            s->raw = buf + rptr;
            s->raw_size = rsz;
            s->virt_size = rsz;
        }
    }

    /* 2. Parse symbol table & record COMDAT metadata */
    int32_t *comdat_leader = malloc((nsec + 1) * sizeof(int32_t));
    for (uint32_t i = 0; i <= nsec; i++) comdat_leader[i] = -1;

    for (uint32_t i = 0; i < nsyms; ) {
        const uint8_t *sp = buf + symoff + (size_t)i * sym_stride;
        OBJ_SYM *os = &obj->syms[i];
        os->name = coff_read_name(sp, strtab, strtab_sz, false);
        os->value = rd_u32(sp + 8);
        if (is_bigobj) {
            os->sec_num = (int32_t)rd_u32(sp + 12);
            os->sclass = sp[18];
        } else {
            os->sec_num = (int16_t)rd_u16(sp + 12);
            os->sclass = sp[16];
        }
        uint8_t naux = is_bigobj ? sp[19] : sp[17];
        os->global_sym = -1;

        /* Section symbol with COMDAT aux record */
        if (os->sclass == 3 /* STATIC */ && os->sec_num > 0 && (uint32_t)os->sec_num <= nsec &&
            os->value == 0 && naux >= 1 && i + 1 < nsyms) {
            IN_SEC *s = &obj->secs[os->sec_num - 1];
            if ((s->chars & SCN_LNK_COMDAT) && s->comdat_sel == 0) {
                const uint8_t *aux = buf + symoff + (size_t)(i + 1) * sym_stride;
                uint32_t num_lo = rd_u16(aux + 12);
                uint8_t sel = aux[14];
                uint32_t num_hi = is_bigobj ? rd_u16(aux + 16) : 0;
                s->comdat_sel = sel;
                s->assoc_sec = num_lo | (num_hi << 16);
            }
        }

        /* Track first external leader symbol for each COMDAT section */
        if (os->sclass == 2 /* EXTERNAL */ && os->sec_num > 0 && (uint32_t)os->sec_num <= nsec) {
            IN_SEC *s = &obj->secs[os->sec_num - 1];
            if ((s->chars & SCN_LNK_COMDAT) && comdat_leader[os->sec_num - 1] < 0) {
                comdat_leader[os->sec_num - 1] = (int32_t)i;
            }
        }

        i += 1u + naux;
    }

    /* 3. Resolve non-associative COMDAT sections against global symbol table */
    for (uint32_t s = 0; s < nsec; s++) {
        IN_SEC *sec = &obj->secs[s];
        if (sec->discarded || !(sec->chars & SCN_LNK_COMDAT) || sec->comdat_sel == 5 /* ASSOCIATIVE */)
            continue;
        int32_t li = comdat_leader[s];
        if (li >= 0) {
            int32_t gid = lnk_intern_sym(L, obj->syms[li].name);
            if (L->syms[gid].kind != SYM_UNDEF) {
                sec->discarded = true;
            }
        }
    }
    free(comdat_leader);

    /* 4. Propagate discards to associative COMDAT sections (.pdata / .xdata) */
    bool changed = true;
    while (changed) {
        changed = false;
        for (uint32_t s = 0; s < nsec; s++) {
            IN_SEC *sec = &obj->secs[s];
            if (!sec->discarded && sec->comdat_sel == 5 && sec->assoc_sec > 0 && sec->assoc_sec <= nsec) {
                if (obj->secs[sec->assoc_sec - 1].discarded) {
                    sec->discarded = true;
                    changed = true;
                }
            }
        }
    }

    /* 5. Register defined external symbols, COMMON symbols, and weak externals */
    for (uint32_t i = 0; i < nsyms; ) {
        const uint8_t *sp = buf + symoff + (size_t)i * sym_stride;
        uint8_t naux = is_bigobj ? sp[19] : sp[17];
        OBJ_SYM *os = &obj->syms[i];

        if (os->sclass == 2 /* EXTERNAL */) {
            int32_t gid = lnk_intern_sym(L, os->name);
            os->global_sym = gid;
            if (os->sec_num > 0 && (uint32_t)os->sec_num <= nsec) {
                IN_SEC *sec = &obj->secs[os->sec_num - 1];
                if (!sec->discarded) {
                    bool is_comdat = (sec->chars & SCN_LNK_COMDAT) != 0;
                    if (L->syms[gid].kind == SYM_UNDEF) {
                        L->syms[gid].kind = SYM_DEFINED;
                        L->syms[gid].obj_idx = obj_idx;
                        L->syms[gid].sec_idx = os->sec_num - 1;
                        L->syms[gid].offset = os->value;
                        L->syms[gid].is_comdat_def = is_comdat;
                    } else if (L->syms[gid].kind == SYM_DEFINED && !is_comdat && !L->syms[gid].is_comdat_def &&
                               L->syms[gid].obj_idx != obj_idx && L->syms[gid].obj_idx > 0) {
                        char fsym[768];
                        msvc_format_symbol(os->name, fsym, sizeof(fsym));
                        const char *prev_obj = L->objs[L->syms[gid].obj_idx]->name;
                        if (L->force_multiple) {
                            if (!lnk_warn_ignored(L, 4006)) {
                                fprintf(stderr, "%s : warning LNK4006: %s already defined in %s; second definition ignored\n",
                                        short_path_name(obj->name), fsym, short_path_name(prev_obj));
                                L->n_warnings++;
                            }
                        } else {
                            fprintf(stderr, "%s : error LNK2005: %s already defined in %s\n",
                                    short_path_name(obj->name), fsym, short_path_name(prev_obj));
                            L->n_dup_errors++;
                        }
                    }
                }
            } else if (os->sec_num == -1 /* ABSOLUTE */) {
                if (L->syms[gid].kind == SYM_UNDEF) {
                    L->syms[gid].kind = SYM_ABS;
                    L->syms[gid].offset = os->value;
                }
            } else if (os->sec_num == 0 && os->value > 0 /* COMMON */) {
                if (L->syms[gid].kind == SYM_UNDEF) {
                    /* Allocate in synthetic BSS object */
                    COFF_OBJ *so = L->objs[L->synth_obj_idx];
                    uint32_t bss_idx = so->nsec++;
                    so->secs = realloc(so->secs, (so->nsec + 1) * sizeof(IN_SEC));
                    IN_SEC *bs = &so->secs[bss_idx];
                    memset(bs, 0, sizeof(*bs));
                    bs->name = strdup(".bss$common");
                    bs->prefix = strdup(".bss");
                    bs->suffix = strdup("$common");
                    bs->is_bss = true;
                    bs->virt_size = os->value;
                    bs->align = 16;
                    bs->bucket = OUT_DATA;
                    bs->chars = SCN_CNT_UNINIT_DATA | SCN_MEM_READ | SCN_MEM_WRITE;
                    L->syms[gid].kind = SYM_DEFINED;
                    L->syms[gid].obj_idx = L->synth_obj_idx;
                    L->syms[gid].sec_idx = (int32_t)bss_idx;
                    L->syms[gid].offset = 0;
                }
            }
        } else if (os->sclass == 105 /* WEAK_EXTERNAL */ && naux >= 1 && i + 1 < nsyms) {
            int32_t gid = lnk_intern_sym(L, os->name);
            os->global_sym = gid;
            const uint8_t *aux = buf + symoff + (size_t)(i + 1) * sym_stride;
            uint32_t tag = rd_u32(aux);
            if (tag < nsyms && obj->syms[tag].name) {
                int32_t def_gid = lnk_intern_sym(L, obj->syms[tag].name);
                if (L->syms[gid].alias_sym < 0)
                    L->syms[gid].alias_sym = def_gid;
            }
        }
        i += 1u + naux;
    }

    /* 6. Queue undefined external symbols referenced by relocations of NON-discarded sections,
     *    recording exact referencing object + enclosing function name for stock-MSVC LNK2019! */
    for (uint32_t s = 0; s < nsec; s++) {
        IN_SEC *sec = &obj->secs[s];
        if (sec->discarded || sec->nrel == 0) continue;
        bool in_code = (sec->bucket == OUT_TEXT);
        for (uint32_t r = 0; r < sec->nrel; r++) {
            uint32_t rva_in_sec = rd_u32(buf + sec->reloff + (size_t)r * 10);
            uint32_t rsym = rd_u32(buf + sec->reloff + (size_t)r * 10 + 4);
            if (rsym >= nsyms) continue;
            int32_t gid = obj->syms[rsym].global_sym;
            if (gid >= 0) {
                L->syms[gid].referenced = true;
                if (!L->syms[gid].ref_obj) {
                    L->syms[gid].ref_obj = obj->name;
                    L->syms[gid].ref_is_code = in_code;
                    /* Find nearest enclosing symbol in this section for "referenced in function ..." */
                    const char *best_fn = NULL;
                    uint32_t best_val = 0;
                    for (uint32_t si = 0; si < nsyms; si++) {
                        OBJ_SYM *cand = &obj->syms[si];
                        if (!cand->name || cand->sec_num != (int32_t)(s + 1)) continue;
                        if (cand->sclass != 2 && cand->sclass != 3) continue;
                        if (cand->name[0] == '.' || cand->name[0] == '$') continue;
                        if (cand->value <= rva_in_sec && (!best_fn || cand->value >= best_val)) {
                            best_fn = cand->name;
                            best_val = cand->value;
                        }
                    }
                    if (best_fn) L->syms[gid].ref_func = strdup(best_fn);
                }
                if (L->syms[gid].kind == SYM_UNDEF) {
                    lnk_push_undef(L, gid);
                }
            }
        }
    }

    return true;
}

static bool archive_member_pulled(ARCHIVE *ar, uint32_t off) {
    for (size_t i = 0; i < ar->pulled_len; i++)
        if (ar->pulled_offs[i] == off) return true;
    return false;
}

static void archive_mark_pulled(ARCHIVE *ar, uint32_t off) {
    if (ar->pulled_len == ar->pulled_cap) {
        ar->pulled_cap = ar->pulled_cap ? ar->pulled_cap * 2 : 64;
        ar->pulled_offs = realloc(ar->pulled_offs, ar->pulled_cap * sizeof(uint32_t));
    }
    ar->pulled_offs[ar->pulled_len++] = off;
}

static bool lnk_load_pending_defaultlibs(LINKER *L, bool *fatal_missing) {
    size_t prev = L->n_libs;
    for (size_t i = 0; i < L->n_defaultlibs; i++) {
        if (L->defaultlibs[i]) {
            if (!lnk_load_archive(L, L->defaultlibs[i])) {
                char disp[PATH_MAX];
                const char *nm = L->defaultlibs[i];
                if (strrchr(nm, '.') == NULL) snprintf(disp, sizeof(disp), "%s.lib", nm);
                else snprintf(disp, sizeof(disp), "%s", nm);
                fprintf(stderr, "LINK : fatal error LNK1104: cannot open file '%s'\n", disp);
                if (fatal_missing) *fatal_missing = true;
            }
            free(L->defaultlibs[i]);
            L->defaultlibs[i] = NULL;
        }
    }
    if (L->n_libs > prev) {
        /* Re-queue any still-undefined referenced symbols so newly loaded archives can satisfy them! */
        for (size_t i = 0; i < L->n_syms; i++) {
            if (L->syms[i].referenced && L->syms[i].kind == SYM_UNDEF)
                lnk_push_undef(L, (int32_t)i);
        }
        return true;
    }
    return false;
}

/* ============================================================================
 * Layout & Emission Helpers
 * ============================================================================ */
typedef struct {
    int32_t  obj_idx;
    int32_t  sec_idx;
    IN_SEC  *sec;
} SEC_REF;

static int cmp_sec_ref(const void *a, const void *b) {
    const SEC_REF *sa = (const SEC_REF *)a;
    const SEC_REF *sb = (const SEC_REF *)b;
    /* In OUT_DATA, keep all initialized sections before BSS! */
    if (sa->sec->is_bss != sb->sec->is_bss) return sa->sec->is_bss ? 1 : -1;
    int c = strcmp(sa->sec->prefix, sb->sec->prefix);
    if (c != 0) return c;
    c = strcmp(sa->sec->suffix, sb->sec->suffix);
    if (c != 0) return c;
    if (sa->obj_idx != sb->obj_idx) return sa->obj_idx < sb->obj_idx ? -1 : 1;
    return sa->sec_idx < sb->sec_idx ? -1 : (sa->sec_idx > sb->sec_idx ? 1 : 0);
}

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x < y) ? -1 : (x > y ? 1 : 0);
}

static int cmp_pdata_x64(const void *a, const void *b) {
    uint32_t x = rd_u32((const uint8_t *)a), y = rd_u32((const uint8_t *)b);
    return (x < y) ? -1 : (x > y ? 1 : 0);
}

static int cmp_pdata_arm64(const void *a, const void *b) {
    uint32_t x = rd_u32((const uint8_t *)a), y = rd_u32((const uint8_t *)b);
    return (x < y) ? -1 : (x > y ? 1 : 0);
}

static int cmp_imp_ptr(const void *a, const void *b) {
    const IMP_ENTRY *ia = *(const IMP_ENTRY *const *)a;
    const IMP_ENTRY *ib = *(const IMP_ENTRY *const *)b;
    int c = strcmp(ia->dll_low, ib->dll_low);
    if (c != 0) return c;
    if (ia->by_ordinal != ib->by_ordinal) return ia->by_ordinal ? -1 : 1;
    if (ia->by_ordinal) return (int)ia->ordinal - (int)ib->ordinal;
    return strcmp(ia->imp_name, ib->imp_name);
}

/* Read response file (@file) supporting UTF-16LE BOM or UTF-8 */
static char *read_response_file(const char *path) {
    size_t sz = 0;
    uint8_t *raw = read_entire_file(path, &sz);
    if (!raw) return NULL;
    if (sz >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        size_t nch = (sz - 2) / 2;
        char *out = malloc(nch * 3 + 4);
        size_t o = 0;
        for (size_t i = 0; i < nch; i++) {
            uint16_t c = (uint16_t)rd_u16(raw + 2 + i * 2);
            if (c < 0x80) out[o++] = (char)c;
            else if (c < 0x800) { out[o++] = (char)(0xC0 | (c >> 6)); out[o++] = (char)(0x80 | (c & 0x3F)); }
            else { out[o++] = (char)(0xE0 | (c >> 12)); out[o++] = (char)(0x80 | ((c >> 6) & 0x3F)); out[o++] = (char)(0x80 | (c & 0x3F)); }
        }
        out[o] = '\0';
        free(raw);
        return out;
    }
    return (char *)raw;
}

static void expand_args(int argc, char **argv, char ***out_argv, int *out_argc) {
    size_t cap = (size_t)argc + 32, n = 0;
    char **res = malloc(cap * sizeof(char *));
    for (int i = 0; i < argc; i++) {
        if (argv[i][0] == '@') {
            char rp[PATH_MAX];
            win_to_posix_path(argv[i] + 1, rp, sizeof(rp));
            char *txt = read_response_file(rp);
            if (txt) {
                char **sub = NULL;
                int ns = split_quoted_tokens(txt, &sub);
                free(txt);
                for (int j = 0; j < ns; j++) {
                    if (n == cap) { cap *= 2; res = realloc(res, cap * sizeof(char *)); }
                    res[n++] = sub[j];
                }
                free(sub);
                continue;
            }
        }
        if (n == cap) { cap *= 2; res = realloc(res, cap * sizeof(char *)); }
        res[n++] = strdup(argv[i]);
    }
    *out_argv = res;
    *out_argc = (int)n;
}

static int32_t resolve_final_sym(LINKER *L, int32_t gid) {
    int depth = 0;
    while (gid >= 0 && L->syms[gid].kind == SYM_UNDEF && L->syms[gid].alias_sym >= 0 && depth < 16) {
        gid = L->syms[gid].alias_sym;
        depth++;
    }
    return gid;
}

static bool is_known_noop_link_opt(const char *opt) {
    static const char *prefixes[] = {
        "LINK", "ERRORREPORT:", "DEBUG", "PDB:", "PDBALTPATH:", "INCREMENTAL",
        "OPT:", "NXCOMPAT", "DYNAMICBASE", "HIGHENTROPYVA", "LARGEADDRESSAWARE",
        "MANIFEST", "GUARD:", "CETCOMPAT", "LTCG", "ALIGN:", "FILEALIGN:",
        "STACK:", "HEAP:", "BASE:", "VERSION:", "OSVERSION:", "IMPLIB:",
        "RELEASE", "FIXED", "MERGE:", "SECTION:", "STUB:", "DEF:", "TLBID:",
        "DELAYLOAD:", "TSAWARE", "APPCONTAINER", "DEPENDENTLOADFLAG:",
        "NOCOFFGRPINFO", "EMITPOGOPHASEINFO", "CGTHREADS:", "BREPRO",
        "FASTLINK", "SAFESEH", "SWAPRUN:", "DRIVER", "ALLOWISOLATION",
        "ALLOWBIND", "INTEGRITYCHECK", "WINMD", "NATVIS:", "SOURCELINK:",
        "FUNCTIONPADMIN", "ORDER:", "STUB:", "PROFILE", "NOVCFEATURE",
        "EMITTOOLVERSIONINFO", "KERNEL", "DEPENDENTLOADFLAG", NULL
    };
    for (int i = 0; prefixes[i]; i++) {
        size_t l = strlen(prefixes[i]);
        if (prefixes[i][l - 1] == ':') {
            if (strncasecmp(opt, prefixes[i], l) == 0) return true;
        } else {
            if (strcasecmp(opt, prefixes[i]) == 0 ||
                (strncasecmp(opt, prefixes[i], l) == 0 && (opt[l] == ':' || opt[l] == '\0')))
                return true;
        }
    }
    return false;
}

/* ============================================================================
 * Main PE32+ Linker Entrypoint (`coff_link_main`)
 * ============================================================================ */
int coff_link_main(int argc, char **argv, const char *default_arch) {
    double t_start = mono_now_sec();
    LINKER L;
    memset(&L, 0, sizeof(L));
    L.image_base = 0x140000000ULL;
    L.subsystem = 3; /* IMAGE_SUBSYSTEM_WINDOWS_CUI */
    L.verbose = getenv("MSVC_LINKER_VERBOSE") != NULL;
    smap_init(&L.sym_map, 16384);
    smap_init(&L.arch_sym_map, 32768);
    smap_init(&L.imp_map, 1024);
    smap_init(&L.loaded_lib_names, 64);

    if (default_arch) {
        if (strcasecmp(default_arch, "arm64") == 0) L.machine = MACH_ARM64;
        else if (strcasecmp(default_arch, "x64") == 0 || strcasecmp(default_arch, "amd64") == 0) L.machine = MACH_X64;
    }

    /* Create synthetic object 0 for COMMON / zero-data builtins */
    COFF_OBJ *synth = calloc(1, sizeof(*synth));
    synth->name = strdup("<linker-synth>");
    L.objs = malloc(128 * sizeof(COFF_OBJ *));
    L.cap_objs = 128;
    L.objs[0] = synth;
    L.n_objs = 1;
    L.synth_obj_idx = 0;

    /* Add a 64-byte zero section in synth object for builtin zero-data symbols (__guard_*, etc.) */
    synth->secs = calloc(2, sizeof(IN_SEC));
    synth->nsec = 1;
    synth->secs[0].name = strdup(".rdata$synth_zero");
    synth->secs[0].prefix = strdup(".rdata");
    synth->secs[0].suffix = strdup("$synth_zero");
    static const uint8_t zero64[64] = {0};
    synth->secs[0].raw = zero64;
    synth->secs[0].raw_size = 64;
    synth->secs[0].virt_size = 64;
    synth->secs[0].align = 16;
    synth->secs[0].bucket = OUT_RDATA;
    synth->secs[0].chars = SCN_CNT_INIT_DATA | SCN_MEM_READ;

    /* Seed LIBPATH from %LIB% environment variable */
    const char *env_lib = getenv("LIB");
    if (env_lib && env_lib[0]) {
        char *copy = strdup(env_lib);
        char *sp = NULL;
        for (char *tok = strtok_r(copy, ";", &sp); tok; tok = strtok_r(NULL, ";", &sp)) {
            if (*tok) lnk_add_libpath(&L, tok);
        }
        free(copy);
    }

    char **eargv = NULL;
    int eargc = 0;
    expand_args(argc, argv, &eargv, &eargc);

    char **input_objs = calloc((size_t)eargc + 1, sizeof(char *));
    size_t n_in_objs = 0;
    char **input_libs = calloc((size_t)eargc + 1, sizeof(char *));
    size_t n_in_libs = 0;

    /* Pre-pass: collect /NOLOGO, /WX, /IGNORE:, /NODEFAULTLIB before emitting any option warnings */
    for (int i = 0; i < eargc; i++) {
        const char *a = eargv[i];
        if (!a[0]) continue;
        struct stat st_chk;
        bool is_posix_path = (a[0] == '/') && (stat(a, &st_chk) == 0 ||
            (strchr(a + 1, '/') != NULL && (strchr(a, ':') == NULL || strchr(a + 1, '/') < strchr(a, ':'))));
        if ((a[0] == '/' || a[0] == '-') && !is_posix_path) {
            const char *opt = a + 1;
            if (strcasecmp(opt, "NOLOGO") == 0) L.nologo = true;
            else if (strcasecmp(opt, "WX") == 0) L.wx_errors = true;
            else if (strcasecmp(opt, "WX:NO") == 0) L.wx_errors = false;
            else if (strncasecmp(opt, "IGNORE:", 7) == 0) lnk_add_ignore(&L, opt + 7);
            else if (strcasecmp(opt, "NODEFAULTLIB") == 0) L.nodefaultlib_all = true;
            else if (strncasecmp(opt, "NODEFAULTLIB:", 13) == 0) lnk_add_nodefaultlib(&L, opt + 13);
        }
    }

    for (int i = 0; i < eargc; i++) {
        const char *a = eargv[i];
        if (!a[0]) continue;
        struct stat st_chk;
        bool is_posix_path = (a[0] == '/') && (stat(a, &st_chk) == 0 ||
            (strchr(a + 1, '/') != NULL && (strchr(a, ':') == NULL || strchr(a + 1, '/') < strchr(a, ':'))));
        if ((a[0] == '/' || a[0] == '-') && !is_posix_path) {
            const char *opt = a + 1;
            if (strcasecmp(opt, "NOLOGO") == 0 || strcasecmp(opt, "WX") == 0 ||
                strcasecmp(opt, "WX:NO") == 0 || strncasecmp(opt, "IGNORE:", 7) == 0 ||
                strcasecmp(opt, "NODEFAULTLIB") == 0 || strncasecmp(opt, "NODEFAULTLIB:", 13) == 0) {
                /* already handled in pre-pass */
            } else if (strcasecmp(opt, "VERBOSE") == 0) {
                L.verbose = true; L.verbose_lib = true; L.verbose_unused = true;
            } else if (strncasecmp(opt, "VERBOSE:", 8) == 0) {
                if (strcasecmp(opt + 8, "LIB") == 0) L.verbose_lib = true;
                else if (strcasecmp(opt + 8, "UNUSEDLIBS") == 0) L.verbose_unused = true;
                else { L.verbose = true; L.verbose_lib = true; }
            } else if (strcasecmp(opt, "TIME") == 0 || strcasecmp(opt, "TIME+") == 0) {
                L.show_time = true;
            } else if (strcasecmp(opt, "FORCE") == 0 || strcasecmp(opt, "FORCE:MULTIPLE") == 0) {
                L.force_multiple = true;
            } else if (strcasecmp(opt, "MAP") == 0) {
                L.emit_map = true;
            } else if (strncasecmp(opt, "MAP:", 4) == 0) {
                L.emit_map = true;
                win_to_posix_path(opt + 4, L.map_path, sizeof(L.map_path));
            } else if (strncasecmp(opt, "OUT:", 4) == 0) {
                win_to_posix_path(opt + 4, L.out_path, sizeof(L.out_path));
            } else if (strncasecmp(opt, "LIBPATH:", 8) == 0) {
                lnk_add_libpath(&L, opt + 8);
            } else if (strncasecmp(opt, "MACHINE:", 8) == 0) {
                if (strcasecmp(opt + 8, "ARM64") == 0) L.machine = MACH_ARM64;
                else if (strcasecmp(opt + 8, "X64") == 0 || strcasecmp(opt + 8, "AMD64") == 0) L.machine = MACH_X64;
            } else if (strncasecmp(opt, "ENTRY:", 6) == 0) {
                snprintf(L.entry_sym, sizeof(L.entry_sym), "%s", opt + 6);
            } else if (strncasecmp(opt, "SUBSYSTEM:", 10) == 0) {
                if (strncasecmp(opt + 10, "WINDOWS", 7) == 0) L.subsystem = 2;
                else if (strncasecmp(opt + 10, "CONSOLE", 7) == 0) L.subsystem = 3;
            } else if (strcasecmp(opt, "DLL") == 0) {
                L.is_dll = true;
            } else if (strncasecmp(opt, "DEFAULTLIB:", 11) == 0) {
                lnk_add_defaultlib(&L, opt + 11);
            } else if (strncasecmp(opt, "INCLUDE:", 8) == 0) {
                int32_t id = lnk_intern_sym(&L, opt + 8);
                L.syms[id].referenced = true;
                L.syms[id].ref_obj = "<command-line>";
                lnk_push_undef(&L, id);
            } else if (strncasecmp(opt, "EXPORT:", 7) == 0) {
                lnk_add_export(&L, opt + 7);
            } else if (strncasecmp(opt, "ALTERNATENAME:", 14) == 0) {
                const char *eq = strchr(opt + 14, '=');
                if (eq) {
                    char from[512];
                    size_t fl = (size_t)(eq - (opt + 14));
                    if (fl >= sizeof(from)) fl = sizeof(from) - 1;
                    memcpy(from, opt + 14, fl); from[fl] = '\0';
                    lnk_add_altname(&L, from, eq + 1);
                }
            } else if (!is_known_noop_link_opt(opt)) {
                if (!lnk_warn_ignored(&L, 4044)) {
                    fprintf(stderr, "LINK : warning LNK4044: unrecognized option '/%s'; ignored\n", opt);
                    L.n_warnings++;
                }
            }
            continue;
        }
        char p[PATH_MAX];
        win_to_posix_path(a, p, sizeof(p));
        size_t pl = strlen(p);
        if (pl >= 4 && strcasecmp(p + pl - 4, ".lib") == 0) {
            input_libs[n_in_libs++] = strdup(p);
        } else {
            input_objs[n_in_objs++] = strdup(p);
        }
    }

    if (!L.nologo) {
        printf("Microsoft (R) Incremental Linker Version 14.44.35207.0\n"
               "Copyright (C) Microsoft Corporation.  All rights reserved.\n\n");
    }

    if (n_in_objs == 0) {
        fprintf(stderr, "LINK : fatal error LNK1104: no input files\n");
        return 1;
    }

    /* Default output name if /OUT: not specified */
    if (!L.out_path[0]) {
        snprintf(L.out_path, sizeof(L.out_path), "%s", input_objs[0]);
        char *dot = strrchr(L.out_path, '.');
        if (dot) strcpy(dot, L.is_dll ? ".dll" : ".exe");
        else strcat(L.out_path, L.is_dll ? ".dll" : ".exe");
    }

    if (!L.nologo) {
        printf("/out:%s \n", short_path_name(L.out_path));
        for (size_t i = 0; i < n_in_objs; i++) printf("%s \n", short_path_name(input_objs[i]));
        for (size_t i = 0; i < n_in_libs; i++) printf("%s \n", short_path_name(input_libs[i]));
        fflush(stdout);
    }

    if (L.verbose) printf("\nStarting pass 1\n");

    /* 1. Parse all direct input .obj files */
    for (size_t i = 0; i < n_in_objs; i++) {
        size_t sz = 0;
        uint8_t *buf = read_entire_file(input_objs[i], &sz);
        if (!buf) {
            fprintf(stderr, "LINK : fatal error LNK1104: cannot open file '%s'\n", input_objs[i]);
            return 1;
        }
        if (!parse_coff_object(&L, input_objs[i], buf, sz, true)) {
            return 1;
        }
    }

    /* 2. Select entry point symbol */
    if (!L.entry_sym[0]) {
        if (L.is_dll) strcpy(L.entry_sym, "_DllMainCRTStartup");
        else if (smap_get(&L.sym_map, "wmain") >= 0 && L.syms[smap_get(&L.sym_map, "wmain")].kind == SYM_DEFINED)
            strcpy(L.entry_sym, "wmainCRTStartup");
        else if (smap_get(&L.sym_map, "WinMain") >= 0 && L.syms[smap_get(&L.sym_map, "WinMain")].kind == SYM_DEFINED)
            strcpy(L.entry_sym, "WinMainCRTStartup");
        else if (smap_get(&L.sym_map, "wWinMain") >= 0 && L.syms[smap_get(&L.sym_map, "wWinMain")].kind == SYM_DEFINED)
            strcpy(L.entry_sym, "wWinMainCRTStartup");
        else
            strcpy(L.entry_sym, "mainCRTStartup");
    }
    int32_t entry_gid = lnk_intern_sym(&L, L.entry_sym);
    L.syms[entry_gid].referenced = true;
    if (!L.syms[entry_gid].ref_obj) L.syms[entry_gid].ref_obj = "LINK";
    lnk_push_undef(&L, entry_gid);

    /* If any input object uses thread_local (_tls_index or .tls section), pull _tls_used! */
    bool uses_tls = (smap_get(&L.sym_map, "_tls_index") >= 0);
    for (size_t oi = 1; oi < L.n_objs && !uses_tls; oi++) {
        for (uint32_t si = 0; si < L.objs[oi]->nsec; si++) {
            if (!L.objs[oi]->secs[si].discarded && L.objs[oi]->secs[si].bucket == OUT_TLS) {
                uses_tls = true; break;
            }
        }
    }
    if (uses_tls) {
        int32_t tid = lnk_intern_sym(&L, "_tls_used");
        L.syms[tid].referenced = true;
        lnk_push_undef(&L, tid);
    }

    /* Report direct-object /FAILIFMISMATCH (LNK2038) & duplicate (LNK2005) errors before loading libs */
    if (L.n_mismatch_errors > 0) {
        fprintf(stderr, "%s : fatal error LNK1319: %d mismatches detected\n",
                short_path_name(L.out_path), L.n_mismatch_errors);
        return 1;
    }
    if (L.n_dup_errors > 0) {
        fprintf(stderr, "%s : fatal error LNK1169: one or more multiply defined symbols found\n",
                short_path_name(L.out_path));
        return 1;
    }

    if (L.verbose || L.verbose_lib) printf("\nSearching libraries\n");

    /* 3. Load explicit .lib inputs & standard Windows libs */
    for (size_t i = 0; i < n_in_libs; i++) {
        if (!lnk_load_archive(&L, input_libs[i])) {
            fprintf(stderr, "LINK : fatal error LNK1104: cannot open file '%s'\n", input_libs[i]);
            return 1;
        }
    }
    bool missing_deflib = false;
    lnk_load_pending_defaultlibs(&L, &missing_deflib);
    if (missing_deflib) return 1;
    if (!L.nodefaultlib_all && !lnk_is_nodefaultlib(&L, "kernel32"))
        lnk_load_archive(&L, "kernel32.lib");

    /* 4. Archive symbol resolution fixpoint loop */
    bool resolved_any = true;
    while (resolved_any) {
        resolved_any = false;
        while (L.undef_head < L.undef_tail) {
            int32_t gid = L.undef_q[L.undef_head++];
            if (L.syms[gid].kind != SYM_UNDEF) continue;

            int32_t loc_id = smap_get(&L.arch_sym_map, L.syms[gid].name);
            if (loc_id < 0) continue;
            ARCH_LOC loc = L.arch_locs[loc_id];
            ARCHIVE *ar = &L.libs[loc.lib_idx];
            if (loc.member_off & 0x80000000u) {
                /* Compact !ILIB import entry — O(1) direct registration! */
                ILIB_ENT *ie = &L.ilib_ents[loc.member_off & 0x7FFFFFFFu];
                ar->used_any = true;
                if (L.verbose) {
                    char fsym[768];
                    msvc_format_symbol(L.syms[gid].name, fsym, sizeof(fsym));
                    printf("      Found %s\n", fsym);
                    if (L.syms[gid].ref_obj)
                        printf("        Referenced in %s\n", short_path_name(L.syms[gid].ref_obj));
                    printf("        Loaded %s(%s)\n", short_path_name(ar->path), ie->dll_name);
                }
                register_short_import_fields(&L, ie->dll_name, ie->sym_name,
                                             ie->imp_type, ie->name_type, ie->ord_hint);
                resolved_any = true;
                continue;
            }
            if (archive_member_pulled(ar, loc.member_off)) continue;
            archive_mark_pulled(ar, loc.member_off);
            ar->used_any = true;

            if (loc.member_off + 60 > ar->sz) continue;
            size_t msz = (size_t)strtoull((const char *)(ar->buf + loc.member_off + 48), NULL, 10);
            if (loc.member_off + 60 + msz > ar->sz) continue;

            char mbn[256], mname[512];
            archive_member_name(ar, loc.member_off, mbn, sizeof(mbn));
            snprintf(mname, sizeof(mname), "%s(%s)", short_path_name(ar->path), mbn);
            if (L.verbose) {
                char fsym[768];
                msvc_format_symbol(L.syms[gid].name, fsym, sizeof(fsym));
                printf("      Found %s\n", fsym);
                if (L.syms[gid].ref_obj)
                    printf("        Referenced in %s\n", short_path_name(L.syms[gid].ref_obj));
                printf("        Loaded %s\n", mname);
            }
            parse_coff_object(&L, mname, ar->buf + loc.member_off + 60, msz, false);
            lnk_load_pending_defaultlibs(&L, &missing_deflib);
            if (missing_deflib) return 1;
            resolved_any = true;
        }

        /* Apply /ALTERNATENAME: directives */
        for (size_t i = 0; i < L.n_alt_names; i++) {
            int32_t fid = smap_get(&L.sym_map, L.alt_names[i].from);
            if (fid >= 0 && L.syms[fid].kind == SYM_UNDEF && L.syms[fid].alias_sym < 0) {
                int32_t tid = lnk_intern_sym(&L, L.alt_names[i].to);
                L.syms[fid].alias_sym = tid;
                if (L.syms[tid].kind == SYM_UNDEF) {
                    L.syms[tid].referenced = true;
                    lnk_push_undef(&L, tid);
                    resolved_any = true;
                }
            }
        }

        /* Trigger weak external defaults for any still-undefined referenced symbols */
        for (size_t i = 0; i < L.n_syms; i++) {
            if (L.syms[i].referenced && L.syms[i].kind == SYM_UNDEF && L.syms[i].alias_sym >= 0) {
                int32_t tid = L.syms[i].alias_sym;
                if (!L.syms[tid].referenced) {
                    L.syms[tid].referenced = true;
                    if (L.syms[tid].kind == SYM_UNDEF) {
                        lnk_push_undef(&L, tid);
                        resolved_any = true;
                    }
                }
            }
        }
    }

    if (L.verbose || L.verbose_lib) printf("\nFinished searching libraries\n");
    if (L.verbose) printf("\nFinished pass 1\n\n");
    double t_pass1 = mono_now_sec();
    if (L.show_time)
        printf("Pass 1: Interval #1, time = %.3fs\n", t_pass1 - t_start);

    if (L.verbose_unused) {
        bool any_unused = false;
        for (size_t i = 0; i < L.n_libs; i++) {
            if (!L.libs[i].used_any) {
                if (!any_unused) { printf("Unused libraries:\n"); any_unused = true; }
                printf("  %s\n", L.libs[i].path);
            }
        }
        if (any_unused) printf("\n");
    }

    if (L.n_mismatch_errors > 0) {
        fprintf(stderr, "%s : fatal error LNK1319: %d mismatches detected\n",
                short_path_name(L.out_path), L.n_mismatch_errors);
        return 1;
    }
    if (L.n_dup_errors > 0) {
        fprintf(stderr, "%s : fatal error LNK1169: one or more multiply defined symbols found\n",
                short_path_name(L.out_path));
        return 1;
    }

    /* 5. Synthesize standard linker builtin symbols if referenced & undefined */
    static const char *zero_builtins[] = {
        "__guard_fids_table", "__guard_fids_count", "__guard_flags",
        "__guard_iat_table", "__guard_iat_count", "__guard_longjmp_table",
        "__guard_longjmp_count", "__guard_eh_cont_table", "__guard_eh_cont_count",
        "__guard_dispatch_icall_fptr", "__guard_check_icall_fptr",
        "__enclave_config", "__volatile_metadata", "_load_config_used",
        "__safe_se_handler_table", "__safe_se_handler_count",
        "_tls_index", NULL
    };
    int32_t ib_id = smap_get(&L.sym_map, "__ImageBase");
    if (ib_id >= 0 && L.syms[ib_id].kind == SYM_UNDEF) L.syms[ib_id].kind = SYM_IMAGE_BASE;
    for (int i = 0; zero_builtins[i]; i++) {
        int32_t id = smap_get(&L.sym_map, zero_builtins[i]);
        if (id >= 0 && L.syms[id].kind == SYM_UNDEF) {
            L.syms[id].kind = SYM_SYNTH_ZERO;
            L.syms[id].obj_idx = L.synth_obj_idx;
            L.syms[id].sec_idx = 0;
            L.syms[id].offset = 0;
        }
    }

    /* 6. Check for missing entry point & unresolved externals (stock-MSVC LNK2019 / LNK2001 / LNK1561 / LNK1120) */
    if (L.syms[resolve_final_sym(&L, entry_gid)].kind == SYM_UNDEF) {
        fprintf(stderr, "LINK : fatal error LNK1561: entry point must be defined (missing '%s')\n", L.entry_sym);
        return 1;
    }
    int n_unresolved = 0;
    for (size_t i = 0; i < L.n_syms; i++) {
        if (!L.syms[i].referenced) continue;
        int32_t fin = resolve_final_sym(&L, (int32_t)i);
        GSYM *g = &L.syms[fin];
        if (g->kind == SYM_UNDEF) {
            if (n_unresolved < 50) {
                char fsym[768], ffn[768];
                msvc_format_symbol(L.syms[i].name, fsym, sizeof(fsym));
                const char *ro = L.syms[i].ref_obj ? short_path_name(L.syms[i].ref_obj) : "LINK";
                if (L.syms[i].ref_is_code && L.syms[i].ref_func) {
                    msvc_format_symbol(L.syms[i].ref_func, ffn, sizeof(ffn));
                    fprintf(stderr, "%s : error LNK2019: unresolved external symbol %s referenced in function %s\n",
                            ro, fsym, ffn);
                } else {
                    fprintf(stderr, "%s : error LNK2001: unresolved external symbol %s\n", ro, fsym);
                }
            }
            n_unresolved++;
        } else if (g->kind == SYM_IMPORT_IAT) {
            L.imports[g->imp_idx].iat_used = true;
        } else if (g->kind == SYM_IMPORT_THUNK) {
            L.imports[g->imp_idx].iat_used = true;
            L.imports[g->imp_idx].thunk_used = true;
        }
    }
    if (n_unresolved > 0) {
        fprintf(stderr, "%s : fatal error LNK1120: %d unresolved externals\n",
                short_path_name(L.out_path), n_unresolved);
        return 1;
    }

    if (L.wx_errors && L.n_warnings > 0) {
        fprintf(stderr, "LINK : fatal error LNK2220: no file created - warnings treated as errors (/WX)\n");
        return 1;
    }

    if (L.verbose) {
        printf("Starting pass 2\n");
        for (size_t oi = 1; oi < L.n_objs; oi++)
            printf("     %s\n", L.objs[oi]->name);
    }

    /* 7. Collect & sort non-discarded input sections into PE buckets */
    SEC_REF *buckets[6] = {NULL};
    size_t b_cnt[6] = {0}, b_cap[6] = {0};
    for (size_t oi = 0; oi < L.n_objs; oi++) {
        COFF_OBJ *o = L.objs[oi];
        for (uint32_t si = 0; si < o->nsec; si++) {
            IN_SEC *s = &o->secs[si];
            if (s->discarded || s->bucket == OUT_NONE) continue;
            if (s->virt_size == 0 && s->raw_size == 0) continue;
            OUT_BUCKET b = s->bucket;
            if (b_cnt[b] == b_cap[b]) {
                b_cap[b] = b_cap[b] ? b_cap[b] * 2 : 256;
                buckets[b] = realloc(buckets[b], b_cap[b] * sizeof(SEC_REF));
            }
            buckets[b][b_cnt[b]].obj_idx = (int32_t)oi;
            buckets[b][b_cnt[b]].sec_idx = (int32_t)si;
            buckets[b][b_cnt[b]].sec = s;
            b_cnt[b]++;
        }
    }
    for (int b = 1; b <= 5; b++) {
        if (b_cnt[b] > 1) qsort(buckets[b], b_cnt[b], sizeof(SEC_REF), cmp_sec_ref);
    }

    /* Collect referenced imports sorted by (dll_low, name) */
    IMP_ENTRY **used_imps = calloc(L.n_imports + 1, sizeof(IMP_ENTRY *));
    size_t n_used_imps = 0;
    size_t n_thunks = 0;
    for (size_t i = 0; i < L.n_imports; i++) {
        if (L.imports[i].iat_used) {
            used_imps[n_used_imps++] = &L.imports[i];
            if (L.imports[i].thunk_used) n_thunks++;
        }
    }
    if (n_used_imps > 1) qsort(used_imps, n_used_imps, sizeof(IMP_ENTRY *), cmp_imp_ptr);

    /* 8. Compute output section layout & RVAs */
    uint32_t out_raw_sz[6] = {0}, out_virt_sz[6] = {0}, out_rva[6] = {0};
    uint16_t pe_sec_idx[6] = {0};
    uint16_t cur_pe_sec = 0;

    for (int b = 1; b <= 5; b++) {
        uint32_t cur = 0;
        uint32_t raw_end = 0;
        for (size_t i = 0; i < b_cnt[b]; i++) {
            IN_SEC *s = buckets[b][i].sec;
            cur = (uint32_t)align_up64(cur, s->align);
            s->out_off = cur;
            if (!s->is_bss) raw_end = cur + s->raw_size;
            cur += s->virt_size;
        }
        out_raw_sz[b] = raw_end;
        out_virt_sz[b] = cur;
    }

    /* Reserve import thunks at end of .text */
    uint32_t thunk_stride = (L.machine == MACH_ARM64) ? 12u : 6u;
    uint32_t thunks_off = (uint32_t)align_up64(out_virt_sz[OUT_TEXT], 16);
    if (n_thunks > 0) {
        out_virt_sz[OUT_TEXT] = thunks_off + (uint32_t)n_thunks * thunk_stride;
        out_raw_sz[OUT_TEXT] = out_virt_sz[OUT_TEXT];
    }

    uint32_t cur_rva = 0x1000u;
    /* .text */
    out_rva[OUT_TEXT] = cur_rva;
    pe_sec_idx[OUT_TEXT] = ++cur_pe_sec;
    cur_rva = (uint32_t)align_up64(cur_rva + (out_virt_sz[OUT_TEXT] ? out_virt_sz[OUT_TEXT] : 1), 0x1000);
    uint32_t min_data_rva = (L.machine == MACH_ARM64) ? (uint32_t)align_up64(cur_rva, 0x4000) : cur_rva;

    /* .rdata */
    out_rva[OUT_RDATA] = cur_rva;
    pe_sec_idx[OUT_RDATA] = ++cur_pe_sec;
    cur_rva = (uint32_t)align_up64(cur_rva + (out_virt_sz[OUT_RDATA] ? out_virt_sz[OUT_RDATA] : 1), 0x1000);
    /* Guarantee ARM64 .data starts on a strictly later 16KB Apple Silicon page than .text! */
    if (L.machine == MACH_ARM64 && cur_rva < min_data_rva) {
        out_virt_sz[OUT_RDATA] = min_data_rva - out_rva[OUT_RDATA];
        cur_rva = min_data_rva;
    }

    /* .data */
    out_rva[OUT_DATA] = cur_rva;
    pe_sec_idx[OUT_DATA] = ++cur_pe_sec;
    cur_rva = (uint32_t)align_up64(cur_rva + (out_virt_sz[OUT_DATA] ? out_virt_sz[OUT_DATA] : 1), 0x1000);

    /* .tls (if any — separate section so SECREL offsets start at 0!) */
    bool has_tls = (out_virt_sz[OUT_TLS] > 0);
    if (has_tls) {
        out_rva[OUT_TLS] = cur_rva;
        pe_sec_idx[OUT_TLS] = ++cur_pe_sec;
        cur_rva = (uint32_t)align_up64(cur_rva + out_virt_sz[OUT_TLS], 0x1000);
    }

    /* .pdata (if any) */
    bool has_pdata = (out_virt_sz[OUT_PDATA] > 0);
    if (has_pdata) {
        out_rva[OUT_PDATA] = cur_rva;
        pe_sec_idx[OUT_PDATA] = ++cur_pe_sec;
        cur_rva = (uint32_t)align_up64(cur_rva + out_virt_sz[OUT_PDATA], 0x1000);
    }

    /* Assign final RVAs to input sections */
    for (int b = 1; b <= 5; b++) {
        for (size_t i = 0; i < b_cnt[b]; i++) {
            IN_SEC *s = buckets[b][i].sec;
            s->out_rva = out_rva[b] + s->out_off;
            s->out_sec_idx = pe_sec_idx[b];
        }
    }

    /* 9. Synthesize .idata (Import Directory + IAT + ILT + Names) */
    uint32_t idata_rva = cur_rva;
    uint16_t idata_sec_idx = 0;
    uint8_t *idata_buf = NULL;
    uint32_t idata_sz = 0;
    uint32_t imp_dir_rva = 0, imp_dir_sz = 0, iat_dir_rva = 0, iat_dir_sz = 0;

    if (n_used_imps > 0) {
        idata_sec_idx = ++cur_pe_sec;
        /* Count distinct DLLs */
        size_t ndlls = 0;
        for (size_t i = 0; i < n_used_imps; i++) {
            if (i == 0 || strcmp(used_imps[i]->dll_low, used_imps[i - 1]->dll_low) != 0) ndlls++;
        }
        size_t total_slots = n_used_imps + ndlls; /* 1 null terminator per DLL */
        uint32_t iat_off = 0;
        uint32_t idt_off = (uint32_t)(total_slots * 8);
        uint32_t ilt_off = idt_off + (uint32_t)((ndlls + 1) * 20);
        ilt_off = (uint32_t)align_up64(ilt_off, 8);
        uint32_t str_off = ilt_off + (uint32_t)(total_slots * 8);

        /* Calculate string/hint-name pool size */
        uint32_t cur_str = str_off;
        for (size_t i = 0; i < n_used_imps; i++) {
            if (i == 0 || strcmp(used_imps[i]->dll_low, used_imps[i - 1]->dll_low) != 0)
                cur_str += (uint32_t)strlen(used_imps[i]->dll_name) + 1;
            cur_str = (uint32_t)align_up64(cur_str, 2);
            if (!used_imps[i]->by_ordinal) {
                cur_str += 2 + (uint32_t)strlen(used_imps[i]->imp_name) + 1;
                cur_str = (uint32_t)align_up64(cur_str, 2);
            }
        }
        idata_sz = cur_str;
        idata_buf = calloc(1, idata_sz + 16);

        iat_dir_rva = idata_rva + iat_off;
        iat_dir_sz  = (uint32_t)(total_slots * 8);
        imp_dir_rva = idata_rva + idt_off;
        imp_dir_sz  = (uint32_t)((ndlls + 1) * 20);

        uint32_t slot = 0, dll_i = 0, s_off = str_off;
        uint32_t cur_thunk_rva = out_rva[OUT_TEXT] + thunks_off;
        for (size_t i = 0; i < n_used_imps; ) {
            size_t j = i;
            while (j < n_used_imps && strcmp(used_imps[j]->dll_low, used_imps[i]->dll_low) == 0) j++;

            /* Write DLL name */
            uint32_t dll_name_rva = idata_rva + s_off;
            size_t dl = strlen(used_imps[i]->dll_name) + 1;
            memcpy(idata_buf + s_off, used_imps[i]->dll_name, dl);
            s_off = (uint32_t)align_up64(s_off + dl, 2);

            /* Write IMAGE_IMPORT_DESCRIPTOR (20 bytes) */
            uint8_t *desc = idata_buf + idt_off + dll_i * 20;
            wr_u32(desc + 0,  idata_rva + ilt_off + slot * 8); /* OriginalFirstThunk (ILT) */
            wr_u32(desc + 4,  0);
            wr_u32(desc + 8,  0);
            wr_u32(desc + 12, dll_name_rva);
            wr_u32(desc + 16, idata_rva + iat_off + slot * 8); /* FirstThunk (IAT) */
            dll_i++;

            for (size_t k = i; k < j; k++) {
                IMP_ENTRY *ie = used_imps[k];
                ie->iat_rva = idata_rva + iat_off + slot * 8;
                if (ie->thunk_used) {
                    ie->thunk_rva = cur_thunk_rva;
                    cur_thunk_rva += thunk_stride;
                }
                uint64_t val = 0;
                if (ie->by_ordinal) {
                    val = (1ULL << 63) | ie->ordinal;
                } else {
                    val = idata_rva + s_off;
                    wr_u16(idata_buf + s_off, ie->hint);
                    size_t nl = strlen(ie->imp_name) + 1;
                    memcpy(idata_buf + s_off + 2, ie->imp_name, nl);
                    s_off = (uint32_t)align_up64(s_off + 2 + nl, 2);
                }
                wr_u64(idata_buf + ilt_off + slot * 8, val);
                wr_u64(idata_buf + iat_off + slot * 8, val);
                slot++;
            }
            slot++; /* null terminator */
            i = j;
        }
        cur_rva = (uint32_t)align_up64(idata_rva + idata_sz, 0x1000);
    }
    free(used_imps);

    /* 10. Compute final RVAs for all global symbols */
    for (size_t i = 0; i < L.n_syms; i++) {
        int32_t fin = resolve_final_sym(&L, (int32_t)i);
        GSYM *g = &L.syms[fin];
        uint32_t rva = 0, soff = 0;
        uint16_t sidx = 0;
        if (g->kind == SYM_DEFINED || g->kind == SYM_SYNTH_ZERO) {
            IN_SEC *sec = &L.objs[g->obj_idx]->secs[g->sec_idx];
            rva = sec->out_rva + g->offset;
            soff = sec->out_off + g->offset;
            sidx = sec->out_sec_idx;
        } else if (g->kind == SYM_ABS) {
            rva = g->offset;
        } else if (g->kind == SYM_IMAGE_BASE) {
            rva = 0;
        } else if (g->kind == SYM_IMPORT_IAT) {
            rva = L.imports[g->imp_idx].iat_rva;
            soff = rva - idata_rva;
            sidx = idata_sec_idx;
        } else if (g->kind == SYM_IMPORT_THUNK) {
            rva = L.imports[g->imp_idx].thunk_rva;
            soff = rva - out_rva[OUT_TEXT];
            sidx = pe_sec_idx[OUT_TEXT];
        }
        L.syms[i].final_rva = rva;
        L.syms[i].final_sec_off = soff;
        L.syms[i].final_sec_idx = sidx;
    }

    /* 11. Materialize output section buffers + emit import thunks */
    uint8_t *out_buf[6] = {NULL};
    for (int b = 1; b <= 5; b++) {
        if (out_raw_sz[b] > 0) {
            out_buf[b] = calloc(1, out_raw_sz[b] + 16);
            for (size_t i = 0; i < b_cnt[b]; i++) {
                IN_SEC *s = buckets[b][i].sec;
                if (!s->is_bss && s->raw && s->raw_size > 0)
                    memcpy(out_buf[b] + s->out_off, s->raw, s->raw_size);
            }
        }
    }

    /* Emit import jump thunks in pure AArch64 assembly! */
    for (size_t i = 0; i < L.n_imports; i++) {
        if (!L.imports[i].thunk_used) continue;
        uint8_t *dst = out_buf[OUT_TEXT] + (L.imports[i].thunk_rva - out_rva[OUT_TEXT]);
        if (L.machine == MACH_ARM64)
            win_asm_emit_arm64_import_thunk(dst, L.imports[i].thunk_rva, L.imports[i].iat_rva);
        else
            win_asm_emit_x64_import_thunk(dst, L.imports[i].thunk_rva, L.imports[i].iat_rva);
    }

    /* 12. Apply ALL COFF relocations using pure AArch64 assembly relocation kernels! */
    for (int b = 1; b <= 5; b++) {
        if (!out_buf[b]) continue;
        for (size_t i = 0; i < b_cnt[b]; i++) {
            COFF_OBJ *o = L.objs[buckets[b][i].obj_idx];
            IN_SEC *s = buckets[b][i].sec;
            if (s->nrel == 0 || s->is_bss) continue;
            for (uint32_t r = 0; r < s->nrel; r++) {
                const uint8_t *rp = o->buf + s->reloff + (size_t)r * 10;
                uint32_t rva_in_sec = rd_u32(rp);
                uint32_t rsym = rd_u32(rp + 4);
                uint16_t rtype = (uint16_t)rd_u16(rp + 8);
                if (rtype == 0 || rsym >= o->nsyms) continue;
                if (rva_in_sec >= s->raw_size) continue;

                uint64_t S = 0;
                uint32_t soff = 0;
                uint16_t sidx = 0;
                OBJ_SYM *os = &o->syms[rsym];
                if (os->global_sym >= 0) {
                    GSYM *g = &L.syms[os->global_sym];
                    S = g->final_rva;
                    soff = g->final_sec_off;
                    sidx = g->final_sec_idx;
                } else if (os->sec_num > 0 && (uint32_t)os->sec_num <= o->nsec) {
                    IN_SEC *ts = &o->secs[os->sec_num - 1];
                    S = ts->out_rva + os->value;
                    soff = ts->out_off + os->value;
                    sidx = ts->out_sec_idx;
                } else if (os->sec_num == -1) {
                    S = os->value;
                }

                uint64_t P = s->out_rva + rva_in_sec;
                uint8_t *loc = out_buf[b] + s->out_off + rva_in_sec;
                int rc;
                if (L.machine == MACH_ARM64)
                    rc = win_asm_patch_arm64_reloc(loc, rtype, S, P, L.image_base, soff, sidx);
                else
                    rc = win_asm_patch_x64_reloc(loc, rtype, S, P, L.image_base, soff, sidx);
                if (rc < 0) {
                    fprintf(stderr, "msvc link: warning: unsupported reloc type %u in %s (%s)\n",
                            rtype, o->name, s->name);
                } else if (rc == 1) {
                    if (L.n_reloc64 == L.cap_reloc64) {
                        L.cap_reloc64 = L.cap_reloc64 ? L.cap_reloc64 * 2 : 1024;
                        L.reloc64_rvas = realloc(L.reloc64_rvas, L.cap_reloc64 * sizeof(uint32_t));
                    }
                    L.reloc64_rvas[L.n_reloc64++] = (uint32_t)P;
                }
            }
        }
    }

    /* 13. Sort .pdata entries by ascending BeginAddress RVA (required by RtlLookupFunctionEntry!) */
    if (has_pdata && out_buf[OUT_PDATA]) {
        if (L.machine == MACH_ARM64)
            qsort(out_buf[OUT_PDATA], out_raw_sz[OUT_PDATA] / 8, 8, cmp_pdata_arm64);
        else
            qsort(out_buf[OUT_PDATA], out_raw_sz[OUT_PDATA] / 12, 12, cmp_pdata_x64);
    }

    /* 13b. Synthesize .edata (Export Directory) for DLLs / __declspec(dllexport)! */
    uint32_t edata_rva = cur_rva;
    uint8_t *edata_buf = NULL;
    uint32_t edata_sz = 0;
    if (L.n_exports > 0) {
        /* Sort exports lexicographically by exp_name (required for binary search in GetProcAddress!) */
        for (size_t i = 0; i + 1 < L.n_exports; i++) {
            for (size_t j = i + 1; j < L.n_exports; j++) {
                if (strcmp(L.exports[i].exp_name, L.exports[j].exp_name) > 0) {
                    char *te = L.exports[i].exp_name, *ts = L.exports[i].sym_name;
                    L.exports[i] = L.exports[j];
                    L.exports[j].exp_name = te; L.exports[j].sym_name = ts;
                }
            }
        }
        const char *dll_bn = strrchr(L.out_path, '/');
        dll_bn = dll_bn ? dll_bn + 1 : L.out_path;
        size_t nexp = L.n_exports;
        uint32_t funcs_off = 40;
        uint32_t names_off = funcs_off + (uint32_t)(nexp * 4);
        uint32_t ords_off  = names_off + (uint32_t)(nexp * 4);
        uint32_t str_off   = ords_off  + (uint32_t)(nexp * 2);
        uint32_t str_tot = (uint32_t)strlen(dll_bn) + 1;
        for (size_t i = 0; i < nexp; i++) str_tot += (uint32_t)strlen(L.exports[i].exp_name) + 1;
        edata_sz = str_off + str_tot;
        edata_buf = calloc(1, edata_sz + 16);

        uint32_t cur_s = str_off;
        uint32_t dll_rva = edata_rva + cur_s;
        memcpy(edata_buf + cur_s, dll_bn, strlen(dll_bn) + 1);
        cur_s += (uint32_t)strlen(dll_bn) + 1;

        wr_u32(edata_buf + 12, dll_rva);
        wr_u32(edata_buf + 16, 1); /* Base ordinal */
        wr_u32(edata_buf + 20, (uint32_t)nexp);
        wr_u32(edata_buf + 24, (uint32_t)nexp);
        wr_u32(edata_buf + 28, edata_rva + funcs_off);
        wr_u32(edata_buf + 32, edata_rva + names_off);
        wr_u32(edata_buf + 36, edata_rva + ords_off);

        for (size_t i = 0; i < nexp; i++) {
            int32_t gid = smap_get(&L.sym_map, L.exports[i].sym_name);
            uint32_t frva = (gid >= 0) ? L.syms[gid].final_rva : 0;
            wr_u32(edata_buf + funcs_off + i * 4, frva);
            wr_u32(edata_buf + names_off + i * 4, edata_rva + cur_s);
            wr_u16(edata_buf + ords_off + i * 2, (uint16_t)i);
            size_t nl = strlen(L.exports[i].exp_name) + 1;
            memcpy(edata_buf + cur_s, L.exports[i].exp_name, nl);
            cur_s += (uint32_t)nl;
        }
        cur_rva = (uint32_t)align_up64(edata_rva + edata_sz, 0x1000);
    }

    /* 14. Build .reloc (Base Relocations for ASLR) */
    uint32_t reloc_rva = cur_rva;
    uint8_t *reloc_buf = NULL;
    uint32_t reloc_sz = 0;
    if (L.n_reloc64 > 0) {
        qsort(L.reloc64_rvas, L.n_reloc64, sizeof(uint32_t), cmp_u32);
        size_t cap = L.n_reloc64 * 4 + 4096;
        reloc_buf = calloc(1, cap);
        size_t pos = 0;
        for (size_t i = 0; i < L.n_reloc64; ) {
            uint32_t page = L.reloc64_rvas[i] & ~0xFFFu;
            size_t j = i;
            while (j < L.n_reloc64 && (L.reloc64_rvas[j] & ~0xFFFu) == page) j++;
            size_t cnt = j - i;
            size_t padded = (cnt + 1) & ~(size_t)1;
            uint32_t bsz = (uint32_t)(8 + padded * 2);
            if (pos + bsz > cap) { cap = (pos + bsz) * 2; reloc_buf = realloc(reloc_buf, cap); }
            wr_u32(reloc_buf + pos, page);
            wr_u32(reloc_buf + pos + 4, bsz);
            for (size_t k = 0; k < cnt; k++) {
                uint16_t ent = (uint16_t)((10u << 12) | (L.reloc64_rvas[i + k] & 0xFFFu));
                wr_u16(reloc_buf + pos + 8 + k * 2, ent);
            }
            if (padded > cnt) wr_u16(reloc_buf + pos + 8 + cnt * 2, 0);
            pos += bsz;
            i = j;
        }
        reloc_sz = (uint32_t)pos;
        cur_rva = (uint32_t)align_up64(reloc_rva + reloc_sz, 0x1000);
    }

    uint32_t size_of_image = cur_rva;

    /* 15. Assemble Final PE32+ File */
    typedef struct {
        const char *name;
        uint32_t rva, vsize, rsize, chars;
        const uint8_t *data;
        uint32_t file_off;
    } PE_OUT_SEC;

    PE_OUT_SEC pe_secs[10];
    int n_pe_secs = 0;
    pe_secs[n_pe_secs++] = (PE_OUT_SEC){ ".text", out_rva[OUT_TEXT], out_virt_sz[OUT_TEXT] ? out_virt_sz[OUT_TEXT] : 1,
        out_raw_sz[OUT_TEXT], SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ, out_buf[OUT_TEXT], 0 };
    pe_secs[n_pe_secs++] = (PE_OUT_SEC){ ".rdata", out_rva[OUT_RDATA], out_virt_sz[OUT_RDATA] ? out_virt_sz[OUT_RDATA] : 1,
        out_raw_sz[OUT_RDATA], SCN_CNT_INIT_DATA | SCN_MEM_READ, out_buf[OUT_RDATA], 0 };
    pe_secs[n_pe_secs++] = (PE_OUT_SEC){ ".data", out_rva[OUT_DATA], out_virt_sz[OUT_DATA] ? out_virt_sz[OUT_DATA] : 1,
        out_raw_sz[OUT_DATA], SCN_CNT_INIT_DATA | SCN_MEM_READ | SCN_MEM_WRITE, out_buf[OUT_DATA], 0 };
    if (has_tls) {
        pe_secs[n_pe_secs++] = (PE_OUT_SEC){ ".tls", out_rva[OUT_TLS], out_virt_sz[OUT_TLS],
            out_raw_sz[OUT_TLS], SCN_CNT_INIT_DATA | SCN_MEM_READ | SCN_MEM_WRITE, out_buf[OUT_TLS], 0 };
    }
    if (has_pdata) {
        pe_secs[n_pe_secs++] = (PE_OUT_SEC){ ".pdata", out_rva[OUT_PDATA], out_virt_sz[OUT_PDATA],
            out_raw_sz[OUT_PDATA], SCN_CNT_INIT_DATA | SCN_MEM_READ, out_buf[OUT_PDATA], 0 };
    }
    if (n_used_imps > 0) {
        pe_secs[n_pe_secs++] = (PE_OUT_SEC){ ".idata", idata_rva, idata_sz,
            idata_sz, SCN_CNT_INIT_DATA | SCN_MEM_READ | SCN_MEM_WRITE, idata_buf, 0 };
    }
    if (edata_sz > 0) {
        pe_secs[n_pe_secs++] = (PE_OUT_SEC){ ".edata", edata_rva, edata_sz,
            edata_sz, SCN_CNT_INIT_DATA | SCN_MEM_READ, edata_buf, 0 };
    }
    if (reloc_sz > 0) {
        pe_secs[n_pe_secs++] = (PE_OUT_SEC){ ".reloc", reloc_rva, reloc_sz,
            reloc_sz, SCN_CNT_INIT_DATA | SCN_MEM_READ | SCN_MEM_DISCARDABLE, reloc_buf, 0 };
    }

    uint32_t hdr_size = 0x400u; /* plenty for DOS + NT + Optional + 8 sections */
    uint32_t fpos = hdr_size;
    for (int i = 0; i < n_pe_secs; i++) {
        uint32_t fsz = (uint32_t)align_up64(pe_secs[i].rsize, 0x200);
        pe_secs[i].file_off = fsz ? fpos : 0;
        fpos += fsz;
    }

    uint8_t *pe = calloc(1, fpos);
    /* DOS Header */
    pe[0] = 'M'; pe[1] = 'Z';
    wr_u32(pe + 0x3C, 0x80);
    /* PE Signature + COFF File Header at 0x80 */
    memcpy(pe + 0x80, "PE\0\0", 4);
    uint8_t *fh = pe + 0x84;
    wr_u16(fh + 0, L.machine);
    wr_u16(fh + 2, (uint16_t)n_pe_secs);
    wr_u16(fh + 16, 240); /* SizeOfOptionalHeader (PE32+) */
    wr_u16(fh + 18, (uint16_t)(0x0022u | (L.is_dll ? 0x2000u : 0u))); /* EXECUTABLE | LARGE_ADDRESS_AWARE */

    /* PE32+ Optional Header at 0x98 (240 bytes) */
    uint8_t *oh = pe + 0x98;
    wr_u16(oh + 0,  0x20Bu);              /* PE32+ Magic */
    oh[2] = 14; oh[3] = 44;               /* Linker version */
    wr_u32(oh + 4,  (uint32_t)align_up64(out_raw_sz[OUT_TEXT], 0x200));
    wr_u32(oh + 16, L.syms[entry_gid].final_rva); /* AddressOfEntryPoint */
    wr_u32(oh + 20, out_rva[OUT_TEXT]);   /* BaseOfCode */
    wr_u64(oh + 24, L.image_base);        /* ImageBase */
    wr_u32(oh + 32, 0x1000u);             /* SectionAlignment (standard 4KB!) */
    wr_u32(oh + 36, 0x200u);              /* FileAlignment */
    wr_u16(oh + 40, 6); wr_u16(oh + 42, 0); /* OS version 6.0 */
    wr_u16(oh + 48, 6); wr_u16(oh + 50, 0); /* Subsystem version 6.0 */
    wr_u32(oh + 56, size_of_image);       /* SizeOfImage */
    wr_u32(oh + 60, hdr_size);            /* SizeOfHeaders */
    wr_u16(oh + 68, L.subsystem);         /* Subsystem */
    wr_u16(oh + 70, 0x8160u);             /* HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE */
    wr_u64(oh + 72, 0x100000ULL);         /* SizeOfStackReserve (1MB) */
    wr_u64(oh + 80, 0x1000ULL);           /* SizeOfStackCommit */
    wr_u64(oh + 88, 0x100000ULL);         /* SizeOfHeapReserve */
    wr_u64(oh + 96, 0x1000ULL);           /* SizeOfHeapCommit */
    wr_u32(oh + 108, 16);                 /* NumberOfRvaAndSizes */

    /* Data Directories (oh + 112) */
    uint8_t *dd = oh + 112;
    if (edata_sz)   { wr_u32(dd + 0 * 8, edata_rva); wr_u32(dd + 0 * 8 + 4, edata_sz); }
    if (imp_dir_sz) { wr_u32(dd + 1 * 8, imp_dir_rva); wr_u32(dd + 1 * 8 + 4, imp_dir_sz); }
    if (has_pdata)  { wr_u32(dd + 3 * 8, out_rva[OUT_PDATA]); wr_u32(dd + 3 * 8 + 4, out_raw_sz[OUT_PDATA]); }
    if (reloc_sz)   { wr_u32(dd + 5 * 8, reloc_rva); wr_u32(dd + 5 * 8 + 4, reloc_sz); }
    if (iat_dir_sz) { wr_u32(dd + 12 * 8, iat_dir_rva); wr_u32(dd + 12 * 8 + 4, iat_dir_sz); }

    /* Optional TLS directory if _tls_used is defined */
    int32_t tls_id = smap_get(&L.sym_map, "_tls_used");
    if (tls_id >= 0 && L.syms[tls_id].kind == SYM_DEFINED) {
        wr_u32(dd + 9 * 8, L.syms[tls_id].final_rva);
        wr_u32(dd + 9 * 8 + 4, 40);
    }

    /* Section Headers at 0x98 + 240 = 0x188 */
    uint8_t *sh = pe + 0x188;
    for (int i = 0; i < n_pe_secs; i++, sh += 40) {
        strncpy((char *)sh, pe_secs[i].name, 8);
        wr_u32(sh + 8,  pe_secs[i].vsize);
        wr_u32(sh + 12, pe_secs[i].rva);
        uint32_t fsz = (uint32_t)align_up64(pe_secs[i].rsize, 0x200);
        wr_u32(sh + 16, fsz);
        wr_u32(sh + 20, pe_secs[i].file_off);
        wr_u32(sh + 36, pe_secs[i].chars);
        if (pe_secs[i].data && pe_secs[i].rsize > 0)
            memcpy(pe + pe_secs[i].file_off, pe_secs[i].data, pe_secs[i].rsize);
    }

    int ofd = open(L.out_path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (ofd < 0) {
        perror(L.out_path);
        return 1;
    }
    size_t written = 0;
    while (written < fpos) {
        ssize_t w = write(ofd, pe + written, fpos - written);
        if (w <= 0) { close(ofd); return 1; }
        written += (size_t)w;
    }
    close(ofd);
    free(pe);

    /* Optional /MAP[:filename] file generation (stock MSVC format!) */
    if (L.emit_map) {
        if (!L.map_path[0]) {
            snprintf(L.map_path, sizeof(L.map_path), "%s", L.out_path);
            char *dot = strrchr(L.map_path, '.');
            if (dot) strcpy(dot, ".map"); else strcat(L.map_path, ".map");
        }
        FILE *mf = fopen(L.map_path, "w");
        if (mf) {
            fprintf(mf, " %s\n\n Preferred load address is %016llx\n\n",
                    short_path_name(L.out_path), (unsigned long long)L.image_base);
            fprintf(mf, " Start         Length     Name                   Class\n");
            for (int i = 0; i < n_pe_secs; i++) {
                fprintf(mf, " %04x:00000000 %08xH %-22s %s\n",
                        i + 1, pe_secs[i].vsize, pe_secs[i].name,
                        (pe_secs[i].chars & SCN_CNT_CODE) ? "CODE" : "DATA");
            }
            fprintf(mf, "\n  Address         Publics by Value              Rva+Base               Lib:Object\n\n");
            for (size_t i = 0; i < L.n_syms; i++) {
                if (L.syms[i].kind != SYM_DEFINED || L.syms[i].obj_idx <= 0) continue;
                fprintf(mf, " %04x:%08x       %-30s %016llx     %s\n",
                        L.syms[i].final_sec_idx, L.syms[i].final_sec_off, L.syms[i].name,
                        (unsigned long long)(L.image_base + L.syms[i].final_rva),
                        short_path_name(L.objs[L.syms[i].obj_idx]->name));
            }
            fprintf(mf, "\n entry point at        %04x:%08x\n",
                    L.syms[entry_gid].final_sec_idx, L.syms[entry_gid].final_sec_off);
            fclose(mf);
        }
    }

    double t_end = mono_now_sec();
    if (L.verbose) {
        printf("Finished pass 2\n");
        if (L.n_exports > 0)
            printf("   Created %zu PE exports in %s\n", L.n_exports, short_path_name(L.out_path));
    }
    if (L.show_time) {
        printf("Pass 2: Interval #2, time = %.3fs\n", t_end - t_pass1);
        printf("Final: Total time = %.3fs\n", t_end - t_start);
    }
    return 0;
}

/* ============================================================================
 * Built-in Native COFF .lib Archiver (`msvc lib`) — ZERO lib.exe / llvm-lib!
 * ============================================================================ */
typedef struct {
    char    *name;
    uint32_t mem_idx; /* 0-based */
} LIB_SYM_ENT;

static int cmp_lib_sym(const void *a, const void *b) {
    return strcmp(((const LIB_SYM_ENT *)a)->name, ((const LIB_SYM_ENT *)b)->name);
}

static void write_ar_hdr(uint8_t *dst, const char *name, size_t sz) {
    char hdr[64];
    snprintf(hdr, sizeof(hdr), "%-16.16s%-12d%-6d%-6d%-8o%-10zu`\n",
             name, 0, 0, 0, 0100644, sz);
    memcpy(dst, hdr, 60);
}

int coff_lib_main(int argc, char **argv) {
    char **eargv = NULL;
    int eargc = 0;
    expand_args(argc, argv, &eargv, &eargc);

    char out_path[PATH_MAX] = {0};
    char list_file[PATH_MAX] = {0};
    bool nologo = false, verbose = false, do_list = false;
    char **in_files = calloc((size_t)eargc + 1, sizeof(char *));
    size_t n_in = 0;

    for (int i = 0; i < eargc; i++) {
        const char *a = eargv[i];
        struct stat st_chk;
        bool is_posix_path = (a[0] == '/') && (stat(a, &st_chk) == 0 ||
            (strchr(a + 1, '/') != NULL && (strchr(a, ':') == NULL || strchr(a + 1, '/') < strchr(a, ':'))));
        if ((a[0] == '/' || a[0] == '-') && !is_posix_path) {
            const char *opt = a + 1;
            if (strcasecmp(opt, "NOLOGO") == 0) nologo = true;
            else if (strcasecmp(opt, "VERBOSE") == 0) verbose = true;
            else if (strcasecmp(opt, "LIST") == 0) do_list = true;
            else if (strncasecmp(opt, "LIST:", 5) == 0) { do_list = true; win_to_posix_path(opt + 5, list_file, sizeof(list_file)); }
            else if (strncasecmp(opt, "OUT:", 4) == 0) win_to_posix_path(opt + 4, out_path, sizeof(out_path));
            else if (strncasecmp(opt, "MACHINE:", 8) == 0 || strcasecmp(opt, "WX") == 0 ||
                     strncasecmp(opt, "LTCG", 4) == 0 || strncasecmp(opt, "IGNORE:", 7) == 0 ||
                     strncasecmp(opt, "NODEFAULTLIB", 12) == 0 || strncasecmp(opt, "SUBSYSTEM:", 10) == 0) {
                /* accepted standard lib.exe flags */
            } else {
                fprintf(stderr, "LIB : warning LNK4044: unrecognized option '/%s'; ignored\n", opt);
            }
            continue;
        }
        char p[PATH_MAX];
        win_to_posix_path(a, p, sizeof(p));
        in_files[n_in++] = strdup(p);
    }

    if (!nologo) {
        printf("Microsoft (R) Library Manager Version 14.44.35207.0\n"
               "Copyright (C) Microsoft Corporation.  All rights reserved.\n\n");
    }

    if (n_in == 0) {
        fprintf(stderr, "LIB : fatal error LNK1104: no input files\n");
        return 1;
    }

    /* /LIST mode: list all archive members in stock MSVC `lib /list` format */
    if (do_list) {
        size_t sz = 0;
        uint8_t *buf = read_entire_file(in_files[0], &sz);
        if (!buf || sz < 8 || memcmp(buf, "!<arch>\n", 8) != 0) {
            fprintf(stderr, "LIB : fatal error LNK1104: cannot open archive '%s'\n", in_files[0]);
            free(buf);
            return 1;
        }
        FILE *lf = list_file[0] ? fopen(list_file, "w") : stdout;
        if (!lf) { perror(list_file); free(buf); return 1; }
        ARCHIVE tmp_ar = {0};
        tmp_ar.buf = buf; tmp_ar.sz = sz;
        size_t pos = 8;
        while (pos + 60 <= sz) {
            char raw[17]; memcpy(raw, buf + pos, 16); raw[16] = '\0';
            size_t msz = (size_t)strtoull((const char *)(buf + pos + 48), NULL, 10);
            if (raw[0] == '/' && raw[1] == '/' && raw[2] == ' ') {
                tmp_ar.longnames = buf + pos + 60; tmp_ar.longnames_sz = msz;
            } else if (!(raw[0] == '/' && (raw[1] == ' ' || raw[1] == '<'))) {
                char mbn[256];
                archive_member_name(&tmp_ar, (uint32_t)pos, mbn, sizeof(mbn));
                fprintf(lf, "%s\n", mbn);
            }
            pos += 60 + msz + (msz & 1u);
        }
        if (lf != stdout) fclose(lf);
        free(buf);
        return 0;
    }

    if (!out_path[0]) {
        snprintf(out_path, sizeof(out_path), "%s", in_files[0]);
        char *dot = strrchr(out_path, '.');
        if (dot) strcpy(dot, ".lib"); else strcat(out_path, ".lib");
    }

    typedef struct { char *bname; uint8_t *buf; size_t sz; uint32_t ar_off; } MEM;
    MEM *mems = calloc(n_in, sizeof(MEM));
    LIB_SYM_ENT *syms = NULL;
    size_t n_syms = 0, cap_syms = 0;

    for (size_t i = 0; i < n_in; i++) {
        mems[i].buf = read_entire_file(in_files[i], &mems[i].sz);
        if (!mems[i].buf) {
            fprintf(stderr, "LIB : fatal error LNK1104: cannot open file '%s'\n", in_files[i]);
            return 1;
        }
        const char *bn = strrchr(in_files[i], '/');
        mems[i].bname = strdup(bn ? bn + 1 : in_files[i]);
        size_t prev_syms = n_syms;

        /* Extract defined external symbols from COFF .obj */
        const uint8_t *b = mems[i].buf;
        size_t sz = mems[i].sz;
        if (sz >= 20) {
            bool big = (rd_u16(b) == 0 && rd_u16(b + 2) == 0xFFFFu && rd_u16(b + 4) >= 2);
            uint32_t symoff = big ? rd_u32(b + 48) : rd_u32(b + 8);
            uint32_t nobj_syms = big ? rd_u32(b + 52) : rd_u32(b + 12);
            size_t stride = big ? 20 : 18;
            uint32_t st_off = symoff + nobj_syms * (uint32_t)stride;
            if (st_off + 4 <= sz) {
                const uint8_t *st = b + st_off;
                uint32_t st_sz = rd_u32(st);
                for (uint32_t s = 0; s < nobj_syms; ) {
                    const uint8_t *sp = b + symoff + (size_t)s * stride;
                    int32_t secn = big ? (int32_t)rd_u32(sp + 12) : (int16_t)rd_u16(sp + 12);
                    uint8_t sc = big ? sp[18] : sp[16];
                    uint8_t naux = big ? sp[19] : sp[17];
                    uint32_t val = rd_u32(sp + 8);
                    if (sc == 2 && (secn > 0 || secn == -1 || (secn == 0 && val > 0))) {
                        char *nm = coff_read_name(sp, st, st_sz, false);
                        if (n_syms == cap_syms) {
                            cap_syms = cap_syms ? cap_syms * 2 : 256;
                            syms = realloc(syms, cap_syms * sizeof(LIB_SYM_ENT));
                        }
                        syms[n_syms].name = nm;
                        syms[n_syms].mem_idx = (uint32_t)i;
                        n_syms++;
                    }
                    s += 1u + naux;
                }
            }
        }
        if (verbose)
            printf("Appending %s (%zu bytes, %zu public symbols)\n",
                   mems[i].bname, mems[i].sz, n_syms - prev_syms);
    }

    qsort(syms, n_syms, sizeof(LIB_SYM_ENT), cmp_lib_sym);
    size_t str_bytes = 0;
    for (size_t i = 0; i < n_syms; i++) str_bytes += strlen(syms[i].name) + 1;

    /* Compute member sizes for 1st "/" and 2nd "/" and "//" longnames */
    size_t m1_sz = 4 + n_syms * 4 + str_bytes;
    size_t m2_sz = 4 + n_in * 4 + 4 + n_syms * 2 + str_bytes;
    size_t ln_sz = 0;
    for (size_t i = 0; i < n_in; i++) ln_sz += strlen(mems[i].bname) + 1;

    size_t pos = 8;
    pos += 60 + m1_sz + (m1_sz & 1u);
    pos += 60 + m2_sz + (m2_sz & 1u);
    pos += 60 + ln_sz + (ln_sz & 1u);
    for (size_t i = 0; i < n_in; i++) {
        mems[i].ar_off = (uint32_t)pos;
        pos += 60 + mems[i].sz + (mems[i].sz & 1u);
    }

    uint8_t *out = calloc(1, pos + 4);
    memcpy(out, "!<arch>\n", 8);
    size_t wp = 8;

    /* 1st linker member ("/") */
    write_ar_hdr(out + wp, "/", m1_sz); wp += 60;
    wr_u32(out + wp, win_asm_bswap32((uint32_t)n_syms)); wp += 4;
    for (size_t i = 0; i < n_syms; i++) {
        wr_u32(out + wp, win_asm_bswap32(mems[syms[i].mem_idx].ar_off)); wp += 4;
    }
    for (size_t i = 0; i < n_syms; i++) {
        size_t l = strlen(syms[i].name) + 1;
        memcpy(out + wp, syms[i].name, l); wp += l;
    }
    if (m1_sz & 1u) out[wp++] = '\n';

    /* 2nd linker member ("/") */
    write_ar_hdr(out + wp, "/", m2_sz); wp += 60;
    wr_u32(out + wp, (uint32_t)n_in); wp += 4;
    for (size_t i = 0; i < n_in; i++) { wr_u32(out + wp, mems[i].ar_off); wp += 4; }
    wr_u32(out + wp, (uint32_t)n_syms); wp += 4;
    for (size_t i = 0; i < n_syms; i++) { wr_u16(out + wp, (uint16_t)(syms[i].mem_idx + 1)); wp += 2; }
    for (size_t i = 0; i < n_syms; i++) {
        size_t l = strlen(syms[i].name) + 1;
        memcpy(out + wp, syms[i].name, l); wp += l;
    }
    if (m2_sz & 1u) out[wp++] = '\n';

    /* Longnames member ("//") */
    write_ar_hdr(out + wp, "//", ln_sz); wp += 60;
    uint32_t *ln_offs = calloc(n_in, sizeof(uint32_t));
    uint32_t lcur = 0;
    for (size_t i = 0; i < n_in; i++) {
        ln_offs[i] = lcur;
        size_t l = strlen(mems[i].bname) + 1;
        memcpy(out + wp, mems[i].bname, l); wp += l;
        lcur += (uint32_t)l;
    }
    if (ln_sz & 1u) out[wp++] = '\n';

    /* Object members */
    for (size_t i = 0; i < n_in; i++) {
        char mtag[24];
        snprintf(mtag, sizeof(mtag), "/%u", ln_offs[i]);
        write_ar_hdr(out + wp, mtag, mems[i].sz); wp += 60;
        memcpy(out + wp, mems[i].buf, mems[i].sz); wp += mems[i].sz;
        if (mems[i].sz & 1u) out[wp++] = '\n';
    }

    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { perror(out_path); return 1; }
    ssize_t w = write(fd, out, wp);
    close(fd);
    free(out);
    free(ln_offs);
    if (verbose && w == (ssize_t)wp)
        printf("Created library %s (%zu members, %zu public symbols, %zu bytes)\n",
               short_path_name(out_path), n_in, n_syms, wp);
    return (w == (ssize_t)wp) ? 0 : 1;
}

/* ============================================================================
 * Built-in Native PE/COFF Inspector (`msvc dumpbin`) — ZERO dumpbin.exe / llvm-objdump!
 * ============================================================================ */
static const char *mach_name(uint16_t m) {
    switch (m) {
        case MACH_X64: return "x64 (AMD64)";
        case MACH_ARM64: return "ARM64 (AA64)";
        case MACH_ARM64EC: return "ARM64EC";
        case 0x014C: return "x86 (i386)";
        default: return "unknown";
    }
}

static const char *sclass_name(uint8_t sc) {
    switch (sc) {
        case 2: return "External";
        case 3: return "Static";
        case 6: return "Label";
        case 103: return "File";
        case 105: return "WeakExternal";
        default: return "Other";
    }
}

static uint32_t pe_rva2off(const uint8_t *b, uint32_t sec_off, uint16_t nsec, uint32_t rva) {
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *s = b + sec_off + (size_t)i * 40;
        uint32_t va = rd_u32(s + 12), rsz = rd_u32(s + 16), ra = rd_u32(s + 20);
        if (rva >= va && rva < va + rsz) return ra + (rva - va);
    }
    return 0xFFFFFFFFu;
}

static void dump_coff_obj(const uint8_t *b, size_t sz, bool show_hdr, bool show_sum,
                          bool show_syms, bool show_dir, bool show_rel) {
    bool big = (sz >= 56 && rd_u16(b) == 0 && rd_u16(b + 2) == 0xFFFFu && rd_u16(b + 4) >= 2);
    uint16_t mach = big ? (uint16_t)rd_u16(b + 6) : (uint16_t)rd_u16(b);
    uint32_t nsec = big ? rd_u32(b + 44) : rd_u16(b + 2);
    uint32_t symoff = big ? rd_u32(b + 48) : rd_u32(b + 8);
    uint32_t nsyms = big ? rd_u32(b + 52) : rd_u32(b + 12);
    uint32_t sec0 = big ? 56u : (20u + rd_u16(b + 16));
    size_t stride = big ? 20 : 18;
    uint32_t st_off = symoff + nsyms * (uint32_t)stride;
    const uint8_t *st = (st_off + 4 <= sz) ? (b + st_off) : NULL;
    uint32_t st_sz = st ? rd_u32(st) : 0;

    printf("File Type: %s\n\n", big ? "ANONYMOUS OBJECT (BIGOBJ)" : "COFF OBJECT");
    if (show_hdr) {
        printf("FILE HEADER VALUES\n");
        printf("            %04X machine (%s)\n", mach, mach_name(mach));
        printf("            %4u number of sections\n", nsec);
        printf("        %08X file pointer to symbol table\n", symoff);
        printf("            %4u number of symbols\n\n", nsyms);
        for (uint32_t i = 0; i < nsec && sec0 + (size_t)(i + 1) * 40 <= sz; i++) {
            const uint8_t *sh = b + sec0 + (size_t)i * 40;
            char *nm = coff_read_name(sh, st, st_sz, true);
            printf("SECTION HEADER #%u\n", i + 1);
            printf("  %s name\n", nm);
            printf("  %8X size of raw data   %8X file pointer to raw data\n", rd_u32(sh + 16), rd_u32(sh + 20));
            printf("  %8X flags              %8u number of relocations\n", rd_u32(sh + 36), rd_u16(sh + 32));
            free(nm);
        }
        printf("\n");
    }

    if (show_dir) {
        for (uint32_t i = 0; i < nsec && sec0 + (size_t)(i + 1) * 40 <= sz; i++) {
            const uint8_t *sh = b + sec0 + (size_t)i * 40;
            char *nm = coff_read_name(sh, st, st_sz, true);
            if (strcmp(nm, ".drectve") == 0) {
                uint32_t rsz = rd_u32(sh + 16), rptr = rd_u32(sh + 20);
                if (rptr && rptr + rsz <= sz) {
                    char *tmp = malloc(rsz + 1);
                    memcpy(tmp, b + rptr, rsz); tmp[rsz] = '\0';
                    char **toks = NULL;
                    int nt = split_quoted_tokens(tmp, &toks);
                    free(tmp);
                    printf("   Linker Directives\n   -----------------\n");
                    for (int t = 0; t < nt; t++) {
                        printf("   %s\n", toks[t]);
                        free(toks[t]);
                    }
                    free(toks);
                    printf("\n");
                }
            }
            free(nm);
        }
    }

    if (show_rel && st) {
        for (uint32_t i = 0; i < nsec && sec0 + (size_t)(i + 1) * 40 <= sz; i++) {
            const uint8_t *sh = b + sec0 + (size_t)i * 40;
            uint32_t reloff = rd_u32(sh + 24), nrel = rd_u16(sh + 32), sch = rd_u32(sh + 36);
            if ((sch & SCN_LNK_NRELOC_OVFL) && reloff + 10 <= sz) {
                nrel = rd_u32(b + reloff) - 1; reloff += 10;
            }
            if (nrel == 0 || reloff + (size_t)nrel * 10 > sz) continue;
            char *nm = coff_read_name(sh, st, st_sz, true);
            printf("RELOCATIONS #%u (%s)\n", i + 1, nm);
            printf("                                                Symbol    Symbol\n");
            printf(" Offset    Type                                 Index     Name\n");
            printf(" --------  ----------------------------------   --------  -----------------\n");
            for (uint32_t r = 0; r < nrel; r++) {
                const uint8_t *rp = b + reloff + (size_t)r * 10;
                uint32_t off = rd_u32(rp), si = rd_u32(rp + 4);
                uint16_t rt = (uint16_t)rd_u16(rp + 8);
                char *sn = (si < nsyms) ? coff_read_name(b + symoff + (size_t)si * stride, st, st_sz, false) : strdup("?");
                printf(" %08X  0x%04X                               %8X  %s\n", off, rt, si, sn);
                free(sn);
            }
            printf("\n");
            free(nm);
        }
    }

    if (show_syms && st) {
        printf("COFF SYMBOL TABLE\n");
        for (uint32_t i = 0; i < nsyms; ) {
            const uint8_t *sp = b + symoff + (size_t)i * stride;
            uint32_t val = rd_u32(sp + 8);
            int32_t secn = big ? (int32_t)rd_u32(sp + 12) : (int16_t)rd_u16(sp + 12);
            uint8_t sc = big ? sp[18] : sp[16];
            uint8_t naux = big ? sp[19] : sp[17];
            char *nm = coff_read_name(sp, st, st_sz, false);
            char secstr[16];
            if (secn == 0) strcpy(secstr, "UNDEF");
            else if (secn == -1) strcpy(secstr, "ABS  ");
            else if (secn == -2) strcpy(secstr, "DEBUG");
            else snprintf(secstr, sizeof(secstr), "SECT%-2d", secn);
            char dem[512];
            if (strncmp(nm, "__imp_?", 7) == 0 && msvc_undecorate_symbol(nm + 6, dem, sizeof(dem)))
                printf("%03X %08X %-6s %-12s | %s (__declspec(dllimport) %s)\n", i, val, secstr, sclass_name(sc), nm, dem);
            else if (nm[0] == '?' && msvc_undecorate_symbol(nm, dem, sizeof(dem)))
                printf("%03X %08X %-6s %-12s | %s (%s)\n", i, val, secstr, sclass_name(sc), nm, dem);
            else
                printf("%03X %08X %-6s %-12s | %s\n", i, val, secstr, sclass_name(sc), nm);
            free(nm);
            i += 1u + naux;
        }
        printf("\n");
    }

    if (show_sum) {
        printf("  Summary\n");
        for (uint32_t i = 0; i < nsec && sec0 + (size_t)(i + 1) * 40 <= sz; i++) {
            const uint8_t *sh = b + sec0 + (size_t)i * 40;
            char *nm = coff_read_name(sh, st, st_sz, true);
            printf("    %8X %s\n", rd_u32(sh + 16), nm);
            free(nm);
        }
        printf("\n");
    }
}

int coff_dumpbin_main(int argc, char **argv) {
    bool nologo = false, show_hdr = false, show_sum = false, show_imp = false, show_exp = false;
    bool show_syms = false, show_dir = false, show_rel = false, show_armem = false;
    const char *target = NULL;

    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        struct stat st_chk;
        bool is_posix_path = (a[0] == '/') && (stat(a, &st_chk) == 0 ||
            (strchr(a + 1, '/') != NULL && (strchr(a, ':') == NULL || strchr(a + 1, '/') < strchr(a, ':'))));
        if ((a[0] == '/' || a[0] == '-') && !is_posix_path) {
            const char *opt = a + 1;
            if (strcasecmp(opt, "NOLOGO") == 0) nologo = true;
            else if (strcasecmp(opt, "HEADERS") == 0) show_hdr = true;
            else if (strcasecmp(opt, "SUMMARY") == 0) show_sum = true;
            else if (strcasecmp(opt, "IMPORTS") == 0) show_imp = true;
            else if (strcasecmp(opt, "EXPORTS") == 0) show_exp = true;
            else if (strcasecmp(opt, "SYMBOLS") == 0) show_syms = true;
            else if (strcasecmp(opt, "DIRECTIVES") == 0) show_dir = true;
            else if (strcasecmp(opt, "RELOCATIONS") == 0) show_rel = true;
            else if (strcasecmp(opt, "ARCHIVEMEMBERS") == 0) show_armem = true;
            else if (strcasecmp(opt, "ALL") == 0) {
                show_hdr = show_sum = show_imp = show_exp = show_syms = show_dir = show_rel = show_armem = true;
            } else {
                fprintf(stderr, "DUMPBIN : warning LNK4044: unrecognized option '/%s'; ignored\n", opt);
            }
        } else {
            target = a;
        }
    }

    if (!nologo) {
        printf("Microsoft (R) COFF/PE Dumper Version 14.44.35207.0\n"
               "Copyright (C) Microsoft Corporation.  All rights reserved.\n\n");
    }

    if (!target) {
        fprintf(stderr, "Usage: msvc dumpbin [/nologo] [/headers] [/summary] [/imports] [/exports]\n"
                        "                    [/symbols] [/directives] [/relocations] [/archivemembers] [/all] <file>\n");
        return 1;
    }
    if (!show_hdr && !show_sum && !show_imp && !show_exp && !show_syms && !show_dir && !show_rel && !show_armem)
        show_hdr = show_sum = true;

    char p[PATH_MAX];
    win_to_posix_path(target, p, sizeof(p));
    size_t sz = 0;
    uint8_t *b = read_entire_file(p, &sz);
    if (!b || sz < 20) {
        fprintf(stderr, "DUMPBIN : fatal error LNK1104: cannot open file '%s'\n", p);
        free(b);
        return 1;
    }

    printf("\nDump of file %s\n\n", p);
    if (sz >= 6 && memcmp(b, "!ILIB\n", 6) == 0) {
        printf("File Type: COMPACT IMPORT LIBRARY (!ILIB)\n\n");
        const char *cp = (const char *)b + 6, *ce = (const char *)b + sz;
        uint16_t mach = (uint16_t)strtoul(cp, NULL, 16);
        while (cp < ce && *cp != '\n') cp++;
        if (cp < ce) cp++;
        size_t nimp = 0, ndll = 0;
        char cur_dll[128] = {0};
        while (cp < ce) {
            const char *nl = memchr(cp, '\n', (size_t)(ce - cp));
            size_t ll = nl ? (size_t)(nl - cp) : (size_t)(ce - cp);
            if (ll == 1 && cp[0] == 'E') break;
            if (ll > 1 && cp[0] == 'D') {
                size_t dl = ll - 1 < sizeof(cur_dll) - 1 ? ll - 1 : sizeof(cur_dll) - 1;
                memcpy(cur_dll, cp + 1, dl); cur_dll[dl] = '\0';
                ndll++;
                if (show_armem || show_imp) printf("  DLL: %s\n", cur_dll);
            } else if (ll > 3) {
                nimp++;
            }
            cp = nl ? nl + 1 : ce;
        }
        printf("  Machine: 0x%04X (%s), DLLs: %zu, Imports: %zu\n\n", mach, mach_name(mach), ndll, nimp);
    } else if (sz >= 8 && memcmp(b, "!<arch>\n", 8) == 0) {
        printf("File Type: LIBRARY\n\n");
        ARCHIVE tmp_ar = {0};
        tmp_ar.buf = b; tmp_ar.sz = sz;
        size_t pos = 8;
        int idx = 0;
        while (pos + 60 <= sz) {
            char raw[17]; memcpy(raw, b + pos, 16); raw[16] = '\0';
            size_t msz = (size_t)strtoull((const char *)(b + pos + 48), NULL, 10);
            if (raw[0] == '/' && raw[1] == '/' && raw[2] == ' ') {
                tmp_ar.longnames = b + pos + 60; tmp_ar.longnames_sz = msz;
            } else if (!(raw[0] == '/' && (raw[1] == ' ' || raw[1] == '<'))) {
                char mbn[256];
                archive_member_name(&tmp_ar, (uint32_t)pos, mbn, sizeof(mbn));
                if (show_armem || show_hdr)
                    printf("Archive member name at %zX: %s (%zu bytes)\n", pos, mbn, msz);
                if (show_dir || show_syms) {
                    if (pos + 60 + msz <= sz && msz >= 20 &&
                        !(rd_u16(b + pos + 60) == 0 && rd_u16(b + pos + 62) == 0xFFFFu && rd_u16(b + pos + 64) == 0)) {
                        printf("  --- Member #%d: %s ---\n", ++idx, mbn);
                        dump_coff_obj(b + pos + 60, msz, false, false, show_syms, show_dir, false);
                    }
                }
            }
            pos += 60 + msz + (msz & 1u);
        }
    } else if (sz >= 64 && b[0] == 'M' && b[1] == 'Z') {
        uint32_t lfanew = rd_u32(b + 0x3C);
        if (lfanew + 24 > sz || memcmp(b + lfanew, "PE\0\0", 4) != 0) {
            fprintf(stderr, "DUMPBIN : fatal error: not a valid PE image\n"); free(b); return 1;
        }
        uint16_t mach = (uint16_t)rd_u16(b + lfanew + 4);
        uint16_t nsec = (uint16_t)rd_u16(b + lfanew + 6);
        uint16_t optsz = (uint16_t)rd_u16(b + lfanew + 20);
        uint16_t fchars = (uint16_t)rd_u16(b + lfanew + 22);
        uint32_t oh_off = lfanew + 24;
        uint32_t sec_off = oh_off + optsz;

        printf("File Type: %s\n\n", (fchars & 0x2000u) ? "DLL" : "EXECUTABLE IMAGE");
        if (show_hdr) {
            printf("FILE HEADER VALUES\n");
            printf("            %04X machine (%s)\n", mach, mach_name(mach));
            printf("            %4u number of sections\n", nsec);
            printf("            %04X characteristics\n\n", fchars);
            printf("OPTIONAL HEADER VALUES\n");
            printf("            %04X magic # (PE32+)\n", rd_u16(b + oh_off));
            printf("        %08X entry point\n", rd_u32(b + oh_off + 16));
            printf("%016llX image base\n", (unsigned long long)rd_u64(b + oh_off + 24));
            printf("        %08X section alignment\n", rd_u32(b + oh_off + 32));
            printf("        %08X file alignment\n", rd_u32(b + oh_off + 36));
            printf("        %08X size of image\n", rd_u32(b + oh_off + 56));
            printf("            %4u subsystem (%s)\n\n", rd_u16(b + oh_off + 68),
                   rd_u16(b + oh_off + 68) == 2 ? "Windows GUI" : "Windows CUI");
            printf("  %-8s %-10s %-10s %-10s %-10s\n", "Name", "VirtSize", "VirtAddr", "RawSize", "Flags");
            for (uint16_t i = 0; i < nsec; i++) {
                const uint8_t *s = b + sec_off + (size_t)i * 40;
                char nm[9]; memcpy(nm, s, 8); nm[8] = '\0';
                printf("  %-8s 0x%08X 0x%08X 0x%08X 0x%08X\n",
                       nm, rd_u32(s + 8), rd_u32(s + 12), rd_u32(s + 16), rd_u32(s + 36));
            }
            printf("\n");
        }
        if (show_imp) {
            uint32_t irva = rd_u32(b + oh_off + 112 + 8);
            uint32_t ioff = pe_rva2off(b, sec_off, nsec, irva);
            if (irva && ioff != 0xFFFFFFFFu) {
                printf("Section contains the following imports:\n\n");
                for (; ioff + 20 <= sz; ioff += 20) {
                    uint32_t oft = rd_u32(b + ioff), nrva = rd_u32(b + ioff + 12), ft = rd_u32(b + ioff + 16);
                    if (!nrva) break;
                    uint32_t noff = pe_rva2off(b, sec_off, nsec, nrva);
                    printf("  %s\n", noff < sz ? (const char *)(b + noff) : "?");
                    uint32_t toff = pe_rva2off(b, sec_off, nsec, oft ? oft : ft);
                    while (toff != 0xFFFFFFFFu && toff + 8 <= sz) {
                        uint64_t v = rd_u64(b + toff);
                        if (!v) break;
                        if (v & (1ULL << 63)) printf("                  Ordinal %llu\n", (unsigned long long)(v & 0xFFFF));
                        else {
                            uint32_t hnoff = pe_rva2off(b, sec_off, nsec, (uint32_t)v);
                            if (hnoff + 2 < sz) {
                                const char *inm = (const char *)(b + hnoff + 2);
                                char dem[512];
                                if (inm[0] == '?' && msvc_undecorate_symbol(inm, dem, sizeof(dem)))
                                    printf("             %4X %s (%s)\n", rd_u16(b + hnoff), inm, dem);
                                else
                                    printf("             %4X %s\n", rd_u16(b + hnoff), inm);
                            }
                        }
                        toff += 8;
                    }
                    printf("\n");
                }
            }
        }
        if (show_exp) {
            uint32_t erva = rd_u32(b + oh_off + 112);
            uint32_t eoff = pe_rva2off(b, sec_off, nsec, erva);
            if (erva && eoff != 0xFFFFFFFFu && eoff + 40 <= sz) {
                uint32_t base_ord = rd_u32(b + eoff + 16);
                uint32_t nnames = rd_u32(b + eoff + 24);
                uint32_t af_off = pe_rva2off(b, sec_off, nsec, rd_u32(b + eoff + 28));
                uint32_t an_off = pe_rva2off(b, sec_off, nsec, rd_u32(b + eoff + 32));
                uint32_t ao_off = pe_rva2off(b, sec_off, nsec, rd_u32(b + eoff + 36));
                printf("Section contains the following exports:\n\n");
                printf("    ordinal hint RVA      name\n\n");
                for (uint32_t i = 0; i < nnames && an_off + i * 4 + 4 <= sz; i++) {
                    uint32_t so = pe_rva2off(b, sec_off, nsec, rd_u32(b + an_off + i * 4));
                    uint16_t oi = (ao_off + i * 2 + 2 <= sz) ? (uint16_t)rd_u16(b + ao_off + i * 2) : (uint16_t)i;
                    uint32_t frva = (af_off + oi * 4 + 4 <= sz) ? rd_u32(b + af_off + oi * 4) : 0;
                    const char *enm = (so < sz) ? (const char *)(b + so) : "?";
                    char dem[512];
                    if (enm[0] == '?' && msvc_undecorate_symbol(enm, dem, sizeof(dem)))
                        printf("    %7u %4X %08X %s (%s)\n", base_ord + oi, i, frva, enm, dem);
                    else
                        printf("    %7u %4X %08X %s\n", base_ord + oi, i, frva, enm);
                }
                printf("\n");
            }
        }
        if (show_sum) {
            printf("  Summary\n\n");
            for (uint16_t i = 0; i < nsec; i++) {
                const uint8_t *s = b + sec_off + (size_t)i * 40;
                char nm[9]; memcpy(nm, s, 8); nm[8] = '\0';
                uint32_t pages = (uint32_t)align_up64(rd_u32(s + 8), 0x1000);
                printf("    %8X %s\n", pages, nm);
            }
            printf("\n");
        }
    } else {
        dump_coff_obj(b, sz, show_hdr, show_sum, show_syms, show_dir, show_rel);
    }
    free(b);
    return 0;
}
