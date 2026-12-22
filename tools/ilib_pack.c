/*
 * ilib_pack.c — Pure-C Uncompressed Compact Import Library Packer (!ILIB\n).
 *
 * Strips Microsoft COFF archive bloat (60-byte per-symbol ar headers, duplicate 1st/2nd symbol
 * tables, dummy __IMPORT_DESCRIPTOR_* / NULL_THUNK_DATA objects) from WinSDK/UCRT/MSVC .lib
 * archives while preserving 100% of real .obj members verbatim after an `E\n` boundary.
 * ZERO compression — pure structural deduplication (~5-10x smaller import libs, faster link!).
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>

static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static uint32_t bswap32(uint32_t x) { return __builtin_bswap32(x); }

typedef struct {
    char    *dll;
    char    *sym;
    uint16_t itype;
    uint16_t ntype;
    uint16_t oh;
} IMP;

typedef struct {
    char    *name;
    uint8_t *data;
    size_t   sz;
    uint32_t off;
} OBJ_MEM;

typedef struct {
    char    *name;
    uint32_t mem_idx;
} AR_SYM;

static int cmp_imp(const void *a, const void *b) {
    const IMP *ia = (const IMP *)a, *ib = (const IMP *)b;
    int c = strcmp(ia->dll, ib->dll);
    return c ? c : strcmp(ia->sym, ib->sym);
}
static int cmp_sym(const void *a, const void *b) {
    return strcmp(((const AR_SYM *)a)->name, ((const AR_SYM *)b)->name);
}

/* Check if a COFF object member is one of the 3 dummy import-descriptor stubs (.idata$* only) */
static bool is_dummy_idata_obj(const uint8_t *b, size_t sz) {
    if (sz < 20) return false;
    uint16_t mach = rd16(b);
    if (mach == 0 && rd16(b + 2) == 0xFFFFu) return false; /* bigobj or short import */
    uint16_t nsec = rd16(b + 2);
    uint32_t symoff = rd32(b + 8), nsyms = rd32(b + 12);
    uint16_t optsz = rd16(b + 16);
    size_t sec0 = 20 + optsz;
    if (sec0 + (size_t)nsec * 40 > sz) return false;
    bool has_idata = false, has_other = false;
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *sh = b + sec0 + (size_t)i * 40;
        if (memcmp(sh, ".idata", 6) == 0) has_idata = true;
        else if (memcmp(sh, ".debug", 6) != 0 && memcmp(sh, ".drectve", 8) != 0 &&
                 memcmp(sh, ".chks64", 7) != 0 && memcmp(sh, ".rdata", 6) != 0)
            has_other = true;
        else if (memcmp(sh, ".rdata", 6) == 0 && rd32(sh + 16) > 0)
            has_other = true;
    }
    if (has_idata && !has_other) return true;
    /* Also check for __IMPORT_DESCRIPTOR_ / __NULL_IMPORT_DESCRIPTOR / _NULL_THUNK_DATA */
    size_t st_off = symoff + (size_t)nsyms * 18;
    if (st_off + 4 <= sz && nsec <= 6) {
        const uint8_t *st = b + st_off;
        uint32_t st_sz = rd32(st);
        for (uint32_t i = 0; i < nsyms; ) {
            const uint8_t *sp = b + symoff + (size_t)i * 18;
            char nm[256] = {0};
            if (rd32(sp) == 0) {
                uint32_t o = rd32(sp + 4);
                if (o < st_sz) snprintf(nm, sizeof(nm), "%s", (const char *)(st + o));
            } else {
                memcpy(nm, sp, 8);
            }
            if (strncmp(nm, "__IMPORT_DESCRIPTOR_", 20) == 0 ||
                strcmp(nm, "__NULL_IMPORT_DESCRIPTOR") == 0 ||
                strstr(nm, "_NULL_THUNK_DATA") != NULL) {
                return true;
            }
            i += 1u + sp[17];
        }
    }
    return false;
}

static void write_ar_hdr(uint8_t *dst, const char *name, size_t sz) {
    char h[64];
    snprintf(h, sizeof(h), "%-16.16s%-12d%-6d%-6d%-8o%-10zu`\n", name, 0, 0, 0, 0100644, sz);
    memcpy(dst, h, 60);
}

static bool pack_one_lib(const char *path, uint16_t target_mach) {
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    fseek(f, 0, SEEK_END);
    size_t sz = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc(sz);
    if (!buf || fread(buf, 1, sz, f) != sz) { fclose(f); free(buf); return false; }
    fclose(f);

    if (sz < 8 || memcmp(buf, "!<arch>\n", 8) != 0) { free(buf); return false; }

    const uint8_t *ln = NULL; size_t ln_sz = 0;
    IMP *imps = NULL; size_t n_imps = 0, cap_imps = 0;
    OBJ_MEM *objs = NULL; size_t n_objs = 0, cap_objs = 0;

    size_t pos = 8;
    while (pos + 60 <= sz) {
        char raw[17]; memcpy(raw, buf + pos, 16); raw[16] = '\0';
        size_t msz = (size_t)strtoull((const char *)(buf + pos + 48), NULL, 10);
        const uint8_t *body = buf + pos + 60;
        if (pos + 60 + msz > sz) break;
        if (raw[0] == '/' && raw[1] == '/' && raw[2] == ' ') {
            ln = body; ln_sz = msz;
        } else if (!(raw[0] == '/' && (raw[1] == ' ' || raw[1] == '<'))) {
            if (msz >= 20 && rd16(body) == 0 && rd16(body + 2) == 0xFFFFu && rd16(body + 4) == 0) {
                uint16_t mach = rd16(body + 6);
                if (!target_mach || mach == target_mach) {
                    if (!target_mach) target_mach = mach;
                    uint16_t oh = rd16(body + 16), tw = rd16(body + 18);
                    const char *sym = (const char *)(body + 20);
                    size_t sl = strnlen(sym, msz - 20);
                    if (20 + sl + 1 < msz) {
                        const char *dll = sym + sl + 1;
                        if (n_imps == cap_imps) { cap_imps = cap_imps ? cap_imps * 2 : 512; imps = realloc(imps, cap_imps * sizeof(IMP)); }
                        imps[n_imps++] = (IMP){ strdup(dll), strdup(sym), (uint16_t)(tw & 3u), (uint16_t)((tw >> 2) & 7u), oh };
                    }
                }
            } else if (!is_dummy_idata_obj(body, msz)) {
                /* Keep genuine COFF .obj member */
                char mname[256] = {0};
                if (raw[0] == '/' && raw[1] >= '0' && raw[1] <= '9' && ln) {
                    size_t o = (size_t)strtoull(raw + 1, NULL, 10);
                    if (o < ln_sz) {
                        size_t e = o; while (e < ln_sz && ln[e] && ln[e] != '\n') e++;
                        size_t n = e - o < sizeof(mname) - 1 ? e - o : sizeof(mname) - 1;
                        memcpy(mname, ln + o, n);
                    }
                } else {
                    for (int k = 15; k >= 0 && raw[k] == ' '; k--) raw[k] = '\0';
                    size_t l = strlen(raw); if (l && raw[l - 1] == '/') raw[l - 1] = '\0';
                    snprintf(mname, sizeof(mname), "%s", raw[0] ? raw : "obj.obj");
                }
                if (n_objs == cap_objs) { cap_objs = cap_objs ? cap_objs * 2 : 32; objs = realloc(objs, cap_objs * sizeof(OBJ_MEM)); }
                uint8_t *cp = malloc(msz); memcpy(cp, body, msz);
                objs[n_objs++] = (OBJ_MEM){ strdup(mname), cp, msz, 0 };
            }
        }
        pos += 60 + msz + (msz & 1u);
    }
    free(buf);

    if (n_imps == 0) {
        for (size_t i = 0; i < n_objs; i++) { free(objs[i].name); free(objs[i].data); }
        free(objs);
        return false; /* Pure object archive (like msvcrt.lib) — leave as standard !<arch> */
    }

    qsort(imps, n_imps, sizeof(IMP), cmp_imp);

    /* Build !ILIB\n header + entries */
    char tmp_path[1024];
    snprintf(tmp_path, sizeof(tmp_path), "%s.ilib.tmp", path);
    FILE *out = fopen(tmp_path, "wb");
    if (!out) return false;
    fprintf(out, "!ILIB\n%04X\n", target_mach);
    const char *prev_dll = NULL;
    for (size_t i = 0; i < n_imps; i++) {
        if (!prev_dll || strcmp(prev_dll, imps[i].dll) != 0) {
            fprintf(out, "D%s\n", imps[i].dll);
            prev_dll = imps[i].dll;
        }
        fprintf(out, "%u%u%X:%s\n", imps[i].itype, imps[i].ntype, imps[i].oh, imps[i].sym);
    }
    fprintf(out, "E\n");

    /* If mixed library has real .obj members, append a clean minimal !<arch>\n right after E\n */
    if (n_objs > 0) {
        AR_SYM *syms = NULL; size_t n_syms = 0, cap_syms = 0;
        for (size_t i = 0; i < n_objs; i++) {
            const uint8_t *b = objs[i].data; size_t osz = objs[i].sz;
            if (osz < 20) continue;
            bool big = (rd16(b) == 0 && rd16(b + 2) == 0xFFFFu && rd16(b + 4) >= 2);
            uint32_t symoff = big ? rd32(b + 48) : rd32(b + 8);
            uint32_t nobj_syms = big ? rd32(b + 52) : rd32(b + 12);
            size_t stride = big ? 20 : 18;
            uint32_t st_off = symoff + nobj_syms * (uint32_t)stride;
            if (st_off + 4 > osz) continue;
            const uint8_t *st = b + st_off; uint32_t st_sz = rd32(st);
            for (uint32_t s = 0; s < nobj_syms; ) {
                const uint8_t *sp = b + symoff + (size_t)s * stride;
                int32_t secn = big ? (int32_t)rd32(sp + 12) : (int16_t)rd16(sp + 12);
                uint8_t sc = big ? sp[18] : sp[16];
                uint8_t naux = big ? sp[19] : sp[17];
                uint32_t val = rd32(sp + 8);
                if (sc == 2 && (secn > 0 || secn == -1 || (secn == 0 && val > 0))) {
                    char nm[1024] = {0};
                    if (rd32(sp) == 0) {
                        uint32_t o = rd32(sp + 4);
                        if (o < st_sz) snprintf(nm, sizeof(nm), "%s", (const char *)(st + o));
                    } else { memcpy(nm, sp, 8); }
                    if (n_syms == cap_syms) { cap_syms = cap_syms ? cap_syms * 2 : 256; syms = realloc(syms, cap_syms * sizeof(AR_SYM)); }
                    syms[n_syms++] = (AR_SYM){ strdup(nm), (uint32_t)i };
                }
                s += 1u + naux;
            }
        }
        qsort(syms, n_syms, sizeof(AR_SYM), cmp_sym);
        size_t str_b = 0; for (size_t i = 0; i < n_syms; i++) str_b += strlen(syms[i].name) + 1;
        size_t m1_sz = 4 + n_syms * 4 + str_b;
        size_t m2_sz = 4 + n_objs * 4 + 4 + n_syms * 2 + str_b;
        size_t l_sz = 0; for (size_t i = 0; i < n_objs; i++) l_sz += strlen(objs[i].name) + 1;

        size_t apos = 8 + 60 + m1_sz + (m1_sz & 1u) + 60 + m2_sz + (m2_sz & 1u) + 60 + l_sz + (l_sz & 1u);
        for (size_t i = 0; i < n_objs; i++) { objs[i].off = (uint32_t)apos; apos += 60 + objs[i].sz + (objs[i].sz & 1u); }

        uint8_t *ab = calloc(1, apos + 4);
        memcpy(ab, "!<arch>\n", 8); size_t wp = 8;
        write_ar_hdr(ab + wp, "/", m1_sz); wp += 60;
        wr32(ab + wp, bswap32((uint32_t)n_syms)); wp += 4;
        for (size_t i = 0; i < n_syms; i++) { wr32(ab + wp, bswap32(objs[syms[i].mem_idx].off)); wp += 4; }
        for (size_t i = 0; i < n_syms; i++) { size_t l = strlen(syms[i].name) + 1; memcpy(ab + wp, syms[i].name, l); wp += l; }
        if (m1_sz & 1u) ab[wp++] = '\n';

        write_ar_hdr(ab + wp, "/", m2_sz); wp += 60;
        wr32(ab + wp, (uint32_t)n_objs); wp += 4;
        for (size_t i = 0; i < n_objs; i++) { wr32(ab + wp, objs[i].off); wp += 4; }
        wr32(ab + wp, (uint32_t)n_syms); wp += 4;
        for (size_t i = 0; i < n_syms; i++) { wr16(ab + wp, (uint16_t)(syms[i].mem_idx + 1)); wp += 2; }
        for (size_t i = 0; i < n_syms; i++) { size_t l = strlen(syms[i].name) + 1; memcpy(ab + wp, syms[i].name, l); wp += l; }
        if (m2_sz & 1u) ab[wp++] = '\n';

        write_ar_hdr(ab + wp, "//", l_sz); wp += 60;
        uint32_t *lo = calloc(n_objs, sizeof(uint32_t)), lc = 0;
        for (size_t i = 0; i < n_objs; i++) { lo[i] = lc; size_t l = strlen(objs[i].name) + 1; memcpy(ab + wp, objs[i].name, l); wp += l; lc += (uint32_t)l; }
        if (l_sz & 1u) ab[wp++] = '\n';

        for (size_t i = 0; i < n_objs; i++) {
            char tag[24]; snprintf(tag, sizeof(tag), "/%u", lo[i]);
            write_ar_hdr(ab + wp, tag, objs[i].sz); wp += 60;
            memcpy(ab + wp, objs[i].data, objs[i].sz); wp += objs[i].sz;
            if (objs[i].sz & 1u) ab[wp++] = '\n';
        }
        fwrite(ab, 1, wp, out);
        free(ab); free(lo);
        for (size_t i = 0; i < n_syms; i++) free(syms[i].name);
        free(syms);
    }

    size_t new_sz = (size_t)ftell(out);
    fclose(out);
    if (new_sz < sz) {
        rename(tmp_path, path);
        printf("  %-50s %7.1f KB -> %6.1f KB (%zu imps, %zu objs)\n",
               path, (double)sz / 1024.0, (double)new_sz / 1024.0, n_imps, n_objs);
    } else {
        remove(tmp_path);
    }
    for (size_t i = 0; i < n_imps; i++) { free(imps[i].dll); free(imps[i].sym); }
    free(imps);
    for (size_t i = 0; i < n_objs; i++) { free(objs[i].name); free(objs[i].data); }
    free(objs);
    return true;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "Usage: ilib_pack <file.lib>...\n"); return 1; }
    for (int i = 1; i < argc; i++) {
        uint16_t mach = 0;
        if (strstr(argv[i], "/x64/")) mach = 0x8664;
        else if (strstr(argv[i], "/arm64/")) mach = 0xAA64;
        pack_one_lib(argv[i], mach);
    }
    return 0;
}
