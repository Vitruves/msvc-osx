/*
 * coff_slim.c — Pure-C Uncompressed COFF Archive (.lib) Slimmer.
 *
 * Genuinely removes superfluous data (ZERO compression!):
 *   1. Strips ARM64EC (0xA641) duplicate objects, short imports, and /<ECSYMBOLS>/ tables.
 *   2. Strips CodeView .debug$S/.debug$T/.debug$H/.debug$P sections from COFF .obj members.
 *   3. Optionally replaces a named member (e.g., 2.27 MB vector_algorithms.obj -> 12 KB C version).
 *   4. Rebuilds standard COFF 1st "/" (BE), 2nd "/" (LE), and "//" longnames archive tables.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>

#define MACH_ARM64EC 0xA641u

static inline uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static inline void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static inline uint32_t bs32(uint32_t v) { return __builtin_bswap32(v); }
static inline size_t align4(size_t v) { return (v + 3u) & ~3u; }

static uint8_t *read_file(const char *path, size_t *out_sz) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return NULL; }
    size_t sz = (size_t)st.st_size;
    uint8_t *b = malloc(sz + 4);
    size_t g = 0;
    while (g < sz) { ssize_t n = read(fd, b + g, sz - g); if (n <= 0) break; g += (size_t)n; }
    close(fd);
    b[g] = 0;
    *out_sz = g;
    return b;
}

static char *read_coff_name(const uint8_t *raw8, const uint8_t *st, uint32_t st_sz, bool is_sec) {
    if (is_sec && raw8[0] == '/') {
        char t[9]; memcpy(t, raw8 + 1, 7); t[7] = '\0';
        uint32_t o = (uint32_t)strtoul(t, NULL, 10);
        if (o < st_sz) return strdup((const char *)(st + o));
    }
    if (!is_sec && rd32(raw8) == 0) {
        uint32_t o = rd32(raw8 + 4);
        if (o < st_sz) return strdup((const char *)(st + o));
        return strdup("");
    }
    char t[9]; memcpy(t, raw8, 8); t[8] = '\0';
    return strdup(t);
}

/* Strip .debug* sections from a standard (non-BIGOBJ) COFF .obj while keeping section indices 100% intact! */
static uint8_t *strip_coff_obj_debug(const uint8_t *b, size_t sz, size_t *out_sz) {
    if (sz < 20) goto passthrough;
    uint16_t sig1 = rd16(b), sig2 = rd16(b + 2);
    if (sig1 == 0 && sig2 == 0xFFFFu) goto passthrough; /* Short import or BIGOBJ */
    uint16_t nsec = sig2;
    uint32_t symoff = rd32(b + 8);
    uint32_t nsyms = rd32(b + 12);
    uint16_t optsz = rd16(b + 16);
    uint32_t sec0 = 20u + optsz;
    if (sec0 + (size_t)nsec * 40 > sz) goto passthrough;
    uint32_t st_off = symoff + nsyms * 18u;
    if (st_off + 4 > sz) goto passthrough;
    const uint8_t *st = b + st_off;
    uint32_t st_sz = rd32(st);
    if (st_off + st_sz > sz) st_sz = (uint32_t)(sz - st_off);

    bool any_debug = false;
    bool *drop = calloc(nsec + 1, sizeof(bool));
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *sh = b + sec0 + (size_t)i * 40;
        char *nm = read_coff_name(sh, st, st_sz, true);
        if (strncmp(nm, ".debug", 6) == 0 || strcmp(nm, ".chks64") == 0) {
            drop[i] = true;
            if (rd32(sh + 16) > 0 || rd32(sh + 24) > 0) any_debug = true;
        }
        free(nm);
    }
    if (!any_debug) { free(drop); goto passthrough; }

    /* Compute new layout: header + sections + kept raw data + kept relocs + symtab + strtab */
    size_t pos = align4(sec0 + (size_t)nsec * 40);
    uint8_t *out = calloc(1, sz + 4096);
    memcpy(out, b, sec0 + (size_t)nsec * 40);

    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *ish = b + sec0 + (size_t)i * 40;
        uint8_t *osh = out + sec0 + (size_t)i * 40;
        if (drop[i]) {
            wr32(osh + 16, 0); /* SizeOfRawData */
            wr32(osh + 20, 0); /* PointerToRawData */
            wr32(osh + 24, 0); /* PointerToRelocations */
            wr32(osh + 28, 0); /* PointerToLinenumbers */
            wr16(osh + 32, 0); /* NumberOfRelocations */
            wr16(osh + 34, 0); /* NumberOfLinenumbers */
            continue;
        }
        uint32_t rsz = rd32(ish + 16), rptr = rd32(ish + 20);
        uint32_t reloff = rd32(ish + 24), nrel = rd16(ish + 32);
        uint32_t sch = rd32(ish + 36);
        if (rptr && rsz && rptr + rsz <= sz) {
            pos = align4(pos);
            wr32(osh + 20, (uint32_t)pos);
            memcpy(out + pos, b + rptr, rsz);
            pos += rsz;
        }
        if (reloff && (nrel > 0 || (sch & 0x01000000u))) {
            uint32_t actual_nrel = nrel;
            if ((sch & 0x01000000u) && reloff + 10 <= sz)
                actual_nrel = rd32(b + reloff);
            size_t rbytes = (size_t)actual_nrel * 10;
            if (reloff + rbytes <= sz) {
                pos = align4(pos);
                wr32(osh + 24, (uint32_t)pos);
                memcpy(out + pos, b + reloff, rbytes);
                pos += rbytes;
            }
        }
        /* Drop legacy line numbers if any */
        wr32(osh + 28, 0);
        wr16(osh + 34, 0);
    }

    pos = align4(pos);
    wr32(out + 8, (uint32_t)pos); /* PointerToSymbolTable */
    size_t sym_str_sz = (size_t)nsyms * 18 + st_sz;
    if (symoff + sym_str_sz > sz) sym_str_sz = sz - symoff;
    memcpy(out + pos, b + symoff, sym_str_sz);
    pos += sym_str_sz;

    free(drop);
    *out_sz = pos;
    return out;

passthrough:
    {
        uint8_t *cp = malloc(sz ? sz : 1);
        memcpy(cp, b, sz);
        *out_sz = sz;
        return cp;
    }
}

typedef struct { char *name; uint32_t mem_idx; } SYM_ENT;
static int cmp_sym(const void *a, const void *b) {
    return strcmp(((const SYM_ENT *)a)->name, ((const SYM_ENT *)b)->name);
}

static void add_sym(SYM_ENT **arr, size_t *n, size_t *cap, const char *name, uint32_t midx) {
    if (*n == *cap) { *cap = *cap ? *cap * 2 : 1024; *arr = realloc(*arr, *cap * sizeof(SYM_ENT)); }
    (*arr)[*n].name = strdup(name);
    (*arr)[*n].mem_idx = midx;
    (*n)++;
}

static void collect_member_syms(const uint8_t *b, size_t sz, uint32_t midx,
                                SYM_ENT **syms, size_t *n_syms, size_t *cap_syms) {
    if (sz < 20) return;
    uint16_t s1 = rd16(b), s2 = rd16(b + 2);
    if (s1 == 0 && s2 == 0xFFFFu) {
        uint16_t ver = rd16(b + 4);
        if (ver == 0) {
            /* Short import object */
            uint16_t tw = rd16(b + 18);
            uint16_t imp_type = tw & 3u;
            const char *sn = (const char *)(b + 20);
            char imp[1024];
            snprintf(imp, sizeof(imp), "__imp_%s", sn);
            add_sym(syms, n_syms, cap_syms, imp, midx);
            if (imp_type == 0) add_sym(syms, n_syms, cap_syms, sn, midx);
            return;
        }
        /* BIGOBJ */
        if (sz < 56) return;
        uint32_t symoff = rd32(b + 48), ns = rd32(b + 52);
        uint32_t st_off = symoff + ns * 20u;
        if (st_off + 4 > sz) return;
        const uint8_t *st = b + st_off;
        uint32_t st_sz = rd32(st);
        for (uint32_t i = 0; i < ns; ) {
            const uint8_t *sp = b + symoff + (size_t)i * 20;
            int32_t secn = (int32_t)rd32(sp + 12);
            uint8_t sc = sp[18], naux = sp[19];
            uint32_t val = rd32(sp + 8);
            if (sc == 105 /* weak: all of oldnames.lib */ || (sc == 2 && (secn > 0 || secn == -1 || (secn == 0 && val > 0)))) {
                char *nm = read_coff_name(sp, st, st_sz, false);
                add_sym(syms, n_syms, cap_syms, nm, midx);
                free(nm);
            }
            i += 1u + naux;
        }
        return;
    }
    /* Standard COFF */
    uint32_t symoff = rd32(b + 8), ns = rd32(b + 12);
    uint32_t st_off = symoff + ns * 18u;
    if (st_off + 4 > sz) return;
    const uint8_t *st = b + st_off;
    uint32_t st_sz = rd32(st);
    for (uint32_t i = 0; i < ns; ) {
        const uint8_t *sp = b + symoff + (size_t)i * 18;
        int16_t secn = (int16_t)rd16(sp + 12);
        uint8_t sc = sp[16], naux = sp[17];
        uint32_t val = rd32(sp + 8);
        if (sc == 105 /* weak: all of oldnames.lib */ || (sc == 2 && (secn > 0 || secn == -1 || (secn == 0 && val > 0)))) {
            char *nm = read_coff_name(sp, st, st_sz, false);
            add_sym(syms, n_syms, cap_syms, nm, midx);
            free(nm);
        }
        i += 1u + naux;
    }
}

static void write_hdr(uint8_t *dst, const char *name, size_t sz) {
    char h[64];
    snprintf(h, sizeof(h), "%-16.16s%-12d%-6d%-6d%-8o%-10zu`\n", name, 0, 0, 0, 0100644, sz);
    memcpy(dst, h, 60);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: coff_slim <file.lib> [--replace <substr> <replacement.obj>]\n");
        return 1;
    }
    const char *lib_path = argv[1];
    const char *rep_sub = NULL, *rep_obj = NULL;
    if (argc >= 5 && strcmp(argv[2], "--replace") == 0) {
        rep_sub = argv[3]; rep_obj = argv[4];
    }

    size_t in_sz = 0;
    uint8_t *in = read_file(lib_path, &in_sz);
    if (!in || in_sz < 8 || memcmp(in, "!<arch>\n", 8) != 0) {
        fprintf(stderr, "coff_slim: not a COFF archive: %s\n", lib_path);
        return 1;
    }

    size_t rep_sz = 0;
    uint8_t *rep_buf = rep_obj ? read_file(rep_obj, &rep_sz) : NULL;

    typedef struct { char *name; uint8_t *data; size_t sz; uint32_t off; } MEM;
    MEM *mems = NULL;
    size_t n_mem = 0, cap_mem = 0;
    const uint8_t *longnames = NULL;
    size_t longnames_sz = 0;

    size_t pos = 8;
    while (pos + 60 <= in_sz) {
        char raw_nm[17]; memcpy(raw_nm, in + pos, 16); raw_nm[16] = '\0';
        size_t msz = (size_t)strtoull((const char *)(in + pos + 48), NULL, 10);
        const uint8_t *body = in + pos + 60;
        pos += 60 + msz + (msz & 1u);

        char tnm[17]; snprintf(tnm, sizeof(tnm), "%s", raw_nm);
        for (int k = 15; k >= 0 && tnm[k] == ' '; k--) tnm[k] = '\0';

        if (strcmp(tnm, "/") == 0 || strcmp(tnm, "/<ECSYMBOLS>/") == 0) continue;
        if (strcmp(tnm, "//") == 0) { longnames = body; longnames_sz = msz; continue; }

        char *mname = NULL;
        if (tnm[0] == '/' && tnm[1] >= '0' && tnm[1] <= '9' && longnames) {
            size_t lo = (size_t)strtoull(tnm + 1, NULL, 10);
            if (lo < longnames_sz) {
                size_t e = lo;
                while (e < longnames_sz && longnames[e] != '\0' && longnames[e] != '\n') e++;
                mname = malloc(e - lo + 1);
                memcpy(mname, longnames + lo, e - lo);
                mname[e - lo] = '\0';
                /* Keep short basename for compactness */
                char *bs = strrchr(mname, '\\');
                char *sl = strrchr(mname, '/');
                char *b = bs > sl ? bs : sl;
                if (b && b[1]) { char *sh = strdup(b + 1); free(mname); mname = sh; }
            }
        }
        if (!mname) {
            size_t l = strlen(tnm);
            if (l > 0 && tnm[l - 1] == '/') tnm[l - 1] = '\0';
            mname = strdup(tnm);
        }

        /* Drop ARM64EC (0xA641) members! */
        if (msz >= 8) {
            uint16_t s1 = rd16(body), s2 = rd16(body + 2);
            uint16_t mach = (s1 == 0 && s2 == 0xFFFFu) ? rd16(body + 6) : s1;
            if (mach == MACH_ARM64EC) { free(mname); continue; }
        }

        uint8_t *mdata = NULL;
        size_t mdata_sz = 0;
        if (rep_sub && rep_buf && strstr(mname, rep_sub) != NULL) {
            mdata = malloc(rep_sz);
            memcpy(mdata, rep_buf, rep_sz);
            mdata_sz = rep_sz;
        } else {
            mdata = strip_coff_obj_debug(body, msz, &mdata_sz);
        }

        if (n_mem == cap_mem) { cap_mem = cap_mem ? cap_mem * 2 : 256; mems = realloc(mems, cap_mem * sizeof(MEM)); }
        mems[n_mem].name = mname;
        mems[n_mem].data = mdata;
        mems[n_mem].sz = mdata_sz;
        mems[n_mem].off = 0;
        n_mem++;
    }

    /* Collect symbols from all kept members */
    SYM_ENT *syms = NULL;
    size_t n_syms = 0, cap_syms = 0;
    for (size_t i = 0; i < n_mem; i++) {
        collect_member_syms(mems[i].data, mems[i].sz, (uint32_t)i, &syms, &n_syms, &cap_syms);
    }
    qsort(syms, n_syms, sizeof(SYM_ENT), cmp_sym);

    size_t str_bytes = 0;
    for (size_t i = 0; i < n_syms; i++) str_bytes += strlen(syms[i].name) + 1;
    size_t m1_sz = 4 + n_syms * 4 + str_bytes;
    size_t m2_sz = 4 + n_mem * 4 + 4 + n_syms * 2 + str_bytes;

    /* Compact longnames table (deduplicate identical DLL names for import libs!) */
    size_t ln_cap = 4096, ln_sz = 0;
    char *ln_buf = malloc(ln_cap);
    uint32_t *mem_lnoff = calloc(n_mem + 1, sizeof(uint32_t));
    for (size_t i = 0; i < n_mem; i++) {
        size_t l = strlen(mems[i].name);
        if (l <= 15) { mem_lnoff[i] = UINT32_MAX; continue; }
        /* Reuse previous offset if identical name */
        if (i > 0 && strcmp(mems[i].name, mems[i - 1].name) == 0) {
            mem_lnoff[i] = mem_lnoff[i - 1];
            continue;
        }
        mem_lnoff[i] = (uint32_t)ln_sz;
        if (ln_sz + l + 2 > ln_cap) { ln_cap = (ln_sz + l + 2) * 2; ln_buf = realloc(ln_buf, ln_cap); }
        memcpy(ln_buf + ln_sz, mems[i].name, l + 1);
        ln_sz += l + 1;
    }

    size_t cur = 8;
    cur += 60 + m1_sz + (m1_sz & 1u);
    cur += 60 + m2_sz + (m2_sz & 1u);
    if (ln_sz > 0) cur += 60 + ln_sz + (ln_sz & 1u);
    for (size_t i = 0; i < n_mem; i++) {
        mems[i].off = (uint32_t)cur;
        cur += 60 + mems[i].sz + (mems[i].sz & 1u);
    }

    uint8_t *out = calloc(1, cur + 8);
    memcpy(out, "!<arch>\n", 8);
    size_t wp = 8;

    write_hdr(out + wp, "/", m1_sz); wp += 60;
    wr32(out + wp, bs32((uint32_t)n_syms)); wp += 4;
    for (size_t i = 0; i < n_syms; i++) { wr32(out + wp, bs32(mems[syms[i].mem_idx].off)); wp += 4; }
    for (size_t i = 0; i < n_syms; i++) { size_t l = strlen(syms[i].name) + 1; memcpy(out + wp, syms[i].name, l); wp += l; }
    if (m1_sz & 1u) out[wp++] = '\n';

    write_hdr(out + wp, "/", m2_sz); wp += 60;
    wr32(out + wp, (uint32_t)n_mem); wp += 4;
    for (size_t i = 0; i < n_mem; i++) { wr32(out + wp, mems[i].off); wp += 4; }
    wr32(out + wp, (uint32_t)n_syms); wp += 4;
    for (size_t i = 0; i < n_syms; i++) { wr16(out + wp, (uint16_t)(syms[i].mem_idx + 1)); wp += 2; }
    for (size_t i = 0; i < n_syms; i++) { size_t l = strlen(syms[i].name) + 1; memcpy(out + wp, syms[i].name, l); wp += l; }
    if (m2_sz & 1u) out[wp++] = '\n';

    if (ln_sz > 0) {
        write_hdr(out + wp, "//", ln_sz); wp += 60;
        memcpy(out + wp, ln_buf, ln_sz); wp += ln_sz;
        if (ln_sz & 1u) out[wp++] = '\n';
    }

    for (size_t i = 0; i < n_mem; i++) {
        char tag[24];
        if (mem_lnoff[i] == UINT32_MAX) snprintf(tag, sizeof(tag), "%s/", mems[i].name);
        else snprintf(tag, sizeof(tag), "/%u", mem_lnoff[i]);
        write_hdr(out + wp, tag, mems[i].sz); wp += 60;
        memcpy(out + wp, mems[i].data, mems[i].sz); wp += mems[i].sz;
        if (mems[i].sz & 1u) out[wp++] = '\n';
    }

    int fd = open(lib_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { perror(lib_path); return 1; }
    size_t wtot = 0;
    while (wtot < wp) { ssize_t w = write(fd, out + wtot, wp - wtot); if (w <= 0) break; wtot += (size_t)w; }
    close(fd);

    printf("slimmed %-45s %7.1fK -> %7.1fK (-%5.1f%%)\n",
           strrchr(lib_path, '/') ? strrchr(lib_path, '/') + 1 : lib_path,
           (double)in_sz / 1024.0, (double)wp / 1024.0,
           100.0 * (1.0 - (double)wp / (double)in_sz));
    return 0;
}
