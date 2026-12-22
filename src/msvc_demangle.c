/*
 * msvc_demangle.c — Lightweight Pure-C Microsoft C++ Symbol Undecorator (MSVC ABI).
 *
 * Used by our built-in PE32+ linker (LNK2019/LNK2001/LNK2005/VERBOSE/MAP) and dumpbin (/symbols)
 * so diagnostics match stock Microsoft Visual Studio output ("void __cdecl foo(int)" (?foo@@YAXH@Z)).
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <ctype.h>

typedef struct {
    const char *p;
    char       *out;
    size_t      len;
    size_t      cap;
    char        backrefs[10][128];
    int         n_backrefs;
    char        tbackrefs[10][192];
    int         n_tbackrefs;
    bool        err;
} DEM;

static void dm_puts(DEM *d, const char *s) {
    if (!s || d->err) return;
    size_t l = strlen(s);
    if (d->len + l + 1 >= d->cap) {
        size_t avail = d->cap > d->len + 1 ? d->cap - d->len - 1 : 0;
        if (avail) { memcpy(d->out + d->len, s, avail); d->len += avail; }
        d->out[d->len] = '\0';
        return;
    }
    memcpy(d->out + d->len, s, l);
    d->len += l;
    d->out[d->len] = '\0';
}

static void dm_putc(DEM *d, char c) {
    char b[2] = {c, 0};
    dm_puts(d, b);
}

static bool dm_parse_type(DEM *d, char *buf, size_t bsz);

static bool dm_read_ident(DEM *d, char *buf, size_t bsz) {
    if (!*d->p) return false;
    if (*d->p >= '0' && *d->p <= '9') {
        int idx = *d->p++ - '0';
        if (idx < d->n_backrefs) {
            snprintf(buf, bsz, "%s", d->backrefs[idx]);
            return true;
        }
        return false;
    }
    if (d->p[0] == '?' && d->p[1] == '$') {
        /* Template-id: ?$Name@Arg1Arg2...@ */
        d->p += 2;
        char tname[128] = {0};
        size_t o = 0;
        while (*d->p && *d->p != '@' && o + 1 < sizeof(tname)) tname[o++] = *d->p++;
        if (*d->p == '@') d->p++;
        char res[256];
        snprintf(res, sizeof(res), "%s<", tname);
        int nargs = 0;
        while (*d->p && *d->p != '@' && nargs < 16) {
            char arg[128] = {0};
            if (*d->p == '$' && d->p[1] == '0') {
                /* Non-type integer template arg */
                d->p += 2;
                if (*d->p >= '0' && *d->p <= '9') {
                    snprintf(arg, sizeof(arg), "%d", (*d->p++ - '0') + 1);
                } else {
                    long val = 0;
                    while (*d->p && *d->p != '@') {
                        if (*d->p >= 'A' && *d->p <= 'P') val = (val << 4) | (*d->p - 'A');
                        d->p++;
                    }
                    if (*d->p == '@') d->p++;
                    snprintf(arg, sizeof(arg), "%ld", val);
                }
            } else if (!dm_parse_type(d, arg, sizeof(arg))) {
                break;
            }
            if (nargs > 0) strncat(res, ",", sizeof(res) - strlen(res) - 1);
            strncat(res, arg, sizeof(res) - strlen(res) - 1);
            nargs++;
        }
        if (*d->p == '@') d->p++;
        strncat(res, ">", sizeof(res) - strlen(res) - 1);
        snprintf(buf, bsz, "%s", res);
        if (d->n_backrefs < 10) snprintf(d->backrefs[d->n_backrefs++], 128, "%s", buf);
        return true;
    }
    size_t o = 0;
    while (*d->p && *d->p != '@' && o + 1 < bsz) buf[o++] = *d->p++;
    buf[o] = '\0';
    if (*d->p == '@') d->p++;
    if (o > 0 && d->n_backrefs < 10) snprintf(d->backrefs[d->n_backrefs++], 128, "%s", buf);
    return o > 0;
}

static bool dm_read_qual_name(DEM *d, char *out, size_t osz, char *leaf_out, size_t lsz) {
    char parts[16][256];
    int n = 0;
    while (*d->p && *d->p != '@' && n < 16) {
        if (!dm_read_ident(d, parts[n], sizeof(parts[n]))) break;
        n++;
    }
    if (*d->p == '@') d->p++;
    if (n == 0) return false;
    out[0] = '\0';
    for (int i = n - 1; i >= 0; i--) {
        if (i < n - 1) strncat(out, "::", osz - strlen(out) - 1);
        strncat(out, parts[i], osz - strlen(out) - 1);
    }
    if (leaf_out && lsz) snprintf(leaf_out, lsz, "%s", parts[0]);
    return true;
}

static bool dm_parse_type(DEM *d, char *buf, size_t bsz) {
    if (!*d->p) return false;
    if (*d->p >= '0' && *d->p <= '9') {
        int idx = *d->p++ - '0';
        if (idx < d->n_tbackrefs) {
            snprintf(buf, bsz, "%s", d->tbackrefs[idx]);
            return true;
        }
        return false;
    }
    char c = *d->p++;
    switch (c) {
        case 'X': snprintf(buf, bsz, "void"); return true;
        case 'C': snprintf(buf, bsz, "signed char"); return true;
        case 'D': snprintf(buf, bsz, "char"); return true;
        case 'E': snprintf(buf, bsz, "unsigned char"); return true;
        case 'F': snprintf(buf, bsz, "short"); return true;
        case 'G': snprintf(buf, bsz, "unsigned short"); return true;
        case 'H': snprintf(buf, bsz, "int"); return true;
        case 'I': snprintf(buf, bsz, "unsigned int"); return true;
        case 'J': snprintf(buf, bsz, "long"); return true;
        case 'K': snprintf(buf, bsz, "unsigned long"); return true;
        case 'M': snprintf(buf, bsz, "float"); return true;
        case 'N': snprintf(buf, bsz, "double"); return true;
        case 'O': snprintf(buf, bsz, "long double"); return true;
        case '_': {
            char c2 = *d->p ? *d->p++ : 0;
            switch (c2) {
                case 'N': snprintf(buf, bsz, "bool"); return true;
                case 'J': snprintf(buf, bsz, "__int64"); return true;
                case 'K': snprintf(buf, bsz, "unsigned __int64"); return true;
                case 'W': snprintf(buf, bsz, "wchar_t"); return true;
                case 'S': snprintf(buf, bsz, "char16_t"); return true;
                case 'U': snprintf(buf, bsz, "char32_t"); return true;
                case 'Q': snprintf(buf, bsz, "char8_t"); return true;
                default: return false;
            }
        }
        case 'U': case 'V': case 'T': case 'W': {
            const char *kw = (c == 'U') ? "struct " : (c == 'V') ? "class " : (c == 'T') ? "union " : "enum ";
            if (c == 'W' && *d->p) d->p++; /* enum underlying type digit */
            char qn[256] = {0};
            if (!dm_read_qual_name(d, qn, sizeof(qn), NULL, 0)) return false;
            snprintf(buf, bsz, "%s%s", kw, qn);
            return true;
        }
        case 'P': case 'Q': case 'A': case 'B': {
            bool is_ref = (c == 'A' || c == 'B');
            bool is_top_const = (c == 'Q' || c == 'B');
            if (*d->p == 'E') d->p++; /* 64-bit pointer/ref modifier */
            if (*d->p == '6') {
                /* Function pointer */
                d->p++;
                if (*d->p) d->p++; /* calling conv */
                char ret[128] = {0};
                dm_parse_type(d, ret, sizeof(ret));
                char args[256] = {0};
                int na = 0;
                while (*d->p && *d->p != '@' && *d->p != 'Z' && na < 16) {
                    char a[128] = {0};
                    if (!dm_parse_type(d, a, sizeof(a))) break;
                    if (na > 0) strncat(args, ",", sizeof(args) - strlen(args) - 1);
                    strncat(args, a, sizeof(args) - strlen(args) - 1);
                    na++;
                }
                if (*d->p == '@' || *d->p == 'Z') d->p++;
                if (*d->p == 'Z') d->p++;
                snprintf(buf, bsz, "%s (__cdecl *)(%s)", ret, args);
                return true;
            }
            bool pt_const = false, pt_vol = false;
            if (*d->p == 'B') { pt_const = true; d->p++; }
            else if (*d->p == 'C') { pt_vol = true; d->p++; }
            else if (*d->p == 'D') { pt_const = true; pt_vol = true; d->p++; }
            else if (*d->p == 'A') { d->p++; }
            char inner[192] = {0};
            if (!dm_parse_type(d, inner, sizeof(inner))) return false;
            snprintf(buf, bsz, "%s%s%s %s%s", inner,
                     pt_const ? " const" : "", pt_vol ? " volatile" : "",
                     is_ref ? "&" : "*", is_top_const ? " const" : "");
            return true;
        }
        case '$': {
            if (d->p[0] == '$' && d->p[1] == 'Q') {
                d->p += 2;
                if (*d->p == 'E') d->p++;
                if (*d->p == 'A' || *d->p == 'B') d->p++;
                char inner[192] = {0};
                if (!dm_parse_type(d, inner, sizeof(inner))) return false;
                snprintf(buf, bsz, "%s &&", inner);
                return true;
            }
            return false;
        }
        default:
            return false;
    }
}

bool msvc_undecorate_symbol(const char *mangled, char *out, size_t out_sz) {
    if (!mangled || mangled[0] != '?' || out_sz < 16) return false;
    DEM d;
    memset(&d, 0, sizeof(d));
    d.p = mangled + 1;
    d.out = out;
    d.cap = out_sz;
    out[0] = '\0';

    /* Special operator / ctor / dtor / vtable prefix */
    const char *special = NULL;
    bool is_ctor = false, is_dtor = false;
    if (*d.p == '?') {
        d.p++;
        char sc = *d.p++;
        switch (sc) {
            case '0': is_ctor = true; break;
            case '1': is_dtor = true; break;
            case '2': special = "operator new"; break;
            case '3': special = "operator delete"; break;
            case '4': special = "operator="; break;
            case '5': special = "operator>>"; break;
            case '6': special = "operator<<"; break;
            case '8': special = "operator=="; break;
            case '9': special = "operator!="; break;
            case 'A': special = "operator[]"; break;
            case 'R': special = "operator()"; break;
            case '_': {
                char sc2 = *d.p ? *d.p++ : 0;
                if (sc2 == '7') special = "`vftable'";
                else if (sc2 == 'U') special = "operator new[]";
                else if (sc2 == 'V') special = "operator delete[]";
                else if (sc2 == 'G') special = "`scalar deleting destructor'";
                else if (sc2 == 'E') special = "`vector deleting destructor'";
                else if (sc2 == 'R') {
                    char r = *d.p ? *d.p++ : 0;
                    if (r == '0') { snprintf(out, out_sz, "`RTTI Type Descriptor'"); return true; }
                    if (r == '4') { snprintf(out, out_sz, "`RTTI Complete Object Locator'"); return true; }
                    return false;
                } else return false;
                break;
            }
            default: return false;
        }
    }

    char qname[384] = {0}, leaf[128] = {0};
    if (!dm_read_qual_name(&d, qname, sizeof(qname), leaf, sizeof(leaf))) {
        if (!special) return false;
    }

    char full_name[512];
    if (is_ctor) snprintf(full_name, sizeof(full_name), "%s::%s", qname, leaf);
    else if (is_dtor) snprintf(full_name, sizeof(full_name), "%s::~%s", qname, leaf);
    else if (special && qname[0]) snprintf(full_name, sizeof(full_name), "%s::%s", qname, special);
    else if (special) snprintf(full_name, sizeof(full_name), "%s", special);
    else snprintf(full_name, sizeof(full_name), "%s", qname);

    if (!*d.p) { snprintf(out, out_sz, "%s", full_name); return true; }

    /* Global / static data: 3 = global, 0/1/2 = class static data */
    char acc = *d.p++;
    if (acc == '3' || acc == '0' || acc == '1' || acc == '2') {
        char dtype[256] = {0};
        if (dm_parse_type(&d, dtype, sizeof(dtype))) {
            const char *vis = (acc == '0') ? "private: static " : (acc == '1') ? "protected: static " : (acc == '2') ? "public: static " : "";
            snprintf(out, out_sz, "%s%s %s", vis, dtype, full_name);
            return true;
        }
        snprintf(out, out_sz, "%s", full_name);
        return true;
    }
    if (acc == '6' || acc == '7') {
        /* vftable / vbtable */
        snprintf(out, out_sz, "const %s", full_name);
        return true;
    }

    /* Function encoding: access/virtual/static + optional E (64-bit this) + cv + calling conv + ret + params */
    const char *prefix = "";
    bool has_this = false;
    switch (acc) {
        case 'Y': prefix = ""; break; /* free function */
        case 'Q': prefix = "public: "; has_this = true; break;
        case 'U': prefix = "public: virtual "; has_this = true; break;
        case 'S': prefix = "public: static "; break;
        case 'I': prefix = "protected: "; has_this = true; break;
        case 'M': prefix = "protected: virtual "; has_this = true; break;
        case 'K': prefix = "protected: static "; break;
        case 'A': prefix = "private: "; has_this = true; break;
        case 'E': prefix = "private: virtual "; has_this = true; break;
        case 'C': prefix = "private: static "; break;
        default: snprintf(out, out_sz, "%s", full_name); return true;
    }

    bool this_const = false;
    if (has_this) {
        if (*d.p == 'E') d.p++; /* 64-bit pointer */
        if (*d.p == 'B' || *d.p == 'D') { this_const = true; d.p++; }
        else if (*d.p == 'A' || *d.p == 'C') d.p++;
    }

    const char *cc = "__cdecl";
    if (*d.p) {
        char cc_ch = *d.p++;
        if (cc_ch == 'G') cc = "__stdcall";
        else if (cc_ch == 'I') cc = "__fastcall";
        else if (cc_ch == 'E') cc = "__thiscall";
        else if (cc_ch == 'Q') cc = "__vectorcall";
    }

    char ret_type[256] = {0};
    if (*d.p == '@') {
        d.p++; /* ctor/dtor have no return type */
    } else {
        dm_parse_type(&d, ret_type, sizeof(ret_type));
    }

    char params[512] = {0};
    if (*d.p == 'X') {
        snprintf(params, sizeof(params), "void");
        d.p++;
    } else {
        int np = 0;
        while (*d.p && *d.p != '@' && *d.p != 'Z' && np < 20) {
            char first = *d.p;
            char pt[192] = {0};
            if (!dm_parse_type(&d, pt, sizeof(pt))) break;
            bool is_compound = (first == 'P' || first == 'Q' || first == 'A' || first == 'B' ||
                                first == 'U' || first == 'V' || first == 'T' || first == 'W' || first == '$');
            if (is_compound && d.n_tbackrefs < 10)
                snprintf(d.tbackrefs[d.n_tbackrefs++], 192, "%s", pt);
            if (np > 0) strncat(params, ", ", sizeof(params) - strlen(params) - 1);
            strncat(params, pt, sizeof(params) - strlen(params) - 1);
            np++;
        }
    }

    dm_puts(&d, prefix);
    if (ret_type[0]) { dm_puts(&d, ret_type); dm_putc(&d, ' '); }
    dm_puts(&d, cc);
    dm_putc(&d, ' ');
    dm_puts(&d, full_name);
    dm_putc(&d, '(');
    dm_puts(&d, params);
    dm_putc(&d, ')');
    if (this_const) dm_puts(&d, " const");
    return d.len > 0;
}

void msvc_format_symbol(const char *mangled, char *out, size_t out_sz) {
    if (!mangled) { snprintf(out, out_sz, "?"); return; }
    char dem[640];
    if (strncmp(mangled, "__imp_?", 7) == 0 && msvc_undecorate_symbol(mangled + 6, dem, sizeof(dem))) {
        snprintf(out, out_sz, "\"__declspec(dllimport) %s\" (%s)", dem, mangled);
    } else if (mangled[0] == '?' && msvc_undecorate_symbol(mangled, dem, sizeof(dem))) {
        snprintf(out, out_sz, "\"%s\" (%s)", dem, mangled);
    } else {
        snprintf(out, out_sz, "%s", mangled);
    }
}
