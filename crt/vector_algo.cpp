/*
 * vector_algo.cpp — Compact Pure-C++ Replacement for Microsoft's 2.27 MB x64 vector_algorithms.obj!
 *
 * Implements all ~95 __std_* STL vectorized algorithm entrypoints cleanly in ~180 lines (~12 KB .obj
 * instead of 2,273 KB of AVX-512 unrolled specializations).
 */
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <__msvc_minmax.hpp>

template <class T>
static const void *t_min_elem(const void *f, const void *l) noexcept {
    auto *p = static_cast<const T *>(f), *e = static_cast<const T *>(l);
    if (p == e) return l;
    auto *best = p++;
    for (; p != e; ++p) if (*p < *best) best = p;
    return best;
}
template <class T>
static const void *t_max_elem(const void *f, const void *l) noexcept {
    auto *p = static_cast<const T *>(f), *e = static_cast<const T *>(l);
    if (p == e) return l;
    auto *best = p++;
    for (; p != e; ++p) if (*best < *p) best = p;
    return best;
}
template <class T>
static _Min_max_element_t t_minmax_elem(const void *f, const void *l) noexcept {
    auto *p = static_cast<const T *>(f), *e = static_cast<const T *>(l);
    if (p == e) return {l, l};
    auto *mn = p, *mx = p;
    for (++p; p != e; ++p) {
        if (*p < *mn) mn = p;
        if (!(*p < *mx)) mx = p;
    }
    return {mn, mx};
}

extern "C" {

void __cdecl __std_swap_ranges_trivially_swappable_noalias(void *f1, void *l1, void *f2) noexcept {
    auto *a = static_cast<uint8_t *>(f1);
    auto *e = static_cast<uint8_t *>(l1);
    auto *b = static_cast<uint8_t *>(f2);
    while (a != e) { uint8_t t = *a; *a++ = *b; *b++ = t; }
}

void __cdecl __std_swap_ranges_trivially_swappable(void *f1, void *l1, void *f2) noexcept {
    __std_swap_ranges_trivially_swappable_noalias(f1, l1, f2);
}

#define DEF_REV(S, T) \
void __cdecl __std_reverse_trivially_swappable_##S(void *f, void *l) noexcept { \
    auto *a = static_cast<T *>(f), *b = static_cast<T *>(l); \
    while (a < b) { --b; T t = *a; *a++ = *b; *b = t; } \
} \
void __cdecl __std_reverse_copy_trivially_copyable_##S(const void *f, const void *l, void *d) noexcept { \
    auto *a = static_cast<const T *>(f), *b = static_cast<const T *>(l); \
    auto *o = static_cast<T *>(d); \
    while (b > a) { *o++ = *--b; } \
}
DEF_REV(1, uint8_t) DEF_REV(2, uint16_t) DEF_REV(4, uint32_t) DEF_REV(8, uint64_t)

#define DEF_FIND_CNT_REM_MIS(S, T) \
size_t __stdcall __std_count_trivial_##S(const void *f, const void *l, T v) noexcept { \
    size_t c = 0; \
    for (auto *p = static_cast<const T *>(f); p != static_cast<const T *>(l); ++p) if (*p == v) ++c; \
    return c; \
} \
const void * __stdcall __std_find_trivial_##S(const void *f, const void *l, T v) noexcept { \
    for (auto *p = static_cast<const T *>(f); p != static_cast<const T *>(l); ++p) if (*p == v) return p; \
    return l; \
} \
const void * __stdcall __std_find_trivial_unsized_##S(const void *f, T v) noexcept { \
    auto *p = static_cast<const T *>(f); \
    while (*p != v) ++p; \
    return p; \
} \
const void * __stdcall __std_find_last_trivial_##S(const void *f, const void *l, T v) noexcept { \
    auto *a = static_cast<const T *>(f), *p = static_cast<const T *>(l); \
    while (p != a) { --p; if (*p == v) return p; } \
    return l; \
} \
const void * __stdcall __std_find_first_of_trivial_##S(const void *f1, const void *l1, const void *f2, const void *l2) noexcept { \
    for (auto *p = static_cast<const T *>(f1); p != static_cast<const T *>(l1); ++p) \
        for (auto *q = static_cast<const T *>(f2); q != static_cast<const T *>(l2); ++q) \
            if (*p == *q) return p; \
    return l1; \
} \
size_t __stdcall __std_find_first_of_trivial_pos_##S(const void *h, size_t hl, const void *n, size_t nl) noexcept { \
    auto *a = static_cast<const T *>(h), *b = static_cast<const T *>(n); \
    for (size_t i = 0; i < hl; ++i) for (size_t j = 0; j < nl; ++j) if (a[i] == b[j]) return i; \
    return static_cast<size_t>(-1); \
} \
void * __stdcall __std_remove_##S(void *f, void *l, T v) noexcept { \
    auto *o = static_cast<T *>(f); \
    for (auto *p = static_cast<T *>(f); p != static_cast<T *>(l); ++p) if (*p != v) *o++ = *p; \
    return o; \
} \
size_t __stdcall __std_mismatch_##S(const void *f1, const void *f2, size_t cnt) noexcept { \
    auto *a = static_cast<const T *>(f1), *b = static_cast<const T *>(f2); \
    for (size_t i = 0; i < cnt; ++i) if (a[i] != b[i]) return i; \
    return cnt; \
}
DEF_FIND_CNT_REM_MIS(1, uint8_t)
DEF_FIND_CNT_REM_MIS(2, uint16_t)
DEF_FIND_CNT_REM_MIS(4, uint32_t)
DEF_FIND_CNT_REM_MIS(8, uint64_t)

#define DEF_FIND_LAST_OF_POS(S, T) \
size_t __stdcall __std_find_last_of_trivial_pos_##S(const void *h, size_t hl, const void *n, size_t nl) noexcept { \
    auto *a = static_cast<const T *>(h), *b = static_cast<const T *>(n); \
    for (size_t i = hl; i-- > 0; ) for (size_t j = 0; j < nl; ++j) if (a[i] == b[j]) return i; \
    return static_cast<size_t>(-1); \
} \
const void * __stdcall __std_search_##S(const void *f1, const void *l1, const void *f2, size_t c2) noexcept { \
    if (c2 == 0) return f1; \
    auto *a = static_cast<const T *>(f1), *e = static_cast<const T *>(l1), *b = static_cast<const T *>(f2); \
    size_t c1 = static_cast<size_t>(e - a); \
    if (c2 > c1) return l1; \
    for (size_t i = 0; i <= c1 - c2; ++i) { \
        if (std::memcmp(a + i, b, c2 * sizeof(T)) == 0) return a + i; \
    } \
    return l1; \
} \
const void * __stdcall __std_find_end_##S(const void *f1, const void *l1, const void *f2, size_t c2) noexcept { \
    if (c2 == 0) return l1; \
    auto *a = static_cast<const T *>(f1), *e = static_cast<const T *>(l1), *b = static_cast<const T *>(f2); \
    size_t c1 = static_cast<size_t>(e - a); \
    if (c2 > c1) return l1; \
    for (size_t i = c1 - c2 + 1; i-- > 0; ) { \
        if (std::memcmp(a + i, b, c2 * sizeof(T)) == 0) return a + i; \
    } \
    return l1; \
}
DEF_FIND_LAST_OF_POS(1, uint8_t)
DEF_FIND_LAST_OF_POS(2, uint16_t)

void __stdcall __std_replace_4(void *f, void *l, uint32_t ov, uint32_t nv) noexcept {
    for (auto *p = static_cast<uint32_t *>(f); p != static_cast<uint32_t *>(l); ++p) if (*p == ov) *p = nv;
}
void __stdcall __std_replace_8(void *f, void *l, uint64_t ov, uint64_t nv) noexcept {
    for (auto *p = static_cast<uint64_t *>(f); p != static_cast<uint64_t *>(l); ++p) if (*p == ov) *p = nv;
}

#define DEF_MINMAX_INT(S, ST, UT) \
const void * __stdcall __std_min_element_##S(const void *f, const void *l, bool s) noexcept { return s ? t_min_elem<ST>(f, l) : t_min_elem<UT>(f, l); } \
const void * __stdcall __std_max_element_##S(const void *f, const void *l, bool s) noexcept { return s ? t_max_elem<ST>(f, l) : t_max_elem<UT>(f, l); } \
_Min_max_element_t __stdcall __std_minmax_element_##S(const void *f, const void *l, bool s) noexcept { return s ? t_minmax_elem<ST>(f, l) : t_minmax_elem<UT>(f, l); } \
ST __stdcall __std_min_##S##i(const void *f, const void *l) noexcept { return *static_cast<const ST *>(t_min_elem<ST>(f, l)); } \
UT __stdcall __std_min_##S##u(const void *f, const void *l) noexcept { return *static_cast<const UT *>(t_min_elem<UT>(f, l)); } \
ST __stdcall __std_max_##S##i(const void *f, const void *l) noexcept { return *static_cast<const ST *>(t_max_elem<ST>(f, l)); } \
UT __stdcall __std_max_##S##u(const void *f, const void *l) noexcept { return *static_cast<const UT *>(t_max_elem<UT>(f, l)); } \
_Min_max_##S##i __stdcall __std_minmax_##S##i(const void *f, const void *l) noexcept { auto r = t_minmax_elem<ST>(f, l); return {*static_cast<const ST *>(r._Min), *static_cast<const ST *>(r._Max)}; } \
_Min_max_##S##u __stdcall __std_minmax_##S##u(const void *f, const void *l) noexcept { auto r = t_minmax_elem<UT>(f, l); return {*static_cast<const UT *>(r._Min), *static_cast<const UT *>(r._Max)}; }

DEF_MINMAX_INT(1, int8_t, uint8_t)
DEF_MINMAX_INT(2, int16_t, uint16_t)
DEF_MINMAX_INT(4, int32_t, uint32_t)
DEF_MINMAX_INT(8, int64_t, uint64_t)

#define DEF_MINMAX_FP(S, T) \
const void * __stdcall __std_min_element_##S(const void *f, const void *l, bool) noexcept { return t_min_elem<T>(f, l); } \
const void * __stdcall __std_max_element_##S(const void *f, const void *l, bool) noexcept { return t_max_elem<T>(f, l); } \
_Min_max_element_t __stdcall __std_minmax_element_##S(const void *f, const void *l, bool) noexcept { return t_minmax_elem<T>(f, l); } \
T __stdcall __std_min_##S(const void *f, const void *l) noexcept { return *static_cast<const T *>(t_min_elem<T>(f, l)); } \
T __stdcall __std_max_##S(const void *f, const void *l) noexcept { return *static_cast<const T *>(t_max_elem<T>(f, l)); } \
_Min_max_##S __stdcall __std_minmax_##S(const void *f, const void *l) noexcept { auto r = t_minmax_elem<T>(f, l); return {*static_cast<const T *>(r._Min), *static_cast<const T *>(r._Max)}; }

DEF_MINMAX_FP(f, float)
DEF_MINMAX_FP(d, double)

#define DEF_BITSET(S, CT) \
void __stdcall __std_bitset_to_string_##S(CT *dst, const void *src, size_t nbits, CT e0, CT e1) noexcept { \
    auto *b = static_cast<const uint8_t *>(src); \
    for (size_t i = 0; i < nbits; ++i) { \
        dst[nbits - 1 - i] = ((b[i >> 3] >> (i & 7)) & 1) ? e1 : e0; \
    } \
} \
bool __stdcall __std_bitset_from_string_##S(void *dst, const CT *src, size_t nbytes, size_t nbits, size_t nchars, CT e0, CT e1) noexcept { \
    std::memset(dst, 0, nbytes); \
    auto *b = static_cast<uint8_t *>(dst); \
    size_t cnt = nchars < nbits ? nchars : nbits; \
    for (size_t i = 0; i < cnt; ++i) { \
        CT c = src[cnt - 1 - i]; \
        if (c == e1) b[i >> 3] |= static_cast<uint8_t>(1u << (i & 7)); \
        else if (c != e0) return false; \
    } \
    return true; \
}
DEF_BITSET(1, char)
DEF_BITSET(2, wchar_t)

} /* extern "C" */
