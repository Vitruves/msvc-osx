/*
 * crt_cpp.cpp — Minimal C++ Runtime Primitives (operator new/delete & type_info vtable).
 * Compiled with real MSVC cl.exe so exact MSVC C++ ABI mangling & RTTI vtables are emitted!
 */
#include <new>
#include <cstdlib>
#include <malloc.h>
#include <vcruntime_typeinfo.h>

void * __CRTDECL operator new(std::size_t sz) {
    void *p = std::malloc(sz ? sz : 1);
    if (!p) std::abort();
    return p;
}

void * __CRTDECL operator new(std::size_t sz, const std::nothrow_t &) noexcept {
    return std::malloc(sz ? sz : 1);
}

void * __CRTDECL operator new[](std::size_t sz) {
    return ::operator new(sz);
}

void * __CRTDECL operator new[](std::size_t sz, const std::nothrow_t &nt) noexcept {
    return ::operator new(sz, nt);
}

void * __CRTDECL operator new(std::size_t sz, std::align_val_t al) {
    std::size_t a = static_cast<std::size_t>(al);
    if (a < sizeof(void *)) a = sizeof(void *);
    void *p = _aligned_malloc(sz ? sz : 1, a);
    if (!p) std::abort();
    return p;
}

void * __CRTDECL operator new(std::size_t sz, std::align_val_t al, const std::nothrow_t &) noexcept {
    std::size_t a = static_cast<std::size_t>(al);
    if (a < sizeof(void *)) a = sizeof(void *);
    return _aligned_malloc(sz ? sz : 1, a);
}

void * __CRTDECL operator new[](std::size_t sz, std::align_val_t al) {
    return ::operator new(sz, al);
}

void * __CRTDECL operator new[](std::size_t sz, std::align_val_t al, const std::nothrow_t &nt) noexcept {
    return ::operator new(sz, al, nt);
}

void __CRTDECL operator delete(void *p) noexcept {
    std::free(p);
}

void __CRTDECL operator delete(void *p, std::size_t) noexcept {
    std::free(p);
}

void __CRTDECL operator delete(void *p, const std::nothrow_t &) noexcept {
    std::free(p);
}

void __CRTDECL operator delete[](void *p) noexcept {
    std::free(p);
}

void __CRTDECL operator delete[](void *p, std::size_t) noexcept {
    std::free(p);
}

void __CRTDECL operator delete[](void *p, const std::nothrow_t &) noexcept {
    std::free(p);
}

void __CRTDECL operator delete(void *p, std::align_val_t) noexcept {
    _aligned_free(p);
}

void __CRTDECL operator delete(void *p, std::size_t, std::align_val_t) noexcept {
    _aligned_free(p);
}

void __CRTDECL operator delete(void *p, std::align_val_t, const std::nothrow_t &) noexcept {
    _aligned_free(p);
}

void __CRTDECL operator delete[](void *p, std::align_val_t) noexcept {
    _aligned_free(p);
}

void __CRTDECL operator delete[](void *p, std::size_t, std::align_val_t) noexcept {
    _aligned_free(p);
}

void __CRTDECL operator delete[](void *p, std::align_val_t, const std::nothrow_t &) noexcept {
    _aligned_free(p);
}

/* Emits ??_7type_info@@6B@ (type_info vtable) and __type_info_root_node (typeid().name() RTTI!) */
type_info::~type_info() noexcept {}
struct __type_info_node { void *_MemPtr; void *_Next; };
__type_info_node __type_info_root_node = { nullptr, nullptr };

/* C++ Array EH constructor / destructor helpers (aliased to ??_L / ??_M / ??_H / ??_I in crt0_*.S) */
extern "C" {
void __cdecl __crt_ehvec_dtor(void *ptr, std::size_t size, std::size_t count, void (__cdecl *dtor)(void *)) {
    char *p = static_cast<char *>(ptr) + size * count;
    while (count-- > 0) {
        p -= size;
        dtor(p);
    }
}

void __cdecl __crt_ehvec_ctor(void *ptr, std::size_t size, std::size_t count,
                              void (__cdecl *ctor)(void *), void (__cdecl *dtor)(void *)) {
    (void)dtor;
    char *p = static_cast<char *>(ptr);
    for (std::size_t i = 0; i < count; ++i, p += size) {
        ctor(p);
    }
}
}
