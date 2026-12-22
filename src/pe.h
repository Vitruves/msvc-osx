#ifndef MSVC_OSX_PE_H
#define MSVC_OSX_PE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "teb_peb.h"

#define MAX_LOADED_MODULES 128
#define MAX_MISSING_STUBS  2048

/* Windows PE Data Directory indices */
#define PE_DIR_EXPORT       0
#define PE_DIR_IMPORT       1
#define PE_DIR_RESOURCE     2
#define PE_DIR_EXCEPTION    3
#define PE_DIR_BASERELOC    5
#define PE_DIR_TLS          9
#define PE_DIR_DELAY_IMPORT 13

typedef struct _PE_RUNTIME_FUNCTION {
    uint32_t BeginAddress;
    uint32_t UnwindData;
} PE_RUNTIME_FUNCTION;

typedef struct _PE_MODULE {
    char     name[260];        /* lowercase basename, e.g. "cl.exe" */
    char     full_path[1024];  /* POSIX path */
    uint8_t *base;             /* mmap'd image base */
    size_t   image_size;       /* PE SizeOfImage */
    size_t   alloc_size;       /* total mmap size incl. trampoline slab */
    uint32_t entry_rva;
    bool     is_dll;
    bool     dllmain_called;
    bool     is_data_only;     /* LOAD_LIBRARY_AS_DATAFILE (e.g. clui.dll) */

    /* Data directories (RVAs + sizes) */
    uint32_t export_rva, export_size;
    uint32_t resource_rva, resource_size;
    uint32_t pdata_rva, pdata_size;
    uint32_t tls_rva, tls_size;

    /* TLS info */
    bool     has_tls;
    uint32_t tls_index;
    void    *tls_raw_start;
    size_t   tls_raw_size;
    size_t   tls_zero_size;
    uint64_t *tls_callbacks;

    /* Trampoline slab info for x18 -> tpidrro_el0 rewriting */
    uint8_t *tramp_base;
    size_t   tramp_used;
    size_t   tramp_cap;
    size_t   x18_patched_count;
} PE_MODULE;

/* Win32 shim symbol lookup */
typedef void *(*win32_resolver_fn)(const char *dll_name, const char *func_name, uint16_t ordinal);

/* State & API */
void       pe_init(const char *exe_dir, const char *ucrt_dir, int verbose);
PE_MODULE *pe_load_module(const char *path_or_name, bool as_datafile);
PE_MODULE *pe_register_external_module(const char *name, const char *full_path,
                                       uint8_t *base, size_t image_size,
                                       uint32_t rsrc_rva, uint32_t rsrc_size);
PE_MODULE *pe_find_module_by_name(const char *name);
PE_MODULE *pe_find_module_by_handle(void *hmod);
PE_MODULE *pe_find_module_by_pc(uint64_t pc);
bool       pe_is_code_addr(PE_MODULE *mod, uint64_t addr);
void      *pe_resolve_import(const char *dll_low, const char *func_name, uint16_t ordinal);
void      *pe_get_proc_address(PE_MODULE *mod, const char *name, uint16_t ordinal);
void       pe_init_module_tls_for_thread(WIN_TEB *teb);

/* Win32 shim lookup (implemented in win32_shim.c) */
void      *win32_resolve_import(const char *dll_lower, const char *func_name, uint16_t ordinal);
void      *win32_get_fake_module_handle(const char *dll_lower);
const char *win32_fake_module_name(void *hmod);

/* Resource helpers */
bool pe_find_resource(PE_MODULE *mod, uint64_t type_id, uint64_t name_id,
                      const void **out_data, uint32_t *out_size);

/* Assembly functions from arm64_asm.S */
extern int64_t win_asm_call_entry(void *entry_fn, void *teb);
extern int32_t win_asm_call_dllmain(void *dllmain, void *hinst, uint32_t reason,
                                    void *reserved, void *teb);
extern void    win_asm_capture_context(WIN_ARM64_CONTEXT *ctx);
extern void    win_asm_restore_context(const WIN_ARM64_CONTEXT *ctx) __attribute__((noreturn));
extern void    win_asm_missing_dispatch(void);

/* Missing import callback called from arm64_asm.S */
uint64_t win_on_missing_import(uint64_t stub_id, uint64_t caller_lr, uint64_t a0, uint64_t a1);

/* Global verbose flag & main module */
extern int        g_verbose;
extern PE_MODULE *g_main_module;
extern char       g_exe_dir[1024];
extern char       g_ucrt_dir[1024];

#endif /* MSVC_OSX_PE_H */
