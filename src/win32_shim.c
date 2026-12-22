/*
 * win32_shim.c — Native macOS ARM64 Win32 / NT API Shim Layer for Microsoft MSVC (cl.exe).
 *
 * Implements the Win32 OS boundary (kernel32, api-ms-win-core-*, ntdll, advapi32, ole32,
 * shlwapi, psapi, user32) directly on top of macOS Darwin/POSIX APIs.
 * Zero Wine, zero Rosetta, zero VM.
 */

#include "pe.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <fnmatch.h>
#include <limits.h>
#include <time.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <sys/sysctl.h>
#include <mach/mach_time.h>
#include <mach/mach.h>
#include <malloc/malloc.h>
#include <pthread.h>
#include <spawn.h>
#include <CommonCrypto/CommonDigest.h>

extern char **environ;

/* External SEH functions from seh_arm64.c */
extern void *win_RtlPcToFileHeader(void *PcValue, void **BaseOfImage);
extern const PE_RUNTIME_FUNCTION *win_RtlLookupFunctionEntry(uint64_t ControlPc, uint64_t *ImageBase, void *HistoryTable);
extern void *win_RtlVirtualUnwind(uint32_t HandlerType, uint64_t ImageBase, uint64_t ControlPc,
                                  const PE_RUNTIME_FUNCTION *FunctionEntry, WIN_ARM64_CONTEXT *ContextRecord,
                                  void **HandlerData, uint64_t *EstablisherFrame, void *ContextPointers);
extern void win_RtlUnwindEx(void *TargetFrame, void *TargetIp, void *ExceptionRecord,
                            void *ReturnValue, WIN_ARM64_CONTEXT *OriginalContext, void *HistoryTable);
extern void win_RtlUnwind(void *TargetFrame, void *TargetIp, void *ExceptionRecord, void *ReturnValue);
extern void win_RaiseException(uint32_t code, uint32_t flags, uint32_t nargs, const uint64_t *args);
extern void win_RtlCaptureContext(WIN_ARM64_CONTEXT *ctx);
extern uint16_t win_RtlCaptureStackBackTrace(uint32_t skip, uint32_t cap, void **bt, uint32_t *hash);

/* External pure Apple Silicon ARM64 assembly syscalls & Win32 fast-paths from arm64_syscalls.S */
extern uint32_t win_asm_GetCurrentProcessId(void);
extern void     win_asm_sys_exit(int code) __attribute__((noreturn));
extern ssize_t  win_asm_sys_read(int fd, void *buf, size_t n);
extern ssize_t  win_asm_sys_write(int fd, const void *buf, size_t n);
extern int      win_asm_sys_close(int fd);
extern off_t    win_asm_sys_lseek(int fd, off_t off, int whence);
extern int      win_asm_sys_mprotect(void *addr, size_t len, int prot);
extern int      win_asm_sys_munmap(void *addr, size_t len);
extern int      win_asm_sys_open(const char *path, int flags, int mode);
extern int      win_asm_sys_unlink(const char *path);
extern int      win_asm_sys_chdir(const char *path);
extern int      win_asm_sys_rename(const char *oldp, const char *newp);
extern int      win_asm_sys_mkdir(const char *path, int mode);
extern int      win_asm_sys_rmdir(const char *path);
extern int      win_asm_sys_ftruncate(int fd, off_t len);
extern size_t   win_asm_wlen(const uint16_t *s);
extern int32_t  win_asm_QueryPerformanceCounter(int64_t *out);
extern int32_t  win_asm_QueryPerformanceFrequency(int64_t *out);
extern uint32_t win_asm_GetLastError(void);
extern void     win_asm_SetLastError(uint32_t err);
extern void    *win_asm_TlsGetValue(uint32_t idx);
extern int32_t  win_asm_TlsSetValue(uint32_t idx, void *val);
extern void    *win_asm_FlsGetValue(uint32_t idx);
extern int32_t  win_asm_FlsSetValue(uint32_t idx, void *val);
extern void     win_asm_InitializeSListHead(void *h);
extern void    *win_asm_InterlockedPushEntrySList(void *h, void *e);
extern void    *win_asm_InterlockedFlushSList(void *h);
extern uint16_t win_asm_QueryDepthSList(void *h);
extern void    *win_asm_GetCurrentProcess(void);
extern void    *win_asm_GetCurrentThread(void);
extern int32_t  win_asm_IsDebuggerPresent(void);
extern int32_t  win_asm_IsThreadAFiber(void);
extern int32_t  win_asm_AreFileApisANSI(void);
extern uint32_t win_asm_GetUTF8CP(void);
extern void    *win_asm_EncodeDecodePointer(void *p);
extern void     win_asm_DebugBreak(void);
extern uint64_t win_asm_ret0(void);
extern uint64_t win_asm_ret1(void);
extern void     win_asm_nop(void);
extern void    *win_asm_dis_pvclient_get(void *self);
extern void    *win_asm_dis_pvclient_set(void *self, void *pv);
extern int      win_asm_sys_fsync(int fd);
extern int      win_asm_sys_dup(int fd);
extern int      win_asm_sys_link(const char *oldp, const char *newp);
extern int      win_asm_sys_symlink(const char *target, const char *linkpath);
extern uint64_t win_asm_GetTickCount64(void);
extern uint32_t win_asm_GetTickCount(void);
extern uint32_t win_asm_GetCurrentThreadId(void);
extern size_t   win_asm_utf8_to_utf16_ascii(const uint8_t *src, uint16_t *dst, size_t n);
extern size_t   win_asm_utf16_to_utf8_ascii(const uint16_t *src, uint8_t *dst, size_t n);

/* ============================================================================
 * Global TEB / PEB / Process State
 * ============================================================================ */
pthread_key_t g_teb_tsd_key;
WIN_PEB g_peb;
static RTL_USER_PROCESS_PARAMETERS g_proc_params;

static char     g_self_path[PATH_MAX];
static char     g_target_exe_posix[PATH_MAX];
static char    *g_cmdline_a = NULL;
static uint16_t *g_cmdline_w = NULL;

static pthread_mutex_t g_tls_alloc_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_tls_bitmap[MAX_TLS_SLOTS / 64];
static uint64_t g_fls_bitmap[MAX_FLS_SLOTS / 64];
static void   (*g_fls_callbacks[MAX_FLS_SLOTS])(void *);

WIN_TEB *win_teb_current(void) {
    return (WIN_TEB *)pthread_getspecific(g_teb_tsd_key);
}

void win_teb_alloc_module_tls(WIN_TEB *teb, uint32_t tls_index,
                              const void *raw_data, size_t raw_size, size_t zero_size) {
    if (!teb || tls_index >= MAX_TLS_MODULES) return;
    size_t total = raw_size + zero_size;
    if (total < 64) total = 64;
    void *blk = calloc(1, total);
    if (raw_data && raw_size > 0)
        memcpy(blk, raw_data, raw_size);
    teb->ModuleTlsPtrs[tls_index] = blk;
}

WIN_TEB *win_teb_init_thread(void) {
    WIN_TEB *existing = win_teb_current();
    if (existing) return existing;

    WIN_TEB *teb = NULL;
    if (posix_memalign((void **)&teb, 4096, sizeof(WIN_TEB)) != 0 || !teb) {
        perror("posix_memalign TEB");
        exit(1);
    }
    memset(teb, 0, sizeof(*teb));

    pthread_t self = pthread_self();
    void *stack_top = pthread_get_stackaddr_np(self);
    size_t stack_sz = pthread_get_stacksize_np(self);
    teb->StackBase  = stack_top;
    teb->StackLimit = (uint8_t *)stack_top - stack_sz;
    teb->Self       = teb;
    teb->UniqueProcess = (uint64_t)getpid();
    uint64_t tid = 0;
    pthread_threadid_np(NULL, &tid);
    teb->UniqueThread = tid;
    teb->ThreadLocalStoragePointer = teb->ModuleTlsPtrs;
    teb->ProcessEnvironmentBlock   = &g_peb;
    teb->TlsExpansionSlots = calloc(MAX_TLS_SLOTS - 64, sizeof(void *));

    pthread_setspecific(g_teb_tsd_key, teb);
    pe_init_module_tls_for_thread(teb);
    return teb;
}

static inline void set_last_error(uint32_t err) {
    WIN_TEB *t = win_teb_current();
    if (t) t->LastErrorValue = err;
}


static uint32_t errno_to_winerr(int e) {
    switch (e) {
        case 0:      return 0;
        case ENOENT: return 2;   /* ERROR_FILE_NOT_FOUND */
        case ENOTDIR:return 3;   /* ERROR_PATH_NOT_FOUND */
        case EACCES:
        case EPERM:  return 5;   /* ERROR_ACCESS_DENIED */
        case EBADF:  return 6;   /* ERROR_INVALID_HANDLE */
        case ENOMEM: return 8;   /* ERROR_NOT_ENOUGH_MEMORY */
        case EEXIST: return 183; /* ERROR_ALREADY_EXISTS */
        case EINVAL: return 87;  /* ERROR_INVALID_PARAMETER */
        case ENOSPC: return 112; /* ERROR_DISK_FULL */
        case EMFILE: return 4;   /* ERROR_TOO_MANY_OPEN_FILES */
        case EPIPE:  return 109; /* ERROR_BROKEN_PIPE */
        case EAGAIN: return 232; /* ERROR_NO_DATA */
        case EISDIR: return 5;
        case ENOTEMPTY: return 145; /* ERROR_DIR_NOT_EMPTY */
        default:     return 31;  /* ERROR_GEN_FAILURE */
    }
}

/* ============================================================================
 * UTF-16LE <-> UTF-8 Conversion & Path Translation
 * ============================================================================ */
static inline size_t wlen(const uint16_t *s) {
    return win_asm_wlen(s);
}

static int utf16_to_utf8(const uint16_t *src, int src_len, char *dst, int dst_cap) {
    if (!src) return 0;
    int len = (src_len < 0) ? (int)wlen(src) + 1 : src_len;
    int out = 0;
    int i = 0;
    /* Apple Silicon NEON SIMD 16-char ASCII fast-path! */
    if (dst && dst_cap >= len && len >= 16) {
        size_t fast = win_asm_utf16_to_utf8_ascii(src, (uint8_t *)dst, (size_t)len);
        i = (int)fast;
        out = (int)fast;
    }
    for (; i < len; i++) {
        uint32_t cp = src[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < len) {
            uint32_t lo = src[i + 1];
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                i++;
            }
        }
        char buf[4];
        int n = 0;
        if (cp < 0x80) {
            buf[0] = (char)cp; n = 1;
        } else if (cp < 0x800) {
            buf[0] = (char)(0xC0 | (cp >> 6));
            buf[1] = (char)(0x80 | (cp & 0x3F)); n = 2;
        } else if (cp < 0x10000) {
            buf[0] = (char)(0xE0 | (cp >> 12));
            buf[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
            buf[2] = (char)(0x80 | (cp & 0x3F)); n = 3;
        } else {
            buf[0] = (char)(0xF0 | (cp >> 18));
            buf[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
            buf[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
            buf[3] = (char)(0x80 | (cp & 0x3F)); n = 4;
        }
        if (dst && dst_cap > 0) {
            if (out + n > dst_cap) {
                set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */);
                return 0;
            }
            memcpy(dst + out, buf, (size_t)n);
        }
        out += n;
    }
    return out;
}

static int utf8_to_utf16(const char *src, int src_len, uint16_t *dst, int dst_cap) {
    if (!src) return 0;
    int len = (src_len < 0) ? (int)strlen(src) + 1 : src_len;
    int out = 0;
    int i = 0;
    /* Apple Silicon NEON SIMD 16-byte ASCII fast-path! */
    if (dst && dst_cap >= len && len >= 16) {
        size_t fast = win_asm_utf8_to_utf16_ascii((const uint8_t *)src, dst, (size_t)len);
        i = (int)fast;
        out = (int)fast;
    }
    while (i < len) {
        uint8_t c = (uint8_t)src[i];
        uint32_t cp = 0;
        if (c < 0x80) {
            cp = c; i += 1;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < len) {
            cp = ((uint32_t)(c & 0x1F) << 6) | (uint8_t)(src[i+1] & 0x3F); i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < len) {
            cp = ((uint32_t)(c & 0x0F) << 12) | ((uint32_t)(src[i+1] & 0x3F) << 6) | (uint8_t)(src[i+2] & 0x3F); i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < len) {
            cp = ((uint32_t)(c & 0x07) << 18) | ((uint32_t)(src[i+1] & 0x3F) << 12) |
                 ((uint32_t)(src[i+2] & 0x3F) << 6) | (uint8_t)(src[i+3] & 0x3F); i += 4;
        } else {
            cp = c; i += 1;
        }
        if (cp <= 0xFFFF) {
            if (dst && dst_cap > 0) {
                if (out + 1 > dst_cap) { set_last_error(122); return 0; }
                dst[out] = (uint16_t)cp;
            }
            out += 1;
        } else {
            cp -= 0x10000;
            if (dst && dst_cap > 0) {
                if (out + 2 > dst_cap) { set_last_error(122); return 0; }
                dst[out]     = (uint16_t)(0xD800 | (cp >> 10));
                dst[out + 1] = (uint16_t)(0xDC00 | (cp & 0x3FF));
            }
            out += 2;
        }
    }
    return out;
}

static void ensure_dir_p(const char *path) {
    if (!path || !path[0]) return;
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *q = tmp + 1; *q; q++) {
        if (*q == '/') { *q = '\0'; mkdir(tmp, 0755); *q = '/'; }
    }
    mkdir(tmp, 0755);
}

static void win_drive_c_root(char *out, size_t sz) {
    const char *env = getenv("MSVC_WIN_PREFIX");
    if (env && env[0] == '/') {
        snprintf(out, sz, "%s", env);
    } else {
        const char *hm = getenv("HOME");
        if (hm && hm[0] == '/') snprintf(out, sz, "%s/Applications/Windows", hm);
        else snprintf(out, sz, "/tmp/msvc-windows");
    }
}

static void win_posix_to_zwin(const char *posix, char *out, size_t sz) {
    if (!posix || !posix[0]) { out[0] = '\0'; return; }
    size_t j = 0;
    if (posix[0] == '/' && j + 2 < sz) { out[j++] = 'Z'; out[j++] = ':'; }
    for (const char *p = posix; *p && j + 1 < sz; p++) out[j++] = (*p == '/') ? '\\' : *p;
    out[j] = '\0';
}

static bool is_real_macos_root_dir(const char *p) {
    if (!p || p[0] != '/') return true;
    static const char *const k_roots[] = {
        "/Users", "/tmp", "/private", "/var", "/Applications", "/Volumes",
        "/System", "/Library", "/usr", "/bin", "/sbin", "/dev", "/etc", "/opt", "/cores", NULL
    };
    if (p[1] == '\0') return true;
    for (int i = 0; k_roots[i]; i++) {
        size_t l = strlen(k_roots[i]);
        if (strncmp(p, k_roots[i], l) == 0 && (p[l] == '\0' || p[l] == '/')) return true;
    }
    return false;
}

static void winpath_a_to_posix(const char *win, char *out, size_t out_sz) {
    if (!win || !win[0]) { out[0] = '\0'; return; }
    const char *p = win;
    /* Strip NT/extended prefixes: \\?\, \??\, \\.\ */
    if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '?') &&
        (p[2] == '?' || p[2] == '.') && (p[3] == '\\' || p[3] == '/')) {
        p += 4;
    }
    size_t j = 0;
    bool from_non_z = false;
    bool from_z = false;
    if (isalpha((unsigned char)p[0]) && p[1] == ':') {
        char drv = (char)toupper((unsigned char)p[0]);
        p += 2;
        if (drv != 'Z') {
            from_non_z = true;
        } else {
            from_z = true;
            if (p[0] != '\\' && p[0] != '/') {
                if (j + 1 < out_sz) out[j++] = '/';
            }
        }
    }
    char rel[PATH_MAX];
    size_t rj = 0;
    if (from_z && j > 0) rel[rj++] = '/';
    for (; *p && rj + 1 < sizeof(rel); p++) {
        char c = (*p == '\\') ? '/' : *p;
        if (c == '/' && rj > 0 && rel[rj - 1] == '/') continue;
        rel[rj++] = c;
    }
    while (rj > 1 && rel[rj - 1] == '/') rj--;
    rel[rj] = '\0';

    /* Redirect C:\ (and any non-macOS Z:\<nonexistent_root> like Z:\Jeux or Z:\Windows) into ~/Applications/Windows! */
    if (from_non_z || (from_z && rel[0] == '/' && !is_real_macos_root_dir(rel))) {
        char croot[PATH_MAX];
        win_drive_c_root(croot, sizeof(croot));
        static bool s_croot_ready = false;
        if (!s_croot_ready) { s_croot_ready = true; ensure_dir_p(croot); }
        if (rel[0] == '\0' || strcmp(rel, "/") == 0) {
            snprintf(out, out_sz, "%s", croot);
        } else if (rel[0] == '/') {
            snprintf(out, out_sz, "%s%s", croot, rel);
        } else {
            snprintf(out, out_sz, "%s/%s", croot, rel);
        }
        return;
    }
    snprintf(out, out_sz, "%s", rel);
}

static void winpath_w_to_posix(const uint16_t *win, char *out, size_t out_sz) {
    char tmp[PATH_MAX * 2];
    if (!win) { out[0] = '\0'; return; }
    int n = utf16_to_utf8(win, -1, tmp, (int)sizeof(tmp));
    if (n <= 0) { out[0] = '\0'; return; }
    winpath_a_to_posix(tmp, out, out_sz);
}

static void posix_to_winpath_a(const char *posix, char *out, size_t out_sz) {
    if (!posix || !posix[0]) { out[0] = '\0'; return; }
    size_t j = 0;
    if (posix[0] == '/') {
        if (j + 2 < out_sz) { out[j++] = 'Z'; out[j++] = ':'; }
    }
    for (const char *p = posix; *p && j + 1 < out_sz; p++) {
        out[j++] = (*p == '/') ? '\\' : *p;
    }
    out[j] = '\0';
}

/* ============================================================================
 * Handle Table (Files, Pipes, Mappings, Finds, Sync Objects, Threads, Procs)
 * ============================================================================ */
typedef enum {
    HT_FREE = 0,
    HT_FILE,
    HT_FILEMAP,
    HT_FIND,
    HT_EVENT,
    HT_MUTEX,
    HT_SEMAPHORE,
    HT_THREAD,
    HT_PROCESS
} HANDLE_TYPE;

typedef struct {
    HANDLE_TYPE type;
    int         fd;
    bool        close_fd;
    bool        delete_on_close;
    char        path[PATH_MAX];
    /* File mapping */
    uint64_t    map_size;
    uint32_t    map_protect;
    /* Find handle */
    DIR        *dir;
    char        find_dir[PATH_MAX];
    char        find_pat[260];
    /* Event / Semaphore / Mutex */
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool        manual_reset;
    bool        signaled;
    int32_t     sem_count;
    int32_t     sem_max;
    /* Thread */
    pthread_t   tid;
    uint32_t    exit_code;
    bool        finished;
    /* Process */
    pid_t       pid;
} WIN_HANDLE_OBJ;

#define MAX_HANDLES 4096
#define HANDLE_BASE 0x100u

static WIN_HANDLE_OBJ  g_handles[MAX_HANDLES];
static pthread_mutex_t g_handle_lock = PTHREAD_MUTEX_INITIALIZER;

static void *g_std_in_handle  = NULL;
static void *g_std_out_handle = NULL;
static void *g_std_err_handle = NULL;

static void *handle_alloc(HANDLE_TYPE type, WIN_HANDLE_OBJ **out_obj) {
    pthread_mutex_lock(&g_handle_lock);
    for (int i = 1; i < MAX_HANDLES; i++) {
        if (g_handles[i].type == HT_FREE) {
            memset(&g_handles[i], 0, sizeof(WIN_HANDLE_OBJ));
            g_handles[i].type = type;
            g_handles[i].fd = -1;
            if (out_obj) *out_obj = &g_handles[i];
            pthread_mutex_unlock(&g_handle_lock);
            return (void *)(uintptr_t)(HANDLE_BASE + (uintptr_t)i * 4);
        }
    }
    pthread_mutex_unlock(&g_handle_lock);
    return (void *)(intptr_t)-1;
}

static WIN_HANDLE_OBJ *handle_get(void *h) {
    uintptr_t v = (uintptr_t)h;
    if (v == (uintptr_t)(intptr_t)-1 || v < HANDLE_BASE) return NULL;
    uintptr_t idx = (v - HANDLE_BASE) / 4;
    if (idx == 0 || idx >= MAX_HANDLES) return NULL;
    if (g_handles[idx].type == HT_FREE) return NULL;
    return &g_handles[idx];
}

/* ============================================================================
 * Virtual Memory Region Tracker (MEM_RESERVE + MEM_COMMIT support!)
 * ============================================================================ */
typedef struct {
    uint8_t *base;
    size_t   size;
    uint32_t state;   /* 0x1000=COMMIT, 0x2000=RESERVE */
    uint32_t protect;
} VMEM_REGION;

#define MAX_VMEM_REGIONS 2048
static VMEM_REGION     g_vmem[MAX_VMEM_REGIONS];
static int             g_vmem_count = 0;
static pthread_mutex_t g_vmem_lock = PTHREAD_MUTEX_INITIALIZER;

static int win_prot_to_posix(uint32_t flProtect) {
    switch (flProtect & 0xFFu) {
        case 0x01: return PROT_NONE;                            /* PAGE_NOACCESS */
        case 0x02: return PROT_READ;                            /* PAGE_READONLY */
        case 0x04:
        case 0x08: return PROT_READ | PROT_WRITE;               /* PAGE_READWRITE / WRITECOPY */
        case 0x10:
        case 0x20: return PROT_READ | PROT_EXEC;                /* PAGE_EXECUTE / EXECUTE_READ */
        case 0x40:
        case 0x80: return PROT_READ | PROT_WRITE | PROT_EXEC;   /* PAGE_EXECUTE_READWRITE */
        default:   return PROT_READ | PROT_WRITE;
    }
}

/* ============================================================================
 * FILETIME / Time Helpers
 * ============================================================================ */
#define EPOCH_DIFF_100NS 116444736000000000ULL

static void timespec_to_filetime(struct timespec ts, uint32_t *lo, uint32_t *hi) {
    uint64_t t = ((uint64_t)ts.tv_sec * 10000000ULL) + ((uint64_t)ts.tv_nsec / 100ULL) + EPOCH_DIFF_100NS;
    if (lo) *lo = (uint32_t)(t & 0xFFFFFFFFULL);
    if (hi) *hi = (uint32_t)(t >> 32);
}

static uint64_t now_filetime(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ((uint64_t)ts.tv_sec * 10000000ULL) + ((uint64_t)ts.tv_nsec / 100ULL) + EPOCH_DIFF_100NS;
}

typedef struct {
    uint16_t wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
} WIN_SYSTEMTIME;

static void tm_to_systemtime(const struct tm *tmv, uint16_t ms, WIN_SYSTEMTIME *st) {
    st->wYear         = (uint16_t)(tmv->tm_year + 1900);
    st->wMonth        = (uint16_t)(tmv->tm_mon + 1);
    st->wDayOfWeek    = (uint16_t)tmv->tm_wday;
    st->wDay          = (uint16_t)tmv->tm_mday;
    st->wHour         = (uint16_t)tmv->tm_hour;
    st->wMinute       = (uint16_t)tmv->tm_min;
    st->wSecond       = (uint16_t)tmv->tm_sec;
    st->wMilliseconds = ms;
}

/* ============================================================================
 * Win32 API Implementations — Error / Process / Environment / CommandLine
 * ============================================================================ */

static void win_ExitProcess(uint32_t code) {
    fflush(stdout);
    fflush(stderr);
    win_asm_sys_exit((int)code);
}

static int32_t win_TerminateProcess(void *hProc, uint32_t code) {
    if (hProc == (void *)(intptr_t)-1) {
        _exit((int)code);
    }
    WIN_HANDLE_OBJ *o = handle_get(hProc);
    if (o && o->type == HT_PROCESS && o->pid > 0) {
        kill(o->pid, SIGKILL);
        return 1;
    }
    return 0;
}


static uint32_t win_SetErrorMode(uint32_t m) { (void)m; return 0; }
static void     win_OutputDebugStringW(const uint16_t *s) { (void)s; }
static void    *win_SetUnhandledExceptionFilter(void *f) { (void)f; return NULL; }
static int32_t  win_Beep(uint32_t f, uint32_t d) { (void)f; (void)d; return 1; }


static char     *win_GetCommandLineA(void) { return g_cmdline_a; }
static uint16_t *win_GetCommandLineW(void) { return g_cmdline_w; }

typedef struct {
    uint32_t cb;
    uint32_t _pad0;
    void    *lpReserved;
    void    *lpDesktop;
    void    *lpTitle;
    uint32_t dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    uint16_t wShowWindow, cbReserved2;
    uint32_t _pad1;
    uint8_t *lpReserved2;
    void    *hStdInput;
    void    *hStdOutput;
    void    *hStdError;
} WIN_STARTUPINFOW;

static void win_GetStartupInfoW(WIN_STARTUPINFOW *si) {
    if (!si) return;
    memset(si, 0, sizeof(*si));
    si->cb = sizeof(*si);
    si->hStdInput  = g_std_in_handle;
    si->hStdOutput = g_std_out_handle;
    si->hStdError  = g_std_err_handle;
}

static uint16_t *win_GetEnvironmentStringsW(void) {
    size_t total = 2;
    for (char **e = environ; e && *e; e++) {
        total += strlen(*e) + 1;
    }
    uint16_t *buf = calloc(total + 4, sizeof(uint16_t));
    size_t pos = 0;
    for (char **e = environ; e && *e; e++) {
        int n = utf8_to_utf16(*e, -1, buf + pos, (int)(total - pos));
        if (n > 0) pos += (size_t)n;
    }
    buf[pos] = 0;
    return buf;
}

static int32_t win_FreeEnvironmentStringsW(uint16_t *p) {
    free(p);
    return 1;
}

/* Case-insensitive env lookup on macOS (Windows env vars like INCLUDE/Include/TMP/Temp are case-insensitive!) */
static const char *getenv_ci(const char *name) {
    const char *v = getenv(name);
    if (v) return v;
    size_t nlen = strlen(name);
    for (char **e = environ; e && *e; e++) {
        if (strncasecmp(*e, name, nlen) == 0 && (*e)[nlen] == '=')
            return *e + nlen + 1;
    }
    return NULL;
}

static bool win_synth_env(const char *name, char *out, size_t sz) {
    char croot[PATH_MAX], px[PATH_MAX];
    const char *hm = getenv("HOME");
    if (!hm || hm[0] != '/') hm = "/tmp";
    win_drive_c_root(croot, sizeof(croot));
    if (strcasecmp(name, "TEMP") == 0 || strcasecmp(name, "TMP") == 0) {
        snprintf(out, sz, "Z:\\tmp"); return true;
    }
    if (strcasecmp(name, "USERPROFILE") == 0) {
        win_posix_to_zwin(hm, out, sz); return true;
    }
    if (strcasecmp(name, "ProgramFiles") == 0 || strcasecmp(name, "ProgramFiles(x86)") == 0 ||
        strcasecmp(name, "ProgramW6432") == 0) {
        ensure_dir_p(croot);
        win_posix_to_zwin(croot, out, sz); return true;
    }
    if (strcasecmp(name, "CommonProgramFiles") == 0 || strcasecmp(name, "CommonProgramFiles(x86)") == 0 ||
        strcasecmp(name, "CommonProgramW6432") == 0) {
        snprintf(px, sizeof(px), "%s/Common Files", croot);
        ensure_dir_p(px);
        win_posix_to_zwin(px, out, sz); return true;
    }
    if (strcasecmp(name, "APPDATA") == 0 || strcasecmp(name, "LOCALAPPDATA") == 0 ||
        strcasecmp(name, "ProgramData") == 0 || strcasecmp(name, "ALLUSERSPROFILE") == 0) {
        snprintf(px, sizeof(px), "%s/Library/Application Support/Windows", hm);
        ensure_dir_p(px);
        win_posix_to_zwin(px, out, sz); return true;
    }
    if (strcasecmp(name, "SystemRoot") == 0 || strcasecmp(name, "windir") == 0) {
        snprintf(px, sizeof(px), "%s/Windows", croot);
        ensure_dir_p(px);
        snprintf(out, sz, "C:\\Windows"); return true;
    }
    if (strcasecmp(name, "SystemDrive") == 0) {
        snprintf(out, sz, "C:"); return true;
    }
    if (strcasecmp(name, "HOMEDRIVE") == 0) {
        snprintf(out, sz, "Z:"); return true;
    }
    if (strcasecmp(name, "HOMEPATH") == 0) {
        snprintf(out, sz, "%s", hm);
        for (char *q = out; *q; q++) if (*q == '/') *q = '\\';
        return true;
    }
    return false;
}


static uint32_t win_GetEnvironmentVariableW(const uint16_t *name, uint16_t *buf, uint32_t sz) {
    char aname[512], synth[PATH_MAX];
    utf16_to_utf8(name, -1, aname, (int)sizeof(aname));
    const char *val = getenv_ci(aname);
    if (!val && win_synth_env(aname, synth, sizeof(synth))) val = synth;
    if (!val) { set_last_error(203); return 0; }
    int needed = utf8_to_utf16(val, -1, NULL, 0);
    if (sz == 0 || (uint32_t)needed > sz) return (uint32_t)needed;
    utf8_to_utf16(val, -1, buf, (int)sz);
    return (uint32_t)(needed - 1);
}

static int32_t win_SetEnvironmentVariableW(const uint16_t *name, const uint16_t *val) {
    char aname[512];
    utf16_to_utf8(name, -1, aname, (int)sizeof(aname));
    if (!val) {
        unsetenv(aname);
        return 1;
    }
    char aval[32768];
    utf16_to_utf8(val, -1, aval, (int)sizeof(aval));
    setenv(aname, aval, 1);
    return 1;
}

static uint32_t win_ExpandEnvironmentStringsW(const uint16_t *src, uint16_t *dst, uint32_t sz) {
    char in[4096], out[8192];
    utf16_to_utf8(src, -1, in, (int)sizeof(in));
    size_t o = 0;
    for (size_t i = 0; in[i] && o + 1 < sizeof(out); ) {
        if (in[i] == '%') {
            const char *end = strchr(in + i + 1, '%');
            if (end && end > in + i + 1) {
                char var[256];
                size_t vl = (size_t)(end - (in + i + 1));
                if (vl < sizeof(var)) {
                    memcpy(var, in + i + 1, vl);
                    var[vl] = '\0';
                    char synth[PATH_MAX];
                    const char *v = getenv_ci(var);
                    if (!v && win_synth_env(var, synth, sizeof(synth))) v = synth;
                    if (v) {
                        size_t n = strlen(v);
                        if (o + n < sizeof(out)) { memcpy(out + o, v, n); o += n; }
                        i = (size_t)(end - in) + 1;
                        continue;
                    }
                }
            }
        }
        out[o++] = in[i++];
    }
    out[o] = '\0';
    int needed = utf8_to_utf16(out, -1, NULL, 0);
    if (dst && sz >= (uint32_t)needed) utf8_to_utf16(out, -1, dst, (int)sz);
    return (uint32_t)needed;
}

static void *win_GetStdHandle(uint32_t nStdHandle) {
    if (nStdHandle == (uint32_t)-10) return g_std_in_handle;
    if (nStdHandle == (uint32_t)-11) return g_std_out_handle;
    if (nStdHandle == (uint32_t)-12) return g_std_err_handle;
    return (void *)(intptr_t)-1;
}

static int32_t win_SetStdHandle(uint32_t nStdHandle, void *h) {
    if (nStdHandle == (uint32_t)-10) g_std_in_handle = h;
    else if (nStdHandle == (uint32_t)-11) g_std_out_handle = h;
    else if (nStdHandle == (uint32_t)-12) g_std_err_handle = h;
    else return 0;
    return 1;
}

/* ============================================================================
 * Heap & Virtual Memory
 * ============================================================================ */
static void *g_process_heap = (void *)0x10000010ULL;

static void *win_GetProcessHeap(void) { return g_process_heap; }
static void *win_HeapCreate(uint32_t opt, size_t init, size_t max) { (void)opt; (void)init; (void)max; return g_process_heap; }
static int32_t win_HeapDestroy(void *h) { (void)h; return 1; }

static void *win_HeapAlloc(void *h, uint32_t flags, size_t bytes) {
    (void)h; (void)flags;
    if (bytes == 0) bytes = 1;
    void *p = calloc(1, bytes);
    if (!p) set_last_error(8);
    return p;
}

static void *win_HeapReAlloc(void *h, uint32_t flags, void *mem, size_t bytes) {
    (void)h;
    if (!mem) return win_HeapAlloc(h, flags, bytes);
    if (flags & 0x10u /* HEAP_REALLOC_IN_PLACE_ONLY */) {
        if (bytes <= malloc_size(mem)) return mem;
        set_last_error(8);
        return NULL;
    }
    size_t old_sz = malloc_size(mem);
    if (bytes == 0) bytes = 1;
    void *p = realloc(mem, bytes);
    if (p && (flags & 0x08) && bytes > old_sz)
        memset((uint8_t *)p + old_sz, 0, bytes - old_sz);
    return p;
}

static int32_t win_HeapFree(void *h, uint32_t flags, void *mem) {
    (void)h; (void)flags;
    free(mem);
    return 1;
}

static size_t win_HeapSize(void *h, uint32_t flags, const void *mem) {
    (void)h; (void)flags;
    return mem ? malloc_size(mem) : (size_t)-1;
}

static int32_t win_HeapValidate(void *h, uint32_t f, const void *m) { (void)h; (void)f; (void)m; return 1; }
static size_t  win_HeapCompact(void *h, uint32_t f) { (void)h; (void)f; return 0; }
static int32_t win_HeapQueryInformation(void *h, int cls, void *info, size_t len, size_t *ret) {
    (void)h; (void)cls; (void)info; (void)len;
    if (ret) *ret = 0;
    return 0;
}
static int32_t win_HeapWalk(void *h, void *e) { (void)h; (void)e; set_last_error(259); return 0; }

static void *win_LocalAlloc(uint32_t flags, size_t bytes) {
    return win_HeapAlloc(g_process_heap, (flags & 0x40) ? 0x08 : 0, bytes);
}
static void *win_LocalFree(void *mem) {
    free(mem);
    return NULL;
}

static void *win_VirtualAlloc(void *lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect) {
    if (dwSize == 0) { set_last_error(87); return NULL; }
    size_t pg = 16384;

    /* MEM_COMMIT on an already reserved range! */
    if (lpAddress && (flAllocationType & 0x1000u) && !(flAllocationType & 0x2000u)) {
        uintptr_t start = ((uintptr_t)lpAddress) & ~(pg - 1);
        uintptr_t end   = (((uintptr_t)lpAddress + dwSize) + pg - 1) & ~(pg - 1);
        int prot = win_prot_to_posix(flProtect);
        if (mprotect((void *)start, end - start, prot) == 0) {
            return lpAddress;
        }
    }

    size_t alloc_sz = (dwSize + pg - 1) & ~(pg - 1);
    int prot = (flAllocationType & 0x1000u) ? win_prot_to_posix(flProtect) : PROT_NONE;
    void *p = MAP_FAILED;
    if (lpAddress) {
        p = mmap(lpAddress, alloc_sz, prot, MAP_PRIVATE | MAP_ANON, -1, 0);
    }
    if (p == MAP_FAILED || (!lpAddress && ((uintptr_t)p & 0xFFFFu) != 0)) {
        if (p != MAP_FAILED) munmap(p, alloc_sz);
        /* Guarantee Windows 64KB allocation granularity (dwAllocationGranularity = 65536)! */
        size_t over_sz = alloc_sz + 65536;
        uint8_t *raw = mmap(NULL, over_sz, prot, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (raw == MAP_FAILED) {
            set_last_error(errno_to_winerr(errno));
            return NULL;
        }
        uintptr_t raw_a = (uintptr_t)raw;
        uintptr_t aligned_a = (raw_a + 65535ULL) & ~65535ULL;
        size_t lead = (size_t)(aligned_a - raw_a);
        size_t trail = over_sz - lead - alloc_sz;
        if (lead > 0) munmap(raw, lead);
        if (trail > 0) munmap((void *)(aligned_a + alloc_sz), trail);
        p = (void *)aligned_a;
    }

    pthread_mutex_lock(&g_vmem_lock);
    if (g_vmem_count < MAX_VMEM_REGIONS) {
        g_vmem[g_vmem_count].base    = (uint8_t *)p;
        g_vmem[g_vmem_count].size    = alloc_sz;
        g_vmem[g_vmem_count].state   = (flAllocationType & 0x1000u) ? 0x1000u : 0x2000u;
        g_vmem[g_vmem_count].protect = flProtect;
        g_vmem_count++;
    }
    pthread_mutex_unlock(&g_vmem_lock);
    return p;
}

static int32_t win_VirtualFree(void *lpAddress, size_t dwSize, uint32_t dwFreeType) {
    if (!lpAddress) return 0;
    size_t pg = 16384;
    if (dwFreeType & 0x8000u /* MEM_RELEASE */) {
        pthread_mutex_lock(&g_vmem_lock);
        for (int i = 0; i < g_vmem_count; i++) {
            if (g_vmem[i].base == (uint8_t *)lpAddress) {
                munmap(g_vmem[i].base, g_vmem[i].size);
                g_vmem[i] = g_vmem[--g_vmem_count];
                pthread_mutex_unlock(&g_vmem_lock);
                return 1;
            }
        }
        pthread_mutex_unlock(&g_vmem_lock);
        if (dwSize > 0) munmap(lpAddress, (dwSize + pg - 1) & ~(pg - 1));
        return 1;
    }
    if ((dwFreeType & 0x4000u /* MEM_DECOMMIT */) && dwSize > 0) {
        /* Windows guarantees MEM_DECOMMIT followed by MEM_COMMIT returns zeroed memory.
         * Zero only the exact requested byte range so neighboring 4KB slices in a 16KB page stay intact! */
        memset(lpAddress, 0, dwSize);
    }
    return 1;
}

typedef struct { uintptr_t start, end; uint32_t prot; } VPROT_ENT;
static VPROT_ENT g_vprot[64];
static int       g_vprot_n = 0;

static int32_t win_VirtualProtect(void *lpAddress, size_t dwSize, uint32_t flNewProtect, uint32_t *lpflOldProtect) {
    size_t pg = 16384;
    uintptr_t start = ((uintptr_t)lpAddress) & ~(pg - 1);
    uintptr_t end   = (((uintptr_t)lpAddress + dwSize) + pg - 1) & ~(pg - 1);
    uint32_t oldp = 0x04;
    pthread_mutex_lock(&g_vmem_lock);
    for (int i = g_vprot_n - 1; i >= 0; i--) {
        if (start >= g_vprot[i].start && start < g_vprot[i].end) { oldp = g_vprot[i].prot; break; }
    }
    if (lpflOldProtect) *lpflOldProtect = oldp;
    if (mprotect((void *)start, end - start, win_prot_to_posix(flNewProtect)) != 0) {
        pthread_mutex_unlock(&g_vmem_lock);
        set_last_error(errno_to_winerr(errno));
        return 0;
    }
    if (g_vprot_n < 64) {
        g_vprot[g_vprot_n].start = start;
        g_vprot[g_vprot_n].end = end;
        g_vprot[g_vprot_n].prot = flNewProtect;
        g_vprot_n++;
    } else {
        g_vprot[63].start = start; g_vprot[63].end = end; g_vprot[63].prot = flNewProtect;
    }
    pthread_mutex_unlock(&g_vmem_lock);
    return 1;
}

typedef struct {
    void    *BaseAddress;
    void    *AllocationBase;
    uint32_t AllocationProtect;
    uint16_t PartitionId;
    uint16_t _pad;
    size_t   RegionSize;
    uint32_t State;
    uint32_t Protect;
    uint32_t Type;
    uint32_t _pad2;
} WIN_MEMORY_BASIC_INFORMATION;

static size_t win_VirtualQuery(const void *lpAddress, WIN_MEMORY_BASIC_INFORMATION *mbi, size_t dwLength) {
    if (!mbi || dwLength < sizeof(*mbi)) return 0;
    memset(mbi, 0, sizeof(*mbi));
    uintptr_t addr = (uintptr_t)lpAddress;
    mbi->BaseAddress = (void *)(addr & ~0x3FFFULL);
    mbi->AllocationBase = mbi->BaseAddress;
    mbi->AllocationProtect = 0x04;
    mbi->RegionSize = 0x10000;
    mbi->State = 0x1000; /* MEM_COMMIT */
    mbi->Protect = 0x04;
    mbi->Type = 0x20000; /* MEM_PRIVATE */

    pthread_mutex_lock(&g_vmem_lock);
    for (int i = 0; i < g_vmem_count; i++) {
        uintptr_t b = (uintptr_t)g_vmem[i].base;
        if (addr >= b && addr < b + g_vmem[i].size) {
            mbi->AllocationBase = g_vmem[i].base;
            mbi->RegionSize = (b + g_vmem[i].size) - (addr & ~0x3FFFULL);
            mbi->State = g_vmem[i].state;
            mbi->Protect = g_vmem[i].protect;
            break;
        }
    }
    for (int i = g_vprot_n - 1; i >= 0; i--) {
        if (addr >= g_vprot[i].start && addr < g_vprot[i].end) {
            mbi->Protect = g_vprot[i].prot;
            break;
        }
    }
    pthread_mutex_unlock(&g_vmem_lock);

    PE_MODULE *mod = pe_find_module_by_pc(addr);
    if (mod) {
        mbi->AllocationBase = mod->base;
        mbi->RegionSize = ((uintptr_t)mod->base + mod->image_size) - (addr & ~0x3FFFULL);
        mbi->State = 0x1000;
        mbi->Protect = 0x20;
        mbi->Type = 0x1000000; /* MEM_IMAGE */
    }
    return sizeof(*mbi);
}

/* ============================================================================
 * File I/O, Directories, File Mapping, Wildcard Find
 * ============================================================================ */
typedef struct {
    uint32_t dwFileAttributes;
    uint32_t ftCreationTimeLo, ftCreationTimeHi;
    uint32_t ftLastAccessTimeLo, ftLastAccessTimeHi;
    uint32_t ftLastWriteTimeLo, ftLastWriteTimeHi;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
} WIN_FILE_ATTRIBUTE_DATA;

typedef struct {
    uint32_t dwFileAttributes;
    uint32_t ftCreationTimeLo, ftCreationTimeHi;
    uint32_t ftLastAccessTimeLo, ftLastAccessTimeHi;
    uint32_t ftLastWriteTimeLo, ftLastWriteTimeHi;
    uint32_t dwVolumeSerialNumber;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
    uint32_t nNumberOfLinks;
    uint32_t nFileIndexHigh;
    uint32_t nFileIndexLow;
} WIN_BY_HANDLE_FILE_INFO;

typedef struct {
    uint32_t dwFileAttributes;
    uint32_t ftCreationTimeLo, ftCreationTimeHi;
    uint32_t ftLastAccessTimeLo, ftLastAccessTimeHi;
    uint32_t ftLastWriteTimeLo, ftLastWriteTimeHi;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
    uint32_t dwReserved0;
    uint32_t dwReserved1;
    uint16_t cFileName[260];
    uint16_t cAlternateFileName[14];
} WIN_FIND_DATAW;

static uint32_t stat_to_winattr(const struct stat *st) {
    uint32_t a = 0;
    if (S_ISDIR(st->st_mode)) a |= 0x10; /* FILE_ATTRIBUTE_DIRECTORY */
    else a |= 0x80;                      /* FILE_ATTRIBUTE_NORMAL */
    if (!(st->st_mode & 0200)) a |= 0x01; /* FILE_ATTRIBUTE_READONLY */
    return a;
}

static void *win_CreateFileW(const uint16_t *lpFileName, uint32_t dwDesiredAccess,
                             uint32_t dwShareMode, void *lpSecurityAttributes,
                             uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes,
                             void *hTemplateFile) {
    (void)dwShareMode; (void)lpSecurityAttributes; (void)hTemplateFile;
    char ppath[PATH_MAX];
    winpath_w_to_posix(lpFileName, ppath, sizeof(ppath));
    if (g_verbose) {
        char raw[PATH_MAX];
        utf16_to_utf8(lpFileName, -1, raw, (int)sizeof(raw));
        fprintf(stderr, "[msvc] CreateFileW('%s' -> '%s', acc=0x%x disp=%u)\n", raw, ppath, dwDesiredAccess, dwCreationDisposition);
    }

    if (strcasecmp(ppath, "CONOUT$") == 0 || strcasecmp(ppath, "CON") == 0)
        return g_std_out_handle;
    if (strcasecmp(ppath, "CONIN$") == 0)
        return g_std_in_handle;
    if (strcasecmp(ppath, "NUL") == 0 || strcasecmp(ppath, "/dev/null") == 0)
        strcpy(ppath, "/dev/null");

    bool want_r = (dwDesiredAccess & (0x80000000u | 0x00000001u | 0x00120089u)) != 0;
    bool want_w = (dwDesiredAccess & (0x40000000u | 0x00000002u | 0x00000004u | 0x00120116u)) != 0;
    int flags = (want_r && want_w) ? O_RDWR : (want_w ? O_WRONLY : O_RDONLY);

    switch (dwCreationDisposition) {
        case 1: flags |= O_CREAT | O_EXCL; break;  /* CREATE_NEW */
        case 2: flags |= O_CREAT | O_TRUNC; break; /* CREATE_ALWAYS */
        case 3: break;                             /* OPEN_EXISTING */
        case 4: flags |= O_CREAT; break;           /* OPEN_ALWAYS */
        case 5: flags |= O_TRUNC; break;           /* TRUNCATE_EXISTING */
    }

    int fd = win_asm_sys_open(ppath, flags, 0666);
    if (fd < 0 && (dwFlagsAndAttributes & 0x02000000u /* FILE_FLAG_BACKUP_SEMANTICS */)) {
        fd = win_asm_sys_open(ppath, O_RDONLY, 0);
    }
    if (fd < 0) {
        set_last_error(errno_to_winerr(-fd));
        return (void *)(intptr_t)-1;
    }

    WIN_HANDLE_OBJ *obj = NULL;
    void *h = handle_alloc(HT_FILE, &obj);
    if (!obj) { close(fd); set_last_error(4); return (void *)(intptr_t)-1; }
    obj->fd = fd;
    obj->close_fd = true;
    obj->delete_on_close = (dwFlagsAndAttributes & 0x04000000u) != 0;
    snprintf(obj->path, sizeof(obj->path), "%s", ppath);
    set_last_error(0);
    return h;
}

static int32_t win_CloseHandle(void *h) {
    if (!h || h == (void *)(intptr_t)-1) return 0;
    if (h == g_std_in_handle || h == g_std_out_handle || h == g_std_err_handle) return 1;
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o) { set_last_error(6); return 0; }
    pthread_mutex_lock(&g_handle_lock);
    if (o->type == HT_FILE) {
        if (o->dir) closedir(o->dir);
        if (o->close_fd && o->fd >= 0) win_asm_sys_close(o->fd);
        if (o->delete_on_close && o->path[0]) unlink(o->path);
    } else if (o->type == HT_FIND) {
        if (o->dir) closedir(o->dir);
    } else if (o->type == HT_EVENT || o->type == HT_MUTEX || o->type == HT_SEMAPHORE) {
        pthread_mutex_destroy(&o->mu);
        pthread_cond_destroy(&o->cv);
    }
    o->type = HT_FREE;
    pthread_mutex_unlock(&g_handle_lock);
    return 1;
}

static int32_t win_ReadFile(void *h, void *buf, uint32_t to_read, uint32_t *read_out, void *overlapped) {
    (void)overlapped;
    if (read_out) *read_out = 0;
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) { set_last_error(6); return 0; }
    ssize_t n = win_asm_sys_read(o->fd, buf, to_read);
    if (n < 0) { set_last_error(errno_to_winerr((int)-n)); return 0; }
    if (read_out) *read_out = (uint32_t)n;
    return 1;
}

static int32_t win_WriteFile(void *h, const void *buf, uint32_t to_write, uint32_t *written_out, void *overlapped) {
    (void)overlapped;
    if (written_out) *written_out = 0;
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) { set_last_error(6); return 0; }
    ssize_t n = win_asm_sys_write(o->fd, buf, to_write);
    if (n < 0) { set_last_error(errno_to_winerr((int)-n)); return 0; }
    if (written_out) *written_out = (uint32_t)n;
    return 1;
}

static int32_t win_FlushFileBuffers(void *h) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) return 0;
    win_asm_sys_fsync(o->fd);
    return 1;
}

static int32_t win_SetFilePointerEx(void *h, int64_t dist, int64_t *new_pos, uint32_t method) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) { set_last_error(6); return 0; }
    int whence = (method == 0) ? SEEK_SET : (method == 1 ? SEEK_CUR : SEEK_END);
    off_t r = win_asm_sys_lseek(o->fd, dist, whence);
    if (r < 0) { set_last_error(errno_to_winerr((int)-r)); return 0; }
    if (new_pos) *new_pos = (int64_t)r;
    return 1;
}


static int32_t win_SetEndOfFile(void *h) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) { set_last_error(6); return 0; }
    off_t pos = win_asm_sys_lseek(o->fd, 0, SEEK_CUR);
    if (pos < 0) { set_last_error(errno_to_winerr((int)-pos)); return 0; }
    int rc = win_asm_sys_ftruncate(o->fd, pos);
    if (rc < 0) { set_last_error(errno_to_winerr(-rc)); return 0; }
    return 1;
}

static uint32_t win_GetFileType(void *h) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) return 0;
    struct stat st;
    if (fstat(o->fd, &st) != 0) return 0;
    if (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)) return 1; /* FILE_TYPE_DISK */
    if (S_ISCHR(st.st_mode)) return 2;                        /* FILE_TYPE_CHAR */
    if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) return 3; /* FILE_TYPE_PIPE */
    return 1;
}

static uint32_t win_GetFileSize(void *h, uint32_t *hi) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) { set_last_error(6); return 0xFFFFFFFFu; }
    struct stat st;
    if (fstat(o->fd, &st) != 0) { set_last_error(errno_to_winerr(errno)); return 0xFFFFFFFFu; }
    uint64_t sz = (uint64_t)st.st_size;
    if (hi) *hi = (uint32_t)(sz >> 32);
    return (uint32_t)(sz & 0xFFFFFFFFu);
}

static int32_t win_GetFileSizeEx(void *h, int64_t *sz_out) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) { set_last_error(6); return 0; }
    struct stat st;
    if (fstat(o->fd, &st) != 0) { set_last_error(errno_to_winerr(errno)); return 0; }
    if (sz_out) *sz_out = (int64_t)st.st_size;
    return 1;
}

static uint32_t win_GetFileAttributesA(const char *path) {
    char p[PATH_MAX];
    winpath_a_to_posix(path, p, sizeof(p));
    struct stat st;
    if (stat(p, &st) != 0) { set_last_error(errno_to_winerr(errno)); return 0xFFFFFFFFu; }
    return stat_to_winattr(&st);
}

static uint32_t win_GetFileAttributesW(const uint16_t *path) {
    char p[PATH_MAX];
    winpath_w_to_posix(path, p, sizeof(p));
    const char *bn = strrchr(p, '/');
    bn = bn ? bn + 1 : p;
    if (strcasecmp(bn, "link.exe") == 0) return 0x80; /* Built-in native PE32+ COFF linker! */
    struct stat st;
    if (stat(p, &st) != 0) { set_last_error(errno_to_winerr(errno)); return 0xFFFFFFFFu; }
    return stat_to_winattr(&st);
}

static int32_t win_GetFileAttributesExW(const uint16_t *path, uint32_t info_level, WIN_FILE_ATTRIBUTE_DATA *out) {
    (void)info_level;
    char p[PATH_MAX];
    winpath_w_to_posix(path, p, sizeof(p));
    struct stat st;
    if (stat(p, &st) != 0) { set_last_error(errno_to_winerr(errno)); return 0; }
    if (out) {
        out->dwFileAttributes = stat_to_winattr(&st);
        timespec_to_filetime(st.st_ctimespec, &out->ftCreationTimeLo, &out->ftCreationTimeHi);
        timespec_to_filetime(st.st_atimespec, &out->ftLastAccessTimeLo, &out->ftLastAccessTimeHi);
        timespec_to_filetime(st.st_mtimespec, &out->ftLastWriteTimeLo, &out->ftLastWriteTimeHi);
        out->nFileSizeHigh = (uint32_t)((uint64_t)st.st_size >> 32);
        out->nFileSizeLow  = (uint32_t)((uint64_t)st.st_size & 0xFFFFFFFFu);
    }
    return 1;
}

static int32_t win_GetFileInformationByHandle(void *h, WIN_BY_HANDLE_FILE_INFO *out) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) { set_last_error(6); return 0; }
    struct stat st;
    if (fstat(o->fd, &st) != 0) { set_last_error(errno_to_winerr(errno)); return 0; }
    if (out) {
        memset(out, 0, sizeof(*out));
        out->dwFileAttributes = stat_to_winattr(&st);
        timespec_to_filetime(st.st_ctimespec, &out->ftCreationTimeLo, &out->ftCreationTimeHi);
        timespec_to_filetime(st.st_atimespec, &out->ftLastAccessTimeLo, &out->ftLastAccessTimeHi);
        timespec_to_filetime(st.st_mtimespec, &out->ftLastWriteTimeLo, &out->ftLastWriteTimeHi);
        out->dwVolumeSerialNumber = (uint32_t)st.st_dev;
        out->nFileSizeHigh = (uint32_t)((uint64_t)st.st_size >> 32);
        out->nFileSizeLow  = (uint32_t)((uint64_t)st.st_size & 0xFFFFFFFFu);
        out->nNumberOfLinks = (uint32_t)st.st_nlink;
        out->nFileIndexHigh = (uint32_t)((uint64_t)st.st_ino >> 32);
        out->nFileIndexLow  = (uint32_t)((uint64_t)st.st_ino & 0xFFFFFFFFu);
    }
    return 1;
}

static int32_t win_GetFileInformationByHandleEx(void *h, uint32_t info_cls, void *buf, uint32_t buf_sz) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) { set_last_error(6); return 0; }
    struct stat st;
    if (fstat(o->fd, &st) != 0) { set_last_error(errno_to_winerr(errno)); return 0; }
    if (info_cls == 1 /* FileStandardInfo */ && buf_sz >= 24) {
        int64_t *p = (int64_t *)buf;
        p[0] = (int64_t)st.st_blocks * 512;
        p[1] = (int64_t)st.st_size;
        uint32_t *u = (uint32_t *)((uint8_t *)buf + 16);
        u[0] = (uint32_t)st.st_nlink;
        ((uint8_t *)buf)[20] = o->delete_on_close ? 1 : 0;
        ((uint8_t *)buf)[21] = S_ISDIR(st.st_mode) ? 1 : 0;
        return 1;
    }
    if (info_cls == 0 /* FileBasicInfo */ && buf_sz >= 40) {
        uint32_t *u = (uint32_t *)buf;
        timespec_to_filetime(st.st_ctimespec, &u[0], &u[1]);
        timespec_to_filetime(st.st_atimespec, &u[2], &u[3]);
        timespec_to_filetime(st.st_mtimespec, &u[4], &u[5]);
        timespec_to_filetime(st.st_ctimespec, &u[6], &u[7]);
        u[8] = stat_to_winattr(&st);
        return 1;
    }
    if (info_cls == 2 /* FileNameInfo */ && buf_sz >= 8) {
        char wp[PATH_MAX];
        posix_to_winpath_a(o->path, wp, sizeof(wp));
        uint16_t wbuf[PATH_MAX];
        int n = utf8_to_utf16(wp, -1, wbuf, PATH_MAX) - 1;
        uint32_t byte_len = (uint32_t)(n * 2);
        *(uint32_t *)buf = byte_len;
        if (buf_sz < 4 + byte_len) { set_last_error(234); return 0; }
        memcpy((uint8_t *)buf + 4, wbuf, byte_len);
        return 1;
    }
    set_last_error(50);
    return 0;
}

static int32_t win_SetFileInformationByHandle(void *h, uint32_t cls, void *buf, uint32_t sz) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE) { set_last_error(6); return 0; }
    if (cls == 4 /* FileDispositionInfo */ && sz >= 1) {
        o->delete_on_close = (*(uint8_t *)buf) != 0;
        return 1;
    }
    return 1;
}

static int32_t win_GetFileTime(void *h, uint64_t *ct, uint64_t *at, uint64_t *wt) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) { set_last_error(6); return 0; }
    struct stat st;
    if (fstat(o->fd, &st) != 0) return 0;
    uint32_t lo, hi;
    if (ct) { timespec_to_filetime(st.st_ctimespec, &lo, &hi); *ct = ((uint64_t)hi << 32) | lo; }
    if (at) { timespec_to_filetime(st.st_atimespec, &lo, &hi); *at = ((uint64_t)hi << 32) | lo; }
    if (wt) { timespec_to_filetime(st.st_mtimespec, &lo, &hi); *wt = ((uint64_t)hi << 32) | lo; }
    return 1;
}

static int32_t win_SetFileTime(void *h, const void *c, const void *a, const void *w) {
    (void)h; (void)c; (void)a; (void)w; return 1;
}
static int32_t win_SetFileAttributesW(const uint16_t *p, uint32_t a) { (void)p; (void)a; return 1; }
static int32_t win_LockFileEx(void *h, uint32_t f, uint32_t r, uint32_t lo, uint32_t hi, void *ov) {
    (void)h; (void)f; (void)r; (void)lo; (void)hi; (void)ov; return 1;
}
static int32_t win_UnlockFileEx(void *h, uint32_t r, uint32_t lo, uint32_t hi, void *ov) {
    (void)h; (void)r; (void)lo; (void)hi; (void)ov; return 1;
}

static int32_t win_DeleteFileW(const uint16_t *path) {
    char p[PATH_MAX];
    winpath_w_to_posix(path, p, sizeof(p));
    int rc = win_asm_sys_unlink(p);
    if (rc < 0) { set_last_error(errno_to_winerr(-rc)); return 0; }
    return 1;
}

static int32_t win_CreateDirectoryW(const uint16_t *path, void *sa) {
    (void)sa;
    char p[PATH_MAX];
    winpath_w_to_posix(path, p, sizeof(p));
    int rc = win_asm_sys_mkdir(p, 0755);
    if (rc < 0) { set_last_error(errno_to_winerr(-rc)); return 0; }
    return 1;
}

static int32_t win_RemoveDirectoryW(const uint16_t *path) {
    char p[PATH_MAX];
    winpath_w_to_posix(path, p, sizeof(p));
    int rc = win_asm_sys_rmdir(p);
    if (rc < 0) { set_last_error(errno_to_winerr(-rc)); return 0; }
    return 1;
}

static int32_t win_MoveFileExW(const uint16_t *src, const uint16_t *dst, uint32_t flags) {
    (void)flags;
    char s[PATH_MAX], d[PATH_MAX];
    winpath_w_to_posix(src, s, sizeof(s));
    winpath_w_to_posix(dst, d, sizeof(d));
    int rc = win_asm_sys_rename(s, d);
    if (rc < 0) { set_last_error(errno_to_winerr(-rc)); return 0; }
    return 1;
}

static int32_t win_CopyFileW(const uint16_t *src, const uint16_t *dst, int32_t fail_if_exists) {
    char s[PATH_MAX], d[PATH_MAX];
    winpath_w_to_posix(src, s, sizeof(s));
    winpath_w_to_posix(dst, d, sizeof(d));
    int in_fd = open(s, O_RDONLY);
    if (in_fd < 0) { set_last_error(errno_to_winerr(errno)); return 0; }
    int fl = O_WRONLY | O_CREAT | (fail_if_exists ? O_EXCL : O_TRUNC);
    int out_fd = open(d, fl, 0666);
    if (out_fd < 0) { close(in_fd); set_last_error(errno_to_winerr(errno)); return 0; }
    char buf[65536];
    ssize_t n;
    while ((n = read(in_fd, buf, sizeof(buf))) > 0) write(out_fd, buf, (size_t)n);
    close(in_fd);
    close(out_fd);
    return 1;
}

static int32_t win_CreateHardLinkW(const uint16_t *dst, const uint16_t *src, void *sa) {
    (void)sa;
    char d[PATH_MAX], s[PATH_MAX];
    winpath_w_to_posix(dst, d, sizeof(d));
    winpath_w_to_posix(src, s, sizeof(s));
    int rc = win_asm_sys_link(s, d);
    if (rc < 0) { set_last_error(errno_to_winerr(-rc)); return 0; }
    return 1;
}

static uint8_t win_CreateSymbolicLinkW(const uint16_t *lnk, const uint16_t *tgt, uint32_t fl) {
    (void)fl;
    char l[PATH_MAX], t[PATH_MAX];
    winpath_w_to_posix(lnk, l, sizeof(l));
    winpath_w_to_posix(tgt, t, sizeof(t));
    int rc = win_asm_sys_symlink(t, l);
    if (rc < 0) { set_last_error(errno_to_winerr(-rc)); return 0; }
    return 1;
}

/* File Mapping (heavily used by c1xx.dll / c2.dll!) */
static void *win_CreateFileMappingW(void *hFile, void *sa, uint32_t flProtect,
                                    uint32_t maxHi, uint32_t maxLo, const uint16_t *name) {
    (void)sa; (void)name;
    WIN_HANDLE_OBJ *obj = NULL;
    void *hm = handle_alloc(HT_FILEMAP, &obj);
    if (!obj) return NULL;
    obj->map_protect = flProtect;
    obj->map_size = ((uint64_t)maxHi << 32) | maxLo;
    if (hFile != (void *)(intptr_t)-1 && hFile != NULL) {
        WIN_HANDLE_OBJ *fo = handle_get(hFile);
        if (!fo || fo->type != HT_FILE) { win_CloseHandle(hm); set_last_error(6); return NULL; }
        obj->fd = dup(fo->fd);
        obj->close_fd = true;
        struct stat st;
        if (fstat(obj->fd, &st) == 0) {
            if (obj->map_size == 0) {
                obj->map_size = (uint64_t)st.st_size;
            } else if ((flProtect & 0xCCu /* PAGE_READWRITE / WRITECOPY / EXECUTE_READWRITE */) &&
                       obj->map_size > (uint64_t)st.st_size) {
                /* On Windows, CreateFileMappingW with PAGE_READWRITE extends the file to maxSize! */
                if (ftruncate(obj->fd, (off_t)obj->map_size) != 0) {
                    set_last_error(errno_to_winerr(errno));
                }
            }
        }
    } else {
        obj->fd = -1;
    }
    return hm;
}

static void *win_CreateFileMappingA(void *hFile, void *sa, uint32_t flProtect,
                                    uint32_t maxHi, uint32_t maxLo, const char *name) {
    (void)name;
    return win_CreateFileMappingW(hFile, sa, flProtect, maxHi, maxLo, NULL);
}

static void *win_OpenFileMappingW(uint32_t acc, int32_t inh, const uint16_t *name) {
    (void)acc; (void)inh; (void)name;
    set_last_error(2);
    return NULL;
}

typedef struct {
    void  *view_ptr;
    void  *mmap_base;
    size_t mmap_len;
    bool   writable;
} MAP_VIEW_REC;

#define MAX_MAP_VIEWS 512
static MAP_VIEW_REC    g_map_views[MAX_MAP_VIEWS];
static int             g_map_view_cnt = 0;
static pthread_mutex_t g_map_view_lock = PTHREAD_MUTEX_INITIALIZER;

static void *win_MapViewOfFileEx(void *hMap, uint32_t dwDesiredAccess, uint32_t offHi,
                                 uint32_t offLo, size_t bytes, void *baseAddr) {
    WIN_HANDLE_OBJ *o = handle_get(hMap);
    if (!o || o->type != HT_FILEMAP) { set_last_error(6); return NULL; }
    uint64_t off = ((uint64_t)offHi << 32) | offLo;
    size_t sz = bytes ? bytes : (size_t)(o->map_size > off ? o->map_size - off : 0);
    if (sz == 0) sz = 4096;

    bool is_write = (dwDesiredAccess & 0x02u /* FILE_MAP_WRITE */) != 0;
    bool is_copy  = (dwDesiredAccess == 0x01u /* FILE_MAP_COPY only */);
    int prot = PROT_READ | ((is_write || is_copy) ? PROT_WRITE : 0);
    if (dwDesiredAccess & 0x20u /* FILE_MAP_EXECUTE */) prot |= PROT_EXEC;

    void *p = MAP_FAILED;
    void *ret = NULL;
    size_t map_len = sz;
    if (o->fd < 0) {
        p = mmap(baseAddr, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        ret = p;
    } else {
        /* Align offset down to macOS 16KB page boundary so MAP_SHARED works for ANY 4KB Windows offset! */
        uint64_t aligned_off = off & ~16383ULL;
        size_t delta = (size_t)(off - aligned_off);
        map_len = sz + delta;
        int mflags = (is_write && !is_copy) ? MAP_SHARED : MAP_PRIVATE;
        p = mmap(delta == 0 ? baseAddr : NULL, map_len, prot, mflags, o->fd, (off_t)aligned_off);
        if (p != MAP_FAILED) ret = (uint8_t *)p + delta;
    }
    if (p == MAP_FAILED) {
        set_last_error(errno_to_winerr(errno));
        return NULL;
    }
    pthread_mutex_lock(&g_map_view_lock);
    if (g_map_view_cnt < MAX_MAP_VIEWS) {
        g_map_views[g_map_view_cnt].view_ptr  = ret;
        g_map_views[g_map_view_cnt].mmap_base = p;
        g_map_views[g_map_view_cnt].mmap_len  = map_len;
        g_map_views[g_map_view_cnt].writable  = is_write && !is_copy;
        g_map_view_cnt++;
    }
    pthread_mutex_unlock(&g_map_view_lock);
    return ret;
}

static void *win_MapViewOfFile(void *hMap, uint32_t acc, uint32_t offHi, uint32_t offLo, size_t bytes) {
    return win_MapViewOfFileEx(hMap, acc, offHi, offLo, bytes, NULL);
}

static int32_t win_UnmapViewOfFile(const void *addr) {
    pthread_mutex_lock(&g_map_view_lock);
    for (int i = 0; i < g_map_view_cnt; i++) {
        if (g_map_views[i].view_ptr == addr) {
            if (g_map_views[i].writable)
                msync(g_map_views[i].mmap_base, g_map_views[i].mmap_len, MS_SYNC);
            munmap(g_map_views[i].mmap_base, g_map_views[i].mmap_len);
            g_map_views[i] = g_map_views[--g_map_view_cnt];
            pthread_mutex_unlock(&g_map_view_lock);
            return 1;
        }
    }
    pthread_mutex_unlock(&g_map_view_lock);
    return 1;
}

/* Directory & Path Queries */
static uint32_t win_GetCurrentDirectoryW(uint32_t nBufLen, uint16_t *lpBuf) {
    char cwd[PATH_MAX], wp[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd))) return 0;
    posix_to_winpath_a(cwd, wp, sizeof(wp));
    int needed = utf8_to_utf16(wp, -1, NULL, 0);
    if (!lpBuf || nBufLen < (uint32_t)needed) return (uint32_t)needed;
    utf8_to_utf16(wp, -1, lpBuf, (int)nBufLen);
    return (uint32_t)(needed - 1);
}

static int32_t win_SetCurrentDirectoryW(const uint16_t *path) {
    char p[PATH_MAX];
    winpath_w_to_posix(path, p, sizeof(p));
    int rc = win_asm_sys_chdir(p);
    if (rc < 0) { set_last_error(errno_to_winerr(-rc)); return 0; }
    return 1;
}

static void normalize_posix_path(const char *in, char *out, size_t out_sz) {
    char abs_in[PATH_MAX * 2];
    if (in[0] == '/') {
        snprintf(abs_in, sizeof(abs_in), "%s", in);
    } else {
        char cwd[PATH_MAX];
        if (!getcwd(cwd, sizeof(cwd))) strcpy(cwd, "/");
        snprintf(abs_in, sizeof(abs_in), "%s/%s", cwd, in);
    }
    /* Collapse "." and ".." cleanly */
    char *parts[256];
    int nparts = 0;
    char tmp[PATH_MAX * 2];
    snprintf(tmp, sizeof(tmp), "%s", abs_in);
    char *saveptr = NULL;
    for (char *tok = strtok_r(tmp, "/", &saveptr); tok; tok = strtok_r(NULL, "/", &saveptr)) {
        if (strcmp(tok, ".") == 0) continue;
        if (strcmp(tok, "..") == 0) {
            if (nparts > 0) nparts--;
        } else if (nparts < 256) {
            parts[nparts++] = tok;
        }
    }
    size_t pos = 0;
    if (nparts == 0) {
        snprintf(out, out_sz, "/");
        return;
    }
    for (int i = 0; i < nparts && pos + 2 < out_sz; i++) {
        out[pos++] = '/';
        size_t l = strlen(parts[i]);
        if (pos + l >= out_sz) l = out_sz - pos - 1;
        memcpy(out + pos, parts[i], l);
        pos += l;
    }
    out[pos] = '\0';
}

static uint32_t win_GetFullPathNameW(const uint16_t *lpFileName, uint32_t nBufLen,
                                     uint16_t *lpBuf, uint16_t **lpFilePart) {
    char p[PATH_MAX], norm[PATH_MAX], wp[PATH_MAX];
    winpath_w_to_posix(lpFileName, p, sizeof(p));
    normalize_posix_path(p, norm, sizeof(norm));
    /* Preserve C:\ drive letter if caller passed C:\... and norm sits inside ~/Applications/Windows! */
    char croot[PATH_MAX];
    win_drive_c_root(croot, sizeof(croot));
    size_t clen = strlen(croot);
    bool is_c = (lpFileName && lpFileName[0] && lpFileName[1] == ':' &&
                 (lpFileName[0] == 'C' || lpFileName[0] == 'c'));
    if (is_c && strncmp(norm, croot, clen) == 0 && (norm[clen] == '\0' || norm[clen] == '/')) {
        const char *rel = norm + clen;
        size_t j = 0;
        wp[j++] = 'C'; wp[j++] = ':';
        if (!rel[0]) wp[j++] = '\\';
        for (; *rel && j + 1 < sizeof(wp); rel++) wp[j++] = (*rel == '/') ? '\\' : *rel;
        wp[j] = '\0';
    } else {
        posix_to_winpath_a(norm, wp, sizeof(wp));
    }
    int needed = utf8_to_utf16(wp, -1, NULL, 0);
    if (!lpBuf || nBufLen < (uint32_t)needed) return (uint32_t)needed;
    utf8_to_utf16(wp, -1, lpBuf, (int)nBufLen);
    if (lpFilePart) {
        uint16_t *last = NULL;
        for (uint16_t *q = lpBuf; *q; q++) if (*q == '\\' || *q == '/') last = q;
        *lpFilePart = last ? last + 1 : lpBuf;
    }
    return (uint32_t)(needed - 1);
}

static uint32_t win_GetFullPathNameA(const char *lpFileName, uint32_t nBufLen,
                                     char *lpBuf, char **lpFilePart) {
    char p[PATH_MAX], norm[PATH_MAX], wp[PATH_MAX];
    winpath_a_to_posix(lpFileName, p, sizeof(p));
    normalize_posix_path(p, norm, sizeof(norm));
    posix_to_winpath_a(norm, wp, sizeof(wp));
    size_t len = strlen(wp);
    if (!lpBuf || nBufLen < len + 1) return (uint32_t)(len + 1);
    memcpy(lpBuf, wp, len + 1);
    if (lpFilePart) {
        char *last = strrchr(lpBuf, '\\');
        *lpFilePart = last ? last + 1 : lpBuf;
    }
    return (uint32_t)len;
}

static uint32_t win_GetLongPathNameW(const uint16_t *src, uint16_t *dst, uint32_t sz) {
    return win_GetFullPathNameW(src, sz, dst, NULL);
}

static uint32_t win_GetFinalPathNameByHandleW(void *h, uint16_t *buf, uint32_t sz, uint32_t flags) {
    (void)flags;
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE) { set_last_error(6); return 0; }
    char real[PATH_MAX], wp[PATH_MAX];
    const char *src = realpath(o->path, real) ? real : o->path;
    posix_to_winpath_a(src, wp, sizeof(wp));
    int needed = utf8_to_utf16(wp, -1, NULL, 0);
    if (!buf || sz < (uint32_t)needed) return (uint32_t)needed;
    utf8_to_utf16(wp, -1, buf, (int)sz);
    return (uint32_t)(needed - 1);
}

static uint32_t win_GetTempPathW(uint32_t sz, uint16_t *buf) {
    const char *td = getenv("TMPDIR");
    if (!td || !td[0]) td = "/tmp";
    char wp[PATH_MAX];
    posix_to_winpath_a(td, wp, sizeof(wp));
    size_t l = strlen(wp);
    if (l > 0 && wp[l - 1] != '\\') { wp[l] = '\\'; wp[l + 1] = '\0'; }
    int needed = utf8_to_utf16(wp, -1, NULL, 0);
    if (!buf || sz < (uint32_t)needed) return (uint32_t)needed;
    utf8_to_utf16(wp, -1, buf, (int)sz);
    return (uint32_t)(needed - 1);
}

static uint32_t win_SearchPathW(const uint16_t *lpPath, const uint16_t *lpFileName,
                                const uint16_t *lpExt, uint32_t nBufLen,
                                uint16_t *lpBuf, uint16_t **lpFilePart) {
    char fname[PATH_MAX], ext[64] = {0};
    winpath_w_to_posix(lpFileName, fname, sizeof(fname));
    if (lpExt) utf16_to_utf8(lpExt, -1, ext, (int)sizeof(ext));

    /* Virtualize link.exe -> built-in native PE32+ COFF linker (zero link.exe on disk!) */
    if (strcasecmp(fname, "link.exe") == 0 || (strcasecmp(fname, "link") == 0 && strcasecmp(ext, ".exe") == 0)) {
        char cand[PATH_MAX], wp[PATH_MAX];
        snprintf(cand, sizeof(cand), "%s/link.exe", g_exe_dir);
        posix_to_winpath_a(cand, wp, sizeof(wp));
        int needed = utf8_to_utf16(wp, -1, NULL, 0);
        if (!lpBuf || nBufLen < (uint32_t)needed) return (uint32_t)needed;
        utf8_to_utf16(wp, -1, lpBuf, (int)nBufLen);
        if (lpFilePart) {
            uint16_t *last = NULL;
            for (uint16_t *q = lpBuf; *q; q++) if (*q == '\\') last = q;
            *lpFilePart = last ? last + 1 : lpBuf;
        }
        return (uint32_t)(needed - 1);
    }

    char search_dirs[4][PATH_MAX];
    int ndirs = 0;
    if (lpPath) {
        winpath_w_to_posix(lpPath, search_dirs[ndirs++], PATH_MAX);
    } else {
        snprintf(search_dirs[ndirs++], PATH_MAX, "%s", g_exe_dir);
        snprintf(search_dirs[ndirs++], PATH_MAX, "%s/1033", g_exe_dir);
        if (getcwd(search_dirs[ndirs], PATH_MAX)) ndirs++;
    }

    for (int i = 0; i < ndirs; i++) {
        char cand[PATH_MAX];
        snprintf(cand, sizeof(cand), "%s/%s", search_dirs[i], fname);
        struct stat st;
        if (stat(cand, &st) == 0 && S_ISREG(st.st_mode)) {
            char wp[PATH_MAX];
            posix_to_winpath_a(cand, wp, sizeof(wp));
            int needed = utf8_to_utf16(wp, -1, NULL, 0);
            if (!lpBuf || nBufLen < (uint32_t)needed) return (uint32_t)needed;
            utf8_to_utf16(wp, -1, lpBuf, (int)nBufLen);
            if (lpFilePart) {
                uint16_t *last = NULL;
                for (uint16_t *q = lpBuf; *q; q++) if (*q == '\\') last = q;
                *lpFilePart = last ? last + 1 : lpBuf;
            }
            return (uint32_t)(needed - 1);
        }
        if (ext[0]) {
            snprintf(cand, sizeof(cand), "%s/%s%s", search_dirs[i], fname, ext);
            if (stat(cand, &st) == 0 && S_ISREG(st.st_mode)) {
                char wp[PATH_MAX];
                posix_to_winpath_a(cand, wp, sizeof(wp));
                int needed = utf8_to_utf16(wp, -1, NULL, 0);
                if (!lpBuf || nBufLen < (uint32_t)needed) return (uint32_t)needed;
                utf8_to_utf16(wp, -1, lpBuf, (int)nBufLen);
                if (lpFilePart) {
                    uint16_t *last = NULL;
                    for (uint16_t *q = lpBuf; *q; q++) if (*q == '\\') last = q;
                    *lpFilePart = last ? last + 1 : lpBuf;
                }
                return (uint32_t)(needed - 1);
            }
        }
    }
    set_last_error(2);
    return 0;
}

static uint32_t win_GetDriveTypeW(const uint16_t *root) { (void)root; return 3; /* DRIVE_FIXED */ }
static uint32_t win_GetLogicalDrives(void) { return (1u << 2) | (1u << 25); /* C: and Z: */ }

static int32_t win_GetDiskFreeSpaceExW(const uint16_t *dir, uint64_t *avail, uint64_t *total, uint64_t *free_b) {
    char p[PATH_MAX] = "/";
    if (dir) winpath_w_to_posix(dir, p, sizeof(p));
    struct statvfs sv;
    if (statvfs(p, &sv) != 0) return 0;
    if (avail)  *avail  = (uint64_t)sv.f_bavail * sv.f_frsize;
    if (total)  *total  = (uint64_t)sv.f_blocks * sv.f_frsize;
    if (free_b) *free_b = (uint64_t)sv.f_bfree  * sv.f_frsize;
    return 1;
}

static int32_t win_GetDiskFreeSpaceW(const uint16_t *root, uint32_t *spc, uint32_t *bps, uint32_t *nf, uint32_t *nt) {
    (void)root;
    if (spc) *spc = 8;
    if (bps) *bps = 512;
    if (nf)  *nf  = 1000000;
    if (nt)  *nt  = 4000000;
    return 1;
}

static int32_t win_GetVolumeInformationW(const uint16_t *root, uint16_t *vname, uint32_t vn_sz,
                                         uint32_t *serial, uint32_t *max_comp, uint32_t *fs_flags,
                                         uint16_t *fs_name, uint32_t fs_sz) {
    (void)root;
    if (vname && vn_sz > 0) utf8_to_utf16("macOS", -1, vname, (int)vn_sz);
    if (serial) *serial = 0x12345678u;
    if (max_comp) *max_comp = 255;
    if (fs_flags) *fs_flags = 0x00000003u; /* CASE_PRESERVED_NAMES | UNICODE_ON_DISK */
    if (fs_name && fs_sz > 0) utf8_to_utf16("NTFS", -1, fs_name, (int)fs_sz);
    return 1;
}

static int32_t win_GetVolumeInformationByHandleW(void *h, uint16_t *vname, uint32_t vn_sz,
                                                 uint32_t *serial, uint32_t *max_comp, uint32_t *fs_flags,
                                                 uint16_t *fs_name, uint32_t fs_sz) {
    (void)h;
    return win_GetVolumeInformationW(NULL, vname, vn_sz, serial, max_comp, fs_flags, fs_name, fs_sz);
}

static int32_t win_DeviceIoControl(void *h, uint32_t code, void *in, uint32_t insz,
                                   void *out, uint32_t outsz, uint32_t *ret, void *ov) {
    (void)h; (void)code; (void)in; (void)insz; (void)out; (void)outsz; (void)ov;
    if (ret) *ret = 0;
    set_last_error(1 /* ERROR_INVALID_FUNCTION */);
    return 0;
}

/* Wildcard FindFirstFileW / FindNextFileW */
static bool win_wildcard_match(const char *pat, const char *name) {
    if (strcmp(pat, "*") == 0 || strcmp(pat, "*.*") == 0) return true;
    return fnmatch(pat, name, FNM_CASEFOLD) == 0;
}

static bool fill_find_data(const char *dir, const char *name, WIN_FIND_DATAW *fd) {
    char full[PATH_MAX];
    snprintf(full, sizeof(full), "%s/%s", dir, name);
    struct stat st;
    if (lstat(full, &st) != 0) return false;
    memset(fd, 0, sizeof(*fd));
    fd->dwFileAttributes = stat_to_winattr(&st);
    timespec_to_filetime(st.st_ctimespec, &fd->ftCreationTimeLo, &fd->ftCreationTimeHi);
    timespec_to_filetime(st.st_atimespec, &fd->ftLastAccessTimeLo, &fd->ftLastAccessTimeHi);
    timespec_to_filetime(st.st_mtimespec, &fd->ftLastWriteTimeLo, &fd->ftLastWriteTimeHi);
    fd->nFileSizeHigh = (uint32_t)((uint64_t)st.st_size >> 32);
    fd->nFileSizeLow  = (uint32_t)((uint64_t)st.st_size & 0xFFFFFFFFu);
    utf8_to_utf16(name, -1, fd->cFileName, 260);
    return true;
}

static int32_t win_FindNextFileW(void *hFind, WIN_FIND_DATAW *fd) {
    WIN_HANDLE_OBJ *o = handle_get(hFind);
    if (!o || o->type != HT_FIND || !o->dir) { set_last_error(6); return 0; }
    struct dirent *de;
    while ((de = readdir(o->dir)) != NULL) {
        if (win_wildcard_match(o->find_pat, de->d_name)) {
            if (fill_find_data(o->find_dir, de->d_name, fd))
                return 1;
        }
    }
    set_last_error(18 /* ERROR_NO_MORE_FILES */);
    return 0;
}

static void *win_FindFirstFileExW(const uint16_t *lpFileName, uint32_t info_lvl,
                                  WIN_FIND_DATAW *fd, uint32_t search_op, void *filter, uint32_t flags) {
    (void)info_lvl; (void)search_op; (void)filter; (void)flags;
    char p[PATH_MAX];
    winpath_w_to_posix(lpFileName, p, sizeof(p));

    char dir[PATH_MAX], pat[260];
    char *sl = strrchr(p, '/');
    if (sl) {
        size_t dl = (size_t)(sl - p);
        if (dl == 0) strcpy(dir, "/");
        else { memcpy(dir, p, dl); dir[dl] = '\0'; }
        snprintf(pat, sizeof(pat), "%s", sl + 1);
    } else {
        strcpy(dir, ".");
        snprintf(pat, sizeof(pat), "%s", p);
    }

    DIR *d = opendir(dir);
    if (!d) { set_last_error(errno_to_winerr(errno)); return (void *)(intptr_t)-1; }

    WIN_HANDLE_OBJ *o = NULL;
    void *h = handle_alloc(HT_FIND, &o);
    if (!o) { closedir(d); set_last_error(8); return (void *)(intptr_t)-1; }
    o->dir = d;
    snprintf(o->find_dir, sizeof(o->find_dir), "%s", dir);
    snprintf(o->find_pat, sizeof(o->find_pat), "%s", pat);

    if (!win_FindNextFileW(h, fd)) {
        win_CloseHandle(h);
        set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
        return (void *)(intptr_t)-1;
    }
    return h;
}

static void *win_FindFirstFileW(const uint16_t *lpFileName, WIN_FIND_DATAW *fd) {
    return win_FindFirstFileExW(lpFileName, 0, fd, 0, NULL, 0);
}

static int32_t win_FindClose(void *h) { return win_CloseHandle(h); }

/* Pipes & DuplicateHandle */
static int32_t win_CreatePipe(void **hRead, void **hWrite, void *sa, uint32_t sz) {
    (void)sa; (void)sz;
    int fds[2];
    if (pipe(fds) != 0) { set_last_error(errno_to_winerr(errno)); return 0; }
    WIN_HANDLE_OBJ *ro = NULL, *wo = NULL;
    *hRead  = handle_alloc(HT_FILE, &ro);
    *hWrite = handle_alloc(HT_FILE, &wo);
    ro->fd = fds[0]; ro->close_fd = true;
    wo->fd = fds[1]; wo->close_fd = true;
    return 1;
}

static int32_t win_PeekNamedPipe(void *h, void *buf, uint32_t sz, uint32_t *rd, uint32_t *avail, uint32_t *left) {
    (void)h; (void)buf; (void)sz;
    if (rd) *rd = 0;
    if (avail) *avail = 0;
    if (left) *left = 0;
    return 1;
}

static int32_t win_DuplicateHandle(void *srcProc, void *srcH, void *dstProc, void **dstH,
                                   uint32_t acc, int32_t inh, uint32_t opts) {
    (void)srcProc; (void)dstProc; (void)acc; (void)inh; (void)opts;
    if (!dstH) return 0;
    WIN_HANDLE_OBJ *o = handle_get(srcH);
    if (!o) { *dstH = srcH; return 1; }
    if (o->type == HT_FILE && o->fd >= 0) {
        WIN_HANDLE_OBJ *no = NULL;
        *dstH = handle_alloc(HT_FILE, &no);
        no->fd = dup(o->fd);
        no->close_fd = true;
        snprintf(no->path, sizeof(no->path), "%s", o->path);
        return 1;
    }
    *dstH = srcH;
    return 1;
}

/* ============================================================================
 * Console I/O
 * ============================================================================ */

static int32_t win_GetConsoleMode(void *h, uint32_t *mode) {
    (void)h;
    /* Pretend stdout/stderr are pipes/files so ucrtbase uses fast WriteFile UTF-8! */
    if (mode) *mode = 0;
    set_last_error(6);
    return 0;
}
static int32_t win_SetConsoleMode(void *h, uint32_t mode) { (void)h; (void)mode; return 1; }
static int32_t win_SetConsoleCtrlHandler(void *fn, int32_t add) { (void)fn; (void)add; return 1; }
static int32_t win_GetConsoleScreenBufferInfo(void *h, void *info) { (void)h; (void)info; return 0; }
static int32_t win_WriteConsoleW(void *h, const uint16_t *buf, uint32_t nchars, uint32_t *written, void *res) {
    (void)res;
    char *tmp = malloc((size_t)nchars * 4 + 4);
    int n = utf16_to_utf8(buf, (int)nchars, tmp, (int)nchars * 4 + 4);
    uint32_t w = 0;
    win_WriteFile(h, tmp, (uint32_t)n, &w, NULL);
    free(tmp);
    if (written) *written = nchars;
    return 1;
}
static int32_t win_ReadConsoleW(void *h, uint16_t *buf, uint32_t n, uint32_t *rd, void *ctrl) {
    (void)h; (void)buf; (void)n; (void)ctrl; if (rd) *rd = 0; return 0;
}
static int32_t win_ReadConsoleInputW(void *h, void *b, uint32_t l, uint32_t *r) { (void)h; (void)b; (void)l; if (r) *r = 0; return 0; }
static int32_t win_PeekConsoleInputA(void *h, void *b, uint32_t l, uint32_t *r) { (void)h; (void)b; (void)l; if (r) *r = 0; return 0; }
static int32_t win_GetNumberOfConsoleInputEvents(void *h, uint32_t *n) { (void)h; if (n) *n = 0; return 1; }

/* ============================================================================
 * Synchronization, Threads, TLS, FLS, Threadpool
 * ============================================================================ */
typedef struct {
    void    *DebugInfo;
    int32_t  LockCount;
    int32_t  RecursionCount;
    void    *OwningThread;
    void    *LockSemaphore;
    uintptr_t SpinCount;
} WIN_CRITICAL_SECTION;

static pthread_mutex_t *cs_get_mutex(WIN_CRITICAL_SECTION *cs) {
    pthread_mutex_t *m = __atomic_load_n((pthread_mutex_t **)&cs->DebugInfo, __ATOMIC_ACQUIRE);
    if (m) return m;
    pthread_mutex_t *nm = malloc(sizeof(pthread_mutex_t));
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(nm, &attr);
    pthread_mutexattr_destroy(&attr);
    pthread_mutex_t *expected = NULL;
    if (__atomic_compare_exchange_n((pthread_mutex_t **)&cs->DebugInfo, &expected, nm, false,
                                    __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
        return nm;
    }
    pthread_mutex_destroy(nm);
    free(nm);
    return expected;
}

static void win_InitializeCriticalSection(WIN_CRITICAL_SECTION *cs) {
    memset(cs, 0, sizeof(*cs));
    (void)cs_get_mutex(cs);
}
static int32_t win_InitializeCriticalSectionAndSpinCount(WIN_CRITICAL_SECTION *cs, uint32_t sc) {
    win_InitializeCriticalSection(cs);
    cs->SpinCount = sc;
    return 1;
}
static int32_t win_InitializeCriticalSectionEx(WIN_CRITICAL_SECTION *cs, uint32_t sc, uint32_t fl) {
    (void)fl;
    return win_InitializeCriticalSectionAndSpinCount(cs, sc);
}
static void win_DeleteCriticalSection(WIN_CRITICAL_SECTION *cs) {
    pthread_mutex_t *m = __atomic_exchange_n((pthread_mutex_t **)&cs->DebugInfo, NULL, __ATOMIC_ACQ_REL);
    if (m) { pthread_mutex_destroy(m); free(m); }
}
static void win_EnterCriticalSection(WIN_CRITICAL_SECTION *cs) { pthread_mutex_lock(cs_get_mutex(cs)); }
static void win_LeaveCriticalSection(WIN_CRITICAL_SECTION *cs) { pthread_mutex_unlock(cs_get_mutex(cs)); }

/* SRWLOCK (8 bytes) & CONDITION_VARIABLE (8 bytes) */
static pthread_mutex_t *srw_get(void **slot) {
    pthread_mutex_t *m = __atomic_load_n((pthread_mutex_t **)slot, __ATOMIC_ACQUIRE);
    if (m) return m;
    pthread_mutex_t *nm = malloc(sizeof(pthread_mutex_t));
    pthread_mutex_init(nm, NULL);
    pthread_mutex_t *expected = NULL;
    if (__atomic_compare_exchange_n((pthread_mutex_t **)slot, &expected, nm, false,
                                    __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
        return nm;
    }
    pthread_mutex_destroy(nm);
    free(nm);
    return expected;
}

static void    win_InitializeSRWLock(void **s) { *s = NULL; }
static void    win_AcquireSRWLockExclusive(void **s) { pthread_mutex_lock(srw_get(s)); }
static void    win_ReleaseSRWLockExclusive(void **s) { pthread_mutex_unlock(srw_get(s)); }
static void    win_AcquireSRWLockShared(void **s)    { pthread_mutex_lock(srw_get(s)); }
static void    win_ReleaseSRWLockShared(void **s)    { pthread_mutex_unlock(srw_get(s)); }
static uint8_t win_TryAcquireSRWLockExclusive(void **s) { return pthread_mutex_trylock(srw_get(s)) == 0 ? 1 : 0; }

static pthread_cond_t *cv_get(void **slot) {
    pthread_cond_t *c = __atomic_load_n((pthread_cond_t **)slot, __ATOMIC_ACQUIRE);
    if (c) return c;
    pthread_cond_t *nc = malloc(sizeof(pthread_cond_t));
    pthread_cond_init(nc, NULL);
    pthread_cond_t *expected = NULL;
    if (__atomic_compare_exchange_n((pthread_cond_t **)slot, &expected, nc, false,
                                    __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
        return nc;
    }
    pthread_cond_destroy(nc);
    free(nc);
    return expected;
}

static int32_t win_SleepConditionVariableSRW(void **cv, void **srw, uint32_t ms, uint32_t flags) {
    (void)flags;
    pthread_cond_t *c = cv_get(cv);
    pthread_mutex_t *m = srw_get(srw);
    if (ms == 0xFFFFFFFFu) {
        pthread_cond_wait(c, m);
        return 1;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += ms / 1000;
    ts.tv_nsec += (long)(ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    int rc = pthread_cond_timedwait(c, m, &ts);
    if (rc == ETIMEDOUT) { set_last_error(1460); return 0; }
    return 1;
}
static void win_WakeConditionVariable(void **cv)    { pthread_cond_signal(cv_get(cv)); }
static void win_WakeAllConditionVariable(void **cv) { pthread_cond_broadcast(cv_get(cv)); }

/* InitOnceExecuteOnce */
typedef int32_t (*WIN_INIT_ONCE_FN)(void *InitOnce, void *Parameter, void **Context);
static int32_t win_InitOnceExecuteOnce(uintptr_t *once, WIN_INIT_ONCE_FN fn, void *param, void **ctx) {
    uintptr_t v = __atomic_load_n(once, __ATOMIC_ACQUIRE);
    if (v == 2) return 1;
    static pthread_mutex_t once_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&once_mu);
    if (*once != 2) {
        int32_t ok = fn(once, param, ctx);
        if (ok) __atomic_store_n(once, 2, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&once_mu);
        return ok;
    }
    pthread_mutex_unlock(&once_mu);
    return 1;
}

/* SLIST */
typedef struct _WIN_SLIST_ENTRY { struct _WIN_SLIST_ENTRY *Next; } WIN_SLIST_ENTRY;
typedef struct { WIN_SLIST_ENTRY *Head; uint64_t Depth; } WIN_SLIST_HEADER;


/* TLS / FLS */
static uint32_t win_TlsAlloc(void) {
    pthread_mutex_lock(&g_tls_alloc_lock);
    for (uint32_t i = 0; i < MAX_TLS_SLOTS; i++) {
        if (!(g_tls_bitmap[i / 64] & (1ULL << (i % 64)))) {
            g_tls_bitmap[i / 64] |= (1ULL << (i % 64));
            pthread_mutex_unlock(&g_tls_alloc_lock);
            return i;
        }
    }
    pthread_mutex_unlock(&g_tls_alloc_lock);
    return 0xFFFFFFFFu;
}
static int32_t win_TlsFree(uint32_t idx) {
    if (idx >= MAX_TLS_SLOTS) return 0;
    pthread_mutex_lock(&g_tls_alloc_lock);
    g_tls_bitmap[idx / 64] &= ~(1ULL << (idx % 64));
    pthread_mutex_unlock(&g_tls_alloc_lock);
    return 1;
}

static uint32_t win_FlsAlloc(void (*cb)(void *)) {
    pthread_mutex_lock(&g_tls_alloc_lock);
    for (uint32_t i = 0; i < MAX_FLS_SLOTS; i++) {
        if (!(g_fls_bitmap[i / 64] & (1ULL << (i % 64)))) {
            g_fls_bitmap[i / 64] |= (1ULL << (i % 64));
            g_fls_callbacks[i] = cb;
            pthread_mutex_unlock(&g_tls_alloc_lock);
            return i;
        }
    }
    pthread_mutex_unlock(&g_tls_alloc_lock);
    return 0xFFFFFFFFu;
}
static int32_t win_FlsFree(uint32_t idx) {
    if (idx >= MAX_FLS_SLOTS) return 0;
    pthread_mutex_lock(&g_tls_alloc_lock);
    g_fls_bitmap[idx / 64] &= ~(1ULL << (idx % 64));
    g_fls_callbacks[idx] = NULL;
    pthread_mutex_unlock(&g_tls_alloc_lock);
    return 1;
}

/* Events / Mutexes / Semaphores / Threads / Wait */
static void *win_CreateEventW(void *sa, int32_t manual, int32_t init, const uint16_t *name) {
    (void)sa; (void)name;
    WIN_HANDLE_OBJ *o = NULL;
    void *h = handle_alloc(HT_EVENT, &o);
    pthread_mutex_init(&o->mu, NULL);
    pthread_cond_init(&o->cv, NULL);
    o->manual_reset = manual != 0;
    o->signaled = init != 0;
    return h;
}
static void *win_OpenEventW(uint32_t a, int32_t i, const uint16_t *n) { (void)a; (void)i; (void)n; set_last_error(2); return NULL; }
static int32_t win_SetEvent(void *h) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_EVENT) return 0;
    pthread_mutex_lock(&o->mu);
    o->signaled = true;
    if (o->manual_reset) pthread_cond_broadcast(&o->cv);
    else pthread_cond_signal(&o->cv);
    pthread_mutex_unlock(&o->mu);
    return 1;
}
static void *win_CreateMutexW(void *sa, int32_t init_owner, const uint16_t *name) {
    (void)sa; (void)name;
    WIN_HANDLE_OBJ *o = NULL;
    void *h = handle_alloc(HT_MUTEX, &o);
    pthread_mutex_init(&o->mu, NULL);
    pthread_cond_init(&o->cv, NULL);
    o->signaled = !init_owner;
    return h;
}
static void *win_CreateMutexExW(void *sa, const uint16_t *name, uint32_t flags, uint32_t acc) {
    (void)acc;
    return win_CreateMutexW(sa, (flags & 1) != 0, name);
}
static int32_t win_ReleaseMutex(void *h) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_MUTEX) return 0;
    pthread_mutex_lock(&o->mu);
    o->signaled = true;
    pthread_cond_signal(&o->cv);
    pthread_mutex_unlock(&o->mu);
    return 1;
}
static void *win_CreateSemaphoreW(void *sa, int32_t init, int32_t max, const uint16_t *name) {
    (void)sa; (void)name;
    WIN_HANDLE_OBJ *o = NULL;
    void *h = handle_alloc(HT_SEMAPHORE, &o);
    pthread_mutex_init(&o->mu, NULL);
    pthread_cond_init(&o->cv, NULL);
    o->sem_count = init;
    o->sem_max = max;
    return h;
}
static void *win_CreateSemaphoreExW(void *sa, int32_t init, int32_t max, const uint16_t *name, uint32_t fl, uint32_t acc) {
    (void)fl; (void)acc;
    return win_CreateSemaphoreW(sa, init, max, name);
}
static void *win_OpenSemaphoreW(uint32_t a, int32_t i, const uint16_t *n) { (void)a; (void)i; (void)n; set_last_error(2); return NULL; }
static int32_t win_ReleaseSemaphore(void *h, int32_t cnt, int32_t *prev) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_SEMAPHORE) return 0;
    pthread_mutex_lock(&o->mu);
    if (prev) *prev = o->sem_count;
    o->sem_count += cnt;
    pthread_cond_broadcast(&o->cv);
    pthread_mutex_unlock(&o->mu);
    return 1;
}

static uint32_t win_WaitForSingleObjectEx(void *h, uint32_t ms, int32_t alertable) {
    (void)alertable;
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o) return 0xFFFFFFFFu;
    if (o->type == HT_THREAD) {
        if (!o->finished) pthread_join(o->tid, NULL);
        o->finished = true;
        return 0;
    }
    if (o->type == HT_PROCESS) {
        if (!o->finished && o->pid > 0) {
            int status = 0;
            waitpid(o->pid, &status, 0);
            o->exit_code = WIFEXITED(status) ? (uint32_t)WEXITSTATUS(status) : 1;
            o->finished = true;
        }
        return 0;
    }
    if (o->type == HT_EVENT || o->type == HT_MUTEX) {
        pthread_mutex_lock(&o->mu);
        while (!o->signaled) {
            if (ms == 0) { pthread_mutex_unlock(&o->mu); return 0x102u; }
            if (ms == 0xFFFFFFFFu) {
                pthread_cond_wait(&o->cv, &o->mu);
            } else {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_sec += ms / 1000; ts.tv_nsec += (long)(ms % 1000) * 1000000L;
                if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
                if (pthread_cond_timedwait(&o->cv, &o->mu, &ts) == ETIMEDOUT) {
                    pthread_mutex_unlock(&o->mu); return 0x102u;
                }
            }
        }
        if (o->type == HT_MUTEX || !o->manual_reset) o->signaled = false;
        pthread_mutex_unlock(&o->mu);
        return 0;
    }
    if (o->type == HT_SEMAPHORE) {
        pthread_mutex_lock(&o->mu);
        while (o->sem_count <= 0) {
            if (ms == 0) { pthread_mutex_unlock(&o->mu); return 0x102u; }
            pthread_cond_wait(&o->cv, &o->mu);
        }
        o->sem_count--;
        pthread_mutex_unlock(&o->mu);
        return 0;
    }
    return 0;
}

static uint32_t win_WaitForSingleObject(void *h, uint32_t ms) {
    return win_WaitForSingleObjectEx(h, ms, 0);
}
static uint32_t win_WaitForMultipleObjects(uint32_t n, void *const *hs, int32_t waitAll, uint32_t ms) {
    if (n == 0) return 0;
    if (waitAll) {
        for (uint32_t i = 0; i < n; i++) win_WaitForSingleObject(hs[i], ms);
        return 0;
    }
    return win_WaitForSingleObject(hs[0], ms);
}

/* Thread Creation (with per-thread Windows TEB + TLS initialization!) */
typedef struct {
    uint32_t (*fn)(void *);
    void *param;
    WIN_HANDLE_OBJ *obj;
} THREAD_START_ARG;

static void *win_thread_trampoline(void *raw) {
    THREAD_START_ARG *arg = (THREAD_START_ARG *)raw;
    uint32_t (*fn)(void *) = arg->fn;
    void *param = arg->param;
    WIN_HANDLE_OBJ *obj = arg->obj;
    free(arg);

    win_teb_init_thread();
    uint32_t rc = fn(param);
    obj->exit_code = rc;
    obj->finished = true;
    return NULL;
}

static void *win_CreateThread(void *sa, size_t stack_sz, uint32_t (*fn)(void *),
                              void *param, uint32_t flags, uint32_t *tid_out) {
    (void)sa; (void)flags;
    WIN_HANDLE_OBJ *o = NULL;
    void *h = handle_alloc(HT_THREAD, &o);
    THREAD_START_ARG *arg = malloc(sizeof(*arg));
    arg->fn = fn; arg->param = param; arg->obj = o;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    if (stack_sz < 4 * 1024 * 1024) stack_sz = 4 * 1024 * 1024; /* 4MB generous stack for compiler */
    pthread_attr_setstacksize(&attr, stack_sz);
    if (pthread_create(&o->tid, &attr, win_thread_trampoline, arg) != 0) {
        pthread_attr_destroy(&attr);
        free(arg);
        win_CloseHandle(h);
        return NULL;
    }
    pthread_attr_destroy(&attr);
    if (tid_out) *tid_out = (uint32_t)(uintptr_t)o->tid;
    return h;
}
static uint32_t win_ResumeThread(void *h) { (void)h; return 0; }
static int32_t  win_SetThreadPriority(void *h, int32_t p) { (void)h; (void)p; return 1; }
static int32_t  win_GetExitCodeThread(void *h, uint32_t *code) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_THREAD) return 0;
    if (code) *code = o->finished ? o->exit_code : 259 /* STILL_ACTIVE */;
    return 1;
}
static void win_ExitThread(uint32_t code) { (void)code; pthread_exit(NULL); }
static void win_FreeLibraryAndExitThread(void *m, uint32_t code) { (void)m; (void)code; pthread_exit(NULL); }
static void win_Sleep(uint32_t ms) { usleep((useconds_t)ms * 1000u); }
static int32_t win_SwitchToThread(void) { sched_yield(); return 1; }
static uint32_t win_QueueUserAPC(void *fn, void *th, uintptr_t data) { (void)fn; (void)th; (void)data; return 1; }

/* Threadpool Work (execute synchronously or in worker — sync is clean & deterministic!) */
typedef void (*PTP_WORK_CALLBACK)(void *Instance, void *Context, void *Work);
typedef struct { PTP_WORK_CALLBACK cb; void *ctx; } WIN_TP_WORK;

static void *win_CreateThreadpoolWork(PTP_WORK_CALLBACK cb, void *ctx, void *env) {
    (void)env;
    WIN_TP_WORK *w = malloc(sizeof(*w));
    w->cb = cb; w->ctx = ctx;
    return w;
}
static void win_SubmitThreadpoolWork(WIN_TP_WORK *w) {
    if (w && w->cb) w->cb(NULL, w->ctx, w);
}
static void win_CloseThreadpoolWork(WIN_TP_WORK *w) { free(w); }

/* ============================================================================
 * Modules / Libraries / Resources / FormatMessage
 * ============================================================================ */
static struct { const char *name; uintptr_t handle; } g_fake_mods[] = {
    { "kernel32.dll", 0x7FFF00010000ULL },
    { "kernelbase.dll", 0x7FFF00020000ULL },
    { "ntdll.dll", 0x7FFF00030000ULL },
    { "advapi32.dll", 0x7FFF00040000ULL },
    { "ole32.dll", 0x7FFF00050000ULL },
    { "user32.dll", 0x7FFF00060000ULL },
    { "shlwapi.dll", 0x7FFF00070000ULL },
    { "psapi.dll", 0x7FFF00080000ULL },
    { "bcrypt.dll", 0x7FFF00090000ULL },
    { "version.dll", 0x7FFF000A0000ULL },
    { "tbbmalloc.dll", 0x7FFF000B0000ULL },
    { "msvcp140_atomic_wait.dll", 0x7FFF000C0000ULL },
    { "mspdbcore.dll", 0x7FFF000E0000ULL },
    { "mspdb140.dll", 0x7FFF000F0000ULL },
    { "msobj140.dll", 0x7FFF00100000ULL },
    { "oleaut32.dll", 0x7FFF00150000ULL },
    { "riched32.dll", 0x7FFF00180000ULL },
    { "powrprof.dll", 0x7FFF001C0000ULL },
    { "imm32.dll",    0x7FFF001D0000ULL },
    { "mpr.dll",      0x7FFF001E0000ULL },
};

void *win32_get_fake_module_handle(const char *dll_lower) {
    if (strncmp(dll_lower, "api-ms-win-core-", 16) == 0 ||
        strncmp(dll_lower, "api-ms-win-security-", 20) == 0 ||
        strncmp(dll_lower, "api-ms-win-eventing-", 20) == 0 ||
        strncmp(dll_lower, "ext-ms-", 7) == 0) {
        return (void *)g_fake_mods[0].handle; /* kernel32.dll shim */
    }
    for (size_t i = 0; i < sizeof(g_fake_mods)/sizeof(g_fake_mods[0]); i++) {
        if (strcmp(g_fake_mods[i].name, dll_lower) == 0)
            return (void *)g_fake_mods[i].handle;
    }
    return NULL;
}

const char *win32_fake_module_name(void *hmod) {
    uintptr_t v = (uintptr_t)hmod;
    for (size_t i = 0; i < sizeof(g_fake_mods)/sizeof(g_fake_mods[0]); i++) {
        if (g_fake_mods[i].handle == v) return g_fake_mods[i].name;
    }
    return NULL;
}

static void *load_lib_common(const char *path_or_name, uint32_t flags) {
    char p[PATH_MAX];
    winpath_a_to_posix(path_or_name, p, sizeof(p));
    if (g_verbose) {
        fprintf(stderr, "[msvc] LoadLibrary('%s' -> '%s', flags=0x%x)\n", path_or_name, p, flags);
    }
    /* Check fake system DLLs */
    const char *base = strrchr(p, '/');
    base = base ? base + 1 : p;
    char low[260];
    size_t i = 0;
    for (; i + 1 < sizeof(low) && base[i]; i++) low[i] = (char)tolower((unsigned char)base[i]);
    low[i] = '\0';
    if (!strchr(low, '.')) strcat(low, ".dll");

    void *fake = win32_get_fake_module_handle(low);
    if (fake) return fake;

    bool datafile = (flags & 0x02 /* LOAD_LIBRARY_AS_DATAFILE */) != 0 ||
                    (flags & 0x40 /* LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE */) != 0 ||
                    (flags & 0x20 /* LOAD_LIBRARY_AS_IMAGE_RESOURCE */) != 0;
    PE_MODULE *m = pe_load_module(p, datafile);
    if (!m) m = pe_load_module(low, datafile);
    if (!m) { set_last_error(126 /* ERROR_MOD_NOT_FOUND */); return NULL; }
    return datafile ? (void *)((uintptr_t)m->base | 1u) : (void *)m->base;
}

static void *win_LoadLibraryExW(const uint16_t *name, void *file, uint32_t flags) {
    (void)file;
    char a[PATH_MAX];
    utf16_to_utf8(name, -1, a, (int)sizeof(a));
    return load_lib_common(a, flags);
}
static void *win_LoadLibraryW(const uint16_t *name) { return win_LoadLibraryExW(name, NULL, 0); }
static void *win_LoadLibraryExA(const char *name, void *file, uint32_t flags) { (void)file; return load_lib_common(name, flags); }
static void *win_LoadLibraryA(const char *name) { return load_lib_common(name, 0); }
static int32_t win_FreeLibrary(void *h) { (void)h; return 1; }
static int32_t win_DisableThreadLibraryCalls(void *h) { (void)h; return 1; }

static void *win_GetModuleHandleW(const uint16_t *name) {
    if (!name) return g_main_module ? g_main_module->base : g_peb.ImageBaseAddress;
    char a[PATH_MAX];
    utf16_to_utf8(name, -1, a, (int)sizeof(a));
    char low[260];
    size_t i = 0;
    for (; i + 1 < sizeof(low) && a[i]; i++) low[i] = (char)tolower((unsigned char)a[i]);
    low[i] = '\0';
    if (!strchr(low, '.')) strcat(low, ".dll");
    void *fake = win32_get_fake_module_handle(low);
    if (fake) return fake;
    PE_MODULE *m = pe_find_module_by_name(low);
    if (m) return m->base;
    set_last_error(126);
    return NULL;
}

static int32_t win_GetModuleHandleExW(uint32_t flags, const uint16_t *name, void **out) {
    if (!out) return 0;
    if (flags & 0x04 /* GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS */) {
        PE_MODULE *m = pe_find_module_by_pc((uint64_t)(uintptr_t)name);
        *out = m ? (void *)m->base : NULL;
        return m != NULL;
    }
    *out = win_GetModuleHandleW(name);
    return *out != NULL;
}


static uint32_t win_GetModuleFileNameW(void *hmod, uint16_t *buf, uint32_t sz) {
    PE_MODULE *m = pe_find_module_by_handle(hmod);
    const char *posix = m ? m->full_path : g_target_exe_posix;
    char wp[PATH_MAX];
    posix_to_winpath_a(posix, wp, sizeof(wp));
    int needed = utf8_to_utf16(wp, -1, NULL, 0);
    if (sz == 0) return 0;
    int copy_n = needed < (int)sz ? needed : (int)sz;
    utf8_to_utf16(wp, -1, buf, copy_n);
    if (copy_n == (int)sz) buf[sz - 1] = 0;
    return (uint32_t)(copy_n - 1);
}

static uint32_t win_GetModuleFileNameA(void *hmod, char *buf, uint32_t sz) {
    PE_MODULE *m = pe_find_module_by_handle(hmod);
    const char *posix = m ? m->full_path : g_target_exe_posix;
    char wp[PATH_MAX];
    posix_to_winpath_a(posix, wp, sizeof(wp));
    size_t len = strlen(wp);
    if (sz == 0) return 0;
    size_t n = len < sz - 1 ? len : sz - 1;
    memcpy(buf, wp, n);
    buf[n] = '\0';
    return (uint32_t)n;
}

static void *win_GetProcAddress(void *hmod, const char *proc) {
    const char *fname = ((uintptr_t)proc > 0xFFFFULL) ? proc : NULL;
    uint16_t ord = fname ? 0 : (uint16_t)(uintptr_t)proc;

    const char *fake_dll = win32_fake_module_name(hmod);
    if (fake_dll) {
        void *p = win32_resolve_import(fake_dll, fname, ord);
        if (!p && (strcmp(fake_dll, "mspdbcore.dll") == 0 || strcmp(fake_dll, "mspdb140.dll") == 0 ||
                   strcmp(fake_dll, "msobj140.dll") == 0)) {
            return (void *)win_asm_ret0;
        }
        return p;
    }
    PE_MODULE *m = pe_find_module_by_handle(hmod);
    if (!m) return NULL;
    return pe_get_proc_address(m, fname, ord);
}

/* Resources & String Table / Message Table (clui.dll!) */
typedef struct { const void *data; uint32_t size; } RSRC_HANDLE;

static void *win_FindResourceW(void *hmod, const uint16_t *lpName, const uint16_t *lpType) {
    PE_MODULE *m = pe_find_module_by_handle(hmod);
    if (!m) { set_last_error(1813); return NULL; }
    const void *data = NULL;
    uint32_t sz = 0;
    if (!pe_find_resource(m, (uint64_t)(uintptr_t)lpType, (uint64_t)(uintptr_t)lpName, &data, &sz)) {
        set_last_error(1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */);
        return NULL;
    }
    RSRC_HANDLE *rh = malloc(sizeof(*rh));
    rh->data = data;
    rh->size = sz;
    return rh;
}


static void *win_LoadResource(void *hmod, void *hResInfo) {
    (void)hmod;
    RSRC_HANDLE *rh = (RSRC_HANDLE *)hResInfo;
    return rh ? (void *)rh->data : NULL;
}

static uint32_t win_SizeofResource(void *hmod, void *hResInfo) {
    (void)hmod;
    RSRC_HANDLE *rh = (RSRC_HANDLE *)hResInfo;
    return rh ? rh->size : 0;
}

static int32_t win_LoadStringW(void *hmod, uint32_t uID, uint16_t *lpBuf, int32_t nBufMax) {
    PE_MODULE *m = pe_find_module_by_handle(hmod);
    if (!m) return 0;
    uint32_t block_id = (uID >> 4) + 1;
    uint32_t idx = uID & 15u;
    const void *data = NULL;
    uint32_t sz = 0;
    if (!pe_find_resource(m, 6 /* RT_STRING */, block_id, &data, &sz))
        return 0;
    const uint16_t *p = (const uint16_t *)data;
    const uint16_t *end = p + sz / 2;
    for (uint32_t i = 0; i < idx && p < end; i++) {
        uint16_t len = *p++;
        p += len;
    }
    if (p >= end) return 0;
    uint16_t slen = *p++;
    if (p + slen > end) slen = (uint16_t)(end - p);
    if (nBufMax == 0) {
        if (lpBuf) *(const uint16_t **)lpBuf = p;
        return slen;
    }
    int32_t cp = slen < (nBufMax - 1) ? slen : (nBufMax - 1);
    if (cp > 0) memcpy(lpBuf, p, (size_t)cp * 2);
    lpBuf[cp] = 0;
    return cp;
}

/* FormatMessageW — supports FORMAT_MESSAGE_FROM_HMODULE (RT_MESSAGETABLE), FROM_STRING, FROM_SYSTEM, ALLOCATE_BUFFER */
static const uint16_t *find_msgtable_entry(PE_MODULE *m, uint32_t msg_id, bool *is_unicode) {
    const void *data = NULL;
    uint32_t sz = 0;
    if (!pe_find_resource(m, 11 /* RT_MESSAGETABLE */, 1, &data, &sz))
        return NULL;
    const uint8_t *base = (const uint8_t *)data;
    uint32_t nblocks = *(const uint32_t *)base;
    for (uint32_t b = 0; b < nblocks; b++) {
        uint32_t lo = *(const uint32_t *)(base + 4 + b * 12);
        uint32_t hi = *(const uint32_t *)(base + 8 + b * 12);
        uint32_t off = *(const uint32_t *)(base + 12 + b * 12);
        if (msg_id >= lo && msg_id <= hi) {
            const uint8_t *ent = base + off;
            for (uint32_t cur = lo; cur < msg_id; cur++) {
                uint16_t elen = *(const uint16_t *)ent;
                if (elen == 0) return NULL;
                ent += elen;
            }
            uint16_t flags = *(const uint16_t *)(ent + 2);
            *is_unicode = (flags & 1) != 0;
            return (const uint16_t *)(ent + 4);
        }
    }
    return NULL;
}

static uint32_t win_FormatMessageW(uint32_t dwFlags, const void *lpSource, uint32_t dwMessageId,
                                   uint32_t dwLanguageId, uint16_t *lpBuffer, uint32_t nSize,
                                   const uint64_t *Arguments) {
    (void)dwLanguageId;
    uint16_t tmpl[4096];
    tmpl[0] = 0;

    if (dwFlags & 0x0400u /* FORMAT_MESSAGE_FROM_STRING */) {
        if (lpSource) {
            size_t l = wlen((const uint16_t *)lpSource);
            if (l >= 4095) l = 4095;
            memcpy(tmpl, lpSource, l * 2);
            tmpl[l] = 0;
        }
    } else if (dwFlags & 0x0800u /* FORMAT_MESSAGE_FROM_HMODULE */) {
        PE_MODULE *m = pe_find_module_by_handle((void *)lpSource);
        if (!m) { set_last_error(317); return 0; }
        bool is_u = false;
        const uint16_t *raw = find_msgtable_entry(m, dwMessageId, &is_u);
        if (!raw) {
            /* Also try StringTable fallback */
            if (win_LoadStringW((void *)lpSource, dwMessageId, tmpl, 4096) == 0) {
                set_last_error(317);
                return 0;
            }
        } else if (is_u) {
            size_t l = wlen(raw);
            if (l >= 4095) l = 4095;
            memcpy(tmpl, raw, l * 2);
            tmpl[l] = 0;
        } else {
            utf8_to_utf16((const char *)raw, -1, tmpl, 4096);
        }
    } else if (dwFlags & 0x1000u /* FORMAT_MESSAGE_FROM_SYSTEM */) {
        char msg[256];
        snprintf(msg, sizeof(msg), "Windows error %u\r\n", dwMessageId);
        utf8_to_utf16(msg, -1, tmpl, 4096);
    }

    uint16_t out[8192];
    size_t o = 0;
    bool ignore_ins = (dwFlags & 0x0200u /* FORMAT_MESSAGE_IGNORE_INSERTS */) != 0;
    for (size_t i = 0; tmpl[i] && o + 2 < 8192; ) {
        if (!ignore_ins && tmpl[i] == '%' && tmpl[i + 1] >= '1' && tmpl[i + 1] <= '9' && Arguments) {
            int idx = (tmpl[i + 1] - '1');
            i += 2;
            const uint16_t *ins = (const uint16_t *)(uintptr_t)Arguments[idx];
            if (ins) {
                for (size_t k = 0; ins[k] && o + 2 < 8192; k++) out[o++] = ins[k];
            }
        } else if (!ignore_ins && tmpl[i] == '%' && tmpl[i + 1] == 'n') {
            out[o++] = '\r'; out[o++] = '\n'; i += 2;
        } else if (!ignore_ins && tmpl[i] == '%' && tmpl[i + 1] == '%') {
            out[o++] = '%'; i += 2;
        } else {
            out[o++] = tmpl[i++];
        }
    }
    out[o] = 0;

    if (dwFlags & 0x0100u /* FORMAT_MESSAGE_ALLOCATE_BUFFER */) {
        uint16_t *alloc = malloc((o + 1) * 2);
        memcpy(alloc, out, (o + 1) * 2);
        *(uint16_t **)lpBuffer = alloc;
        return (uint32_t)o;
    }
    if (!lpBuffer || nSize == 0) return 0;
    size_t cp = o < (size_t)(nSize - 1) ? o : (size_t)(nSize - 1);
    memcpy(lpBuffer, out, cp * 2);
    lpBuffer[cp] = 0;
    return (uint32_t)cp;
}

static uint32_t win_FormatMessageA(uint32_t dwFlags, const void *lpSource, uint32_t dwMessageId,
                                   uint32_t dwLanguageId, char *lpBuffer, uint32_t nSize,
                                   const uint64_t *Arguments) {
    uint16_t *wout = NULL;
    uint32_t wn = win_FormatMessageW((dwFlags & ~0x0100u) | 0x0100u, lpSource, dwMessageId,
                                     dwLanguageId, (uint16_t *)&wout, 0, Arguments);
    if (!wn || !wout) return 0;
    char tmp[8192];
    int an = utf16_to_utf8(wout, (int)wn, tmp, (int)sizeof(tmp) - 1);
    free(wout);
    tmp[an] = '\0';
    if (dwFlags & 0x0100u) {
        char *alloc = strdup(tmp);
        *(char **)lpBuffer = alloc;
        return (uint32_t)an;
    }
    if (!lpBuffer || nSize == 0) return 0;
    uint32_t cp = (uint32_t)an < nSize - 1 ? (uint32_t)an : nSize - 1;
    memcpy(lpBuffer, tmp, cp);
    lpBuffer[cp] = '\0';
    return cp;
}

/* ============================================================================
 * Codepages / Strings / Locales
 * ============================================================================ */
static int32_t  win_IsValidCodePage(uint32_t cp) { return (cp == 65001 || cp == 1252 || cp == 437 || cp == 20127) ? 1 : 1; }
static uint32_t win_GetUserDefaultLCID(void) { return 0x0409; /* en-US */ }
static int32_t  win_IsValidLocale(uint32_t lcid, uint32_t fl) { (void)lcid; (void)fl; return 1; }

typedef struct { uint32_t MaxCharSize; uint8_t DefaultChar[2]; uint8_t LeadByte[12]; } WIN_CPINFO;
static int32_t win_GetCPInfo(uint32_t cp, WIN_CPINFO *info) {
    if (!info) return 0;
    memset(info, 0, sizeof(*info));
    info->MaxCharSize = (cp == 65001) ? 4 : 1;
    info->DefaultChar[0] = '?';
    return 1;
}

static int32_t win_MultiByteToWideChar(uint32_t cp, uint32_t flags, const char *mb, int32_t cbm,
                                       uint16_t *wc, int32_t cch) {
    (void)cp; (void)flags;
    return utf8_to_utf16(mb, cbm, wc, cch);
}

static int32_t win_WideCharToMultiByte(uint32_t cp, uint32_t flags, const uint16_t *wc, int32_t cch,
                                       char *mb, int32_t cbm, const char *defc, int32_t *used) {
    (void)cp; (void)flags; (void)defc;
    if (used) *used = 0;
    return utf16_to_utf8(wc, cch, mb, cbm);
}

static int32_t win_CompareStringW(uint32_t lcid, uint32_t flags, const uint16_t *s1, int32_t n1,
                                  const uint16_t *s2, int32_t n2) {
    (void)lcid;
    bool ci = (flags & 1 /* NORM_IGNORECASE */) != 0;
    size_t l1 = (n1 < 0) ? wlen(s1) : (size_t)n1;
    size_t l2 = (n2 < 0) ? wlen(s2) : (size_t)n2;
    size_t m = l1 < l2 ? l1 : l2;
    for (size_t i = 0; i < m; i++) {
        uint16_t a = s1[i], b = s2[i];
        if (ci) {
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
        }
        if (a < b) return 1; /* CSTR_LESS_THAN */
        if (a > b) return 3; /* CSTR_GREATER_THAN */
    }
    if (l1 < l2) return 1;
    if (l1 > l2) return 3;
    return 2; /* CSTR_EQUAL */
}

static int32_t win_CompareStringEx(const uint16_t *loc, uint32_t fl, const uint16_t *s1, int32_t n1,
                                   const uint16_t *s2, int32_t n2, void *v, void *r, uintptr_t p) {
    (void)loc; (void)v; (void)r; (void)p;
    return win_CompareStringW(0, fl, s1, n1, s2, n2);
}

static int32_t win_LCMapStringW(uint32_t lcid, uint32_t fl, const uint16_t *src, int32_t csrc,
                                uint16_t *dst, int32_t cdst) {
    (void)lcid;
    int len = (csrc < 0) ? (int)wlen(src) + 1 : csrc;
    if (cdst == 0) return len;
    int n = len < cdst ? len : cdst;
    for (int i = 0; i < n; i++) {
        uint16_t c = src[i];
        if ((fl & 0x100 /* LCMAP_LOWERCASE */) && c >= 'A' && c <= 'Z') c += 32;
        else if ((fl & 0x200 /* LCMAP_UPPERCASE */) && c >= 'a' && c <= 'z') c -= 32;
        dst[i] = c;
    }
    return n;
}

static int32_t win_LCMapStringEx(const uint16_t *loc, uint32_t fl, const uint16_t *src, int32_t csrc,
                                 uint16_t *dst, int32_t cdst, void *v, void *r, uintptr_t p) {
    (void)loc; (void)v; (void)r; (void)p;
    return win_LCMapStringW(0, fl, src, csrc, dst, cdst);
}

static int32_t win_GetStringTypeW(uint32_t info_type, const uint16_t *src, int32_t csrc, uint16_t *out) {
    int len = (csrc < 0) ? (int)wlen(src) + 1 : csrc;
    for (int i = 0; i < len; i++) {
        uint16_t c = src[i], t = 0;
        if (info_type == 1 /* CT_CTYPE1 */) {
            if (c >= 'A' && c <= 'Z') t |= 0x0001 | 0x0100;
            if (c >= 'a' && c <= 'z') t |= 0x0002 | 0x0100;
            if (c >= '0' && c <= '9') t |= 0x0004 | 0x0080;
            if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) t |= 0x0080;
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f') t |= 0x0008;
            if (c == ' ' || c == '\t') t |= 0x0040;
            if (c < 0x20 || c == 0x7F) t |= 0x0020;
            if (c > 0x20 && c < 0x7F && !(t & 0x0107)) t |= 0x0010;
        }
        out[i] = t;
    }
    return 1;
}

static int32_t win_GetLocaleInfoW(uint32_t lcid, uint32_t lctype, uint16_t *buf, int32_t cch) {
    (void)lcid;
    uint32_t base = lctype & 0xFFFFu;
    const char *s = "";
    switch (base) {
        case 0x0001: s = "ENU"; break;
        case 0x0002: s = "English (United States)"; break;
        case 0x000B: s = "1252"; break;
        case 0x000E: s = "."; break;
        case 0x000F: s = ","; break;
        case 0x0014: s = "$"; break;
        case 0x0059: s = "en"; break;
        case 0x005A: s = "US"; break;
        case 0x005C: s = "en-US"; break;
        case 0x1004: s = "65001"; break;
        default: s = "en-US"; break;
    }
    if (lctype & 0x20000000u /* LOCALE_RETURN_NUMBER */) {
        if (buf && cch >= 2) *(uint32_t *)buf = (uint32_t)atoi(s);
        return 2;
    }
    int n = utf8_to_utf16(s, -1, NULL, 0);
    if (cch == 0) return n;
    return utf8_to_utf16(s, -1, buf, cch);
}

static int32_t win_GetLocaleInfoEx(const uint16_t *loc, uint32_t lctype, uint16_t *buf, int32_t cch) {
    (void)loc;
    return win_GetLocaleInfoW(0x0409, lctype, buf, cch);
}

static int32_t win_GetThreadPreferredUILanguages(uint32_t flags, uint32_t *nlangs, uint16_t *buf, uint32_t *sz) {
    if (g_verbose) {
        fprintf(stderr, "[msvc] GetThreadPreferredUILanguages(flags=0x%x, buf=%p, sz=%u)\n", flags, (void*)buf, sz ? *sz : 0);
    }
    const uint16_t en[] = {'e','n','-','U','S',0,0};
    const uint16_t id[] = {'0','4','0','9',0,0};
    const uint16_t *src = (flags & 0x04) ? id : en;
    uint32_t need = (flags & 0x04) ? 6 : 7;
    if (nlangs) *nlangs = 1;
    if (!buf || !sz || *sz < need) {
        if (sz) *sz = need;
        /* When buf == NULL and *sz == 0, Windows returns TRUE (1) with required size in *sz! */
        if (!buf && sz) return 1;
        set_last_error(122);
        return 0;
    }
    memcpy(buf, src, need * 2);
    *sz = need;
    return 1;
}
static int32_t win_SetThreadPreferredUILanguages(uint32_t f, const uint16_t *b, uint32_t *n) {
    (void)f; (void)b; if (n) *n = 1; return 1;
}
static int32_t win_EnumSystemLocalesW(void *cb, uint32_t fl) { (void)cb; (void)fl; return 1; }
static int32_t win_lstrcmpiW(const uint16_t *a, const uint16_t *b) { return win_CompareStringW(0, 1, a, -1, b, -1) - 2; }

/* ============================================================================
 * Time, Performance Counters, System Info
 * ============================================================================ */

static void win_GetSystemTimeAsFileTime(uint64_t *ft) { if (ft) *ft = now_filetime(); }
static void win_GetSystemTimePreciseAsFileTime(uint64_t *ft) { if (ft) *ft = now_filetime(); }

static void win_GetSystemTime(WIN_SYSTEMTIME *st) {
    struct timeval tv; gettimeofday(&tv, NULL);
    struct tm tmv; gmtime_r(&tv.tv_sec, &tmv);
    tm_to_systemtime(&tmv, (uint16_t)(tv.tv_usec / 1000), st);
}
static void win_GetLocalTime(WIN_SYSTEMTIME *st) {
    struct timeval tv; gettimeofday(&tv, NULL);
    struct tm tmv; localtime_r(&tv.tv_sec, &tmv);
    tm_to_systemtime(&tmv, (uint16_t)(tv.tv_usec / 1000), st);
}
static int32_t win_SetLocalTime(const WIN_SYSTEMTIME *st) { (void)st; return 0; }

static int32_t win_FileTimeToSystemTime(const uint64_t *ft, WIN_SYSTEMTIME *st) {
    uint64_t v = *ft;
    time_t sec = (v > EPOCH_DIFF_100NS) ? (time_t)((v - EPOCH_DIFF_100NS) / 10000000ULL) : 0;
    uint16_t ms = (uint16_t)(((v - EPOCH_DIFF_100NS) / 10000ULL) % 1000ULL);
    struct tm tmv; gmtime_r(&sec, &tmv);
    tm_to_systemtime(&tmv, ms, st);
    return 1;
}
static int32_t win_SystemTimeToFileTime(const WIN_SYSTEMTIME *st, uint64_t *ft) {
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = st->wYear - 1900; tmv.tm_mon = st->wMonth - 1; tmv.tm_mday = st->wDay;
    tmv.tm_hour = st->wHour; tmv.tm_min = st->wMinute; tmv.tm_sec = st->wSecond;
    time_t sec = timegm(&tmv);
    *ft = ((uint64_t)sec * 10000000ULL) + ((uint64_t)st->wMilliseconds * 10000ULL) + EPOCH_DIFF_100NS;
    return 1;
}
static int32_t win_SystemTimeToTzSpecificLocalTime(const void *tz, const WIN_SYSTEMTIME *utc, WIN_SYSTEMTIME *loc) {
    (void)tz; *loc = *utc; return 1;
}
static int32_t win_TzSpecificLocalTimeToSystemTime(const void *tz, const WIN_SYSTEMTIME *loc, WIN_SYSTEMTIME *utc) {
    (void)tz; *utc = *loc; return 1;
}
static uint32_t win_GetTimeZoneInformation(void *tzi) {
    if (tzi) memset(tzi, 0, 172);
    return 0; /* TIME_ZONE_ID_UNKNOWN (UTC) */
}
static int32_t win_GetDateFormatW(uint32_t l, uint32_t f, const WIN_SYSTEMTIME *st, const uint16_t *fmt, uint16_t *out, int32_t cch) {
    (void)l; (void)f; (void)fmt;
    WIN_SYSTEMTIME cur;
    if (!st) { win_GetLocalTime(&cur); st = &cur; }
    char s[64];
    snprintf(s, sizeof(s), "%02u/%02u/%04u", st->wMonth, st->wDay, st->wYear);
    return utf8_to_utf16(s, -1, out, cch);
}
static int32_t win_GetTimeFormatW(uint32_t l, uint32_t f, const WIN_SYSTEMTIME *st, const uint16_t *fmt, uint16_t *out, int32_t cch) {
    (void)l; (void)f; (void)fmt;
    WIN_SYSTEMTIME cur;
    if (!st) { win_GetLocalTime(&cur); st = &cur; }
    char s[64];
    snprintf(s, sizeof(s), "%02u:%02u:%02u", st->wHour, st->wMinute, st->wSecond);
    return utf8_to_utf16(s, -1, out, cch);
}

typedef struct {
    uint16_t wProcessorArchitecture;
    uint16_t wReserved;
    uint32_t dwPageSize;
    void    *lpMinimumApplicationAddress;
    void    *lpMaximumApplicationAddress;
    uintptr_t dwActiveProcessorMask;
    uint32_t dwNumberOfProcessors;
    uint32_t dwProcessorType;
    uint32_t dwAllocationGranularity;
    uint16_t wProcessorLevel;
    uint16_t wProcessorRevision;
} WIN_SYSTEM_INFO;

static void win_GetSystemInfo(WIN_SYSTEM_INFO *si) {
    if (!si) return;
    memset(si, 0, sizeof(*si));
    si->wProcessorArchitecture = 12; /* PROCESSOR_ARCHITECTURE_ARM64 */
    si->dwPageSize = 4096;
    si->lpMinimumApplicationAddress = (void *)0x10000ULL;
    si->lpMaximumApplicationAddress = (void *)0x7FFFFFFEFFFFULL;
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) ncpu = 4;
    si->dwNumberOfProcessors = (uint32_t)ncpu;
    si->dwActiveProcessorMask = (1ULL << (ncpu < 64 ? ncpu : 63)) - 1;
    si->dwAllocationGranularity = 65536;
}
static void win_GetNativeSystemInfo(WIN_SYSTEM_INFO *si) { win_GetSystemInfo(si); }

typedef struct {
    uint32_t dwLength, dwMemoryLoad;
    uint64_t ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile;
    uint64_t ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
} WIN_MEMORYSTATUSEX;

static int32_t win_GlobalMemoryStatusEx(WIN_MEMORYSTATUSEX *ms) {
    if (!ms) return 0;
    uint64_t mem = 16ULL * 1024 * 1024 * 1024;
    size_t sz = sizeof(mem);
    sysctlbyname("hw.memsize", &mem, &sz, NULL, 0);
    ms->dwMemoryLoad = 40;
    ms->ullTotalPhys = mem;
    ms->ullAvailPhys = mem / 2;
    ms->ullTotalPageFile = mem * 2;
    ms->ullAvailPageFile = mem;
    ms->ullTotalVirtual = 128ULL * 1024 * 1024 * 1024;
    ms->ullAvailVirtual = 120ULL * 1024 * 1024 * 1024;
    ms->ullAvailExtendedVirtual = 0;
    return 1;
}

static int32_t win_GetComputerNameW(uint16_t *buf, uint32_t *sz) {
    char host[256] = "macos-arm64";
    gethostname(host, sizeof(host));
    int n = utf8_to_utf16(host, -1, buf, (int)*sz);
    *sz = (uint32_t)(n > 0 ? n - 1 : 0);
    return 1;
}
extern uint8_t *g_kuser_shared_data;
static int32_t win_IsProcessorFeaturePresent(uint32_t feat) {
    if (g_kuser_shared_data && feat < 64) {
        if (g_kuser_shared_data[0x274 + feat]) return 1;
    }
    /* Baseline x64 SSE / SSE2 features (6=PF_XMMI, 10=PF_XMMI64, 14=PF_COMPARE_EXCHANGE128) */
    if (feat == 6 || feat == 10 || feat == 14) return 1;
    return 0;
}

/* OLEAUT32 BSTR helpers (imported by ordinal #2 / #4 / #6 / #7!) */
static uint16_t *win_SysAllocStringLen(const uint16_t *psz, uint32_t cch) {
    uint8_t *raw = calloc(1, 4 + ((size_t)cch + 1) * 2);
    if (!raw) return NULL;
    *(uint32_t *)raw = cch * 2;
    uint16_t *bstr = (uint16_t *)(raw + 4);
    if (psz && cch) memcpy(bstr, psz, (size_t)cch * 2);
    bstr[cch] = 0;
    return bstr;
}
static uint16_t *win_SysAllocString(const uint16_t *psz) {
    if (!psz) return NULL;
    uint32_t n = 0;
    while (psz[n]) n++;
    return win_SysAllocStringLen(psz, n);
}
static void win_SysFreeString(uint16_t *bstr) {
    if (!bstr) return;
    free(((uint8_t *)bstr) - 4);
}
static uint32_t win_SysStringLen(const uint16_t *bstr) {
    if (!bstr) return 0;
    return (*(const uint32_t *)(((const uint8_t *)bstr) - 4)) / 2;
}

static int32_t win_RegCreateKeyExW(void *hk, const uint16_t *sub, uint32_t r, uint16_t *cls,
                                   uint32_t opt, uint32_t sam, void *sa, void **out, uint32_t *disp) {
    (void)hk; (void)sub; (void)r; (void)cls; (void)opt; (void)sam; (void)sa;
    if (out) *out = (void *)0x52454700ULL;
    if (disp) *disp = 1;
    return 0; /* ERROR_SUCCESS */
}

static int32_t win_MessageBoxW(void *hwnd, const uint16_t *text, const uint16_t *caption, uint32_t type) {
    (void)hwnd; (void)type;
    char t[1024] = {0}, c[256] = {0};
    if (text) utf16_to_utf8(text, -1, t, sizeof(t));
    if (caption) utf16_to_utf8(caption, -1, c, sizeof(c));
    fprintf(stderr, "[Win32 MessageBox] %s: %s\n", c[0] ? c : "Message", t);
    return 1; /* IDOK */
}
static int32_t win_MessageBoxA(void *hwnd, const char *text, const char *caption, uint32_t type) {
    (void)hwnd; (void)type;
    fprintf(stderr, "[Win32 MessageBox] %s: %s\n", caption ? caption : "Message", text ? text : "");
    return 1; /* IDOK */
}
static uint64_t win_VerSetConditionMask(uint64_t m, uint32_t t, uint8_t c) { (void)m; (void)t; (void)c; return 0; }
static int32_t  win_VerifyVersionInfoW(void *v, uint32_t m, uint64_t c) { (void)v; (void)m; (void)c; return 1; }
static int32_t  win_SetProcessWorkingSetSize(void *p, size_t a, size_t b) { (void)p; (void)a; (void)b; return 1; }
static void    *win_OpenProcess(uint32_t a, int32_t i, uint32_t pid) { (void)a; (void)i; (void)pid; return NULL; }
static void    *win_CreateToolhelp32Snapshot(uint32_t f, uint32_t p) { (void)f; (void)p; return (void *)(intptr_t)-1; }
static int32_t  win_Process32FirstW(void *h, void *e) { (void)h; (void)e; return 0; }
static int32_t  win_Process32NextW(void *h, void *e) { (void)h; (void)e; return 0; }

/* ============================================================================
 * CreateProcessW — Re-invokes msvc for child Windows ARM64 tools (link.exe, etc.)!
 * ============================================================================ */
typedef struct { void *hProcess; void *hThread; uint32_t dwProcessId; uint32_t dwThreadId; } WIN_PROCESS_INFO;

static int split_win_cmdline(const char *cmd, char **argv, int max_args) {
    int argc = 0;
    const char *p = cmd;
    while (*p && argc < max_args - 1) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        char buf[4096];
        size_t o = 0;
        bool in_q = false;
        while (*p && (in_q || (*p != ' ' && *p != '\t'))) {
            if (*p == '"') { in_q = !in_q; p++; }
            else if (*p == '\\' && p[1] == '"') { if (o + 1 < sizeof(buf)) buf[o++] = '"'; p += 2; }
            else { if (o + 1 < sizeof(buf)) buf[o++] = *p; p++; }
        }
        buf[o] = '\0';
        argv[argc++] = strdup(buf);
    }
    argv[argc] = NULL;
    return argc;
}

static int32_t win_CreateProcessW(const uint16_t *app, uint16_t *cmdline, void *pa, void *ta,
                                  int32_t inh, uint32_t flags, void *env, const uint16_t *cwd,
                                  WIN_STARTUPINFOW *si, WIN_PROCESS_INFO *pi) {
    (void)pa; (void)ta; (void)inh; (void)flags; (void)env; (void)cwd;
    char acmd[32768] = {0}, aapp[PATH_MAX] = {0};
    if (app) winpath_w_to_posix(app, aapp, sizeof(aapp));
    if (cmdline) utf16_to_utf8(cmdline, -1, acmd, (int)sizeof(acmd));

    char *parsed[256];
    int n = split_win_cmdline(acmd, parsed, 250);
    if (!aapp[0] && n > 0) {
        winpath_a_to_posix(parsed[0], aapp, sizeof(aapp));
    }
    /* Resolve exe relative to g_exe_dir if not found directly */
    struct stat st;
    if (stat(aapp, &st) != 0) {
        const char *bn = strrchr(aapp, '/');
        bn = bn ? bn + 1 : aapp;
        char cand[PATH_MAX];
        snprintf(cand, sizeof(cand), "%s/%s", g_exe_dir, bn);
        if (stat(cand, &st) == 0) snprintf(aapp, sizeof(aapp), "%s", cand);
    }

    if (g_verbose) {
        fprintf(stderr, "[msvc] CreateProcessW: %s (cmd=%s)\n", aapp, acmd);
    }

    /* Build argv:
     *   If child is link.exe -> route to our built-in native PE32+ COFF linker (--internal-link)!
     *   Otherwise -> execute Windows ARM64 PE directly (--exec). */
    const char *bn_app = strrchr(aapp, '/');
    bn_app = bn_app ? bn_app + 1 : aapp;
    bool use_builtin_linker = (strcasecmp(bn_app, "link.exe") == 0 || strcasecmp(bn_app, "link") == 0);

    char *spawn_argv[262];
    int sa_idx = 0;
    spawn_argv[sa_idx++] = g_self_path;
    if (use_builtin_linker) {
        spawn_argv[sa_idx++] = "--internal-link";
    } else {
        spawn_argv[sa_idx++] = "--exec";
        spawn_argv[sa_idx++] = aapp;
    }
    for (int i = 1; i < n; i++) spawn_argv[sa_idx++] = parsed[i];
    spawn_argv[sa_idx] = NULL;

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (si && (si->dwFlags & 0x100 /* STARTF_USESTDHANDLES */)) {
        WIN_HANDLE_OBJ *hi = handle_get(si->hStdInput);
        WIN_HANDLE_OBJ *ho = handle_get(si->hStdOutput);
        WIN_HANDLE_OBJ *he = handle_get(si->hStdError);
        if (hi && hi->fd >= 0) posix_spawn_file_actions_adddup2(&fa, hi->fd, 0);
        if (ho && ho->fd >= 0) posix_spawn_file_actions_adddup2(&fa, ho->fd, 1);
        if (he && he->fd >= 0) posix_spawn_file_actions_adddup2(&fa, he->fd, 2);
    }

    pid_t pid = 0;
    int rc = posix_spawn(&pid, g_self_path, &fa, NULL, spawn_argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    for (int i = 0; i < n; i++) free(parsed[i]);

    if (rc != 0) { set_last_error(errno_to_winerr(rc)); return 0; }

    WIN_HANDLE_OBJ *po = NULL;
    void *hp = handle_alloc(HT_PROCESS, &po);
    po->pid = pid;
    if (pi) {
        pi->hProcess = hp;
        pi->hThread  = hp;
        pi->dwProcessId = (uint32_t)pid;
        pi->dwThreadId  = (uint32_t)pid;
    }
    return 1;
}

static int32_t win_GetExitCodeProcess(void *h, uint32_t *code) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_PROCESS) return 0;
    if (!o->finished && o->pid > 0) {
        int st = 0;
        pid_t r = waitpid(o->pid, &st, WNOHANG);
        if (r == o->pid) {
            o->exit_code = WIFEXITED(st) ? (uint32_t)WEXITSTATUS(st) : 1;
            o->finished = true;
        }
    }
    if (code) *code = o->finished ? o->exit_code : 259;
    return 1;
}

/* ============================================================================
 * ntdll.dll (8 functions used by c1.dll / c1xx.dll for fast header lookup!)
 * ============================================================================ */
typedef struct {
    uint32_t Length;
    uint32_t _pad0;
    void    *RootDirectory;
    UNICODE_STRING *ObjectName;
    uint32_t Attributes;
    uint32_t _pad1;
    void    *SecurityDescriptor;
    void    *SecurityQualityOfService;
} NT_OBJECT_ATTRIBUTES;

typedef struct {
    union { int32_t Status; void *Pointer; };
    uintptr_t Information;
} NT_IO_STATUS_BLOCK;

static void nt_obj_to_posix(const NT_OBJECT_ATTRIBUTES *oa, char *out, size_t out_sz) {
    char rel[PATH_MAX] = {0};
    if (oa && oa->ObjectName && oa->ObjectName->Buffer && oa->ObjectName->Length > 0) {
        uint16_t tmp[PATH_MAX];
        size_t n = oa->ObjectName->Length / 2;
        if (n >= PATH_MAX) n = PATH_MAX - 1;
        memcpy(tmp, oa->ObjectName->Buffer, n * 2);
        tmp[n] = 0;
        winpath_w_to_posix(tmp, rel, sizeof(rel));
    }
    if (oa && oa->RootDirectory) {
        WIN_HANDLE_OBJ *ro = handle_get(oa->RootDirectory);
        if (ro && ro->path[0]) {
            snprintf(out, out_sz, "%s/%s", ro->path, rel[0] == '/' ? rel + 1 : rel);
            return;
        }
    }
    snprintf(out, out_sz, "%s", rel);
}

static int32_t win_NtClose(void *h) { win_CloseHandle(h); return 0; }

static int32_t win_NtCreateFile(void **FileHandle, uint32_t DesiredAccess, NT_OBJECT_ATTRIBUTES *oa,
                                NT_IO_STATUS_BLOCK *iosb, int64_t *AllocSz, uint32_t FileAttr,
                                uint32_t ShareAccess, uint32_t CreateDisp, uint32_t CreateOpts,
                                void *EaBuf, uint32_t EaLen) {
    (void)AllocSz; (void)FileAttr; (void)ShareAccess; (void)CreateOpts; (void)EaBuf; (void)EaLen;
    char p[PATH_MAX];
    nt_obj_to_posix(oa, p, sizeof(p));
    if (g_verbose) {
        fprintf(stderr, "[msvc] NtCreateFile('%s', acc=0x%x disp=%u)\n", p, DesiredAccess, CreateDisp);
    }
    int flags = O_RDONLY;
    if (DesiredAccess & (0x40000000u | 0x00000002u)) flags = O_RDWR;
    if (CreateDisp == 2 || CreateDisp == 5) flags |= O_CREAT | O_TRUNC;
    else if (CreateDisp == 3) flags |= O_CREAT;
    int fd = open(p, flags, 0666);
    if (fd < 0) {
        if (iosb) { iosb->Status = (int32_t)0xC0000034u; iosb->Information = 0; }
        return (int32_t)0xC0000034u; /* STATUS_OBJECT_NAME_NOT_FOUND */
    }
    WIN_HANDLE_OBJ *o = NULL;
    *FileHandle = handle_alloc(HT_FILE, &o);
    o->fd = fd; o->close_fd = true;
    snprintf(o->path, sizeof(o->path), "%s", p);
    if (iosb) { iosb->Status = 0; iosb->Information = 1; }
    return 0;
}

static int32_t win_NtQueryFullAttributesFile(NT_OBJECT_ATTRIBUTES *oa, void *info) {
    char p[PATH_MAX];
    nt_obj_to_posix(oa, p, sizeof(p));
    struct stat st;
    if (stat(p, &st) != 0) return (int32_t)0xC0000034u;
    if (info) {
        /* FILE_NETWORK_OPEN_INFORMATION (56 bytes) */
        uint32_t *u = (uint32_t *)info;
        memset(info, 0, 56);
        timespec_to_filetime(st.st_ctimespec, &u[0], &u[1]);
        timespec_to_filetime(st.st_atimespec, &u[2], &u[3]);
        timespec_to_filetime(st.st_mtimespec, &u[4], &u[5]);
        timespec_to_filetime(st.st_ctimespec, &u[6], &u[7]);
        *(int64_t *)((uint8_t *)info + 32) = (int64_t)st.st_blocks * 512;
        *(int64_t *)((uint8_t *)info + 40) = (int64_t)st.st_size;
        u[12] = stat_to_winattr(&st);
    }
    return 0;
}

static int32_t win_NtQueryInformationFile(void *h, NT_IO_STATUS_BLOCK *iosb, void *info, uint32_t len, uint32_t cls) {
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || o->fd < 0) {
        if (iosb) { iosb->Status = (int32_t)0xC0000008u; iosb->Information = 0; }
        return (int32_t)0xC0000008u;
    }
    struct stat st;
    if (fstat(o->fd, &st) != 0) {
        if (iosb) { iosb->Status = (int32_t)0xC0000001u; iosb->Information = 0; }
        return (int32_t)0xC0000001u;
    }
    if (cls == 4 /* FileBasicInformation */ && len >= 40) {
        memset(info, 0, 40);
        uint32_t *u = (uint32_t *)info;
        timespec_to_filetime(st.st_ctimespec, &u[0], &u[1]);
        timespec_to_filetime(st.st_atimespec, &u[2], &u[3]);
        timespec_to_filetime(st.st_mtimespec, &u[4], &u[5]);
        timespec_to_filetime(st.st_ctimespec, &u[6], &u[7]);
        u[8] = stat_to_winattr(&st);
        if (iosb) { iosb->Status = 0; iosb->Information = 40; }
        return 0;
    }
    if (cls == 5 /* FileStandardInformation */ && len >= 24) {
        memset(info, 0, 24);
        *(int64_t *)((uint8_t *)info + 0) = (int64_t)st.st_blocks * 512;
        *(int64_t *)((uint8_t *)info + 8) = (int64_t)st.st_size;
        *(uint32_t *)((uint8_t *)info + 16) = (uint32_t)st.st_nlink;
        ((uint8_t *)info)[20] = o->delete_on_close ? 1 : 0;
        ((uint8_t *)info)[21] = S_ISDIR(st.st_mode) ? 1 : 0;
        if (iosb) { iosb->Status = 0; iosb->Information = 24; }
        return 0;
    }
    if (cls == 6 /* FileInternalInformation */ && len >= 8) {
        *(uint64_t *)info = (uint64_t)st.st_ino;
        if (iosb) { iosb->Status = 0; iosb->Information = 8; }
        return 0;
    }
    if (cls == 9 /* FileNameInformation */ && len >= 8) {
        char wp[PATH_MAX];
        posix_to_winpath_a(o->path, wp, sizeof(wp));
        uint16_t wbuf[PATH_MAX];
        int wn = utf8_to_utf16(wp, -1, wbuf, PATH_MAX) - 1;
        uint32_t blen = (uint32_t)(wn * 2);
        *(uint32_t *)info = blen;
        uint32_t avail = len - 4;
        uint32_t cp = blen < avail ? blen : avail;
        memcpy((uint8_t *)info + 4, wbuf, cp);
        if (iosb) { iosb->Status = 0; iosb->Information = 4 + cp; }
        return (blen > avail) ? (int32_t)0x80000005u : 0;
    }
    if (g_verbose) {
        fprintf(stderr, "[msvc] NtQueryInformationFile unhandled cls=%u len=%u\n", cls, len);
    }
    if (iosb) { iosb->Status = (int32_t)0xC0000002u; iosb->Information = 0; }
    return (int32_t)0xC0000002u;
}

static int32_t win_NtQueryDirectoryFile(void *h, void *ev, void *apc, void *ctx, NT_IO_STATUS_BLOCK *iosb,
                                        void *info, uint32_t len, uint32_t cls, uint8_t single,
                                        UNICODE_STRING *fn, uint8_t restart) {
    (void)ev; (void)apc; (void)ctx;
    WIN_HANDLE_OBJ *o = handle_get(h);
    if (!o || o->type != HT_FILE || !o->path[0]) {
        if (iosb) { iosb->Status = (int32_t)0xC0000008u; iosb->Information = 0; }
        return (int32_t)0xC0000008u;
    }
    if (g_verbose) {
        fprintf(stderr, "[msvc] NtQueryDirectoryFile('%s', cls=%u, len=%u, single=%u, restart=%u)\n",
                o->path, cls, len, single, restart);
    }
    if (restart && o->dir) {
        rewinddir(o->dir);
    }
    if (!o->dir) {
        o->dir = opendir(o->path);
        if (!o->dir) {
            if (iosb) { iosb->Status = (int32_t)0xC000000Fu; iosb->Information = 0; }
            return (int32_t)0xC000000Fu;
        }
        if (fn && fn->Buffer && fn->Length > 0) {
            uint16_t tmp[260];
            size_t nc = fn->Length / 2;
            if (nc >= 259) nc = 259;
            memcpy(tmp, fn->Buffer, nc * 2);
            tmp[nc] = 0;
            utf16_to_utf8(tmp, -1, o->find_pat, (int)sizeof(o->find_pat));
        } else {
            strcpy(o->find_pat, "*");
        }
    }

    /* Fixed header size before FileName[1] for each FileInformationClass */
    uint32_t hdr_sz = 0;
    uint32_t name_len_off = 0;
    switch (cls) {
        case 1:  hdr_sz = 64;  name_len_off = 60; break; /* FileDirectoryInformation */
        case 2:  hdr_sz = 68;  name_len_off = 60; break; /* FileFullDirectoryInformation */
        case 3:  hdr_sz = 94;  name_len_off = 60; break; /* FileBothDirectoryInformation */
        case 12: hdr_sz = 12;  name_len_off = 8;  break; /* FileNamesInformation */
        case 37: hdr_sz = 104; name_len_off = 60; break; /* FileIdBothDirectoryInformation */
        case 38: hdr_sz = 80;  name_len_off = 60; break; /* FileIdFullDirectoryInformation */
        default:
            if (g_verbose) fprintf(stderr, "[msvc] NtQueryDirectoryFile unsupported cls=%u\n", cls);
            if (iosb) { iosb->Status = (int32_t)0xC0000003u; iosb->Information = 0; }
            return (int32_t)0xC0000003u;
    }

    uint8_t *buf = (uint8_t *)info;
    uint32_t pos = 0;
    uint32_t prev_off = 0;
    int count = 0;

    for (;;) {
        long cur_telldir = telldir(o->dir);
        struct dirent *de = readdir(o->dir);
        if (!de) break;
        if (o->find_pat[0] && !win_wildcard_match(o->find_pat, de->d_name)) continue;

        uint16_t wname[260];
        int wn = utf8_to_utf16(de->d_name, -1, wname, 260) - 1;
        if (wn < 0) wn = 0;
        uint32_t name_bytes = (uint32_t)(wn * 2);
        uint32_t rec_sz = hdr_sz + name_bytes;
        uint32_t aligned_sz = (rec_sz + 7u) & ~7u;

        if (pos + rec_sz > len) {
            /* Buffer full: rewind this entry for next call! */
            seekdir(o->dir, cur_telldir);
            if (count == 0) {
                if (iosb) { iosb->Status = (int32_t)0x80000005u; iosb->Information = 0; }
                return (int32_t)0x80000005u; /* STATUS_BUFFER_OVERFLOW */
            }
            break;
        }

        if (count > 0) {
            *(uint32_t *)(buf + prev_off) = pos - prev_off; /* NextEntryOffset of previous record */
        }

        uint8_t *rec = buf + pos;
        memset(rec, 0, rec_sz);
        char full[PATH_MAX];
        snprintf(full, sizeof(full), "%s/%s", o->path, de->d_name);
        struct stat st;
        bool ok_st = (stat(full, &st) == 0);

        if (cls != 12) {
            uint32_t *u = (uint32_t *)rec;
            if (ok_st) {
                timespec_to_filetime(st.st_ctimespec, &u[2], &u[3]);
                timespec_to_filetime(st.st_atimespec, &u[4], &u[5]);
                timespec_to_filetime(st.st_mtimespec, &u[6], &u[7]);
                timespec_to_filetime(st.st_ctimespec, &u[8], &u[9]);
                *(int64_t *)(rec + 40) = (int64_t)st.st_size;
                *(int64_t *)(rec + 48) = (int64_t)st.st_blocks * 512;
                *(uint32_t *)(rec + 56) = stat_to_winattr(&st);
                if (cls == 37) *(uint64_t *)(rec + 96) = (uint64_t)st.st_ino;
                else if (cls == 38) *(uint64_t *)(rec + 72) = (uint64_t)st.st_ino;
            }
        }
        *(uint32_t *)(rec + name_len_off) = name_bytes;
        memcpy(rec + hdr_sz, wname, name_bytes);

        prev_off = pos;
        pos += aligned_sz;
        count++;
        if (single) break;
    }

    if (count == 0) {
        if (iosb) { iosb->Status = (int32_t)0x80000006u; iosb->Information = 0; }
        return (int32_t)0x80000006u; /* STATUS_NO_MORE_FILES */
    }
    if (iosb) { iosb->Status = 0; iosb->Information = pos; }
    return 0;
}
static int32_t win_NtQueryVolumeInformationFile(void *h, NT_IO_STATUS_BLOCK *iosb, void *info, uint32_t len, uint32_t cls) {
    (void)h; (void)info; (void)len; (void)cls;
    if (iosb) { iosb->Status = (int32_t)0xC0000002u; iosb->Information = 0; }
    return (int32_t)0xC0000002u;
}
static uint8_t win_RtlCreateUnicodeString(UNICODE_STRING *dst, const uint16_t *src) {
    if (!dst || !src) return 0;
    size_t l = wlen(src);
    dst->Buffer = malloc((l + 1) * 2);
    memcpy(dst->Buffer, src, (l + 1) * 2);
    dst->Length = (uint16_t)(l * 2);
    dst->MaximumLength = (uint16_t)((l + 1) * 2);
    return 1;
}
static void win_RtlFreeUnicodeString(UNICODE_STRING *s) {
    if (s && s->Buffer) { free(s->Buffer); s->Buffer = NULL; s->Length = 0; s->MaximumLength = 0; }
}

/* ============================================================================
 * advapi32 / ole32 / shlwapi / psapi / msvcp140_atomic_wait stubs
 * ============================================================================ */
/* Registry: virtual HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion for ProgramFilesDir -> real macOS folder! */
static int32_t win_RegOpenKeyExW(void *hk, const uint16_t *sub, uint32_t opt, uint32_t sam, void **res) {
    (void)opt; (void)sam;
    if (res) *res = NULL;
    if (hk == (void *)(uintptr_t)0x80000002ULL && sub) {
        char s[512]; utf16_to_utf8(sub, -1, s, (int)sizeof(s));
        if (strcasecmp(s, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion") == 0 ||
            strcasecmp(s, "SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion") == 0) {
            if (res) *res = (void *)(uintptr_t)0x52454701ULL;
            return 0;
        }
    }
    return 2;
}
static int32_t win_RegOpenKeyExA(void *hk, const char *sub, uint32_t opt, uint32_t sam, void **res) {
    (void)opt; (void)sam;
    if (res) *res = NULL;
    if (hk == (void *)(uintptr_t)0x80000002ULL && sub &&
        (strcasecmp(sub, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion") == 0 ||
         strcasecmp(sub, "SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion") == 0)) {
        if (res) *res = (void *)(uintptr_t)0x52454701ULL;
        return 0;
    }
    return 2;
}
static int32_t win_RegQueryValueExW(void *hk, const uint16_t *v, void *r, uint32_t *t, void *d, uint32_t *cb) {
    (void)r;
    if (hk == (void *)(uintptr_t)0x52454701ULL && v) {
        char vn[128], croot[PATH_MAX], px[PATH_MAX], wp[PATH_MAX];
        utf16_to_utf8(v, -1, vn, (int)sizeof(vn));
        win_drive_c_root(croot, sizeof(croot));
        if (strcasecmp(vn, "ProgramFilesDir") == 0 || strcasecmp(vn, "ProgramFilesDir (x86)") == 0) {
            ensure_dir_p(croot);
            win_posix_to_zwin(croot, wp, sizeof(wp));
        } else if (strcasecmp(vn, "CommonFilesDir") == 0 || strcasecmp(vn, "CommonFilesDir (x86)") == 0) {
            snprintf(px, sizeof(px), "%s/Common Files", croot);
            ensure_dir_p(px);
            win_posix_to_zwin(px, wp, sizeof(wp));
        } else {
            return 2;
        }
        int needed_cch = utf8_to_utf16(wp, -1, NULL, 0);
        uint32_t needed_bytes = (uint32_t)needed_cch * 2u;
        if (t) *t = 1 /* REG_SZ */;
        if (!d) { if (cb) *cb = needed_bytes; return 0; }
        if (cb && *cb < needed_bytes) { *cb = needed_bytes; return 234 /* ERROR_MORE_DATA */; }
        utf8_to_utf16(wp, -1, (uint16_t *)d, needed_cch);
        if (cb) *cb = needed_bytes;
        return 0;
    }
    return 2;
}
static int32_t win_RegQueryValueExA(void *hk, const char *v, void *r, uint32_t *t, void *d, uint32_t *cb) {
    (void)hk; (void)v; (void)r; (void)t; (void)d; (void)cb; return 2;
}
static int32_t win_RegGetValueW(void *hk, const uint16_t *sub, const uint16_t *v, uint32_t fl, uint32_t *t, void *d, uint32_t *cb) {
    (void)hk; (void)sub; (void)v; (void)fl; (void)t; (void)d; (void)cb; return 2;
}
static int32_t win_RegCloseKey(void *hk) { (void)hk; return 0; }
static uint32_t win_EventRegister(const void *p, void *cb, void *ctx, uint64_t *h) {
    (void)p; (void)cb; (void)ctx; if (h) *h = 1; return 0;
}
static uint32_t win_EventUnregister(uint64_t h) { (void)h; return 0; }
static uint32_t win_EventWriteTransfer(uint64_t h, const void *d, const void *a, const void *r, uint32_t n, void *u) {
    (void)h; (void)d; (void)a; (void)r; (void)n; (void)u; return 0;
}
static int32_t  win_CryptAcquireContextW(void **p, void *c, void *pr, uint32_t t, uint32_t f) { (void)c; (void)pr; (void)t; (void)f; if (p) *p = (void*)1; return 1; }
static int32_t  win_CryptGenRandom(void *p, uint32_t len, uint8_t *buf) { (void)p; arc4random_buf(buf, len); return 1; }
static int32_t  win_CryptReleaseContext(void *p, uint32_t f) { (void)p; (void)f; return 1; }

/* CryptoAPI Hashing (CALG_MD5=0x8003, CALG_SHA1=0x8004, CALG_SHA_256=0x800c) via Apple CommonCrypto! */
typedef struct {
    uint32_t algid;
    union {
        CC_MD5_CTX    md5;
        CC_SHA1_CTX   sha1;
        CC_SHA256_CTX sha256;
    } u;
} WIN_CRYPTO_HASH;

static int32_t win_CryptCreateHash(void *prov, uint32_t algid, void *key, uint32_t flags, void **out_hash) {
    (void)prov; (void)key; (void)flags;
    WIN_CRYPTO_HASH *h = calloc(1, sizeof(*h));
    h->algid = algid;
    if (algid == 0x8003u) CC_MD5_Init(&h->u.md5);
    else if (algid == 0x8004u) CC_SHA1_Init(&h->u.sha1);
    else CC_SHA256_Init(&h->u.sha256);
    if (out_hash) *out_hash = h;
    return 1;
}
static int32_t win_CryptHashData(void *hash, const uint8_t *data, uint32_t len, uint32_t flags) {
    (void)flags;
    WIN_CRYPTO_HASH *h = (WIN_CRYPTO_HASH *)hash;
    if (!h) return 0;
    if (h->algid == 0x8003u) CC_MD5_Update(&h->u.md5, data, len);
    else if (h->algid == 0x8004u) CC_SHA1_Update(&h->u.sha1, data, len);
    else CC_SHA256_Update(&h->u.sha256, data, len);
    return 1;
}
static int32_t win_CryptGetHashParam(void *hash, uint32_t param, uint8_t *data, uint32_t *len, uint32_t flags) {
    (void)flags;
    WIN_CRYPTO_HASH *h = (WIN_CRYPTO_HASH *)hash;
    if (!h || !len) return 0;
    uint32_t dsz = (h->algid == 0x8003u) ? 16u : ((h->algid == 0x8004u) ? 20u : 32u);
    if (param == 0x0004u /* HP_HASHSIZE */) {
        if (data && *len >= 4) *(uint32_t *)data = dsz;
        *len = 4;
        return 1;
    }
    if (param == 0x0002u /* HP_HASHVAL */) {
        if (!data) { *len = dsz; return 1; }
        if (*len < dsz) { *len = dsz; set_last_error(234); return 0; }
        if (h->algid == 0x8003u) { CC_MD5_CTX c = h->u.md5; CC_MD5_Final(data, &c); }
        else if (h->algid == 0x8004u) { CC_SHA1_CTX c = h->u.sha1; CC_SHA1_Final(data, &c); }
        else { CC_SHA256_CTX c = h->u.sha256; CC_SHA256_Final(data, &c); }
        *len = dsz;
        return 1;
    }
    return 0;
}
static int32_t win_CryptDestroyHash(void *hash) { free(hash); return 1; }

/* ole32 */
static int32_t win_CoInitialize(void *r) { (void)r; return 0; }
static void    win_CoUninitialize(void) {}
static int32_t win_CoCreateGuid(uint8_t *guid) { if (guid) arc4random_buf(guid, 16); return 0; }
static void   *win_CoTaskMemAlloc(size_t sz) { return malloc(sz ? sz : 1); }
static void   *win_CoTaskMemRealloc(void *p, size_t sz) { return realloc(p, sz ? sz : 1); }
static void    win_CoTaskMemFree(void *p) { free(p); }
static int32_t win_CoCreateInstance(void *c, void *o, uint32_t ctx, void *iid, void **ppv) {
    (void)c; (void)o; (void)ctx; (void)iid;
    if (!ppv) return (int32_t)0x80070057u;
    *ppv = NULL;
    return (int32_t)0x80040154u; /* REGDB_E_CLASSNOTREG */
}
static int32_t win_CLSIDFromString(const uint16_t *lpsz, uint8_t *clsid) {
    if (!lpsz || !clsid) return (int32_t)0x80070057u;
    char s[128];
    utf16_to_utf8(lpsz, -1, s, (int)sizeof(s));
    const char *p = s;
    if (*p == '{') p++;
    unsigned int d1 = 0, d2 = 0, d3 = 0, b[8] = {0};
    int n = sscanf(p, "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
                   &d1, &d2, &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]);
    if (n != 11) return (int32_t)0x800401F3u; /* CO_E_CLASSSTRING */
    uint32_t u1 = d1; uint16_t u2 = (uint16_t)d2, u3 = (uint16_t)d3;
    memcpy(clsid + 0, &u1, 4);
    memcpy(clsid + 4, &u2, 2);
    memcpy(clsid + 6, &u3, 2);
    for (int i = 0; i < 8; i++) clsid[8 + i] = (uint8_t)b[i];
    return 0; /* NOERROR */
}

static int32_t win_StringFromGUID2(const uint8_t *g, uint16_t *out, int32_t cch) {
    if (!g || !out || cch < 39) return 0;
    char s[64];
    snprintf(s, sizeof(s), "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             *(const uint32_t *)g, *(const uint16_t *)(g+4), *(const uint16_t *)(g+6),
             g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    return utf8_to_utf16(s, -1, out, cch);
}

/* shlwapi */
static int32_t win_PathFileExistsW(const uint16_t *p) {
    return win_GetFileAttributesW(p) != 0xFFFFFFFFu;
}
static uint16_t *win_PathFindFileNameW(uint16_t *p) {
    if (!p) return NULL;
    uint16_t *last = p;
    for (uint16_t *q = p; *q; q++) if (*q == '\\' || *q == '/') last = q + 1;
    return last;
}
static int32_t win_PathIsRelativeW(const uint16_t *p) {
    if (!p || !p[0]) return 1;
    if (p[0] == '\\' || p[0] == '/') return 0;
    if (p[1] == ':') return 0;
    return 1;
}
static int32_t win_PathIsDirectoryEmptyW(const uint16_t *p) {
    char pp[PATH_MAX];
    winpath_w_to_posix(p, pp, sizeof(pp));
    DIR *d = opendir(pp);
    if (!d) return 0;
    struct dirent *de;
    int empty = 1;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0) { empty = 0; break; }
    }
    closedir(d);
    return empty;
}

/* psapi */
static int32_t win_GetProcessMemoryInfo(void *h, void *pmc, uint32_t cb) {
    (void)h;
    if (pmc && cb > 0) memset(pmc, 0, cb);
    return 1;
}

/* version.dll */
static uint32_t win_GetFileVersionInfoSizeW(const uint16_t *f, uint32_t *h) { (void)f; if (h) *h = 0; return 0; }
static int32_t  win_GetFileVersionInfoW(const uint16_t *f, uint32_t h, uint32_t l, void *d) { (void)f; (void)h; (void)l; (void)d; return 0; }
static int32_t  win_VerQueryValueW(const void *b, const uint16_t *s, void **buf, uint32_t *len) { (void)b; (void)s; (void)buf; (void)len; return 0; }

/* bcrypt */

/* ============================================================================
 * Pure C + ARM64 ASM Replacements for Microsoft Compiler & Runtime DLLs:
 *   1. tbbmalloc.dll            (Intel TBB scalable allocator -> native macOS allocator)
 *   2. msvcp140_atomic_wait.dll (C++17/20 parallel threadpool & atomic wait -> pthreads)
 *   3. msvcdis140.dll           (4.3 MB ARM64 disassembler -> minimal C/ASM DIS stub)
 *   4. mspdbcore.dll / mspdb140.dll / msobj140.dll (3.0 MB PDB subsystem -> minimal stub)
 * ============================================================================ */

/* 1. tbbmalloc.dll replacement */
static void  *tbb_scalable_malloc(size_t sz) { return malloc(sz ? sz : 1); }
static void   tbb_scalable_free(void *p) { free(p); }

/* 2. msvcp140_atomic_wait.dll replacement */

static void std_bulk_submit_threadpool_work(WIN_TP_WORK *w, size_t submissions) {
    if (!w || !w->cb) return;
    for (size_t i = 0; i < submissions; i++) {
        w->cb(NULL, w->ctx, w);
    }
}


typedef bool (*ATOMIC_EQ_CB)(const void *, void *, size_t, void *);

/* ============================================================================
 * Win32 Symbol Registry Table
 * ============================================================================ */
typedef struct { const char *name; void *fn; } SHIM_ENTRY;

static const SHIM_ENTRY g_shims[] = {
    /* Error & Process (pure ARM64 assembly fast-paths + direct XNU svc #0x80 syscalls!) */
    {"GetLastError", (void *)win_asm_GetLastError},
    {"SetLastError", (void *)win_asm_SetLastError},
    {"ExitProcess", (void *)win_ExitProcess},
    {"TerminateProcess", (void *)win_TerminateProcess},
    {"GetCurrentProcess", (void *)win_asm_GetCurrentProcess},
    {"GetCurrentProcessId", (void *)win_asm_GetCurrentProcessId},
    {"GetCurrentThread", (void *)win_asm_GetCurrentThread},
    {"GetCurrentThreadId", (void *)win_asm_GetCurrentThreadId},
    {"IsDebuggerPresent", (void *)win_asm_IsDebuggerPresent},
    {"SetErrorMode", (void *)win_SetErrorMode},
    {"DebugBreak", (void *)win_asm_DebugBreak},
    {"OutputDebugStringW", (void *)win_OutputDebugStringW},
    {"SetUnhandledExceptionFilter", (void *)win_SetUnhandledExceptionFilter},
    {"IsThreadAFiber", (void *)win_asm_IsThreadAFiber},
    {"AreFileApisANSI", (void *)win_asm_AreFileApisANSI},
    {"Beep", (void *)win_Beep},
    {"EncodePointer", (void *)win_asm_EncodeDecodePointer},
    {"DecodePointer", (void *)win_asm_EncodeDecodePointer},
    {"GetCommandLineA", (void *)win_GetCommandLineA},
    {"GetCommandLineW", (void *)win_GetCommandLineW},
    {"GetStartupInfoW", (void *)win_GetStartupInfoW},
    {"GetEnvironmentStringsW", (void *)win_GetEnvironmentStringsW},
    {"FreeEnvironmentStringsW", (void *)win_FreeEnvironmentStringsW},
    {"GetEnvironmentVariableW", (void *)win_GetEnvironmentVariableW},
    {"SetEnvironmentVariableW", (void *)win_SetEnvironmentVariableW},
    {"ExpandEnvironmentStringsW", (void *)win_ExpandEnvironmentStringsW},
    {"GetStdHandle", (void *)win_GetStdHandle},
    {"SetStdHandle", (void *)win_SetStdHandle},
    {"CreateProcessW", (void *)win_CreateProcessW},
    {"GetExitCodeProcess", (void *)win_GetExitCodeProcess},
    {"OpenProcess", (void *)win_OpenProcess},
    {"CreateToolhelp32Snapshot", (void *)win_CreateToolhelp32Snapshot},
    {"Process32FirstW", (void *)win_Process32FirstW},
    {"Process32NextW", (void *)win_Process32NextW},
    {"SetProcessWorkingSetSize", (void *)win_SetProcessWorkingSetSize},

    /* Memory & Heap */
    {"GetProcessHeap", (void *)win_GetProcessHeap},
    {"HeapCreate", (void *)win_HeapCreate},
    {"HeapDestroy", (void *)win_HeapDestroy},
    {"HeapAlloc", (void *)win_HeapAlloc},
    {"HeapReAlloc", (void *)win_HeapReAlloc},
    {"HeapFree", (void *)win_HeapFree},
    {"HeapSize", (void *)win_HeapSize},
    {"HeapValidate", (void *)win_HeapValidate},
    {"HeapCompact", (void *)win_HeapCompact},
    {"HeapQueryInformation", (void *)win_HeapQueryInformation},
    {"HeapWalk", (void *)win_HeapWalk},
    {"LocalAlloc", (void *)win_LocalAlloc},
    {"LocalFree", (void *)win_LocalFree},
    {"VirtualAlloc", (void *)win_VirtualAlloc},
    {"VirtualFree", (void *)win_VirtualFree},
    {"VirtualProtect", (void *)win_VirtualProtect},
    {"VirtualQuery", (void *)win_VirtualQuery},

    /* Files, Directories, Mappings, Pipes */
    {"CreateFileW", (void *)win_CreateFileW},
    {"CloseHandle", (void *)win_CloseHandle},
    {"ReadFile", (void *)win_ReadFile},
    {"WriteFile", (void *)win_WriteFile},
    {"FlushFileBuffers", (void *)win_FlushFileBuffers},
    {"SetFilePointerEx", (void *)win_SetFilePointerEx},
    {"SetEndOfFile", (void *)win_SetEndOfFile},
    {"GetFileType", (void *)win_GetFileType},
    {"GetFileSize", (void *)win_GetFileSize},
    {"GetFileSizeEx", (void *)win_GetFileSizeEx},
    {"GetFileAttributesA", (void *)win_GetFileAttributesA},
    {"GetFileAttributesW", (void *)win_GetFileAttributesW},
    {"GetFileAttributesExW", (void *)win_GetFileAttributesExW},
    {"GetFileInformationByHandle", (void *)win_GetFileInformationByHandle},
    {"GetFileInformationByHandleEx", (void *)win_GetFileInformationByHandleEx},
    {"SetFileInformationByHandle", (void *)win_SetFileInformationByHandle},
    {"GetFileTime", (void *)win_GetFileTime},
    {"SetFileTime", (void *)win_SetFileTime},
    {"SetFileAttributesW", (void *)win_SetFileAttributesW},
    {"LockFileEx", (void *)win_LockFileEx},
    {"UnlockFileEx", (void *)win_UnlockFileEx},
    {"DeleteFileW", (void *)win_DeleteFileW},
    {"CreateDirectoryW", (void *)win_CreateDirectoryW},
    {"RemoveDirectoryW", (void *)win_RemoveDirectoryW},
    {"MoveFileExW", (void *)win_MoveFileExW},
    {"CopyFileW", (void *)win_CopyFileW},
    {"CreateHardLinkW", (void *)win_CreateHardLinkW},
    {"CreateSymbolicLinkW", (void *)win_CreateSymbolicLinkW},
    {"CreateFileMappingW", (void *)win_CreateFileMappingW},
    {"CreateFileMappingA", (void *)win_CreateFileMappingA},
    {"OpenFileMappingW", (void *)win_OpenFileMappingW},
    {"MapViewOfFile", (void *)win_MapViewOfFile},
    {"MapViewOfFileEx", (void *)win_MapViewOfFileEx},
    {"UnmapViewOfFile", (void *)win_UnmapViewOfFile},
    {"GetCurrentDirectoryW", (void *)win_GetCurrentDirectoryW},
    {"SetCurrentDirectoryW", (void *)win_SetCurrentDirectoryW},
    {"GetFullPathNameW", (void *)win_GetFullPathNameW},
    {"GetFullPathNameA", (void *)win_GetFullPathNameA},
    {"GetLongPathNameW", (void *)win_GetLongPathNameW},
    {"GetFinalPathNameByHandleW", (void *)win_GetFinalPathNameByHandleW},
    {"GetTempPathW", (void *)win_GetTempPathW},
    {"SearchPathW", (void *)win_SearchPathW},
    {"GetDriveTypeW", (void *)win_GetDriveTypeW},
    {"GetLogicalDrives", (void *)win_GetLogicalDrives},
    {"GetDiskFreeSpaceExW", (void *)win_GetDiskFreeSpaceExW},
    {"GetDiskFreeSpaceW", (void *)win_GetDiskFreeSpaceW},
    {"GetVolumeInformationW", (void *)win_GetVolumeInformationW},
    {"GetVolumeInformationByHandleW", (void *)win_GetVolumeInformationByHandleW},
    {"DeviceIoControl", (void *)win_DeviceIoControl},
    {"FindFirstFileW", (void *)win_FindFirstFileW},
    {"FindFirstFileExW", (void *)win_FindFirstFileExW},
    {"FindNextFileW", (void *)win_FindNextFileW},
    {"FindClose", (void *)win_FindClose},
    {"CreatePipe", (void *)win_CreatePipe},
    {"PeekNamedPipe", (void *)win_PeekNamedPipe},
    {"DuplicateHandle", (void *)win_DuplicateHandle},

    /* Console (CP_UTF8 in pure ARM64 ASM) */
    {"GetConsoleCP", (void *)win_asm_GetUTF8CP},
    {"GetConsoleOutputCP", (void *)win_asm_GetUTF8CP},
    {"GetConsoleMode", (void *)win_GetConsoleMode},
    {"SetConsoleMode", (void *)win_SetConsoleMode},
    {"SetConsoleCtrlHandler", (void *)win_SetConsoleCtrlHandler},
    {"GetConsoleScreenBufferInfo", (void *)win_GetConsoleScreenBufferInfo},
    {"WriteConsoleW", (void *)win_WriteConsoleW},
    {"ReadConsoleW", (void *)win_ReadConsoleW},
    {"ReadConsoleInputW", (void *)win_ReadConsoleInputW},
    {"PeekConsoleInputA", (void *)win_PeekConsoleInputA},
    {"GetNumberOfConsoleInputEvents", (void *)win_GetNumberOfConsoleInputEvents},

    /* Sync, Threads, TLS, FLS, Threadpool */
    {"InitializeCriticalSection", (void *)win_InitializeCriticalSection},
    {"InitializeCriticalSectionAndSpinCount", (void *)win_InitializeCriticalSectionAndSpinCount},
    {"InitializeCriticalSectionEx", (void *)win_InitializeCriticalSectionEx},
    {"DeleteCriticalSection", (void *)win_DeleteCriticalSection},
    {"EnterCriticalSection", (void *)win_EnterCriticalSection},
    {"LeaveCriticalSection", (void *)win_LeaveCriticalSection},
    {"InitializeSRWLock", (void *)win_InitializeSRWLock},
    {"AcquireSRWLockExclusive", (void *)win_AcquireSRWLockExclusive},
    {"ReleaseSRWLockExclusive", (void *)win_ReleaseSRWLockExclusive},
    {"AcquireSRWLockShared", (void *)win_AcquireSRWLockShared},
    {"ReleaseSRWLockShared", (void *)win_ReleaseSRWLockShared},
    {"TryAcquireSRWLockExclusive", (void *)win_TryAcquireSRWLockExclusive},
    {"SleepConditionVariableSRW", (void *)win_SleepConditionVariableSRW},
    {"WakeConditionVariable", (void *)win_WakeConditionVariable},
    {"WakeAllConditionVariable", (void *)win_WakeAllConditionVariable},
    {"InitOnceExecuteOnce", (void *)win_InitOnceExecuteOnce},
    {"InitializeSListHead", (void *)win_asm_InitializeSListHead},
    {"InterlockedPushEntrySList", (void *)win_asm_InterlockedPushEntrySList},
    {"InterlockedFlushSList", (void *)win_asm_InterlockedFlushSList},
    {"QueryDepthSList", (void *)win_asm_QueryDepthSList},
    {"TlsAlloc", (void *)win_TlsAlloc},
    {"TlsFree", (void *)win_TlsFree},
    {"TlsGetValue", (void *)win_asm_TlsGetValue},
    {"TlsSetValue", (void *)win_asm_TlsSetValue},
    {"FlsAlloc", (void *)win_FlsAlloc},
    {"FlsFree", (void *)win_FlsFree},
    {"FlsGetValue", (void *)win_asm_FlsGetValue},
    {"FlsSetValue", (void *)win_asm_FlsSetValue},
    {"CreateEventW", (void *)win_CreateEventW},
    {"OpenEventW", (void *)win_OpenEventW},
    {"SetEvent", (void *)win_SetEvent},
    {"CreateMutexW", (void *)win_CreateMutexW},
    {"CreateMutexExW", (void *)win_CreateMutexExW},
    {"ReleaseMutex", (void *)win_ReleaseMutex},
    {"CreateSemaphoreW", (void *)win_CreateSemaphoreW},
    {"CreateSemaphoreExW", (void *)win_CreateSemaphoreExW},
    {"OpenSemaphoreW", (void *)win_OpenSemaphoreW},
    {"ReleaseSemaphore", (void *)win_ReleaseSemaphore},
    {"WaitForSingleObject", (void *)win_WaitForSingleObject},
    {"WaitForSingleObjectEx", (void *)win_WaitForSingleObjectEx},
    {"WaitForMultipleObjects", (void *)win_WaitForMultipleObjects},
    {"CreateThread", (void *)win_CreateThread},
    {"ResumeThread", (void *)win_ResumeThread},
    {"SetThreadPriority", (void *)win_SetThreadPriority},
    {"GetExitCodeThread", (void *)win_GetExitCodeThread},
    {"ExitThread", (void *)win_ExitThread},
    {"FreeLibraryAndExitThread", (void *)win_FreeLibraryAndExitThread},
    {"Sleep", (void *)win_Sleep},
    {"SwitchToThread", (void *)win_SwitchToThread},
    {"QueueUserAPC", (void *)win_QueueUserAPC},
    {"CreateThreadpoolWork", (void *)win_CreateThreadpoolWork},
    {"SubmitThreadpoolWork", (void *)win_SubmitThreadpoolWork},
    {"CloseThreadpoolWork", (void *)win_CloseThreadpoolWork},

    /* Libraries & Resources */
    {"LoadLibraryW", (void *)win_LoadLibraryW},
    {"LoadLibraryA", (void *)win_LoadLibraryA},
    {"LoadLibraryExW", (void *)win_LoadLibraryExW},
    {"LoadLibraryExA", (void *)win_LoadLibraryExA},
    {"FreeLibrary", (void *)win_FreeLibrary},
    {"DisableThreadLibraryCalls", (void *)win_DisableThreadLibraryCalls},
    {"GetModuleHandleW", (void *)win_GetModuleHandleW},
    {"GetModuleHandleExW", (void *)win_GetModuleHandleExW},
    {"GetModuleFileNameW", (void *)win_GetModuleFileNameW},
    {"GetModuleFileNameA", (void *)win_GetModuleFileNameA},
    {"GetProcAddress", (void *)win_GetProcAddress},
    {"FindResourceW", (void *)win_FindResourceW},
    {"LoadResource", (void *)win_LoadResource},
    {"SizeofResource", (void *)win_SizeofResource},
    {"LoadStringW", (void *)win_LoadStringW},
    {"FormatMessageW", (void *)win_FormatMessageW},
    {"FormatMessageA", (void *)win_FormatMessageA},

    /* Locale & Strings */
    {"IsProcessorFeaturePresent", (void *)win_IsProcessorFeaturePresent},
    {"GetACP", (void *)win_asm_GetUTF8CP},
    {"GetOEMCP", (void *)win_asm_GetUTF8CP},
    {"IsValidCodePage", (void *)win_IsValidCodePage},
    {"GetCPInfo", (void *)win_GetCPInfo},
    {"GetUserDefaultLCID", (void *)win_GetUserDefaultLCID},
    {"IsValidLocale", (void *)win_IsValidLocale},
    {"MultiByteToWideChar", (void *)win_MultiByteToWideChar},
    {"WideCharToMultiByte", (void *)win_WideCharToMultiByte},
    {"CompareStringW", (void *)win_CompareStringW},
    {"CompareStringEx", (void *)win_CompareStringEx},
    {"LCMapStringW", (void *)win_LCMapStringW},
    {"LCMapStringEx", (void *)win_LCMapStringEx},
    {"GetStringTypeW", (void *)win_GetStringTypeW},
    {"GetLocaleInfoW", (void *)win_GetLocaleInfoW},
    {"GetLocaleInfoEx", (void *)win_GetLocaleInfoEx},
    {"GetThreadPreferredUILanguages", (void *)win_GetThreadPreferredUILanguages},
    {"SetThreadPreferredUILanguages", (void *)win_SetThreadPreferredUILanguages},
    {"EnumSystemLocalesW", (void *)win_EnumSystemLocalesW},
    {"lstrcmpiW", (void *)win_lstrcmpiW},

    /* Time & System Info (QPC/QPF via direct ARM64 cntvct_el0/cntfrq_el0!) */
    {"QueryPerformanceCounter", (void *)win_asm_QueryPerformanceCounter},
    {"QueryPerformanceFrequency", (void *)win_asm_QueryPerformanceFrequency},
    {"GetTickCount", (void *)win_asm_GetTickCount},
    {"GetTickCount64", (void *)win_asm_GetTickCount64},
    {"GetSystemTimeAsFileTime", (void *)win_GetSystemTimeAsFileTime},
    {"GetSystemTimePreciseAsFileTime", (void *)win_GetSystemTimePreciseAsFileTime},
    {"GetSystemTime", (void *)win_GetSystemTime},
    {"GetLocalTime", (void *)win_GetLocalTime},
    {"SetLocalTime", (void *)win_SetLocalTime},
    {"FileTimeToSystemTime", (void *)win_FileTimeToSystemTime},
    {"SystemTimeToFileTime", (void *)win_SystemTimeToFileTime},
    {"SystemTimeToTzSpecificLocalTime", (void *)win_SystemTimeToTzSpecificLocalTime},
    {"TzSpecificLocalTimeToSystemTime", (void *)win_TzSpecificLocalTimeToSystemTime},
    {"GetTimeZoneInformation", (void *)win_GetTimeZoneInformation},
    {"GetDateFormatW", (void *)win_GetDateFormatW},
    {"GetTimeFormatW", (void *)win_GetTimeFormatW},
    {"GetSystemInfo", (void *)win_GetSystemInfo},
    {"GetNativeSystemInfo", (void *)win_GetNativeSystemInfo},
    {"GlobalMemoryStatusEx", (void *)win_GlobalMemoryStatusEx},
    {"GetComputerNameW", (void *)win_GetComputerNameW},
    {"VerSetConditionMask", (void *)win_VerSetConditionMask},
    {"VerifyVersionInfoW", (void *)win_VerifyVersionInfoW},

    /* SEH / Exception Handling (seh_arm64.c) */
    {"RtlPcToFileHeader", (void *)win_RtlPcToFileHeader},
    {"RtlLookupFunctionEntry", (void *)win_RtlLookupFunctionEntry},
    {"RtlVirtualUnwind", (void *)win_RtlVirtualUnwind},
    {"RtlUnwindEx", (void *)win_RtlUnwindEx},
    {"RtlUnwind", (void *)win_RtlUnwind},
    {"RaiseException", (void *)win_RaiseException},
    {"RaiseFailFastException", (void *)win_RaiseException},
    {"RtlCaptureContext", (void *)win_RtlCaptureContext},
    {"RtlCaptureStackBackTrace", (void *)win_RtlCaptureStackBackTrace},

    /* ntdll */
    {"NtClose", (void *)win_NtClose},
    {"NtCreateFile", (void *)win_NtCreateFile},
    {"NtQueryFullAttributesFile", (void *)win_NtQueryFullAttributesFile},
    {"NtQueryInformationFile", (void *)win_NtQueryInformationFile},
    {"NtQueryDirectoryFile", (void *)win_NtQueryDirectoryFile},
    {"NtQueryVolumeInformationFile", (void *)win_NtQueryVolumeInformationFile},
    {"RtlCreateUnicodeString", (void *)win_RtlCreateUnicodeString},
    {"RtlFreeUnicodeString", (void *)win_RtlFreeUnicodeString},

    /* advapi32 / ETW / Registry / Crypto */
    {"RegOpenKeyExW", (void *)win_RegOpenKeyExW},
    {"RegOpenKeyExA", (void *)win_RegOpenKeyExA},
    {"RegCreateKeyExW", (void *)win_RegCreateKeyExW},
    {"RegSetValueExW", (void *)win_asm_ret0},
    {"RegQueryValueExW", (void *)win_RegQueryValueExW},
    {"RegQueryValueExA", (void *)win_RegQueryValueExA},
    {"RegGetValueW", (void *)win_RegGetValueW},
    {"RegCloseKey", (void *)win_RegCloseKey},
    {"EventRegister", (void *)win_EventRegister},
    {"EventUnregister", (void *)win_EventUnregister},
    {"EventWriteTransfer", (void *)win_EventWriteTransfer},
    {"CryptAcquireContextW", (void *)win_CryptAcquireContextW},
    {"CryptGenRandom", (void *)win_CryptGenRandom},
    {"CryptReleaseContext", (void *)win_CryptReleaseContext},
    {"CryptCreateHash", (void *)win_CryptCreateHash},
    {"CryptHashData", (void *)win_CryptHashData},
    {"CryptGetHashParam", (void *)win_CryptGetHashParam},
    {"CryptDestroyHash", (void *)win_CryptDestroyHash},
    {"GetFileVersionInfoSizeW", (void *)win_GetFileVersionInfoSizeW},
    {"GetFileVersionInfoW", (void *)win_GetFileVersionInfoW},
    {"VerQueryValueW", (void *)win_VerQueryValueW},

    /* GlobalAlloc / FoldStringW / GetNumberFormatW */

    /* ole32 / oleaut32 / shlwapi / user32 / psapi */
    {"CoInitialize", (void *)win_CoInitialize},
    {"CoUninitialize", (void *)win_CoUninitialize},
    {"MessageBoxW", (void *)win_MessageBoxW},
    {"MessageBoxA", (void *)win_MessageBoxA},
    {"CoCreateGuid", (void *)win_CoCreateGuid},
    {"CoTaskMemAlloc", (void *)win_CoTaskMemAlloc},
    {"CoTaskMemRealloc", (void *)win_CoTaskMemRealloc},
    {"CoTaskMemFree", (void *)win_CoTaskMemFree},
    {"CoCreateInstance", (void *)win_CoCreateInstance},
    {"CLSIDFromString", (void *)win_CLSIDFromString},
    {"StringFromGUID2", (void *)win_StringFromGUID2},
    {"PathFileExistsW", (void *)win_PathFileExistsW},
    {"PathFindFileNameW", (void *)win_PathFindFileNameW},
    {"PathIsRelativeW", (void *)win_PathIsRelativeW},
    {"PathIsDirectoryEmptyW", (void *)win_PathIsDirectoryEmptyW},
    {"GetProcessMemoryInfo", (void *)win_GetProcessMemoryInfo},

    /* tbbmalloc.dll replacement */
    {"scalable_malloc", (void *)tbb_scalable_malloc},
    {"scalable_free", (void *)tbb_scalable_free},
    {"scalable_allocation_mode", (void *)win_asm_ret0},
    {"scalable_allocation_command", (void *)win_asm_ret0},

    /* msvcp140_atomic_wait.dll replacement */
    {"__std_parallel_algorithms_hw_threads", (void *)win_asm_ret1},
    {"__std_create_threadpool_work", (void *)win_CreateThreadpoolWork},
    {"__std_bulk_submit_threadpool_work", (void *)std_bulk_submit_threadpool_work},
    {"__std_wait_for_threadpool_work_callbacks", (void *)win_asm_nop},
    {"__std_close_threadpool_work", (void *)win_CloseThreadpoolWork},

    /* mspdbcore.dll / mspdb140.dll / msobj140.dll replacement (3.0 MB -> C/ASM stub!) */
    {"PDBExportValidateInterface", (void *)win_asm_ret1},
    {"PDBSetServerFastFailMode", (void *)win_asm_ret1},
    {"PDBOpen2W", (void *)win_asm_ret0},
    {"PDBOpenEx2W", (void *)win_asm_ret0},
    {"PDBOpenValidate4", (void *)win_asm_ret0},
    {"PDBOpenStream", (void *)win_asm_ret0},
    {"PDBClose", (void *)win_asm_ret1},
    {"NameMapOpen", (void *)win_asm_ret0},
    {"MREFOpenW", (void *)win_asm_ret0},
    {"MREFOpenEx", (void *)win_asm_ret0},
    {"StreamQueryCb", (void *)win_asm_ret0},
    {"StreamRead", (void *)win_asm_ret0},
    {"StreamRelease", (void *)win_asm_ret1},
    {"TypesQueryTIsForCVRecords", (void *)win_asm_ret0},
    {"TypesQueryTiForCVRecordEx", (void *)win_asm_ret0},
    {"TypesQueryTiMacEx", (void *)win_asm_ret0},

    {NULL, NULL}
};

void *win32_resolve_import(const char *dll_lower, const char *func_name, uint16_t ordinal) {
    if (!func_name) {
        if (dll_lower && strcmp(dll_lower, "oleaut32.dll") == 0) {
            if (ordinal == 2) return (void *)win_SysAllocString;
            if (ordinal == 4) return (void *)win_SysAllocStringLen;
            if (ordinal == 6) return (void *)win_SysFreeString;
            if (ordinal == 7) return (void *)win_SysStringLen;
        }
        return NULL;
    }
    for (size_t i = 0; g_shims[i].name != NULL; i++) {
        if (strcmp(g_shims[i].name, func_name) == 0)
            return g_shims[i].fn;
    }
    return NULL;
}

/* ============================================================================
 * Win32 Subsystem Initialization
 * ============================================================================ */
uint8_t *g_kuser_shared_data = NULL;

void win32_init(int target_argc, char **target_argv, const char *exe_posix_path, const char *self_path) {
    snprintf(g_self_path, sizeof(g_self_path), "%s", self_path);
    snprintf(g_target_exe_posix, sizeof(g_target_exe_posix), "%s", exe_posix_path);

    /* Allocate KUSER_SHARED_DATA backing page (accessed at 0x7FFE0000 via SIGSEGV fault emulator!) */
    uint8_t *kusd = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (kusd != MAP_FAILED) {
        g_kuser_shared_data = kusd;
        memset(kusd, 0, 16384);
        *(uint32_t *)(kusd + 0x004) = 10000;      /* TickCountMultiplier */
        uint64_t ft = now_filetime();
        *(uint32_t *)(kusd + 0x014) = (uint32_t)ft;
        *(int32_t  *)(kusd + 0x018) = (int32_t)(ft >> 32);
        *(int32_t  *)(kusd + 0x01C) = (int32_t)(ft >> 32);
        *(uint32_t *)(kusd + 0x260) = 10;         /* NtProductType / build */
        *(uint32_t *)(kusd + 0x26C) = 10;         /* NtMajorVersion */
        *(uint32_t *)(kusd + 0x270) = 0;          /* NtMinorVersion */
        /* ProcessorFeatures[64] at +0x274 (Apple M3 supports ARMv8.1+ NEON/CRC32/LSE atomics) */
        uint8_t *pf = kusd + 0x274;
        pf[18] = 1; /* PF_ARM_VFP_32_REGISTERS_AVAILABLE */
        pf[19] = 1; /* PF_ARM_NEON_INSTRUCTIONS_AVAILABLE */
        pf[24] = 1; /* PF_ARM_DIVIDE_INSTRUCTION_AVAILABLE */
        pf[25] = 1; /* PF_ARM_64BIT_LOADSTORE_ATOMIC */
        pf[26] = 1; /* PF_ARM_EXTERNAL_CACHE_AVAILABLE */
        pf[27] = 1; /* PF_ARM_FMAC_INSTRUCTIONS_AVAILABLE */
        pf[29] = 1; /* PF_ARM_V8_INSTRUCTIONS_AVAILABLE */
        pf[30] = 1; /* PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE */
        pf[31] = 1; /* PF_ARM_V8_CRC32_INSTRUCTIONS_AVAILABLE */
        pf[34] = 1; /* PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE (0x7FFE0296!) */
        *(uint32_t *)(kusd + 0x330) = 0x12345678u; /* Cookie */
        *(uint32_t *)(kusd + 0x368) = 1;          /* ActiveProcessorCount */
    }

    /* Allocate Darwin TSD slot for TEB (referenced directly by rewritten ARM64 x18 stubs!) */
    pthread_key_create(&g_teb_tsd_key, NULL);

    /* Initialize PEB */
    memset(&g_peb, 0, sizeof(g_peb));
    memset(&g_proc_params, 0, sizeof(g_proc_params));
    g_peb.ProcessParameters = &g_proc_params;
    g_peb.ProcessHeap = g_process_heap;
    g_peb.OSMajorVersion = 10;
    g_peb.OSMinorVersion = 0;
    g_peb.OSBuildNumber  = 26100;
    g_peb.OSPlatformId   = 2;

    /* Initialize stdin/stdout/stderr handles */
    WIN_HANDLE_OBJ *hi = NULL, *ho = NULL, *he = NULL;
    g_std_in_handle  = handle_alloc(HT_FILE, &hi); hi->fd = 0; hi->close_fd = false;
    g_std_out_handle = handle_alloc(HT_FILE, &ho); ho->fd = 1; ho->close_fd = false;
    g_std_err_handle = handle_alloc(HT_FILE, &he); he->fd = 2; he->close_fd = false;

    /* Build Windows command line string (quoting args with spaces) */
    size_t cap = 4096;
    for (int i = 0; i < target_argc; i++) cap += strlen(target_argv[i]) * 2 + 8;
    g_cmdline_a = calloc(1, cap);
    size_t pos = 0;
    for (int i = 0; i < target_argc; i++) {
        char arg_buf[PATH_MAX * 2];
        if (i == 0) {
            posix_to_winpath_a(exe_posix_path, arg_buf, sizeof(arg_buf));
        } else {
            snprintf(arg_buf, sizeof(arg_buf), "%s", target_argv[i]);
        }
        if (i > 0) g_cmdline_a[pos++] = ' ';
        bool need_q = (strchr(arg_buf, ' ') != NULL || strchr(arg_buf, '\t') != NULL || arg_buf[0] == '\0');
        if (need_q) g_cmdline_a[pos++] = '"';
        size_t l = strlen(arg_buf);
        memcpy(g_cmdline_a + pos, arg_buf, l);
        pos += l;
        if (need_q) g_cmdline_a[pos++] = '"';
    }
    g_cmdline_a[pos] = '\0';

    int wneeded = utf8_to_utf16(g_cmdline_a, -1, NULL, 0);
    g_cmdline_w = calloc((size_t)wneeded + 2, sizeof(uint16_t));
    utf8_to_utf16(g_cmdline_a, -1, g_cmdline_w, wneeded + 1);

    /* Initialize main thread TEB */
    win_teb_init_thread();
}
