/*
 * main.c — Pure Native Apple Silicon ARM64 Microsoft MSVC 14.44 Toolchain CLI.
 *
 * Strictly faithful MSVC toolchain driver (`cl`, `link`, `lib`, `dumpbin`, `env`)
 * with ZERO Wine, ZERO Rosetta, ZERO VM, ZERO Python, ZERO Homebrew.
 * Symlink dispatch (`eval "$(./msvc env)"`) exposes `cl`, `link`, `lib`, `dumpbin`
 * with 100% stock Microsoft command-line options.
 */

#include "pe.h"
#include "coff_linker.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#include <dirent.h>
#include <libgen.h>
#include <limits.h>
#include <unistd.h>
#include <signal.h>
#include <sys/stat.h>
#include <mach-o/dyld.h>

extern void win32_init(int target_argc, char **target_argv, const char *exe_posix_path, const char *self_path);
extern uint8_t *g_kuser_shared_data;

static void crash_handler(int sig, siginfo_t *si, void *uctx) {
#ifdef __APPLE__
    ucontext_t *uc = (ucontext_t *)uctx;
    /* Emulate reads to Windows KUSER_SHARED_DATA (0x7FFE0000 .. 0x7FFE4000) seamlessly */
    if ((sig == SIGSEGV || sig == SIGBUS) && si && uc && uc->uc_mcontext && g_kuser_shared_data) {
        uintptr_t addr = (uintptr_t)si->si_addr;
        if (addr >= 0x7FFE0000ULL && addr < 0x7FFE4000ULL) {
            uint64_t pc = uc->uc_mcontext->__ss.__pc;
            uint32_t insn = *(const uint32_t *)(uintptr_t)pc;
            uint32_t off = (uint32_t)(addr - 0x7FFE0000ULL);
            uint32_t rt = insn & 31u;
            uint32_t sz = (insn >> 30) & 3u;
            if ((insn & 0x3B000000u) == 0x39000000u || (insn & 0x3B200000u) == 0x38000000u ||
                (insn & 0x3B200C00u) == 0x38200800u) {
                uint64_t val = 0;
                if (sz == 0) val = *(const uint8_t  *)(g_kuser_shared_data + off);
                else if (sz == 1) val = *(const uint16_t *)(g_kuser_shared_data + off);
                else if (sz == 2) val = *(const uint32_t *)(g_kuser_shared_data + off);
                else val = *(const uint64_t *)(g_kuser_shared_data + off);
                if (rt < 29) uc->uc_mcontext->__ss.__x[rt] = val;
                else if (rt == 29) uc->uc_mcontext->__ss.__fp = val;
                else if (rt == 30) uc->uc_mcontext->__ss.__lr = val;
                uc->uc_mcontext->__ss.__pc = pc + 4;
                return;
            }
        }
    }
    fprintf(stderr, "\n[msvc] SIGNAL %d at fault addr %p\n", sig, si ? si->si_addr : NULL);
    if (uc && uc->uc_mcontext) {
        uint64_t pc = uc->uc_mcontext->__ss.__pc;
        uint64_t lr = uc->uc_mcontext->__ss.__lr;
        PE_MODULE *mp = pe_find_module_by_pc(pc);
        PE_MODULE *ml = pe_find_module_by_pc(lr);
        fprintf(stderr, "  PC = 0x%016llx (%s+0x%llx)\n",
                (unsigned long long)pc, mp ? mp->name : "host",
                mp ? (unsigned long long)(pc - (uint64_t)mp->base) : 0ULL);
        fprintf(stderr, "  LR = 0x%016llx (%s+0x%llx)\n",
                (unsigned long long)lr, ml ? ml->name : "host",
                ml ? (unsigned long long)(lr - (uint64_t)ml->base) : 0ULL);
    }
#endif
    _exit(128 + sig);
}

/* ============================================================================
 * Toolchain Path Discovery & Environment Setup (Pure C, Zero Python!)
 * ============================================================================ */
typedef struct {
    char root[PATH_MAX];
    char self_exe[PATH_MAX];
    char msvc_ver[64];
    char sdk_ver[64];
    char msvc_dir[PATH_MAX];
    char sdk_dir[PATH_MAX];
    char bin_dir[PATH_MAX];
    char ucrt_dll_dir[PATH_MAX];
} TC_PATHS;

static bool find_latest_subdir(const char *parent, char *out, size_t out_sz) {
    DIR *d = opendir(parent);
    if (!d) return false;
    out[0] = '\0';
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (strcmp(de->d_name, out) > 0)
            snprintf(out, out_sz, "%s", de->d_name);
    }
    closedir(d);
    return out[0] != '\0';
}

static void posix_to_z_win(const char *posix, char *out, size_t out_sz) {
    size_t plen = strlen(posix);
    bool trailing_slash = (plen > 1 && posix[plen - 1] == '/');
    char real[PATH_MAX];
    const char *src = realpath(posix, real) ? real : posix;
    size_t j = 0;
    if (src[0] == '/' && j + 2 < out_sz) {
        out[j++] = 'Z'; out[j++] = ':';
    }
    for (const char *p = src; *p && j + 1 < out_sz; p++)
        out[j++] = (*p == '/') ? '\\' : *p;
    if (trailing_slash && j > 0 && out[j - 1] != '\\' && j + 1 < out_sz)
        out[j++] = '\\';
    out[j] = '\0';
}

static bool discover_toolchain(TC_PATHS *tc, const char *arch) {
    memset(tc, 0, sizeof(*tc));
    uint32_t sz = sizeof(tc->self_exe);
    char raw_self[PATH_MAX];
    if (_NSGetExecutablePath(raw_self, &sz) != 0 || !realpath(raw_self, tc->self_exe))
        return false;

    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", tc->self_exe);
    snprintf(tc->root, sizeof(tc->root), "%s", dirname(tmp));

    char msvc_base[PATH_MAX], sdk_inc_base[PATH_MAX];
    snprintf(msvc_base, sizeof(msvc_base), "%s/toolchain/msvc-arm64/VC/Tools/MSVC", tc->root);
    snprintf(tc->sdk_dir, sizeof(tc->sdk_dir), "%s/toolchain/winsdk/SourceDir/Windows Kits/10", tc->root);
    snprintf(sdk_inc_base, sizeof(sdk_inc_base), "%s/Include", tc->sdk_dir);

    if (!find_latest_subdir(msvc_base, tc->msvc_ver, sizeof(tc->msvc_ver))) return false;
    if (!find_latest_subdir(sdk_inc_base, tc->sdk_ver, sizeof(tc->sdk_ver))) return false;

    snprintf(tc->msvc_dir, sizeof(tc->msvc_dir), "%s/%s", msvc_base, tc->msvc_ver);
    snprintf(tc->bin_dir, sizeof(tc->bin_dir), "%s/bin/Hostarm64/%s", tc->msvc_dir, arch);
    snprintf(tc->ucrt_dll_dir, sizeof(tc->ucrt_dll_dir), "%s/Redist/%s/ucrt/DLLs/arm64", tc->sdk_dir, tc->sdk_ver);
    return true;
}

static void setup_msvc_env(const TC_PATHS *tc, const char *arch) {
    char p1[PATH_MAX], p2[PATH_MAX], p3[PATH_MAX], p4[PATH_MAX], p5[PATH_MAX];
    char w1[PATH_MAX], w2[PATH_MAX], w3[PATH_MAX], w4[PATH_MAX], w5[PATH_MAX];
    char joined[PATH_MAX * 5];

    snprintf(p1, sizeof(p1), "%s/include", tc->msvc_dir);
    snprintf(p2, sizeof(p2), "%s/Include/%s/ucrt", tc->sdk_dir, tc->sdk_ver);
    snprintf(p3, sizeof(p3), "%s/Include/%s/um", tc->sdk_dir, tc->sdk_ver);
    snprintf(p4, sizeof(p4), "%s/Include/%s/shared", tc->sdk_dir, tc->sdk_ver);
    snprintf(p5, sizeof(p5), "%s/Include/%s/winrt", tc->sdk_dir, tc->sdk_ver);
    posix_to_z_win(p1, w1, sizeof(w1));
    posix_to_z_win(p2, w2, sizeof(w2));
    posix_to_z_win(p3, w3, sizeof(w3));
    posix_to_z_win(p4, w4, sizeof(w4));
    posix_to_z_win(p5, w5, sizeof(w5));
    snprintf(joined, sizeof(joined), "%s;%s;%s;%s;%s", w1, w2, w3, w4, w5);
    setenv("INCLUDE", joined, 1);

    snprintf(p1, sizeof(p1), "%s/lib/%s", tc->msvc_dir, arch);
    snprintf(p2, sizeof(p2), "%s/Lib/%s/ucrt/%s", tc->sdk_dir, tc->sdk_ver, arch);
    snprintf(p3, sizeof(p3), "%s/Lib/%s/um/%s", tc->sdk_dir, tc->sdk_ver, arch);
    posix_to_z_win(p1, w1, sizeof(w1));
    posix_to_z_win(p2, w2, sizeof(w2));
    posix_to_z_win(p3, w3, sizeof(w3));
    snprintf(joined, sizeof(joined), "%s;%s;%s", w1, w2, w3);
    setenv("LIB", joined, 1);

    setenv("MSVC_OSX_UCRT_DIR", tc->ucrt_dll_dir, 1);
    setenv("MSVC_OSX_ARCH", arch, 1);

    char arm_bin[PATH_MAX];
    snprintf(arm_bin, sizeof(arm_bin), "%s/bin/Hostarm64/arm64", tc->msvc_dir);
    setenv("MSVC_OSX_DLL_DIR", arm_bin, 1);
}

/* Translate POSIX absolute paths (/Users/..., /tmp/...) into Z:\... so cl.exe never misreads /Users as /U! */
static char *normalize_cl_arg(const char *arg) {
    static const char *prefixes[] = {
        "/Fe:", "-Fe:", "/Fo:", "-Fo:", "/Fa:", "-Fa:", "/Fd:", "-Fd:", "/Fi:", "-Fi:",
        "/I", "-I", "/Fo", "-Fo", "/Fe", "-Fe", "/Fa", "-Fa",
        "/Fd", "-Fd", "/Fi", "-Fi", "/out:", "-out:", "/LIBPATH:", "-LIBPATH:", NULL
    };
    for (int i = 0; prefixes[i]; i++) {
        size_t pl = strlen(prefixes[i]);
        if (strncmp(arg, prefixes[i], pl) == 0 && arg[pl] == '/') {
            char wp[PATH_MAX];
            posix_to_z_win(arg + pl, wp, sizeof(wp));
            char *res = malloc(pl + strlen(wp) + 2);
            memcpy(res, prefixes[i], pl);
            strcpy(res + pl, wp);
            return res;
        }
    }
    struct stat st;
    if (arg[0] == '/' && (stat(arg, &st) == 0 ||
        strncmp(arg, "/Users/", 7) == 0 || strncmp(arg, "/tmp/", 5) == 0 ||
        strncmp(arg, "/var/", 5) == 0 || strncmp(arg, "/private/", 9) == 0 ||
        strncmp(arg, "/opt/", 5) == 0)) {
        char wp[PATH_MAX];
        posix_to_z_win(arg, wp, sizeof(wp));
        return strdup(wp);
    }
    return strdup(arg);
}

/* ============================================================================
 * Direct PE32+ ARM64 Execution Engine
 * ============================================================================ */
static int exec_pe_direct(const char *exe_path, int target_argc, char **target_argv,
                          const char *self_path, const char *ucrt_dir, int verbose) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = crash_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    sigaction(SIGTRAP, &sa, NULL);

    char exe_real[PATH_MAX];
    if (!realpath(exe_path, exe_real)) {
        fprintf(stderr, "[msvc] cannot find PE executable: %s\n", exe_path);
        return 1;
    }
    char exe_dir_buf[PATH_MAX], exe_dir_saved[PATH_MAX];
    snprintf(exe_dir_buf, sizeof(exe_dir_buf), "%s", exe_real);
    snprintf(exe_dir_saved, sizeof(exe_dir_saved), "%s", dirname(exe_dir_buf));

    win32_init(target_argc, target_argv, exe_real, self_path);
    WIN_TEB *teb = win_teb_current();

    pe_init(exe_dir_saved, ucrt_dir, verbose);

    PE_MODULE *main_mod = pe_load_module(exe_real, false);
    if (!main_mod) {
        fprintf(stderr, "[msvc] failed to load PE32+ ARM64 executable: %s\n", exe_real);
        return 1;
    }
    g_main_module = main_mod;
    g_peb.ImageBaseAddress = main_mod->base;
    if (!main_mod->entry_rva) {
        fprintf(stderr, "[msvc] PE image has no entry point\n");
        return 1;
    }

    int64_t rc = win_asm_call_entry(main_mod->base + main_mod->entry_rva, teb);
    return (int)rc;
}

/* ============================================================================
 * CLI Subcommands (Pure Native C — Zero Python!)
 * ============================================================================ */
static bool is_msvc_tool_name(const char *s) {
    static const char *tools[] = { "cl", "link", "lib", "dumpbin", NULL };
    for (int i = 0; tools[i]; i++)
        if (strcasecmp(s, tools[i]) == 0) return true;
    return false;
}

static int run_tool_subcmd(const TC_PATHS *tc, const char *tool, const char *arch,
                           int n_args, char **args, int verbose) {
    setup_msvc_env(tc, arch);

    /* Built-in pure C + AArch64 ASM tools: ZERO link.exe, ZERO lib.exe, ZERO dumpbin.exe, ZERO Homebrew! */
    if (strcasecmp(tool, "link") == 0) {
        return coff_link_main(n_args, args, arch);
    }
    if (strcasecmp(tool, "lib") == 0) {
        return coff_lib_main(n_args, args);
    }
    if (strcasecmp(tool, "dumpbin") == 0) {
        return coff_dumpbin_main(n_args, args);
    }

    char exe_path[PATH_MAX];
    snprintf(exe_path, sizeof(exe_path), "%s/%s.exe", tc->bin_dir, tool);
    struct stat st;
    if (stat(exe_path, &st) != 0) {
        /* Fallback to other arch bin_dir (e.g. ml64.exe is in x64/) */
        const char *alt = (strcmp(arch, "x64") == 0) ? "arm64" : "x64";
        snprintf(exe_path, sizeof(exe_path), "%s/bin/Hostarm64/%s/%s.exe", tc->msvc_dir, alt, tool);
        if (stat(exe_path, &st) != 0) {
            fprintf(stderr, "[msvc] tool not found: %s.exe (arch=%s)\n", tool, arch);
            return 1;
        }
    }

    /* Auto-add /MD when no CRT flag is specified (so separate `cl /c` + `link` matches our lean /MD CRT;
     * explicit /MT, /MDd, /MTd are passed through untouched for LNK2038/LNK1104 testing!) */
    bool add_md = false;
    if (strcasecmp(tool, "cl") == 0 && n_args > 0) {
        bool has_crt = false, no_compile = false;
        for (int i = 0; i < n_args; i++) {
            const char *a = args[i];
            if (!strcmp(a, "/MD") || !strcmp(a, "-MD") || !strcmp(a, "/MT") || !strcmp(a, "-MT") ||
                !strcmp(a, "/MDd") || !strcmp(a, "-MDd") || !strcmp(a, "/MTd") || !strcmp(a, "-MTd"))
                has_crt = true;
            if (!strcmp(a, "/E") || !strcmp(a, "-E") || !strcmp(a, "/P") || !strcmp(a, "-P") ||
                !strcmp(a, "/Zs") || !strcmp(a, "-Zs") || !strcmp(a, "/?") || !strcmp(a, "-?"))
                no_compile = true;
        }
        if (!has_crt && !no_compile) add_md = true;
    }

    char **targv = calloc((size_t)n_args + 8, sizeof(char *));
    int k = 0;
    targv[k++] = exe_path;
    if (add_md) targv[k++] = "/MD";
    for (int i = 0; i < n_args; i++) {
        const char *a = args[i];
        /* There is no PDB engine here: keep debug info in the .obj instead of failing with C1090 */
        if (!strncmp(a, "/analyze", 8) || !strncmp(a, "-analyze", 8)) {
            fprintf(stderr, "msvc: warning: %s ignored, static analysis is not available\n", a);
            continue;
        }
        if (!strcmp(a, "/Zi") || !strcmp(a, "-Zi") || !strcmp(a, "/ZI") || !strcmp(a, "-ZI")) a = "/Z7";
        targv[k++] = normalize_cl_arg(a);
    }
    return exec_pe_direct(exe_path, k, targv, tc->self_exe, tc->ucrt_dll_dir, verbose);
}

static int cmd_env(const TC_PATHS *tc, const char *arch) {
    setup_msvc_env(tc, arch);
    char shims_dir[PATH_MAX];
    snprintf(shims_dir, sizeof(shims_dir), "%s/toolchain/.bin", tc->root);
    mkdir(shims_dir, 0755);
    static const char *tools[] = {"cl", "link", "lib", "dumpbin", NULL};
    for (int i = 0; tools[i]; i++) {
        char lnk[PATH_MAX];
        snprintf(lnk, sizeof(lnk), "%s/%s", shims_dir, tools[i]);
        unlink(lnk);
        symlink(tc->self_exe, lnk);
    }
    printf("export PATH=\"%s:$PATH\"\n", shims_dir);
    printf("export INCLUDE=\"%s\"\n", getenv("INCLUDE"));
    printf("export LIB=\"%s\"\n", getenv("LIB"));
    printf("export MSVC_OSX_ARCH=\"%s\"\n", arch);
    printf("export MSVC_OSX_UCRT_DIR=\"%s\"\n", tc->ucrt_dll_dir);
    printf("export MSVC_OSX_DLL_DIR=\"%s\"\n", getenv("MSVC_OSX_DLL_DIR"));
    return 0;
}

static void print_usage(void) {
    printf(
        "msvc — Microsoft MSVC 14.44 Native Toolchain CLI on Apple Silicon (Pure C + AArch64 ASM)\n"
        "Zero Wine | Zero Rosetta | Zero VM | Zero Python | Zero Homebrew\n\n"
        "Usage:\n"
        "  ./msvc cl [--arch x64|arm64] [cl.exe options & source files...]\n"
        "  ./msvc link [--arch x64|arm64] [link.exe options & .obj/.lib files...]\n"
        "  ./msvc lib [lib.exe options & .obj/.lib files...]\n"
        "  ./msvc dumpbin [dumpbin.exe options] <file.exe|dll|obj|lib>\n"
        "  ./msvc env [--arch x64|arm64]   Export PATH/INCLUDE/LIB for direct `cl`, `link`, `lib`, `dumpbin`\n"
    );
}

int main(int argc, char **argv) {
    int verbose = getenv("MSVC_VERBOSE") != NULL;
    const char *env_arch = getenv("MSVC_OSX_ARCH");
    const char *arch = (env_arch && env_arch[0]) ? env_arch : "x64";

    /* Internal built-in native PE32+ COFF linker invoked from cl.exe's CreateProcessW("link.exe") */
    if (argc >= 2 && strcmp(argv[1], "--internal-link") == 0) {
        return coff_link_main(argc - 2, argv + 2, arch);
    }

    /* Internal direct PE exec mode used by CreateProcessW for cl.exe child processes */
    if (argc >= 3 && strcmp(argv[1], "--exec") == 0) {
        char self_real[PATH_MAX];
        uint32_t sz = sizeof(self_real);
        if (_NSGetExecutablePath(self_real, &sz) != 0) snprintf(self_real, sizeof(self_real), "%s", argv[0]);
        const char *ucrt = getenv("MSVC_OSX_UCRT_DIR");
        return exec_pe_direct(argv[2], argc - 2, argv + 2, self_real, ucrt ? ucrt : "", verbose);
    }

    TC_PATHS tc;
    if (!discover_toolchain(&tc, arch)) {
        fprintf(stderr, "[msvc] Toolchain not found under toolchain/. Run `make` first.\n");
        return 1;
    }

    /* Symlink invocation (`cl`, `link`, `lib`, `dumpbin`): 100% pure stock MSVC arguments! */
    const char *prog = strrchr(argv[0], '/');
    prog = prog ? prog + 1 : argv[0];
    if (is_msvc_tool_name(prog)) {
        return run_tool_subcmd(&tc, prog, arch, argc - 1, argv + 1, verbose);
    }

    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "help") == 0) {
        print_usage();
        return 0;
    }

    const char *cmd = argv[1];
    char **filtered = calloc((size_t)argc, sizeof(char *));
    int nf = 0;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--arch") == 0 && i + 1 < argc) {
            arch = argv[++i];
        } else if (strncmp(argv[i], "--arch=", 7) == 0) {
            arch = argv[i] + 7;
        } else {
            filtered[nf++] = argv[i];
        }
    }

    snprintf(tc.bin_dir, sizeof(tc.bin_dir), "%s/bin/Hostarm64/%s", tc.msvc_dir, arch);

    if (is_msvc_tool_name(cmd)) {
        return run_tool_subcmd(&tc, cmd, arch, nf, filtered, verbose);
    }
    if (strcmp(cmd, "env") == 0) {
        return cmd_env(&tc, arch);
    }

    fprintf(stderr, "[msvc] Unknown tool '%s'. Use cl, link, lib, dumpbin, or env.\n", cmd);
    return 1;
}
