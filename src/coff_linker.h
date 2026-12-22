#ifndef MSVC_OSX_COFF_LINKER_H
#define MSVC_OSX_COFF_LINKER_H

#include <stdint.h>

/* Built-in Native PE32+ COFF Linker (x64 & ARM64) — ZERO link.exe, ZERO Homebrew lld-link! */
int coff_link_main(int argc, char **argv, const char *default_arch);

/* Built-in Native COFF .lib Archiver — ZERO lib.exe, ZERO llvm-lib! */
int coff_lib_main(int argc, char **argv);

/* Built-in Native PE/COFF Inspector — ZERO dumpbin.exe, ZERO llvm-objdump! */
int coff_dumpbin_main(int argc, char **argv);

#endif /* MSVC_OSX_COFF_LINKER_H */
