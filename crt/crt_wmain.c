/* crt_wmain.c — Console wide entrypoint (wmainCRTStartup) */
#include <stdint.h>
extern void __cdecl __crt_mini_init(int wide);
extern void __cdecl __crt_mini_fini(int code);
__declspec(dllimport) int        *__cdecl __p___argc(void);
__declspec(dllimport) uint16_t ***__cdecl __p___wargv(void);
__declspec(dllimport) uint16_t ***__cdecl __p__wenviron(void);
extern int __cdecl wmain(int argc, uint16_t **argv, uint16_t **envp);

int __cdecl wmainCRTStartup(void) {
    __crt_mini_init(1);
    int rc = wmain(*__p___argc(), *__p___wargv(), *__p__wenviron());
    __crt_mini_fini(rc);
    return rc;
}
