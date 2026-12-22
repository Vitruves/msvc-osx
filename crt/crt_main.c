/* crt_main.c — Console narrow entrypoint (mainCRTStartup) */
extern void __cdecl __crt_mini_init(int wide);
extern void __cdecl __crt_mini_fini(int code);
__declspec(dllimport) int    *__cdecl __p___argc(void);
__declspec(dllimport) char ***__cdecl __p___argv(void);
__declspec(dllimport) char ***__cdecl __p__environ(void);
extern int __cdecl main(int argc, char **argv, char **envp);

int __cdecl mainCRTStartup(void) {
    __crt_mini_init(0);
    int rc = main(*__p___argc(), *__p___argv(), *__p__environ());
    __crt_mini_fini(rc);
    return rc;
}
