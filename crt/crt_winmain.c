/* crt_winmain.c — GUI narrow entrypoint (WinMainCRTStartup) */
extern void __cdecl __crt_mini_init(int wide);
extern void __cdecl __crt_mini_fini(int code);
__declspec(dllimport) void *__stdcall GetModuleHandleA(const char *name);
__declspec(dllimport) char *__stdcall GetCommandLineA(void);
extern int __stdcall WinMain(void *hInst, void *hPrev, char *lpCmd, int nShow);

int __cdecl WinMainCRTStartup(void) {
    __crt_mini_init(0);
    int rc = WinMain(GetModuleHandleA(0), 0, GetCommandLineA(), 10);
    __crt_mini_fini(rc);
    return rc;
}
