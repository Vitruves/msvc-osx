/* crt_dll.c — DLL entrypoint (_DllMainCRTStartup) with optional default DllMain */
#include <stdint.h>
extern void __cdecl __crt_mini_init(int wide);
extern int __stdcall DllMain(void *hInst, uint32_t reason, void *reserved);

int __stdcall __crt_default_dllmain(void *hInst, uint32_t reason, void *reserved) {
    (void)hInst; (void)reason; (void)reserved;
    return 1;
}

#pragma comment(linker, "/ALTERNATENAME:DllMain=__crt_default_dllmain")

int __stdcall _DllMainCRTStartup(void *hInst, uint32_t reason, void *reserved) {
    if (reason == 1) __crt_mini_init(0);
    return DllMain(hInst, reason, reserved);
}
