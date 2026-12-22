#include <stdio.h>
#include <windows.h>

int main(void) {
    printf("Hello from MSVC %d (pid %lu)\n", _MSC_VER, GetCurrentProcessId());
    return 0;
}
