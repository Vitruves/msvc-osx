/* Clean under `clang -Wall`, but MSVC supports none of these GNU extensions. */
#include <stdio.h>

void vla(int n) {
    int buf[n];
    buf[0] = n;
    printf("%d\n", buf[0]);
}

int statement_expr(int a, int b) {
    return ({ int m = a > b ? a : b; m; });
}

__attribute__((noinline)) int attribute(int x) {
    return __builtin_popcount((unsigned)x);
}

int main(void) {
    vla(3);
    return statement_expr(1, 2) + attribute(7);
}
