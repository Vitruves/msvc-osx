#!/bin/sh
# Compiles real programs with ./msvc for both targets. Cases run in parallel.
cd "$(dirname "$0")/.." || exit 1
MSVC="$PWD/msvc"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass() { echo "ok    $1" >"$TMP/$1.res"; }
fail() { { echo "FAIL  $1"; sed 's/^/      /' "$TMP/$1.log"; } >"$TMP/$1.res"; }

# builds NAME ARCH ARGS...: must compile and link into a PE for ARCH
builds() {
    name="$1-$2" arch="$2"; shift 2
    want=x86-64; [ "$arch" = arm64 ] && want=Aarch64
    if "$MSVC" cl --arch "$arch" /nologo /W4 /O2 "/Fo$TMP/$name.obj" "/Fe$TMP/$name.exe" "$@" >"$TMP/$name.log" 2>&1 &&
       file "$TMP/$name.exe" | tee -a "$TMP/$name.log" | grep -q "PE32+.*$want"; then pass "$name"; else fail "$name"; fi
}

# checks NAME ARCH ARGS...: must pass a syntax-only compile
checks() {
    name="$1-$2" arch="$2"; shift 2
    if "$MSVC" cl --arch "$arch" /nologo /Zs "$@" >"$TMP/$name.log" 2>&1; then pass "$name"; else fail "$name"; fi
}

# rejects NAME CODE ARGS...: must fail and report CODE
rejects() {
    name="$1" code="$2"; shift 2
    if "$MSVC" cl /nologo /c "/Fo$TMP/$name.obj" "$@" >"$TMP/$name.log" 2>&1; then fail "$name"
    elif grep -q "error $code" "$TMP/$name.log" && ! grep -q '^\[msvc\]' "$TMP/$name.log"; then pass "$name"; else fail "$name"; fi
}

cat >"$TMP/eh.cpp" <<'EOF'
#include <stdexcept>
#include <thread>
#include <string>
#include <cstdio>
thread_local int t = 1;
int main() {
    std::thread([] { t = 2; }).join();
    try { throw std::runtime_error("boom"); }
    catch (const std::exception &e) { std::printf("%s %d\n", e.what(), t); }
}
EOF
cat >"$TMP/sdk.cpp" <<'EOF'
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <shlobj.h>
#include <commctrl.h>
#include <d3d12.h>
#include <dxgi1_6.h>
#include <wrl/client.h>
EOF
cat >"$TMP/com.cpp" <<'EOF'
#include <windows.h>
#include <shlobj.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
int main() {
    IShellLinkW *link = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_ALL, IID_IShellLinkW, (void **)&link);
    return SUCCEEDED(hr) ? 0 : 1;
}
EOF
echo '__declspec(dllexport) int answer(void) { return 42; }' >"$TMP/dll.c"
cat >"$TMP/posix.c" <<'EOF'
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <io.h>
static jmp_buf env;
int main(void) {
    if (setjmp(env) == 0) longjmp(env, 1);
    return strdup("x") && isatty(fileno(stdout));
}
EOF
cat >"$TMP/atomics.c" <<'EOF'
#include <windows.h>
#include <intrin.h>
static short s; static long l; static __int64 q; static void *p;
static __declspec(align(16)) __int64 pair[2], expected[2];
int main(void) {
    return InterlockedIncrement16(&s) + InterlockedDecrement16(&s) + InterlockedAdd(&l, 2) + (int)InterlockedAdd64(&q, 2)
        + (InterlockedExchangePointer(&p, &q) != 0) + (InterlockedCompareExchangePointer(&p, 0, &q) != &q)
        + !_InterlockedCompareExchange128(pair, 1, 2, expected) - 5;
}
EOF
printf '#include "missing.h"\n' >"$TMP/fatal.c"
cat >"$TMP/neon.c" <<'EOF'
#include <arm_neon.h>
float32x4_t add(float32x4_t a, float32x4_t b) { return vaddq_f32(a, b); }
EOF
cat >"$TMP/avx.c" <<'EOF'
#include <immintrin.h>
__m256 add(__m256 a, __m256 b) { return _mm256_add_ps(a, b); }
EOF

for a in x64 arm64; do
    builds c "$a" examples/hello.c &
    builds cpp20 "$a" /EHsc /std:c++20 examples/hello.cpp &
    builds eh "$a" /EHsc "$TMP/eh.cpp" &
    builds atomics "$a" "$TMP/atomics.c" &
    builds posix "$a" /wd4996 "$TMP/posix.c" &
    builds com "$a" "$TMP/com.cpp" &
    builds debug "$a" /Od /Zi examples/hello.c &
    builds dll "$a" /LD "$TMP/dll.c" &
    checks sdk "$a" "$TMP/sdk.cpp" &
done
checks neon arm64 "$TMP/neon.c" &
checks avx x64 "$TMP/avx.c" &
rejects fatal C1083 "$TMP/fatal.c" &
rejects gnuisms C2057 examples/works_on_my_mac.c &
wait

cat "$TMP"/*.res
! grep -q '^FAIL' "$TMP"/*.res
