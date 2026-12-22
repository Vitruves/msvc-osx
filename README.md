<div align="center">

<img src="assets/logo.svg" alt="msvc-osx" width="440">

### Does it compile with MSVC? Now you can just check.

**The real Microsoft `cl.exe`, running natively in your Mac terminal.**<br>
No virtual machine. No Wine. No Windows. 137 MB.

![platform](https://img.shields.io/badge/platform-Apple%20Silicon-black) ![msvc](https://img.shields.io/badge/MSVC-19.44-8661ff) ![targets](https://img.shields.io/badge/targets-x64%20%7C%20arm64-00a4ef) ![license](https://img.shields.io/badge/license-MIT-green)

</div>

---

You write C or C++ on a Unix machine. Clang is happy, GCC is happy, you push. Then someone on Windows opens an issue.

```console
$ clang -Wall -fsyntax-only works_on_my_mac.c
$ ./msvc cl /nologo /c works_on_my_mac.c
works_on_my_mac.c(5): error C2057: expected constant expression
works_on_my_mac.c(5): error C2466: cannot allocate an array of constant size 0
works_on_my_mac.c(11): error C2059: syntax error: '{'
...
```

Until now, catching that before your users did meant booting a Windows VM, pushing to CI and waiting, or trusting a stand-in such as MinGW or `clang-cl`: fine compilers, but different ones, with their own bugs, extensions and standard library quirks. **msvc-osx runs the actual compiler**, so the errors and warnings you get are the ones your Windows users get.

> True story: the C++ example in this repo was first written without `#include <algorithm>`. Clang never complained. `cl.exe` rejected it on the first run: `error C2039: 'sort': is not a member of 'std::ranges'`.

## Get started

```sh
git clone https://github.com/Vitruves/msvc-osx && cd msvc-osx
make
```

That's the whole setup, and it takes about 30 seconds on a fast connection:

```
  ✔ Building msvc                   9.2s
  ✔ Reading Microsoft's catalog     1.5s
  ✔ Planning the Windows SDK        0.8s
  ✔ Downloading MSVC and the SDK    367 MB in 6.1s
  ✔ Unpacking                       18 packages in 4.6s
  ✔ Building the C runtime          0.6s
  ⠼ Slimming import libraries       ━━━━━━━━━━━━━━━━━━━──────  74%
```

You need an Apple Silicon Mac, the Xcode Command Line Tools (`xcode-select --install`) and 7-Zip, which `make` offers to install through Homebrew if it is missing. Everything lands in the project folder (137 MB), so deleting the folder uninstalls it.

## Use it

```sh
# Would this compile on Windows? (syntax and types only, writes nothing)
./msvc cl /Zs /W4 /EHsc /std:c++20 src/*.cpp

# Build a Windows x64 executable
./msvc cl /O2 /EHsc /std:c++20 examples/hello.cpp

# Same thing for Windows on ARM
./msvc cl --arch arm64 /O2 /EHsc /std:c++20 examples/hello.cpp

# A DLL, and what it exports
./msvc cl /LD mylib.c && ./msvc dumpbin /exports mylib.dll
```

Or put `cl`, `link`, `lib` and `dumpbin` on your `PATH` and forget this repo exists:

```sh
eval "$(./msvc env)"                # or: ./msvc env --arch arm64
cl /W4 /c main.c
```

The options are Microsoft's own, documented [here](https://learn.microsoft.com/cpp/build/reference/compiler-options-listed-by-category). `cl` exits non-zero on error, so it drops straight into a script or a pre-push hook.

## What is real, what is not

<div align="center">

| Piece | Origin |
|:---|:---|
| Compiler: `cl`, `c1`, `c1xx`, `c2` | **Microsoft's binaries**, only patched in memory at load time |
| C++ standard library, C headers | **Microsoft's** |
| Windows SDK headers and import libraries | **Microsoft's** (Windows 11 SDK 26100), trimmed to what applications commonly use |
| `link`, `lib`, `dumpbin` | Reimplemented here, imitating Microsoft's output |
| CRT startup code (`msvcrt.lib`) | Reimplemented here, in [`crt/`](crt/) |

</div>

Compile errors and warnings are therefore the genuine article. The linker is a good check that your symbols resolve, but build the binaries you ship on Windows.

## How it works

Microsoft publishes a build of MSVC that runs on Windows for ARM. Its instructions are ones your Mac's CPU already understands, so there is nothing to emulate. What is missing is Windows, and a compiler needs surprisingly little of it.

`./msvc` is a 200 KB native program that maps `cl.exe` into its own memory, resolves its imports and jumps to its entry point:

- **[`pe.c`](src/pe.c)** loads Windows executables. Windows keeps a pointer to per-thread data in register `x18`, which macOS reserves, so every use of it is rewritten on load.
- **[`win32_shim.c`](src/win32_shim.c)** answers the Windows API calls the compiler makes (files, memory, threads, processes) with macOS ones.
- **[`seh_arm64.c`](src/seh_arm64.c)** implements Windows exception unwinding, which the compiler relies on internally.
- **[`coff_linker.c`](src/coff_linker.c)** produces the final `.exe` or `.dll`.

The full story, with disassembly and a one-byte bug that walked 512 stack frames, is in [docs/how-it-works.md](docs/how-it-works.md).

## Limits

- **Apple Silicon only.** The code relies on ARM64 macOS. Intel Macs and Linux are not supported yet; contributions are welcome.
- **It builds Windows programs, it does not run them.**
- **Linking works with `/MD`**, which is the default here. `/MT`, `/MTd` and `/MDd` compile, but do not link.
- **No PDB files.** `/Zi` is treated as `/Z7`, which keeps debug info inside the `.obj`.
- **`/analyze` is ignored**, with a warning.
- **The Windows SDK is trimmed** to common headers and libraries, a third of the full set. If one you need is missing (`C1083` or `LNK1104`), add its name to `SDK_HEADERS` or `SDK_LIBS` in [`tools/setup.py`](tools/setup.py) and run `make distclean && make`.
- **Not included:** ATL/MFC, C++/WinRT and the `windows.*.h` WinRT headers, the resource compiler, MASM, NMAKE and MSBuild.

## Tests

`make test` compiles and links C, C++20, exceptions and threads, COM, DLL and SDK-heavy code for both targets, and checks that non-portable code is refused.

These projects were also compiled and linked for both x64 and ARM64, without changing their source (Windows resources aside: there is no resource compiler here):

<div align="center">

| Project | Language | Source files |
|:---|:---|---:|
| Rufus | C | 218 |
| curl 8.24 (CMake + Ninja, Schannel) | C | whole build |
| UnRAR 7.30 | C++ | 52 |
| zstd 1.6.0 | C | 41 |
| Lua 5.5.1 | C | 33 |
| {fmt} 12.2.1, `ranges-test` | C++20 | 7 |
| SQLite 3.55.0 | C | 2 |

</div>

## License

The code in this repository is under the [MIT license](LICENSE).

The compiler, its libraries and the Windows SDK belong to Microsoft and **are not in this repository**: their license does not allow redistribution. `make` downloads them from Microsoft's servers, verifies their checksums, and asks you to accept [Microsoft's terms](https://go.microsoft.com/fwlink/?LinkId=2179911) first. For unattended installs, `make ACCEPT_LICENSE=1` records that you accept them. Make sure those terms cover your use.

This project is not affiliated with or endorsed by Microsoft.
