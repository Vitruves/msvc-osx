# Running Microsoft's cl.exe natively on macOS

Microsoft ships a build of its C and C++ compiler for Windows on ARM. The machine code inside is plain ARM64, which is what an Apple Silicon Mac executes all day. So how much of Windows do you really need to run it on a Mac?

Not that much, it turns out: one CPU register, a few hundred API functions, and exceptions. This page explains how [msvc-osx](https://github.com/Vitruves/msvc-osx), which I built with the help of AI agents, deals with each of them. There is no virtual machine, no Wine and no instruction emulation. Microsoft's files are never modified on disk; everything below happens in memory, each time the compiler starts.

The numbers and listings come from MSVC 19.44 (toolset 14.44.35207) compiling the small C++20 program in [`examples/hello.cpp`](../examples/hello.cpp).

## The easy part: loading the file

An `.exe` or `.dll` is a list of sections to copy to given addresses, a list of pointers to adjust if the file ends up somewhere else, and a list of functions it wants from other DLLs. [`pe.c`](../src/pe.c) does those three things for `cl.exe` and for the DLLs that contain the actual compiler: `c1.dll` (C front end), `c1xx.dll` (C++ front end) and `c2.dll` (optimizer and code generator).

After that, it only has to jump to the entry point. Without more work, though, the program would not get far.

## The register that disappears

On Windows for ARM64, register `x18` always points to the Thread Environment Block, or TEB, a structure holding everything Windows knows about the current thread. Compiled code uses it directly, without calling any function.

On macOS, `x18` is reserved by the platform, and the kernel does not preserve it for you. Put a pointer there and it works, until the kernel interrupts your thread and `x18` comes back as zero.

You cannot recompile Microsoft's code to use another register, but you can edit it once it is in memory. macOS keeps its own per-thread pointer in a system register that programs can read, `tpidrro_el0`. It leads to a small table of thread-specific slots, and one of them can hold our TEB. So each access to `x18` has to become "fetch the TEB from the macOS slot, then do what you were doing".

That takes several instructions, and there is only room for one. ARM64 instructions are all 4 bytes long, and nothing can be shifted without breaking every branch around it. The usual answer is a trampoline: replace the instruction with a jump to a small stub placed after the DLL, and have the stub jump back.

Here is a real one from `c2.dll`. Before:

```asm
ldr  x8, [x18, #0x58]        ; read a field of the TEB
```

After:

```asm
b    stub                    ; same 4 bytes, now a jump

stub:
mrs  x8, tpidrro_el0         ; macOS per-thread pointer
and  x8, x8, #~7             ; its low bits are not part of the address
ldr  x8, [x8, #0x818]        ; our slot: the TEB
ldr  x8, [x8, #0x58]         ; the original read, from x8 instead of x18
b    back                    ; to the instruction after the patched one
```

A load is the pleasant case: `x8` is about to be overwritten anyway, so the stub can use it as scratch space. A store has no such free register, so its stub saves one on the stack and restores it afterwards.

### How many are there?

| Module | Rewritten instructions |
|:---|---:|
| `c2.dll` | 10,445 |
| `ucrtbase.dll` | 256 |
| `c1xx.dll` | 154 |
| `cl.exe` | 10 |
| `vcruntime140.dll` | 9 |
| `msvcp140.dll` | 8 |
| **Total** | **10,882** |

Of these, 10,866 involve `x18`. The other 16 read privileged system registers (`CurrentEL` and `ID_AA64ISAR0_EL1`), which tell the current privilege level and what the CPU supports. macOS does not let programs read them. They are replaced with "the answer is zero".

The surprise is how uniform they are: 10,595 are the exact same read, `[x18, #0x58]`, and nearly all of those are in `c2.dll`. Offset `0x58` is where the TEB keeps the pointer to thread-local variables. The code generator compiles functions on several threads, and it apparently keeps a great deal of its state in `thread_local`-style variables.

## Pretending to be Windows

The compiler imports functions from `kernel32.dll` and a few other system DLLs. Since they are ordinary function pointers in a table, the loader can fill that table with anything it likes. [`win32_shim.c`](../src/win32_shim.c) provides about 300 replacements written in C on top of macOS: open a file, map memory, start a thread, wait for an event.

Two pieces are not replaced. The C runtime (`ucrtbase.dll`) and the C++ runtime (`vcruntime140.dll`, `msvcp140.dll`) are Microsoft's own, loaded and patched like the rest. That matters for fidelity: the code that formats the messages you read is the original.

When the compiler calls something that does not exist yet, its table entry points to a generated stub that prints the name of the missing function. That turns "it crashes" into a to-do list.

## Exceptions, or how to walk someone else's stack

A compiler that hits a fatal error is usually deep inside nested calls. MSVC gets out by raising an exception. On Windows, the system handles that: it walks up the stack, asks each function whether it wants the exception, then rewinds to the one that said yes. On macOS nobody knows how to read those stack frames, so [`seh_arm64.c`](../src/seh_arm64.c) does it.

Every Windows ARM64 binary carries a description of each function's prologue, encoded as a string of small opcodes that say how to undo it: "restore `x21` and `x22` from here", "add 32 to the stack pointer". The unwinder interprets those opcodes to rebuild the registers the caller had, and repeats. Here is the start of what happens on an `#error` line, as shown with `MSVC_VERBOSE=1`:

```
RaiseException(code=0xe0005031 ... at c1.dll+0x9bccc)
  [SEH#0] pc=c1.dll+0x9bccc  handler=0x0
  [SEH#1] pc=c1.dll+0x4bdbc  handler=0x0
  ...
  [SEH#4] pc=c1.dll+0xe2348  handler=0x10a52271c
  [SEH#4] handler returned disp=1          (not mine, keep looking)
```

It takes 14 steps up the stack to find the function that wants this one.

The last step cannot be written in C: every register, including the stack pointer and the program counter, has to be replaced at once with the values of a function that is several calls up. That is one of the jobs of [`arm64_asm.S`](../src/arm64_asm.S), which holds the hand-written assembly: capture the full CPU state, restore it, and cross between macOS code and Windows code.

### One byte, 512 frames

For a while, `#error` printed the right message, followed by a strange "unhandled exception" and the wrong exit code. The trace showed the unwinder visiting the same function in `c1.dll` over and over, until it hit its limit of 512 frames.

These are the unwind opcodes of that function:

```
c8 8e    restore x21, x22
e5       end_c
e1       sp = x29
8b       restore x29, x30, then add 96 to sp
24       restore x19, x20, then add 32 to sp
e4       end
```

The unwinder took `e5` for another way of saying "end" and stopped there. It restored two registers, but neither the stack pointer nor the return address, so the caller it computed was the function itself. Forever.

`end_c` really means "end of *this fragment*". The compiler had split the function in two so that one path could skip saving `x21` and `x22`. The second fragment starts by saving them, and inherits everything the first one had already put on the stack. The opcodes after `end_c` describe that inherited part, and they must be applied too. Compare with the machine code, where the prologue really is in two places:

```asm
180185c30: stp  x19, x20, [sp, #-0x20]!    ; first fragment
180185c34: stp  x29, x30, [sp, #-0x60]!
180185c38: mov  x29, sp
           ...
180185c78: cbz  x0, 0x180185cec
180185c7c: stp  x21, x22, [sp, #0x70]      ; second fragment
```

The fix is to treat `e5` as "do nothing, go on". It is a tiny change, and the bug was easy to miss because most functions are not split.

## The parts that are not Microsoft's

`link.exe` and `lib.exe` are not used: [`coff_linker.c`](../src/coff_linker.c) replaces them, along with `dumpbin`. The startup code that runs before `main`, normally in `msvcrt.lib`, is also rewritten, in [`crt/`](../crt/).

So a compile error from msvc-osx is Microsoft's word, while a link error is ours. Use it to find out whether your code builds with MSVC, and build what you ship on Windows.

## Try it

```sh
git clone https://github.com/Vitruves/msvc-osx && cd msvc-osx
make
MSVC_VERBOSE=1 ./msvc cl /nologo /EHsc /std:c++20 /c examples/hello.cpp 2>&1 | grep rewrote
```

The last command prints the table above, straight from the loader. You need an Apple Silicon Mac. The compiler and the Windows SDK are downloaded from Microsoft, under Microsoft's license.
