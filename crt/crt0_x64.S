/*
 * crt0_x64.S — Minimal Windows x86-64 (0x8664) CRT Security Cookie & Stack Probe Assembly.
 * Replaces Microsoft's 7.8 MB x64/msvcrt.lib low-level runtime assembly in ~55 lines!
 */
    .text
    .p2align 4

/* void __security_check_cookie(uintptr_t rcx) */
    .globl __security_check_cookie
__security_check_cookie:
    cmpq    __security_cookie(%rip), %rcx
    jne     .Lx64_gs_fail
    rolq    $16, %rcx
    testw   $0xFFFF, %cx
    jne     .Lx64_gs_restore
    retq
.Lx64_gs_restore:
    rorq    $16, %rcx
.Lx64_gs_fail:
    jmp     __report_gsfailure

/* void __report_gsfailure(uintptr_t cookie) */
    .globl __report_gsfailure
__report_gsfailure:
    int     $0x29
    ud2

/* void __chkstk(void)
 * Windows x64 ABI: rax = byte size to allocate on stack; must preserve all regs incl. rax & rsp! */
    .globl __chkstk
__chkstk:
    subq    $16, %rsp
    movq    %r10, 0(%rsp)
    movq    %r11, 8(%rsp)
    leaq    24(%rsp), %r10          /* caller's RSP before call __chkstk */
    movq    %r10, %r11
    subq    %rax, %r11
    cmovbq  %r11, %r11
1:  subq    $0x1000, %r10
    cmpq    %r11, %r10
    jb      2f
    testb   $0, (%r10)
    jmp     1b
2:  testb   $0, (%r11)
    movq    0(%rsp), %r10
    movq    8(%rsp), %r11
    addq    $16, %rsp
    retq

/* int __GSHandlerCheck(...) -> ExceptionContinueSearch (1) */
    .globl __GSHandlerCheck
__GSHandlerCheck:
    movl    $1, %eax
    retq

/* Control Flow Guard (/guard:cf) indirect-call helpers required by precompiled STL .objs */
    .globl _guard_check_icall_nop
_guard_check_icall_nop:
    retq

    .globl _guard_dispatch_icall_nop
_guard_dispatch_icall_nop:
    jmpq    *%rax

/* C++ EH array constructor/destructor MSVC ABI symbols */
    .globl "??_M@YAXPEAX_K1P6AX0@Z@Z"
    .globl "??_I@YAXPEAX_K1P6AX0@Z@Z"
"??_M@YAXPEAX_K1P6AX0@Z@Z":
"??_I@YAXPEAX_K1P6AX0@Z@Z":
    jmp     __crt_ehvec_dtor

    .globl "??_L@YAXPEAX_K1P6AX0@Z2@Z"
    .globl "??_H@YAXPEAX_K1P6APEAX0@Z@Z"
"??_L@YAXPEAX_K1P6AX0@Z2@Z":
"??_H@YAXPEAX_K1P6APEAX0@Z@Z":
    jmp     __crt_ehvec_ctor
