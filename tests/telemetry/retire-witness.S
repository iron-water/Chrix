/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Linux amd64, static, no runtime. argv: {n|p|z|f|s} and six decimal digits.
 * Within a case, the only instruction-count difference is the loop count.
 * All checks on the successful path have a fixed instruction cost. */

        .equ PAGE, 4096
        .equ SPAN, 8192
        .equ DONTNEED, 4
        .equ RU_MINFLT, 64       /* Linux x86-64 LP64 struct rusage */

        .section .text
        .globl _start
        .type _start, @function
_start:
        cmpq    $3, (%rsp)
        jne     bad_args
        movq    16(%rsp), %rdi
        movzbl  (%rdi), %ebx
        cmpb    $0, 1(%rdi)
        jne     bad_args
        movq    24(%rsp), %rsi
        xorl    %r12d, %r12d
        movl    $6, %ecx
parse_count:
        movzbl  (%rsi), %eax
        subl    $'0', %eax
        cmpl    $9, %eax
        ja      bad_args
        imull   $10, %r12d, %r12d
        addl    %eax, %r12d
        incq    %rsi
        decl    %ecx
        jne     parse_count
        cmpb    $0, (%rsi)
        jne     bad_args
        testl   %r12d, %r12d
        jz      bad_args
        movl    %r12d, %r15d
        cld
        cmpb    $'n', %bl
        je      no_rep
        cmpb    $'p', %bl
        je      cross_page
        cmpb    $'z', %bl
        je      zero_length
        cmpb    $'f', %bl
        je      first_fault
        cmpb    $'s', %bl
        je      fast_syscall
        jmp     bad_args

no_rep:
        xorl    %eax, %eax
retire_loop_no_rep:               /* 4 retired instructions per iteration */
        incl    %eax
        nop
        decl    %r12d
        jne     retire_loop_no_rep
        cmpl    %r15d, %eax
        jne     bad_effect
        jmp     success

cross_page:
        /* Prefault all three pages of each span. SPAN also exceeds
         * StringMove's 4096-element chunk, so one REP crosses a yield. */
        movb    $0x5a, hot_src(%rip)
        movb    $0x5b, hot_src+8(%rip)
        movb    $0x6c, hot_src+SPAN-1(%rip)
        movb    $0, hot_copy(%rip)
        movb    $0, hot_copy+8(%rip)
        movb    $0, hot_copy+SPAN-1(%rip)
        movb    $0, hot_fill(%rip)
        movb    $0, hot_fill+8(%rip)
        movb    $0, hot_fill+SPAN-1(%rip)
        movl    $0x3c, %eax
retire_loop_cross_page:           /* 9, including one MOVSB REP and one STOSB REP */
        leaq    hot_src(%rip), %rsi
        leaq    hot_copy(%rip), %rdi
        movl    $SPAN, %ecx
        rep movsb
        leaq    hot_fill(%rip), %rdi
        movl    $SPAN, %ecx
        rep stosb
        decl    %r12d
        jne     retire_loop_cross_page
        cmpb    $0x5a, hot_copy(%rip)
        jne     bad_effect
        cmpb    $0x5b, hot_copy+8(%rip)
        jne     bad_effect
        cmpb    $0x6c, hot_copy+SPAN-1(%rip)
        jne     bad_effect
        cmpb    $0x3c, hot_fill(%rip)
        jne     bad_effect
        cmpb    $0x3c, hot_fill+8(%rip)
        jne     bad_effect
        cmpb    $0x3c, hot_fill+SPAN-1(%rip)
        jne     bad_effect
        jmp     success

zero_length:
        xorl    %esi, %esi        /* Neither zero-length REP may access address 0. */
        xorl    %edi, %edi
retire_loop_zero_length:          /* 5, even with no bytes processed */
        xorl    %ecx, %ecx
        rep movsb
        rep stosb
        decl    %r12d
        jne     retire_loop_zero_length
        orq     %rsi, %rdi
        jne     bad_effect
        jmp     success

        .macro discard_second_page
        leaq    PAGE(%r13), %rdi
        movl    $PAGE, %esi
        movl    $DONTNEED, %edx
        movl    $28, %eax         /* madvise(MADV_DONTNEED) */
        syscall
        testl   %eax, %eax
        jne     bad_effect
        .endm

first_fault:
        xorl    %edi, %edi
        movl    $2*PAGE, %esi
        movl    $3, %edx          /* PROT_READ | PROT_WRITE */
        movl    $0x22, %r10d      /* MAP_PRIVATE | MAP_ANONYMOUS, no populate */
        movq    $-1, %r8
        xorl    %r9d, %r9d
        movl    $9, %eax          /* mmap */
        syscall
        testq   %rax, %rax
        js      bad_effect
        movq    %rax, %r13
        movb    $0, PAGE-8(%r13)  /* Keep the first page hot. */
        movb    $0, usage(%rip)
        call    minor_faults
        movq    %rax, %r14
retire_loop_first_fault:          /* 28 = 2 * (7 discard + 4 REP setup/op + 2 check) + 2 loop. */
        discard_second_page
        leaq    PAGE-8(%r13), %rdi
        leaq    cold_src(%rip), %rsi
        movl    $16, %ecx
        rep movsb                 /* Moves eight bytes before the cold-page fault. */
        cmpb    $0x5a, PAGE+7(%r13)
        jne     bad_effect
        discard_second_page
        leaq    PAGE-8(%r13), %rdi
        movl    $0x3c, %eax
        movl    $16, %ecx
        rep stosb                 /* The very same page must fault again. */
        cmpb    $0x3c, PAGE+7(%r13)
        jne     bad_effect
        decl    %r12d
        jne     retire_loop_first_fault
        call    minor_faults
        subq    %r14, %rax
        leaq    (%r15,%r15), %rdx
        cmpq    %rdx, %rax
        jb      bad_effect        /* Two real guest minor faults per iteration. */
        jmp     success

fast_syscall:
        xorl    %eax, %eax
retire_loop_fast_syscall:         /* 6, including the getpid syscall once */
        movl    $39, %eax         /* Eligible for g3_fast_syscall_ok. */
        syscall
        testl   %eax, %eax
        jle     bad_effect
        decl    %r12d
        jne     retire_loop_fast_syscall
        jmp     success

minor_faults:
        xorl    %edi, %edi        /* RUSAGE_SELF */
        leaq    usage(%rip), %rsi
        movl    $98, %eax         /* getrusage */
        syscall
        testl   %eax, %eax
        jne     bad_effect
        movq    usage+RU_MINFLT(%rip), %rax
        ret

success:
        movl    $1, %edi
        leaq    ok(%rip), %rsi
        movl    $3, %edx
        movl    $1, %eax          /* write the same completion marker in every case */
        syscall
        cmpq    $3, %rax
        jne     bad_effect
        xorl    %edi, %edi
        jmp     finish
bad_args:
        movl    $2, %edi
        jmp     finish
bad_effect:
        movl    $3, %edi
finish:
        movl    $60, %eax         /* exit */
        syscall
        ud2
        .size _start, .-_start

        .section .rodata
cold_src:
        .fill   16, 1, 0x5a
ok:
        .ascii  "OK\n"

        .section .bss
        .balign PAGE
usage:
        .skip   144               /* Linux x86-64 LP64 struct rusage */
        .balign PAGE
        .skip   PAGE-8
hot_src:
        .skip   SPAN
        .balign PAGE
        .skip   PAGE-8
hot_copy:
        .skip   SPAN
        .balign PAGE
        .skip   PAGE-8
hot_fill:
        .skip   SPAN

        .section .note.GNU-stack,"",@progbits
