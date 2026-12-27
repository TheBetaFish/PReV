/* The few routines whose calling convention C can't express. SysV x86-64. */
	.text

/* rdi = descriptor -> rax = address; all other registers preserved. */
	.globl	prev_tlv_thunk
	.hidden	prev_tlv_thunk
	.type	prev_tlv_thunk, @function
prev_tlv_thunk:
	pushq	%rbp
	movq	%rsp, %rbp
	pushq	%rdi
	pushq	%rsi
	pushq	%rdx
	pushq	%rcx
	pushq	%r8
	pushq	%r9
	pushq	%r10
	pushq	%r11
	subq	$512, %rsp
	andq	$-16, %rsp
	fxsave	(%rsp)
	cld
	call	prev_tlv_address
	fxrstor	(%rsp)
	leaq	-64(%rbp), %rsp
	popq	%r11
	popq	%r10
	popq	%r9
	popq	%r8
	popq	%rcx
	popq	%rdx
	popq	%rsi
	popq	%rdi
	popq	%rbp
	ret
	.size	prev_tlv_thunk, .-prev_tlv_thunk

/* ___chkstk_darwin: rax = frame size. Touch each page; preserve everything. */
	.globl	g_chkstk
	.hidden	g_chkstk
	.type	g_chkstk, @function
g_chkstk:
	pushq	%rcx
	pushq	%rax
	leaq	24(%rsp), %rcx
1:	cmpq	$0x1000, %rax
	jb	2f
	subq	$0x1000, %rcx
	testq	%rcx, (%rcx)
	subq	$0x1000, %rax
	jmp	1b
2:	subq	%rax, %rcx
	testq	%rcx, (%rcx)
	popq	%rax
	popq	%rcx
	ret
	.size	g_chkstk, .-g_chkstk

/*
 * setjmp family. A Darwin jmp_buf is 148 bytes, smaller than glibc's, so the
 * host versions would overflow it. Layout: 0 rbx, 8 rbp, 16 r12, 24 r13,
 * 32 r14, 40 r15, 48 rsp, 56 rip, 64 mxcsr, 68 x87 cw, 72 mask saved?, 76 mask
 */
	.globl	g_setjmp, g__setjmp, g_sigsetjmp, g_longjmp
	.hidden	g_setjmp, g__setjmp, g_sigsetjmp, g_longjmp
	.type	g_setjmp, @function
	.type	g__setjmp, @function
	.type	g_sigsetjmp, @function
	.type	g_longjmp, @function
g__setjmp:
	xorl	%esi, %esi
	jmp	g_sigsetjmp
g_setjmp:
	movl	$1, %esi
g_sigsetjmp:
	pushq	%rdi
	addq	$72, %rdi
	call	prev_jmp_savemask
	popq	%rdi
	movq	%rbx, (%rdi)
	movq	%rbp, 8(%rdi)
	movq	%r12, 16(%rdi)
	movq	%r13, 24(%rdi)
	movq	%r14, 32(%rdi)
	movq	%r15, 40(%rdi)
	leaq	8(%rsp), %rax
	movq	%rax, 48(%rdi)
	movq	(%rsp), %rax
	movq	%rax, 56(%rdi)
	stmxcsr	64(%rdi)
	fnstcw	68(%rdi)
	xorl	%eax, %eax
	ret
g_longjmp:
	pushq	%rbx
	pushq	%rdi
	pushq	%rsi
	addq	$72, %rdi
	call	prev_jmp_restoremask
	popq	%rsi
	popq	%rdi
	movl	%esi, %eax
	testl	%eax, %eax
	jne	1f
	incl	%eax
1:	ldmxcsr	64(%rdi)
	fldcw	68(%rdi)
	movq	(%rdi), %rbx
	movq	8(%rdi), %rbp
	movq	16(%rdi), %r12
	movq	24(%rdi), %r13
	movq	32(%rdi), %r14
	movq	40(%rdi), %r15
	movq	48(%rdi), %rsp
	jmpq	*56(%rdi)

/* prev_enter_unixthread(entry, sp): start a program the way execve() does. */
	.globl	prev_enter_unixthread
	.hidden	prev_enter_unixthread
	.type	prev_enter_unixthread, @function
prev_enter_unixthread:
	movq	%rsi, %rsp
	xorl	%ebp, %ebp
	jmpq	*%rdi

/*
 * getcontext family. Darwin's ucontext_t keeps the signal mask at 4, the stack
 * at 8 and the link at 32; registers go in the machine part, from 56 on.
 */
	.macro	SAVE_CTX
	movq	%rbx, 56(%rdi)
	movq	%rbp, 64(%rdi)
	movq	%r12, 72(%rdi)
	movq	%r13, 80(%rdi)
	movq	%r14, 88(%rdi)
	movq	%r15, 96(%rdi)
	leaq	8(%rsp), %rax
	movq	%rax, 104(%rdi)
	movq	(%rsp), %rax
	movq	%rax, 112(%rdi)
	stmxcsr	120(%rdi)
	fnstcw	124(%rdi)
	.endm
	.globl	g_getcontext, g_setcontext, g_swapcontext, prev_context_start
	.hidden	g_getcontext, g_setcontext, g_swapcontext, prev_context_start
	.type	g_getcontext, @function
	.type	g_setcontext, @function
	.type	g_swapcontext, @function
	.type	prev_context_start, @function
g_getcontext:
	SAVE_CTX
	jmp	prev_context_save_mask
g_swapcontext:
	SAVE_CTX
	pushq	%rsi
	call	prev_context_save_mask
	popq	%rdi
g_setcontext:
	pushq	%rdi
	call	prev_context_load_mask
	popq	%rdi
	movq	56(%rdi), %rbx
	movq	64(%rdi), %rbp
	movq	72(%rdi), %r12
	movq	80(%rdi), %r13
	movq	88(%rdi), %r14
	movq	96(%rdi), %r15
	movq	104(%rdi), %rsp
	ldmxcsr	120(%rdi)
	fldcw	124(%rdi)
	xorl	%eax, %eax
	jmpq	*112(%rdi)
/* r12 = function, r13 = context, rsp -> six register arguments. */
prev_context_start:
	popq	%rdi
	popq	%rsi
	popq	%rdx
	popq	%rcx
	popq	%r8
	popq	%r9
	call	*%r12
	movq	%r13, %rdi
	call	prev_context_done
	ud2

	.section .note.GNU-stack,"",@progbits
