/*
 * Raw Darwin system calls: a `syscall` instruction in guest code with
 * rax = class << 24 | number. Most programs only use libSystem, so this is
 * switched on only when a loaded image contains the instruction.
 *
 * Linux:   a seccomp filter turns the Darwin number range into SIGSYS.
 * FreeBSD: the kernel sends SIGSYS for unknown numbers by itself.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <poll.h>
#include <ucontext.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif
#endif
#include "darwin.h"
#include "prev.h"

#ifdef __linux__
#define REG(uc, linux_name, bsd_name) ((uc)->uc_mcontext.gregs[linux_name])
#else
#define REG(uc, linux_name, bsd_name) ((uc)->uc_mcontext.bsd_name)
#endif
#define CARRY 1

/* Returns the result, or -1 with a host errno. *unknown is set for ENOSYS. */
static int64_t dispatch(uint64_t nr, const int64_t a[6], bool *unknown)
{
	void *p0 = (void *)a[0], *p1 = (void *)a[1];
	uint32_t n = nr & 0xffffff;

	if (nr >> 24 == 1) {		/* Mach traps */
		switch (n) {
		case 26: case 27: case 28: return 0x103;	/* some port name */
		}
		*unknown = true;
		return -1;
	}
	if (nr >> 24 == 2) switch (n) {
	case 1: _exit((int)a[0]);
	case 3: case 396: return read((int)a[0], p1, (size_t)a[2]);
	case 4: case 397: return g_write((int)a[0], p1, (size_t)a[2]);
	case 5: case 398: return g_open_mode(p0, (int)a[1], (int)a[2]);
	case 6: case 399: return g_close((int)a[0]);
	case 7: case 400: return g_wait4((pid_t)a[0], p1, (int)a[2], (void *)a[3]);
	case 9: return link(p0, p1);
	case 10: return unlink(p0);
	case 12: return chdir(p0);
	case 15: return chmod(p0, (mode_t)a[1]);
	case 20: return getpid();
	case 24: return getuid();
	case 25: return geteuid();
	case 33: return g_access(p0, (int)a[1]);
	case 37: return g_kill((pid_t)a[0], (int)a[1]);
	case 39: return getppid();
	case 41: return g_dup((int)a[0]);
	case 43: return getegid();
	case 47: return getgid();
	case 54: return g_ioctl_arg((int)a[0], (unsigned long)a[1], (void *)a[2]);
	case 57: return symlink(p0, p1);
	case 58: return readlink(p0, p1, (size_t)a[2]);
	case 59: return g_execve(p0, p1, (void *)a[2]);
	case 73: return munmap(p0, (size_t)a[1]);
	case 74: return mprotect(p0, (size_t)a[1], (int)a[2]);
	case 90: return g_dup2((int)a[0], (int)a[1]);
	case 92: case 406: return g_fcntl_arg((int)a[0], (int)a[1], (long)a[2]);
	case 95: return fsync((int)a[0]);
	case 27: case 401: return g_recvmsg((int)a[0], p1, (int)a[2]);
	case 28: case 402: return g_sendmsg((int)a[0], p1, (int)a[2]);
	case 29: case 403:
		return g_recvfrom((int)a[0], p1, (size_t)a[2], (int)a[3], (void *)a[4], (uint32_t *)a[5]);
	case 30: case 404: return g_accept((int)a[0], p1, (uint32_t *)a[2]);
	case 31: return g_getpeername((int)a[0], p1, (uint32_t *)a[2]);
	case 32: return g_getsockname((int)a[0], p1, (uint32_t *)a[2]);
	case 97: return g_socket((int)a[0], (int)a[1], (int)a[2]);
	case 98: case 409: return g_connect((int)a[0], p1, (uint32_t)a[2]);
	case 104: return g_bind((int)a[0], p1, (uint32_t)a[2]);
	case 105: return g_setsockopt((int)a[0], (int)a[1], (int)a[2], (void *)a[3], (uint32_t)a[4]);
	case 106: return listen((int)a[0], (int)a[1]);
	case 118: return g_getsockopt((int)a[0], (int)a[1], (int)a[2], (void *)a[3], (uint32_t *)a[4]);
	case 133: case 413:
		return g_sendto((int)a[0], p1, (size_t)a[2], (int)a[3], (void *)a[4], (uint32_t)a[5]);
	case 134: return shutdown((int)a[0], (int)a[1]);
	case 135: return g_socketpair((int)a[0], (int)a[1], (int)a[2], (int *)a[3]);
	case 230: case 417: return poll(p0, (nfds_t)(uint32_t)a[1], (int)a[2]);
	case 362: return g_kqueue();
	case 363: return g_kevent((int)a[0], p1, (int)a[2], (void *)a[3], (int)a[4], (void *)a[5]);
	case 116: {
		struct d_timeval *t = p0;
		struct timespec h;
		clock_gettime(CLOCK_REALTIME, &h);
		if (t) {
			t->sec = h.tv_sec;
			t->usec = (int32_t)(h.tv_nsec / 1000);
		}
		return 0;
	}
	case 120: case 411: return readv((int)a[0], p1, (int)a[2]);
	case 121: case 412: return g_writev((int)a[0], p1, (int)a[2]);
	case 128: return rename(p0, p1);
	case 136: return mkdir(p0, (mode_t)a[1]);
	case 137: return rmdir(p0);
	case 153: case 414: return pread((int)a[0], p1, (size_t)a[2], a[3]);
	case 154: case 415: return pwrite((int)a[0], p1, (size_t)a[2], a[3]);
	case 197: return (int64_t)g_mmap(p0, (size_t)a[1], (int)a[2], (int)a[3], (int)a[4], a[5]);
	case 199: return lseek((int)a[0], a[1], (int)a[2]);
	case 200: return truncate(p0, a[1]);
	case 201: return ftruncate((int)a[0], a[1]);
	case 274: return g_sysctlbyname(p0, (void *)a[2], (size_t *)a[3], (void *)a[4], (size_t)a[5]);
	case 327: return getuid() != geteuid() || getgid() != getegid();
	case 338: return g_stat(p0, p1);
	case 339: return g_fstat((int)a[0], p1);
	case 340: return g_lstat(p0, p1);
	case 463: return g_openat_mode((int)a[0], p1, (int)a[2], (int)a[3]);
	case 470: return g_fstatat((int)a[0], p1, (void *)a[2], (int)a[3]);
	case 500: return getentropy(p0, (size_t)a[1]);
	}
	*unknown = true;
	return -1;
}

#ifdef __FreeBSD__
/*
 * By the time the signal arrives the kernel has replaced rax with ENOSYS.
 * With patches/bryairbsd-sigsys-syscall.patch it reports the number in
 * si_syscall. Otherwise look for the `mov $number, %eax` that compilers and
 * hand-written code put shortly before the instruction.
 */
static uint64_t syscall_number(const siginfo_t *si, uint64_t rip)
{
	const uint8_t *ip = (const uint8_t *)(uintptr_t)(rip - 2);
	uint32_t v;

	if ((uint32_t)si->si_syscall >> 24)
		return (uint32_t)si->si_syscall;
	for (int back = 5; back <= 48; back++)
		if (ip[-back] == 0xb8) {
			memcpy(&v, ip - back + 1, 4);
			if ((v >> 24 == 1 || v >> 24 == 2) && (v & 0xffffff) < 1024)
				return v;
		}
	die("cannot tell which system call was made at %p; apply the PReV kernel patch",
	    (const void *)ip);
}
#endif

static void on_sigsys(int sig, siginfo_t *si, void *ctx)
{
	ucontext_t *uc = ctx;
	int saved = errno;
	bool unknown = false;
	(void)sig;

#ifdef __linux__
	if (si->si_code != SYS_SECCOMP)
		return;
	uint64_t nr = (uint32_t)si->si_syscall;
	int64_t a4 = REG(uc, REG_R10, mc_r10);
#else
	uint64_t nr = syscall_number(si, (uint64_t)uc->uc_mcontext.mc_rip);
	int64_t a4 = uc->uc_mcontext.mc_rcx;	/* the kernel moves r10 there */
#endif
	int64_t a[6] = { REG(uc, REG_RDI, mc_rdi), REG(uc, REG_RSI, mc_rsi),
	    REG(uc, REG_RDX, mc_rdx), a4, REG(uc, REG_R8, mc_r8), REG(uc, REG_R9, mc_r9) };

	errno = 0;
	int64_t r = dispatch(nr, a, &unknown);
	if (unknown)
		dbg("unknown system call 0x%llx", (unsigned long long)nr);
	if (unknown && nr >> 24 == 1) {
		r = 5;			/* KERN_FAILURE; Mach traps don't use carry */
	} else if (unknown || (r == -1 && errno)) {
		r = unknown ? D_ENOSYS : errno_to_darwin(errno);
		REG(uc, REG_EFL, mc_rflags) |= CARRY;
	} else {
		REG(uc, REG_EFL, mc_rflags) &= ~(int64_t)CARRY;
		if (nr >> 24 == 2)
			REG(uc, REG_RDX, mc_rdx) = 0;
	}
	REG(uc, REG_RAX, mc_rax) = r;
	errno = saved;
}

void trap_install(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof sa);
	sa.sa_sigaction = on_sigsys;
	sa.sa_flags = SA_SIGINFO | SA_NODEFER | SA_RESTART;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGSYS, &sa, NULL) < 0)
		die("sigaction(SIGSYS): %s", strerror(errno));

#ifdef __linux__
	/* Darwin classes 1-3; well clear of Linux numbers and the x32 bit. */
	struct sock_filter f[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 4),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x1000000, 0, 2),
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x4000000, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = { sizeof f / sizeof f[0], f };

	/* The kernel requires this; the cost is that children can't gain setuid rights. */
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
	    prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0)
		die("cannot trap raw system calls: %s", strerror(errno));
#endif
	dbg("raw system call trap installed");
}
