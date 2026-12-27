/* What programs written without libSystem's help, Go's above all, ask of a Mac. */
#include "check.h"
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/ucontext.h>
#include <unistd.h>
extern int proc_pidpath(int, void *, uint32_t);
extern int mach_vm_region(uint32_t, uint64_t *, uint64_t *, int, void *, uint32_t *, uint32_t *);
extern int proc_regionfilename(int, uint64_t, void *, uint32_t);
extern uint32_t mach_task_self_;

/* A handler may change the interrupted code's registers. Go recovers from nil pointers this way. */
extern char skip[] __asm__("skip_here");
static volatile int seen;
static void fix(int sig, siginfo_t *i, void *u)
{
	ucontext_t *c = u;
	seen = sig == SIGSEGV && c->uc_mcontext->__ss.__rbx == 0x1234 && i->si_addr == (void *)8;
	c->uc_mcontext->__ss.__rip = (uint64_t)skip;
	c->uc_mcontext->__ss.__rax = 77;
	c->uc_mcontext->__fs.__fpu_xmm3.__xmm_reg[0] = 5;
}
static void registers(void)
{
	struct sigaction a = { .sa_flags = SA_SIGINFO | SA_ONSTACK };
	stack_t alt = { .ss_sp = malloc(65536), .ss_size = 65536 };
	long rax;
	unsigned char x[16] = { 9 };
	a.sa_sigaction = fix;
	CHECK(!sigaltstack(&alt, NULL) && !sigaction(SIGSEGV, &a, NULL));
	__asm__ volatile("movl $0x1234, %%ebx; movl $8, %%ecx; movb (%%rcx), %%al\n"
	    "skip_here: movdqu %%xmm3, %1" : "=a"(rax), "=m"(x) : : "rbx", "rcx", "xmm3", "memory");
	CHECK(seen && rax == 77 && x[0] == 5);
}

/* Every thread has its own block at %gs, with room from 0x30 for the program. */
static void *gs(void *mine)
{
	void *back, *self;
	__asm__ volatile("movq %0, %%gs:0x30" : : "r"(mine));
	usleep(20000);
	__asm__ volatile("movq %%gs:0x30, %0; movq %%gs:0, %1" : "=r"(back), "=r"(self));
	return (void *)(long)(back == mine && self == pthread_self());
}

int main(int argc, char **argv, char **envp, char **apple)
{
	/* argv, environment and apple strings lie one after the other. */
	char **p = argv + argc + 1;
	CHECK(p == envp);
	while (*p)
		p++;
	CHECK(p + 1 == apple && !strncmp(apple[0], "executable_path=/", 17));

	registers();
	pthread_t t[4];
	for (long i = 0; i < 4; i++)
		CHECK(!pthread_create(&t[i], NULL, gs, (void *)(i + 1)));
	CHECK(gs((void *)99L));
	for (int i = 0; i < 4; i++) {
		void *ok;
		CHECK(!pthread_join(t[i], &ok) && ok);
	}

	/* The CPU page, read the way CPU-detection libraries do. */
	const char *cpu = (const char *)0x7fffffe00000;
	int fds[2];
	CHECK(!pipe(fds));
	if (write(fds[1], cpu, 16) == 16) {	/* there may be no room for it */
		CHECK(!memcmp(cpu, "commpage 64-bit", 16) && *(const uint16_t *)(cpu + 0x1e) >= 13);
		CHECK((*(const uint64_t *)(cpu + 0x10) & 0x207) == 0x207);
	}

	/* A name becomes a number, and the number a value. */
	int mib[CTL_MAXNAME], set[2] = { 0, 3 };
	char host[256], host2[256];
	size_t n = sizeof mib, len = sizeof host;
	CHECK(!sysctl(set, 2, mib, &n, "kern.hostname", 13) && n == 2 * sizeof(int));
	CHECK(mib[0] == CTL_KERN && mib[1] == KERN_HOSTNAME);
	CHECK(!sysctl(mib, 2, host, &len, NULL, 0) && len == strlen(host) + 1);
	CHECK(!gethostname(host2, sizeof host2) && !strcmp(host, host2));
	n = sizeof mib;
	CHECK(sysctl(set, 2, mib, &n, "no.such", 7) < 0 && errno == ENOENT);

	/* The interface list as routing messages agrees with getifaddrs. */
	int route[6] = { CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST, 0 }, links = 0, inet = 0;
	CHECK(!sysctl(route, 6, NULL, &len, NULL, 0) && len);
	char *b = malloc(len), *at;
	CHECK(!sysctl(route, 6, b, &len, NULL, 0));
	for (at = b; at < b + len; at += ((struct if_msghdr *)at)->ifm_msglen) {
		struct if_msghdr *m = (struct if_msghdr *)at;
		CHECK(m->ifm_msglen && !(m->ifm_msglen & 3) && m->ifm_version == RTM_VERSION);
		if (m->ifm_type == RTM_IFINFO) {
			struct sockaddr_dl *d = (struct sockaddr_dl *)(m + 1);
			char name[IF_NAMESIZE] = { 0 };
			CHECK(m->ifm_addrs == RTA_IFP && d->sdl_family == AF_LINK && d->sdl_nlen < IF_NAMESIZE);
			memcpy(name, d->sdl_data, d->sdl_nlen);
			CHECK(if_nametoindex(name) == m->ifm_index);
			links++;
		} else {
			CHECK(m->ifm_type == RTM_NEWADDR);
			inet++;
		}
	}
	CHECK(at == b + len);
	struct ifaddrs *all, *i;
	CHECK(!getifaddrs(&all));
	for (i = all; i; i = i->ifa_next)
		if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET)
			inet--;
		else if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET6)
			inet--;
	CHECK(links && !inet);
	len = 1;
	CHECK(sysctl(route, 6, b, &len, NULL, 0) < 0 && errno == ENOMEM);

	/* Mounted filesystems: the count first, then the list. */
	int mounts = getfsstat(NULL, 0, MNT_NOWAIT);
	CHECK(mounts > 0);
	struct statfs *f = calloc((size_t)mounts, sizeof *f);
	mounts = getfsstat(f, mounts * (int)sizeof *f, MNT_NOWAIT);
	CHECK(mounts > 0 && f[0].f_mntonname[0] == '/');

	/* Where the program is mapped, for profilers. */
	char self[1024], file[1024];
	CHECK(proc_pidpath(getpid(), self, sizeof self) > 0 && !strcmp(self, apple[0] + 16));
	uint64_t addr = (uint64_t)main, size;
	uint32_t info[9], count = 9, object;
	CHECK(!mach_vm_region(mach_task_self_, &addr, &size, 9, info, &count, &object));
	CHECK(addr <= (uint64_t)main && (uint64_t)main < addr + size && (info[0] & 4));
	CHECK(proc_regionfilename(getpid(), addr, file, sizeof file) > 0 && !strcmp(file, self));
	puts("ok");
}
