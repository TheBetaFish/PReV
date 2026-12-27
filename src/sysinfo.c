/*
 * What programs ask about the machine: the CPU page every macOS process has,
 * memory and processor use, and other processes. There are no Mac devices, so
 * the few IOKit calls here simply find nothing.
 */
#include <cpuid.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/sysctl.h>
#endif
#include "darwin.h"
#include "prev.h"

/*
 * The "commpage": a read-only page at a fixed address where macOS describes the
 * CPU. Some Go and C libraries read it directly. The offsets are fixed too.
 */
#define COMMPAGE 0x7fffffe00000

static uint64_t cpu_caps(void)
{
	uint64_t c = 0x1 | 0x2 | 0x4 | 0x20 | 0x80 | 0x200; /* MMX SSE SSE2, 64-byte lines, fast TLS, 64-bit */
	__builtin_cpu_init();
#define HAS(f, bit) if (__builtin_cpu_supports(f)) c |= (uint64_t)1 << (bit)
	HAS("sse3", 3); HAS("ssse3", 8); HAS("sse4.1", 10); HAS("sse4.2", 11);
	HAS("aes", 12); HAS("avx", 24); HAS("fma", 28); HAS("avx2", 29);
	HAS("bmi", 30); HAS("bmi2", 31);
	HAS("avx512f", 38); HAS("avx512cd", 39); HAS("avx512dq", 40); HAS("avx512bw", 41);
	HAS("avx512ifma", 42); HAS("avx512vl", 43); HAS("avx512vbmi", 44);
#undef HAS
	return c;
}

void commpage_setup(void)
{
	long cpus = sysconf(_SC_NPROCESSORS_ONLN);
	uint8_t n = cpus < 1 ? 1 : cpus > 255 ? 255 : (uint8_t)cpus;
	uint64_t caps = cpu_caps() | (uint64_t)n << 16;
	uint64_t mem = (uint64_t)sysconf(_SC_PHYS_PAGES) * (uint64_t)sysconf(_SC_PAGESIZE);
	uint32_t low = (uint32_t)caps;
	uint16_t version = 14, line = 64;
#ifdef __FreeBSD__
	int how = MAP_FIXED | MAP_EXCL;
#else
	int how = MAP_FIXED_NOREPLACE;
#endif
	/*
	 * It sits just below the top of the address space, where the stack may be.
	 * Without room for both, go without: few programs look.
	 */
	uintptr_t here = (uintptr_t)&caps;
	uint8_t *p = (uint8_t *)COMMPAGE;
	if (here > COMMPAGE && here - COMMPAGE < 16 << 20) {
		dbg("no room for the CPU information page next to the stack");
		return;
	}
	uint8_t *got = mmap(p, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | how, -1, 0);
	if (got != p) {
		if (got != MAP_FAILED)
			munmap(got, 4096);
		dbg("no room for the CPU information page");
		return;
	}
	memcpy(p, "commpage 64-bit", 16);
	memcpy(p + 0x10, &caps, 8);
	memcpy(p + 0x1e, &version, 2);
	memcpy(p + 0x20, &low, 4);
	memcpy(p + 0x26, &line, 2);
	p[0x34] = p[0x35] = p[0x36] = n;	/* active, physical, logical */
	memcpy(p + 0x38, &mem, 8);
	p[0x44] = p[0x45] = 12;			/* page shift: kernel, user */
	mprotect(p, 4096, PROT_READ);
}

/* The CPU's name, as in "machdep.cpu.brand_string". */
const char *cpu_brand(void)
{
	static char b[49];
	unsigned r[12] = { 0 }, top;
	if (b[0])
		return b;
	top = __get_cpuid_max(0x80000000, NULL);
	for (unsigned i = 0; top >= 0x80000004 && i < 3; i++)
		__cpuid(0x80000002 + i, r[i * 4], r[i * 4 + 1], r[i * 4 + 2], r[i * 4 + 3]);
	char t[49] = { 0 };
	memcpy(t, r, 48);
	snprintf(b, sizeof b, "%s", t[0] ? t + strspn(t, " ") : "x86_64");
	return b;
}

/* ---- Mach host calls ---- */
#define KERN_FAILURE 5
#define KERN_INVALID_ARGUMENT 4

struct mem { uint64_t total, avail, active, inactive, wired; };	/* in bytes */
static bool mem_now(struct mem *m)
{
	uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
	memset(m, 0, sizeof *m);
	m->total = (uint64_t)sysconf(_SC_PHYS_PAGES) * page;
#ifdef __FreeBSD__
	static const char *const names[] = { "vm.stats.vm.v_free_count",
	    "vm.stats.vm.v_active_count", "vm.stats.vm.v_inactive_count", "vm.stats.vm.v_wire_count" };
	uint64_t *const to[] = { &m->avail, &m->active, &m->inactive, &m->wired };
	for (int i = 0; i < 4; i++) {
		unsigned v = 0;
		size_t l = sizeof v;
		if (sysctlbyname(names[i], &v, &l, NULL, 0) < 0)
			return false;
		*to[i] = v * page;
	}
#else
	char line[256];
	unsigned long long kb;
	FILE *f = fopen("/proc/meminfo", "re");
	if (!f)
		return false;
	while (fgets(line, sizeof line, f)) {
		if (sscanf(line, "MemFree: %llu", &kb) == 1) m->avail = kb << 10;
		else if (sscanf(line, "Active: %llu", &kb) == 1) m->active = kb << 10;
		else if (sscanf(line, "Inactive: %llu", &kb) == 1) m->inactive = kb << 10;
	}
	fclose(f);
	uint64_t known = m->avail + m->active + m->inactive;
	m->wired = m->total > known ? m->total - known : 0;
#endif
	return true;
}

/* Fills up to max rows of user, system, idle, nice ticks (100 a second). Row -1 is the sum. */
static int cpu_ticks(uint32_t (*out)[4], int max, uint32_t sum[4])
{
	int n = 0;
#ifdef __FreeBSD__
	long t[256 * 5];			/* user nice system interrupt idle */
	size_t l = sizeof t;
	if (sysctlbyname("kern.cp_times", t, &l, NULL, 0) < 0 && errno != ENOMEM)
		return 0;
	memset(sum, 0, 16);
	for (n = 0; n < max && (size_t)(n + 1) * 5 * sizeof *t <= l; n++) {
		const long *c = t + n * 5;
		uint32_t v[4] = { (uint32_t)c[0], (uint32_t)(c[2] + c[3]), (uint32_t)c[4], (uint32_t)c[1] };
		memcpy(out[n], v, sizeof v);
		for (int i = 0; i < 4; i++)
			sum[i] += v[i];
	}
#else
	char line[512];
	FILE *f = fopen("/proc/stat", "re");
	if (!f)
		return 0;
	while (n < max && fgets(line, sizeof line, f) && !strncmp(line, "cpu", 3)) {
		unsigned long long u = 0, ni = 0, s = 0, id = 0, io = 0, irq = 0, soft = 0;
		sscanf(line, "%*s %llu %llu %llu %llu %llu %llu %llu", &u, &ni, &s, &id, &io, &irq, &soft);
		uint32_t v[4] = { (uint32_t)u, (uint32_t)(s + irq + soft), (uint32_t)(id + io), (uint32_t)ni };
		memcpy(line[3] == ' ' ? sum : out[n++], v, sizeof v);
	}
	fclose(f);
#endif
	return n;
}

static uint32_t g_mach_host_self(void) { return 0x103; }
static int g_host_statistics(uint32_t host, int what, uint32_t *out, uint32_t *count)
{
	uint32_t v[40] = { 0 }, n;
	(void)host;
	if (what == 1) {			/* HOST_LOAD_INFO: thousandths */
		double l[3];
		if (getloadavg(l, 3) != 3)
			return KERN_FAILURE;
		for (int i = 0; i < 3; i++)
			v[i] = v[i + 3] = (uint32_t)(l[i] * 1000);
		n = 6;
	} else if (what == 3) {			/* HOST_CPU_LOAD_INFO */
		uint32_t rows[256][4];
		if (!cpu_ticks(rows, 256, v))
			return KERN_FAILURE;
		n = 4;
	} else if (what == 2 || what == 4) {	/* HOST_VM_INFO, HOST_VM_INFO64 */
		struct mem m;
		if (!mem_now(&m))
			return KERN_FAILURE;
		uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
		v[0] = (uint32_t)(m.avail / page);
		v[1] = (uint32_t)(m.active / page);
		v[2] = (uint32_t)(m.inactive / page);
		v[3] = (uint32_t)(m.wired / page);
		n = what == 2 ? 15 : 38;
	} else
		return KERN_INVALID_ARGUMENT;
	if (*count < n && what != 2 && what != 4)
		return KERN_FAILURE;
	if (*count > n)
		*count = n;
	memcpy(out, v, *count * sizeof *v);
	return 0;
}
static int g_host_processor_info(uint32_t host, int what, uint32_t *cpus, uint32_t **info, uint32_t *count)
{
	uint32_t rows[256][4], sum[4];
	(void)host;
	if (what != 2)				/* PROCESSOR_CPU_LOAD_INFO */
		return KERN_INVALID_ARGUMENT;
	int n = cpu_ticks(rows, 256, sum);
	if (!n)
		return KERN_FAILURE;
	/* The caller frees this with vm_deallocate(). */
	void *p = mmap(NULL, (size_t)n * 16, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (p == MAP_FAILED)
		return 3;			/* KERN_NO_SPACE */
	memcpy(p, rows, (size_t)n * 16);
	*info = p;
	*cpus = (uint32_t)n;
	*count = (uint32_t)n * 4;
	return 0;
}
static int g_host_page_size(uint32_t host, uint64_t *out)
{
	(void)host;
	*out = (uint64_t)sysconf(_SC_PAGESIZE);
	return 0;
}
static int g_vm_deallocate(uint32_t task, uint64_t at, uint64_t n)
{
	(void)task;
	return !n || !munmap((void *)(uintptr_t)(at & ~(uint64_t)4095), n + (at & 4095)) ? 0 : 1;
}

/* ---- processes ---- */
static int g_proc_pidpath(int pid, char *b, uint32_t n)
{
	ssize_t r;
	if (pid == getpid())
		r = snprintf(b, n, "%s", guest_exe);
	else {
#ifdef __FreeBSD__
		int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, pid };
		size_t l = n;
		r = sysctl(mib, 4, b, &l, NULL, 0) < 0 ? -1 : (ssize_t)strlen(b);
#else
		char p[40];
		snprintf(p, sizeof p, "/proc/%d/exe", pid);
		r = readlink(p, b, n ? n - 1 : 0);
		if (r >= 0 && n)
			b[r] = 0;
		else if (errno == ENOENT)
			errno = ESRCH;
#endif
	}
	return r < 0 ? 0 : (int)(r < (ssize_t)n ? r : (ssize_t)n);
}
/* Nothing filled in: callers treat it like a process they may not look at. */
static int g_proc_pidinfo(void) { errno = EPERM; return 0; }

/* ---- IOKit: a Mac with no devices ---- */
#define NO_DEVICES "there are no Mac devices here, so none will be found"
static void *g_IOServiceMatching(const char *name) { (void)name; STUB(NO_DEVICES); return NULL; }
static uint32_t g_IOServiceGetMatchingService(uint32_t port, void *match)
{
	(void)port; (void)match;
	STUB(NO_DEVICES);
	return 0;
}
static int g_IOServiceGetMatchingServices(uint32_t port, void *match, uint32_t *iter)
{
	(void)port; (void)match;
	STUB(NO_DEVICES);
	*iter = 0;
	return 0;
}
static uint32_t g_IOIteratorNext(uint32_t it) { (void)it; STUB(NO_DEVICES); return 0; }
static int g_IOObjectRelease(uint32_t o) { (void)o; STUB(NO_DEVICES); return 0; }
static int g_IOServiceClose(uint32_t c) { (void)c; STUB(NO_DEVICES); return 0; }
static void *g_IORegistryEntryCreateCFProperty(void) { STUB(NO_DEVICES); return NULL; }
static int io_unsupported(void) { return (int)0xe00002c7; }	/* kIOReturnUnsupported */
static const uint32_t io_port;

const struct builtin sysinfo_builtins[] = {
	G(mach_host_self) G(host_statistics) N("_host_statistics64", g_host_statistics)
	G(host_processor_info) G(host_page_size) G(vm_deallocate)
	N("_mach_vm_deallocate", g_vm_deallocate)
	G(proc_pidpath) G(proc_pidinfo)
	G(IOServiceMatching) G(IOServiceGetMatchingService) G(IOServiceGetMatchingServices)
	G(IOIteratorNext) G(IOObjectRelease) G(IOServiceClose) G(IORegistryEntryCreateCFProperty)
	N("_IOServiceOpen", io_unsupported) N("_IOConnectCallStructMethod", io_unsupported)
	N("_IOConnectCallMethod", io_unsupported)
	N("_kIOMasterPortDefault", &io_port) N("_kIOMainPortDefault", &io_port)
	{ NULL, NULL }
};
