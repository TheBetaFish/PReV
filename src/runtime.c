/*
 * What the C++ runtime dylibs, and compiled code in general, expect from the
 * system beyond libc: unwind tables, address lookup, futex-like waits,
 * 128-bit arithmetic and copyfile.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/umtx.h>
#include <sys/param.h>
#include <sys/mount.h>
#else
#include <linux/futex.h>
#include <mntent.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#endif
#include "darwin.h"
#include "macho.h"
#include "prev.h"

static int fail(int e) { errno = e; return -1; }

/* ---- images ---- */

static struct image *image_at(const void *p)
{
	uint64_t a = (uint64_t)(uintptr_t)p;
	for (struct image *i = images; i; i = i->next)
		if (a - (uint64_t)i->slide - i->vmlo < i->vmhi - i->vmlo)
			return i;
	return NULL;
}

/* The unwinder asks this for every frame it walks. */
struct unwind_sections {
	const void *header, *dwarf;
	uintptr_t dwarf_len;
	const void *compact;
	uintptr_t compact_len;
};
static bool g__dyld_find_unwind_sections(void *pc, struct unwind_sections *u)
{
	struct image *i = image_at(pc);
	if (!i)			/* host code: tells the unwinder to stop */
		return false;
	memset(u, 0, sizeof *u);
	u->header = image_addr(i, i->vmbase);
	u->dwarf = image_section(i, "__TEXT", "__eh_frame", &u->dwarf_len);
	u->compact = image_section(i, "__TEXT", "__unwind_info", &u->compact_len);
	return true;
}
static void g__dyld_register_func_for_add_image(void (*f)(const void *, intptr_t))
{
	for (struct image *i = images; i; i = i->next)	/* images are never added later */
		f(image_addr(i, i->vmbase), i->slide);
}
static void g__dyld_register_func_for_remove_image(void (*f)(const void *, intptr_t)) { (void)f; }

struct d_dlinfo { const char *fname; void *fbase; const char *sname; void *saddr; };
static int g_dladdr(const void *p, struct d_dlinfo *d)
{
	struct image *i = image_at(p);
	if (!i)
		return 0;
	memset(d, 0, sizeof *d);
	d->fname = i->path;
	d->fbase = image_addr(i, i->vmbase);
	uint64_t addr;
	const char *s = image_nearest_symbol(i, (uint64_t)(uintptr_t)p - (uint64_t)i->slide, &addr);
	if (s) {
		d->sname = *s == '_' ? s + 1 : s;
		d->saddr = image_addr(i, addr);
	}
	return 1;
}

/* Darwin code always keeps frame pointers, so following them is reliable. */
static int __attribute__((noinline)) g_backtrace(void **out, int max)
{
	uintptr_t *fp = __builtin_frame_address(0);
	int n = 0;
	while (n < max && fp && image_at((void *)fp[1])) {
		uintptr_t *up = (uintptr_t *)fp[0];
		out[n++] = (void *)fp[1];
		if (up <= fp || up - fp > (8 << 20) / 8 || ((uintptr_t)up & 7))
			break;
		fp = up;
	}
	return n;
}
static int frame_text(char *b, size_t size, int n, void *pc)
{
	struct d_dlinfo d;
	const char *base = "???";
	if (g_dladdr(pc, &d)) {
		base = strrchr(d.fname, '/') + 1;
		if (d.sname)
			return snprintf(b, size, "%-4d%-35s 0x%016lx %s + %ld", n, base,
			    (unsigned long)pc, d.sname, (long)((char *)pc - (char *)d.saddr));
	}
	return snprintf(b, size, "%-4d%-35s 0x%016lx", n, base, (unsigned long)pc);
}
static char **g_backtrace_symbols(void *const *pc, int n)
{
	size_t total = (size_t)n * sizeof(char *);
	for (int i = 0; i < n; i++)
		total += (size_t)frame_text(NULL, 0, i, pc[i]) + 1;
	char **v = malloc(total ? total : 1), *p = (char *)(v + n);
	for (int i = 0; v && i < n; i++) {
		v[i] = p;
		p += frame_text(p, total, i, pc[i]) + 1;
	}
	return v;
}
static void g_backtrace_symbols_fd(void *const *pc, int n, int fd)
{
	char b[1024];
	for (int i = 0; i < n; i++) {
		int l = frame_text(b, sizeof b - 1, i, pc[i]);
		if (l > (int)sizeof b - 2)
			l = (int)sizeof b - 2;
		b[l] = '\n';
		if (write(fd, b, (size_t)l + 1) < 0)
			return;
	}
}

/* ---- __ulock: what std::atomic::wait and friends sit on ---- */

#define ULF_WAKE_ALL	0x100
#define ULF_NO_ERRNO	0x1000000

static int g___ulock_wait(uint32_t op, void *addr, uint64_t value, uint32_t usec)
{
	uint32_t kind = op & 0xff;
	int e = 0;

	if (kind != 1 && kind != 3 && kind != 5 && kind != 6) {
		e = ENOTSUP;
	} else if ((kind >= 5) && __atomic_load_n((uint64_t *)addr, __ATOMIC_SEQ_CST) != value) {
		return 0;
	} else {
		struct timespec t = { usec / 1000000, (long)(usec % 1000000) * 1000 };
#ifdef __FreeBSD__
		if (_umtx_op(addr, kind >= 5 ? UMTX_OP_WAIT : UMTX_OP_WAIT_UINT, (u_long)value,
		    usec ? (void *)sizeof t : NULL, usec ? &t : NULL) < 0)
#else
		/*
		 * A futex compares 32 bits, so a change to only the high half of a
		 * 64-bit value could slip in, wake included, just before we sleep.
		 * Sleep in short naps then; callers must expect early returns.
		 */
		bool nap = kind >= 5 && (!usec || usec > 10000);
		if (nap)
			t = (struct timespec){ 0, 10000000 };
		if (syscall(SYS_futex, addr, FUTEX_WAIT, (uint32_t)value, usec || nap ? &t : NULL,
		    NULL, 0) < 0 && !(nap && errno == ETIMEDOUT))
#endif
			e = errno == EAGAIN ? 0 : errno;	/* EAGAIN: already changed */
	}
	if (!e)
		return 0;
	return op & ULF_NO_ERRNO ? -errno_to_darwin(e) : fail(e);
}
static int g___ulock_wake(uint32_t op, void *addr, uint64_t value)
{
	int n = op & ULF_WAKE_ALL ? INT_MAX : 1;
	(void)value;
#ifdef __FreeBSD__
	int r = _umtx_op(addr, UMTX_OP_WAKE, (u_long)n, NULL, NULL);
#else
	long r = syscall(SYS_futex, addr, FUTEX_WAKE, n, NULL, NULL, 0);
#endif
	if (r >= 0)
		return 0;
	return op & ULF_NO_ERRNO ? -errno_to_darwin(errno) : -1;
}

/* ---- compiler support routines; the host compiler's library has them ---- */

typedef __int128 ti;
typedef unsigned __int128 tu;
ti __divti3(ti, ti), __modti3(ti, ti);
tu __udivti3(tu, tu), __umodti3(tu, tu);
double __floattidf(ti), __floatuntidf(tu);
float __floattisf(ti), __floatuntisf(tu);
ti __fixdfti(double), __fixsfti(float);
tu __fixunsdfti(double), __fixunssfti(float);
static ti g___muloti4(ti a, ti b, int *overflow)
{
	ti r;
	*overflow = __builtin_mul_overflow(a, b, &r);
	return r;
}

/* ---- files ---- */

struct copy_state { off_t copied; };

static int copy_fd(int in, int out, struct copy_state *st)
{
	char b[65536];
	ssize_t n;
	while ((n = read(in, b, sizeof b)) != 0) {
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		for (ssize_t w, d = 0; d < n; d += w)
			if ((w = write(out, b + d, (size_t)(n - d))) < 0) {
				if (errno != EINTR)
					return -1;
				w = 0;
			}
		if (st)
			st->copied += n;
	}
	return 0;
}
/* Copies data and permissions. ACLs and extended attributes are not carried over. */
static int g_fcopyfile(int in, int out, void *state, uint32_t flags)
{
	struct stat st;
	if ((flags & 8) && copy_fd(in, out, state) < 0)
		return -1;
	if ((flags & 2) && (fstat(in, &st) < 0 || fchmod(out, st.st_mode & 07777) < 0))
		return -1;
	return 0;
}
static int g_copyfile(const char *from, const char *to, void *state, uint32_t flags)
{
	struct stat st;
	int in, out, r, e;

	if (flags & (1 << 16 | 1 << 22 | 1 << 23 | 1 << 25))	/* CHECK, PACK, UNPACK, CLONE_FORCE */
		return fail(ENOTSUP);
	if (flags & 1 << 24)	/* CLONE: may fall back to a full, exclusive copy */
		flags |= 0xf | 1 << 17;
	if ((in = open(from, O_RDONLY | O_CLOEXEC | (flags & 1 << 18 ? O_NOFOLLOW : 0))) < 0)
		return -1;
	if (fstat(in, &st) < 0 || !S_ISREG(st.st_mode)) {
		close(in);
		return fail(ENOTSUP);
	}
	if (flags & 1 << 21)
		unlink(to);
	out = open(to, O_WRONLY | O_CREAT | O_CLOEXEC | (flags & 1 << 17 ? O_EXCL : 0) |
	    (flags & 1 << 19 ? O_NOFOLLOW : 0) | (flags & 8 ? O_TRUNC : 0), st.st_mode & 0777);
	if (out < 0) {
		e = errno;
		close(in);
		return fail(e);
	}
	r = g_fcopyfile(in, out, state, flags);
	e = errno;
	close(in);
	if (close(out) < 0 && !r)
		return -1;
	if (!r && (flags & 1 << 20))
		unlink(from);
	errno = e;
	return r;
}
static void *g_copyfile_state_alloc(void) { return calloc(1, sizeof(struct copy_state)); }
static int g_copyfile_state_get(struct copy_state *s, uint32_t what, void *out)
{
	if (what == 8)			/* COPYFILE_STATE_COPIED */
		*(off_t *)out = s->copied;
	else if (what == 10)		/* COPYFILE_STATE_WAS_CLONED: a full copy every time */
		*(bool *)out = false;
	else
		return fail(EINVAL);
	return 0;
}
/* Progress callbacks and the like aren't supported; copying works without them. */
static int g_copyfile_state_set(void) { return fail(EINVAL); }
/* Copy-on-write copies: callers fall back to copying. */
static int g_clonefile(const char *a, const char *b, int f) { (void)a; (void)b; (void)f; return fail(ENOTSUP); }
static int g_fclonefileat(int s, int d, const char *b, int f) { (void)s; (void)d; (void)b; (void)f; return fail(ENOTSUP); }
/* Apple's bulk attribute calls: callers fall back to stat() and readdir(). */
static int g_getattrlist(void) { return fail(ENOTSUP); }
static int g_getattrlistbulk(void) { return fail(ENOTSUP); }
static int g_fsetattrlist(void) { return fail(ENOTSUP); }
static int g_fsctl(void) { return fail(ENOTTY); }
static int g_futimes(int fd, const struct d_timeval *t)
{
	struct timespec ts[2];
	for (int i = 0; t && i < 2; i++) {
		ts[i].tv_sec = t[i].sec;
		ts[i].tv_nsec = (long)t[i].usec * 1000;
	}
	return futimens(fd, t ? ts : NULL);
}
static int g_gethostuuid(uint8_t id[16], const void *wait)
{
	unsigned v[16];
	FILE *f = fopen("/etc/machine-id", "re");
	int n = 0;
	(void)wait;
	while (f && n < 16 && fscanf(f, "%2x", &v[n]) == 1) {
		id[n] = (uint8_t)v[n];
		n++;
	}
	if (f)
		fclose(f);
	return n == 16 ? 0 : fail(ENOENT);
}
static void g_srandomdev(void)
{
	unsigned s = 0;
	if (getentropy(&s, sizeof s))
		s = (unsigned)getpid();
	srandom(s);
}

/* Allocation zones: there is one, and it's malloc. */
static uint64_t the_zone[32];
static void *g_malloc_default_zone(void) { return the_zone; }
static void *g_malloc_create_zone(size_t n, unsigned f) { (void)n; (void)f; return the_zone; }
static void g_malloc_set_zone_name(void *z, const char *n) { (void)z; (void)n; }
static void *g_malloc_zone_malloc(void *z, size_t n) { (void)z; return malloc(n); }
static void *g_malloc_zone_calloc(void *z, size_t n, size_t s) { (void)z; return calloc(n, s); }
static void *g_malloc_zone_realloc(void *z, void *p, size_t n) { (void)z; return realloc(p, n); }
static void *g_malloc_zone_memalign(void *z, size_t a, size_t n)
{
	void *p;
	(void)z;
	return posix_memalign(&p, a, n) ? NULL : p;
}
static void g_malloc_zone_free(void *z, void *p) { (void)z; free(p); }

static int g_fsetxattr(int fd, const char *n, const void *v, size_t l, uint32_t pos, int opt)
{
	(void)fd; (void)n; (void)v; (void)l; (void)pos; (void)opt;
	return fail(ENOTSUP);
}
static int g_copyfile_state_free(void *s) { free(s); return 0; }

static int g_fchmodat(int dir, const char *p, uint16_t m, int flags)
{
	return fchmodat(dir == -2 ? AT_FDCWD : dir, p, m, flags & 0x20 ? AT_SYMLINK_NOFOLLOW : 0);
}
static void conv_times(const struct timespec *in, struct timespec h[2])
{
	for (int i = 0; in && i < 2; i++) {
		h[i] = in[i];
		if (in[i].tv_nsec == -1)
			h[i].tv_nsec = UTIME_NOW;
		else if (in[i].tv_nsec == -2)
			h[i].tv_nsec = UTIME_OMIT;
	}
}
static int g_utimensat(int dir, const char *p, const struct timespec *t, int flags)
{
	struct timespec h[2];
	conv_times(t, h);
	return utimensat(dir == -2 ? AT_FDCWD : dir, p, t ? h : NULL,
	    flags & 0x20 ? AT_SYMLINK_NOFOLLOW : 0);
}
static int g_futimens(int fd, const struct timespec *t)
{
	struct timespec h[2];
	conv_times(t, h);
	return futimens(fd, t ? h : NULL);
}

struct d_statvfs {
	unsigned long bsize, frsize;
	uint32_t blocks, bfree, bavail, files, ffree, favail;
	unsigned long fsid, flag, namemax;
};
static uint32_t sat(uint64_t v) { return v > UINT32_MAX ? UINT32_MAX : (uint32_t)v; }
static int conv_statvfs(int r, const struct statvfs *h, struct d_statvfs *d)
{
	if (r)
		return r;
	/* Darwin's counts are 32-bit, so big volumes are reported in bigger units. */
	uint64_t unit = h->f_frsize ? h->f_frsize : h->f_bsize;
	unsigned sh = 0;
	while ((uint64_t)h->f_blocks >> sh > UINT32_MAX)
		sh++;
	*d = (struct d_statvfs){ .bsize = h->f_bsize, .frsize = unit << sh,
	    .blocks = sat(h->f_blocks >> sh), .bfree = sat(h->f_bfree >> sh),
	    .bavail = sat(h->f_bavail >> sh), .files = sat(h->f_files), .ffree = sat(h->f_ffree),
	    .favail = sat(h->f_favail), .fsid = h->f_fsid, .flag = h->f_flag & 3,
	    .namemax = h->f_namemax };
	return 0;
}
static int g_statvfs(const char *p, struct d_statvfs *d)
{
	struct statvfs h;
	return conv_statvfs(statvfs(p, &h), &h, d);
}
static int g_fstatvfs(int fd, struct d_statvfs *d)
{
	struct statvfs h;
	return conv_statvfs(fstatvfs(fd, &h), &h, d);
}

struct d_statfs {		/* the $INODE64 variant */
	uint32_t bsize;
	int32_t iosize;
	uint64_t blocks, bfree, bavail, files, ffree;
	int32_t fsid[2];
	uint32_t owner, type, flags, subtype;
	char typename[16], mnton[1024], mntfrom[1024];
	uint32_t flags_ext, reserved[7];
};
_Static_assert(sizeof(struct d_statfs) == 2168, "d_statfs");
static int conv_statfs(int r, const struct statfs *h, struct d_statfs *d)
{
	if (r)
		return r;
	memset(d, 0, sizeof *d);
	d->bsize = (uint32_t)h->f_bsize;
	d->iosize = (int32_t)h->f_bsize;
	d->blocks = h->f_blocks;
	d->bfree = h->f_bfree;
	d->bavail = (uint64_t)h->f_bavail;
	d->files = h->f_files;
	d->ffree = (uint64_t)h->f_ffree;
	d->type = (uint32_t)h->f_type;
	memcpy(d->fsid, &h->f_fsid, sizeof d->fsid);
#ifdef __FreeBSD__
	snprintf(d->typename, sizeof d->typename, "%s", h->f_fstypename);
	snprintf(d->mnton, sizeof d->mnton, "%s", h->f_mntonname);
	snprintf(d->mntfrom, sizeof d->mntfrom, "%s", h->f_mntfromname);
	d->flags = h->f_flags & MNT_LOCAL ? 0x1000 : 0;
#else
	bool nfs = h->f_type == 0x6969, smb = h->f_type == 0xff534d42;
	strcpy(d->typename, nfs ? "nfs" : smb ? "smbfs" : "apfs");
	d->flags = nfs || smb ? 0 : 0x1000;	/* MNT_LOCAL */
#endif
	return 0;
}
static int g_statfs(const char *p, struct d_statfs *d)
{
	struct statfs h;
	return conv_statfs(statfs(p, &h), &h, d);
}
static int g_fstatfs(int fd, struct d_statfs *d)
{
	struct statfs h;
	return conv_statfs(fstatfs(fd, &h), &h, d);
}

/* The mounted filesystems. mode is only a hint about how fresh to be. */
static int g_getfsstat(struct d_statfs *b, int size, int mode)
{
	int n = 0, room = b ? size / (int)sizeof *b : INT_MAX;
	(void)mode;
#ifdef __FreeBSD__
	struct statfs *m;
	int all = getmntinfo(&m, MNT_NOWAIT);
	for (; n < all && n < room; n++)
		if (b)
			conv_statfs(0, &m[n], &b[n]);
#else
	struct mntent e;
	char line[4096];
	FILE *f = setmntent("/proc/self/mounts", "re");
	if (!f)
		return -1;
	while (n < room && getmntent_r(f, &e, line, sizeof line)) {
		if (b) {
			if (g_statfs(e.mnt_dir, &b[n]) < 0)
				memset(&b[n], 0, sizeof *b);	/* no permission: just the names */
			snprintf(b[n].typename, sizeof b[n].typename, "%s", e.mnt_type);
			snprintf(b[n].mnton, sizeof b[n].mnton, "%s", e.mnt_dir);
			snprintf(b[n].mntfrom, sizeof b[n].mntfrom, "%s", e.mnt_fsname);
		}
		n++;
	}
	endmntent(f);
#endif
	return n;
}

static int g_pselect(int n, fd_set *r, fd_set *w, fd_set *e, const struct timespec *t,
    const uint32_t *mask)
{
	sigset_t s;
	if (mask)
		sigset_to_host(*mask, &s);
	return pselect(n, r, w, e, t, mask ? &s : NULL);
}
static size_t g_confstr(int name, char *b, size_t n)
{
	const char *t = getenv("TMPDIR");
	char dir[1024];
	switch (name) {
	case 1:
		strcpy(dir, "/usr/bin:/bin:/usr/sbin:/sbin");
		break;
	case 65536: case 65537: case 65538:	/* per-user directories, ending in a slash */
		t = t && *t ? t : "/tmp";
		snprintf(dir, sizeof dir, "%s%s", t, t[strlen(t) - 1] == '/' ? "" : "/");
		break;
	default:
		errno = EINVAL;
		return 0;
	}
	if (b && n)
		snprintf(b, n, "%s", dir);
	return strlen(dir) + 1;
}
static uint32_t g_pthread_mach_thread_np(pthread_t t)
{
	/* Only used to tell threads apart: there are no Mach ports behind it. */
	uint64_t v = (uint64_t)(uintptr_t)t;
	return (uint32_t)(v >> 4 ^ v >> 36) | 3;
}
static int g_pthread_getschedparam(pthread_t t, int *policy, int32_t param[2])
{
	(void)t;
	*policy = 1;		/* SCHED_OTHER, at Darwin's default priority */
	param[0] = 31;
	param[1] = 0;
	return 0;
}
/* CommonCrypto's random bytes, which Rust's standard library uses. */
static int g_CCRandomGenerateBytes(void *p, size_t n)
{
	for (char *b = p; n; ) {
		size_t c = n > 256 ? 256 : n;
		if (getentropy(b, c))
			return -4300;	/* kCCParamError; there is no better code */
		b += c;
		n -= c;
	}
	return 0;
}
/* Programs use this to opt out of the crash reporter, which we don't have. */
static int g_task_set_exception_ports(void)
{
	STUB("Mach exceptions aren't delivered; crashes arrive as signals only");
	return 0;
}

/* ---- makecontext and friends; the switching itself is in asm.S ---- */

int g_getcontext(void *uc);
int g_setcontext(const void *uc);
int g_swapcontext(void *from, const void *to);
void prev_context_start(void);
int g_pthread_sigmask(int h, const uint32_t *set, uint32_t *old);

struct d_ucontext {
	int32_t onstack;
	uint32_t mask;
	char *stack;
	uint64_t stack_size, stack_flags;
	struct d_ucontext *link;
	uint64_t mcsize;
	void *mcontext;
	uint64_t rbx, rbp, r12, r13, r14, r15, rsp, rip, fp;
};
_Static_assert(offsetof(struct d_ucontext, rbx) == 56, "d_ucontext");
_Static_assert(offsetof(struct d_ucontext, fp) == 120, "d_ucontext");

int prev_context_save_mask(struct d_ucontext *u)
{
	g_pthread_sigmask(1, NULL, &u->mask);
	return 0;
}
void prev_context_load_mask(const struct d_ucontext *u) { g_pthread_sigmask(3, &u->mask, NULL); }
void prev_context_done(const struct d_ucontext *u)
{
	if (u->link)
		g_setcontext(u->link);
	exit(0);
}
static void g_makecontext(struct d_ucontext *u, void (*fn)(void), int argc, ...)
{
	uint64_t *sp = (uint64_t *)((uintptr_t)(u->stack + u->stack_size) & ~15ull);
	va_list ap;
	int extra = argc > 6 ? argc - 6 : 0;

	sp -= (extra + 1) & ~1;
	uint64_t *stack_args = sp, *regs = sp -= 6;	/* aligned again once they are popped */
	va_start(ap, argc);
	for (int i = 0; i < argc; i++) {
		uint64_t v = va_arg(ap, uint64_t);
		if (i < 6)
			regs[i] = v;
		else
			stack_args[i - 6] = v;
	}
	va_end(ap);
	u->r12 = (uint64_t)(uintptr_t)fn;
	u->r13 = (uint64_t)(uintptr_t)u;
	u->rbp = 0;
	u->rsp = (uint64_t)(uintptr_t)sp;
	u->rip = (uint64_t)(uintptr_t)prev_context_start;
}

const struct builtin runtime_builtins[] = {
	G(_dyld_find_unwind_sections) G(_dyld_register_func_for_add_image)
	G(_dyld_register_func_for_remove_image) G(dladdr) G(backtrace) G(backtrace_symbols)
	G(backtrace_symbols_fd) G(__ulock_wait) G(__ulock_wake) G(__muloti4)
	F(__divti3) F(__modti3) F(__udivti3) F(__umodti3) F(__floattidf) F(__floatuntidf)
	F(__floattisf) F(__floatuntisf) F(__fixdfti) F(__fixsfti) F(__fixunsdfti) F(__fixunssfti)
	G(copyfile) G(fcopyfile) G(copyfile_state_alloc) G(getcontext) G(setcontext) G(swapcontext)
	G(makecontext) G(copyfile_state_free) G(copyfile_state_get) G(copyfile_state_set)
	F(chroot) G(getattrlist) G(getattrlistbulk) G(fsetattrlist) G(fsctl) G(futimes)
	G(gethostuuid) G(srandomdev) G(malloc_default_zone) G(malloc_create_zone)
	G(malloc_set_zone_name) G(malloc_zone_malloc) G(malloc_zone_calloc) G(malloc_zone_realloc)
	G(malloc_zone_memalign) G(malloc_zone_free)
	G(clonefile) G(fclonefileat) G(fsetxattr) G(fchmodat)
	G(utimensat) G(futimens) G(statvfs) G(fstatvfs) G(pselect) G(confstr)
	G(pthread_mach_thread_np) G(pthread_getschedparam) G(task_set_exception_ports)
	G(CCRandomGenerateBytes) F(getloadavg)
	N("_getfsstat64", g_getfsstat) N("_getfsstat$INODE64", g_getfsstat) G(getfsstat)
	N("_statfs64", g_statfs) N("_fstatfs64", g_fstatfs)
	N("_statfs$INODE64", g_statfs) N("_fstatfs$INODE64", g_fstatfs)
	{ NULL, NULL }
};
