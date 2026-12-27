/*
 * libSystem: less common calls that Go's syscall package links against, and
 * the resolver library (libresolv).
 */
#include <sys/types.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <arpa/nameser.h>
#include <netinet/in.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <resolv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "darwin.h"
#include "prev.h"

static int fail(int e) { errno = e; return -1; }
static int dirfd_h(int d) { return d == -2 ? AT_FDCWD : d; }

/* ---- the resolver. Its state is opaque to programs, and ours may be bigger. ---- */

struct d_res { struct __res_state *host; };

static int g_res_9_ninit(struct d_res *r)
{
	struct __res_state *h = calloc(1, sizeof *h);
	r->host = NULL;
	if (!h)
		return fail(ENOMEM);
	if (res_ninit(h) < 0) {
		free(h);
		return -1;
	}
	r->host = h;
	return 0;
}
static void g_res_9_nclose(struct d_res *r)
{
	if (r->host) {
		res_nclose(r->host);
		free(r->host);
		r->host = NULL;
	}
}
static int g_res_9_nsearch(struct d_res *r, const char *name, int cls, int type, uint8_t *ans, int len)
{
	return r->host ? res_nsearch(r->host, name, cls, type, ans, len) : fail(EINVAL);
}
static int g_res_9_nquery(struct d_res *r, const char *name, int cls, int type, uint8_t *ans, int len)
{
	return r->host ? res_nquery(r->host, name, cls, type, ans, len) : fail(EINVAL);
}
static int g_res_9_init(void) { return res_init(); }
static int g_res_9_query(const char *n, int c, int t, uint8_t *a, int l) { return res_query(n, c, t, a, l); }
static int g_res_9_search(const char *n, int c, int t, uint8_t *a, int l) { return res_search(n, c, t, a, l); }
static int g_res_9_dn_expand(const uint8_t *m, const uint8_t *e, const uint8_t *s, char *d, int n)
{
	return dn_expand(m, e, s, d, n);
}

/* ---- timers ---- */

struct d_itimerval { struct d_timeval interval, value; };

static int g_setitimer(int which, const struct d_itimerval *n, struct d_itimerval *o)
{
	struct itimerval hn, ho;
	if (n) {
		hn.it_interval = (struct timeval){ n->interval.sec, n->interval.usec };
		hn.it_value = (struct timeval){ n->value.sec, n->value.usec };
	}
	int r = n ? setitimer(which, &hn, o ? &ho : NULL) : o ? getitimer(which, &ho) : 0;
	if (!r && o) {
		o->interval = (struct d_timeval){ ho.it_interval.tv_sec, (int32_t)ho.it_interval.tv_usec, 0 };
		o->value = (struct d_timeval){ ho.it_value.tv_sec, (int32_t)ho.it_value.tv_usec, 0 };
	}
	return r;
}
static int g_getitimer(int which, struct d_itimerval *o) { return g_setitimer(which, NULL, o); }

/* ---- files ---- */

static int g_fchownat(int d, const char *p, uid_t u, gid_t g, int f)
{
	return fchownat(dirfd_h(d), p, u, g, f & 0x20 ? AT_SYMLINK_NOFOLLOW : 0);
}
/* flags: 2 swap, 4 fail if the target exists */
static int g_renameatx_np(int fd, const char *from, int td, const char *to, unsigned flags)
{
	fd = dirfd_h(fd);
	td = dirfd_h(td);
	if (!flags)
		return renameat(fd, from, td, to);
#ifdef __linux__
	if (flags == 2 || flags == 4)
		return renameat2(fd, from, td, to, flags == 2 ? RENAME_EXCHANGE : RENAME_NOREPLACE);
#endif
	return fail(ENOTSUP);
}
static int g_renamex_np(const char *from, const char *to, unsigned flags)
{
	return g_renameatx_np(AT_FDCWD, from, AT_FDCWD, to, flags);
}
static int g_mknod(const char *p, uint16_t mode, int32_t dev)
{
	return (mode & 0170000) == 0010000 ? mkfifo(p, mode & 07777) : dev ? fail(EPERM) :
	    mknod(p, mode, 0);
}

/* ---- pseudo-terminals ---- */

static int g_posix_openpt(int flags) { return g_open_mode("/dev/ptmx", flags, 0); }
static int g_ptsname_r(int fd, char *b, size_t n)
{
	int r = ptsname_r(fd, b, n);
	return r ? fail(r) : 0;
}

/* ---- shared memory ---- */

static int g_shmctl(int id, int cmd, void *b)
{
	(void)b;		/* struct shmid_ds isn't converted, so only removal works */
	return cmd == 0 ? shmctl(id, IPC_RMID, NULL) : fail(ENOTSUP);
}

/*
 * ---- what is mapped where: profilers use this to list the program's code ----
 * Only the program and its libraries are reported, not PReV or the heap.
 */
static const struct image *region(uint64_t at, uint64_t *start, struct segment *out)
{
	const struct image *best = NULL;
	for (const struct image *i = images; i; i = i->next)
		for (unsigned k = 0; k < i->nseg; k++) {
			uint64_t a = i->seg[k].vmaddr + (uint64_t)i->slide;
			if (!i->seg[k].vmsize || a + i->seg[k].vmsize <= at || (best && a >= *start))
				continue;
			best = i;
			*start = a;
			*out = i->seg[k];
		}
	return best;
}
static int g_mach_vm_region(uint32_t task, uint64_t *addr, uint64_t *size, int flavor, void *info,
    uint32_t *count, uint32_t *object)
{
	/* vm_region_basic_info_64 is packed: protections, inherit, shared, reserved, offset... */
	uint32_t b[9] = { 0 };
	struct segment s;
	uint64_t start = 0;
	(void)task;
	if (flavor != 9 || *count < 9)
		return 4;		/* KERN_INVALID_ARGUMENT */
	if (!region(*addr, &start, &s))
		return 1;		/* KERN_INVALID_ADDRESS: nothing from here on */
	*addr = start;
	*size = s.vmsize;
	b[0] = s.prot;
	b[1] = s.prot;
	memcpy(&b[5], &s.fileoff, 8);
	memcpy(info, b, sizeof b);
	*count = 9;
	if (object)
		*object = 0;
	return 0;
}
static int g_proc_regionfilename(int pid, uint64_t at, char *b, uint32_t n)
{
	struct segment s;
	uint64_t start = 0;
	const struct image *i = pid == getpid() ? region(at, &start, &s) : NULL;
	if (!i || start > at || !n)
		return 0;
	return snprintf(b, n, "%s", i->path);
}

/* ---- things that don't exist here ---- */

static int unsupported(void) { return fail(ENOTSUP); }
static int not_permitted(void) { return fail(EPERM); }
/* Go calls these after fork() to work around a macOS problem. */
/* The true answer: no tokens are ever given out here. */
static int g_notify_is_valid_token(int t) { (void)t; return 0; }
static void *g_xpc_date_create_from_current(void) { return calloc(1, 64); }

const struct builtin unixapi_builtins[] = {
	G(res_9_ninit) G(res_9_nclose) G(res_9_nsearch) G(res_9_nquery) G(res_9_init) G(res_9_query)
	G(res_9_search) G(res_9_dn_expand) N("_res_9_ndestroy", g_res_9_nclose)
	G(setitimer) G(getitimer) G(fchownat) G(renameatx_np) G(renamex_np) G(mknod)
	G(posix_openpt) G(ptsname_r) F(grantpt) F(unlockpt) F(ptsname) F(getdtablesize)
	F(getgrouplist) F(preadv) F(pwritev) F(mlockall) F(munlockall) F(setreuid) F(setregid)
	F(shmget) F(shmat) F(shmdt) G(shmctl)
	G(mach_vm_region) G(proc_regionfilename) G(notify_is_valid_token)
	G(xpc_date_create_from_current)
	N("_chflags", unsupported) N("_fchflags", unsupported) N("_clonefileat", unsupported)
	N("_exchangedata", unsupported) N("_setattrlist", unsupported) N("_undelete", unsupported)
	N("_getxattr", unsupported) N("_fgetxattr", unsupported) N("_setxattr", unsupported)
	N("_listxattr", unsupported) N("_flistxattr", unsupported) N("_removexattr", unsupported)
	N("_fremovexattr", unsupported) N("_ptrace", unsupported)
	N("_pthread_chdir_np", unsupported) N("_pthread_fchdir_np", unsupported)
	N("_adjtime", not_permitted) N("_settimeofday", not_permitted) N("_mount", not_permitted)
	N("_unmount", not_permitted) N("_revoke", not_permitted) N("_setlogin", not_permitted)
	N("_setprivexec", not_permitted)
	{ NULL, NULL }
};
