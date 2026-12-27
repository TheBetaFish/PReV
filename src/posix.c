/* libSystem: files, processes, signals and system information. */
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/user.h>
#endif
#include "darwin.h"
#include "macho.h"
#include "prev.h"

extern char **environ;

static int fail(int e) { errno = e; return -1; }

/* ---- files ---- */

/* The file every Mac has that says which macOS it runs; we bring our own. */
static const char *real_path(const char *p)
{
	static const char name[] = "/System/Library/CoreServices/SystemVersion.plist";
	static char *ours;
	char *f, *none = NULL;

	if (!p || p[0] != '/' || p[1] != 'S' || strcmp(p, name) || !access(name, F_OK))
		return p;
	if (!__atomic_load_n(&ours, __ATOMIC_ACQUIRE) && (f = runtime_file("SystemVersion.plist")) &&
	    !__atomic_compare_exchange_n(&ours, &none, f, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
		free(f);
	return ours ? ours : p;
}

int g_open_mode(const char *path, int flags, int mode)
{
	return open(real_path(path), oflags_to_host(flags), (mode_t)(mode & 07777));
}
static int g_open(const char *path, int flags, ...)
{
	va_list ap;
	va_start(ap, flags);
	int mode = flags & D_O_CREAT ? va_arg(ap, int) : 0;
	va_end(ap);
	return g_open_mode(path, flags, mode);
}
static int g_creat(const char *p, uint16_t m)
{
	return open(p, O_WRONLY | O_CREAT | O_TRUNC, m);
}

static int dirfd_h(int d) { return d == -2 ? AT_FDCWD : d; }
static int atflags(int d)
{
	return (d & 0x10 ? AT_EACCESS : 0) | (d & 0x20 ? AT_SYMLINK_NOFOLLOW : 0) |
	    (d & 0x40 ? AT_SYMLINK_FOLLOW : 0) | (d & 0x80 ? AT_REMOVEDIR : 0);
}
int g_openat_mode(int dir, const char *path, int flags, int mode)
{
	return openat(dirfd_h(dir), real_path(path), oflags_to_host(flags), (mode_t)(mode & 07777));
}
static int g_openat(int dir, const char *path, int flags, ...)
{
	va_list ap;
	va_start(ap, flags);
	int mode = flags & D_O_CREAT ? va_arg(ap, int) : 0;
	va_end(ap);
	return g_openat_mode(dir, path, flags, mode);
}
static int g_unlinkat(int d, const char *p, int f) { return unlinkat(dirfd_h(d), p, atflags(f)); }
static int g_mkdirat(int d, const char *p, uint16_t m) { return mkdirat(dirfd_h(d), p, m); }
static int g_renameat(int a, const char *p, int b, const char *q)
{
	return renameat(dirfd_h(a), p, dirfd_h(b), q);
}
static int g_faccessat(int d, const char *p, int m, int f)
{
	return faccessat(dirfd_h(d), p, m, atflags(f));
}
static ssize_t g_readlinkat(int d, const char *p, char *b, size_t n)
{
	return readlinkat(dirfd_h(d), p, b, n);
}
static int g_symlinkat(const char *t, int d, const char *p) { return symlinkat(t, dirfd_h(d), p); }
static int g_linkat(int a, const char *p, int b, const char *q, int f)
{
	return linkat(dirfd_h(a), p, dirfd_h(b), q, atflags(f));
}
static int g_mkdir(const char *p, uint16_t m) { return mkdir(p, m); }
static int g_chmod(const char *p, uint16_t m) { return chmod(p, m); }
static int g_fchmod(int fd, uint16_t m) { return fchmod(fd, m); }
static uint16_t g_umask(uint16_t m) { return (uint16_t)umask(m); }
int g_access(const char *p, int m) { return access(real_path(p), m); }
static int g_mkfifo(const char *p, uint16_t m) { return mkfifo(p, m); }

int g_stat(const char *p, struct d_stat *d)
{
	struct stat h;
	int r = stat(real_path(p), &h);
	if (!r)
		stat_to_darwin(&h, d);
	return r;
}
int g_lstat(const char *p, struct d_stat *d)
{
	struct stat h;
	int r = lstat(real_path(p), &h);
	if (!r)
		stat_to_darwin(&h, d);
	return r;
}
int g_fstat(int fd, struct d_stat *d)
{
	struct stat h;
	int r = fstat(fd, &h);
	if (!r)
		stat_to_darwin(&h, d);
	return r;
}
int g_fstatat(int dir, const char *p, struct d_stat *d, int flags)
{
	struct stat h;
	int r = fstatat(dirfd_h(dir), real_path(p), &h, atflags(flags));
	if (!r)
		stat_to_darwin(&h, d);
	return r;
}

static int g_utimes(const char *p, const struct d_timeval t[2])
{
	struct timeval h[2];
	for (int i = 0; t && i < 2; i++)
		h[i] = (struct timeval){ .tv_sec = t[i].sec, .tv_usec = t[i].usec };
	return utimes(p, t ? h : NULL);
}

static int fd_path(int fd, char *out)	/* F_GETPATH: out has PATH_MAX (1024) bytes */
{
#ifdef __FreeBSD__
	struct kinfo_file k;
	k.kf_structsize = sizeof k;
	if (fcntl(fd, F_KINFO, &k) < 0)
		return -1;
	if (!k.kf_path[0])
		return fail(EBADF);
	snprintf(out, 1024, "%s", k.kf_path);
#else
	char link[64];
	snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
	ssize_t n = readlink(link, out, 1023);
	if (n < 0)
		return fail(EBADF);
	out[n] = 0;
#endif
	return 0;
}

int g_fcntl_arg(int fd, int cmd, long arg)
{
	int r;
	switch (cmd) {
	case 0: case 67:
		r = fcntl(fd, cmd ? F_DUPFD_CLOEXEC : F_DUPFD, (int)arg);
		if (r >= 0)
			fd_copied(fd, r);
		return r;
	case 1: return fcntl(fd, F_GETFD);
	case 2: return fcntl(fd, F_SETFD, (int)arg);
	case 3: r = fcntl(fd, F_GETFL); return r < 0 ? r : oflags_to_darwin(r);
	case 4: return fcntl(fd, F_SETFL, oflags_to_host((int)arg));
	case 5: return fcntl(fd, F_GETOWN);
	case 6: return fcntl(fd, F_SETOWN, (int)arg);
	case 7: case 8: case 9: {
		struct d_flock *d = (struct d_flock *)arg;
		struct flock h = {
			.l_start = d->start, .l_len = d->len, .l_whence = d->whence,
			.l_type = d->type == 1 ? F_RDLCK : d->type == 3 ? F_WRLCK : F_UNLCK,
		};
		r = fcntl(fd, cmd == 7 ? F_GETLK : cmd == 8 ? F_SETLK : F_SETLKW, &h);
		if (!r && cmd == 7) {
			d->type = h.l_type == F_RDLCK ? 1 : h.l_type == F_WRLCK ? 3 : 2;
			if (h.l_type != F_UNLCK) {
				d->start = h.l_start; d->len = h.l_len;
				d->pid = h.l_pid; d->whence = h.l_whence;
			}
		}
		return r;
	}
	case 44: case 45: case 48:	/* F_RDADVISE, F_RDAHEAD, F_NOCACHE: hints */
		return 0;
	case 50: return fd_path(fd, (char *)arg);
	case 51: return fsync(fd);	/* F_FULLFSYNC */
	case 73: {			/* F_SETNOSIGPIPE */
		int on = arg != 0;
		return g_setsockopt(fd, 0xffff, 0x1022, &on, sizeof on);
	}
	case 74: {			/* F_GETNOSIGPIPE */
		int on = 0;
		uint32_t l = sizeof on;
		return g_getsockopt(fd, 0xffff, 0x1022, &on, &l) < 0 ? -1 : on;
	}
	}
	dbg("fcntl: unsupported command %d", cmd);
	return fail(EINVAL);
}
/* Returns long because Go looks at all 64 bits of the -1, as macOS's own provides. */
static long g_fcntl(int fd, int cmd, ...)
{
	va_list ap;
	va_start(ap, cmd);
	long arg = va_arg(ap, long);
	va_end(ap);
	return g_fcntl_arg(fd, cmd, arg);
}

int g_ioctl_arg(int fd, unsigned long req, void *arg)
{
	switch ((uint32_t)req) {
	case 0x40087468: return ioctl(fd, TIOCGWINSZ, arg);
	case 0x80087467: return ioctl(fd, TIOCSWINSZ, arg);
	case 0x4004667f: return ioctl(fd, FIONREAD, arg);
	case 0x8004667e: return ioctl(fd, FIONBIO, arg);
	case 0x40487413: return g_tcgetattr(fd, arg);
	case 0x80487414: return g_tcsetattr(fd, 0, arg);
	case 0x80487415: return g_tcsetattr(fd, 1, arg);
	case 0x80487416: return g_tcsetattr(fd, 2, arg);
	case 0x20007461: return ioctl(fd, TIOCSCTTY, 0);
	case 0x20007471: return ioctl(fd, TIOCNOTTY);
	case 0x40047477: return ioctl(fd, TIOCGPGRP, arg);
	case 0x80047476: return ioctl(fd, TIOCSPGRP, arg);
	case 0x20007454: return grantpt(fd);
	case 0x20007452: return unlockpt(fd);
	case 0x40807453: {		/* TIOCPTYGNAME: name of the other end */
		int e = ptsname_r(fd, arg, 128);
		return e ? fail(e) : 0;
	}
	case 0x20006601: return fcntl(fd, F_SETFD, FD_CLOEXEC);
	case 0x20006602: return fcntl(fd, F_SETFD, 0);
	}
	dbg("ioctl: unsupported request 0x%lx", req);
	return fail(ENOTTY);
}
static int g_ioctl(int fd, unsigned long req, ...)
{
	va_list ap;
	va_start(ap, req);
	void *arg = va_arg(ap, void *);
	va_end(ap);
	return g_ioctl_arg(fd, req, arg);
}

/* readdir() results must live as long as their DIR, so each one owns a dirent. */
struct g_dir { DIR *d; struct d_dirent ent; };

static struct g_dir *wrap_dir(DIR *d)
{
	if (!d)
		return NULL;
	struct g_dir *g = xcalloc(1, sizeof *g);
	g->d = d;
	return g;
}
static struct g_dir *g_opendir(const char *p) { return wrap_dir(opendir(p)); }
static struct g_dir *g_fdopendir(int fd) { return wrap_dir(fdopendir(fd)); }
static struct d_dirent *g_readdir(struct g_dir *g)
{
	struct dirent *h = readdir(g->d);
	if (!h)
		return NULL;
	size_t n = strnlen(h->d_name, sizeof g->ent.name - 1);
	g->ent.ino = h->d_ino;
	g->ent.seekoff = 0;
	g->ent.type = h->d_type;	/* DT_* agree everywhere */
	g->ent.namlen = (uint16_t)n;
	g->ent.reclen = (uint16_t)((offsetof(struct d_dirent, name) + n + 1 + 3) & ~3u);
	memcpy(g->ent.name, h->d_name, n);
	g->ent.name[n] = 0;
	return &g->ent;
}
static int g_readdir_r(struct g_dir *g, struct d_dirent *out, struct d_dirent **res)
{
	errno = 0;
	struct d_dirent *e = g_readdir(g);
	*res = NULL;
	if (!e)
		return errno ? errno_to_darwin(errno) : 0;
	memcpy(out, e, offsetof(struct d_dirent, name) + e->namlen + 1);
	*res = out;
	return 0;
}
static int g_closedir(struct g_dir *g)
{
	int r = closedir(g->d);
	free(g);
	return r;
}
static void g_rewinddir(struct g_dir *g) { rewinddir(g->d); }
static long g_telldir(struct g_dir *g) { return telldir(g->d); }
static void g_seekdir(struct g_dir *g, long p) { seekdir(g->d, p); }
static int g_dirfd(struct g_dir *g) { return dirfd(g->d); }

static int g_select(int n, fd_set *r, fd_set *w, fd_set *e, struct d_timeval *t)
{
	struct timeval h;
	if (t)
		h = (struct timeval){ .tv_sec = t->sec, .tv_usec = t->usec };
	return select(n, r, w, e, t ? &h : NULL);
}
static int g_poll(struct pollfd *p, unsigned int n, int ms) { return poll(p, n, ms); }

/* ---- memory ---- */

void *g_mmap(void *a, size_t n, int prot, int flags, int fd, off_t off)
{
	int h = (flags & 1 ? MAP_SHARED : 0) | (flags & 2 ? MAP_PRIVATE : 0) |
	    (flags & 0x10 ? MAP_FIXED : 0) | (flags & 0x1000 ? MAP_ANONYMOUS : 0);
	/* For anonymous memory Darwin takes VM tags, not a descriptor, in fd. */
	return mmap(a, n, prot, h, flags & 0x1000 ? -1 : fd, flags & 0x1000 ? 0 : off);
}
static int g_madvise(void *a, size_t n, int adv)
{
	if (adv >= 0 && adv <= 4)	/* NORMAL..DONTNEED */
		/* Darwin's DONTNEED keeps contents; Linux's would zero them. */
		return adv == 4 ? 0 : madvise(a, n, adv);
	return 0;			/* FREE and friends are only hints */
}

/* ---- processes ---- */

static bool is_macho(const char *path)
{
	uint8_t b[8] = { 0 };
	uint32_t m;
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	ssize_t n = read(fd, b, 8);
	close(fd);
	if (n != 8)
		return false;
	memcpy(&m, b, 4);
	/* 0xcafebabe is also Java's magic; there the next word is >= 45. */
	return m == MH_MAGIC_64 || (!memcmp(b, "\xca\xfe\xba\xbe", 4) &&
	    !b[4] && !b[5] && !b[6] && b[7] < 45);
}

int exec_wrap(const char *path, char *const argv[], char ***out)
{
	size_t n = 0, k = 0;

	*out = NULL;
	if (access(path, X_OK) < 0)
		return errno;
	if (!is_macho(path))
		return 0;
	while (argv[n])
		n++;
	char **v = calloc(n + 6, sizeof *v);
	if (!v)
		return ENOMEM;
	v[k++] = (char *)prev_self;
	v[k++] = "--argv0";
	v[k++] = n ? argv[0] : (char *)path;
	v[k++] = "--";
	v[k++] = (char *)path;
	for (size_t i = 1; i < n; i++)
		v[k++] = argv[i];
	*out = v;
	return 0;
}

int g_execve(const char *path, char *const argv[], char *const envp[])
{
	char **v;
	int e = exec_wrap(path, argv, &v);
	if (e)
		return fail(e);
	if (!v)
		return execve(path, argv, envp);
	execve(prev_self, v, envp);
	free(v);
	return -1;
}
static int g_execv(const char *p, char *const v[]) { return g_execve(p, v, environ); }

/* Find file the way execvp() does. Returns 0 or a host errno. */
int path_search(const char *file, char *buf, size_t size)
{
	const char *p = getenv("PATH");
	struct stat st;
	int err = ENOENT;

	if (strchr(file, '/'))
		return (size_t)snprintf(buf, size, "%s", file) < size ? 0 : ENAMETOOLONG;
	for (p = p ? p : "/usr/bin:/bin"; *file; ) {
		size_t n = strcspn(p, ":");
		if ((size_t)snprintf(buf, size, "%.*s/%s", n ? (int)n : 1, n ? p : ".", file) < size &&
		    !stat(buf, &st) && S_ISREG(st.st_mode)) {
			if (!access(buf, X_OK))
				return 0;
			err = EACCES;
		}
		if (!p[n])
			break;
		p += n + 1;
	}
	return err;
}
static int g_execvp(const char *file, char *const argv[])
{
	char buf[PATH_MAX];
	int e = path_search(file, buf, sizeof buf);
	return e ? fail(e) : g_execve(buf, argv, environ);
}
#define COLLECT(first, v, ap) \
	va_list ap; \
	va_start(ap, first); \
	size_t cnt = 1; \
	while (va_arg(ap, char *)) \
		cnt++; \
	va_end(ap); \
	char *v[cnt + 1]; \
	va_start(ap, first); \
	v[0] = (char *)first; \
	for (size_t i = 1; i <= cnt; i++) \
		v[i] = va_arg(ap, char *)
static int g_execl(const char *p, const char *a0, ...)
{
	COLLECT(a0, v, ap);
	va_end(ap);
	return g_execve(p, v, environ);
}
static int g_execlp(const char *p, const char *a0, ...)
{
	COLLECT(a0, v, ap);
	va_end(ap);
	return g_execvp(p, v);
}
static int g_execle(const char *p, const char *a0, ...)
{
	COLLECT(a0, v, ap);
	char **env = va_arg(ap, char **);
	va_end(ap);
	return g_execve(p, v, env);
}

static void fix_rusage(struct rusage *r)
{
#ifdef __linux__
	r->ru_maxrss *= 1024;	/* Darwin counts bytes */
#else
	r->ru_maxrss *= 1024;	/* FreeBSD counts kilobytes too */
#endif
}
static int fix_status(int st)
{
	if (WIFSTOPPED(st))
		return 0x7f | sig_to_darwin(WSTOPSIG(st)) << 8;
	if (WIFSIGNALED(st))
		return sig_to_darwin(WTERMSIG(st)) | (st & 0x80);
	return st;
}
pid_t g_wait4(pid_t pid, int *st, int opt, void *ru)
{
	struct rusage h;
	int s;
	pid_t r = wait4(pid, &s, (opt & 1 ? WNOHANG : 0) | (opt & 2 ? WUNTRACED : 0), &h);
	if (r > 0) {
		if (st)
			*st = fix_status(s);
		if (ru) {
			fix_rusage(&h);
			memcpy(ru, &h, sizeof h);
		}
	}
	return r;
}
static pid_t g_waitpid(pid_t p, int *st, int o) { return g_wait4(p, st, o, NULL); }
static pid_t g_wait(int *st) { return g_wait4(-1, st, 0, NULL); }
static int g_getrusage(int who, struct rusage *r)
{
	int e = getrusage(who, r);	/* RUSAGE_* and the layout agree */
	if (!e)
		fix_rusage(r);
	return e;
}

static int rlim(int d)
{
	static const int m[] = { RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_DATA, RLIMIT_STACK,
	    RLIMIT_CORE, RLIMIT_AS, RLIMIT_MEMLOCK, RLIMIT_NPROC, RLIMIT_NOFILE };
	d &= ~0x1000;		/* _RLIMIT_POSIX_FLAG */
	return d >= 0 && d < 9 ? m[d] : -1;
}
#define D_RLIM_INF ((uint64_t)INT64_MAX)
static int g_getrlimit(int res, uint64_t out[2])
{
	struct rlimit h;
	if (rlim(res) < 0)
		return fail(EINVAL);
	if (getrlimit(rlim(res), &h) < 0)
		return -1;
	out[0] = h.rlim_cur == RLIM_INFINITY ? D_RLIM_INF : (uint64_t)h.rlim_cur;
	out[1] = h.rlim_max == RLIM_INFINITY ? D_RLIM_INF : (uint64_t)h.rlim_max;
	return 0;
}
static int g_setrlimit(int res, const uint64_t in[2])
{
	struct rlimit h;
	if (rlim(res) < 0)
		return fail(EINVAL);
	h.rlim_cur = in[0] >= D_RLIM_INF ? RLIM_INFINITY : (rlim_t)in[0];
	h.rlim_max = in[1] >= D_RLIM_INF ? RLIM_INFINITY : (rlim_t)in[1];
	return setrlimit(rlim(res), &h);
}

static struct d_passwd *conv_pw(const struct passwd *h)
{
	static _Thread_local struct d_passwd d;
	if (!h)
		return NULL;
	d = (struct d_passwd){ .name = h->pw_name, .passwd = h->pw_passwd, .uid = h->pw_uid,
	    .gid = h->pw_gid, .class = (char *)"", .gecos = h->pw_gecos, .dir = h->pw_dir,
	    .shell = h->pw_shell };
	return &d;
}
static struct d_passwd *g_getpwuid(uid_t u) { return conv_pw(getpwuid(u)); }
static struct d_passwd *g_getpwnam(const char *n) { return conv_pw(getpwnam(n)); }

/* ---- signals ---- */

static struct { void *fn; bool info; } handlers[32];

/* Every register, as X(Darwin's name, Linux's, FreeBSD's). */
#define REGS(X) \
	X(rax, REG_RAX, mc_rax) X(rbx, REG_RBX, mc_rbx) X(rcx, REG_RCX, mc_rcx) \
	X(rdx, REG_RDX, mc_rdx) X(rdi, REG_RDI, mc_rdi) X(rsi, REG_RSI, mc_rsi) \
	X(rbp, REG_RBP, mc_rbp) X(rsp, REG_RSP, mc_rsp) X(r8, REG_R8, mc_r8) \
	X(r9, REG_R9, mc_r9) X(r10, REG_R10, mc_r10) X(r11, REG_R11, mc_r11) \
	X(r12, REG_R12, mc_r12) X(r13, REG_R13, mc_r13) X(r14, REG_R14, mc_r14) \
	X(r15, REG_R15, mc_r15) X(rip, REG_RIP, mc_rip) X(rflags, REG_EFL, mc_rflags)

static void uc_to_darwin(const ucontext_t *h, struct d_uc *d, struct d_mcontext *m)
{
	memset(d, 0, sizeof *d);
	memset(m, 0, sizeof *m);
	d->mask = sigset_to_darwin(&h->uc_sigmask);
	d->stack = h->uc_stack.ss_sp;
	d->stack_size = h->uc_stack.ss_size;
	d->stack_flags = (h->uc_stack.ss_flags & SS_ONSTACK ? 1 : 0) |
	    (h->uc_stack.ss_flags & SS_DISABLE ? 4 : 0);
	d->onstack = d->stack_flags & 1;
	d->mcsize = sizeof *m;
	d->mc = m;
	m->cs = 0x2b;
#ifdef __linux__
#define X(name, linux_name, bsd_name) m->name = (uint64_t)h->uc_mcontext.gregs[linux_name];
	m->trapno = (uint16_t)h->uc_mcontext.gregs[REG_TRAPNO];
	m->err = (uint32_t)h->uc_mcontext.gregs[REG_ERR];
	m->faultaddr = (uint64_t)h->uc_mcontext.gregs[REG_CR2];
	if (h->uc_mcontext.fpregs)
		memcpy(m->fxsave, h->uc_mcontext.fpregs, 512);
#else
#define X(name, linux_name, bsd_name) m->name = (uint64_t)h->uc_mcontext.bsd_name;
	m->trapno = (uint16_t)h->uc_mcontext.mc_trapno;
	m->err = (uint32_t)h->uc_mcontext.mc_err;
	m->faultaddr = (uint64_t)h->uc_mcontext.mc_addr;
	memcpy(m->fxsave, h->uc_mcontext.mc_fpstate, 512);
#endif
	REGS(X)
#undef X
}
/* Handlers may change what the interrupted code resumes with. Copy that back. */
static void uc_from_darwin(ucontext_t *h, const struct d_uc *d, uint32_t old_mask,
    const uint8_t *old_fx)
{
	const struct d_mcontext *m = d->mc;
#ifdef __linux__
#define X(name, linux_name, bsd_name) h->uc_mcontext.gregs[linux_name] = (greg_t)m->name;
	void *fx = h->uc_mcontext.fpregs;
#else
#define X(name, linux_name, bsd_name) h->uc_mcontext.bsd_name = (register_t)m->name;
	void *fx = h->uc_mcontext.mc_fpstate;
#endif
	REGS(X)
#undef X
	/* Bytes 464 on belong to the kernel. */
	if (fx && memcmp(m->fxsave, old_fx, 416))
		memcpy(fx, m->fxsave, 416);
	if (d->mask != old_mask)
		sigset_to_host(d->mask, &h->uc_sigmask);
}

static int fpe_code(int c)
{
	return c == FPE_FLTDIV ? 1 : c == FPE_FLTOVF ? 2 : c == FPE_FLTUND ? 3 : c == FPE_FLTRES ? 4 :
	    c == FPE_FLTINV ? 5 : c == FPE_FLTSUB ? 6 : c == FPE_INTDIV ? 7 : c == FPE_INTOVF ? 8 : 0;
}

static void on_signal(int hsig, siginfo_t *hi, void *uc)
{
	int e = errno, sig = sig_to_darwin(hsig);
	void *fn = handlers[sig].fn;

	if (handlers[sig].info) {
		struct d_siginfo d = { .signo = sig, .err = errno_to_darwin(hi->si_errno),
		    .code = hi->si_code > 0 ? hi->si_code : 0x10001 /* SI_USER */ };
		if (hsig == SIGSEGV || hsig == SIGBUS || hsig == SIGFPE || hsig == SIGILL ||
		    hsig == SIGTRAP) {
			d.addr = hi->si_addr;
			if (hsig == SIGFPE && hi->si_code > 0)
				d.code = fpe_code(hi->si_code);
		} else {
			d.pid = hi->si_pid;
			d.uid = hi->si_uid;
			if (hsig == SIGCHLD)
				d.status = hi->si_code == CLD_EXITED ? hi->si_status :
				    sig_to_darwin(hi->si_status);
		}
		struct d_uc du;
		struct d_mcontext dm;
		uint8_t fx[416];
		uc_to_darwin(uc, &du, &dm);
		uint32_t mask = du.mask;
		memcpy(fx, dm.fxsave, sizeof fx);
		((void (*)(int, struct d_siginfo *, void *))fn)(sig, &d, &du);
		du.mc = &dm;
		uc_from_darwin(uc, &du, mask, fx);
	} else
		((void (*)(int))fn)(sig);
	errno = e;
}

static int set_action(int sig, const struct d_sigaction *d, struct d_sigaction *old)
{
	int h = sig_to_host(sig);
	struct sigaction a, o;

	if (h == 0 || sig < 1 || sig > 31)
		return fail(EINVAL);
	void *prev_fn = handlers[sig].fn;
	bool prev_info = handlers[sig].info;
	if (h < 0 || h == SIGSYS) {	/* no host counterpart, or reserved by PReV */
		if (old)
			*old = (struct d_sigaction){ .handler = prev_fn };
		if (d)
			handlers[sig].fn = d->handler;
		return 0;
	}
	if (d) {
		memset(&a, 0, sizeof a);
		sigset_to_host(d->mask, &a.sa_mask);
		a.sa_flags = (d->flags & 1 ? SA_ONSTACK : 0) | (d->flags & 2 ? SA_RESTART : 0) |
		    (d->flags & 4 ? (int)SA_RESETHAND : 0) | (d->flags & 8 ? SA_NOCLDSTOP : 0) |
		    (d->flags & 0x10 ? SA_NODEFER : 0) | (d->flags & 0x20 ? SA_NOCLDWAIT : 0);
		if (d->handler == (void *)0 || d->handler == (void *)1) {
			a.sa_handler = d->handler ? SIG_IGN : SIG_DFL;
		} else {
			/* Set before installing, so the handler never sees a stale entry. */
			handlers[sig].fn = d->handler;
			handlers[sig].info = d->flags & 0x40;
			a.sa_sigaction = on_signal;
			a.sa_flags |= SA_SIGINFO;
		}
	}
	if (sigaction(h, d ? &a : NULL, old ? &o : NULL) < 0) {
		handlers[sig].fn = prev_fn;
		handlers[sig].info = prev_info;
		return -1;
	}
	if (old) {
		bool ours = (o.sa_flags & SA_SIGINFO) && o.sa_sigaction == on_signal;
		old->handler = ours ? prev_fn : o.sa_handler == SIG_IGN ? (void *)1 : NULL;
		old->mask = sigset_to_darwin(&o.sa_mask);
		old->flags = (o.sa_flags & SA_ONSTACK ? 1 : 0) | (o.sa_flags & SA_RESTART ? 2 : 0) |
		    (o.sa_flags & (int)SA_RESETHAND ? 4 : 0) |
		    (o.sa_flags & SA_NOCLDSTOP ? 8 : 0) | (o.sa_flags & SA_NODEFER ? 0x10 : 0) |
		    (o.sa_flags & SA_NOCLDWAIT ? 0x20 : 0) | (ours && prev_info ? 0x40 : 0);
	}
	return 0;
}
/* The program's structures may be misaligned: Go's are. */
static int g_sigaction(int sig, const struct d_sigaction *d, struct d_sigaction *old)
{
	struct d_sigaction in, out;
	if (d)
		memcpy(&in, d, sizeof in);
	if (set_action(sig, d ? &in : NULL, old ? &out : NULL) < 0)
		return -1;
	if (old)
		memcpy(old, &out, sizeof out);
	return 0;
}
static void *g_signal(int sig, void *fn)
{
	struct d_sigaction a = { .handler = fn, .flags = 2 }, o;
	return g_sigaction(sig, &a, &o) < 0 ? (void *)-1 : o.handler;
}
int g_kill(pid_t pid, int sig)
{
	int h = sig_to_host(sig);
	return h < 0 ? fail(EINVAL) : kill(pid, h);
}
static int g_raise(int sig)
{
	int h = sig_to_host(sig);
	return h < 0 ? fail(EINVAL) : raise(h);
}
static int how(int d) { return d == 1 ? SIG_BLOCK : d == 2 ? SIG_UNBLOCK : d == 3 ? SIG_SETMASK : -1; }
int g_pthread_sigmask(int h, const uint32_t *set, uint32_t *old);
int g_pthread_sigmask(int h, const uint32_t *set, uint32_t *old)
{
	sigset_t s, o;
	if (set)
		sigset_to_host(*set, &s);
	int r = pthread_sigmask(set ? how(h) : SIG_BLOCK, set ? &s : NULL, &o);
	if (!r && old)
		*old = sigset_to_darwin(&o);
	return errno_to_darwin(r);
}
static int g_sigprocmask(int h, const uint32_t *set, uint32_t *old)
{
	int r = g_pthread_sigmask(h, set, old);
	return r ? fail(errno_to_host(r)) : 0;
}
static int g_sigsuspend(const uint32_t *set)
{
	sigset_t s;
	sigset_to_host(*set, &s);
	return sigsuspend(&s);
}
static int g_sigpending(uint32_t *set)
{
	sigset_t s;
	int r = sigpending(&s);
	if (!r)
		*set = sigset_to_darwin(&s);
	return r;
}
static int g_sigemptyset(uint32_t *s) { *s = 0; return 0; }
static int g_sigfillset(uint32_t *s) { *s = ~0u; return 0; }
static int g_sigaddset(uint32_t *s, int n) { *s |= 1u << (n - 1); return 0; }
static int g_sigdelset(uint32_t *s, int n) { *s &= ~(1u << (n - 1)); return 0; }
static int g_sigismember(const uint32_t *s, int n) { return *s >> (n - 1) & 1; }
static char *g_strsignal(int sig)
{
	int h = sig_to_host(sig);
	return strsignal(h < 0 ? 0 : h);
}

/* Called from asm.S; buf is {int saved; uint32_t mask}. */
void prev_jmp_savemask(uint32_t *buf, int save);
void prev_jmp_savemask(uint32_t *buf, int save)
{
	buf[0] = save != 0;
	if (save)
		g_pthread_sigmask(1, NULL, &buf[1]);
}
void prev_jmp_restoremask(const uint32_t *buf);
void prev_jmp_restoremask(const uint32_t *buf)
{
	if (buf[0])
		g_pthread_sigmask(3, &buf[1], NULL);
}

/* ---- time ---- */

static clockid_t clk(int d)
{
	switch (d) {
	case 0: return CLOCK_REALTIME;
	case 4: case 5: case 6: case 8: case 9: return CLOCK_MONOTONIC;
	case 12: return CLOCK_PROCESS_CPUTIME_ID;
	case 16: return CLOCK_THREAD_CPUTIME_ID;
	}
	return (clockid_t)-1;
}
static int g_clock_gettime(int c, struct timespec *t)
{
	return clk(c) == (clockid_t)-1 ? fail(EINVAL) : clock_gettime(clk(c), t);
}
static int g_clock_getres(int c, struct timespec *t)
{
	return clk(c) == (clockid_t)-1 ? fail(EINVAL) : clock_getres(clk(c), t);
}
static uint64_t g_clock_gettime_nsec_np(int c)
{
	struct timespec t;
	return g_clock_gettime(c, &t) < 0 ? 0 :
	    (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}
static uint64_t g_mach_absolute_time(void) { return g_clock_gettime_nsec_np(6); }
static int g_mach_timebase_info(uint32_t i[2]) { i[0] = i[1] = 1; return 0; }
static int g_gettimeofday(struct d_timeval *t, void *tz)
{
	struct timespec h;
	(void)tz;
	clock_gettime(CLOCK_REALTIME, &h);
	if (t) {
		t->sec = h.tv_sec;
		t->usec = (int32_t)(h.tv_nsec / 1000);
	}
	return 0;
}

/* ---- system information ---- */

#define OSRELEASE "20.6.0"	/* the kernel of macOS 11.6 */
#define OSVERSION "11.6"	/* runtime/SystemVersion.plist says the same */
#define OSBUILD "20G165"

static int g_uname(struct d_utsname *d)
{
	struct utsname h;
	if (uname(&h) < 0)
		return -1;
	memset(d, 0, sizeof *d);
	strcpy(d->sysname, "Darwin");
	snprintf(d->nodename, sizeof d->nodename, "%s", h.nodename);
	strcpy(d->release, OSRELEASE);
	strcpy(d->version, "Darwin Kernel Version " OSRELEASE " (PReV " PREV_VERSION ")");
	strcpy(d->machine, "x86_64");
	return 0;
}

static long g_sysconf(int d)
{
	switch (d) {
	case 1: return sysconf(_SC_ARG_MAX);
	case 2: return sysconf(_SC_CHILD_MAX);
	case 3: return sysconf(_SC_CLK_TCK);
	case 4: return sysconf(_SC_NGROUPS_MAX);
	case 5: return sysconf(_SC_OPEN_MAX);
	case 29: return sysconf(_SC_PAGESIZE);
	case 56: return sysconf(_SC_IOV_MAX);
	case 57: return sysconf(_SC_NPROCESSORS_CONF);
	case 58: return sysconf(_SC_NPROCESSORS_ONLN);
	case 70: return sysconf(_SC_GETGR_R_SIZE_MAX);
	case 71: return sysconf(_SC_GETPW_R_SIZE_MAX);
	case 72: return sysconf(_SC_HOST_NAME_MAX);
	case 73: return sysconf(_SC_LOGIN_NAME_MAX);
	case 200: return sysconf(_SC_PHYS_PAGES);
	}
	dbg("sysconf: unsupported name %d", d);
	return fail(EINVAL);
}
static int pc(int d)
{
	static const int m[] = { -1, _PC_LINK_MAX, _PC_MAX_CANON, _PC_MAX_INPUT, _PC_NAME_MAX,
	    _PC_PATH_MAX, _PC_PIPE_BUF, _PC_CHOWN_RESTRICTED, _PC_NO_TRUNC, _PC_VDISABLE };
	return d > 0 && d < 10 ? m[d] : -1;
}
static long g_pathconf(const char *p, int d)
{
	return pc(d) < 0 ? fail(EINVAL) : pathconf(p, pc(d));
}
static long g_fpathconf(int fd, int d) { return pc(d) < 0 ? fail(EINVAL) : fpathconf(fd, pc(d)); }

int g_sysctlbyname(const char *name, void *old, size_t *oldlen, const void *new, size_t newlen)
{
	const char *s = NULL;
	char host[256] = { 0 };
	int64_t v = 0;
	size_t w = 4;
	(void)newlen;

	if (new)
		return fail(EPERM);
	if (!strcmp(name, "kern.ostype")) s = "Darwin";
	else if (!strcmp(name, "kern.osrelease")) s = OSRELEASE;
	else if (!strcmp(name, "kern.osproductversion")) s = OSVERSION;
	else if (!strcmp(name, "kern.osversion")) s = OSBUILD;
	else if (!strcmp(name, "kern.hostname")) {
		if (gethostname(host, sizeof host - 1) < 0)
			return -1;
		s = host;
	} else if (!strcmp(name, "hw.machine")) s = "x86_64";
	else if (!strcmp(name, "hw.ncpu") || !strcmp(name, "hw.activecpu") ||
	    !strcmp(name, "hw.logicalcpu") || !strcmp(name, "hw.logicalcpu_max") ||
	    !strcmp(name, "hw.physicalcpu") || !strcmp(name, "hw.physicalcpu_max"))
		v = sysconf(_SC_NPROCESSORS_ONLN);
	else if (!strcmp(name, "hw.memsize")) {
		v = (int64_t)sysconf(_SC_PHYS_PAGES) * sysconf(_SC_PAGESIZE);
		w = 8;
	} else if (!strcmp(name, "hw.pagesize")) {
		v = sysconf(_SC_PAGESIZE);
		w = 8;
	} else if (!strcmp(name, "machdep.cpu.brand_string")) s = cpu_brand();
	else if (!strcmp(name, "kern.boottime")) {
		struct timespec now, up;
		clock_gettime(CLOCK_REALTIME, &now);
#ifdef __FreeBSD__
		clock_gettime(CLOCK_UPTIME, &up);
#else
		clock_gettime(CLOCK_BOOTTIME, &up);
#endif
		struct d_timeval t = { now.tv_sec - up.tv_sec, 0, 0 };
		if (old && (!oldlen || *oldlen < sizeof t))
			return fail(ENOMEM);
		if (old)
			memcpy(old, &t, sizeof t);
		if (oldlen)
			*oldlen = sizeof t;
		return 0;
	} else if (!strcmp(name, "sysctl.proc_translated"))
		v = 0;
	else {
		dbg("sysctlbyname: unknown name %s", name);
		return fail(ENOENT);
	}
	if (!s && old && oldlen && *oldlen == 4 && v == (int32_t)v)
		w = 4;			/* asked for as an int */
	const void *src = s ? (const void *)s : &v;
	size_t n = s ? strlen(s) + 1 : w;
	if (old) {
		if (!oldlen || *oldlen < n)
			return fail(ENOMEM);
		memcpy(old, src, n);
	}
	if (oldlen)
		*oldlen = n;
	return 0;
}
static int g_sysctl(const int *mib, unsigned n, void *old, size_t *len, const void *new, size_t nl)
{
	static const struct { int a, b; const char *name; } m[] = {
		{ 1, 1, "kern.ostype" }, { 1, 2, "kern.osrelease" }, { 1, 10, "kern.hostname" },
		{ 1, 21, "kern.boottime" },
		{ 6, 1, "hw.machine" },
		{ 6, 3, "hw.ncpu" }, { 6, 7, "hw.pagesize" }, { 6, 24, "hw.memsize" }, { 6, 25, "hw.activecpu" },
	};
	/* Names without a well-known number get one of ours, by position in this list. */
	static const char *const others[] = { "kern.osproductversion", "kern.osversion",
	    "hw.logicalcpu", "hw.logicalcpu_max", "hw.physicalcpu", "hw.physicalcpu_max",
	    "sysctl.proc_translated", "machdep.cpu.brand_string" };
	enum { OURS = 0x50526556, NOTHERS = sizeof others / sizeof others[0] };

	/* "Writing" a name to {0, 3} looks up its number. It needn't end in NUL. */
	if (n == 2 && mib[0] == 0 && mib[1] == 3 && new && old && len) {
		int r[2] = { -1, 0 };
		for (size_t i = 0; i < sizeof m / sizeof m[0]; i++)
			if (strlen(m[i].name) == strnlen(new, nl) && !memcmp(m[i].name, new, strnlen(new, nl)))
				r[0] = m[i].a, r[1] = m[i].b;
		for (int i = 0; i < NOTHERS; i++)
			if (strlen(others[i]) == strnlen(new, nl) && !memcmp(others[i], new, strnlen(new, nl)))
				r[0] = OURS, r[1] = i;
		if (r[0] < 0) {
			dbg("sysctl: unknown name %.*s", (int)strnlen(new, nl), (const char *)new);
			return fail(ENOENT);
		}
		if (*len < sizeof r)
			return fail(ENOMEM);
		memcpy(old, r, sizeof r);
		*len = sizeof r;
		return 0;
	}
	if (n == 2 && mib[0] == OURS && mib[1] >= 0 && mib[1] < NOTHERS)
		return g_sysctlbyname(others[mib[1]], old, len, new, nl);
	for (size_t i = 0; n == 2 && i < sizeof m / sizeof m[0]; i++)
		if (mib[0] == m[i].a && mib[1] == m[i].b)
			return g_sysctlbyname(m[i].name, old, len, new, nl);
	if (n == 6 && mib[0] == 4 && mib[1] == 17 && (mib[4] == 3 || mib[4] == 6) && len && !new)
		return net_iflist(mib[4], mib[5], old, len);
	dbg("sysctl: unknown mib %d.%d", n > 0 ? mib[0] : -1, n > 1 ? mib[1] : -1);
	return fail(ENOENT);
}

static int g_getentropy(void *b, size_t n) { return getentropy(b, n); }
static int g_getpagesize(void) { return (int)sysconf(_SC_PAGESIZE); }
static int g_issetugid(void) { return getuid() != geteuid() || getgid() != getegid(); }
static int g__NSGetExecutablePath(char *buf, uint32_t *size)
{
	size_t n = strlen(guest_exe) + 1;
	if (*size < n) {
		*size = (uint32_t)n;
		return -1;
	}
	memcpy(buf, guest_exe, n);
	return 0;
}
static char ***g__NSGetEnviron(void) { return &environ; }
static int *g__NSGetArgc(void) { return &guest_argc; }
static char ***g__NSGetArgv(void) { return &guest_argv; }

static uint32_t task_self = 0x103;	/* a plausible port name; Mach IPC isn't implemented */


const struct builtin posix_builtins[] = {
	/* identical on every host */
	G(access) F(chdir) F(chown) F(fchdir) F(fchown) F(fork)
	/* A vfork child would share, and close, our record of open descriptors. */
	N("_vfork", fork)
	F(fsync) F(ftruncate) F(getcwd) F(getegid) F(geteuid) F(getgid) F(getgrgid) F(getgrnam)
	F(getgroups) F(gethostname) F(getlogin) F(getpgid) F(getpgrp) F(getpid) F(getppid)
	F(getsid) F(getuid) F(isatty) F(lchown) F(link) F(lseek) F(mkdtemp) F(mkstemp) F(mprotect)
	F(munmap) F(nanosleep) F(nice) F(pause) F(pipe) F(pread) F(pwrite) F(read) F(readlink)
	F(readv) F(rename) F(rmdir) F(sched_yield) F(setegid) F(seteuid) F(setgid) F(setpgid)
	F(setsid) F(setuid) F(sleep) F(symlink) F(sync) F(tcgetpgrp) F(tcsetpgrp) F(truncate)
	F(ttyname) F(unlink) F(usleep) F(alarm) F(flock) F(_exit) F(getpriority)
	F(setpriority) F(msync) F(mlock) F(munlock)
	/* translated */
	G(open) G(creat) G(openat) G(unlinkat) G(mkdirat) G(renameat) G(faccessat) G(readlinkat)
	G(symlinkat) G(linkat) G(mkdir) G(chmod) G(fchmod) G(umask) G(mkfifo) G(utimes) G(fcntl)
	G(ioctl) G(select) G(poll) G(mmap) G(madvise) G(closedir) G(dirfd) G(execve) G(execv)
	G(execvp) G(execl) G(execlp) G(execle) G(wait4) G(waitpid) G(wait) G(getrusage)
	G(getrlimit) G(setrlimit) G(getpwuid) G(getpwnam) G(sigaction) G(signal) G(kill) G(raise)
	G(pthread_sigmask) G(sigprocmask) G(sigsuspend) G(sigpending) G(sigemptyset) G(sigfillset)
	G(sigaddset) G(sigdelset) G(sigismember) G(strsignal) G(clock_gettime) G(clock_getres)
	G(clock_gettime_nsec_np) G(mach_absolute_time) G(mach_timebase_info) G(gettimeofday)
	G(uname) G(sysconf) G(pathconf) G(fpathconf) G(sysctlbyname) G(sysctl) G(getentropy)
	G(getpagesize) G(issetugid) G(_NSGetExecutablePath) G(_NSGetEnviron) G(_NSGetArgc)
	G(_NSGetArgv)
	N("_mach_continuous_time", g_mach_absolute_time)
	/* Without $INODE64 these mean an older, incompatible layout we don't offer. */
	N("_stat$INODE64", g_stat) N("_lstat$INODE64", g_lstat) N("_fstat$INODE64", g_fstat)
	N("_opendir", g_opendir) N("_stat64", g_stat) N("_lstat64", g_lstat) N("_fstat64", g_fstat) N("_fstatat64", g_fstatat)
	N("_fdopendir", g_fdopendir) N("_readdir_r", g_readdir_r)
	N("_fstatat$INODE64", g_fstatat) N("_readdir$INODE64", g_readdir) N("_readdir_r$INODE64", g_readdir_r)
	N("_opendir$INODE64", g_opendir) N("_fdopendir$INODE64", g_fdopendir)
	N("_rewinddir$INODE64", g_rewinddir) N("_telldir$INODE64", g_telldir)
	N("_seekdir$INODE64", g_seekdir)
	N("_environ", &environ) N("_mach_task_self_", &task_self)
	{ NULL, NULL }
};
