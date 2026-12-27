/* Darwin x86_64 ABI: the layouts and numbers guest code was compiled against. */
#ifndef PREV_DARWIN_H
#define PREV_DARWIN_H
#include <signal.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

struct d_stat {			/* the $INODE64 variant */
	int32_t dev;
	uint16_t mode, nlink;
	uint64_t ino;
	uint32_t uid, gid;
	int32_t rdev;
	struct timespec atim, mtim, ctim, btim;
	int64_t size, blocks;
	int32_t blksize;
	uint32_t flags, gen;
	int32_t lspare;
	int64_t qspare[2];
};
_Static_assert(sizeof(struct d_stat) == 144, "d_stat");

struct d_dirent {
	uint64_t ino, seekoff;
	uint16_t reclen, namlen;
	uint8_t type;
	char name[1024];
};
_Static_assert(sizeof(struct d_dirent) == 1048, "d_dirent");

struct d_siginfo {
	int32_t signo, err, code, pid;
	uint32_t uid;
	int32_t status;
	void *addr, *value;
	int64_t band;
	uint64_t pad[7];
};
_Static_assert(sizeof(struct d_siginfo) == 104, "d_siginfo");

struct d_sigaction { void *handler; uint32_t mask; int32_t flags; };
struct d_flock { int64_t start, len; int32_t pid; int16_t type, whence; };
struct d_timeval { int64_t sec; int32_t usec; int32_t pad; };
struct d_passwd {
	char *name, *passwd;
	uint32_t uid, gid;
	int64_t change;
	char *class, *gecos, *dir, *shell;
	int64_t expire;
};
struct d_utsname { char sysname[256], nodename[256], release[256], version[256], machine[256]; };

#define D_O_NONBLOCK	0x4
#define D_O_APPEND	0x8
#define D_O_ASYNC	0x40
#define D_O_SYNC	0x80
#define D_O_NOFOLLOW	0x100
#define D_O_CREAT	0x200
#define D_O_TRUNC	0x400
#define D_O_EXCL	0x800
#define D_O_NOCTTY	0x20000
#define D_O_DIRECTORY	0x100000
#define D_O_DSYNC	0x400000
#define D_O_CLOEXEC	0x1000000

#define D_ENOTSUP	45
#define D_ENOSYS	78

/* translate.c */
int errno_to_darwin(int host);
int errno_to_host(int darwin);
int sig_to_darwin(int host);
int sig_to_host(int darwin);
void sigset_to_host(uint32_t d, sigset_t *h);
uint32_t sigset_to_darwin(const sigset_t *h);
void stat_to_darwin(const struct stat *h, struct d_stat *d);
int oflags_to_host(int d);
int oflags_to_darwin(int h);

/* posix.c: shared by the libSystem table and the raw syscall path */
int g_open_mode(const char *path, int flags, int mode);
int g_openat_mode(int dir, const char *path, int flags, int mode);
int g_fcntl_arg(int fd, int cmd, long arg);
int g_ioctl_arg(int fd, unsigned long req, void *arg);
int g_stat(const char *p, struct d_stat *d);
int g_lstat(const char *p, struct d_stat *d);
int g_fstat(int fd, struct d_stat *d);
int g_fstatat(int dir, const char *p, struct d_stat *d, int flags);
void *g_mmap(void *a, size_t n, int prot, int flags, int fd, off_t off);
int g_kill(pid_t pid, int sig);
/* If path is a Mach-O file, *out is an argv that runs it through prev. Host errno. */
int exec_wrap(const char *path, char *const argv[], char ***out);
int path_search(const char *file, char *buf, size_t n);
int g_execve(const char *path, char *const argv[], char *const envp[]);
pid_t g_wait4(pid_t pid, int *st, int opt, void *ru);
int g_sysctlbyname(const char *name, void *old, size_t *oldlen, const void *new, size_t newlen);

struct builtin { const char *name; void *addr; };
extern const struct builtin posix_builtins[], thread_builtins[], libc_builtins[],
    spawn_builtins[], locale_builtins[], runtime_builtins[], framework_builtins[];
void libc_init(void);
int maskrune(int32_t c, unsigned long f);	/* in the current locale */

/* Table entries: F passes a host function straight through, G names a shim. */
#define F(n)	{ "_" #n, (void *)n },
#define G(n)	{ "_" #n, (void *)g_##n },
#define N(s, p)	{ s, (void *)(p) },
#endif
