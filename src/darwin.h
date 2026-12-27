/* Darwin x86_64 ABI: the layouts and numbers guest code was compiled against. */
#ifndef PREV_DARWIN_H
#define PREV_DARWIN_H
#include <signal.h>
#include <stdbool.h>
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

/* What a signal handler gets as its third argument. */
struct d_mcontext {
	uint16_t trapno, cpu;
	uint32_t err;
	uint64_t faultaddr;
	uint64_t rax, rbx, rcx, rdx, rdi, rsi, rbp, rsp, r8, r9, r10, r11, r12, r13, r14, r15,
	    rip, rflags, cs, fs, gs;
	uint32_t fpreserved[2];
	uint8_t fxsave[512];
	uint32_t fpreserved1, pad;
};
_Static_assert(sizeof(struct d_mcontext) == 712, "d_mcontext");
struct d_uc {
	int32_t onstack;
	uint32_t mask;
	void *stack;
	uint64_t stack_size;
	int32_t stack_flags, pad;
	void *link;
	uint64_t mcsize;
	struct d_mcontext *mc;
};
_Static_assert(sizeof(struct d_uc) == 56, "d_uc");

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

/* trust.c */
struct der { const uint8_t *p; long n; };
struct trust_query {
	const struct der *certs, *anchors;	/* the certificate in question comes first */
	size_t ncerts, nanchors;
	bool anchors_only;		/* ignore the host's roots */
	const char *host;		/* name or address it must be for, or NULL */
	const char *usage;		/* "ssl_server", "ssl_client" or NULL */
	bool has_time;
	int64_t time;			/* pretend it's this time, not now */
};
const struct der *trust_roots(size_t *n);
/* Returns 0 only if the chain is good; otherwise an OSStatus, and err says why. */
int trust_check(const struct trust_query *q, struct der **chain, size_t *nchain, char err[160]);
void trust_chain_free(struct der *chain, size_t n);

/* frameworks.c: CoreFoundation values */
struct cf;
struct cf *cf_string(const char *s);
const char *cf_text(const struct cf *c);	/* UTF-8, NUL-terminated; NULL if not a string */
struct cf *cf_list(void);			/* an empty array that owns what is added */
void cf_add(struct cf *list, struct cf *item);	/* takes over the reference */
long cf_count(const struct cf *list);		/* -1 if not an array */
struct cf *cf_at(const struct cf *list, long i);
struct cf *cf_box(size_t bytes);		/* zeroed room, never freed */
void *cf_unbox(struct cf *c);
struct cf *cf_uuid(const uint8_t id[16]);
void cf_release(struct cf *c);

/* dispatch.c */
struct queue;
void g_dispatch_retain(void *o);
void g_dispatch_release(void *o);
void queue_run(struct queue *q, void (*f)(void *), void *arg);
void loop_sources(struct cf *loop, int more);	/* a loop without any returns at once */
void loop_post(struct cf *loop, void (*f)(void *), void *arg);
void loop_catch_up(struct cf *loop);		/* run what was posted, here and now */
bool loop_is_mine(struct cf *loop);

int g_gethostuuid(uint8_t id[16], const void *wait);
void commpage_setup(void);	/* sysinfo.c */
const char *cpu_brand(void);
void thread_setup(void);	/* thread.c: call on each new thread */

char *runtime_file(const char *file);	/* image.c */

int g_access(const char *p, int mode);

/* net.c, kqueue.c, tty.c */
struct iovec;
struct d_msghdr;
struct d_termios;
ssize_t g_write(int fd, const void *b, size_t n);
ssize_t g_writev(int fd, const struct iovec *v, int n);
int g_close(int fd);
int g_dup(int fd);
int g_dup2(int a, int b);
int g_socket(int af, int type, int proto);
int g_socketpair(int af, int type, int proto, int sv[2]);
int g_bind(int fd, const void *a, uint32_t len);
int g_connect(int fd, const void *a, uint32_t len);
int g_accept(int fd, void *a, uint32_t *len);
int g_getsockname(int fd, void *a, uint32_t *len);
int g_getpeername(int fd, void *a, uint32_t *len);
ssize_t g_sendto(int fd, const void *b, size_t n, int fl, const void *a, uint32_t len);
ssize_t g_recvfrom(int fd, void *b, size_t n, int fl, void *a, uint32_t *len);
ssize_t g_sendmsg(int fd, const struct d_msghdr *d, int fl);
ssize_t g_recvmsg(int fd, struct d_msghdr *d, int fl);
int g_setsockopt(int fd, int level, int opt, const void *v, uint32_t len);
int g_getsockopt(int fd, int level, int opt, void *v, uint32_t *len);
int net_iflist(int what, int only, void *old, size_t *len);	/* for sysctl */
long g_kqueue(void);
long g_kevent(int kq, const void *in, int nin, void *out, int nout, const struct timespec *ts);
void kqueue_forget(int fd);	/* call before closing a descriptor */
void kqueue_dup(int fd, int copy);
void fd_copied(int fd, int copy);	/* call after duplicating one */
int g_tcgetattr(int fd, struct d_termios *d);
int g_tcsetattr(int fd, int when, const struct d_termios *d);

struct builtin { const char *name; void *addr; };
extern const struct builtin posix_builtins[], thread_builtins[], libc_builtins[],
    spawn_builtins[], locale_builtins[], runtime_builtins[], framework_builtins[],
    net_builtins[], kqueue_builtins[], tty_builtins[],
    unixapi_builtins[], sysinfo_builtins[], dispatch_builtins[], fsevents_builtins[];
void libc_init(void);
int maskrune(int32_t c, unsigned long f);	/* in the current locale */

/* Table entries: F passes a host function straight through, G names a shim. */
#define F(n)	{ "_" #n, (void *)n },
#define G(n)	{ "_" #n, (void *)g_##n },
#define N(s, p)	{ s, (void *)(p) },
#endif
