/* libSystem: posix_spawn, dlfcn, dyld queries, dispatch semaphores and _r lookups. */
#include <dirent.h>
#include <errno.h>
#include <grp.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "darwin.h"
#include "prev.h"

static int ret(int r) { return r ? errno_to_darwin(r) : 0; }

/* ---- posix_spawn: guest attributes and actions are pointers to host ones ---- */

static int g_posix_spawnattr_init(posix_spawnattr_t **a)
{
	*a = xcalloc(1, sizeof **a);
	return ret(posix_spawnattr_init(*a));
}
static int g_posix_spawnattr_destroy(posix_spawnattr_t **a)
{
	posix_spawnattr_destroy(*a);
	free(*a);
	*a = NULL;
	return 0;
}
static int g_posix_spawnattr_setflags(posix_spawnattr_t **a, short f)
{
	if (f & ~0xf) {		/* SETEXEC, START_SUSPENDED, ... */
		dbg("posix_spawnattr_setflags: unsupported flags 0x%x", f);
		return D_ENOTSUP;
	}
	return ret(posix_spawnattr_setflags(*a, (short)(
	    (f & 1 ? POSIX_SPAWN_RESETIDS : 0) | (f & 2 ? POSIX_SPAWN_SETPGROUP : 0) |
	    (f & 4 ? POSIX_SPAWN_SETSIGDEF : 0) | (f & 8 ? POSIX_SPAWN_SETSIGMASK : 0))));
}
static int g_posix_spawnattr_setpgroup(posix_spawnattr_t **a, pid_t p)
{
	return ret(posix_spawnattr_setpgroup(*a, p));
}
static int g_posix_spawnattr_setsigdefault(posix_spawnattr_t **a, const uint32_t *s)
{
	sigset_t h;
	sigset_to_host(*s, &h);
	return ret(posix_spawnattr_setsigdefault(*a, &h));
}
static int g_posix_spawnattr_setsigmask(posix_spawnattr_t **a, const uint32_t *s)
{
	sigset_t h;
	sigset_to_host(*s, &h);
	return ret(posix_spawnattr_setsigmask(*a, &h));
}
static int g_posix_spawn_file_actions_init(posix_spawn_file_actions_t **a)
{
	*a = xcalloc(1, sizeof **a);
	return ret(posix_spawn_file_actions_init(*a));
}
static int g_posix_spawn_file_actions_destroy(posix_spawn_file_actions_t **a)
{
	posix_spawn_file_actions_destroy(*a);
	free(*a);
	*a = NULL;
	return 0;
}
static int g_posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t **a, int x, int y)
{
	return ret(posix_spawn_file_actions_adddup2(*a, x, y));
}
static int g_posix_spawn_file_actions_addclose(posix_spawn_file_actions_t **a, int fd)
{
	return ret(posix_spawn_file_actions_addclose(*a, fd));
}
static int g_posix_spawn_file_actions_addopen(posix_spawn_file_actions_t **a, int fd,
    const char *p, int flags, uint16_t mode)
{
	return ret(posix_spawn_file_actions_addopen(*a, fd, p, oflags_to_host(flags), mode));
}
static int g_posix_spawn(pid_t *pid, const char *path, posix_spawn_file_actions_t **fa,
    posix_spawnattr_t **at, char *const argv[], char *const envp[])
{
	char **wrapped = NULL;
	pid_t p;
	int r = exec_wrap(path, argv, &wrapped);
	if (!r)
		r = posix_spawn(&p, wrapped ? prev_self : path, fa ? *fa : NULL,
		    at ? *at : NULL, wrapped ? wrapped : argv, envp);
	free(wrapped);
	if (!r && pid)
		*pid = p;
	return ret(r);
}
static int g_posix_spawnp(pid_t *pid, const char *file, posix_spawn_file_actions_t **fa,
    posix_spawnattr_t **at, char *const argv[], char *const envp[])
{
	char buf[1024];
	int r = path_search(file, buf, sizeof buf);
	return r ? ret(r) : g_posix_spawn(pid, buf, fa, at, argv, envp);
}

/* ---- dlfcn and dyld ---- */

static _Thread_local char dlerr[300];
static _Thread_local bool dlerr_set;

static void *g_dlsym(void *handle, const char *name)
{
	char b[1024];
	void *r = NULL;
	(void)handle;		/* there is one namespace: every handle searches it all */
	if ((size_t)snprintf(b, sizeof b, "_%s", name) < sizeof b) {
		for (struct image *i = images; i && !r; i = i->next)
			r = image_export(i, b);
		if (!r)
			r = builtin_symbol(b);
	}
	if (!r) {
		snprintf(dlerr, sizeof dlerr, "dlsym(%s): symbol not found", name);
		dlerr_set = true;
	}
	return r;
}
static void *g_dlopen(const char *path, int mode)
{
	(void)mode;
	if (!path)
		return (void *)-2;	/* RTLD_DEFAULT */
	if (builtin_dylib(path))
		return (void *)-2;
	snprintf(dlerr, sizeof dlerr, "dlopen(%s): not supported by PReV yet", path);
	dlerr_set = true;
	return NULL;
}
/* Not a stub: the only handle there is covers what stays loaded until the end. */
static int g_dlclose(void *h) { (void)h; return 0; }
static char *g_dlerror(void)
{
	char *r = dlerr_set ? dlerr : NULL;
	dlerr_set = false;
	return r;
}

static struct image *nth(uint32_t n)
{
	struct image *i = images;
	while (i && n--)
		i = i->next;
	return i;
}
static uint32_t g__dyld_image_count(void)
{
	uint32_t n = 0;
	for (struct image *i = images; i; i = i->next)
		n++;
	return n;
}
static const void *g__dyld_get_image_header(uint32_t n)
{
	struct image *i = nth(n);
	return i ? image_addr(i, i->vmbase) : NULL;
}
static intptr_t g__dyld_get_image_vmaddr_slide(uint32_t n)
{
	struct image *i = nth(n);
	return i ? i->slide : 0;
}
static const char *g__dyld_get_image_name(uint32_t n)
{
	struct image *i = nth(n);
	return i ? i->path : NULL;
}

int __cxa_thread_atexit_impl(void (*)(void *), void *, void *);
extern void *__dso_handle;
static void g__tlv_atexit(void (*f)(void *), void *obj)
{
	__cxa_thread_atexit_impl(f, obj, &__dso_handle);
}

/* ---- dispatch semaphores (the rest of libdispatch isn't here) ---- */

struct sem { pthread_mutex_t m; pthread_cond_t c; long n; };

static struct sem *g_dispatch_semaphore_create(long n)
{
	struct sem *s;
	if (n < 0)
		return NULL;
	s = xcalloc(1, sizeof *s);
	pthread_mutex_init(&s->m, NULL);
	pthread_condattr_t a;
	pthread_condattr_init(&a);
	pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
	pthread_cond_init(&s->c, &a);
	pthread_condattr_destroy(&a);
	s->n = n;
	return s;
}
static long g_dispatch_semaphore_signal(struct sem *s)
{
	pthread_mutex_lock(&s->m);
	long woke = s->n++ < 0;
	pthread_cond_signal(&s->c);
	pthread_mutex_unlock(&s->m);
	return woke;
}
static uint64_t g_dispatch_time(uint64_t when, int64_t delta)
{
	struct timespec t;
	if (when == UINT64_MAX)
		return when;
	if (when >> 63) {	/* wall-clock times, from dispatch_walltime() */
		dbg("dispatch_time: wall-clock base is not supported");
		return UINT64_MAX;
	}
	if (!when) {
		clock_gettime(CLOCK_MONOTONIC, &t);
		when = (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
	}
	if (delta >= 0)		/* saturate to "forever" */
		return (uint64_t)delta > INT64_MAX - when ? UINT64_MAX : when + (uint64_t)delta;
	return when > -(uint64_t)delta ? when + (uint64_t)delta : 1;
}
static long g_dispatch_semaphore_wait(struct sem *s, uint64_t until)
{
	int r = 0;
	if (!until)
		until = 1;	/* DISPATCH_TIME_NOW: only poll */
	struct timespec t = { (time_t)(until / 1000000000), (long)(until % 1000000000) };
	pthread_mutex_lock(&s->m);
	while (s->n <= 0 && !r)
		r = until == UINT64_MAX ? pthread_cond_wait(&s->c, &s->m) :
		    pthread_cond_timedwait(&s->c, &s->m, &t);
	if (s->n > 0) {
		s->n--;
		r = 0;
	}
	pthread_mutex_unlock(&s->m);
	return r ? 49 : 0;	/* KERN_OPERATION_TIMED_OUT */
}
static void g_dispatch_release(struct sem *s)
{
	pthread_cond_destroy(&s->c);
	pthread_mutex_destroy(&s->m);
	free(s);
}

/* ---- reentrant lookups ---- */

static int pw_result(int r, const struct passwd *h, struct d_passwd *d, struct d_passwd **out)
{
	*out = NULL;
	if (!r && h) {
		*d = (struct d_passwd){ .name = h->pw_name, .passwd = h->pw_passwd,
		    .uid = h->pw_uid, .gid = h->pw_gid, .class = (char *)"",
		    .gecos = h->pw_gecos, .dir = h->pw_dir, .shell = h->pw_shell };
		*out = d;
	}
	return ret(r);
}
static int g_getpwuid_r(uid_t u, struct d_passwd *d, char *b, size_t n, struct d_passwd **out)
{
	struct passwd h, *p = NULL;
	int r = getpwuid_r(u, &h, b, n, &p);	/* sets p, so it can't be an argument below */
	return pw_result(r, p, d, out);
}
static int g_getpwnam_r(const char *s, struct d_passwd *d, char *b, size_t n, struct d_passwd **out)
{
	struct passwd h, *p = NULL;
	int r = getpwnam_r(s, &h, b, n, &p);	/* sets p, so it can't be an argument below */
	return pw_result(r, p, d, out);
}
/* struct group has the same layout everywhere */
static int g_getgrgid_r(gid_t g, struct group *d, char *b, size_t n, struct group **out)
{
	return ret(getgrgid_r(g, d, b, n, out));
}
static int g_getgrnam_r(const char *s, struct group *d, char *b, size_t n, struct group **out)
{
	return ret(getgrnam_r(s, d, b, n, out));
}

struct d_stack { void *sp; size_t size; int flags; };
static int g_sigaltstack(const struct d_stack *n, struct d_stack *o)
{
	stack_t hn = { 0 }, ho;
	if (n) {
		hn.ss_sp = n->sp;
		hn.ss_size = n->size;
		hn.ss_flags = n->flags & 4 ? SS_DISABLE : 0;
	}
	int r = sigaltstack(n ? &hn : NULL, &ho);
	if (!r && o)
		*o = (struct d_stack){ ho.ss_sp, ho.ss_size,
		    (ho.ss_flags & SS_ONSTACK ? 1 : 0) | (ho.ss_flags & SS_DISABLE ? 4 : 0) };
	return r;
}

const struct builtin spawn_builtins[] = {
	G(posix_spawnattr_init) G(posix_spawnattr_destroy) G(posix_spawnattr_setflags)
	G(posix_spawnattr_setpgroup) G(posix_spawnattr_setsigdefault)
	G(posix_spawnattr_setsigmask) G(posix_spawn_file_actions_init)
	G(posix_spawn_file_actions_destroy) G(posix_spawn_file_actions_adddup2)
	G(posix_spawn_file_actions_addclose) G(posix_spawn_file_actions_addopen)
	G(posix_spawn) G(posix_spawnp) G(dlsym) G(dlopen) G(dlclose) G(dlerror)
	G(_dyld_image_count) G(_dyld_get_image_header) G(_dyld_get_image_vmaddr_slide)
	G(_dyld_get_image_name) G(_tlv_atexit) G(dispatch_semaphore_create)
	G(dispatch_semaphore_signal) G(dispatch_semaphore_wait) G(dispatch_time)
	G(dispatch_release) G(getpwuid_r) G(getpwnam_r) G(getgrgid_r) G(getgrnam_r)
	G(sigaltstack) F(setgroups) F(posix_madvise)
	{ NULL, NULL }
};
