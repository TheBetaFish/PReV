/*
 * libSystem: pthreads. Guest objects are 8 bytes of signature followed by
 * opaque space; we keep a pointer to the real host object in that space and
 * create it on first use, because static initialisers only set the signature.
 */
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <pthread_np.h>
#include <machine/sysarch.h>
#else
#include <sys/syscall.h>
#endif
#include "darwin.h"
#include "prev.h"

struct obj { int64_t sig; void *host; };

#define SIG_MUTEX	0x32AAABA7
#define SIG_MUTEX_EC	0x32AAABA1
#define SIG_MUTEX_REC	0x32AAABA2
#define SIG_COND	0x3CB0B1BB
#define SIG_RWLOCK	0x2DA8B3B4
#define SIG_READY	0x50526556	/* 'PReV': host pointer is valid */

static int ret(int r) { return r ? errno_to_darwin(r) : 0; }

static void *new_mutex(int type)	/* Darwin: 0 normal, 1 errorcheck, 2 recursive */
{
	pthread_mutexattr_t a;
	pthread_mutex_t *m = xcalloc(1, sizeof *m);
	pthread_mutexattr_init(&a);
	pthread_mutexattr_settype(&a, type == 2 ? PTHREAD_MUTEX_RECURSIVE :
	    type == 1 ? PTHREAD_MUTEX_ERRORCHECK : PTHREAD_MUTEX_NORMAL);
	pthread_mutex_init(m, &a);
	pthread_mutexattr_destroy(&a);
	return m;
}
static void *new_cond(int t)
{
	(void)t;
	pthread_cond_t *c = xcalloc(1, sizeof *c);
	pthread_cond_init(c, NULL);
	return c;
}
static void *new_rwlock(int t)
{
	(void)t;
	pthread_rwlock_t *l = xcalloc(1, sizeof *l);
	pthread_rwlock_init(l, NULL);
	return l;
}

/*
 * A static initialiser leaves host NULL; racing first users agree by CAS.
 * An object with neither a known signature nor ours was never initialised.
 */
static void *host_of(struct obj *o, void *(*make)(int), int type)
{
	void *h = __atomic_load_n(&o->host, __ATOMIC_ACQUIRE), *none = NULL;
	if (h)
		return h;
	h = make(type);
	if (!__atomic_compare_exchange_n(&o->host, &none, h, false, __ATOMIC_ACQ_REL,
	    __ATOMIC_ACQUIRE)) {
		free(h);
		h = none;
	}
	return h;
}
static pthread_mutex_t *mtx(struct obj *o)
{
	return host_of(o, new_mutex, o->sig == SIG_MUTEX_REC ? 2 : o->sig == SIG_MUTEX_EC ? 1 : 0);
}
static pthread_cond_t *cnd(struct obj *o) { return host_of(o, new_cond, 0); }
static pthread_rwlock_t *rwl(struct obj *o) { return host_of(o, new_rwlock, 0); }

static int g_pthread_mutexattr_init(int64_t *a) { a[0] = 0x4D545841; a[1] = 0; return 0; }
static int g_pthread_mutexattr_destroy(int64_t *a) { a[0] = 0; return 0; }
static int g_pthread_mutexattr_settype(int64_t *a, int t)
{
	if (t < 0 || t > 2)
		return 22;
	a[1] = t;
	return 0;
}
static int g_pthread_mutex_init(struct obj *o, const int64_t *a)
{
	o->host = new_mutex(a ? (int)a[1] : 0);
	o->sig = SIG_READY;
	return 0;
}
static int g_pthread_mutex_destroy(struct obj *o)
{
	int r = o->host ? pthread_mutex_destroy(o->host) : 0;
	if (!r) {
		free(o->host);
		o->host = NULL;
		o->sig = 0;
	}
	return ret(r);
}
static int g_pthread_mutex_lock(struct obj *o) { return ret(pthread_mutex_lock(mtx(o))); }
static int g_pthread_mutex_trylock(struct obj *o) { return ret(pthread_mutex_trylock(mtx(o))); }
static int g_pthread_mutex_unlock(struct obj *o) { return ret(pthread_mutex_unlock(mtx(o))); }

static int g_pthread_cond_init(struct obj *o, const void *a)
{
	(void)a;
	o->host = new_cond(0);
	o->sig = SIG_READY;
	return 0;
}
static int g_pthread_cond_destroy(struct obj *o)
{
	if (o->host) {
		pthread_cond_destroy(o->host);
		free(o->host);
		o->host = NULL;
	}
	o->sig = 0;
	return 0;
}
static int g_pthread_cond_signal(struct obj *o) { return ret(pthread_cond_signal(cnd(o))); }
static int g_pthread_cond_broadcast(struct obj *o) { return ret(pthread_cond_broadcast(cnd(o))); }
static int g_pthread_cond_wait(struct obj *o, struct obj *m)
{
	return ret(pthread_cond_wait(cnd(o), mtx(m)));
}
static int g_pthread_cond_timedwait(struct obj *o, struct obj *m, const struct timespec *t)
{
	return ret(pthread_cond_timedwait(cnd(o), mtx(m), t));
}
static int g_pthread_cond_timedwait_relative_np(struct obj *o, struct obj *m, const struct timespec *t)
{
	struct timespec a;
	clock_gettime(CLOCK_REALTIME, &a);
	a.tv_sec += t->tv_sec;
	a.tv_nsec += t->tv_nsec;
	if (a.tv_nsec >= 1000000000) {
		a.tv_nsec -= 1000000000;
		a.tv_sec++;
	}
	return ret(pthread_cond_timedwait(cnd(o), mtx(m), &a));
}

static int g_pthread_rwlock_init(struct obj *o, const void *a)
{
	(void)a;
	o->host = new_rwlock(0);
	o->sig = SIG_READY;
	return 0;
}
static int g_pthread_rwlock_destroy(struct obj *o)
{
	if (o->host) {
		pthread_rwlock_destroy(o->host);
		free(o->host);
		o->host = NULL;
	}
	o->sig = 0;
	return 0;
}
static int g_pthread_rwlock_rdlock(struct obj *o) { return ret(pthread_rwlock_rdlock(rwl(o))); }
static int g_pthread_rwlock_wrlock(struct obj *o) { return ret(pthread_rwlock_wrlock(rwl(o))); }
static int g_pthread_rwlock_tryrdlock(struct obj *o) { return ret(pthread_rwlock_tryrdlock(rwl(o))); }
static int g_pthread_rwlock_trywrlock(struct obj *o) { return ret(pthread_rwlock_trywrlock(rwl(o))); }
static int g_pthread_rwlock_unlock(struct obj *o) { return ret(pthread_rwlock_unlock(rwl(o))); }

static int g_pthread_once(int64_t *o, void (*fn)(void))
{
	static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
	static pthread_cond_t c = PTHREAD_COND_INITIALIZER;

	if (__atomic_load_n(&o[1], __ATOMIC_ACQUIRE) == 2)
		return 0;
	pthread_mutex_lock(&m);
	while (o[1] == 1)
		pthread_cond_wait(&c, &m);
	if (o[1] == 0) {
		o[1] = 1;
		pthread_mutex_unlock(&m);
		fn();			/* unlocked: fn may use other once objects */
		pthread_mutex_lock(&m);
		__atomic_store_n(&o[1], 2, __ATOMIC_RELEASE);
		pthread_cond_broadcast(&c);
	}
	pthread_mutex_unlock(&m);
	return 0;
}

/* pthread_attr_t is 64 bytes in the guest: signature, host pointer. */
static int g_pthread_attr_init(struct obj *o)
{
	pthread_attr_t *a = xcalloc(1, sizeof *a);
	o->sig = SIG_READY;
	o->host = a;
	return ret(pthread_attr_init(a));
}
static int g_pthread_attr_destroy(struct obj *o)
{
	int r = pthread_attr_destroy(o->host);
	free(o->host);
	o->host = NULL;
	return ret(r);
}
static int g_pthread_attr_setdetachstate(struct obj *o, int s)	/* 1 joinable, 2 detached */
{
	return ret(pthread_attr_setdetachstate(o->host,
	    s == 2 ? PTHREAD_CREATE_DETACHED : PTHREAD_CREATE_JOINABLE));
}
static int g_pthread_attr_getdetachstate(struct obj *o, int *s)
{
	int h, r = pthread_attr_getdetachstate(o->host, &h);
	*s = h == PTHREAD_CREATE_DETACHED ? 2 : 1;
	return ret(r);
}
static int g_pthread_attr_setstacksize(struct obj *o, size_t n)
{
	return ret(pthread_attr_setstacksize(o->host, n));
}
static int g_pthread_attr_getstacksize(struct obj *o, size_t *n)
{
	return ret(pthread_attr_getstacksize(o->host, n));
}
/*
 * On macOS %gs points at the thread's own data: itself first, then slots for
 * each key. Compilers rarely use that directly, but Go keeps its current
 * goroutine in slot 6. Linux and FreeBSD use %fs and leave %gs alone.
 */
void thread_setup(void)
{
	static _Thread_local uint64_t slots[768];
	slots[0] = (uint64_t)pthread_self();
#ifdef __FreeBSD__
	int r = amd64_set_gsbase(slots);
#else
	int r = (int)syscall(SYS_arch_prctl, 0x1001 /* ARCH_SET_GS */, slots);
#endif
	if (r < 0)
		die("cannot set up thread-local storage: %s", strerror(errno));
}

struct start { void *(*fn)(void *); void *arg; };
static void *start_thread(void *p)
{
	struct start s = *(struct start *)p;
	free(p);
	thread_setup();
	return s.fn(s.arg);
}
static int g_pthread_create(pthread_t *t, const struct obj *a, void *(*fn)(void *), void *arg)
{
	struct start *s = malloc(sizeof *s);
	if (!s)
		return ret(ENOMEM);
	*s = (struct start){ fn, arg };
	int r = pthread_create(t, a ? a->host : NULL, start_thread, s);
	if (r)
		free(s);
	return ret(r);
}
static int g_pthread_join(pthread_t t, void **v) { return ret(pthread_join(t, v)); }
static int g_pthread_detach(pthread_t t) { return ret(pthread_detach(t)); }
static int g_pthread_kill(pthread_t t, int sig)
{
	int h = sig_to_host(sig);
	return h < 0 ? 22 : ret(pthread_kill(t, h));
}

/* Guest keys are 64-bit. Offset by one, as code may treat 0 as "no key". */
static int g_pthread_key_create(uint64_t *k, void (*d)(void *))
{
	pthread_key_t h;
	int r = pthread_key_create(&h, d);
	if (!r)
		*k = (uint64_t)h + 1;
	return ret(r);
}
static int g_pthread_key_delete(uint64_t k) { return ret(pthread_key_delete((pthread_key_t)(k - 1))); }
static void *g_pthread_getspecific(uint64_t k) { return pthread_getspecific((pthread_key_t)(k - 1)); }
static int g_pthread_setspecific(uint64_t k, const void *v)
{
	return ret(pthread_setspecific((pthread_key_t)(k - 1), v));
}

static int g_pthread_main_np(void)
{
#ifdef __FreeBSD__
	return pthread_main_np();
#else
	return getpid() == gettid();
#endif
}
static int g_pthread_setname_np(const char *name)
{
	char b[16];		/* Linux allows 15 characters */
	strncpy(b, name, 15);
	b[15] = 0;
	return ret(pthread_setname_np(pthread_self(), b));
}
static int g_pthread_threadid_np(pthread_t t, uint64_t *id)
{
	if (t && !pthread_equal(t, pthread_self()))
		return 3;	/* ESRCH: hosts only expose the caller's id */
#ifdef __FreeBSD__
	*id = (uint64_t)pthread_getthreadid_np();
#else
	*id = (uint64_t)gettid();
#endif
	return 0;
}

static void stack_of(pthread_t t, void **lo, size_t *n)
{
	pthread_attr_t a;
	*lo = NULL;
	*n = 0;
	pthread_attr_init(&a);
#ifdef __FreeBSD__
	if (!pthread_attr_get_np(t, &a))
#else
	pthread_attr_destroy(&a);
	if (!pthread_getattr_np(t, &a))
#endif
		pthread_attr_getstack(&a, lo, n);
	pthread_attr_destroy(&a);
}
static void *g_pthread_get_stackaddr_np(pthread_t t)	/* Darwin reports the top */
{
	void *lo;
	size_t n;
	stack_of(t, &lo, &n);
	return (char *)lo + n;
}
static size_t g_pthread_get_stacksize_np(pthread_t t)
{
	void *lo;
	size_t n;
	stack_of(t, &lo, &n);
	return n;
}

static void g_os_unfair_lock_lock(uint32_t *l)
{
	for (unsigned spins = 0;; spins++) {
		uint32_t zero = 0;
		if (__atomic_compare_exchange_n(l, &zero, 1, false, __ATOMIC_ACQUIRE,
		    __ATOMIC_RELAXED))
			return;
		if (spins < 100)
			sched_yield();
		else
			nanosleep(&(struct timespec){ 0, 50000 }, NULL);
	}
}
static bool g_os_unfair_lock_trylock(uint32_t *l)
{
	uint32_t zero = 0;
	return __atomic_compare_exchange_n(l, &zero, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
static void g_os_unfair_lock_unlock(uint32_t *l) { __atomic_store_n(l, 0, __ATOMIC_RELEASE); }

const struct builtin thread_builtins[] = {
	F(pthread_self) F(pthread_equal) F(pthread_exit) F(pthread_atfork)
	G(pthread_mutexattr_init) G(pthread_mutexattr_destroy) G(pthread_mutexattr_settype)
	G(pthread_mutex_init) G(pthread_mutex_destroy) G(pthread_mutex_lock)
	G(pthread_mutex_trylock) G(pthread_mutex_unlock) G(pthread_cond_init)
	G(pthread_cond_destroy) G(pthread_cond_signal) G(pthread_cond_broadcast)
	G(pthread_cond_wait) G(pthread_cond_timedwait) G(pthread_cond_timedwait_relative_np)
	G(pthread_rwlock_init) G(pthread_rwlock_destroy) G(pthread_rwlock_rdlock)
	G(pthread_rwlock_wrlock) G(pthread_rwlock_tryrdlock) G(pthread_rwlock_trywrlock)
	G(pthread_rwlock_unlock) G(pthread_once) G(pthread_attr_init) G(pthread_attr_destroy)
	G(pthread_attr_setdetachstate) G(pthread_attr_getdetachstate) G(pthread_attr_setstacksize)
	G(pthread_attr_getstacksize) G(pthread_create) G(pthread_join) G(pthread_detach)
	G(pthread_kill) G(pthread_key_create) G(pthread_key_delete) G(pthread_getspecific)
	G(pthread_setspecific) G(pthread_main_np) G(pthread_setname_np) G(pthread_threadid_np)
	G(pthread_get_stackaddr_np) G(pthread_get_stacksize_np) G(os_unfair_lock_lock)
	G(os_unfair_lock_trylock) G(os_unfair_lock_unlock)
	{ NULL, NULL }
};
