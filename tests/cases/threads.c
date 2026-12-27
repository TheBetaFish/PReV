/* pthreads with static initialisers, thread-local variables, unfair locks. */
#include "check.h"
#include <errno.h>
#include <os/lock.h>
#include <pthread.h>
#include <string.h>
#include <time.h>
static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER, rec = PTHREAD_RECURSIVE_MUTEX_INITIALIZER;
static pthread_cond_t c = PTHREAD_COND_INITIALIZER;
static pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
static pthread_once_t once = PTHREAD_ONCE_INIT, inner = PTHREAD_ONCE_INIT;
static os_unfair_lock ul = OS_UNFAIR_LOCK_INIT;
static pthread_key_t key;
static int total, utotal, inits, ready, destroyed;
static _Thread_local int tl = 11;
static _Thread_local char zeros[100];
static _Thread_local double d __attribute__((aligned(32))) = 2.5;
static void in(void) { inits += 100; }
static void init(void) { inits++; pthread_once(&inner, in); }
static void dtor(void *p) { CHECK(p == &key); __atomic_add_fetch(&destroyed, 1, __ATOMIC_SEQ_CST); }
static void *work(void *arg)
{
	pthread_once(&once, init);
	CHECK(tl == 11 && zeros[99] == 0 && d == 2.5 && ((uintptr_t)&d & 31) == 0);
	tl = (int)(long)arg;
	pthread_mutex_lock(&m);
	while (!ready)
		pthread_cond_wait(&c, &m);
	pthread_mutex_unlock(&m);
	for (int i = 0; i < 20000; i++) {
		pthread_mutex_lock(&m);
		total++;
		pthread_mutex_unlock(&m);
		os_unfair_lock_lock(&ul);
		utotal++;
		os_unfair_lock_unlock(&ul);
	}
	CHECK(!pthread_getspecific(key) && !pthread_setspecific(key, &key));
	CHECK(tl == (int)(long)arg);
	return arg;
}
int main(void)
{
	pthread_t t[8];
	void *r;
	CHECK(!pthread_key_create(&key, dtor));
	for (long i = 0; i < 8; i++)
		CHECK(!pthread_create(&t[i], NULL, work, (void *)i));
	pthread_mutex_lock(&m);
	ready = 1;
	pthread_cond_broadcast(&c);
	pthread_mutex_unlock(&m);
	for (long i = 0; i < 8; i++)
		CHECK(!pthread_join(t[i], &r) && r == (void *)i);
	CHECK(total == 160000 && utotal == 160000 && inits == 101 && destroyed == 8 && tl == 11);
	CHECK(!pthread_mutex_lock(&rec) && !pthread_mutex_lock(&rec));
	CHECK(!pthread_mutex_unlock(&rec) && !pthread_mutex_unlock(&rec));
	CHECK(!pthread_mutex_lock(&m) && pthread_mutex_trylock(&m) == EBUSY);
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	CHECK(pthread_cond_timedwait(&c, &m, &ts) == ETIMEDOUT && ETIMEDOUT == 60);
	CHECK(!pthread_mutex_unlock(&m));
	pthread_mutexattr_t ma;
	pthread_mutex_t em;
	CHECK(!pthread_mutexattr_init(&ma) && !pthread_mutexattr_settype(&ma, PTHREAD_MUTEX_ERRORCHECK));
	CHECK(!pthread_mutex_init(&em, &ma) && !pthread_mutex_lock(&em));
	CHECK(pthread_mutex_lock(&em) == EDEADLK && !pthread_mutex_unlock(&em) && !pthread_mutex_destroy(&em));
	CHECK(!pthread_rwlock_rdlock(&rw) && pthread_rwlock_trywrlock(&rw) == EBUSY && !pthread_rwlock_unlock(&rw));
	pthread_attr_t at;
	int ds;
	CHECK(!pthread_attr_init(&at) && !pthread_attr_getdetachstate(&at, &ds) && ds == PTHREAD_CREATE_JOINABLE);
	CHECK(!pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED));
	CHECK(!pthread_attr_getdetachstate(&at, &ds) && ds == PTHREAD_CREATE_DETACHED && !pthread_attr_destroy(&at));
	CHECK(pthread_main_np() && (char *)pthread_get_stackaddr_np(pthread_self()) > (char *)&at);
	puts("ok");
	return 0;
}
