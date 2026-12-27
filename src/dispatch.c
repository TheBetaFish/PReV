/*
 * The parts of libdispatch and CoreFoundation's run loops that deliver events:
 * semaphores, queues, and a run loop whose only sources are FSEvents streams.
 * Programs can't put their own work on a queue yet: dispatch_async() is missing.
 */
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <pthread_np.h>
#else
#include <sys/syscall.h>
#endif
#include "darwin.h"
#include "prev.h"

enum { SEMAPHORE = 1, QUEUE };
struct object { int kind, refs; };		/* starts every dispatch object; refs < 0: static */

/* ---- semaphores ---- */

struct sem { struct object o; pthread_mutex_t m; pthread_cond_t c; long n; };

static struct sem *g_dispatch_semaphore_create(long n)
{
	struct sem *s;
	if (n < 0)
		return NULL;
	s = xcalloc(1, sizeof *s);
	s->o = (struct object){ SEMAPHORE, 1 };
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
		WARN_ONCE("dispatch_time: wall-clock times aren't supported; waiting forever instead");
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

/* ---- queues: things run on whichever thread has them, one at a time unless concurrent ---- */

struct queue { struct object o; pthread_mutex_t busy; char *label; bool concurrent; };
static struct queue everyones = { { QUEUE, -1 }, PTHREAD_MUTEX_INITIALIZER, (char *)"com.apple.root.default-qos", true };
static const char concurrent[64];		/* DISPATCH_QUEUE_CONCURRENT */

static struct queue *g_dispatch_queue_create(const char *label, const void *attr)
{
	struct queue *q = xcalloc(1, sizeof *q);
	q->o = (struct object){ QUEUE, 1 };
	q->concurrent = attr == concurrent;
	pthread_mutex_init(&q->busy, NULL);
	q->label = xstrdup(label ? label : "");
	return q;
}
static struct queue *g_dispatch_get_global_queue(long quality, unsigned long flags)
{
	(void)quality; (void)flags;
	return &everyones;
}
static const char *g_dispatch_queue_get_label(const struct queue *q) { return q ? q->label : ""; }
void queue_run(struct queue *q, void (*f)(void *), void *arg)
{
	if (!q->concurrent)
		pthread_mutex_lock(&q->busy);
	f(arg);
	if (!q->concurrent)
		pthread_mutex_unlock(&q->busy);
}

void g_dispatch_retain(void *p)
{
	struct object *o = p;
	if (o->refs > 0)
		__atomic_add_fetch(&o->refs, 1, __ATOMIC_RELAXED);
}
void g_dispatch_release(void *p)
{
	struct object *o = p;
	if (o->refs < 0 || __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL))
		return;
	if (o->kind == SEMAPHORE) {
		pthread_cond_destroy(&((struct sem *)p)->c);
		pthread_mutex_destroy(&((struct sem *)p)->m);
	} else {
		pthread_mutex_destroy(&((struct queue *)p)->busy);
		free(((struct queue *)p)->label);
	}
	free(p);
}

/* ---- run loops ---- */

struct job { void (*f)(void *); void *arg; struct job *next; };
struct loop {
	pthread_mutex_t m;
	pthread_cond_t c;
	int sources, depth;		/* depth: calls to run it that haven't returned */
	bool waiting, stop;
	struct job *head, **tail;
};
#define LOOP(cf) ((struct loop *)cf_unbox(cf))
static _Thread_local struct cf *my_loop;
static struct cf *main_loop;
static pthread_mutex_t main_lock = PTHREAD_MUTEX_INITIALIZER;

static struct cf *loop_new(void)
{
	/* Never freed: another thread may hold on to it, and few threads have one. */
	struct cf *c = cf_box(sizeof(struct loop));
	struct loop *l = LOOP(c);
	pthread_condattr_t a;
	pthread_condattr_init(&a);
	pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
	pthread_mutex_init(&l->m, NULL);
	pthread_cond_init(&l->c, &a);
	pthread_condattr_destroy(&a);
	l->tail = &l->head;
	return c;
}
static struct cf *g_CFRunLoopGetMain(void)
{
	pthread_mutex_lock(&main_lock);
	if (!main_loop)
		main_loop = loop_new();
	pthread_mutex_unlock(&main_lock);
	return main_loop;
}
static bool on_main_thread(void)
{
#ifdef __FreeBSD__
	return pthread_main_np() == 1;
#else
	return syscall(SYS_gettid) == getpid();
#endif
}
static struct cf *g_CFRunLoopGetCurrent(void)
{
	if (!my_loop)
		my_loop = on_main_thread() ? g_CFRunLoopGetMain() : loop_new();
	return my_loop;
}

void loop_sources(struct cf *loop, int more)
{
	struct loop *l = LOOP(loop);
	pthread_mutex_lock(&l->m);
	l->sources += more;
	pthread_cond_broadcast(&l->c);
	pthread_mutex_unlock(&l->m);
}
void loop_post(struct cf *loop, void (*f)(void *), void *arg)
{
	struct loop *l = LOOP(loop);
	struct job *j = xcalloc(1, sizeof *j);
	*j = (struct job){ f, arg, NULL };
	pthread_mutex_lock(&l->m);
	*l->tail = j;
	l->tail = &j->next;
	pthread_cond_broadcast(&l->c);
	pthread_mutex_unlock(&l->m);
}
bool loop_is_mine(struct cf *loop) { return loop == my_loop; }
/* Call with the lock held. It is let go while a job runs. */
static bool one_job(struct loop *l)
{
	struct job *j = l->head;
	if (!j)
		return false;
	if (!(l->head = j->next))
		l->tail = &l->head;
	pthread_mutex_unlock(&l->m);
	j->f(j->arg);
	free(j);
	pthread_mutex_lock(&l->m);
	return true;
}
void loop_catch_up(struct cf *loop)
{
	struct loop *l = LOOP(loop);
	pthread_mutex_lock(&l->m);
	while (one_job(l))
		;
	pthread_mutex_unlock(&l->m);
}

enum { FINISHED = 1, STOPPED, TIMED_OUT, HANDLED };	/* CFRunLoopRunResult */
static int32_t loop_run(double seconds, bool one)
{
	struct loop *l = LOOP(g_CFRunLoopGetCurrent());
	struct timespec end;
	int32_t r = 0;

	clock_gettime(CLOCK_MONOTONIC, &end);
	bool forever = seconds > 1e9;
	if (!forever && seconds > 0) {
		end.tv_sec += (time_t)seconds;
		end.tv_nsec += (long)((seconds - (double)(time_t)seconds) * 1e9);
		if (end.tv_nsec >= 1000000000) {
			end.tv_nsec -= 1000000000;
			end.tv_sec++;
		}
	}
	pthread_mutex_lock(&l->m);
	l->depth++;
	while (!r) {
		bool did = one_job(l);
		if (l->stop) {
			l->stop = false;
			r = STOPPED;
		} else if (did && one)
			r = HANDLED;
		else if (did)
			continue;
		else if (l->sources <= 0)
			r = FINISHED;
		else {
			l->waiting = true;
			if (forever)
				pthread_cond_wait(&l->c, &l->m);
			else if (pthread_cond_timedwait(&l->c, &l->m, &end) && !l->head && !l->stop)
				r = TIMED_OUT;
			l->waiting = false;
		}
	}
	l->depth--;
	pthread_mutex_unlock(&l->m);
	return r;
}
static void g_CFRunLoopRun(void) { loop_run(1e10, false); }
static int32_t g_CFRunLoopRunInMode(const void *mode, double seconds, uint8_t one)
{
	(void)mode;		/* every stream is taken to be in every mode */
	return loop_run(seconds, one);
}
static void g_CFRunLoopStop(struct cf *loop)
{
	struct loop *l = LOOP(loop);
	pthread_mutex_lock(&l->m);
	l->stop = l->depth > 0;
	pthread_cond_broadcast(&l->c);
	pthread_mutex_unlock(&l->m);
}
static void g_CFRunLoopWakeUp(struct cf *loop) { loop_sources(loop, 0); }
static uint8_t g_CFRunLoopIsWaiting(struct cf *loop)
{
	struct loop *l = LOOP(loop);
	pthread_mutex_lock(&l->m);
	bool w = l->waiting;
	pthread_mutex_unlock(&l->m);
	return w;
}

const struct builtin dispatch_builtins[] = {
	G(dispatch_semaphore_create) G(dispatch_semaphore_signal) G(dispatch_semaphore_wait)
	G(dispatch_time) G(dispatch_retain) G(dispatch_release)
	G(dispatch_queue_create) G(dispatch_get_global_queue) G(dispatch_queue_get_label)
	N("__dispatch_queue_attr_concurrent", concurrent)
	G(CFRunLoopGetMain) G(CFRunLoopGetCurrent) G(CFRunLoopRun) G(CFRunLoopRunInMode)
	G(CFRunLoopStop) G(CFRunLoopWakeUp) G(CFRunLoopIsWaiting)
	{ NULL, NULL }
};
