/*
 * FSEvents, Apple's service for watching folder trees (CoreServices). A stream
 * that has been started has a thread, which reads changes from a back end (see
 * watch.h), gathers them for as long as the program asked, and hands them over on
 * the program's dispatch queue or run loop.
 *
 * On a Mac a daemon keeps a journal of changes, numbered by event IDs. There is
 * none here, so an ID is simply the time in microseconds. "Everything since this
 * ID" is then answered from the times on the files themselves.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/mount.h>
#else
#include <mntent.h>
#endif
#include "watch.h"
#include "darwin.h"
#include "prev.h"

/* FSEventStreamCreateFlags */
#define USE_CF_TYPES	0x1
#define NO_DEFER	0x2
#define WATCH_ROOT	0x4
#define IGNORE_SELF	0x8
#define FILE_EVENTS	0x10
#define MARK_SELF	0x20
#define EXTENDED_DATA	0x40
#define SINCE_NOW	UINT64_MAX

#define SPECIAL	(FSE_MUST_SCAN | FSE_USER_DROPPED | FSE_KERNEL_DROPPED | FSE_IDS_WRAPPED | \
	FSE_HISTORY_DONE | FSE_ROOT_CHANGED | FSE_MOUNT | FSE_UNMOUNT)
#define MAX_PENDING 100000		/* then the program is told to look for itself */

struct context {		/* FSEventStreamContext */
	long version;
	void *info;
	const void *(*retain)(const void *info);
	void (*release)(const void *info);
	struct cf *(*describe)(const void *info);
};
struct stream;
typedef void (*callback)(struct stream *s, void *info, size_t n, void *paths, const uint32_t *flags,
    const uint64_t *ids);

struct event { char *path; uint32_t flags; struct event *same; };
struct run;
struct stream {
	int refs;
	callback call;
	struct context ctx;
	uint32_t flags;
	double latency;
	int32_t dev;
	char *mount;			/* device-relative streams: paths are below this */
	char **given, **real;		/* paths as the program wrote them, and resolved */
	size_t npaths;
	struct list skip;
	struct queue *queue;
	struct cf *loop;
	pthread_mutex_t m;		/* for what follows */
	pthread_cond_t c;
	struct run *run;		/* while started */
	uint64_t latest, flush_want, flush_done;
	bool calling;			/* the callback is running, on this thread: */
	pthread_t caller;
};
/* One Start to Stop. Its thread owns it, and holds a reference to the stream. */
struct run {
	int refs;
	struct stream *s;
	const struct backend *b;
	struct tree *t;
	struct queue *queue;		/* the stream's when it was started: one of these */
	struct cf *loop;
	int wake[2];
	bool stop;
	struct event *ev;
	size_t nev, room;
	struct event **index;		/* by path, to merge changes to one file */
	double due, last;
};
#define INDEX 4096

/* ---- event IDs ---- */

static uint64_t last_id;
static uint64_t now_id(void)
{
	/* The same clock files are stamped with, so that the two can be compared. */
	struct timespec t;
#ifdef __FreeBSD__
	clock_gettime(CLOCK_REALTIME, &t);
#else
	clock_gettime(CLOCK_REALTIME_COARSE, &t);
#endif
	return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_nsec / 1000;
}
static uint64_t next_id(void)
{
	uint64_t was = __atomic_load_n(&last_id, __ATOMIC_RELAXED), now = now_id(), id;
	do
		id = now > was ? now : was + 1;
	while (!__atomic_compare_exchange_n(&last_id, &was, id, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
	return id;
}
static uint64_t g_FSEventsGetCurrentEventId(void)
{
	uint64_t was = __atomic_load_n(&last_id, __ATOMIC_RELAXED), now = now_id();
	return now > was ? now : was;
}
static double seconds(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

/* ---- streams ---- */

static void stream_retain(struct stream *s) { __atomic_add_fetch(&s->refs, 1, __ATOMIC_RELAXED); }
static void stream_release(struct stream *s)
{
	if (__atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL))
		return;
	if (s->ctx.release)
		s->ctx.release(s->ctx.info);
	for (size_t i = 0; i < s->npaths; i++) {
		free(s->given[i]);
		free(s->real[i]);
	}
	for (size_t i = 0; i < s->skip.n; i++)
		free(s->skip.v[i]);
	free(s->skip.v);
	free(s->given);
	free(s->real);
	free(s->mount);
	if (s->queue)
		g_dispatch_release(s->queue);
	pthread_mutex_destroy(&s->m);
	pthread_cond_destroy(&s->c);
	free(s);
}

/* Without symbolic links, as FSEvents reports paths. The end of it may not exist yet. */
static char *resolve(const char *path)
{
	char *p = path[0] == '/' ? xstrdup(path) : NULL, *r;
	if (!p) {
		char *cwd = getcwd(NULL, 0);
		p = path_join(cwd ? cwd : "/", path);
		free(cwd);
	}
	size_t n = strlen(p);
	while (n > 1 && p[n - 1] == '/')
		p[--n] = 0;
	if ((r = realpath(p, NULL))) {
		free(p);
		return r;
	}
	char *end = strrchr(p, '/');
	if (end == p)
		return p;
	*end = 0;
	char *up = resolve(p);
	r = path_join(up, end + 1);
	free(up);
	free(p);
	return r;
}

/* Where the filesystem with this device number is mounted, or NULL. */
static char *mount_of(int32_t dev)
{
	char *best = NULL;
	struct stat st;
#ifdef __FreeBSD__
	struct statfs *m;
	int n = getmntinfo(&m, MNT_NOWAIT);
	for (int i = 0; i < n; i++) {
		const char *at = m[i].f_mntonname;
#else
	struct mntent e;
	char b[4096];
	FILE *f = setmntent("/proc/self/mounts", "re");
	while (f && getmntent_r(f, &e, b, sizeof b)) {
		const char *at = e.mnt_dir;
#endif
		if (!stat(at, &st) && (int32_t)st.st_dev == dev && (!best || strlen(at) < strlen(best))) {
			free(best);
			best = xstrdup(at);
		}
	}
#ifndef __FreeBSD__
	if (f)
		endmntent(f);
#endif
	return best;
}

static struct stream *create(callback call, const struct context *ctx, int32_t dev, const struct cf *paths,
    uint64_t since, double latency, uint32_t flags)
{
	long n = cf_count(paths);
	if (!call || n < 1)
		return NULL;
	for (long i = 0; i < n; i++)
		if (!cf_text(cf_at(paths, i)))
			return NULL;
	if (flags & EXTENDED_DATA) {
		warn("FSEventStreamCreate: extended data (file numbers) isn't supported; refused");
		return NULL;
	}
	if (flags & (IGNORE_SELF | MARK_SELF))
		WARN_ONCE("FSEvents: can't tell the program's own file changes apart, so reporting them too");
	char *mount = NULL;
	if (dev && !(mount = mount_of(dev))) {
		warn("FSEventStreamCreateRelativeToDevice: no mounted filesystem is device %d", dev);
		return NULL;
	}
	struct stream *s = xcalloc(1, sizeof *s);
	s->refs = 1;
	s->call = call;
	if (ctx) {
		s->ctx = *ctx;
		if (ctx->retain)
			s->ctx.info = (void *)ctx->retain(ctx->info);
	}
	s->flags = flags;
	s->latency = latency > 0 ? latency : 0;
	s->dev = dev;
	s->mount = mount;
	s->latest = since;
	s->npaths = (size_t)n;
	s->given = xcalloc((size_t)n, sizeof *s->given);
	s->real = xcalloc((size_t)n, sizeof *s->real);
	for (long i = 0; i < n; i++) {
		const char *p = cf_text(cf_at(paths, i));
		s->given[i] = xstrdup(p);
		if (mount) {
			char *full = path_join(mount, p + strspn(p, "/"));
			s->real[i] = resolve(full);
			free(full);
		} else
			s->real[i] = resolve(p);
	}
	pthread_mutex_init(&s->m, NULL);
	pthread_cond_init(&s->c, NULL);
	return s;
}
static struct stream *g_FSEventStreamCreate(void *alloc, callback call, const struct context *ctx,
    const struct cf *paths, uint64_t since, double latency, uint32_t flags)
{
	(void)alloc;
	return create(call, ctx, 0, paths, since, latency, flags);
}
static struct stream *g_FSEventStreamCreateRelativeToDevice(void *alloc, callback call,
    const struct context *ctx, int32_t dev, const struct cf *paths, uint64_t since, double latency,
    uint32_t flags)
{
	(void)alloc;
	return create(call, ctx, dev, paths, since, latency, flags);
}

/* ---- gathering events, on the stream's thread ---- */

static void run_release(struct run *r)
{
	if (__atomic_sub_fetch(&r->refs, 1, __ATOMIC_ACQ_REL))
		return;
	for (size_t i = 0; i < r->nev; i++)
		free(r->ev[i].path);
	free(r->ev);
	free(r->index);
	if (r->queue)
		g_dispatch_release(r->queue);
	close(r->wake[0]);
	close(r->wake[1]);
	stream_release(r->s);
	free(r);
}

static struct event **find(struct run *r, const char *path)
{
	size_t h = 5381;
	for (const char *p = path; *p; p++)
		h = h * 33 + (unsigned char)*p;
	return &r->index[h % INDEX];
}
static void drop_events(struct run *r)
{
	for (size_t i = 0; i < r->nev; i++)
		free(r->ev[i].path);
	r->nev = 0;
	memset(r->index, 0, INDEX * sizeof *r->index);
}
/* Takes over path. */
static void add_event(struct run *r, char *path, uint32_t flags)
{
	struct event **at = find(r, path);
	for (struct event *e = *at; e; e = e->same)
		if (!strcmp(e->path, path) && !((e->flags ^ flags) & (FSE_ROOT_CHANGED | FSE_HISTORY_DONE))) {
			e->flags |= flags;
			free(path);
			return;
		}
	if (r->nev == r->room) {
		size_t room = r->room ? r->room * 2 : 64;
		struct event *ev = xcalloc(room, sizeof *ev);
		if (r->nev)
			memcpy(ev, r->ev, r->nev * sizeof *ev);
		free(r->ev);
		r->ev = ev;
		r->room = room;
		memset(r->index, 0, INDEX * sizeof *r->index);
		for (size_t i = 0; i < r->nev; i++) {
			struct event **p = find(r, ev[i].path);
			ev[i].same = *p;
			*p = &ev[i];
		}
	}
	r->ev[r->nev] = (struct event){ path, flags, *at };
	*at = &r->ev[r->nev++];
}
/* Without FileEvents, only the folder something happened in is named, with a slash. */
static char *folder(const char *path, bool itself)
{
	size_t n = strlen(path);
	if (!itself)
		while (n > 1 && path[n - 1] != '/')
			n--;
	char *r = xcalloc(1, n + 2);
	memcpy(r, path, n);
	if (r[n - 1] != '/')
		r[n] = '/';
	return r;
}
static void on_change(void *arg, const char *path, uint32_t flags)
{
	struct run *r = arg;
	struct stream *s = r->s;

	if (flags & FSE_ROOT_CHANGED) {
		for (size_t i = 0; (s->flags & WATCH_ROOT) && i < s->npaths; i++)
			if (!strcmp(s->real[i], path))
				add_event(r, xstrdup(s->given[i]), flags);
		return;
	}
	if (r->nev >= MAX_PENDING) {
		warn("FSEvents: too many changes at once; telling the program to scan instead");
		drop_events(r);
		for (size_t i = 0; i < s->npaths; i++)
			on_change(r, s->real[i], FSE_MUST_SCAN | FSE_USER_DROPPED | FSE_IS_DIR);
		return;
	}
	if (s->flags & FILE_EVENTS)
		add_event(r, xstrdup(path), flags);
	else {
		bool itself = flags & SPECIAL;
		for (size_t i = 0; !itself && i < s->npaths; i++)
			itself = !strcmp(s->real[i], path);
		add_event(r, folder(path, itself), flags & SPECIAL);
	}
}
static bool on_skip(void *arg, const char *path)
{
	const struct stream *s = ((struct run *)arg)->s;
	for (size_t i = 0; i < s->skip.n; i++)
		if (path_within(path, s->skip.v[i]))
			return true;
	return false;
}

/* What kind of file it is. One that's gone can't be asked. */
static uint32_t kind(const char *path, uint32_t flags)
{
	struct stat st;
	if (lstat(path, &st) < 0)
		return flags & FSE_IS_DIR ? 0 : FSE_IS_FILE;
	flags = S_ISDIR(st.st_mode) ? FSE_IS_DIR : S_ISLNK(st.st_mode) ? FSE_IS_SYMLINK : FSE_IS_FILE;
	return flags | (S_ISREG(st.st_mode) && st.st_nlink > 1 ? FSE_IS_HARDLINK : 0);
}

/* ---- handing them over ---- */

struct batch { struct run *r; size_t n; char **paths; uint32_t *flags; uint64_t *ids; };
static void call_back(void *arg)
{
	struct batch *b = arg;
	struct run *r = b->r;
	struct stream *s = r->s;
	struct cf *list = NULL;

	pthread_mutex_lock(&s->m);
	bool go = !r->stop;
	if (go) {
		s->calling = true;
		s->caller = pthread_self();
		for (size_t i = 0; i < b->n; i++)
			if (b->ids[i])
				s->latest = b->ids[i];
	}
	pthread_mutex_unlock(&s->m);
	if (go) {
		if (s->flags & USE_CF_TYPES) {
			list = cf_list();
			for (size_t i = 0; i < b->n; i++)
				cf_add(list, cf_string(b->paths[i]));
		}
		s->call(s, s->ctx.info, b->n, list ? (void *)list : (void *)b->paths, b->flags, b->ids);
		if (list)
			cf_release(list);
		pthread_mutex_lock(&s->m);
		s->calling = false;
		pthread_mutex_unlock(&s->m);
	}
	for (size_t i = 0; i < b->n; i++)
		free(b->paths[i]);
	free(b->paths);
	free(b->flags);
	free(b->ids);
	free(b);
	run_release(r);
}
static void deliver(struct run *r)
{
	struct stream *s = r->s;
	struct batch *b = xcalloc(1, sizeof *b);
	b->n = r->nev;
	b->paths = xcalloc(b->n + 1, sizeof *b->paths);
	b->flags = xcalloc(b->n + 1, sizeof *b->flags);
	b->ids = xcalloc(b->n + 1, sizeof *b->ids);
	for (size_t i = 0; i < b->n; i++) {
		struct event *e = &r->ev[i];
		uint32_t f = e->flags;
		if (!(s->flags & FILE_EVENTS) || (f & (FSE_ROOT_CHANGED | FSE_HISTORY_DONE)))
			f &= SPECIAL;
		else
			f |= kind(e->path, f);
		b->flags[i] = f;
		b->ids[i] = f & FSE_ROOT_CHANGED ? 0 : next_id();
		b->paths[i] = e->path;
		if (s->mount && !(f & FSE_ROOT_CHANGED)) {	/* from the device's top, no slash */
			const char *p = e->path + (strcmp(s->mount, "/") ? strlen(s->mount) : 0);
			b->paths[i] = xstrdup(p + strspn(p, "/"));
			free(e->path);
		}
	}
	r->nev = 0;
	memset(r->index, 0, INDEX * sizeof *r->index);
	r->last = seconds();
	r->due = 0;
	b->r = r;
	__atomic_add_fetch(&r->refs, 1, __ATOMIC_RELAXED);
	if (r->queue)
		queue_run(r->queue, call_back, b);
	else
		loop_post(r->loop, call_back, b);
}

static void *stream_thread(void *arg)
{
	struct run *r = arg;
	struct stream *s = r->s;
	thread_setup();
	for (;;) {
		struct pollfd p[2] = { { r->b->fd(r->t), POLLIN, 0 }, { r->wake[0], POLLIN, 0 } };
		int ms = r->b->timeout(r->t);
		if (r->nev) {
			double left = (r->due - seconds()) * 1000;
			int due = left <= 0 ? 0 : left > 1e6 ? 1000000 : (int)left + 1;
			ms = ms < 0 || due < ms ? due : ms;
		}
		poll(p, 2, ms);
		pthread_mutex_lock(&s->m);
		bool stop = r->stop;
		uint64_t flush = s->flush_want, done = s->flush_done;
		pthread_mutex_unlock(&s->m);
		if (stop)
			break;
		if (p[1].revents) {
			char b[64];
			while (read(r->wake[0], b, sizeof b) == sizeof b)
				;
		}
		bool had = r->nev;
		r->b->read(r->t);
		if (r->nev && !had) {
			/* Wait for more; or with NoDefer, only if the last ones were just now. */
			double now = seconds();
			r->due = s->flags & NO_DEFER ? r->last + s->latency : now + s->latency;
		}
		if (r->nev && (flush != done || seconds() >= r->due))
			deliver(r);
		if (flush != done) {
			pthread_mutex_lock(&s->m);
			s->flush_done = flush;
			pthread_cond_broadcast(&s->c);
			pthread_mutex_unlock(&s->m);
		}
	}
	r->b->close(r->t);
	run_release(r);
	return NULL;
}

/* ---- the rest of the API ---- */

static void poke(struct run *r)
{
	if (write(r->wake[1], "", 1) < 0)
		dbg("FSEvents: %s", strerror(errno));	/* full: it's waking up already */
}

static uint8_t g_FSEventStreamStart(struct stream *s)
{
	const struct backend *b = &watch_kqueue;
	struct run *r;
	pthread_t t;
	pthread_attr_t a;
	sigset_t all, old;
#ifdef __linux__
	const char *pick = getenv("PREV_WATCH");
	if (!pick || strcmp(pick, "kqueue"))
		b = &watch_inotify;
#endif
	if (!s->queue && !s->loop) {
		warn("FSEventStreamStart: the stream has no queue or run loop yet");
		return 0;
	}
	if (s->run)
		return 1;
	r = xcalloc(1, sizeof *r);
	if (pipe(r->wake) < 0) {
		warn("FSEventStreamStart: %s", strerror(errno));
		free(r);
		return 0;
	}
	for (int i = 0; i < 2; i++) {
		fcntl(r->wake[i], F_SETFD, FD_CLOEXEC);
		fcntl(r->wake[i], F_SETFL, O_NONBLOCK);
	}
	r->refs = 1;
	r->s = s;
	stream_retain(s);
	r->b = b;
	r->loop = s->loop;
	if ((r->queue = s->queue))
		g_dispatch_retain(r->queue);
	r->index = xcalloc(INDEX, sizeof *r->index);

	/*
	 * An ID that isn't a time of ours came from a real Mac, or means "from the
	 * beginning". What changed since then is anyone's guess.
	 */
	uint64_t since = s->latest, start = g_FSEventsGetCurrentEventId();
	bool history = since != SINCE_NOW, unknown = history && (since < 1577836800000000 || since > start);
	struct watcher w = { on_change, on_skip, r };
	r->t = b->open(&w, (const char *const *)s->real, s->npaths, history && !unknown ? since : NO_HISTORY);
	if (!r->t) {
		warn("FSEventStreamStart: can't watch %s: %s", s->given[0], errno == ENOSPC ?
		    "too many folders; raise the fs.inotify.max_user_watches sysctl" : strerror(errno));
		run_release(r);
		return 0;
	}
	for (size_t i = 0; unknown && i < s->npaths; i++)
		on_change(r, s->real[i], FSE_MUST_SCAN | FSE_USER_DROPPED | FSE_IS_DIR);
	if (history)
		add_event(r, xstrdup(s->real[0]), FSE_HISTORY_DONE);

	/* Signals are for the program's own threads. */
	sigfillset(&all);
	pthread_sigmask(SIG_BLOCK, &all, &old);
	pthread_attr_init(&a);
	pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
	s->run = r;
	int e = pthread_create(&t, &a, stream_thread, r);
	pthread_attr_destroy(&a);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	if (e) {
		warn("FSEventStreamStart: %s", strerror(e));
		s->run = NULL;
		b->close(r->t);
		run_release(r);
		return 0;
	}
	return 1;
}
/* A callback that is already running may still finish after this. */
static void g_FSEventStreamStop(struct stream *s)
{
	struct run *r;
	pthread_mutex_lock(&s->m);
	if ((r = s->run)) {
		s->run = NULL;
		r->stop = true;
		if (s->latest == SINCE_NOW)	/* starting again picks up from here */
			s->latest = g_FSEventsGetCurrentEventId();
		poke(r);
		pthread_cond_broadcast(&s->c);
	}
	pthread_mutex_unlock(&s->m);
}

static uint64_t g_FSEventStreamFlushAsync(struct stream *s)
{
	pthread_mutex_lock(&s->m);
	uint64_t id = s->latest;
	if (s->run) {
		s->flush_want++;
		poke(s->run);
	}
	pthread_mutex_unlock(&s->m);
	return id;
}
static void g_FSEventStreamFlushSync(struct stream *s)
{
	pthread_mutex_lock(&s->m);
	struct run *r = s->run;
	if (r && !(s->calling && pthread_equal(s->caller, pthread_self()))) {
		uint64_t want = ++s->flush_want;
		poke(r);
		while (s->flush_done < want && s->run == r)
			pthread_cond_wait(&s->c, &s->m);
	}
	struct cf *loop = s->loop;
	pthread_mutex_unlock(&s->m);
	if (loop && loop_is_mine(loop))
		loop_catch_up(loop);
}

static void unschedule(struct stream *s)
{
	if (s->loop)
		loop_sources(s->loop, -1);
	if (s->queue)
		g_dispatch_release(s->queue);
	s->loop = NULL;
	s->queue = NULL;
}
static void g_FSEventStreamSetDispatchQueue(struct stream *s, struct queue *q)
{
	if (s->run) {
		warn("FSEventStreamSetDispatchQueue: ignored, as the stream has started");
		return;
	}
	unschedule(s);
	if (q)
		g_dispatch_retain(q);
	s->queue = q;
}
static void g_FSEventStreamScheduleWithRunLoop(struct stream *s, struct cf *loop, const void *mode)
{
	(void)mode;
	if (s->loop == loop)
		return;			/* the same loop again, for another mode */
	if (s->run) {
		warn("FSEventStreamScheduleWithRunLoop: ignored, as the stream has started");
		return;
	}
	unschedule(s);
	s->loop = loop;
	loop_sources(loop, 1);
}
static void g_FSEventStreamInvalidate(struct stream *s)
{
	g_FSEventStreamStop(s);
	if (s->loop)
		loop_sources(s->loop, -1);
	s->loop = NULL;
}
static void g_FSEventStreamUnscheduleFromRunLoop(struct stream *s, struct cf *loop, const void *mode)
{
	(void)mode;
	if (s->loop == loop)
		g_FSEventStreamInvalidate(s);
}
static void g_FSEventStreamRetain(struct stream *s) { stream_retain(s); }
static void g_FSEventStreamRelease(struct stream *s) { stream_release(s); }

static uint64_t g_FSEventStreamGetLatestEventId(struct stream *s)
{
	pthread_mutex_lock(&s->m);
	uint64_t id = s->latest;
	pthread_mutex_unlock(&s->m);
	return id;
}
static int32_t g_FSEventStreamGetDeviceBeingWatched(const struct stream *s) { return s->dev; }
static struct cf *g_FSEventStreamCopyPathsBeingWatched(const struct stream *s)
{
	struct cf *l = cf_list();
	for (size_t i = 0; i < s->npaths; i++)
		cf_add(l, cf_string(s->given[i]));
	return l;
}
static uint8_t g_FSEventStreamSetExclusionPaths(struct stream *s, const struct cf *paths)
{
	long n = cf_count(paths);
	if (s->run || n < 0 || n > 8)
		return 0;
	for (long i = 0; i < n; i++)
		if (!cf_text(cf_at(paths, i)))
			return 0;
	while (s->skip.n)
		free(s->skip.v[--s->skip.n]);
	for (long i = 0; i < n; i++)
		list_push(&s->skip, resolve(cf_text(cf_at(paths, i))));
	return 1;
}
static void describe(const struct stream *s, char *b, size_t n)
{
	size_t at = (size_t)snprintf(b, n, "FSEventStream %p: latency %g s, flags 0x%x, latest event %llu, watching",
	    (const void *)s, s->latency, s->flags, (unsigned long long)s->latest);
	for (size_t i = 0; i < s->npaths && at < n; i++)
		at += (size_t)snprintf(b + at, n - at, " %s", s->given[i]);
}
static struct cf *g_FSEventStreamCopyDescription(const struct stream *s)
{
	char b[4096];
	describe(s, b, sizeof b);
	return cf_string(b);
}
static void g_FSEventStreamShow(const struct stream *s)
{
	char b[4096];
	describe(s, b, sizeof b);
	fprintf(stderr, "%s\n", b);
}

static uint64_t g_FSEventsGetLastEventIdForDeviceBeforeTime(int32_t dev, double time)
{
	(void)dev;
	double us = (time + 978307200) * 1e6;	/* CFAbsoluteTime counts from 2001 */
	uint64_t now = g_FSEventsGetCurrentEventId();
	return us <= 0 ? 0 : us >= (double)now ? now : (uint64_t)us;
}
/* Names a filesystem's journal. IDs are times, so it only has to stay the same. */
static struct cf *g_FSEventsCopyUUIDForDevice(int32_t dev)
{
	uint8_t id[16];
	char *at = dev ? mount_of(dev) : NULL;
	if (!at)
		return NULL;
	free(at);
	if (g_gethostuuid(id, NULL) < 0)
		return NULL;
	for (int i = 0; i < 4; i++)
		id[i] ^= (uint8_t)((uint32_t)dev >> i * 8);
	id[6] = (id[6] & 0xf) | 0x40;
	id[8] = (id[8] & 0x3f) | 0x80;
	return cf_uuid(id);
}
static uint8_t g_FSEventsPurgeEventsForDeviceUpToEventId(int32_t dev, uint64_t id)
{
	(void)dev; (void)id;
	STUB("refused: there is no journal of changes to delete from");
	return 0;
}

const struct builtin fsevents_builtins[] = {
	G(FSEventStreamCreate) G(FSEventStreamCreateRelativeToDevice) G(FSEventStreamStart)
	G(FSEventStreamStop) G(FSEventStreamInvalidate) G(FSEventStreamRetain) G(FSEventStreamRelease)
	G(FSEventStreamFlushAsync) G(FSEventStreamFlushSync) G(FSEventStreamSetDispatchQueue)
	G(FSEventStreamScheduleWithRunLoop) G(FSEventStreamUnscheduleFromRunLoop)
	G(FSEventStreamGetLatestEventId) G(FSEventStreamGetDeviceBeingWatched)
	G(FSEventStreamCopyPathsBeingWatched) G(FSEventStreamSetExclusionPaths)
	G(FSEventStreamCopyDescription) G(FSEventStreamShow) G(FSEventsGetCurrentEventId)
	G(FSEventsGetLastEventIdForDeviceBeforeTime) G(FSEventsCopyUUIDForDevice)
	G(FSEventsPurgeEventsForDeviceUpToEventId)
	{ NULL, NULL }
};
