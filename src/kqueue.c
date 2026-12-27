/*
 * kqueue. FreeBSD has the real thing, so there it only needs renumbering.
 * On Linux a kqueue is an epoll descriptor plus a table of "notes", one per
 * (ident, filter) pair:
 *
 *   READ, WRITE   epoll interest in the descriptor
 *   TIMER         a timerfd in the epoll set
 *   PROC          a pidfd in the epoll set (NOTE_EXIT only)
 *   VNODE         a watch on the one inotify descriptor, which is in the epoll set
 *   USER          kept here; an eventfd wakes a sleeping waiter
 *
 * epoll marks notes pending, and events are handed out from the pending list,
 * so nothing is lost when the caller has room for fewer than are ready.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "darwin.h"
#include "prev.h"

struct d_kevent {
	uint64_t ident;
	int16_t filter;
	uint16_t flags;
	uint32_t fflags;
	int64_t data;
	uint64_t udata;
};
_Static_assert(sizeof(struct d_kevent) == 32, "d_kevent");
struct d_kevent64 { struct d_kevent k; uint64_t ext[2]; };

#define EV_ADD_		0x1
#define EV_DELETE_	0x2
#define EV_ENABLE_	0x4
#define EV_DISABLE_	0x8
#define EV_ONESHOT_	0x10
#define EV_CLEAR_	0x20
#define EV_RECEIPT_	0x40
#define EV_DISPATCH_	0x80
#define EV_ERROR_	0x4000
#define EV_EOF_		0x8000
#define F_READ		(-1)
#define F_WRITE		(-2)
#define F_VNODE		(-4)
#define F_PROC		(-5)
#define F_SIGNAL	(-6)
#define F_TIMER		(-7)
#define F_USER		(-10)

#ifdef __FreeBSD__
#include <sys/types.h>
#include <sys/event.h>

long g_kqueue(void) { return kqueue(); }
void kqueue_forget(int fd) { (void)fd; }
void kqueue_dup(int fd, int copy) { (void)fd; (void)copy; }

static int to_host(const struct d_kevent *d, struct kevent *h)
{
	unsigned ff = d->fflags;
	int filter = d->filter;

	if (filter == F_USER) {
		filter = EVFILT_USER;		/* the NOTE_ values agree */
	} else if (filter == F_TIMER) {
		filter = EVFILT_TIMER;
		ff = (ff & 1 ? NOTE_SECONDS : ff & 2 ? NOTE_USECONDS : ff & 4 ? NOTE_NSECONDS :
		    NOTE_MSECONDS) | (ff & 8 ? NOTE_ABSTIME : 0);
	} else if (filter == F_VNODE) {
		ff &= 0x7f;			/* DELETE to REVOKE agree */
	} else if (filter == F_PROC) {
		ff &= 0xe0000000;		/* EXIT, FORK, EXEC agree */
	} else if (filter < F_TIMER || filter > F_READ) {
		dbg("kevent: unsupported filter %d", filter);
		return ENOTSUP;
	}
	EV_SET(h, d->ident, filter, d->flags & 0xff, ff, d->data, (void *)(uintptr_t)d->udata);
	return 0;
}
static void from_host(const struct kevent *h, struct d_kevent *d)
{
	*d = (struct d_kevent){ h->ident, h->filter == EVFILT_USER ? F_USER : h->filter,
	    h->flags, h->fflags, h->data, (uint64_t)(uintptr_t)h->udata };
	if (h->flags & EV_ERROR)
		d->data = h->data ? errno_to_darwin((int)h->data) : 0;
	else if ((h->filter == EVFILT_READ || h->filter == EVFILT_WRITE) && (h->flags & EV_EOF))
		d->fflags = h->fflags ? (uint32_t)errno_to_darwin((int)h->fflags) : 0;
}

static int kq_run(int kq, const char *in, int nin, char *out, int nout, size_t size,
    const struct timespec *ts)
{
	struct kevent *hin = calloc((size_t)nin + 1, sizeof *hin);
	struct kevent *hout = calloc((size_t)nout + 1, sizeof *hout);
	int r = -1, e = ENOMEM;

	if (hin && hout) {
		e = 0;
		for (int i = 0; i < nin && !e; i++)
			e = to_host((const struct d_kevent *)(in + (size_t)i * size), &hin[i]);
		if (!e) {
			r = kevent(kq, hin, nin, hout, nout, ts);
			e = errno;
			for (int i = 0; i < r; i++) {
				memset(out + (size_t)i * size, 0, size);
				from_host(&hout[i], (struct d_kevent *)(out + (size_t)i * size));
			}
		}
	}
	free(hin);
	free(hout);
	if (r < 0)
		errno = e;
	return r;
}

#else	/* Linux */
#include <poll.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <linux/sockios.h>

static int fail(int e) { errno = e; return -1; }

/* A note's interest in an inotify watch. Several notes may share one. */
struct watch {
	struct watch *next;		/* same bucket */
	struct note *n;
	int wd;				/* inotify's number for the file, or -1 */
};

struct note {
	struct note *next;		/* hash chain */
	struct note *qnext;		/* pending list */
	struct d_kevent k;
	bool enabled, pending, triggered, always;
	int fd;				/* timerfd or pidfd, else -1 */
	/* VNODE only: */
	struct watch self, parent;
	uint32_t seen;			/* NOTE_ flags not handed out yet */
	struct stat st;			/* to notice what changed */
};
#define BUCKETS 1024
struct kq {
	pthread_mutex_t lock;
	int fd, wake;		/* fd is our own duplicate, the program can't close it */
	int users, names;	/* references in all, and program descriptors among them */
	bool closed;
	struct note *hash[BUCKETS];
	int inotify;		/* made when first needed, else -1 */
	struct watch *watches[BUCKETS];
	struct note *head, **tail;
};
static pthread_mutex_t all_lock = PTHREAD_MUTEX_INITIALIZER;
static struct name { struct name *next; int fd; struct kq *q; } *all;

/* epoll user data: what kind of descriptor, and which */
#define TAG_FD		0ull
#define TAG_OWN		(1ull << 32)
#define TAG_WAKE	(2ull << 32)
#define TAG_FILES	(3ull << 32)

static struct note **find(struct kq *q, uint64_t ident, int filter)
{
	struct note **p = &q->hash[(ident ^ (unsigned)-filter * 97u) % BUCKETS];
	while (*p && ((*p)->k.ident != ident || (*p)->k.filter != filter))
		p = &(*p)->next;
	return p;
}

static void enqueue(struct kq *q, struct note *n)
{
	if (n->pending)
		return;
	n->pending = true;
	n->qnext = NULL;
	*q->tail = n;
	q->tail = &n->qnext;
}
static void dequeue(struct kq *q, struct note *n)
{
	if (!n->pending)
		return;
	struct note **p = &q->head;
	while (*p != n)
		p = &(*p)->qnext;
	*p = n->qnext;
	if (q->tail == &n->qnext)
		q->tail = p;
	n->pending = false;
}
static void wake(struct kq *q)
{
	uint64_t one = 1;
	if (write(q->wake, &one, 8) < 0)
		return;			/* already signalled */
}

/* Bring epoll's view of a descriptor in line with its READ and WRITE notes. */
static int sync_fd(struct kq *q, int fd)
{
	struct note *r = *find(q, (uint64_t)fd, F_READ), *w = *find(q, (uint64_t)fd, F_WRITE);
	struct epoll_event ev = { .data.u64 = TAG_FD | (uint32_t)fd };
	bool edge = false;

	if (r && r->enabled && !r->always) {
		ev.events |= EPOLLIN | EPOLLRDHUP;
		edge |= !!(r->k.flags & EV_CLEAR_);
	}
	if (w && w->enabled && !w->always) {
		ev.events |= EPOLLOUT;
		edge |= !!(w->k.flags & EV_CLEAR_);
	}
	if (!ev.events) {
		epoll_ctl(q->fd, EPOLL_CTL_DEL, fd, &ev);
		return 0;
	}
	if (edge)
		ev.events |= EPOLLET;
	if (!epoll_ctl(q->fd, EPOLL_CTL_MOD, fd, &ev) ||
	    (errno == ENOENT && !epoll_ctl(q->fd, EPOLL_CTL_ADD, fd, &ev)))
		return 0;
	return errno;
}

/* A level-triggered note that shares an edge-triggered descriptor. */
static bool must_rearm(struct kq *q, struct note *n)
{
	if ((n->k.filter != F_READ && n->k.filter != F_WRITE) || (n->k.flags & EV_CLEAR_))
		return false;
	struct note *o = *find(q, n->k.ident, n->k.filter == F_READ ? F_WRITE : F_READ);
	return o && o->enabled && (o->k.flags & EV_CLEAR_);
}

static int add_watch(struct kq *q, struct watch *w, struct note *n, const char *path, uint32_t mask)
{
	w->n = n;
	if ((w->wd = inotify_add_watch(q->inotify, path, mask | IN_MASK_ADD)) < 0)
		return errno;
	struct watch **p = &q->watches[(unsigned)w->wd % BUCKETS];
	w->next = *p;
	*p = w;
	return 0;
}
static void unwatch(struct kq *q, struct watch *w)
{
	bool shared = false;
	if (w->wd < 0)
		return;
	for (struct watch **p = &q->watches[(unsigned)w->wd % BUCKETS]; *p; )
		if (*p == w)
			*p = w->next;
		else {
			shared |= (*p)->wd == w->wd;
			p = &(*p)->next;
		}
	if (!shared)
		inotify_rm_watch(q->inotify, w->wd);
	w->wd = -1;
}

static void drop(struct kq *q, struct note **p)
{
	struct note *n = *p;
	int filter = n->k.filter;
	*p = n->next;
	dequeue(q, n);
	if (n->fd >= 0)
		close(n->fd);		/* also leaves the epoll set */
	unwatch(q, &n->self);
	unwatch(q, &n->parent);
	if ((filter == F_READ || filter == F_WRITE) && !q->closed)
		sync_fd(q, (int)n->k.ident);
	free(n);
}

static int own_fd(struct kq *q, struct note *n)
{
	struct epoll_event ev = { .events = n->enabled ? EPOLLIN : 0,
	    .data.u64 = TAG_OWN | (uint32_t)n->fd };
	if (!epoll_ctl(q->fd, EPOLL_CTL_MOD, n->fd, &ev) ||
	    (errno == ENOENT && !epoll_ctl(q->fd, EPOLL_CTL_ADD, n->fd, &ev)))
		return 0;
	return errno;
}

static int arm_timer(struct kq *q, struct note *n)
{
	uint32_t f = n->k.fflags;
	int64_t unit = f & 1 ? 1000000000 : f & 2 ? 1000 : f & (4 | 0x100) ? 1 : 1000000;
	int64_t v = n->k.data < 0 ? 0 : n->k.data, ns;
	/* Absolute times are since the epoch, unless given in mach_absolute_time() units. */
	int clock = (f & 8) && !(f & 0x100) ? CLOCK_REALTIME : CLOCK_MONOTONIC;

	if (__builtin_mul_overflow(v, unit, &ns))
		ns = INT64_MAX;
	if (ns == 0)
		ns = 1;			/* zero would disarm it */
	struct itimerspec it = { .it_value = { ns / 1000000000, ns % 1000000000 } };
	if (!(n->k.flags & EV_ONESHOT_) && !(f & 8))
		it.it_interval = it.it_value;
	if (n->fd >= 0)
		close(n->fd);
	n->fd = timerfd_create(clock, TFD_NONBLOCK | TFD_CLOEXEC);
	if (n->fd < 0 || timerfd_settime(n->fd, f & 8 ? TFD_TIMER_ABSTIME : 0, &it, NULL) < 0)
		return errno;
	n->k.data = 0;
	return own_fd(q, n);
}

/*
 * inotify says nothing about a folder that is removed while it's open, as those
 * of a kqueue always are. The folder it is in does hear of it.
 */
static void watch_parent(struct kq *q, struct note *n)
{
	char fd[40], path[PATH_MAX];
	ssize_t len;

	unwatch(q, &n->parent);
	if (!S_ISDIR(n->st.st_mode) || !n->st.st_nlink)
		return;
	snprintf(fd, sizeof fd, "/proc/self/fd/%d", (int)n->k.ident);
	if ((len = readlink(fd, path, sizeof path - 1)) <= 1 || path[0] != '/')
		return;
	path[len] = 0;
	char *end = strrchr(path, '/');
	end[end == path] = 0;
	int e = add_watch(q, &n->parent, n, path, IN_DELETE | IN_MOVED_TO | IN_ONLYDIR);
	if (e)
		dbg("kevent: can't watch %s: %s", path, strerror(e));
}

static int watch_file(struct kq *q, struct note *n)
{
	struct epoll_event ev = { .events = EPOLLIN, .data.u64 = TAG_FILES };
	char path[40];
	int e;

	if (n->self.wd < 0) {
		if (q->inotify < 0) {
			if ((q->inotify = inotify_init1(IN_NONBLOCK | IN_CLOEXEC)) < 0)
				return errno;
			if (epoll_ctl(q->fd, EPOLL_CTL_ADD, q->inotify, &ev) < 0) {
				e = errno;
				close(q->inotify);
				q->inotify = -1;
				return e;
			}
		}
		snprintf(path, sizeof path, "/proc/self/fd/%d", (int)n->k.ident);
		if (fstat((int)n->k.ident, &n->st) < 0)
			return errno;
		if ((e = add_watch(q, &n->self, n, path, IN_MODIFY | IN_ATTRIB | IN_MOVE_SELF |
		    IN_DELETE_SELF | IN_CREATE | IN_DELETE | IN_MOVE))) {
			if (e == ENOSPC)
				WARN_ONCE("kevent: too many files to watch; raise the "
				    "fs.inotify.max_user_watches sysctl");
			return e;
		}
		watch_parent(q, n);
	}
	if (n->enabled && (n->seen & n->k.fflags)) {
		enqueue(q, n);
		wake(q);
	}
	return 0;
}

/* What an inotify event means for a file, as NOTE_ flags. */
static uint32_t file_change(struct kq *q, struct note *n, uint32_t mask, bool inside)
{
	uint32_t f = 0;
	struct stat st;

	f |= mask & IN_MOVE_SELF ? 0x20 : 0;
	f |= mask & IN_DELETE_SELF ? 0x1 : 0;
	if (inside && (mask & (IN_CREATE | IN_DELETE | IN_MOVE)))
		f |= 0x2;		/* in a folder, only names coming and going count */
	if (fstat((int)n->k.ident, &st) < 0)
		return f;
	if (!inside && (mask & IN_MODIFY)) {
		f |= st.st_size > n->st.st_size ? 0x2 | 0x4 : 0x2;
		if (st.st_size < n->st.st_size)	/* emptied: Darwin calls that an attribute */
			f = st.st_size ? f | 0x8 : (f & ~0x2u) | 0x8;
	}
	if (!st.st_nlink && n->st.st_nlink)
		f |= 0x1;		/* removing the last name is no mere attribute */
	else if (st.st_nlink != n->st.st_nlink)
		f |= 0x10;
	if (!inside && (mask & IN_ATTRIB) && st.st_nlink && (st.st_nlink == n->st.st_nlink ||
	    st.st_mode != n->st.st_mode || st.st_uid != n->st.st_uid || st.st_gid != n->st.st_gid))
		f |= 0x8;
	n->st = st;
	if (mask & IN_MOVE_SELF)
		watch_parent(q, n);
	return f;
}
static void changed(struct kq *q, struct note *n, uint32_t f)
{
	n->seen |= f;
	if (n->enabled && (n->seen & n->k.fflags))
		enqueue(q, n);
}
static void files_changed(struct kq *q)
{
	_Alignas(struct inotify_event) char b[16384];
	ssize_t got;

	while ((got = read(q->inotify, b, sizeof b)) > 0)
		for (char *p = b; p < b + got; ) {
			const struct inotify_event *e = (const void *)p;
			p += sizeof *e + e->len;
			if (e->mask & IN_Q_OVERFLOW)	/* anything may have changed */
				for (int i = 0; i < BUCKETS; i++)
					for (struct watch *w = q->watches[i]; w; w = w->next)
						if (w == &w->n->self)
							changed(q, w->n, 0x2 | file_change(q, w->n, 0, false));
			if (e->wd < 0)
				continue;
			for (struct watch **at = &q->watches[(unsigned)e->wd % BUCKETS], *w; (w = *at); ) {
				if (w->wd != e->wd) {
					at = &w->next;
					continue;
				}
				if (e->mask & IN_IGNORED) {
					w->wd = -1;	/* the file is no more */
					*at = w->next;
					continue;
				}
				at = &w->next;
				if (w == &w->n->self)
					changed(q, w->n, file_change(q, w->n, e->mask, e->len));
				else if (e->mask & IN_ISDIR)
					changed(q, w->n, file_change(q, w->n, 0, true));
			}
		}
}

/* Apply one change. Returns a host errno. */
static int change(struct kq *q, const struct d_kevent *c)
{
	int filter = c->filter, e = 0;
	bool io = filter == F_READ || filter == F_WRITE;

	if (!io && filter != F_USER && filter != F_TIMER && filter != F_PROC &&
	    filter != F_VNODE) {
		dbg("kevent: filter %d is not supported", filter);
		return ENOTSUP;
	}
	if ((io || filter == F_VNODE) && (c->ident > INT32_MAX || fcntl((int)c->ident, F_GETFD) < 0))
		return EBADF;
	struct note **p = find(q, c->ident, filter), *n = *p;
	if (c->flags & EV_DELETE_) {
		if (!n)
			return ENOENT;
		drop(q, p);
		return 0;
	}
	bool fresh = !n;
	if (!n) {
		if (!(c->flags & EV_ADD_))
			return ENOENT;
		n = xcalloc(1, sizeof *n);
		n->fd = n->self.wd = n->parent.wd = -1;
		n->enabled = true;
		n->k = *c;
		n->next = *p;
		*p = n;
	} else if (c->flags & EV_ADD_) {
		n->k.udata = c->udata;
		n->k.flags = c->flags;
		if (filter != F_USER) {
			n->k.fflags = c->fflags;
			n->k.data = c->data;
		}
		n->enabled = true;
	} else if (c->udata)
		n->k.udata = c->udata;
	n->k.flags &= EV_ONESHOT_ | EV_CLEAR_ | EV_DISPATCH_;
	if (c->flags & EV_DISABLE_)
		n->enabled = false;
	else if (c->flags & EV_ENABLE_)
		n->enabled = true;

	if (io) {
		dequeue(q, n);		/* epoll will report it again if it's still ready */
		e = sync_fd(q, (int)c->ident);
		if (e == EPERM) {	/* regular files: always ready */
			n->always = true;
			e = 0;
			sync_fd(q, (int)c->ident);
			if (n->enabled) {
				enqueue(q, n);
				wake(q);
			}
		}
	} else if (filter == F_USER) {
		uint32_t v = c->fflags & 0xffffff;
		if (fresh)
			n->k.fflags = 0;
		switch (c->fflags & 0xc0000000) {
		case 0x40000000: n->k.fflags &= v; break;
		case 0x80000000: n->k.fflags |= v; break;
		case 0xc0000000: n->k.fflags = v; break;
		}
		if (c->fflags & 0x01000000) {		/* NOTE_TRIGGER */
			n->triggered = true;
			n->k.data = c->data;
		}
		if (n->triggered && n->enabled) {
			enqueue(q, n);
			wake(q);
		}
	} else if (filter == F_TIMER) {
		e = (c->flags & EV_ADD_) ? arm_timer(q, n) : own_fd(q, n);
	} else if (filter == F_VNODE) {
		e = watch_file(q, n);
	} else {			/* F_PROC */
		if (!(n->k.fflags & 0x80000000)) {
			dbg("kevent: only NOTE_EXIT is supported for processes");
			e = ENOTSUP;
		} else if (n->fd < 0 && (n->fd = (int)syscall(SYS_pidfd_open, (pid_t)c->ident, 0)) < 0)
			e = errno;
		else
			e = own_fd(q, n);
	}
	if (e && fresh)
		drop(q, find(q, c->ident, filter));
	return e;
}

static bool is_listening(int fd)
{
	int v = 0;
	socklen_t l = sizeof v;
	return !getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &v, &l) && v;
}

/* Fill in one event. Returns false if there turned out to be nothing to say. */
static bool report(struct note *n, struct d_kevent *o)
{
	int v = 0, fd = (int)n->k.ident;
	struct pollfd p = { fd, n->k.filter == F_READ ? POLLIN | POLLRDHUP : POLLOUT, 0 };

	*o = n->k;
	/* Things may have changed since epoll said so; kqueue looks again, and so do we. */
	if ((n->k.filter == F_READ || n->k.filter == F_WRITE) && !n->always &&
	    (poll(&p, 1, 0) <= 0 || (p.revents & POLLNVAL)))
		return false;
	switch (n->k.filter) {
	case F_READ:
		if (ioctl(fd, FIONREAD, &v) < 0)
			v = is_listening(fd);
		if (n->always) {	/* distance to the end of the file, like Darwin */
			off_t at = lseek(fd, 0, SEEK_CUR);
			struct stat st;
			v = at >= 0 && !fstat(fd, &st) && st.st_size > at ? (int)(st.st_size - at) : 0;
		}
		o->data = v;
		o->fflags = 0;
		if (p.revents & (POLLRDHUP | POLLHUP | POLLERR))
			o->flags |= EV_EOF_;
		break;
	case F_WRITE: {
		int room = 0;
		socklen_t l = sizeof room;
		if (!getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &room, &l)) {
			if (!ioctl(fd, SIOCOUTQ, &v))
				room -= v;
		} else
			room = 4096;
		o->data = room > 0 ? room : 1;
		o->fflags = 0;
		if (p.revents & (POLLHUP | POLLERR))
			o->flags |= EV_EOF_;
		break;
	}
	case F_TIMER: {
		uint64_t count;
		if (read(n->fd, &count, 8) != 8)
			return false;	/* another thread took it */
		o->data = (int64_t)count;
		o->fflags = 0;
		o->flags |= EV_CLEAR_;
		break;
	}
	case F_VNODE:
		o->fflags = n->seen & n->k.fflags;
		n->seen = 0;
		o->data = 0;
		return o->fflags != 0;
	case F_PROC: {
		siginfo_t si;
		o->data = 0;
		o->flags |= EV_EOF_ | EV_ONESHOT_;
		o->fflags = 0x80000000;
		memset(&si, 0, sizeof si);
		/* Peek, so the program can still wait() for it. Works for children only. */
		if ((n->k.fflags & 0x04000000) &&
		    !waitid(P_PID, (id_t)n->k.ident, &si, WEXITED | WNOWAIT | WNOHANG) && si.si_pid) {
			o->fflags |= 0x04000000;
			o->data = si.si_code == CLD_EXITED ? si.si_status << 8 :
			    sig_to_darwin(si.si_status) | (si.si_code == CLD_DUMPED ? 0x80 : 0);
		}
		break;
	}
	}
	return true;
}

/* Hand out pending events. Level-triggered ones come back next time if still ready. */
static int harvest(struct kq *q, char *out, int max, size_t size)
{
	struct note *again = NULL, *n;
	int got = 0;

	while (got < max && (n = q->head)) {
		struct d_kevent o;
		dequeue(q, n);
		if (!n->enabled || !report(n, &o))
			continue;
		memset(out + (size_t)got * size, 0, size);
		memcpy(out + (size_t)got * size, &o, sizeof o);
		got++;
		if (o.flags & EV_ONESHOT_) {
			drop(q, find(q, n->k.ident, n->k.filter));
			continue;
		}
		if (n->k.filter == F_USER && (n->k.flags & (EV_CLEAR_ | EV_DISPATCH_)))
			n->triggered = false;
		if (n->k.flags & EV_DISPATCH_) {
			n->enabled = false;
			if (n->k.filter == F_READ || n->k.filter == F_WRITE)
				sync_fd(q, (int)n->k.ident);
			else if (n->fd >= 0)
				own_fd(q, n);
		} else if (must_rearm(q, n)) {
			sync_fd(q, (int)n->k.ident);
		} else if ((n->always && !(n->k.flags & EV_CLEAR_)) || n->triggered) {
			n->qnext = again;	/* stays ready: requeue after this round */
			again = n;
		}
	}
	while ((n = again)) {
		again = n->qnext;
		enqueue(q, n);
	}
	return got;
}

static void mark(struct kq *q, const struct epoll_event *ev)
{
	uint32_t id = (uint32_t)ev->data.u64;
	uint64_t tag = ev->data.u64 & ~0xffffffffull, count;

	if (tag == TAG_WAKE) {
		if (read(q->wake, &count, 8) < 0)
			return;
	} else if (tag == TAG_FILES) {
		files_changed(q);
	} else if (tag == TAG_OWN) {
		for (int b = 0; b < BUCKETS; b++)
			for (struct note *n = q->hash[b]; n; n = n->next)
				if (n->fd == (int)id)
					enqueue(q, n);
	} else {
		struct note *r = *find(q, id, F_READ), *w = *find(q, id, F_WRITE);
		if (r && r->enabled && (ev->events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR)))
			enqueue(q, r);
		if (w && w->enabled && (ev->events & (EPOLLOUT | EPOLLHUP | EPOLLERR)))
			enqueue(q, w);
	}
}

static struct kq *hold(int fd)
{
	pthread_mutex_lock(&all_lock);
	struct name *a = all;
	while (a && a->fd != fd)
		a = a->next;
	struct kq *q = a ? a->q : NULL;
	if (q)
		q->users++;
	pthread_mutex_unlock(&all_lock);
	return q;
}
static void release(struct kq *q)
{
	pthread_mutex_lock(&all_lock);
	bool last = --q->users == 0;
	pthread_mutex_unlock(&all_lock);
	if (!last)
		return;
	for (int b = 0; b < BUCKETS; b++)
		while (q->hash[b])
			drop(q, &q->hash[b]);
	if (q->inotify >= 0)
		close(q->inotify);
	close(q->wake);
	close(q->fd);
	pthread_mutex_destroy(&q->lock);
	free(q);
}

static void add_name(struct kq *q, int fd)
{
	struct name *a = xcalloc(1, sizeof *a);
	a->fd = fd;
	a->q = q;
	q->users++;
	q->names++;
	a->next = all;
	__atomic_store_n(&all, a, __ATOMIC_RELEASE);
}

/*
 * Forked children don't inherit kqueues. That matters here: the child shares
 * the epoll set, so if it tidied up its copy the parent would lose events.
 */
static void before_fork(void) { pthread_mutex_lock(&all_lock); }
static void after_fork(void) { pthread_mutex_unlock(&all_lock); }
static void in_child(void)
{
	for (struct name *a = all; a; a = a->next) {
		close(a->fd);
		close(a->q->fd);
		close(a->q->wake);
		if (a->q->inotify >= 0)
			close(a->q->inotify);
	}
	all = NULL;
	pthread_mutex_init(&all_lock, NULL);
}
static void once_init(void) { pthread_atfork(before_fork, after_fork, in_child); }

long g_kqueue(void)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;
	pthread_once(&once, once_init);
	int guest = -1;
	struct kq *q = calloc(1, sizeof *q);
	struct epoll_event ev = { .events = EPOLLIN, .data.u64 = TAG_WAKE };

	if (!q)
		return fail(ENOMEM);
	q->inotify = -1;
	q->fd = epoll_create1(EPOLL_CLOEXEC);
	q->wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (q->fd < 0 || q->wake < 0 || epoll_ctl(q->fd, EPOLL_CTL_ADD, q->wake, &ev) < 0 ||
	    (guest = fcntl(q->fd, F_DUPFD_CLOEXEC, 0)) < 0) {
		int e = errno;
		if (q->fd >= 0)
			close(q->fd);
		if (q->wake >= 0)
			close(q->wake);
		free(q);
		return fail(e);
	}
	pthread_mutex_init(&q->lock, NULL);
	q->tail = &q->head;
	pthread_mutex_lock(&all_lock);
	add_name(q, guest);
	pthread_mutex_unlock(&all_lock);
	return guest;
}

/* Called after a descriptor is duplicated. */
void kqueue_dup(int fd, int copy)
{
	if (!__atomic_load_n(&all, __ATOMIC_ACQUIRE))
		return;
	pthread_mutex_lock(&all_lock);
	for (struct name *a = all; a; a = a->next)
		if (a->fd == fd) {
			add_name(a->q, copy);
			break;
		}
	pthread_mutex_unlock(&all_lock);
}

/* Called before a descriptor is closed: closing removes its events. */
void kqueue_forget(int fd)
{
	struct kq *mine = NULL;

	if (!__atomic_load_n(&all, __ATOMIC_ACQUIRE))
		return;
	pthread_mutex_lock(&all_lock);
	for (struct name **p = &all; *p; ) {
		struct name *a = *p;
		struct kq *q = a->q;
		if (a->fd == fd) {
			*p = a->next;
			mine = q;
			q->names--;
			free(a);
			continue;
		}
		pthread_mutex_lock(&q->lock);
		struct note **n;
		for (int f = F_READ; f >= F_VNODE; f--)
			if (*(n = find(q, (uint64_t)fd, f)))
				drop(q, n);
		pthread_mutex_unlock(&q->lock);
		p = &a->next;
	}
	bool last = mine && !mine->names;
	pthread_mutex_unlock(&all_lock);
	if (last) {			/* anyone still waiting gets EBADF */
		pthread_mutex_lock(&mine->lock);
		mine->closed = true;
		pthread_mutex_unlock(&mine->lock);
		wake(mine);
	}
	if (mine)
		release(mine);
}

static int64_t now_ns(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static int kq_run(int kqfd, const char *in, int nin, char *out, int nout, size_t size,
    const struct timespec *ts)
{
	struct kq *q = hold(kqfd);
	struct epoll_event ev[64];
	int got = 0, e = 0;
	int64_t end = -1;

	if (!q)
		return fail(EBADF);
	if (ts) {
		if (ts->tv_sec < 0 || ts->tv_nsec < 0 || ts->tv_nsec >= 1000000000) {
			release(q);
			return fail(EINVAL);
		}
		end = ts->tv_sec > 1000000000 ? INT64_MAX :
		    now_ns() + (int64_t)ts->tv_sec * 1000000000 + ts->tv_nsec;
	}
	pthread_mutex_lock(&q->lock);
	for (int i = 0; i < nin && !e; i++) {
		struct d_kevent c;
		memcpy(&c, in + (size_t)i * size, sizeof c);
		int r = change(q, &c);
		if (!r && !(c.flags & EV_RECEIPT_))
			continue;
		if (got >= nout) {
			e = r;		/* no room to report it as an event */
			continue;
		}
		c.flags |= EV_ERROR_;
		c.data = r ? errno_to_darwin(r) : 0;
		memset(out + (size_t)got * size, 0, size);
		memcpy(out + (size_t)got * size, &c, sizeof c);
		got++;
	}
	/* Errors and receipts are returned at once, without waiting for events. */
	while (!e && !got && nout > 0) {
		int ms = -1;
		if (q->head) {
			ms = 0;
		} else if (end >= 0) {
			int64_t left = end - now_ns();
			ms = left <= 0 ? 0 : left > 86400000000000 ? 86400000 : (int)((left + 999999) / 1000000);
		}
		pthread_mutex_unlock(&q->lock);
		int n = epoll_wait(q->fd, ev, 64, ms);
		int we = errno;
		pthread_mutex_lock(&q->lock);
		if (n < 0 || q->closed) {
			e = q->closed ? EBADF : we;
			break;
		}
		for (int i = 0; i < n; i++)
			mark(q, &ev[i]);
		got = harvest(q, out, nout, size);
		if (!got && end >= 0 && now_ns() >= end)
			break;
	}
	pthread_mutex_unlock(&q->lock);
	release(q);
	return e ? fail(e) : got;
}
#endif

/* Long, like g_fcntl: Go compares all 64 bits with -1, and took failures for successes. */
long g_kevent(int kq, const void *in, int nin, void *out, int nout, const struct timespec *ts)
{
	return kq_run(kq, in, nin, out, nout, sizeof(struct d_kevent), ts);
}
static long g_kevent64(int kq, const void *in, int nin, void *out, int nout, unsigned flags,
    const struct timespec *ts)
{
	static const struct timespec zero;
	return kq_run(kq, in, nin, out, nout, sizeof(struct d_kevent64),
	    flags & 1 ? &zero : ts);	/* KEVENT_FLAG_IMMEDIATE */
}

const struct builtin kqueue_builtins[] = {
	G(kqueue) G(kevent) G(kevent64)
	{ NULL, NULL }
};
