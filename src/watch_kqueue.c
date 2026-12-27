/*
 * Watching folders with kqueue's EVFILT_VNODE, for FreeBSD. It takes a
 * descriptor for every file as well as every folder, and says only that a folder
 * changed, not how. So the tree is kept here, and a folder that changed is read
 * again and compared.
 *
 * This goes through g_kevent(), so it also works on Linux, on top of PReV's own
 * kqueue. That is slow and only for testing: PREV_WATCH=kqueue.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#include "watch.h"
#include "darwin.h"
#include "prev.h"

struct d_kevent { uint64_t ident; int16_t filter; uint16_t flags; uint32_t fflags; int64_t data; uint64_t udata; };
_Static_assert(sizeof(struct d_kevent) == 32, "d_kevent");
#define VNODE	(-4)
#define ADD_CLEAR 0x21
#define N_DELETE 0x1
#define N_WRITE	0x2
#define N_EXTEND 0x4
#define N_ATTRIB 0x8
#define N_RENAME 0x20
#define N_REVOKE 0x40
#define N_ALL	(N_DELETE | N_WRITE | N_EXTEND | N_ATTRIB | N_RENAME | N_REVOKE)
#define SLOTS	16384
#define MOVE_MS	10		/* a rename shows up in two folders; wait for both */

struct node {
	struct node *up, *kids, *next, **prev;	/* the tree; prev points at what points here */
	struct node *by_name, *by_ino;		/* hash chains */
	char *name;			/* for a root, its path */
	char *was;			/* its last path, once it's gone from its folder */
	int fd;
	dev_t dev;
	ino_t ino;
	off_t size;
	bool dir, seen;
	bool replaced;			/* another file took its name */
	uint32_t what;			/* N_ flags not dealt with yet */
};
struct above { char *path; int fd; };
struct tree {
	struct watcher w;
	int kq;
	struct root *roots;
	struct node **tops;		/* one per root, or NULL */
	size_t nroots;
	struct above *above;		/* folders leading to the roots */
	size_t nabove;
	struct node *names[SLOTS], *inos[SLOTS];
	struct node **changed;		/* nodes with .what set */
	size_t nchanged, room;
	struct node *gone;		/* taken out of their folders, linked by .next */
	bool roots_dirty;
	bool full;			/* out of descriptors, and said so */
};

static size_t h_name(const struct node *up, const char *s)
{
	size_t h = (uintptr_t)up >> 4;
	while (*s)
		h = h * 33 + (unsigned char)*s++;
	return h % SLOTS;
}
static size_t h_ino(dev_t d, ino_t i) { return ((size_t)i * 31 + (size_t)d) % SLOTS; }

static char *path_of(const struct node *n)
{
	if (!n->up)
		return xstrdup(n->was ? n->was : n->name);
	char *up = path_of(n->up), *r = path_join(up, n->name);
	free(up);
	return r;
}
/* Is it, or a folder it's in, no longer in the tree? */
static bool detached(const struct node *n)
{
	while (n->up)
		n = n->up;
	return n->was;
}

static int watch_fd(struct tree *t, const char *path, void *tag)
{
	int fd = open(path, O_PATH | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -1;
	/* The program needs some too, and would fail in stranger ways than we do. */
	long limit = sysconf(_SC_OPEN_MAX);
	if (limit > 0 && fd >= limit - limit / 8) {
		close(fd);
		errno = EMFILE;
		return -1;
	}
	struct d_kevent k = { (uint64_t)fd, VNODE, ADD_CLEAR, N_ALL, 0, (uintptr_t)tag };
	if (g_kevent(t->kq, &k, 1, NULL, 0, NULL) < 0) {
		int e = errno;
		g_close(fd);
		errno = e;
		return -1;
	}
	return fd;
}

static void link_node(struct tree *t, struct node *n, struct node *up)
{
	n->up = up;
	if (up) {
		n->next = up->kids;
		n->prev = &up->kids;
		if (n->next)
			n->next->prev = &n->next;
		up->kids = n;
		size_t h = h_name(up, n->name);
		n->by_name = t->names[h];
		t->names[h] = n;
	}
}
static void unlink_node(struct tree *t, struct node *n)
{
	if (!n->up)
		return;
	struct node **p = &t->names[h_name(n->up, n->name)];
	while (*p != n)
		p = &(*p)->by_name;
	*p = n->by_name;
	*n->prev = n->next;
	if (n->next)
		n->next->prev = n->prev;
	n->up = NULL;
	n->next = NULL;
	n->prev = NULL;
}
static struct node *child(struct tree *t, struct node *up, const char *name)
{
	struct node *n = t->names[h_name(up, name)];
	while (n && (n->up != up || strcmp(n->name, name)))
		n = n->by_name;
	return n;
}
static struct node *new_node(struct tree *t, struct node *up, const char *name, const char *path,
    const struct stat *st)
{
	struct node *n = xcalloc(1, sizeof *n);
	n->name = xstrdup(name);
	n->dev = st->st_dev;
	n->ino = st->st_ino;
	n->size = st->st_size;
	n->dir = S_ISDIR(st->st_mode);
	n->fd = watch_fd(t, path, n);
	if (n->fd < 0) {
		int e = errno;
		if (e != EMFILE && e != ENFILE && e != ENOMEM && e != ENOSPC)
			dbg("can't watch %s: %s", path, strerror(e));
		else {
			free(n->name);
			free(n);
			errno = e;
			return NULL;
		}
	}
	link_node(t, n, up);
	size_t h = h_ino(n->dev, n->ino);
	n->by_ino = t->inos[h];
	t->inos[h] = n;
	return n;
}
static void free_node(struct tree *t, struct node *n)
{
	while (n->kids)
		free_node(t, n->kids);
	unlink_node(t, n);
	struct node **p = &t->inos[h_ino(n->dev, n->ino)];
	while (*p != n)
		p = &(*p)->by_ino;
	*p = n->by_ino;
	for (size_t i = 0; i < t->nchanged; i++)
		if (t->changed[i] == n)
			t->changed[i] = NULL;
	if (n->fd >= 0)
		g_close(n->fd);
	free(n->name);
	free(n->was);
	free(n);
}

static bool pseudo(const char *p) { return !strcmp(p, "/proc") || !strcmp(p, "/sys") || !strcmp(p, "/dev"); }

/* Read a new folder and those in it. With announce, report the contents as new. */
static int walk(struct tree *t, struct node *top, bool announce, uint64_t since)
{
	struct { struct node **v; size_t n, room; } todo = { 0 };
	int r = 0, e = 0;
#define TODO(x) do { if (todo.n == todo.room) { \
		todo.room = todo.room ? todo.room * 2 : 16; \
		if (!(todo.v = realloc(todo.v, todo.room * sizeof *todo.v))) die("out of memory"); } \
		todo.v[todo.n++] = (x); } while (0)
	TODO(top);
	while (todo.n && !r) {
		struct node *n = todo.v[--todo.n];
		char *path = path_of(n);
		DIR *d = opendir(path);
		for (struct dirent *i; d && !r && (i = readdir(d)); ) {
			struct stat st;
			if (!strcmp(i->d_name, ".") || !strcmp(i->d_name, ".."))
				continue;
			char *full = path_join(path, i->d_name);
			if (!lstat(full, &st) && !pseudo(full) && !t->w.skip(t->w.ctx, full) &&
			    !child(t, n, i->d_name)) {
				struct node *k = new_node(t, n, i->d_name, full, &st);
				if (!k) {
					e = errno;
					r = -1;
				} else if (k->dir)
					TODO(k);
				uint32_t f = announce ? FSE_CREATED | (S_ISDIR(st.st_mode) ? FSE_IS_DIR : 0) :
				    since != NO_HISTORY ? changed_since(&st, since) : 0;
				if (f)
					t->w.report(t->w.ctx, full, f);
			}
			free(full);
		}
		if (d)
			closedir(d);
		free(path);
	}
#undef TODO
	free(todo.v);
	if (r)
		errno = e;
	return r;
}
/* Out of descriptors: later changes will be missed, so say so. */
static void no_room(struct tree *t, const char *path)
{
	if (!t->full)
		warn("can't watch all of %s: %s", path, strerror(errno));
	t->full = true;
	t->w.report(t->w.ctx, path, FSE_MUST_SCAN | FSE_KERNEL_DROPPED | FSE_IS_DIR);
}

static void watch_above(struct tree *t)
{
	while (t->nabove) {
		struct above *a = &t->above[--t->nabove];
		if (a->fd >= 0)
			g_close(a->fd);
		free(a->path);
	}
	for (size_t i = 0; i < t->nroots; i++) {
		char *p = xstrdup(t->roots[i].path), *s;
		while (!t->roots[i].covered && (s = strrchr(p, '/')) && p[1]) {
			bool known = false;
			s[s == p] = 0;
			for (size_t k = 0; k < t->nabove; k++)
				known |= !strcmp(t->above[k].path, p);
			if (known)
				continue;
			t->above = realloc(t->above, (t->nabove + 1) * sizeof *t->above);
			if (!t->above)
				die("out of memory");
			t->above[t->nabove++] = (struct above){ xstrdup(p), watch_fd(t, p, NULL) };
		}
		free(p);
	}
}

static int add_root(struct tree *t, size_t i, bool announce, uint64_t since)
{
	struct root *r = &t->roots[i];
	struct stat st;
	if (r->covered || lstat(r->path, &st) < 0)
		return 0;
	uint32_t f = since != NO_HISTORY ? changed_since(&st, since) : 0;
	if (f)
		t->w.report(t->w.ctx, r->path, f);
	if (!(t->tops[i] = new_node(t, NULL, r->path, r->path, &st)))
		return -1;
	return t->tops[i]->dir ? walk(t, t->tops[i], announce, since) : 0;
}

static void check_roots(struct tree *t)
{
	t->roots_dirty = false;
	/* Anything else changing up there is of no interest. */
	bool same = true;
	for (size_t i = 0; i < t->nroots; i++) {
		struct root now = t->roots[i];
		same &= !root_moved(&now) && now.there;
	}
	if (same)
		return;
	watch_above(t);
	for (size_t i = 0; i < t->nroots; i++) {
		struct root *r = &t->roots[i];
		struct node *n = t->tops[i];
		bool was = r->there;
		if (!root_moved(r))
			continue;
		if (was && !r->covered)
			t->w.report(t->w.ctx, r->path, (n && n->what & N_RENAME ? FSE_RENAMED :
			    r->there ? 0 : FSE_REMOVED) | (n && n->dir ? FSE_IS_DIR : 0));
		if (n)
			free_node(t, n);
		t->tops[i] = NULL;
		t->w.report(t->w.ctx, r->path, FSE_ROOT_CHANGED);
		if (r->there && !r->covered) {
			struct stat st;
			bool dir = !lstat(r->path, &st) && S_ISDIR(st.st_mode);
			t->w.report(t->w.ctx, r->path, FSE_CREATED | (dir ? FSE_IS_DIR : 0));
			if (add_root(t, i, true, NO_HISTORY) < 0)
				no_room(t, r->path);
		}
	}
}

static void mark(struct tree *t, struct node *n, uint32_t what)
{
	if (!n->what) {
		if (t->nchanged == t->room) {
			t->room = t->room ? t->room * 2 : 64;
			t->changed = realloc(t->changed, t->room * sizeof *t->changed);
			if (!t->changed)
				die("out of memory");
		}
		t->changed[t->nchanged++] = n;
	}
	n->what |= what;
}
/* Take everything the kernel has. Nothing may be freed meanwhile: events name nodes. */
static bool collect(struct tree *t, int ms)
{
	struct d_kevent k[256];
	bool any = false;
	for (;;) {
		struct timespec ts = { 0, any ? 0 : ms * 1000000L };
		int n = g_kevent(t->kq, NULL, 0, k, 256, &ts);
		for (int i = 0; i < n; i++)
			if (k[i].udata)
				mark(t, (struct node *)(uintptr_t)k[i].udata, k[i].fflags);
			else
				t->roots_dirty = true;
		if (n <= 0)
			return any;
		any = true;
	}
}

static void detach(struct tree *t, struct node *n, bool replaced)
{
	n->was = path_of(n);
	n->replaced = replaced;
	unlink_node(t, n);
	n->next = t->gone;
	t->gone = n;
}
/* Find what the same file was known as, if it isn't there any more. */
static struct node *moved_from(struct tree *t, const struct stat *st)
{
	for (struct node *n = t->inos[h_ino(st->st_dev, st->st_ino)]; n; n = n->by_ino) {
		if (n->dev != st->st_dev || n->ino != st->st_ino || (!n->up && !n->was))
			continue;
		if (n->was)
			return n;
		struct stat now;
		char *p = path_of(n);
		bool still = !lstat(p, &now) && now.st_dev == n->dev && now.st_ino == n->ino;
		free(p);
		if (!still)
			return n;
	}
	return NULL;
}
static bool holds(const struct node *n, const struct node *in)
{
	for (; in; in = in->up)
		if (in == n)
			return true;
	return false;
}

/* A folder changed: compare it with what was there. */
static void compare(struct tree *t, struct node *n)
{
	char *path = path_of(n);
	DIR *d = opendir(path);
	if (!d) {			/* going away itself, which its own folder will show */
		free(path);
		return;
	}
	for (struct node *k = n->kids; k; k = k->next)
		k->seen = false;
	for (struct dirent *i; (i = readdir(d)); ) {
		struct stat st;
		if (!strcmp(i->d_name, ".") || !strcmp(i->d_name, ".."))
			continue;
		char *full = path_join(path, i->d_name);
		struct node *k = child(t, n, i->d_name);
		if (lstat(full, &st) < 0 || pseudo(full) || t->w.skip(t->w.ctx, full)) {
			free(full);
			continue;
		}
		if (k && k->dev == st.st_dev && k->ino == st.st_ino) {
			k->seen = true;
			free(full);
			continue;
		}
		if (k)
			detach(t, k, true);
		uint32_t kind = S_ISDIR(st.st_mode) ? FSE_IS_DIR : 0;
		if ((k = moved_from(t, &st)) && !holds(k, n)) {
			if (!k->was)
				detach(t, k, false);
			struct node **p = &t->gone;
			while (*p != k)
				p = &(*p)->next;
			*p = k->next;
			t->w.report(t->w.ctx, k->was, FSE_RENAMED | kind);
			free(k->was);
			free(k->name);
			k->was = NULL;
			k->replaced = false;
			k->name = xstrdup(i->d_name);
			link_node(t, k, n);
			t->w.report(t->w.ctx, full, FSE_RENAMED | kind);
		} else {
			t->w.report(t->w.ctx, full, FSE_CREATED | kind);
			k = new_node(t, n, i->d_name, full, &st);
			if (!k || (k->dir && walk(t, k, true, NO_HISTORY) < 0))
				no_room(t, full);
		}
		if (k)
			k->seen = true;
		free(full);
	}
	closedir(d);
	for (struct node *k = n->kids, *next; k; k = next) {
		next = k->next;
		if (!k->seen)
			detach(t, k, false);
	}
	free(path);
}

/* A folder that was deleted took all of this with it. */
static void report_removed(struct tree *t, const struct node *n, const char *path)
{
	for (const struct node *k = n->kids; k; k = k->next) {
		char *p = path_join(path, k->name);
		report_removed(t, k, p);
		free(p);
	}
	t->w.report(t->w.ctx, path, FSE_REMOVED | (n->dir ? FSE_IS_DIR : 0));
}

static void settle(struct tree *t)
{
	bool more = true;
	while (more) {			/* what one folder lost may turn up in another */
		more = false;
		for (size_t i = 0; i < t->nchanged; i++) {
			struct node *n = t->changed[i];
			if (n && n->dir && (n->what & (N_WRITE | N_EXTEND)) && !detached(n)) {
				n->what &= ~(uint32_t)(N_WRITE | N_EXTEND);
				if (!n->what)
					n->what = 0x80000000;	/* still on the list */
				compare(t, n);
				more = true;
			}
		}
	}
}
static void kq_read(struct tree *t)
{
	collect(t, 0);
	settle(t);
	/* Something left a folder: give it a moment to arrive in another. */
	if (t->gone && collect(t, MOVE_MS))
		settle(t);

	for (size_t i = 0; i < t->nchanged; i++) {
		struct node *n = t->changed[i];
		if (!n || detached(n))
			continue;
		uint32_t f = (n->what & (N_WRITE | N_EXTEND) ? FSE_MODIFIED : 0) |
		    (n->what & N_ATTRIB ? FSE_INODE_META : 0);
		struct stat st;
		char *p = path_of(n);
		if (f && !lstat(p, &st)) {
			if (!n->dir && st.st_size < n->size)
				f |= FSE_MODIFIED;	/* cut short, which is N_ATTRIB here */
			n->size = st.st_size;
			t->w.report(t->w.ctx, p, f | (n->dir ? FSE_IS_DIR : 0));
		}
		if (!n->up && (n->what & (N_DELETE | N_RENAME | N_REVOKE)))
			t->roots_dirty = true;
		free(p);
	}
	while (t->gone) {
		struct node *n = t->gone;
		t->gone = n->next;
		n->next = NULL;
		if (n->what & N_RENAME)
			t->w.report(t->w.ctx, n->was, FSE_RENAMED | (n->dir ? FSE_IS_DIR : 0));
		else if (!n->replaced)
			report_removed(t, n, n->was);
		free_node(t, n);
	}
	if (t->roots_dirty)
		check_roots(t);
	for (size_t i = 0; i < t->nchanged; i++)
		if (t->changed[i])
			t->changed[i]->what = 0;
	t->nchanged = 0;
}

static int kq_fd(struct tree *t) { return t->kq; }
static int kq_timeout(struct tree *t) { (void)t; return -1; }
static void kq_close(struct tree *t)
{
	for (size_t i = 0; i < t->nroots; i++)
		if (t->tops[i])
			free_node(t, t->tops[i]);
	for (size_t i = 0; i < t->nabove; i++) {
		if (t->above[i].fd >= 0)
			g_close(t->above[i].fd);
		free(t->above[i].path);
	}
	free(t->above);
	free(t->tops);
	free(t->changed);
	roots_free(t->roots, t->nroots);
	g_close(t->kq);
	free(t);
}
static struct tree *kq_open(const struct watcher *w, const char *const *roots, size_t n, uint64_t since)
{
	int kq = g_kqueue(), e;
	if (kq < 0)
		return NULL;
	fcntl(kq, F_SETFD, FD_CLOEXEC);
	struct tree *t = xcalloc(1, sizeof *t);
	t->w = *w;
	t->kq = kq;
	t->roots = roots_new(roots, n);
	t->tops = xcalloc(n + 1, sizeof *t->tops);
	t->nroots = n;
	watch_above(t);
	for (size_t i = 0; i < n; i++)
		if (add_root(t, i, false, since) < 0) {
			e = errno;
			kq_close(t);
			errno = e;
			return NULL;
		}
	return t;
}
const struct backend watch_kqueue = { kq_open, kq_close, kq_fd, kq_timeout, kq_read };
