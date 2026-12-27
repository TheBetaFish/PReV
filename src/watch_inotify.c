/*
 * Watching folders with Linux's inotify. It watches one folder at a time, so
 * there is a watch for each one in the tree. The folders above each root are
 * watched too, to notice when a root is created, renamed or removed.
 */
#ifdef __linux__
#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <time.h>
#include <unistd.h>
#include "watch.h"
#include "darwin.h"
#include "prev.h"

#define ENTRIES	(IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO)
#define ALL	(ENTRIES | IN_MODIFY | IN_ATTRIB | IN_EXCL_UNLINK)
#define MOVE_MS	20		/* how long the second half of a rename may take to show up */

struct dir {
	int wd;
	bool inside;		/* in a root, not above one */
	char *path;
	struct dir *next;
};
struct moved { uint32_t cookie; char *path; };
struct tree {
	struct watcher w;
	int fd;
	struct root *roots;
	size_t nroots;
	struct dir *dirs[4096];		/* by descriptor */
	struct moved *moved;		/* folders renamed to somewhere not yet known */
	size_t nmoved;
	struct timespec moved_at;
	bool roots_dirty, lost;
};

static struct dir **slot(struct tree *t, int wd)
{
	struct dir **p = &t->dirs[(unsigned)wd % 4096];
	while (*p && (*p)->wd != wd)
		p = &(*p)->next;
	return p;
}
static void forget(struct dir **p)
{
	struct dir *d = *p;
	*p = d->next;
	free(d->path);
	free(d);
}
static void forget_within(struct tree *t, const char *path)
{
	for (size_t i = 0; i < 4096; i++)
		for (struct dir **p = &t->dirs[i]; *p; )
			if ((*p)->inside && path_within((*p)->path, path)) {
				inotify_rm_watch(t->fd, (*p)->wd);
				forget(p);
			} else
				p = &(*p)->next;
}

static int watch_dir(struct tree *t, const char *path, bool inside, uint32_t mask)
{
	int wd = inotify_add_watch(t->fd, path, mask | IN_ONLYDIR | IN_DONT_FOLLOW);
	if (wd < 0)
		return -1;
	struct dir **p = slot(t, wd);
	if (*p) {		/* the same folder under a new name */
		free((*p)->path);
	} else {
		*p = xcalloc(1, sizeof **p);
		(*p)->wd = wd;
	}
	(*p)->path = xstrdup(path);
	(*p)->inside = inside;
	return 0;
}

/* These aren't really files, and there are a great many of them. */
static bool pseudo(const char *p) { return !strcmp(p, "/proc") || !strcmp(p, "/sys") || !strcmp(p, "/dev"); }

/*
 * Watch a folder and all below it. With announce, report what is already in
 * there as new. A folder is watched before it is read, so nothing slips through.
 */
static int walk(struct tree *t, const char *top, bool announce, uint64_t since)
{
	struct list todo = { 0 };
	struct stat st;
	int r = 0, e = 0;

	list_push(&todo, xstrdup(top));
	while (todo.n) {
		char *path = todo.v[--todo.n];
		DIR *d = NULL;
		if (r || pseudo(path) || t->w.skip(t->w.ctx, path)) {
			free(path);
			continue;
		}
		if (watch_dir(t, path, true, ALL) < 0) {
			if (errno == ENOSPC || errno == ENOMEM) {
				e = errno;
				r = -1;
			} else if (errno != ENOENT && errno != ENOTDIR)
				dbg("can't watch %s: %s", path, strerror(errno));
		} else
			d = opendir(path);
		for (struct dirent *i; d && (i = readdir(d)); ) {
			if (!strcmp(i->d_name, ".") || !strcmp(i->d_name, ".."))
				continue;
			char *full = path_join(path, i->d_name);
			bool stated = false, dir = i->d_type == DT_DIR;
			if (i->d_type == DT_UNKNOWN || since != NO_HISTORY) {
				stated = !lstat(full, &st);
				dir = stated && S_ISDIR(st.st_mode);
			}
			uint32_t f = announce ? FSE_CREATED | (dir ? FSE_IS_DIR : 0) :
			    stated && since != NO_HISTORY ? changed_since(&st, since) : 0;
			if (f)
				t->w.report(t->w.ctx, full, f);
			if (dir)
				list_push(&todo, full);
			else
				free(full);
		}
		if (d)
			closedir(d);
		free(path);
	}
	free(todo.v);
	if (r)
		errno = e;
	return r;
}

/* Watch the folders leading to a root. Not being allowed to is no great loss. */
static void watch_above(struct tree *t, const char *root)
{
	char *p = xstrdup(root), *s;
	bool nearest = true;
	while ((s = strrchr(p, '/')) && p[1]) {
		s[s == p] = 0;
		if (watch_dir(t, p, false, IN_MASK_ADD | (nearest ? ALL : ENTRIES)) < 0)
			dbg("can't watch %s: %s", p, strerror(errno));
		nearest = false;
	}
	free(p);
}

static int watch_roots(struct tree *t, uint64_t since)
{
	for (size_t i = 0; i < t->nroots; i++)
		if (!t->roots[i].covered)
			watch_above(t, t->roots[i].path);
	for (size_t i = 0; i < t->nroots; i++) {
		struct stat st;
		if (t->roots[i].covered)
			continue;
		uint32_t f = since != NO_HISTORY && !lstat(t->roots[i].path, &st) ?
		    changed_since(&st, since) : 0;
		if (f)
			t->w.report(t->w.ctx, t->roots[i].path, f);
		if (walk(t, t->roots[i].path, false, since) < 0)
			return -1;
	}
	return 0;
}

/* Changes that need more watches than Linux allows can't be seen: say so. */
static void walk_later(struct tree *t, const char *path, bool announce)
{
	if (walk(t, path, announce, NO_HISTORY) == 0)
		return;
	warn("can't watch all of %s: %s", path, errno == ENOSPC ?
	    "raise the fs.inotify.max_user_watches sysctl" : strerror(errno));
	t->w.report(t->w.ctx, path, FSE_MUST_SCAN | FSE_KERNEL_DROPPED | FSE_IS_DIR);
}

static void check_roots(struct tree *t)
{
	t->roots_dirty = false;
	for (size_t i = 0; i < t->nroots; i++) {
		struct root *r = &t->roots[i];
		if (!r->covered)
			watch_above(t, r->path);	/* a folder on the way may be new */
		if (!root_moved(r))
			continue;
		t->w.report(t->w.ctx, r->path, FSE_ROOT_CHANGED);
		if (r->covered)
			continue;
		forget_within(t, r->path);
		if (r->there)
			walk_later(t, r->path, true);
	}
}

static void rename_within(struct tree *t, const char *from, const char *to)
{
	size_t n = strlen(from);
	for (size_t i = 0; i < 4096; i++)
		for (struct dir *d = t->dirs[i]; d; d = d->next)
			if (d->inside && path_within(d->path, from)) {
				char *p = xcalloc(1, strlen(to) + strlen(d->path + n) + 1);
				strcpy(stpcpy(p, to), d->path + n);
				free(d->path);
				d->path = p;
			}
}
/* The old name of a folder that has just arrived, if it was in the tree. */
static char *moved_from(struct tree *t, uint32_t cookie)
{
	for (size_t i = 0; i < t->nmoved; i++)
		if (t->moved[i].cookie == cookie) {
			char *p = t->moved[i].path;
			t->moved[i] = t->moved[--t->nmoved];
			return p;
		}
	return NULL;
}

static void one(struct tree *t, const struct inotify_event *e)
{
	if (e->mask & IN_Q_OVERFLOW) {
		t->lost = true;
		return;
	}
	struct dir **p = slot(t, e->wd), *d = *p;
	if (!d)
		return;
	if (e->mask & IN_IGNORED) {
		forget(p);
		return;
	}
	if (e->mask & IN_UNMOUNT) {
		if (d->inside)
			t->w.report(t->w.ctx, d->path, FSE_UNMOUNT | FSE_IS_DIR);
		t->roots_dirty = true;
		return;
	}
	if (!e->len)		/* about the folder itself: its parent reports that too */
		return;

	char *path = path_join(d->path, e->name);
	bool inside = d->inside, dir = e->mask & IN_ISDIR;
	uint32_t kind = dir ? FSE_IS_DIR : 0;
	if ((e->mask & ENTRIES) && roots_lead(t->roots, t->nroots, path))
		t->roots_dirty = true;
	for (size_t i = 0; !inside && i < t->nroots; i++)	/* a root itself */
		inside = !strcmp(t->roots[i].path, path);
	if (!inside || t->w.skip(t->w.ctx, path)) {
		free(path);
		return;
	}
	uint32_t f = (e->mask & IN_CREATE ? FSE_CREATED : 0) | (e->mask & IN_DELETE ? FSE_REMOVED : 0) |
	    (e->mask & (IN_MOVED_FROM | IN_MOVED_TO) ? FSE_RENAMED : 0) |
	    (e->mask & IN_MODIFY ? FSE_MODIFIED : 0) | (e->mask & IN_ATTRIB ? FSE_INODE_META : 0);
	if (f)
		t->w.report(t->w.ctx, path, f | kind);
	if (dir && d->inside) {		/* roots are check_roots()' business */
		if (e->mask & (IN_CREATE | IN_MOVED_TO))	/* a renamed one's old name is taken */
			for (size_t i = 0; i < t->nmoved; i++)
				if (!strcmp(t->moved[i].path, path)) {
					forget_within(t, path);
					free(t->moved[i].path);
					t->moved[i--] = t->moved[--t->nmoved];
				}
		if (e->mask & IN_CREATE)
			walk_later(t, path, true);
		if (e->mask & IN_MOVED_FROM) {
			t->moved = realloc(t->moved, (t->nmoved + 1) * sizeof *t->moved);
			if (!t->moved)
				die("out of memory");
			t->moved[t->nmoved++] = (struct moved){ e->cookie, xstrdup(path) };
			clock_gettime(CLOCK_MONOTONIC, &t->moved_at);
		}
		if (e->mask & IN_MOVED_TO) {
			char *from = moved_from(t, e->cookie);
			if (from)
				rename_within(t, from, path);
			else
				walk_later(t, path, false);
			free(from);
		}
	}
	free(path);
}

/* The kernel dropped events, so names may be stale as well. Begin again. */
static void start_over(struct tree *t)
{
	int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	if (fd < 0)
		return;			/* t->lost stays set: try again next time */
	t->lost = false;
	close(t->fd);
	t->fd = fd;
	for (size_t i = 0; i < 4096; i++)
		while (t->dirs[i])
			forget(&t->dirs[i]);
	while (t->nmoved)
		free(t->moved[--t->nmoved].path);
	if (watch_roots(t, NO_HISTORY) < 0)
		warn("can't watch every folder any more: %s", strerror(errno));
	for (size_t i = 0; i < t->nroots; i++)
		if (!t->roots[i].covered)
			t->w.report(t->w.ctx, t->roots[i].path,
			    FSE_MUST_SCAN | FSE_KERNEL_DROPPED | FSE_IS_DIR);
	t->roots_dirty = true;
}

static int moves_due(struct tree *t)
{
	struct timespec now;
	if (!t->nmoved)
		return -1;
	clock_gettime(CLOCK_MONOTONIC, &now);
	long ms = (now.tv_sec - t->moved_at.tv_sec) * 1000 + (now.tv_nsec - t->moved_at.tv_nsec) / 1000000;
	return ms >= MOVE_MS ? 0 : (int)(MOVE_MS - ms);
}
static void in_read(struct tree *t)
{
	_Alignas(struct inotify_event) char b[65536];
	ssize_t n;
	bool due = !moves_due(t);

	while ((n = read(t->fd, b, sizeof b)) > 0)
		for (char *p = b; p < b + n; ) {
			const struct inotify_event *e = (const void *)p;
			one(t, e);
			p += sizeof *e + e->len;
		}
	if (due)			/* these left the tree for good */
		while (t->nmoved) {
			char *p = t->moved[--t->nmoved].path;
			forget_within(t, p);
			free(p);
		}
	if (t->lost)
		start_over(t);
	if (t->roots_dirty)
		check_roots(t);
}
static int in_fd(struct tree *t) { return t->fd; }
static void in_close(struct tree *t)
{
	for (size_t i = 0; i < 4096; i++)
		while (t->dirs[i])
			forget(&t->dirs[i]);
	while (t->nmoved)
		free(t->moved[--t->nmoved].path);
	free(t->moved);
	roots_free(t->roots, t->nroots);
	close(t->fd);
	free(t);
}
static struct tree *in_open(const struct watcher *w, const char *const *roots, size_t n, uint64_t since)
{
	int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC), e;
	if (fd < 0)
		return NULL;
	struct tree *t = xcalloc(1, sizeof *t);
	t->w = *w;
	t->fd = fd;
	t->roots = roots_new(roots, n);
	t->nroots = n;
	if (watch_roots(t, since) < 0) {
		e = errno;
		in_close(t);
		errno = e;
		return NULL;
	}
	return t;
}
const struct backend watch_inotify = { in_open, in_close, in_fd, moves_due, in_read };
#endif
