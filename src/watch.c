/* What the two folder-watching back ends share. */
#include <stdlib.h>
#include <string.h>
#include "watch.h"
#include "darwin.h"
#include "prev.h"

bool path_within(const char *path, const char *dir)
{
	size_t n = strlen(dir);
	if (n == 1 && *dir == '/')
		return true;
	return !strncmp(path, dir, n) && (!path[n] || path[n] == '/');
}
char *path_join(const char *dir, const char *name)
{
	size_t n = strlen(dir), m = strlen(name);
	char *r = xcalloc(1, n + m + 2);
	memcpy(r, dir, n);
	if (!n || r[n - 1] != '/')
		r[n++] = '/';
	memcpy(r + n, name, m);
	return r;
}
void list_push(struct list *l, char *s)
{
	if (l->n == l->room) {
		l->room = l->room ? l->room * 2 : 16;
		char **v = realloc(l->v, l->room * sizeof *v);
		if (!v)
			die("out of memory");
		l->v = v;
	}
	l->v[l->n++] = s;
}

struct root *roots_new(const char *const *paths, size_t n)
{
	struct root *r = xcalloc(n + 1, sizeof *r);
	for (size_t i = 0; i < n; i++) {
		r[i].path = xstrdup(paths[i]);
		/* Of two equal ones, the first counts. */
		for (size_t k = 0; k < n; k++)
			if (k != i && path_within(paths[i], paths[k]) && (strcmp(paths[i], paths[k]) || k < i))
				r[i].covered = true;
		root_moved(&r[i]);
	}
	return r;
}
void roots_free(struct root *r, size_t n)
{
	for (size_t i = 0; i < n; i++)
		free(r[i].path);
	free(r);
}
bool roots_lead(const struct root *r, size_t n, const char *path)
{
	for (size_t i = 0; i < n; i++)
		if (path_within(r[i].path, path))
			return true;
	return false;
}
bool root_moved(struct root *r)
{
	struct stat st;
	bool there = !lstat(r->path, &st);
	bool moved = there != r->there || (there && (st.st_dev != r->dev || st.st_ino != r->ino));
	r->there = there;
	if (there) {
		r->dev = st.st_dev;
		r->ino = st.st_ino;
	}
	return moved;
}

static uint64_t micros(const struct timespec *t)
{
	return t->tv_sec < 0 ? 0 : (uint64_t)t->tv_sec * 1000000 + (uint64_t)t->tv_nsec / 1000;
}
/*
 * There is no journal to replay, but files say when they last changed. What was
 * removed from a folder can't be known, so such folders are to be scanned.
 */
uint32_t changed_since(const struct stat *st, uint64_t since)
{
	/* File times advance in steps, so allow for one. Twice is better than never. */
	since = since > 10000 ? since - 10000 : 0;
	if (micros(&st->st_mtim) >= since)
		return S_ISDIR(st->st_mode) ? FSE_MUST_SCAN | FSE_IS_DIR : FSE_MODIFIED;
	if (micros(&st->st_ctim) >= since)
		return FSE_INODE_META | (S_ISDIR(st->st_mode) ? FSE_IS_DIR : 0);
	return 0;
}
