/*
 * Watching folders and everything below them for changes. Two back ends do the
 * work: watch_inotify.c on Linux, watch_kqueue.c on FreeBSD. fsevents.c turns
 * what they see into Apple's FSEvents.
 */
#ifndef PREV_WATCH_H
#define PREV_WATCH_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

/* FSEventStreamEventFlags, which the back ends use directly. */
#define FSE_MUST_SCAN		0x1
#define FSE_USER_DROPPED	0x2
#define FSE_KERNEL_DROPPED	0x4
#define FSE_IDS_WRAPPED		0x8
#define FSE_HISTORY_DONE	0x10
#define FSE_ROOT_CHANGED	0x20
#define FSE_MOUNT		0x40
#define FSE_UNMOUNT		0x80
#define FSE_CREATED		0x100
#define FSE_REMOVED		0x200
#define FSE_INODE_META		0x400
#define FSE_RENAMED		0x800
#define FSE_MODIFIED		0x1000
#define FSE_IS_FILE		0x10000
#define FSE_IS_DIR		0x20000
#define FSE_IS_SYMLINK		0x40000
#define FSE_IS_HARDLINK		0x100000

struct watcher {
	/* Called for each change, with an absolute path. FSE_IS_DIR is set for folders. */
	void (*report)(void *ctx, const char *path, uint32_t flags);
	/* Folders to leave out, with everything in them. */
	bool (*skip)(void *ctx, const char *path);
	void *ctx;
};

#define NO_HISTORY UINT64_MAX
struct root {
	char *path;		/* absolute, without symbolic links */
	bool covered;		/* inside another root, which reports its changes */
	bool there;
	dev_t dev;
	ino_t ino;
};

struct tree;
struct backend {
	/* Both set errno on failure. Changes since that time (in microseconds) are reported at once. */
	struct tree *(*open)(const struct watcher *w, const char *const *roots, size_t n, uint64_t since);
	void (*close)(struct tree *t);
	int (*fd)(struct tree *t);	/* readable when there is something to read; may change */
	int (*timeout)(struct tree *t);	/* read after this many ms even so, or -1 */
	void (*read)(struct tree *t);
};
#ifdef __linux__
extern const struct backend watch_inotify;
#endif
extern const struct backend watch_kqueue;

/* watch.c: shared by both */
bool path_within(const char *path, const char *dir);	/* the same, or below */
char *path_join(const char *dir, const char *name);
struct root *roots_new(const char *const *paths, size_t n);
void roots_free(struct root *r, size_t n);
bool roots_lead(const struct root *r, size_t n, const char *path);	/* is it on the way to one? */
bool root_moved(struct root *r);	/* has it appeared, gone or been replaced since last asked? */
uint32_t changed_since(const struct stat *st, uint64_t since);
struct list { char **v; size_t n, room; };
void list_push(struct list *l, char *s);
#endif
