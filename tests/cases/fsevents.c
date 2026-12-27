/* Watching folders through FSEvents, on dispatch queues and run loops. */
#include "check.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
typedef void *Stream;
typedef void (*Callback)(Stream, void *, size_t, void *, const uint32_t *, const uint64_t *);
struct context { long version; void *info; const void *(*retain)(const void *); void (*release)(const void *); void *describe; };
#define NOW UINT64_MAX
enum { CFTYPES = 1, NODEFER = 2, WATCHROOT = 4, FILES = 0x10 };
enum { SCAN = 1, HISTORY = 0x10, ROOT = 0x20, CREATED = 0x100, REMOVED = 0x200, META = 0x400, RENAMED = 0x800,
    MODIFIED = 0x1000, IS_FILE = 0x10000, IS_DIR = 0x20000, IS_LINK = 0x40000 };
#define GET(ret, name, ...) ret (*name)(__VA_ARGS__) = (ret (*)(__VA_ARGS__))dlsym(RTLD_DEFAULT, #name); CHECK(name)
#define FN(ret, name, ...) static ret (*name)(__VA_ARGS__)
#define LOAD(name) CHECK(name = dlsym(RTLD_DEFAULT, #name))
FN(Stream, FSEventStreamCreate, void *, Callback, struct context *, void *, uint64_t, double, uint32_t);
FN(Stream, FSEventStreamCreateRelativeToDevice, void *, Callback, struct context *, int32_t, void *, uint64_t, double, uint32_t);
FN(unsigned char, FSEventStreamStart, Stream);
FN(void, FSEventStreamStop, Stream);
FN(void, FSEventStreamInvalidate, Stream);
FN(void, FSEventStreamRelease, Stream);
FN(void, FSEventStreamFlushSync, Stream);
FN(void, FSEventStreamSetDispatchQueue, Stream, void *);
FN(void, FSEventStreamScheduleWithRunLoop, Stream, void *, void *);
FN(uint64_t, FSEventStreamGetLatestEventId, Stream);
FN(uint64_t, FSEventsGetCurrentEventId, void);
FN(unsigned char, FSEventStreamSetExclusionPaths, Stream, void *);
FN(void *, dispatch_queue_create, const char *, void *);
FN(void, dispatch_release, void *);
FN(void *, CFStringCreateWithCString, void *, const char *, uint32_t);
FN(unsigned char, CFStringGetCString, void *, char *, long, uint32_t);
FN(void *, CFArrayCreateMutable, void *, long, void *);
FN(void, CFArrayAppendValue, void *, void *);
FN(void *, CFArrayGetValueAtIndex, void *, long);
FN(void, CFRelease, void *);
FN(void *, CFRunLoopGetCurrent, void);
FN(void, CFRunLoopStop, void *);
FN(int32_t, CFRunLoopRunInMode, void *, double, unsigned char);

static char top[PATH_MAX];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct { char path[PATH_MAX]; uint32_t flags; uint64_t id; } seen[4000];
static size_t nseen;
static int batches, released;
static void add(const char *p, uint32_t f, uint64_t id)
{
	pthread_mutex_lock(&lock);
	CHECK(nseen < 4000);
	strlcpy(seen[nseen].path, p, PATH_MAX);
	seen[nseen].flags = f;
	seen[nseen++].id = id;
	pthread_mutex_unlock(&lock);
}
static void got(Stream s, void *info, size_t n, void *paths, const uint32_t *flags, const uint64_t *ids)
{
	CHECK(info == &released && n);
	for (size_t i = 0; i < n; i++)
		add(((char **)paths)[i], flags[i], ids[i]);
	batches++;
}
static const char *at(const char *fmt, ...)
{
	static _Thread_local char b[4][PATH_MAX];
	static _Thread_local int k;
	char *p = b[k++ % 4];
	va_list ap;
	size_t n = strlcpy(p, top, PATH_MAX);
	p[n++] = '/';
	va_start(ap, fmt);
	vsnprintf(p + n, PATH_MAX - n, fmt, ap);
	va_end(ap);
	return p;
}
static uint32_t flags_of(const char *path)
{
	uint32_t f = 0;
	pthread_mutex_lock(&lock);
	for (size_t i = 0; i < nseen; i++)
		if (!strcmp(seen[i].path, path))
			f |= seen[i].flags | 0x80000000;
	pthread_mutex_unlock(&lock);
	return f;
}
/* Were at least these reported for that path? Waits, as events may take a while. */
static int saw(const char *path, uint32_t want)
{
	for (int i = 0; i < 2000; i++) {
		if ((flags_of(path) & want) == want)
			return 1;
		usleep(5000);
	}
	fprintf(stderr, "%s: wanted %x, got %x\n", path, want, flags_of(path));
	for (size_t i = 0; i < nseen; i++)
		fprintf(stderr, "  %s %x\n", seen[i].path, seen[i].flags);
	return 0;
}
static void clear(void) { pthread_mutex_lock(&lock); nseen = 0; pthread_mutex_unlock(&lock); }
static void put(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
	CHECK(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text) && !close(fd));
}
static void freed(const void *info) { CHECK(info == &released); released++; }
static struct context ctx = { 0, &released, NULL, freed, NULL };
static void *list(const char *a, const char *b)
{
	void *l = CFArrayCreateMutable(NULL, 0, dlsym(RTLD_DEFAULT, "kCFTypeArrayCallBacks"));
	for (int i = 0; i < 2; i++) {
		const char *p = i ? b : a;
		if (p) {
			void *s = CFStringCreateWithCString(NULL, p, 0x08000100);
			CFArrayAppendValue(l, s);
			CFRelease(s);
		}
	}
	return l;
}
static Stream watch(const char *a, const char *b, uint64_t since, double latency, uint32_t flags)
{
	void *l = list(a, b), *q = dispatch_queue_create("test", NULL);
	clear();
	Stream s = FSEventStreamCreate(NULL, got, &ctx, l, since, latency, flags);
	CFRelease(l);
	CHECK(s);
	FSEventStreamSetDispatchQueue(s, q);
	dispatch_release(q);		/* the stream keeps it */
	CHECK(FSEventStreamStart(s));
	return s;
}
static void end(Stream s)
{
	int was = released;
	FSEventStreamStop(s);
	FSEventStreamInvalidate(s);
	FSEventStreamRelease(s);
	for (int i = 0; i < 1000 && released == was; i++)
		usleep(5000);
	CHECK(released == was + 1);
}

static void files(void)
{
	Stream s = watch(at("w"), NULL, NOW, 0.02, FILES);
	put(at("w/a"), "1");
	CHECK(saw(at("w/a"), CREATED | IS_FILE));
	FSEventStreamFlushSync(s);
	clear();
	put(at("w/a"), "2");
	CHECK(saw(at("w/a"), MODIFIED | IS_FILE) && !(flags_of(at("w/a")) & (CREATED | REMOVED | RENAMED)));
	usleep(50000);
	FSEventStreamFlushSync(s);
	clear();
	CHECK(!truncate(at("w/a"), 0) && saw(at("w/a"), MODIFIED));
	CHECK(!chmod(at("w/a"), 0600) && saw(at("w/a"), META));
	CHECK(!symlink("nowhere", at("w/l")) && saw(at("w/l"), CREATED | IS_LINK));
	CHECK(!rename(at("w/a"), at("w/b")) && saw(at("w/a"), RENAMED) && saw(at("w/b"), RENAMED | IS_FILE));

	/* Folders made in a hurry: everything in them must turn up. */
	clear();
	CHECK(!mkdir(at("w/d"), 0755) && !mkdir(at("w/d/e"), 0755) && !mkdir(at("w/d/e/f"), 0755));
	put(at("w/d/e/f/x"), "x");
	CHECK(saw(at("w/d"), CREATED | IS_DIR) && saw(at("w/d/e/f"), CREATED | IS_DIR) && saw(at("w/d/e/f/x"), CREATED));

	/* A renamed folder is still watched, under its new name. */
	clear();
	CHECK(!rename(at("w/d"), at("w/D")) && saw(at("w/d"), RENAMED) && saw(at("w/D"), RENAMED | IS_DIR));
	put(at("w/D/e/f/x"), "y");
	put(at("w/D/e/new"), "y");
	CHECK(saw(at("w/D/e/f/x"), MODIFIED) && saw(at("w/D/e/new"), CREATED));
	CHECK(!flags_of(at("w/d/e/f/x")));

	/* Saving by replacing, as editors do. */
	clear();
	put(at("w/tmp"), "new");
	CHECK(saw(at("w/tmp"), CREATED));	/* kqueue can't know a name it never saw */
	CHECK(!rename(at("w/tmp"), at("w/b")) && saw(at("w/b"), RENAMED | IS_FILE));

	/* Moved out: no longer our business. Its old name, taken again, is. */
	CHECK(!rename(at("w/D"), at("out")) && saw(at("w/D"), RENAMED));
	CHECK(!mkdir(at("w/D"), 0755) && saw(at("w/D"), CREATED | IS_DIR));
	usleep(100000);
	FSEventStreamFlushSync(s);
	clear();
	put(at("out/e/late"), "z");
	put(at("w/D/z"), "z");
	CHECK(saw(at("w/D/z"), CREATED));
	FSEventStreamFlushSync(s);
	CHECK(nseen == 1);
	/* And back in. kqueue takes it for a new folder. */
	CHECK(!rename(at("out"), at("w/in")) && saw(at("w/in"), IS_DIR));
	CHECK(flags_of(at("w/in")) & (RENAMED | CREATED));
	put(at("w/in/e/f/x"), "z");
	CHECK(saw(at("w/in/e/f/x"), MODIFIED));

	CHECK(!unlink(at("w/in/e/f/x")) && saw(at("w/in/e/f/x"), REMOVED | IS_FILE));
	CHECK(!unlink(at("w/in/e/new")) && !unlink(at("w/in/e/late")) && !rmdir(at("w/in/e/f")) &&
	    !rmdir(at("w/in/e")) && !rmdir(at("w/in")));
	CHECK(saw(at("w/in/e"), REMOVED | IS_DIR) && saw(at("w/in"), REMOVED | IS_DIR));

	/* IDs only go up. */
	uint64_t last = 0;
	for (size_t i = 0; i < nseen; i++) {
		CHECK(seen[i].id > last);
		last = seen[i].id;
	}
	CHECK(FSEventStreamGetLatestEventId(s) >= last && FSEventsGetCurrentEventId() >= last);
	end(s);
	clear();
	put(at("w/after"), "");
	usleep(50000);
	CHECK(!nseen);
}

static void folders(void)
{
	/* Without FileEvents: the folder, a slash, and no details. Changes together come together. */
	char want[PATH_MAX];
	Stream s = watch(at("w"), NULL, NOW, 0.3, 0);
	batches = 0;
	for (int i = 0; i < 50; i++)
		put(at("w/D/n%d", i), "x");
	snprintf(want, sizeof want, "%s/", at("w/D"));
	CHECK(saw(want, 0x80000000));
	CHECK(nseen == 1 && batches == 1 && !seen[0].flags);
	end(s);
}

static void roots(void)
{
	/* One that doesn't exist yet, and one that is a file. */
	Stream s = watch(at("later/x"), at("w/b"), NOW, 0, FILES | WATCHROOT | NODEFER);
	put(at("w/b"), "!");
	CHECK(saw(at("w/b"), MODIFIED | IS_FILE));
	CHECK(!mkdir(at("later"), 0755) && !mkdir(at("later/x"), 0755));
	CHECK(saw(at("later/x"), ROOT));
	put(at("later/x/f"), "1");
	CHECK(saw(at("later/x/f"), CREATED) && !flags_of(at("later")));
	/* A folder above it is renamed, and it's gone. */
	clear();
	CHECK(!rename(at("later"), at("moved")) && saw(at("later/x"), ROOT));
	for (size_t i = 0; i < nseen; i++)
		CHECK(!(seen[i].flags & ROOT) || !seen[i].id);
	clear();
	put(at("moved/x/f"), "2");
	CHECK(!rename(at("moved"), at("later")) && saw(at("later/x"), ROOT));
	clear();
	put(at("later/x/g"), "3");
	CHECK(saw(at("later/x/g"), CREATED));
	end(s);

	/* One inside the other: each change once. Left out: nothing. */
	void *l = list(at("w"), at("w/D")), *no = list(at("w/skip"), NULL), *q = dispatch_queue_create(NULL, NULL);
	CHECK(!mkdir(at("w/skip"), 0755));
	s = FSEventStreamCreate(NULL, got, &ctx, l, NOW, 0, FILES);
	clear();
	CHECK(s && FSEventStreamSetExclusionPaths(s, no));
	FSEventStreamSetDispatchQueue(s, q);
	CHECK(FSEventStreamStart(s));
	put(at("w/skip/a"), "");
	CHECK(!mkdir(at("w/D/once"), 0755) && saw(at("w/D/once"), CREATED));
	FSEventStreamFlushSync(s);
	CHECK(nseen == 1);
	end(s);
	CFRelease(l);
	CFRelease(no);
	dispatch_release(q);
}

static void history(void)
{
	uint64_t id = FSEventsGetCurrentEventId();
	usleep(50000);
	put(at("w/D/while-away"), "x");
	Stream s = watch(at("w"), NULL, id, 0, FILES);
	CHECK(saw(at("w/D/while-away"), MODIFIED | IS_FILE) && saw(at("w"), HISTORY) && !flags_of(at("w/D/n1")));
	/* Stopped, then started again: what happened in between is made up for. */
	FSEventStreamFlushSync(s);
	FSEventStreamStop(s);
	usleep(50000);
	clear();
	put(at("w/D/between"), "x");
	CHECK(FSEventStreamStart(s) && saw(at("w/D/between"), 0x80000000));
	end(s);
	/* An ID from some other journal: all that can be said is to look. */
	s = watch(at("w"), NULL, 12345, 0, FILES);
	CHECK(saw(at("w"), SCAN | HISTORY));
	end(s);
}

static void cf(Stream s, void *info, size_t n, void *paths, const uint32_t *flags, const uint64_t *ids)
{
	char b[PATH_MAX];
	for (size_t i = 0; i < n; i++) {
		CHECK(CFStringGetCString(CFArrayGetValueAtIndex(paths, (long)i), b, sizeof b, 0x08000100));
		add(b, flags[i], ids[i]);
	}
	/* Stopping from in here must not hang. */
	FSEventStreamFlushSync(s);
	FSEventStreamStop(s);
	CFRunLoopStop(CFRunLoopGetCurrent());
}
static void loops(void)
{
	void *mode = *(void **)dlsym(RTLD_DEFAULT, "kCFRunLoopDefaultMode"), *l = list(at("w"), NULL);
	CHECK(CFRunLoopRunInMode(mode, 5, 0) == 1);		/* nothing to wait for */
	Stream s = FSEventStreamCreate(NULL, cf, NULL, l, NOW, 0, FILES | CFTYPES);
	CHECK(!FSEventStreamStart(s));				/* nowhere to deliver to */
	FSEventStreamScheduleWithRunLoop(s, CFRunLoopGetCurrent(), mode);
	CHECK(FSEventStreamStart(s) && CFRunLoopRunInMode(mode, 0.05, 0) == 3);
	clear();
	put(at("w/loop"), "x");
	CHECK(CFRunLoopRunInMode(mode, 10, 0) == 2 && nseen >= 1 && !strcmp(seen[0].path, at("w/loop")));
	FSEventStreamInvalidate(s);
	FSEventStreamRelease(s);
	CHECK(CFRunLoopRunInMode(mode, 5, 0) == 1);
	CFRelease(l);
}

static void device(void)
{
	struct stat st;
	char path[PATH_MAX];
	void *l = list(at("w"), NULL), *q = dispatch_queue_create("d", NULL);
	CHECK(!stat(top, &st));
	/* Find the path below the mount point: go up until the device changes. */
	strlcpy(path, top, sizeof path);
	for (;;) {
		struct stat up;
		char *slash = strrchr(path, '/');
		if (!slash || !path[1])
			break;
		char save = slash[slash == path];
		slash[slash == path] = 0;
		if (stat(path, &up) || up.st_dev != st.st_dev) {
			slash[slash == path] = save;
			break;
		}
	}
	const char *rel = top + (path[1] ? strlen(path) : 0);
	CFRelease(l);
	snprintf(path, sizeof path, "%s/w", rel + strspn(rel, "/"));
	l = list(path, NULL);
	Stream s = FSEventStreamCreateRelativeToDevice(NULL, got, &ctx, st.st_dev, l, NOW, 0, FILES);
	CHECK(s);
	FSEventStreamSetDispatchQueue(s, q);
	clear();
	CHECK(FSEventStreamStart(s));
	put(at("w/dev"), "x");
	strlcat(path, "/dev", sizeof path);
	CHECK(saw(path, CREATED));
	end(s);
	CFRelease(l);
	dispatch_release(q);
}

/* File URLs, which Rust's notify crate prepares its paths with. */
static void urls(void)
{
	GET(void *, CFURLCreateFromFileSystemRepresentation, void *, const char *, long, unsigned char);
	GET(void *, CFURLCreateCopyAppendingPathComponent, void *, void *, void *, unsigned char);
	GET(void *, CFURLCreateCopyDeletingLastPathComponent, void *, void *);
	GET(void *, CFURLCreateFileReferenceURL, void *, void *, void **);
	GET(void *, CFURLCreateFilePathURL, void *, void *, void **);
	GET(void *, CFURLCopyFileSystemPath, void *, long);
	GET(void *, CFURLCopyLastPathComponent, void *);
	GET(unsigned char, CFURLResourceIsReachable, void *, void **);
	GET(long, CFErrorGetCode, void *);
	char b[PATH_MAX];
	void *err = NULL, *name;
	CHECK(!symlink(at("w"), at("link")));
	void *u = CFURLCreateFromFileSystemRepresentation(NULL, at("link/D/"), (long)strlen(at("link/D/")), 1);
	CHECK(CFURLResourceIsReachable(u, &err) && !err);
	void *ref = CFURLCreateFileReferenceURL(NULL, u, &err), *real = CFURLCreateFilePathURL(NULL, ref, &err);
	void *path = CFURLCopyFileSystemPath(real, 0);
	CHECK(CFStringGetCString(path, b, sizeof b, 0x08000100) && !strcmp(b, at("w/D")));
	name = CFURLCopyLastPathComponent(real);
	CHECK(CFStringGetCString(name, b, sizeof b, 0x08000100) && !strcmp(b, "D"));
	void *up = CFURLCreateCopyDeletingLastPathComponent(NULL, real);
	void *no = CFURLCreateCopyAppendingPathComponent(NULL, up, name, 1);
	CHECK(CFURLResourceIsReachable(no, NULL));
	void *worse = CFURLCreateCopyAppendingPathComponent(NULL, no, name, 1);
	CHECK(!CFURLResourceIsReachable(worse, &err) && err && CFErrorGetCode(err) == ENOENT);
	void *all[] = { u, ref, real, path, name, up, no, worse, err };
	for (int i = 0; i < 9; i++)
		CFRelease(all[i]);
}

int main(void)
{
	char t[] = "/tmp/prev-fsevents.XXXXXX";
	LOAD(FSEventStreamCreate); LOAD(FSEventStreamCreateRelativeToDevice); LOAD(FSEventStreamStart);
	LOAD(FSEventStreamStop); LOAD(FSEventStreamInvalidate); LOAD(FSEventStreamRelease);
	LOAD(FSEventStreamFlushSync); LOAD(FSEventStreamSetDispatchQueue); LOAD(FSEventStreamScheduleWithRunLoop);
	LOAD(FSEventStreamGetLatestEventId); LOAD(FSEventsGetCurrentEventId); LOAD(FSEventStreamSetExclusionPaths);
	LOAD(dispatch_queue_create); LOAD(dispatch_release); LOAD(CFStringCreateWithCString);
	LOAD(CFStringGetCString); LOAD(CFArrayCreateMutable); LOAD(CFArrayAppendValue);
	LOAD(CFArrayGetValueAtIndex); LOAD(CFRelease); LOAD(CFRunLoopGetCurrent); LOAD(CFRunLoopStop);
	LOAD(CFRunLoopRunInMode);
	CHECK(mkdtemp(t) && realpath(t, top) && !mkdir(at("w"), 0755));
	files();
	folders();
	roots();
	history();
	loops();
	device();
	urls();
	snprintf(top, sizeof top, "rm -rf %s", t);
	system(top);
	puts("ok");
	return 0;
}
