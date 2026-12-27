/*
 * The few functions outside libSystem that ordinary command-line programs
 * pull in through common libraries: the time zone name (CoreFoundation),
 * random bytes (Security) and "does this terminal do colour" (ncurses).
 * This isn't the start of a CoreFoundation: a program that needs anything
 * else from these is refused when it's loaded.
 */
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "darwin.h"
#include "prev.h"

/* Both kinds of object we hand out are just a reference-counted ASCII string. */
struct cf { long refs; char s[]; };

static struct cf *cf_new(const char *s)
{
	struct cf *c = xcalloc(1, sizeof *c + strlen(s) + 1);
	c->refs = 1;
	strcpy(c->s, s);
	return c;
}
static struct cf *g_CFRetain(struct cf *c)
{
	__atomic_add_fetch(&c->refs, 1, __ATOMIC_RELAXED);
	return c;
}
static void g_CFRelease(struct cf *c)
{
	if (__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL) == 0)
		free(c);
}
static struct cf *g_CFTimeZoneCopySystem(void)
{
	char real[PATH_MAX];
	const char *tz = getenv("TZ"), *p;
	if (tz && *tz && *tz != ':' && *tz != '/' && strchr(tz, '/'))
		return cf_new(tz);
	if (realpath("/etc/localtime", real) && (p = strstr(real, "/zoneinfo/")))
		return cf_new(p + 10);
	return cf_new("UTC");
}
static struct cf *g_CFTimeZoneGetName(struct cf *tz) { return tz; }	/* borrowed */
static long g_CFStringGetLength(struct cf *c) { return (long)strlen(c->s); }
static const char *g_CFStringGetCStringPtr(struct cf *c, uint32_t enc) { (void)enc; return c->s; }
static long g_CFStringGetMaximumSizeForEncoding(long n, uint32_t enc) { (void)enc; return n * 3; }
static unsigned char g_CFStringGetCString(struct cf *c, char *b, long n, uint32_t enc)
{
	size_t l = strlen(c->s) + 1;
	(void)enc;		/* ASCII is the same in every 8-bit encoding offered */
	if (n < 0 || l > (size_t)n)
		return 0;
	memcpy(b, c->s, l);
	return 1;
}
static long g_CFStringGetBytes(struct cf *c, long loc, long len, uint32_t enc, uint8_t loss,
    unsigned char external, uint8_t *b, long max, long *used)
{
	long l = (long)strlen(c->s);
	(void)enc; (void)loss; (void)external;
	if (loc < 0 || loc > l)
		return 0;
	if (len > l - loc)
		len = l - loc;
	if (b && len > max)
		len = max;
	if (b)
		memcpy(b, c->s + loc, (size_t)len);
	if (used)
		*used = len;
	return len;
}

static int g_SecRandomCopyBytes(void *rng, size_t n, uint8_t *b)
{
	(void)rng;
	while (n) {
		size_t c = n > 256 ? 256 : n;
		if (getentropy(b, c))
			return -1;
		b += c;
		n -= c;
	}
	return 0;
}

/* Reports "terminal unknown", which callers take to mean no colour. */
static int g_setupterm(const char *term, int fd, int *err)
{
	(void)term; (void)fd;
	if (err)
		*err = 0;
	return -1;
}
static int g_tigetnum(const char *cap) { (void)cap; return -2; }
static void *g_set_curterm(void *t) { (void)t; return NULL; }
static int g_del_curterm(void *t) { (void)t; return 0; }

const struct builtin framework_builtins[] = {
	G(CFRetain) G(CFRelease) G(CFTimeZoneCopySystem) G(CFTimeZoneGetName) G(CFStringGetLength)
	G(CFStringGetCStringPtr) G(CFStringGetMaximumSizeForEncoding) G(CFStringGetCString)
	G(CFStringGetBytes) G(SecRandomCopyBytes) G(setupterm) G(tigetnum) G(set_curterm)
	G(del_curterm)
	N("_CFTimeZoneCopyDefault", g_CFTimeZoneCopySystem)
	{ NULL, NULL }
};
bool framework_partial(const char *n)
{
	return !strcmp(n, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation") ||
	    !strcmp(n, "/System/Library/Frameworks/Security.framework/Versions/A/Security") ||
	    !strcmp(n, "/usr/lib/libncurses.5.4.dylib");
}
