/*
 * The parts of Apple's frameworks that command-line programs pull in through
 * common libraries: basic CoreFoundation values, the time zone name, proxy
 * settings (SystemConfiguration), random bytes and the list of trusted root
 * certificates (Security), and "does this terminal do colour" (ncurses).
 * A program that needs anything else from these is refused when it's loaded.
 */
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "darwin.h"
#include "prev.h"

/* ---- CoreFoundation ---- */

enum { T_STRING = 7, T_NULL = 16, T_DICT = 18, T_ARRAY = 19, T_DATA = 20, T_BOOLEAN = 21,
    T_NUMBER = 22, T_ERROR = 27, T_URL = 29, T_DATE = 42, T_TIMEZONE = 43, T_OTHER = 100, T_CERT, T_TRUST,
    T_IDENTITY, T_KEY, T_POLICY, T_UUID };

typedef const void *(*retain_fn)(const void *alloc, const void *v);
typedef void (*release_fn)(const void *alloc, const void *v);
typedef uint8_t (*equal_fn)(const void *a, const void *b);
struct callbacks {		/* CFArrayCallBacks; the dictionary ones have one more */
	long version;
	retain_fn retain;
	release_fn release;
	void *describe;
	equal_fn equal;
	void *hash;
};

struct cf {
	long refs;		/* negative: static, never freed */
	int type;
	long n;			/* bytes, or elements */
	union {
		int64_t i;
		double d;
		struct { retain_fn retain; release_fn release, release_value; equal_fn equal; long room; };
		struct { struct cf *domain, *info; long code; };
	};
	bool real;		/* a number that holds .d */
	void **v;		/* elements (keys, then values), or bytes: data, unless it grew */
	void *data[];
};
#define BYTES(c) ((char *)(c)->v)

/* A SecTrust: some references, then its settings. */
enum { TR_CERTS, TR_POLICIES, TR_ANCHORS, TR_CHAIN, TR_SLOTS };
struct trust { pthread_mutex_t lock; bool only, dated, done; int status; double at; char why[160]; };
#define TRUST(c) ((struct trust *)((c)->v + TR_SLOTS))

static struct cf *cf_make(int type, size_t bytes)
{
	struct cf *c = xcalloc(1, sizeof *c + bytes + 1);
	c->refs = 1;
	c->type = type;
	c->v = c->data;
	return c;
}
static struct cf *cf_bytes(int type, const void *b, size_t n)
{
	struct cf *c = cf_make(type, n);
	c->n = (long)n;
	if (n)
		memcpy(c->v, b, n);
	return c;
}
static struct cf *cf_new(const char *s) { return cf_bytes(T_STRING, s, strlen(s)); }

static struct cf *g_CFRetain(struct cf *c)
{
	if (c->refs > 0)
		__atomic_add_fetch(&c->refs, 1, __ATOMIC_RELAXED);
	return c;
}
static void g_CFRelease(struct cf *c)
{
	if (c->refs < 0 || __atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL))
		return;
	if (c->type == T_ARRAY || c->type == T_DICT)
		for (long i = 0; i < c->n; i++) {
			if (c->release)
				c->release(NULL, c->v[i]);
			if (c->type == T_DICT && c->release_value)
				c->release_value(NULL, c->v[c->n + i]);
		}
	if (c->type == T_POLICY && c->domain)
		g_CFRelease(c->domain);
	if (c->type == T_TRUST) {
		for (int i = 0; i < TR_SLOTS; i++)
			if (c->v[i])
				g_CFRelease(c->v[i]);
		pthread_mutex_destroy(&TRUST(c)->lock);
	}
	if (c->type == T_ERROR) {
		g_CFRelease(c->domain);
		if (c->info)
			g_CFRelease(c->info);
	}
	if (c->v != c->data)
		free(c->v);
	free(c);
}
static uint8_t g_CFEqual(const struct cf *a, const struct cf *b)
{
	if (a == b)
		return 1;
	if (!a || !b || a->type != b->type)
		return 0;
	switch (a->type) {
	case T_STRING: case T_TIMEZONE: case T_DATA: case T_CERT: case T_URL:
		return a->n == b->n && !memcmp(a->v, b->v, (size_t)a->n);
	case T_NUMBER:
		return (a->real ? a->d : (double)a->i) == (b->real ? b->d : (double)b->i);
	case T_DATE:
		return a->d == b->d;
	case T_ARRAY:
		for (long i = 0; i < a->n && a->n == b->n; i++)
			if (a->v[i] != b->v[i] && !(a->equal && a->equal(a->v[i], b->v[i])))
				return 0;
		return a->n == b->n;
	}
	return 0;
}
static uint64_t g_CFGetTypeID(const struct cf *c) { return (uint64_t)c->type; }
#define TYPE_ID(name, t) static uint64_t g_##name(void) { return t; }
TYPE_ID(CFStringGetTypeID, T_STRING)
TYPE_ID(CFDictionaryGetTypeID, T_DICT)
TYPE_ID(CFArrayGetTypeID, T_ARRAY)
TYPE_ID(CFDataGetTypeID, T_DATA)
TYPE_ID(CFBooleanGetTypeID, T_BOOLEAN)
TYPE_ID(CFNumberGetTypeID, T_NUMBER)
TYPE_ID(CFDateGetTypeID, T_DATE)
TYPE_ID(CFErrorGetTypeID, T_ERROR)
TYPE_ID(CFURLGetTypeID, T_URL)
TYPE_ID(SecCertificateGetTypeID, T_CERT)
TYPE_ID(SecIdentityGetTypeID, T_IDENTITY)
TYPE_ID(SecKeyGetTypeID, T_KEY)

static const void *cb_retain(const void *a, const void *v) { (void)a; return g_CFRetain((struct cf *)v); }
static void cb_release(const void *a, const void *v) { (void)a; g_CFRelease((struct cf *)v); }
static uint8_t cb_equal(const void *a, const void *b) { return g_CFEqual(a, b); }
static struct callbacks cb_type = { 0, cb_retain, cb_release, NULL, cb_equal, NULL };

/* Named constants: the symbol is a variable that holds the reference. */
static struct cf obj_true = { .refs = -1, .type = T_BOOLEAN, .i = 1 };
static struct cf obj_false = { .refs = -1, .type = T_BOOLEAN };
static struct cf obj_null_alloc = { .refs = -1, .type = T_OTHER };
static struct cf *const v_true = &obj_true, *const v_false = &obj_false;
static struct cf *const v_null_alloc = &obj_null_alloc, *const v_default_alloc;
static const double since1970 = 978307200.0;

#define STRINGS(X) \
	X(kCFErrorDomainOSStatus, "NSOSStatusErrorDomain") \
	X(kCFErrorDomainPOSIX, "NSPOSIXErrorDomain") \
	X(kCFRunLoopDefaultMode, "kCFRunLoopDefaultMode") \
	X(kCFRunLoopCommonModes, "kCFRunLoopCommonModes") \
	X(kSCDynamicStoreUseSessionKeys, "UseSessionKeys") \
	X(kSCPropNetProxiesHTTPEnable, "HTTPEnable") \
	X(kSCPropNetProxiesHTTPPort, "HTTPPort") \
	X(kSCPropNetProxiesHTTPProxy, "HTTPProxy") \
	X(kSCPropNetProxiesHTTPSEnable, "HTTPSEnable") \
	X(kSCPropNetProxiesHTTPSPort, "HTTPSPort") \
	X(kSCPropNetProxiesHTTPSProxy, "HTTPSProxy")
#define X(name, text) static struct cf *name;
STRINGS(X)
#undef X
static __attribute__((constructor)) void strings_init(void)
{
#define X(name, text) name = cf_new(text); name->refs = -1;
	STRINGS(X)
#undef X
}

static bool encoding_ok(uint32_t enc) { return enc == 0x08000100 || enc == 0x0600 || enc == 0; }

/* Bytes of a UTF-8 sequence that starts with c, and the UTF-16 units it takes. */
static int seq_len(unsigned char c) { return c < 0xc0 ? 1 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4; }
static int seq_units(unsigned char c) { return c < 0xf0 ? 1 : 2; }
static bool utf8_ok(const uint8_t *s, long n)
{
	for (long i = 0; i < n; ) {
		int l = seq_len(s[i]);
		if ((s[i] >= 0x80 && s[i] < 0xc2) || s[i] > 0xf4 || i + l > n)
			return false;
		for (int k = 1; k < l; k++)
			if ((s[i + k] & 0xc0) != 0x80)
				return false;
		i += l;
	}
	return true;
}

static struct cf *g_CFStringCreateWithBytes(void *alloc, const uint8_t *b, long n, uint32_t enc,
    uint8_t external)
{
	(void)alloc; (void)external;
	if (n < 0 || !encoding_ok(enc) || !utf8_ok(b, n)) {
		dbg("CFString: unsupported encoding 0x%x or invalid text", enc);
		return NULL;
	}
	return cf_bytes(T_STRING, b, (size_t)n);
}
static struct cf *g_CFStringCreateWithBytesNoCopy(void *alloc, const uint8_t *b, long n,
    uint32_t enc, uint8_t external, void *dealloc)
{
	struct cf *c = g_CFStringCreateWithBytes(alloc, b, n, enc, external);
	if (c && !dealloc)		/* we copied it, and we own it */
		free((void *)b);
	return c;
}
static struct cf *g_CFStringCreateWithCString(void *alloc, const char *s, uint32_t enc)
{
	return g_CFStringCreateWithBytes(alloc, (const uint8_t *)s, (long)strlen(s), enc, 0);
}
static long g_CFStringGetLength(struct cf *c)
{
	long u = 0;
	for (long i = 0; i < c->n; i += seq_len((unsigned char)BYTES(c)[i]))
		u += seq_units((unsigned char)BYTES(c)[i]);
	return u;
}
static const char *g_CFStringGetCStringPtr(struct cf *c, uint32_t enc)
{
	return encoding_ok(enc) && (enc == 0x08000100 || g_CFStringGetLength(c) == c->n) ? BYTES(c) : NULL;
}
static long g_CFStringGetMaximumSizeForEncoding(long n, uint32_t enc) { (void)enc; return n * 3; }
static uint8_t g_CFStringGetCString(struct cf *c, char *b, long n, uint32_t enc)
{
	if (!encoding_ok(enc) || c->n + 1 > n)
		return 0;
	memcpy(b, c->v, (size_t)c->n + 1);
	return 1;
}
/* loc and len count UTF-16 units; returns how many of them were converted. */
static long g_CFStringGetBytes(struct cf *c, long loc, long len, uint32_t enc, uint8_t loss,
    uint8_t external, uint8_t *b, long max, long *used)
{
	long at = 0, done = 0, out = 0;
	(void)loss; (void)external;
	for (long i = 0; encoding_ok(enc) && i < c->n; ) {
		unsigned char ch = (unsigned char)BYTES(c)[i];
		int l = seq_len(ch), u = seq_units(ch);
		if (at >= loc) {
			if (done + u > len || (b && out + l > max))
				break;
			if (b)
				memcpy(b + out, BYTES(c) + i, (size_t)l);
			out += l;
			done += u;
		}
		at += u;
		i += l;
	}
	if (used)
		*used = out;
	return done;
}

static struct cf *g_CFTimeZoneCopySystem(void)
{
	char real[PATH_MAX];
	const char *tz = getenv("TZ"), *p;
	struct cf *c;
	if (tz && *tz && *tz != ':' && *tz != '/' && strchr(tz, '/'))
		c = cf_new(tz);
	else if (realpath("/etc/localtime", real) && (p = strstr(real, "/zoneinfo/")))
		c = cf_new(p + 10);
	else
		c = cf_new("UTC");
	return c;
}
static struct cf *g_CFTimeZoneGetName(struct cf *tz) { return tz; }	/* borrowed */

static struct cf *g_CFDataCreate(void *alloc, const uint8_t *b, long n)
{
	(void)alloc;
	return n < 0 ? NULL : cf_bytes(T_DATA, b, (size_t)n);
}
static struct cf *g_CFStringCreateExternalRepresentation(void *alloc, struct cf *s, uint32_t enc, uint8_t loss)
{
	(void)alloc; (void)loss;
	return encoding_ok(enc) ? cf_bytes(T_DATA, s->v, (size_t)s->n) : NULL;
}
static const void *g_CFDataGetBytePtr(struct cf *c) { return c->v; }
static long g_CFDataGetLength(struct cf *c) { return c->n; }

static struct cf *array_new(size_t room, const struct callbacks *cb)
{
	struct cf *c = cf_make(T_ARRAY, room * sizeof(void *));
	c->release = cb ? cb->release : NULL;
	c->equal = cb ? cb->equal : NULL;
	return c;
}
static struct cf *g_CFArrayCreateMutable(void *alloc, long limit, const struct callbacks *cb)
{
	struct cf *c = array_new(0, cb);
	(void)alloc; (void)limit;
	c->retain = cb ? cb->retain : NULL;
	return c;
}
static void g_CFArrayAppendValue(struct cf *c, void *v)
{
	if (c->n >= c->room) {
		long room = c->room ? c->room * 2 : 8;
		void **bigger = xcalloc((size_t)room, sizeof *bigger);
		if (c->n)
			memcpy(bigger, c->v, (size_t)c->n * sizeof *bigger);
		if (c->v != c->data)
			free(c->v);
		c->v = bigger;
		c->room = room;
	}
	c->v[c->n++] = c->retain ? (void *)c->retain(NULL, v) : v;
}
static void g_CFArrayInsertValueAtIndex(struct cf *c, long at, void *v)
{
	g_CFArrayAppendValue(c, v);
	void *last = c->v[c->n - 1];
	if (at >= 0 && at < c->n - 1) {
		memmove(c->v + at + 1, c->v + at, (size_t)(c->n - 1 - at) * sizeof(void *));
		c->v[at] = last;
	}
}
static void g_CFArrayRemoveValueAtIndex(struct cf *c, long at)
{
	if (at < 0 || at >= c->n)
		return;
	void *old = c->v[at];
	memmove(c->v + at, c->v + at + 1, (size_t)(--c->n - at) * sizeof(void *));
	if (c->release)
		c->release(NULL, old);
}
static struct cf *g_CFArrayCreate(void *alloc, void **v, long n, const struct callbacks *cb)
{
	(void)alloc;
	if (n < 0 || n > LONG_MAX / 64)
		return NULL;
	struct cf *c = array_new((size_t)n, cb);
	c->n = n;
	for (long i = 0; i < n; i++)
		c->v[i] = cb && cb->retain ? (void *)cb->retain(NULL, v[i]) : v[i];
	return c;
}
static long g_CFArrayGetCount(struct cf *c) { return c->n; }
static void *g_CFArrayGetValueAtIndex(struct cf *c, long i)
{
	return i >= 0 && i < c->n ? c->v[i] : NULL;
}

static struct cf *g_CFDictionaryCreate(void *alloc, void **k, void **v, long n,
    const struct callbacks *kc, const struct callbacks *vc)
{
	(void)alloc;
	if (n < 0 || n > LONG_MAX / 64)
		return NULL;
	struct cf *c = cf_make(T_DICT, (size_t)n * 2 * sizeof *v);
	c->n = n;
	c->release = kc ? kc->release : NULL;
	c->release_value = vc ? vc->release : NULL;
	c->equal = kc ? kc->equal : NULL;
	for (long i = 0; i < n; i++) {
		c->v[i] = kc && kc->retain ? (void *)kc->retain(NULL, k[i]) : k[i];
		c->v[n + i] = vc && vc->retain ? (void *)vc->retain(NULL, v[i]) : v[i];
	}
	return c;
}
static uint8_t g_CFDictionaryGetValueIfPresent(struct cf *c, const void *key, void **v)
{
	for (long i = 0; i < c->n; i++)
		if (c->v[i] == key || (c->equal && c->equal(c->v[i], key))) {
			if (v)
				*v = c->v[c->n + i];
			return 1;
		}
	return 0;
}
static void *g_CFDictionaryGetValue(struct cf *c, const void *key)
{
	void *v = NULL;
	g_CFDictionaryGetValueIfPresent(c, key, &v);
	return v;
}
static long g_CFDictionaryGetCount(struct cf *c) { return c->n; }

static uint8_t g_CFBooleanGetValue(struct cf *c) { return c->i != 0; }

/* CFNumberType to {size, is it floating point}. */
static int number_kind(long t, bool *real)
{
	static const uint8_t size[] = { 0, 1, 2, 4, 8, 4, 8, 1, 2, 4, 8, 8, 4, 8, 8, 8, 8 };
	*real = t == 5 || t == 6 || t == 12 || t == 13 || t == 16;
	return t > 0 && t < (long)sizeof size ? size[t] : 0;
}
static struct cf *g_CFNumberCreate(void *alloc, long type, const void *p)
{
	bool real;
	int n = number_kind(type, &real);
	(void)alloc;
	if (!n)
		return NULL;
	struct cf *c = cf_make(T_NUMBER, 0);
	c->real = real;
	if (real)
		c->d = n == 4 ? *(const float *)p : *(const double *)p;
	else
		c->i = n == 1 ? *(const int8_t *)p : n == 2 ? *(const int16_t *)p :
		    n == 4 ? *(const int32_t *)p : *(const int64_t *)p;
	return c;
}
static uint8_t g_CFNumberGetValue(struct cf *c, long type, void *p)
{
	bool real;
	int n = number_kind(type, &real);
	if (!n)
		return 0;
	if (real) {
		double d = c->real ? c->d : (double)c->i;
		if (n == 4)
			*(float *)p = (float)d;
		else
			*(double *)p = d;
		return 1;
	}
	if (c->real && !(c->d > -9.2e18 && c->d < 9.2e18))
		return 0;
	int64_t i = c->real ? (int64_t)c->d : c->i;
	memcpy(p, &i, (size_t)n);		/* little-endian */
	return n == 8 || (i >= -(1ll << (n * 8 - 1)) && i < (1ll << (n * 8 - 1)));
}

static struct cf *g_CFDateCreate(void *alloc, double at)
{
	struct cf *c = cf_make(T_DATE, 0);
	(void)alloc;
	c->d = at;
	return c;
}
static double g_CFDateGetAbsoluteTime(struct cf *c) { return c->d; }

static struct cf *g_CFErrorCreate(void *alloc, struct cf *domain, long code, struct cf *info)
{
	struct cf *c = cf_make(T_ERROR, 0);
	(void)alloc;
	c->domain = g_CFRetain(domain);
	c->info = info ? g_CFRetain(info) : NULL;
	c->code = code;
	return c;
}

/*
 * File URLs: just the path, which is all that programs ask of them on the way to
 * FSEvents. A "file reference" follows a file that is renamed on macOS; here it
 * stays with the path.
 */
static struct cf *url_new(const char *path, size_t n)
{
	while (n > 1 && path[n - 1] == '/')
		n--;
	return cf_bytes(T_URL, path, n);
}
static struct cf *g_CFURLCreateFromFileSystemRepresentation(void *alloc, const char *path, long n,
    uint8_t dir)
{
	(void)alloc; (void)dir;
	return path && n > 0 && !memchr(path, 0, (size_t)n) ? url_new(path, (size_t)n) : NULL;
}
static struct cf *g_CFURLCreateWithFileSystemPath(void *alloc, const struct cf *path, long style, uint8_t dir)
{
	(void)alloc; (void)dir;
	if (style) {
		STUB("only POSIX paths are supported");
		return NULL;
	}
	return path && path->n ? url_new(BYTES(path), (size_t)path->n) : NULL;
}
static struct cf *g_CFURLCopyFileSystemPath(const struct cf *u, long style)
{
	if (style) {
		STUB("only POSIX paths are supported");
		return NULL;
	}
	return cf_new(BYTES(u));
}
static uint8_t g_CFURLGetFileSystemRepresentation(const struct cf *u, uint8_t absolute, char *b, long n)
{
	char *full = absolute && BYTES(u)[0] != '/' ? realpath(BYTES(u), NULL) : NULL;
	const char *p = full ? full : BYTES(u);
	bool fits = n > 0 && strlen(p) < (size_t)n;
	if (fits)
		strcpy(b, p);
	free(full);
	return fits;
}
static struct cf *g_CFURLCopyAbsoluteURL(const struct cf *u)
{
	char *cwd = BYTES(u)[0] == '/' ? NULL : getcwd(NULL, 0);
	if (!cwd)
		return url_new(BYTES(u), (size_t)u->n);
	size_t n = strlen(cwd) + (size_t)u->n + 2;
	char *full = xcalloc(1, n);
	snprintf(full, n, "%s/%s", cwd, BYTES(u));
	struct cf *r = url_new(full, strlen(full));
	free(full);
	free(cwd);
	return r;
}
static uint8_t g_CFURLResourceIsReachable(const struct cf *u, struct cf **err)
{
	int e = access(BYTES(u), F_OK) ? errno_to_darwin(errno) : 0;
	if (err)
		*err = e ? g_CFErrorCreate(NULL, kCFErrorDomainPOSIX, e, NULL) : NULL;
	return !e;
}
static struct cf *g_CFURLCreateFileReferenceURL(void *alloc, const struct cf *u, struct cf **err)
{
	(void)alloc;
	return g_CFURLResourceIsReachable(u, err) ? url_new(BYTES(u), (size_t)u->n) : NULL;
}
/* From a reference back to a path: the real one, as the filesystem has it. */
static struct cf *g_CFURLCreateFilePathURL(void *alloc, const struct cf *u, struct cf **err)
{
	(void)alloc;
	if (!g_CFURLResourceIsReachable(u, err))
		return NULL;
	char *full = realpath(BYTES(u), NULL);
	struct cf *r = full ? url_new(full, strlen(full)) : url_new(BYTES(u), (size_t)u->n);
	free(full);
	return r;
}
static struct cf *g_CFURLCopyLastPathComponent(const struct cf *u)
{
	const char *slash = strrchr(BYTES(u), '/');
	return cf_new(slash && slash[1] ? slash + 1 : BYTES(u));
}
static struct cf *g_CFURLCreateCopyDeletingLastPathComponent(void *alloc, const struct cf *u)
{
	const char *p = BYTES(u), *slash = strrchr(p, '/');
	(void)alloc;
	return !slash ? url_new(".", 1) : url_new(p, slash == p ? 1 : (size_t)(slash - p));
}
static struct cf *g_CFURLCreateCopyAppendingPathComponent(void *alloc, const struct cf *u,
    const struct cf *name, uint8_t dir)
{
	size_t n = (size_t)(u->n + name->n) + 2;
	char *full = xcalloc(1, n);
	(void)alloc; (void)dir;
	snprintf(full, n, "%s%s%s", BYTES(u), BYTES(u)[u->n - 1] == '/' ? "" : "/", BYTES(name));
	struct cf *r = url_new(full, strlen(full));
	free(full);
	return r;
}
static long g_CFErrorGetCode(struct cf *c) { return c->code; }
static struct cf *g_CFErrorGetDomain(struct cf *c) { return c->domain; }

/* ---- SystemConfiguration: no proxies are set here; programs also check $https_proxy ---- */

static struct cf *g_SCDynamicStoreCreateWithOptions(void) { return cf_make(T_OTHER, 0); }
static struct cf *g_SCDynamicStoreCopyProxies(void *store)
{
	(void)store;
	return g_CFDictionaryCreate(NULL, NULL, NULL, 0, &cb_type, &cb_type);
}

/* ---- Security ---- */

#define SEC_UNIMPLEMENTED	(-4)
#define SEC_PARAM		(-50)
#define SEC_NOT_TRUSTED		(-67843)
#define SEC_NO_TRUST_SETTINGS	(-25263)
#define SEC_NOT_FOUND		(-25300)
#define SEC_NO_KEYCHAIN		(-25307)

static struct cf *g_SecCopyErrorMessageString(int32_t status, void *reserved)
{
	char b[64];
	(void)reserved;
	if (status == SEC_UNIMPLEMENTED)
		return cf_new("PReV doesn't support this");
	if (status == SEC_NOT_FOUND)
		return cf_new("The specified item could not be found in the keychain.");
	snprintf(b, sizeof b, "OSStatus %d", (int)status);
	return cf_new(b);
}
static struct cf *g_CFErrorCopyDescription(struct cf *c)
{
	/* Our own errors carry their text. */
	if (c->info && c->info->type == T_DICT && c->info->n == 1 &&
	    ((struct cf *)c->info->v[1])->type == T_STRING)
		return g_CFRetain(c->info->v[1]);
	return g_SecCopyErrorMessageString((int32_t)c->code, NULL);
}

static struct cf *g_SecCertificateCreateWithData(void *alloc, struct cf *data)
{
	(void)alloc;
	/*
	 * Like macOS, refuse what isn't a certificate. This is only the outer shape,
	 * one DER sequence filling the data around another; checking comes later.
	 */
	const uint8_t *p = data ? (const uint8_t *)data->v : NULL;
	size_t n = data ? (size_t)data->n : 0, len = 0, at = 2;
	if (n < 4 || p[0] != 0x30)
		return NULL;
	if (p[1] < 0x80)
		len = p[1];
	else {
		size_t more = p[1] & 0x7f;
		if (!more || more > 4 || n < 3 + more)
			return NULL;
		while (more--)
			len = len << 8 | p[at++];
	}
	if (len != n - at || !len || p[at] != 0x30)
		return NULL;
	return cf_bytes(T_CERT, data->v, n);
}
static struct cf *g_SecCertificateCopyData(struct cf *c) { return cf_bytes(T_DATA, c->v, (size_t)c->n); }
static struct cf *g_SecCertificateCopySubjectSummary(struct cf *c) { (void)c; return cf_new("certificate"); }

static struct cf *certs_from(const struct der *d, size_t n)
{
	struct cf *a = array_new(n, &cb_type);
	for (size_t i = 0; i < n; i++)
		a->v[a->n++] = cf_bytes(T_CERT, d[i].p, (size_t)d[i].n);
	return a;
}
static struct cf *host_roots(void)
{
	size_t n;
	const struct der *d = trust_roots(&n);
	return certs_from(d, n);
}
/* Domains: 0 user, 1 administrator, 2 system. The host's roots are the system's. */
static int32_t g_SecTrustSettingsCopyCertificates(uint32_t domain, struct cf **out)
{
	*out = NULL;
	if (domain != 2)
		return SEC_NO_TRUST_SETTINGS;
	*out = host_roots();
	return 0;
}
static int32_t g_SecTrustSettingsCopyTrustSettings(struct cf *cert, uint32_t domain, struct cf **out)
{
	(void)cert;
	*out = NULL;
	if (domain != 2)
		return SEC_NOT_FOUND;
	*out = g_CFArrayCreate(NULL, NULL, 0, &cb_type);	/* empty: trusted for everything */
	return 0;
}

/*
 * SecTrust: is this certificate chain genuine? trust.c decides. Whatever goes
 * wrong here, the answer must be no.
 */
/* A single object or an array of them becomes an array we hold a reference to. */
static struct cf *as_array(struct cf *c, bool certs)
{
	if (!c)
		return NULL;
	struct cf *a = c->type == T_ARRAY ? g_CFArrayCreate(NULL, c->v, c->n, &cb_type) :
	    g_CFArrayCreate(NULL, (void **)&c, 1, &cb_type);
	for (long i = 0; certs && i < a->n; i++)
		if (!a->v[i] || ((struct cf *)a->v[i])->type != T_CERT) {
			g_CFRelease(a);
			return NULL;
		}
	return a;
}
static void trust_set(struct cf *t, int slot, struct cf *v)
{
	if (t->v[slot])
		g_CFRelease(t->v[slot]);
	t->v[slot] = v;
	TRUST(t)->done = false;
}
static int32_t g_SecTrustCreateWithCertificates(struct cf *certs, struct cf *policies, struct cf **out)
{
	struct cf *list = as_array(certs, true);
	if (!out || !list || !list->n) {
		if (list)
			g_CFRelease(list);
		return SEC_PARAM;
	}
	struct cf *t = cf_make(T_TRUST, TR_SLOTS * sizeof(void *) + sizeof(struct trust));
	pthread_mutex_init(&TRUST(t)->lock, NULL);
	t->v[TR_CERTS] = list;
	t->v[TR_POLICIES] = as_array(policies, false);
	*out = t;
	return 0;
}
static struct der *ders(struct cf *a, size_t *n)
{
	*n = a ? (size_t)a->n : 0;
	struct der *d = xcalloc(*n + 1, sizeof *d);
	for (size_t i = 0; i < *n; i++) {
		struct cf *c = a->v[i];
		d[i] = (struct der){ (const uint8_t *)c->v, c->n };
	}
	return d;
}
/* Call with the lock held. */
static int trust_evaluate(struct cf *t)
{
	struct trust *s = TRUST(t);
	struct trust_query q = { .anchors_only = t->v[TR_ANCHORS] && s->only, .has_time = s->dated,
	    .time = (int64_t)(s->at + since1970) };
	struct cf *pol = t->v[TR_POLICIES];
	struct der *chain;
	size_t n;

	if (s->done)
		return s->status;
	trust_set(t, TR_CHAIN, NULL);
	struct der *c = ders(t->v[TR_CERTS], &q.ncerts), *a = ders(t->v[TR_ANCHORS], &q.nanchors);
	q.certs = c;
	q.anchors = a;
	s->status = 0;
	/* Every policy must be satisfied; with none, only the chain is checked. */
	for (long i = 0; !s->status && i < (pol ? pol->n : 1); i++) {
		struct cf *p = pol ? pol->v[i] : NULL;
		q.host = p && p->domain ? BYTES(p->domain) : NULL;
		q.usage = !p || !p->code ? NULL : p->code == 1 ? "ssl_server" : "ssl_client";
		if (p && p->domain && strlen(BYTES(p->domain)) != (size_t)p->domain->n) {
			s->status = SEC_NOT_TRUSTED;	/* a NUL inside the name */
			strcpy(s->why, "invalid host name");
			break;
		}
		s->status = trust_check(&q, &chain, &n, s->why);
		if (!s->status && !t->v[TR_CHAIN])
			t->v[TR_CHAIN] = certs_from(chain, n);
		trust_chain_free(chain, n);
	}
	if (!s->status && !t->v[TR_CHAIN]) {	/* an empty list of policies */
		s->status = SEC_NOT_TRUSTED;
		strcpy(s->why, "nothing to check the certificate for");
	}
	if (s->status)
		dbg("certificate refused: %s", s->why);
	free(c);
	free(a);
	s->done = true;
	return s->status;
}
static uint8_t g_SecTrustEvaluateWithError(struct cf *t, struct cf **err)
{
	if (err)
		*err = NULL;
	pthread_mutex_lock(&TRUST(t)->lock);
	int st = trust_evaluate(t);
	if (st && err) {
		struct cf *key = cf_new("NSLocalizedDescription"), *text = cf_new(TRUST(t)->why);
		struct cf *info = g_CFDictionaryCreate(NULL, (void **)&key, (void **)&text, 1, &cb_type, &cb_type);
		*err = g_CFErrorCreate(NULL, kCFErrorDomainOSStatus, st, info);
		g_CFRelease(key);
		g_CFRelease(text);
		g_CFRelease(info);
	}
	pthread_mutex_unlock(&TRUST(t)->lock);
	return st == 0;
}
static int32_t g_SecTrustEvaluate(struct cf *t, uint32_t *result)
{
	pthread_mutex_lock(&TRUST(t)->lock);
	int st = trust_evaluate(t);
	pthread_mutex_unlock(&TRUST(t)->lock);
	if (result)
		*result = st ? 5 : 4;	/* RecoverableTrustFailure, Unspecified (meaning fine) */
	return result ? 0 : SEC_PARAM;
}
/* The verified chain, or just what was passed in if there isn't one. */
static struct cf *g_SecTrustCopyCertificateChain(struct cf *t)
{
	pthread_mutex_lock(&TRUST(t)->lock);
	struct cf *c = trust_evaluate(t) ? t->v[TR_CERTS] : t->v[TR_CHAIN];
	g_CFRetain(c);
	pthread_mutex_unlock(&TRUST(t)->lock);
	return c;
}
static long g_SecTrustGetCertificateCount(struct cf *t)
{
	struct cf *c = g_SecTrustCopyCertificateChain(t);
	long n = c->n;
	g_CFRelease(c);
	return n;
}
static void *g_SecTrustGetCertificateAtIndex(struct cf *t, long i)
{
	struct cf *c = g_SecTrustCopyCertificateChain(t);
	void *v = g_CFArrayGetValueAtIndex(c, i);	/* the trust object keeps it alive */
	g_CFRelease(c);
	return v;
}

#define T_LOCK(t) pthread_mutex_lock(&TRUST(t)->lock)
#define T_UNLOCK(t) pthread_mutex_unlock(&TRUST(t)->lock)
static struct cf *policy(long usage, struct cf *host)
{
	struct cf *p = cf_make(T_POLICY, 0);
	p->code = usage;
	p->domain = host ? g_CFRetain(host) : NULL;
	return p;
}
static struct cf *g_SecPolicyCreateSSL(uint8_t server, struct cf *host) { return policy(server ? 1 : 2, host); }
static struct cf *g_SecPolicyCreateBasicX509(void) { return policy(0, NULL); }
static int32_t g_SecTrustSetPolicies(struct cf *t, struct cf *policies)
{
	if (!policies)
		return SEC_PARAM;
	T_LOCK(t);
	trust_set(t, TR_POLICIES, as_array(policies, false));
	T_UNLOCK(t);
	return 0;
}
static int32_t g_SecTrustSetAnchorCertificates(struct cf *t, struct cf *anchors)
{
	struct cf *list = as_array(anchors, true);
	if (anchors && !list)
		return SEC_PARAM;
	T_LOCK(t);
	trust_set(t, TR_ANCHORS, list);
	TRUST(t)->only = list != NULL;
	T_UNLOCK(t);
	return 0;
}
static int32_t g_SecTrustSetAnchorCertificatesOnly(struct cf *t, uint8_t only)
{
	T_LOCK(t);
	TRUST(t)->only = only;
	TRUST(t)->done = false;
	T_UNLOCK(t);
	return 0;
}
static int32_t g_SecTrustSetVerifyDate(struct cf *t, struct cf *date)
{
	if (!date || date->type != T_DATE)
		return SEC_PARAM;
	T_LOCK(t);
	TRUST(t)->at = date->d;
	TRUST(t)->dated = true;
	TRUST(t)->done = false;
	T_UNLOCK(t);
	return 0;
}
/* Revocation isn't checked; macOS too carries on when it can't find out. */
static int32_t g_SecTrustSetOCSPResponse(void)
{
	STUB("whether the certificate was revoked won't be checked");
	return 0;
}

/* The keychain: there isn't one. */
static int32_t g_SecKeychainCopyDomainDefault(int domain, void **out)
{
	(void)domain;
	if (out)
		*out = NULL;
	return SEC_NO_KEYCHAIN;
}
static int32_t g_SecKeychainFindGenericPassword(void) { return SEC_NOT_FOUND; }
static int32_t g_SecKeychainAddGenericPassword(void) { return SEC_UNIMPLEMENTED; }
static int32_t g_SecKeychainItemModifyAttributesAndData(void) { return SEC_UNIMPLEMENTED; }
static int32_t g_SecKeychainItemDelete(void) { return SEC_UNIMPLEMENTED; }
static int32_t g_SecKeychainItemFreeContent(void)
{
	STUB("there is no keychain, so nothing to free");
	return 0;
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
static void *g_set_curterm(void *t)
{
	(void)t;
	STUB("terminal descriptions aren't supported");
	return NULL;
}
static int g_del_curterm(void *t)
{
	(void)t;
	STUB("terminal descriptions aren't supported");
	return 0;
}

static struct cf *g_CFStringCreateCopy(void *alloc, struct cf *s)
{
	(void)alloc;
	return cf_bytes(T_STRING, s->v, (size_t)s->n);
}
static struct cf *g_CFUUIDCreateString(void *alloc, struct cf *u)
{
	const uint8_t *b = (const uint8_t *)u->v;
	char s[37];
	(void)alloc;
	snprintf(s, sizeof s, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
	    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
	    b[14], b[15]);
	return cf_new(s);
}

/* ---- for the other files ---- */
struct cf *cf_string(const char *s) { return cf_new(s); }
const char *cf_text(const struct cf *c) { return c && c->type == T_STRING ? (const char *)c->v : NULL; }
struct cf *cf_list(void) { return g_CFArrayCreateMutable(NULL, 0, &cb_type); }
void cf_add(struct cf *list, struct cf *item)
{
	g_CFArrayAppendValue(list, item);
	g_CFRelease(item);
}
long cf_count(const struct cf *l) { return l && l->type == T_ARRAY ? l->n : -1; }
struct cf *cf_at(const struct cf *l, long i) { return l->v[i]; }
struct cf *cf_box(size_t bytes)
{
	struct cf *c = cf_make(T_OTHER, bytes);
	c->refs = -1;
	return c;
}
void *cf_unbox(struct cf *c) { return c->v; }
struct cf *cf_uuid(const uint8_t id[16]) { return cf_bytes(T_UUID, id, 16); }
void cf_release(struct cf *c) { g_CFRelease(c); }

const struct builtin framework_builtins[] = {
	G(CFStringCreateCopy) G(CFUUIDCreateString)
	G(CFRetain) G(CFRelease) G(CFEqual) G(CFGetTypeID) G(CFTimeZoneCopySystem)
	G(CFTimeZoneGetName) G(CFStringGetTypeID) G(CFStringCreateWithBytes)
	G(CFStringCreateWithBytesNoCopy) G(CFStringCreateWithCString) G(CFStringGetLength)
	G(CFStringGetCStringPtr) G(CFStringGetMaximumSizeForEncoding) G(CFStringGetCString)
	G(CFStringGetBytes) G(CFDataGetTypeID) G(CFDataCreate) G(CFDataGetBytePtr)
	G(CFDataGetLength) G(CFArrayGetTypeID) G(CFArrayCreate) G(CFArrayGetCount)
	G(CFArrayGetValueAtIndex) G(CFArrayCreateMutable) G(CFArrayAppendValue) G(CFArrayInsertValueAtIndex)
	G(CFArrayRemoveValueAtIndex) G(CFURLGetTypeID) G(CFURLCreateFromFileSystemRepresentation)
	G(CFURLCreateWithFileSystemPath) G(CFURLCopyFileSystemPath) G(CFURLGetFileSystemRepresentation)
	G(CFURLCopyAbsoluteURL) G(CFURLResourceIsReachable) G(CFURLCreateFileReferenceURL)
	G(CFURLCreateFilePathURL) G(CFURLCopyLastPathComponent) G(CFURLCreateCopyDeletingLastPathComponent)
	G(CFURLCreateCopyAppendingPathComponent)
	G(CFStringCreateExternalRepresentation) G(CFDictionaryGetTypeID) G(CFDictionaryCreate)
	G(CFDictionaryGetValue) G(CFDictionaryGetValueIfPresent) G(CFDictionaryGetCount)
	G(CFBooleanGetTypeID) G(CFBooleanGetValue) G(CFNumberGetTypeID) G(CFNumberCreate)
	G(CFNumberGetValue) G(CFDateGetTypeID) G(CFDateCreate) G(CFDateGetAbsoluteTime)
	G(CFErrorGetTypeID) G(CFErrorCreate) G(CFErrorGetCode) G(CFErrorGetDomain)
	G(CFErrorCopyDescription)
	N("_CFTimeZoneCopyDefault", g_CFTimeZoneCopySystem)
	N("_kCFBooleanTrue", &v_true) N("_kCFBooleanFalse", &v_false)
	N("_kCFAllocatorDefault", &v_default_alloc) N("_kCFAllocatorNull", &v_null_alloc)
	N("_kCFTypeArrayCallBacks", &cb_type) N("_kCFTypeDictionaryKeyCallBacks", &cb_type)
	N("_kCFTypeDictionaryValueCallBacks", &cb_type)
	N("_kCFAbsoluteTimeIntervalSince1970", &since1970)
#define X(name, text) N("_" #name, &name)
	STRINGS(X)
#undef X
	G(SCDynamicStoreCreateWithOptions) G(SCDynamicStoreCopyProxies)
	G(SecRandomCopyBytes) G(SecCopyErrorMessageString) G(SecCertificateGetTypeID)
	G(SecIdentityGetTypeID) G(SecKeyGetTypeID) G(SecCertificateCreateWithData)
	G(SecCertificateCopyData) G(SecCertificateCopySubjectSummary)
	G(SecTrustSettingsCopyCertificates) G(SecTrustSettingsCopyTrustSettings)
	G(SecTrustCreateWithCertificates) G(SecTrustEvaluateWithError) G(SecTrustEvaluate)
	G(SecPolicyCreateSSL) G(SecPolicyCreateBasicX509) G(SecTrustSetPolicies)
	G(SecTrustCopyCertificateChain) G(SecTrustGetCertificateCount)
	G(SecTrustGetCertificateAtIndex) G(SecTrustSetAnchorCertificates)
	G(SecTrustSetAnchorCertificatesOnly) G(SecTrustSetOCSPResponse) G(SecTrustSetVerifyDate)
	G(SecKeychainCopyDomainDefault) G(SecKeychainFindGenericPassword)
	G(SecKeychainAddGenericPassword) G(SecKeychainItemModifyAttributesAndData)
	G(SecKeychainItemDelete) G(SecKeychainItemFreeContent)
	G(setupterm) G(tigetnum) G(set_curterm) G(del_curterm)
	{ NULL, NULL }
};
bool framework_partial(const char *n)
{
	static const char *const names[] = { "CoreFoundation", "CoreServices", "IOKit",
	    "Security",
	    "SystemConfiguration" };
	char full[128];

	for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
		snprintf(full, sizeof full, "/System/Library/Frameworks/%s.framework/Versions/A/%s",
		    names[i], names[i]);
		if (!strcmp(n, full))
			return true;
	}
	return !strcmp(n, "/usr/lib/libncurses.5.4.dylib");
}
