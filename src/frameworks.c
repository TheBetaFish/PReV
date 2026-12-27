/*
 * The parts of Apple's frameworks that command-line programs pull in through
 * common libraries: basic CoreFoundation values, the time zone name, proxy
 * settings (SystemConfiguration), random bytes and the list of trusted root
 * certificates (Security), and "does this terminal do colour" (ncurses).
 * A program that needs anything else from these is refused when it's loaded.
 */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "darwin.h"
#include "prev.h"

/* ---- CoreFoundation ---- */

enum { T_STRING = 7, T_NULL = 16, T_DICT = 18, T_ARRAY = 19, T_DATA = 20, T_BOOLEAN = 21,
    T_NUMBER = 22, T_ERROR = 27, T_DATE = 42, T_TIMEZONE = 43, T_OTHER = 100, T_CERT, T_TRUST,
    T_IDENTITY, T_KEY };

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
		struct { release_fn release, release_value; equal_fn equal; };
		struct { struct cf *domain, *info; long code; };
	};
	bool real;		/* a number that holds .d */
	void *v[];		/* elements (keys, then values), or bytes */
};
#define BYTES(c) ((char *)(c)->v)

static struct cf *cf_make(int type, size_t bytes)
{
	struct cf *c = xcalloc(1, sizeof *c + bytes + 1);
	c->refs = 1;
	c->type = type;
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
	if (c->type == T_ERROR) {
		g_CFRelease(c->domain);
		if (c->info)
			g_CFRelease(c->info);
	}
	free(c);
}
static uint8_t g_CFEqual(const struct cf *a, const struct cf *b)
{
	if (a == b)
		return 1;
	if (!a || !b || a->type != b->type)
		return 0;
	switch (a->type) {
	case T_STRING: case T_TIMEZONE: case T_DATA: case T_CERT:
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
static const void *g_CFDataGetBytePtr(struct cf *c) { return c->v; }
static long g_CFDataGetLength(struct cf *c) { return c->n; }

static struct cf *g_CFArrayCreate(void *alloc, void **v, long n, const struct callbacks *cb)
{
	(void)alloc;
	if (n < 0 || n > LONG_MAX / 64)
		return NULL;
	struct cf *c = cf_make(T_ARRAY, (size_t)n * sizeof *v);
	c->n = n;
	c->release = cb ? cb->release : NULL;
	c->equal = cb ? cb->equal : NULL;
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
#define SEC_NO_TRUST_SETTINGS	(-25263)
#define SEC_NOT_FOUND		(-25300)
#define SEC_NO_KEYCHAIN		(-25307)

static struct cf *g_SecCopyErrorMessageString(int32_t status, void *reserved)
{
	char b[64];
	(void)reserved;
	if (status == SEC_UNIMPLEMENTED)
		return cf_new("PReV can't check certificates the macOS way");
	if (status == SEC_NOT_FOUND)
		return cf_new("The specified item could not be found in the keychain.");
	snprintf(b, sizeof b, "OSStatus %d", (int)status);
	return cf_new(b);
}
static struct cf *g_CFErrorCopyDescription(struct cf *c)
{
	return g_SecCopyErrorMessageString((int32_t)c->code, NULL);
}

static struct cf *g_SecCertificateCreateWithData(void *alloc, struct cf *data)
{
	(void)alloc;
	return data && data->n ? cf_bytes(T_CERT, data->v, (size_t)data->n) : NULL;
}
static struct cf *g_SecCertificateCopyData(struct cf *c) { return cf_bytes(T_DATA, c->v, (size_t)c->n); }
static struct cf *g_SecCertificateCopySubjectSummary(struct cf *c) { (void)c; return cf_new("certificate"); }

/* The host's trusted roots, a PEM file, as an array of certificates. */
static struct cf *host_roots(void)
{
	static const char *const paths[] = { "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem",
	    "/etc/pki/tls/certs/ca-bundle.crt", "/usr/local/etc/ssl/cert.pem" };
	struct cf **list = NULL, *array;
	size_t n = 0, cap = 0, used = 0;
	char line[256];
	uint8_t *der = NULL;
	uint32_t bits = 0;
	int have = 0;
	FILE *f = NULL;

	for (size_t i = 0; !f && i < sizeof paths / sizeof paths[0]; i++)
		f = fopen(paths[i], "re");
	while (f && fgets(line, sizeof line, f)) {
		if (!strncmp(line, "-----BEGIN CERTIFICATE", 22)) {
			if (!der)
				der = xcalloc(1, 65536);
			used = 1;	/* der[0] is unused, so 1 means "inside, empty" */
			bits = 0;
			have = 0;
		} else if (!strncmp(line, "-----END", 8)) {
			if (used > 1) {
				if (n == cap) {
					cap = cap ? cap * 2 : 256;
					struct cf **bigger = realloc(list, cap * sizeof *list);
					if (!bigger)
						break;
					list = bigger;
				}
				list[n++] = cf_bytes(T_CERT, der + 1, used - 1);
			}
			used = 0;
		} else if (used) {
			static const char abc[] =
			    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
			for (char *p = line; *p; p++) {
				const char *q = strchr(abc, *p);
				if (!q)
					continue;
				bits = bits << 6 | (uint32_t)(q - abc);
				if ((have += 6) >= 8) {
					have -= 8;
					if (used < 65536)
						der[used++] = (uint8_t)(bits >> have);
				}
			}
		}
	}
	if (f)
		fclose(f);
	array = g_CFArrayCreate(NULL, (void **)list, (long)n, &cb_type);
	for (size_t i = 0; i < n; i++)
		g_CFRelease(list[i]);
	free(list);
	free(der);
	return array;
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
 * Asking macOS itself whether a certificate chain is good. We can't tell, so
 * the answer is always no. Never make any of these succeed without a real check.
 */
static int32_t g_SecTrustCreateWithCertificates(void *certs, void *policies, struct cf **out)
{
	(void)certs; (void)policies;
	if (!out)
		return SEC_PARAM;
	*out = cf_make(T_TRUST, 0);
	return 0;
}
static void trust_warning(void)
{
	static int once;
	if (!__atomic_exchange_n(&once, 1, __ATOMIC_RELAXED))
		fprintf(stderr, "prev: this program asks macOS to check certificates, which isn't "
		    "supported yet, so its secure connections will fail\n");
}
static uint8_t g_SecTrustEvaluateWithError(void *trust, struct cf **err)
{
	(void)trust;
	trust_warning();
	if (err)
		*err = g_CFErrorCreate(NULL, kCFErrorDomainOSStatus, SEC_UNIMPLEMENTED, NULL);
	return 0;
}
static int32_t g_SecTrustEvaluate(void *trust, uint32_t *result)
{
	(void)trust;
	trust_warning();
	if (result)
		*result = 5;		/* kSecTrustResultRecoverableTrustFailure */
	return SEC_UNIMPLEMENTED;
}
static struct cf *g_SecPolicyCreateSSL(uint8_t server, void *host)
{
	(void)server; (void)host;
	return cf_make(T_OTHER, 0);
}
static int32_t g_SecTrustSetAnchorCertificates(void) { return 0; }
static int32_t g_SecTrustSetAnchorCertificatesOnly(void) { return 0; }
static int32_t g_SecTrustSetOCSPResponse(void) { return 0; }
static int32_t g_SecTrustSetVerifyDate(void) { return 0; }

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
static int32_t g_SecKeychainItemFreeContent(void) { return 0; }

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
	G(CFRetain) G(CFRelease) G(CFEqual) G(CFGetTypeID) G(CFTimeZoneCopySystem)
	G(CFTimeZoneGetName) G(CFStringGetTypeID) G(CFStringCreateWithBytes)
	G(CFStringCreateWithBytesNoCopy) G(CFStringCreateWithCString) G(CFStringGetLength)
	G(CFStringGetCStringPtr) G(CFStringGetMaximumSizeForEncoding) G(CFStringGetCString)
	G(CFStringGetBytes) G(CFDataGetTypeID) G(CFDataCreate) G(CFDataGetBytePtr)
	G(CFDataGetLength) G(CFArrayGetTypeID) G(CFArrayCreate) G(CFArrayGetCount)
	G(CFArrayGetValueAtIndex) G(CFDictionaryGetTypeID) G(CFDictionaryCreate)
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
	G(SecPolicyCreateSSL) G(SecTrustSetAnchorCertificates)
	G(SecTrustSetAnchorCertificatesOnly) G(SecTrustSetOCSPResponse) G(SecTrustSetVerifyDate)
	G(SecKeychainCopyDomainDefault) G(SecKeychainFindGenericPassword)
	G(SecKeychainAddGenericPassword) G(SecKeychainItemModifyAttributesAndData)
	G(SecKeychainItemDelete) G(SecKeychainItemFreeContent)
	G(setupterm) G(tigetnum) G(set_curterm) G(del_curterm)
	{ NULL, NULL }
};
bool framework_partial(const char *n)
{
	static const char *const names[] = { "CoreFoundation", "Security", "SystemConfiguration" };
	char full[128];

	for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
		snprintf(full, sizeof full, "/System/Library/Frameworks/%s.framework/Versions/A/%s",
		    names[i], names[i]);
		if (!strcmp(n, full))
			return true;
	}
	return !strcmp(n, "/usr/lib/libncurses.5.4.dylib");
}
