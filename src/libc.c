/* libSystem: stdio, strings, ctype, maths and errno. */
#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <fnmatch.h>
#include <getopt.h>
#include <inttypes.h>
#include <langinfo.h>
#include <libgen.h>
#include <locale.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>
#ifdef __FreeBSD__
#include <malloc_np.h>
#else
#include <malloc.h>
#endif
#include "darwin.h"
#include "prev.h"

/* ---- errno ---- */

/*
 * Guest code reaches errno only through __error(), so that is where host
 * values are translated: a nonzero host errno is news since the last look,
 * and is moved into the guest's variable. Functions passed straight through
 * to the host therefore need no errno handling of their own.
 */
static _Thread_local int guest_errno;

static int *g___error(void)
{
	if (errno) {
		guest_errno = errno_to_darwin(errno);
		errno = 0;
	}
	return &guest_errno;
}
static void errno_for_host(void) { errno = errno_to_host(*g___error()); }

static void g_perror(const char *s)
{
	errno_for_host();
	perror(s);
}
static char *g_strerror(int d) { return strerror(errno_to_host(d)); }
static int g_strerror_r(int d, char *b, size_t n)
{
	int len = snprintf(b, n, "%s", strerror(errno_to_host(d)));
	return len >= 0 && (size_t)len < n ? 0 : 34;
}
static void g_vwarn(const char *f, va_list ap) { errno_for_host(); vwarn(f, ap); }
static void g_verr(int c, const char *f, va_list ap) { errno_for_host(); verr(c, f, ap); }
static void g_warn(const char *f, ...)
{
	va_list ap;
	va_start(ap, f);
	g_vwarn(f, ap);
	va_end(ap);
}
static void g_err(int c, const char *f, ...)
{
	va_list ap;
	va_start(ap, f);
	g_verr(c, f, ap);
	va_end(ap);
}

/* ---- program ---- */

static const char *progname = "";
static const char *g_getprogname(void) { return progname; }
static void set_progname(const char *n)
{
	const char *s = strrchr(n, '/');
	progname = s ? s + 1 : n;
#ifdef __FreeBSD__
	setprogname(progname);
#else
	program_invocation_short_name = (char *)progname;
	program_invocation_name = (char *)n;
#endif
}
static void g___assert_rtn(const char *fn, const char *file, int line, const char *expr)
{
	fflush(stdout);
	fprintf(stderr, "Assertion failed: (%s), function %s, file %s, line %d.\n",
	    expr, fn, file, line);
	abort();
}
static uint64_t stack_guard;
static void g___stack_chk_fail(void) { die("stack buffer overflow detected in the program"); }
static void chk_fail(void) { die("buffer overflow detected in the program"); }

int __cxa_atexit(void (*)(void *), void *, void *);

#ifdef __FreeBSD__
#define optreset_var optreset
#else
static int optreset_var;
#endif
static int g_getopt(int argc, char *const argv[], const char *opts)
{
#ifdef __FreeBSD__
	return getopt(argc, argv, opts);
#else
	char b[512];		/* "+": like BSD, stop at the first non-option */
	if ((size_t)snprintf(b, sizeof b, "+%s", opts) >= sizeof b)
		die("getopt: option string too long");
	if (optreset_var) {
		optreset_var = 0;
		optind = 0;
	}
	return getopt(argc, argv, b);
#endif
}

/* ---- ctype ---- */

#define CT_A 0x100u
#define CT_C 0x200u
#define CT_D 0x400u
#define CT_G 0x800u
#define CT_L 0x1000u
#define CT_P 0x2000u
#define CT_S 0x4000u
#define CT_U 0x8000u
#define CT_X 0x10000u
#define CT_B 0x20000u
#define CT_R 0x40000u

static struct {
	char magic[8], encoding[32];
	void *sgetrune, *sputrune;
	int32_t invalid;
	uint32_t type[256];
	int32_t lower[256], upper[256];
	struct { int32_t n; void *ranges; } ext[3];
	void *variable;
	int32_t variable_len, ncharclasses;
	void *charclasses;
} rune = { .magic = "RuneMagA", .encoding = "NONE", .invalid = 0xfffd };
static void *current_rune = &rune;

static uint32_t wide_mask(wint_t c)
{
	return (iswalpha(c) ? CT_A : 0) | (iswcntrl(c) ? CT_C : 0) | (iswdigit(c) ? CT_D : 0) |
	    (iswgraph(c) ? CT_G : 0) | (iswlower(c) ? CT_L : 0) | (iswpunct(c) ? CT_P : 0) |
	    (iswspace(c) ? CT_S : 0) | (iswupper(c) ? CT_U : 0) | (iswxdigit(c) ? CT_X : 0) |
	    (iswblank(c) ? CT_B : 0) | (iswprint(c) ? CT_R : 0);
}
int maskrune(int32_t c, unsigned long f)
{
	if (c < 0)
		return 0;
	return (int)((c < 128 ? rune.type[c] : wide_mask((wint_t)c)) & f);
}
static int32_t g___tolower(int32_t c) { return (int32_t)towlower((wint_t)c); }
static int32_t g___toupper(int32_t c) { return (int32_t)towupper((wint_t)c); }
static int g___mb_cur_max(void) { return (int)MB_CUR_MAX; }

static char *g_setlocale(int cat, const char *l)
{
	static const int m[] = { LC_ALL, LC_COLLATE, LC_CTYPE, LC_MONETARY, LC_NUMERIC,
	    LC_TIME, LC_MESSAGES };
	return cat < 0 || cat > 6 ? NULL : setlocale(m[cat], l);
}
static char *g_nl_langinfo(int item)
{
	return item == 0 ? nl_langinfo(CODESET) : (char *)"";
}

/* ---- strings and memory ---- */

static size_t g_strlcpy(char *d, const char *s, size_t n)
{
	size_t l = strlen(s);
	if (n) {
		size_t c = l < n ? l : n - 1;
		memcpy(d, s, c);
		d[c] = 0;
	}
	return l;
}
static size_t g_strlcat(char *d, const char *s, size_t n)
{
	size_t l = strnlen(d, n);
	return l == n ? n + strlen(s) : l + g_strlcpy(d + l, s, n - l);
}
static char *g_strnstr(const char *h, const char *n, size_t len)
{
	size_t l = strlen(n);
	for (; l <= len && (*h || !l); h++, len--)
		if (!strncmp(h, n, l))
			return (char *)h;
	return NULL;
}
static void g_bzero(void *p, size_t n) { memset(p, 0, n); }
static int g_memset_s(void *p, size_t max, int c, size_t n)
{
	volatile unsigned char *b = p;
	for (size_t i = 0; i < n && i < max; i++)
		b[i] = (unsigned char)c;
	return n > max ? 84 : 0;
}
#define PATTERN(w) \
static void g_memset_pattern##w(void *d, const void *pat, size_t n) \
{ \
	char *p = d; \
	for (; n >= w; n -= w, p += w) \
		memcpy(p, pat, w); \
	memcpy(p, pat, n); \
}
PATTERN(4) PATTERN(8) PATTERN(16)

static void *g_reallocf(void *p, size_t n)
{
	void *q = realloc(p, n);
	if (!q && n)
		free(p);
	return q;
}
static size_t g_malloc_size(const void *p) { return malloc_usable_size((void *)p); }
static size_t g_malloc_good_size(size_t n) { return (n + 15) & ~(size_t)15; }

/* BSD argument order: the context comes before the comparator. */
struct qs { void *ctx; int (*cmp)(void *, const void *, const void *); };
static int qs_cmp(const void *a, const void *b, void *p)
{
	struct qs *q = p;
	return q->cmp(q->ctx, a, b);
}
static void g_qsort_r(void *b, size_t n, size_t w, void *ctx,
    int (*cmp)(void *, const void *, const void *))
{
	struct qs q = { ctx, cmp };
	qsort_r(b, n, w, qs_cmp, &q);
}

/* _FORTIFY_SOURCE entry points; `o` is the destination's size. */
#define ROOM(n, o) do { if ((n) > (o)) chk_fail(); } while (0)
static void *g___memcpy_chk(void *d, const void *s, size_t n, size_t o) { ROOM(n, o); return memcpy(d, s, n); }
static void *g___memmove_chk(void *d, const void *s, size_t n, size_t o) { ROOM(n, o); return memmove(d, s, n); }
static void *g___memset_chk(void *d, int c, size_t n, size_t o) { ROOM(n, o); return memset(d, c, n); }
static char *g___strcpy_chk(char *d, const char *s, size_t o) { ROOM(strlen(s) + 1, o); return strcpy(d, s); }
static char *g___stpcpy_chk(char *d, const char *s, size_t o) { ROOM(strlen(s) + 1, o); return stpcpy(d, s); }
static char *g___strncpy_chk(char *d, const char *s, size_t n, size_t o) { ROOM(n, o); return strncpy(d, s, n); }
static size_t g___strlcpy_chk(char *d, const char *s, size_t n, size_t o) { ROOM(n, o); return g_strlcpy(d, s, n); }
static size_t g___strlcat_chk(char *d, const char *s, size_t n, size_t o) { ROOM(n, o); return g_strlcat(d, s, n); }
static char *g___strcat_chk(char *d, const char *s, size_t o)
{
	ROOM(strlen(d) + strlen(s) + 1, o);
	return strcat(d, s);
}
static char *g___strncat_chk(char *d, const char *s, size_t n, size_t o)
{
	ROOM(strlen(d) + strnlen(s, n) + 1, o);
	return strncat(d, s, n);
}
static int g___vsnprintf_chk(char *d, size_t n, int fl, size_t o, const char *f, va_list ap)
{
	(void)fl;
	ROOM(n, o);
	return vsnprintf(d, n, f, ap);
}
static int g___vsprintf_chk(char *d, int fl, size_t o, const char *f, va_list ap)
{
	(void)fl;
	int r = vsnprintf(d, o > INT32_MAX ? INT32_MAX : o, f, ap);
	if (r >= 0)
		ROOM((size_t)r + 1, o);
	return r;
}
static int g___snprintf_chk(char *d, size_t n, int fl, size_t o, const char *f, ...)
{
	va_list ap;
	va_start(ap, f);
	int r = g___vsnprintf_chk(d, n, fl, o, f, ap);
	va_end(ap);
	return r;
}
static int g___sprintf_chk(char *d, int fl, size_t o, const char *f, ...)
{
	va_list ap;
	va_start(ap, f);
	int r = g___vsprintf_chk(d, fl, o, f, ap);
	va_end(ap);
	return r;
}

/* ---- stdio ---- */

static char *g_fgetln(FILE *f, size_t *len)
{
	static _Thread_local char *line;
	static _Thread_local size_t cap;
	ssize_t n = getline(&line, &cap, f);
	*len = n > 0 ? (size_t)n : 0;
	return n > 0 ? line : NULL;
}

/* ---- random and maths ---- */

static uint32_t g_arc4random(void)
{
	uint32_t v;
	if (getentropy(&v, 4))
		die("getentropy failed");
	return v;
}
static void g_arc4random_buf(void *p, size_t n)
{
	for (char *b = p; n; ) {
		size_t c = n > 256 ? 256 : n;
		if (getentropy(b, c))
			die("getentropy failed");
		b += c;
		n -= c;
	}
}
static uint32_t g_arc4random_uniform(uint32_t n)
{
	uint32_t v, min = n ? -n % n : 0;
	if (n < 2)
		return 0;
	do
		v = g_arc4random();
	while (v < min);
	return v % n;
}

struct dd { double s, c; };
struct ff { float s, c; };
static struct dd g___sincos_stret(double x) { return (struct dd){ sin(x), cos(x) }; }
static struct ff g___sincosf_stret(float x) { return (struct ff){ sinf(x), cosf(x) }; }
static double g___exp10(double x) { return pow(10, x); }
static float g___exp10f(float x) { return powf(10, x); }
static int g___isnand(double x) { return x != x; }
static int g___isinfd(double x) { return __builtin_isinf(x) != 0; }
/* Darwin: 1 nan, 2 inf, 3 zero, 4 normal, 5 subnormal */
static int g___fpclassifyd(double x) { return __builtin_fpclassify(1, 2, 4, 5, 3, x); }
static int g___fpclassifyf(float x) { return __builtin_fpclassify(1, 2, 4, 5, 3, x); }
static int g___signbitd(double x) { return __builtin_signbit(x) != 0; }

/* asm.S */
int g_setjmp(void *), g__setjmp(void *), g_sigsetjmp(void *, int);
void g_longjmp(void *, int), g_chkstk(void);

void libc_init(void)
{
	for (int c = 0; c < 256; c++) {
		rune.lower[c] = rune.upper[c] = c;
		if (c > 127)
			continue;
		rune.type[c] = wide_mask((wint_t)c);
		if (isxdigit(c))	/* the low byte holds the digit's value */
			rune.type[c] |= (uint32_t)(isdigit(c) ? c - '0' : (c | 32) - 'a' + 10);
		rune.lower[c] = tolower(c);
		rune.upper[c] = toupper(c);
	}
	stack_guard = (uint64_t)g_arc4random() << 32 | (g_arc4random() & ~0xffu);
	set_progname(guest_argv[0] ? guest_argv[0] : guest_exe);
}

#define M(n) F(n) { "_" #n "f", (void *)n##f }, { "_" #n "l", (void *)n##l },

const struct builtin libc_builtins[] = {
	/* stdlib */
	F(abort) F(abs) F(atexit) F(atof) F(atoi) F(atol) F(atoll) F(bsearch) F(calloc) F(exit)
	F(free) F(getenv) F(labs) F(llabs) F(malloc) F(posix_memalign) F(putenv) F(qsort)
	F(rand) F(rand_r) F(random) F(realloc) F(realpath) F(setenv) F(srand) F(srandom)
	F(strtod) F(strtof) F(strtol) F(strtold) F(strtoll) F(strtoul) F(strtoull) F(strtoimax)
	F(strtoumax) F(system) F(unsetenv) F(aligned_alloc) F(drand48) F(srand48) F(div) F(ldiv)
	F(__cxa_atexit)
	G(reallocf) G(malloc_size) G(malloc_good_size) G(qsort_r) G(arc4random)
	G(arc4random_buf) G(arc4random_uniform) N("_valloc", valloc)
	/* string */
	F(memccpy) F(memchr) F(memcmp) F(memcpy) F(memmem) F(memmove) F(memset) F(stpcpy)
	F(stpncpy) F(strcasecmp) F(strcat) F(strchr) F(strcmp) F(strcoll) F(strcpy) F(strcspn)
	F(strdup) F(strlen) F(strncasecmp) F(strncat) F(strncmp) F(strncpy) F(strndup) F(strnlen)
	F(strpbrk) F(strrchr) F(strsep) F(strspn) F(strstr) F(strcasestr) F(strtok) F(strtok_r)
	F(strxfrm) F(ffs) F(bcmp) F(index) F(rindex) F(basename) F(dirname) F(fnmatch)
	G(strlcpy) G(strlcat) G(strnstr) G(bzero) G(memset_s) G(memset_pattern4)
	G(memset_pattern8) G(memset_pattern16) G(strerror) G(strerror_r)
	N("___bzero", g_bzero) N("_bcopy", bcopy)
	G(__memcpy_chk) G(__memmove_chk) G(__memset_chk) G(__strcpy_chk) G(__stpcpy_chk)
	G(__strncpy_chk) G(__strlcpy_chk) G(__strlcat_chk) G(__strcat_chk) G(__strncat_chk)
	G(__vsnprintf_chk) G(__vsprintf_chk) G(__snprintf_chk) G(__sprintf_chk)
	/* stdio */
	F(asprintf) F(clearerr) F(dprintf) F(fclose) F(fdopen) F(feof) F(ferror) F(fflush)
	F(fgetc) F(fgets) F(fileno) F(flockfile) F(fopen) F(fprintf) F(fputc) F(fputs) F(fread)
	F(freopen) F(fscanf) F(fseek) F(fseeko) F(ftell) F(ftello) F(funlockfile) F(fwrite)
	F(getc) F(getchar) F(getdelim) F(getline) F(open_memstream) F(fmemopen) F(pclose)
	F(popen) F(printf) F(putc) F(putchar) F(puts) F(remove) F(rewind) F(scanf) F(setbuf)
	F(setvbuf) F(snprintf) F(sprintf) F(sscanf) F(tmpfile) F(ungetc) F(vasprintf) F(vdprintf)
	F(vfprintf) F(vprintf) F(vsnprintf) F(vsprintf) F(vsscanf) F(getc_unlocked)
	F(putc_unlocked) F(setlinebuf)
	G(perror) G(fgetln)
	N("___stdinp", &stdin) N("___stdoutp", &stdout) N("___stderrp", &stderr)
	/* errno, err(3), getopt, startup */
	G(__error) G(err) G(verr) G(warn) G(vwarn) F(errx) F(verrx) F(warnx) F(vwarnx)
	G(getprogname) G(__assert_rtn) G(__stack_chk_fail) G(getopt) F(getopt_long)
	F(getopt_long_only)
	N("_setprogname", set_progname) N("___stack_chk_guard", &stack_guard)
	N("_optarg", &optarg) N("_optind", &optind) N("_opterr", &opterr) N("_optopt", &optopt)
	N("_optreset", &optreset_var)
	N("_setjmp", g_setjmp) N("__setjmp", g__setjmp) N("_sigsetjmp", g_sigsetjmp)
	N("_longjmp", g_longjmp) N("__longjmp", g_longjmp) N("_siglongjmp", g_longjmp)
	N("____chkstk_darwin", g_chkstk)
	/* ctype, locale, wide characters */
	F(isalnum) F(isalpha) F(isblank) F(iscntrl) F(isdigit) F(isgraph) F(islower) F(isprint)
	F(ispunct) F(isspace) F(isupper) F(isxdigit) F(tolower) F(toupper) F(iswalnum)
	F(iswalpha) F(iswblank) F(iswcntrl) F(iswdigit) F(iswgraph) F(iswlower) F(iswprint)
	F(iswpunct) F(iswspace) F(iswupper) F(iswxdigit) F(towlower) F(towupper)
	F(btowc) F(fgetwc) F(fputwc) F(fputws) F(mblen) F(mbrlen) F(mbrtowc) F(mbsinit)
	F(mbsrtowcs) F(mbstowcs) F(mbtowc) F(wcrtomb) F(wcscat) F(wcschr) F(wcscmp) F(wcscpy)
	F(wcslen) F(wcsncmp) F(wcsncpy) F(wcsrchr) F(wcsrtombs) F(wcstol) F(wcstombs) F(wcswidth)
	F(wctob) F(wctomb) F(wcwidth) F(wmemchr) F(wmemcmp) F(wmemcpy) F(wmemmove) F(wmemset)
	N("___maskrune", maskrune) G(__tolower) G(__toupper) G(__mb_cur_max) G(setlocale) G(nl_langinfo)
	N("__DefaultRuneLocale", &rune) N("__CurrentRuneLocale", &current_rune)
	/* time */
	F(asctime) F(asctime_r) F(ctime) F(ctime_r) F(difftime) F(gmtime) F(gmtime_r)
	F(localtime) F(localtime_r) F(mktime) F(strftime) F(strptime) F(time) F(timegm) F(tzset)
	/* maths */
	M(acos) M(acosh) M(asin) M(asinh) M(atan) M(atan2) M(atanh) M(cbrt) M(ceil) M(copysign)
	M(cos) M(cosh) M(erf) M(erfc) M(exp) M(exp2) M(expm1) M(fabs) M(fdim) M(floor) M(fma)
	M(fmax) M(fmin) M(fmod) M(frexp) M(hypot) M(ilogb) M(ldexp) M(lgamma) M(llrint)
	M(llround) M(log) M(log10) M(log1p) M(log2) M(logb) M(lrint) M(lround) M(modf)
	M(nearbyint) M(nextafter) M(nexttoward) M(pow) M(remainder) M(remquo) M(rint) M(round)
	M(scalbln) M(scalbn) M(sin) M(sinh) M(sqrt) M(tan) M(tanh) M(tgamma) M(trunc)
	F(j0) F(j1) F(jn) F(y0) F(y1) F(yn) F(scalb) F(lgamma_r) F(nan) F(nanf)
	G(__sincos_stret) G(__sincosf_stret) G(__exp10) G(__exp10f) G(__isnand) G(__isinfd)
	G(__fpclassifyd) G(__fpclassifyf) G(__signbitd)
	{ NULL, NULL }
};
