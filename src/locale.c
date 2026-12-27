/*
 * libSystem: the xlocale functions, which take a locale argument. Hosts lack
 * various ones, so each runs the plain function with the locale switched.
 */
#include <errno.h>
#include <locale.h>
#include <nl_types.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#ifdef __FreeBSD__
#include <xlocale.h>
#endif
#include "darwin.h"
#include "prev.h"

/* A guest locale_t is a host locale_t, except that NULL means the C locale. */
static locale_t host_loc(locale_t l)
{
	static locale_t c;
	locale_t v = l ? l : __atomic_load_n(&c, __ATOMIC_ACQUIRE);
	if (v)
		return v;
	v = newlocale(LC_ALL_MASK, "C", (locale_t)0);
	if (!v)
		die("cannot create the C locale");
	__atomic_store_n(&c, v, __ATOMIC_RELEASE);	/* a lost race leaks one, harmlessly */
	return v;
}

#define WITH(type, loc, expr) \
	locale_t was_ = uselocale(host_loc(loc)); \
	type r_ = (expr); \
	uselocale(was_); \
	return r_

static locale_t g_newlocale(int mask, const char *name, locale_t base)
{
	int h = (mask & 1 ? LC_COLLATE_MASK : 0) | (mask & 2 ? LC_CTYPE_MASK : 0) |
	    (mask & 4 ? LC_MESSAGES_MASK : 0) | (mask & 8 ? LC_MONETARY_MASK : 0) |
	    (mask & 16 ? LC_NUMERIC_MASK : 0) | (mask & 32 ? LC_TIME_MASK : 0);
	return newlocale((mask & 63) == 63 ? LC_ALL_MASK : h, name ? name : "C", base);
}
static int g_freelocale(locale_t l)
{
	if (l && l != LC_GLOBAL_LOCALE)
		freelocale(l);
	return 0;
}
static locale_t g_duplocale(locale_t l) { return duplocale(host_loc(l)); }

/* The same as the host's up to the last six members, which are ordered differently. */
struct d_lconv {
	char *s[10], common[8];
	char p_cs, n_cs, p_sep, n_sep, p_sign, n_sign;
};
static struct d_lconv *g_localeconv(void)
{
	static _Thread_local struct d_lconv d;
	const struct lconv *h = localeconv();
	d = (struct d_lconv){
		{ h->decimal_point, h->thousands_sep, h->grouping, h->int_curr_symbol,
		  h->currency_symbol, h->mon_decimal_point, h->mon_thousands_sep,
		  h->mon_grouping, h->positive_sign, h->negative_sign },
		{ h->int_frac_digits, h->frac_digits, h->p_cs_precedes, h->p_sep_by_space,
		  h->n_cs_precedes, h->n_sep_by_space, h->p_sign_posn, h->n_sign_posn },
		h->int_p_cs_precedes, h->int_n_cs_precedes, h->int_p_sep_by_space,
		h->int_n_sep_by_space, h->int_p_sign_posn, h->int_n_sign_posn
	};
	return &d;
}
static struct d_lconv *g_localeconv_l(locale_t l) { WITH(struct d_lconv *, l, g_localeconv()); }

static int g____mb_cur_max_l(locale_t l) { WITH(int, l, (int)MB_CUR_MAX); }
static int g___maskrune_l(int32_t c, unsigned long f, locale_t l) { WITH(int, l, maskrune(c, f)); }
static int32_t g____tolower_l(int32_t c, locale_t l) { WITH(int32_t, l, (int32_t)towlower((wint_t)c)); }
static int32_t g____toupper_l(int32_t c, locale_t l) { WITH(int32_t, l, (int32_t)towupper((wint_t)c)); }

static int g_vsnprintf_l(char *b, size_t n, locale_t l, const char *f, va_list ap)
{
	WITH(int, l, vsnprintf(b, n, f, ap));
}
static int g_vasprintf_l(char **b, locale_t l, const char *f, va_list ap)
{
	WITH(int, l, vasprintf(b, f, ap));
}
static int g_vsscanf_l(const char *s, locale_t l, const char *f, va_list ap)
{
	WITH(int, l, vsscanf(s, f, ap));
}
#define VARIADIC(name, params, last, call) \
static int name params \
{ \
	va_list ap; \
	va_start(ap, last); \
	int r = call; \
	va_end(ap); \
	return r; \
}
VARIADIC(g_snprintf_l, (char *b, size_t n, locale_t l, const char *f, ...), f, g_vsnprintf_l(b, n, l, f, ap))
VARIADIC(g_asprintf_l, (char **b, locale_t l, const char *f, ...), f, g_vasprintf_l(b, l, f, ap))
VARIADIC(g_sscanf_l, (const char *s, locale_t l, const char *f, ...), f, g_vsscanf_l(s, l, f, ap))

static double g_strtod_l(const char *s, char **e, locale_t l) { WITH(double, l, strtod(s, e)); }
static float g_strtof_l(const char *s, char **e, locale_t l) { WITH(float, l, strtof(s, e)); }
static long double g_strtold_l(const char *s, char **e, locale_t l) { WITH(long double, l, strtold(s, e)); }
static long long g_strtoll_l(const char *s, char **e, int b, locale_t l) { WITH(long long, l, strtoll(s, e, b)); }
static unsigned long long g_strtoull_l(const char *s, char **e, int b, locale_t l)
{
	WITH(unsigned long long, l, strtoull(s, e, b));
}
static int g_strcoll_l(const char *a, const char *b, locale_t l) { WITH(int, l, strcoll(a, b)); }
static size_t g_strxfrm_l(char *d, const char *s, size_t n, locale_t l) { WITH(size_t, l, strxfrm(d, s, n)); }
static size_t g_strftime_l(char *b, size_t n, const char *f, const struct tm *t, locale_t l)
{
	WITH(size_t, l, strftime(b, n, f, t));
}
static int g_wcscoll_l(const wchar_t *a, const wchar_t *b, locale_t l) { WITH(int, l, wcscoll(a, b)); }
static size_t g_wcsxfrm_l(wchar_t *d, const wchar_t *s, size_t n, locale_t l) { WITH(size_t, l, wcsxfrm(d, s, n)); }

static wint_t g_btowc_l(int c, locale_t l) { WITH(wint_t, l, btowc(c)); }
static int g_wctob_l(wint_t c, locale_t l) { WITH(int, l, wctob(c)); }
static int g_mbtowc_l(wchar_t *w, const char *s, size_t n, locale_t l) { WITH(int, l, mbtowc(w, s, n)); }
static size_t g_mbrlen_l(const char *s, size_t n, mbstate_t *m, locale_t l) { WITH(size_t, l, mbrlen(s, n, m)); }
static size_t g_mbrtowc_l(wchar_t *w, const char *s, size_t n, mbstate_t *m, locale_t l)
{
	WITH(size_t, l, mbrtowc(w, s, n, m));
}
static size_t g_wcrtomb_l(char *s, wchar_t w, mbstate_t *m, locale_t l) { WITH(size_t, l, wcrtomb(s, w, m)); }
static size_t g_mbsrtowcs_l(wchar_t *d, const char **s, size_t n, mbstate_t *m, locale_t l)
{
	WITH(size_t, l, mbsrtowcs(d, s, n, m));
}
static size_t g_mbsnrtowcs_l(wchar_t *d, const char **s, size_t k, size_t n, mbstate_t *m, locale_t l)
{
	WITH(size_t, l, mbsnrtowcs(d, s, k, n, m));
}
static size_t g_wcsnrtombs_l(char *d, const wchar_t **s, size_t k, size_t n, mbstate_t *m, locale_t l)
{
	WITH(size_t, l, wcsnrtombs(d, s, k, n, m));
}

const struct builtin locale_builtins[] = {
	F(uselocale) F(catopen) F(catgets) F(catclose)
	F(getwc) F(ungetwc) F(putwc) F(swprintf) F(vswprintf) F(fwprintf) F(wprintf) F(fwide)
	F(wcscoll) F(wcsxfrm) F(wcstod) F(wcstof) F(wcstold) F(wcstoll) F(wcstoul) F(wcstoull)
	F(wcsstr) F(wcsncat) F(wcsspn) F(wcscspn) F(wcspbrk) F(wcstok) F(wcsnlen) F(wcsdup)
	F(mbsnrtowcs) F(wcsnrtombs) F(wcsftime)
	G(newlocale) G(freelocale) G(duplocale) G(localeconv) G(localeconv_l) G(___mb_cur_max_l)
	G(__maskrune_l) G(___tolower_l) G(___toupper_l) G(vsnprintf_l) G(vasprintf_l) G(vsscanf_l)
	G(snprintf_l) G(asprintf_l) G(sscanf_l) G(strtod_l) G(strtof_l) G(strtold_l) G(strtoll_l)
	G(strtoull_l) G(strcoll_l) G(strxfrm_l) G(strftime_l) G(wcscoll_l) G(wcsxfrm_l) G(btowc_l)
	G(wctob_l) G(mbtowc_l) G(mbrlen_l) G(mbrtowc_l) G(wcrtomb_l) G(mbsrtowcs_l)
	G(mbsnrtowcs_l) G(wcsnrtombs_l)
	{ NULL, NULL }
};
