/* ctype (inlined table lookups), strings, wide characters, getopt, qsort_r, maths. */
#include "check.h"
#include <ctype.h>
#include <locale.h>
#include <math.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
static int cmp(void *ctx, const void *a, const void *b)
{
	return *(int *)ctx * (*(const int *)a - *(const int *)b);
}
static __attribute__((noinline)) int big(int n)
{
	volatile char b[70000];
	b[0] = b[69999] = (char)n;
	return b[0] + b[69999];
}
int main(void)
{
	for (int i = 0; i < 128; i++) {
		CHECK(!!isdigit(i) == (i >= '0' && i <= '9'));
		CHECK(!!isupper(i) == (i >= 'A' && i <= 'Z'));
		CHECK(!!isspace(i) == (i == ' ' || (i >= 9 && i <= 13)));
		CHECK(!!isprint(i) == (i >= 32 && i < 127));
		CHECK(toupper(i) == (i >= 'a' && i <= 'z' ? i - 32 : i));
	}
	CHECK(!isalpha(EOF) && digittoint('f') == 15);
	char b[8];
	CHECK(strlcpy(b, "0123456789", sizeof b) == 10 && !strcmp(b, "0123456"));
	CHECK(strnstr("hello world", "wor", 8) == NULL && strnstr("hello world", "wor", 9));
	int v[] = { 3, 1, 2 }, sign = -1;
	qsort_r(v, 3, sizeof *v, &sign, cmp);
	CHECK(v[0] == 3 && v[1] == 2 && v[2] == 1);
	char *av[] = { "x", "-a", "-b", "val", "stop", "-a", NULL };
	int ch, na = 0;
	while ((ch = getopt(6, av, "ab:")) != -1)
		if (ch == 'a')
			na++;
		else
			CHECK(ch == 'b' && !strcmp(optarg, "val"));
	CHECK(na == 1 && optind == 4);
	optreset = 1;
	optind = 1;
	CHECK(getopt(6, av, "ab:") == 'a');
	setlocale(LC_ALL, "C.UTF-8");
	wchar_t w;
	mbstate_t ms;
	memset(&ms, 0, sizeof ms);
	CHECK(mbrtowc(&w, "é", 2, &ms) == 2 && w == 0xe9);
	time_t t = 86400;
	struct tm tm;
	gmtime_r(&t, &tm);
	CHECK(strftime(b, sizeof b, "%y%m%d", &tm) == 6 && !strcmp(b, "700102"));
	volatile double x = 0.5;
	CHECK(fabs(sin(x) * sin(x) + cos(x) * cos(x) - 1) < 1e-15 && isnan(sqrt(-x)) && !isinf(x));
	CHECK(big(3) == 6);
	puts("ok");
	return 0;
}
