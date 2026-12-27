/* makecontext and friends. */
#define _XOPEN_SOURCE 600
#include <signal.h>
#include <ucontext.h>
#include "check.h"

static ucontext_t home, a, b;
static int step, sum;
static double keep = 1.5;

static void worker(int x1, int x2, int x3, int x4, int x5, int x6, int x7, int x8)
{
	double d = keep * x1;
	sum = x1 + x2 + x3 + x4 + x5 + x6 + x7 * 10 + x8 * 100;
	step++;
	CHECK(!swapcontext(&a, &b));
	CHECK(d == keep);
	step++;
}
static void other(void)
{
	step += 10;
	CHECK(!swapcontext(&b, &a));
	CHECK(0);
}

int main(void)
{
	static char sa[65536], sb[65536];
	CHECK(!getcontext(&a) && !getcontext(&b));
	a.uc_stack.ss_sp = sa; a.uc_stack.ss_size = sizeof sa; a.uc_link = &home;
	b.uc_stack.ss_sp = sb; b.uc_stack.ss_size = sizeof sb; b.uc_link = NULL;
	makecontext(&a, (void (*)(void))worker, 8, 1, 2, 3, 4, 5, 6, 7, 8);
	makecontext(&b, other, 0);
	CHECK(!swapcontext(&home, &a));
	CHECK(step == 12 && sum == 21 + 70 + 800);
	volatile int loops = 0;
	CHECK(!getcontext(&home));
	if (loops++ < 3)
		setcontext(&home);
	CHECK(loops == 4);
	puts("ok");
	return 0;
}
