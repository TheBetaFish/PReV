/* Symbols PReV lacks: weak ones are NULL, others fail only when called. */
#include "check.h"
extern int prev_test_optional(void) __attribute__((weak_import));
extern void prev_test_absent(int);
int main(void)
{
	CHECK(&prev_test_optional == NULL);
	puts("before");
	prev_test_absent(1);
	puts("after");
	return 0;
}
