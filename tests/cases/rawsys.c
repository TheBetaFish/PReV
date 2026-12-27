/* System calls made directly, bypassing libSystem. */
#include "check.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
static long sys(long n, long a, long b, long c, long d, long e, long f, int *err)
{
	register long r10 __asm__("r10") = d, r8 __asm__("r8") = e, r9 __asm__("r9") = f;
	long r = 0x2000000 | n;
	unsigned char cf;
	__asm__ volatile("syscall; setc %1" : "+a"(r), "=q"(cf), "+d"(c)
	    : "D"(a), "S"(b), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory", "cc");
	*err = cf;
	return r;
}
int main(void)
{
	int e;
	struct stat s, t;
	CHECK(sys(20, 0, 0, 0, 0, 0, 0, &e) == getpid() && !e);
	CHECK(sys(5, (long)"/no/such", O_RDONLY, 0, 0, 0, 0, &e) == ENOENT && e);
	CHECK(sys(6, 9999, 0, 0, 0, 0, 0, &e) == EBADF && e);
	CHECK(sys(338, (long)"/", (long)&s, 0, 0, 0, 0, &e) == 0 && !e);
	CHECK(!stat("/", &t) && !memcmp(&s, &t, sizeof s));
	char *m = (char *)sys(197, 0, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0, &e);
	CHECK(!e && m[0] == 0);
	int sv[2], kq;
	struct kevent ev;
	CHECK(sys(135, AF_UNIX, SOCK_STREAM, 0, (long)sv, 0, 0, &e) == 0 && !e);
	CHECK(sys(133, sv[0], (long)"hey", 3, 0, 0, 0, &e) == 3 && !e);
	CHECK((kq = (int)sys(362, 0, 0, 0, 0, 0, 0, &e)) >= 0 && !e);
	EV_SET(&ev, sv[1], EVFILT_READ, EV_ADD, 0, 0, NULL);
	CHECK(sys(363, kq, (long)&ev, 1, (long)&ev, 1, 0, &e) == 1 && !e && ev.data == 3);
	CHECK(sys(29, sv[1], (long)&s, 3, 0, 0, 0, &e) == 3 && !e && !memcmp(&s, "hey", 3));
	CHECK(sys(29, sv[1], (long)&s, 3, MSG_DONTWAIT, 0, 0, &e) == EAGAIN && e);
	CHECK(sys(777, 0, 0, 0, 0, 0, 0, &e) == ENOSYS && e);
	errno = 5;
	sys(6, 9999, 0, 0, 0, 0, 0, &e);
	CHECK(errno == 5);		/* raw calls must not disturb errno */
	fflush(stdout);
	sys(4, 1, (long)"ok\n", 3, 0, 0, 0, &e);
	sys(1, 0, 0, 0, 0, 0, 0, &e);
	return 1;
}
