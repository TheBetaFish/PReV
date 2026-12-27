/* Sockets, name lookup, kqueue, terminal settings and contexts. */
#include <sys/types.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include "check.h"

static struct sockaddr_in loop4(int port)
{
	struct sockaddr_in a = { .sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(port),
	    .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	return a;
}

/* A connected TCP pair over loopback. */
static void tcp_pair(int s[2])
{
	struct sockaddr_in a = loop4(0), b;
	socklen_t l = sizeof a;
	int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
	CHECK(ls >= 0);
	CHECK(!setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one));
	CHECK(!bind(ls, (struct sockaddr *)&a, sizeof a) && !listen(ls, 8));
	CHECK(!getsockname(ls, (struct sockaddr *)&a, &l) && l == sizeof a && a.sin_port);
	CHECK(a.sin_len == sizeof a && a.sin_family == AF_INET);
	CHECK((s[0] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) >= 0);
	CHECK(!connect(s[0], (struct sockaddr *)&a, sizeof a));
	l = sizeof b;
	CHECK((s[1] = accept(ls, (struct sockaddr *)&b, &l)) >= 0);
	CHECK(b.sin_family == AF_INET && b.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
	struct sockaddr_in c;
	l = sizeof c;
	CHECK(!getpeername(s[1], (struct sockaddr *)&c, &l) && c.sin_port == b.sin_port);
	close(ls);
}

static void tcp(void)
{
	int s[2], v;
	char buf[64];
	socklen_t l;

	tcp_pair(s);
	CHECK(send(s[0], "hello", 5, 0) == 5);
	CHECK(recv(s[1], buf, sizeof buf, MSG_PEEK) == 5);
	CHECK(recv(s[1], buf, 5, MSG_WAITALL) == 5 && !memcmp(buf, "hello", 5));
	CHECK(recv(s[1], buf, 5, MSG_DONTWAIT) == -1 && errno == EAGAIN && errno == 35);

	v = 1;
	CHECK(!setsockopt(s[0], IPPROTO_TCP, TCP_NODELAY, &v, sizeof v));
	v = 0; l = sizeof v;
	CHECK(!getsockopt(s[0], IPPROTO_TCP, TCP_NODELAY, &v, &l) && v);
	v = 77;
	CHECK(!setsockopt(s[0], IPPROTO_TCP, TCP_KEEPALIVE, &v, sizeof v));
	v = 0;
	CHECK(!getsockopt(s[0], IPPROTO_TCP, TCP_KEEPALIVE, &v, &l) && v == 77);
	v = 32768;
	CHECK(!setsockopt(s[0], SOL_SOCKET, SO_SNDBUF, &v, sizeof v));
	v = 0;
	CHECK(!getsockopt(s[0], SOL_SOCKET, SO_SNDBUF, &v, &l) && v == 32768);
	CHECK(!getsockopt(s[0], SOL_SOCKET, SO_TYPE, &v, &l) && v == SOCK_STREAM);
	CHECK(getsockopt(s[0], SOL_SOCKET, 0x7777, &v, &l) == -1 && errno == ENOPROTOOPT);
	struct linger lg = { 1, 3 }, lo = { 0 };
	CHECK(!setsockopt(s[0], SOL_SOCKET, SO_LINGER_SEC, &lg, sizeof lg));
	l = sizeof lo;
	CHECK(!getsockopt(s[0], SOL_SOCKET, SO_LINGER_SEC, &lo, &l) && lo.l_onoff && lo.l_linger == 3);
	lg.l_onoff = 0;
	CHECK(!setsockopt(s[0], SOL_SOCKET, SO_LINGER, &lg, sizeof lg));
	struct timeval tv = { 0, 50000 }, to;
	CHECK(!setsockopt(s[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv));
	l = sizeof to;
	CHECK(!getsockopt(s[1], SOL_SOCKET, SO_RCVTIMEO, &to, &l) && !to.tv_sec && to.tv_usec >= 50000);
	CHECK(recv(s[1], buf, 1, 0) == -1 && errno == EAGAIN);

	int file = open("send.txt", O_RDWR | O_CREAT | O_TRUNC, 0600);
	CHECK(write(file, "0123456789", 10) == 10);
	off_t n = 4;
	struct iovec h = { "<", 1 }, t = { ">", 1 };
	struct sf_hdtr ht = { &h, 1, &t, 1 };
	CHECK(!sendfile(file, s[0], 3, &n, &ht, 0) && n == 6);
	CHECK(recv(s[1], buf, 6, MSG_WAITALL) == 6 && !memcmp(buf, "<3456>", 6));
	close(file);

	/* Writing to a closed peer: SIGPIPE, unless the socket opted out. */
	v = 1;
	CHECK(!setsockopt(s[0], SOL_SOCKET, SO_NOSIGPIPE, &v, sizeof v));
	v = 0; l = sizeof v;
	CHECK(!getsockopt(s[0], SOL_SOCKET, SO_NOSIGPIPE, &v, &l) && v);
	close(s[1]);
	int d = dup(s[0]), e = 0;
	for (int i = 0; i < 50 && !e; i++) {
		if (write(i & 1 ? s[0] : d, "x", 1) < 0)
			e = errno;
		usleep(1000);
	}
	CHECK(e == EPIPE || e == ECONNRESET);
	CHECK(write(d, "x", 1) == -1 && errno == EPIPE);
	CHECK(send(s[0], "x", 1, 0) == -1 && errno == EPIPE);
	close(d);
	close(s[0]);
}

static void refused(void)
{
	struct sockaddr_in a = loop4(0);
	socklen_t l = sizeof a;
	int s = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0), v = 0;
	CHECK(!bind(s, (struct sockaddr *)&a, sizeof a));
	CHECK(!getsockname(s, (struct sockaddr *)&a, &l));
	CHECK(connect(c, (struct sockaddr *)&a, sizeof a) == -1 && errno == ECONNREFUSED);
	close(c);
	c = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(!fcntl(c, F_SETFL, O_NONBLOCK));
	if (connect(c, (struct sockaddr *)&a, sizeof a) == -1 && errno == EINPROGRESS) {
		struct pollfd p = { c, POLLOUT, 0 };
		CHECK(poll(&p, 1, 2000) == 1);
		l = sizeof v;
		CHECK(!getsockopt(c, SOL_SOCKET, SO_ERROR, &v, &l) && v == ECONNREFUSED);
	}
	close(c);
	close(s);
}

static void udp6(void)
{
	struct sockaddr_in6 a = { .sin6_len = sizeof a, .sin6_family = AF_INET6,
	    .sin6_addr = IN6ADDR_LOOPBACK_INIT }, from;
	socklen_t l = sizeof a;
	char b[16], txt[INET6_ADDRSTRLEN];
	int s = socket(AF_INET6, SOCK_DGRAM, 0), c = socket(AF_INET6, SOCK_DGRAM, 0);

	CHECK(!inet_pton(AF_INET6, "nonsense", &from.sin6_addr));
	CHECK(inet_ntop(AF_INET6, &in6addr_loopback, txt, sizeof txt) && !strcmp(txt, "::1"));
	if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof a) < 0) {	/* no IPv6 here */
		close(s); close(c);
		return;
	}
	CHECK(!getsockname(s, (struct sockaddr *)&a, &l) && a.sin6_family == AF_INET6 && l == 28);
	CHECK(sendto(c, "ping", 4, 0, (struct sockaddr *)&a, sizeof a) == 4);
	l = sizeof from;
	CHECK(recvfrom(s, b, sizeof b, 0, (struct sockaddr *)&from, &l) == 4);
	CHECK(from.sin6_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&from.sin6_addr));
	CHECK(sendto(s, "longer reply", 12, 0, (struct sockaddr *)&from, l) == 12);
	struct iovec v = { b, 4 };
	struct msghdr m = { .msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &v, .msg_iovlen = 1 };
	CHECK(recvmsg(c, &m, 0) == 4 && (m.msg_flags & MSG_TRUNC) && from.sin6_port == a.sin6_port);
	close(s);
	close(c);
}

static void local(void)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX, .sun_path = "sock" }, b;
	socklen_t l = sizeof b;
	int s = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0), sv[2], p[2];

	unlink("sock");
	a.sun_len = SUN_LEN(&a);
	CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 1));
	CHECK(!getsockname(s, (struct sockaddr *)&b, &l) && b.sun_family == AF_UNIX && !strcmp(b.sun_path, "sock"));
	CHECK(!connect(c, (struct sockaddr *)&a, SUN_LEN(&a)));
	int t = accept(s, NULL, NULL);
	CHECK(t >= 0 && write(c, "u", 1) == 1);
	close(s); close(c); close(t);

	/* Hand a descriptor across. */
	CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv) && !pipe(p));
	union { struct cmsghdr h; char b[CMSG_SPACE(2 * sizeof(int))]; } u;
	char ch = 'z';
	struct iovec v = { &ch, 1 };
	struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = &u, .msg_controllen = CMSG_SPACE(8) };
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	h->cmsg_len = CMSG_LEN(8);
	h->cmsg_level = SOL_SOCKET;
	h->cmsg_type = SCM_RIGHTS;
	memcpy(CMSG_DATA(h), p, 8);
	CHECK(sendmsg(sv[0], &m, 0) == 1);
	close(p[0]); close(p[1]);
	memset(&u, 0, sizeof u);
	m.msg_controllen = sizeof u;
	CHECK(recvmsg(sv[1], &m, 0) == 1);
	h = CMSG_FIRSTHDR(&m);
	CHECK(h && h->cmsg_type == SCM_RIGHTS && h->cmsg_len == CMSG_LEN(8) && !CMSG_NXTHDR(&m, h));
	memcpy(p, CMSG_DATA(h), 8);
	CHECK(write(p[1], "!", 1) == 1 && read(p[0], &ch, 1) == 1 && ch == '!');
	close(p[0]); close(p[1]); close(sv[0]); close(sv[1]);
}

static void names(void)
{
	struct addrinfo hint = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM,
	    .ai_flags = AI_NUMERICHOST | AI_CANONNAME }, *r;
	char host[64], serv[16];

	CHECK(!getaddrinfo("127.0.0.1", "80", &hint, &r));
	CHECK(r && r->ai_family == AF_INET && r->ai_addrlen == 16 && r->ai_addr->sa_family == AF_INET);
	CHECK(ntohs(((struct sockaddr_in *)r->ai_addr)->sin_port) == 80 && !strcmp(r->ai_canonname, "127.0.0.1"));
	CHECK(!getnameinfo(r->ai_addr, r->ai_addrlen, host, sizeof host, serv, sizeof serv,
	    NI_NUMERICHOST | NI_NUMERICSERV));
	CHECK(!strcmp(host, "127.0.0.1") && !strcmp(serv, "80"));
	freeaddrinfo(r);
	CHECK(!getaddrinfo("::1", NULL, &hint, &r) && r->ai_family == AF_INET6 && r->ai_addrlen == 28);
	freeaddrinfo(r);
	CHECK(getaddrinfo("not a number", NULL, &hint, &r) == EAI_NONAME);
	CHECK(strstr(gai_strerror(EAI_NONAME), "not known"));
	hint.ai_flags = 0;
	CHECK(!getaddrinfo("localhost", NULL, &hint, &r) && r);
	freeaddrinfo(r);
	struct hostent *h = gethostbyname("127.0.0.1");
	CHECK(h && h->h_addrtype == AF_INET && h->h_length == 4);

	struct ifaddrs *ifs;
	int lo = 0, link = 0;
	CHECK(!getifaddrs(&ifs));
	for (struct ifaddrs *i = ifs; i; i = i->ifa_next)
		if ((i->ifa_flags & IFF_LOOPBACK) && i->ifa_addr) {
			CHECK((i->ifa_flags & IFF_UP) && if_nametoindex(i->ifa_name));
			lo += i->ifa_addr->sa_family == AF_INET;
			if (i->ifa_addr->sa_family == AF_LINK) {
				struct sockaddr_dl *d = (void *)i->ifa_addr;
				link += d->sdl_nlen == strlen(i->ifa_name) &&
				    !memcmp(d->sdl_data, i->ifa_name, d->sdl_nlen) &&
				    d->sdl_index == if_nametoindex(i->ifa_name);
			}
		}
	CHECK(lo && link);
	freeifaddrs(ifs);
}

static int ev1(int kq, struct kevent *out, int ms)
{
	struct timespec t = { ms / 1000, ms % 1000 * 1000000 };
	return kevent(kq, NULL, 0, out, 1, &t);
}
static void *poke(void *kq)
{
	struct kevent e;
	usleep(20000);
	EV_SET(&e, 7, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
	kevent((int)(intptr_t)kq, &e, 1, NULL, 0, NULL);
	return NULL;
}

static void queue(void)
{
	int kq = kqueue(), p[2], s[2];
	struct kevent c[2], e[4];
	struct timespec zero = { 0 };
	char b[8];

	CHECK(kq >= 0 && !pipe(p));
	EV_SET(&c[0], p[0], EVFILT_READ, EV_ADD, 0, 0, (void *)0x1234);
	CHECK(!kevent(kq, c, 1, NULL, 0, NULL) && ev1(kq, e, 0) == 0);
	CHECK(write(p[1], "abc", 3) == 3);
	for (int i = 0; i < 2; i++) {		/* level-triggered: reported until read */
		CHECK(ev1(kq, e, 1000) == 1 && e[0].ident == p[0] && e[0].filter == EVFILT_READ);
		CHECK(e[0].data == 3 && e[0].udata == (void *)0x1234 && !(e[0].flags & EV_EOF));
	}
	CHECK(read(p[0], b, 3) == 3 && ev1(kq, e, 0) == 0);
	close(p[1]);
	CHECK(ev1(kq, e, 1000) == 1 && (e[0].flags & EV_EOF) && e[0].data == 0);
	close(p[0]);				/* closing removes the event */
	CHECK(ev1(kq, e, 0) == 0);

	/* Edge-triggered, both directions on one socket, from fewer slots than events. */
	CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, s));
	EV_SET(&c[0], s[0], EVFILT_READ, EV_ADD | EV_CLEAR | EV_RECEIPT, 0, 0, NULL);
	EV_SET(&c[1], s[0], EVFILT_WRITE, EV_ADD | EV_CLEAR | EV_RECEIPT, 0, 0, NULL);
	CHECK(kevent(kq, c, 2, e, 2, NULL) == 2);
	CHECK((e[0].flags & EV_ERROR) && !e[0].data && (e[1].flags & EV_ERROR) && !e[1].data);
	CHECK(write(s[1], "q", 1) == 1);
	CHECK(ev1(kq, &e[0], 1000) == 1 && ev1(kq, &e[1], 1000) == 1);
	CHECK(e[0].filter + e[1].filter == EVFILT_READ + EVFILT_WRITE);
	CHECK(e[0].filter == EVFILT_WRITE ? e[0].data > 0 : e[1].data > 0);
	CHECK(ev1(kq, e, 0) == 0);		/* not again until something happens */
	CHECK(write(s[1], "r", 1) == 1);
	CHECK(ev1(kq, e, 1000) == 1 && e[0].data == 2 - 0);
	/* Now a level-triggered reader beside the edge-triggered writer. */
	EV_SET(&c[0], s[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
	CHECK(!kevent(kq, c, 1, NULL, 0, NULL));
	int reads = 0, writes = 0;
	for (int i = 0; i < 6; i++) {
		CHECK(ev1(kq, e, 1000) == 1);
		if (e[0].filter == EVFILT_READ) reads++; else writes++;
	}
	CHECK(reads >= 3);
	CHECK(read(s[0], b, 8) == 2);
	while (ev1(kq, e, 0) == 1)
		CHECK(e[0].filter == EVFILT_WRITE && ++writes < 20);
	EV_SET(&c[0], s[0], EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
	CHECK(!kevent(kq, c, 1, NULL, 0, NULL));
	CHECK(kevent(kq, c, 1, NULL, 0, NULL) == -1 && errno == ENOENT);
	CHECK(kevent(kq, c, 1, e, 1, NULL) == 1 && (e[0].flags & EV_ERROR) && e[0].data == ENOENT);

	/* DISPATCH disables after one report; ENABLE brings it back. */
	EV_SET(&c[0], s[0], EVFILT_READ, EV_ADD | EV_DISPATCH, 0, 0, NULL);
	CHECK(!kevent(kq, c, 1, NULL, 0, NULL) && write(s[1], "x", 1) == 1);
	CHECK(ev1(kq, e, 1000) == 1 && ev1(kq, e, 0) == 0);
	EV_SET(&c[0], s[0], EVFILT_READ, EV_ENABLE | EV_DISPATCH, 0, 0, NULL);
	CHECK(!kevent(kq, c, 1, NULL, 0, NULL) && ev1(kq, e, 1000) == 1);

	/* A forked child tidying up must not disturb the parent's queue. */
	EV_SET(&c[0], s[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
	CHECK(!kevent(kq, c, 1, NULL, 0, NULL));
	pid_t pid = fork();
	if (!pid) {
		int r = kevent(kq, NULL, 0, e, 1, &zero);
		close(s[0]);
		_exit(r == -1 && errno == EBADF ? 3 : 4);
	}
	EV_SET(&c[1], pid, EVFILT_PROC, EV_ADD, NOTE_EXIT | NOTE_EXITSTATUS, 0, NULL);
	int r = kevent(kq, &c[1], 1, NULL, 0, NULL), st;
	CHECK(!r);
	int saw = 0;
	for (int i = 0; i < 100 && saw != 3; i++) {
		CHECK((r = kevent(kq, NULL, 0, e, 4, &(struct timespec){ 1, 0 })) > 0);
		for (int k = 0; k < r; k++) {
			if (e[k].filter == EVFILT_PROC) {
				CHECK(e[k].ident == pid && (e[k].fflags & NOTE_EXIT));
				st = (int)e[k].data;
				CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 3);
				saw |= 1;
			} else
				saw |= 2;
		}
		usleep(1000);
	}
	CHECK(saw == 3 && waitpid(pid, &st, 0) == pid && WEXITSTATUS(st) == 3);
	close(s[0]); close(s[1]);

	/* Timers. */
	struct timeval t0, t1;
	gettimeofday(&t0, NULL);
	EV_SET(&c[0], 1, EVFILT_TIMER, EV_ADD, 0, 10, NULL);
	CHECK(!kevent(kq, c, 1, NULL, 0, NULL));
	for (int i = 0; i < 3; i++)
		CHECK(ev1(kq, e, 1000) == 1 && e[0].filter == EVFILT_TIMER && e[0].data >= 1);
	gettimeofday(&t1, NULL);
	CHECK((t1.tv_sec - t0.tv_sec) * 1000000 + t1.tv_usec - t0.tv_usec >= 29000);
	EV_SET(&c[0], 1, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
	EV_SET(&c[1], 2, EVFILT_TIMER, EV_ADD | EV_ONESHOT, NOTE_USECONDS, 500, NULL);
	CHECK(!kevent(kq, c, 2, NULL, 0, NULL));
	CHECK(ev1(kq, e, 1000) == 1 && e[0].ident == 2 && ev1(kq, e, 5) == 0);

	/* Waking a sleeping thread, through a duplicate of the queue. */
	pthread_t th;
	EV_SET(&c[0], 7, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
	CHECK(!kevent(kq, c, 1, NULL, 0, NULL));
	int kq2 = fcntl(kq, F_DUPFD_CLOEXEC, 0);
	CHECK(kq2 >= 0 && !pthread_create(&th, NULL, poke, (void *)(intptr_t)kq2));
	CHECK(kevent(kq, NULL, 0, e, 1, NULL) == 1 && e[0].filter == EVFILT_USER && e[0].ident == 7);
	CHECK(!pthread_join(th, NULL) && ev1(kq, e, 0) == 0);
	close(kq);
	EV_SET(&c[0], 7, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
	CHECK(!kevent(kq2, c, 1, NULL, 0, NULL) && ev1(kq2, e, 1000) == 1);

	/* Files: reading at a position, and watching for changes. */
	int f = open("watched", O_RDWR | O_CREAT | O_TRUNC, 0600);
	CHECK(f >= 0 && write(f, "12345", 5) == 5 && lseek(f, 1, SEEK_SET) == 1);
	EV_SET(&c[0], f, EVFILT_READ, EV_ADD | EV_ONESHOT, 0, 0, NULL);
	CHECK(!kevent(kq2, c, 1, NULL, 0, NULL) && ev1(kq2, e, 1000) == 1 && e[0].data == 4);
	EV_SET(&c[0], f, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE | NOTE_EXTEND | NOTE_DELETE | NOTE_RENAME, 0, NULL);
	CHECK(!kevent(kq2, c, 1, NULL, 0, NULL) && ev1(kq2, e, 0) == 0);
	CHECK(pwrite(f, "67890", 5, 5) == 5 && ev1(kq2, e, 1000) == 1);
	CHECK(e[0].fflags == (NOTE_WRITE | NOTE_EXTEND));
	CHECK(!rename("watched", "moved") && ev1(kq2, e, 1000) == 1 && (e[0].fflags & NOTE_RENAME));
	CHECK(!unlink("moved") && ev1(kq2, e, 1000) == 1 && (e[0].fflags & NOTE_DELETE));
	close(f);
	/* More of them than Linux allows inotify descriptors; folders, removed while open. */
	int dirs[200], twin;
	char name[32];
	for (int i = 0; i < 200; i++) {
		snprintf(name, sizeof name, "watched%d", i);
		CHECK(!mkdir(name, 0700) && (dirs[i] = open(name, O_EVTONLY)) >= 0);
		EV_SET(&c[0], dirs[i], EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE | NOTE_DELETE | NOTE_ATTRIB, 0, NULL);
		CHECK(!kevent(kq2, c, 1, NULL, 0, NULL));
	}
	CHECK(!mkdir("watched7/sub", 0700) && ev1(kq2, e, 1000) == 1 && e[0].ident == dirs[7]);
	CHECK((e[0].fflags & NOTE_WRITE) && !rmdir("watched7/sub") && ev1(kq2, e, 1000) == 1);
	for (int i = 0; i < 200; i++) {
		snprintf(name, sizeof name, "watched%d", i);
		CHECK(!rmdir(name) && ev1(kq2, e, 1000) == 1 && e[0].ident == dirs[i] && (e[0].fflags & NOTE_DELETE));
		close(dirs[i]);
	}
	/* Two descriptors for a file: closing one leaves the other's event alone. */
	CHECK((f = open("watched", O_RDWR | O_CREAT, 0600)) >= 0 && (twin = open("watched", O_EVTONLY)) >= 0);
	EV_SET(&c[0], f, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE | NOTE_ATTRIB, 0, NULL);
	EV_SET(&c[1], twin, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE | NOTE_ATTRIB, 0, NULL);
	CHECK(!kevent(kq2, c, 2, NULL, 0, NULL) && !close(twin));
	CHECK(write(f, "123", 3) == 3 && ev1(kq2, e, 1000) == 1 && e[0].ident == f && e[0].fflags == NOTE_WRITE);
	CHECK(!ftruncate(f, 0) && ev1(kq2, e, 1000) == 1 && e[0].fflags == NOTE_ATTRIB);
	/* Failures are -1 in all 64 bits, as Go expects. */
	long (*wide)(int, const struct kevent *, int, void *, int, void *) = (void *)kevent;
	EV_SET(&c[0], f, EVFILT_VNODE, EV_DELETE, 0, 0, NULL);
	CHECK(!wide(kq2, c, 1, NULL, 0, NULL) && wide(kq2, c, 1, NULL, 0, NULL) == -1 && errno == ENOENT);
	CHECK(!unlink("watched") && !ev1(kq2, e, 0));
	close(f);
	close(kq2);
	CHECK(kevent(kq2, NULL, 0, e, 1, &zero) == -1 && errno == EBADF);
}

static void tty(void)
{
	int p[2];
	struct termios t, u;

	CHECK(tcgetattr(open("/dev/null", O_RDWR), &t) == -1 && errno == ENOTTY);
	if ((p[0] = open("/dev/ptmx", O_RDWR | O_NOCTTY)) < 0)
		return;
	CHECK(!tcgetattr(p[0], &t));
	CHECK((t.c_lflag & (ICANON | ECHO | ISIG)) == (ICANON | ECHO | ISIG));
	CHECK((t.c_cflag & CSIZE) == CS8 && t.c_cc[VINTR] == 3 && t.c_cc[VEOF] == 4 && (t.c_oflag & OPOST));
	u = t;
	cfmakeraw(&u);
	CHECK(!tcsetattr(p[0], TCSANOW, &u) && !tcgetattr(p[0], &u));
	CHECK(!(u.c_lflag & (ICANON | ECHO | ISIG)) && !(u.c_oflag & OPOST) && u.c_cc[VMIN] == 1);
	CHECK(!tcsetattr(p[0], TCSAFLUSH, &t) && !tcgetattr(p[0], &u) && !memcmp(&t, &u, sizeof t));
	close(p[0]);
}

int main(void)
{
	char dir[] = "/tmp/prev-net-XXXXXX";
	alarm(60);
	CHECK(mkdtemp(dir) && !chdir(dir));
	tcp();
	refused();
	udp6();
	local();
	names();
	queue();
	tty();
	unlink("send.txt");
	unlink("sock");
	rmdir(dir);
	puts("ok");
	return 0;
}
