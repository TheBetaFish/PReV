/*
 * libSystem: sockets and name lookup. Darwin addresses start with a length
 * byte, number IPv6 differently, and nearly every option and flag has its own
 * value, so everything that crosses the boundary is converted.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/sockios.h>
#include <netpacket/packet.h>
#endif
#include "darwin.h"
#include "prev.h"

static int fail(int e) { errno = e; return -1; }

/* ---- addresses ---- */

#define D_AF_INET6	30
#define D_AF_LINK	18

static int af_to_host(int d) { return d == D_AF_INET6 ? AF_INET6 : d == 0 || d == 1 || d == 2 ? d : -1; }
static int af_to_darwin(int h) { return h == AF_INET6 ? D_AF_INET6 : h; }

/* The part after {len, family} is identical for INET, INET6 and UNIX. */
struct d_sockaddr { uint8_t len, family; char data[126]; };

static int addr_to_host(const void *d, uint32_t len, struct sockaddr_storage *h, socklen_t *hl)
{
	const struct d_sockaddr *s = d;
	int af;

	if (len < 2 || len > sizeof *h || (af = af_to_host(s->family)) < 0)
		return EAFNOSUPPORT;
	memset(h, 0, sizeof *h);
	memcpy((char *)h + 2, s->data, len - 2);
	h->ss_family = (sa_family_t)af;
#ifdef __FreeBSD__
	h->ss_len = (uint8_t)len;
#endif
	*hl = len;
	if (af == AF_UNIX) {		/* the length may or may not count a terminator */
		size_t n = strnlen(s->data, len - 2);
		if (n >= sizeof(((struct sockaddr_un *)0)->sun_path))
			return ENAMETOOLONG;
		*hl = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + (n ? 1 : 0));
	}
	return 0;
}

/* Store a host address into a guest buffer, truncating like the kernel does. */
static void addr_to_darwin(const struct sockaddr_storage *h, socklen_t hl, void *d, uint32_t *len)
{
	struct d_sockaddr s;
	uint32_t n = hl;

	if (!d || !len)
		return;
	memset(&s, 0, sizeof s);
	if (hl < 2)
		n = 0;
	else {
		if (n > sizeof s)
			n = sizeof s;
		memcpy(s.data, (const char *)h + 2, n - 2);
		s.family = (uint8_t)af_to_darwin(h->ss_family);
		if (h->ss_family == AF_UNIX && n < 16)
			n = 16;		/* what Darwin reports for unnamed sockets */
		s.len = (uint8_t)n;
	}
	memcpy(d, &s, n < *len ? n : *len);
	*len = n;
}

/* ---- SO_NOSIGPIPE ---- */

/*
 * Linux can suppress SIGPIPE per call but not per socket, so remember which
 * descriptors asked for it and let write() and friends add the flag.
 */
#ifdef __linux__
#define NOSIG_MAX 65536
static uint8_t nosig[NOSIG_MAX / 8];
static bool nosig_get(int fd)
{
	return fd >= 0 && fd < NOSIG_MAX &&
	    (__atomic_load_n(&nosig[fd / 8], __ATOMIC_RELAXED) >> (fd % 8) & 1);
}
static void nosig_set(int fd, bool on)
{
	if (fd < 0 || fd >= NOSIG_MAX)
		return;
	if (on)
		__atomic_or_fetch(&nosig[fd / 8], (uint8_t)(1 << (fd % 8)), __ATOMIC_RELAXED);
	else if (nosig_get(fd))
		__atomic_and_fetch(&nosig[fd / 8], (uint8_t)~(1 << (fd % 8)), __ATOMIC_RELAXED);
}
#else
#define nosig_get(fd)		((void)(fd), 0)
#define nosig_set(fd, on)	((void)0)
#endif

ssize_t g_write(int fd, const void *b, size_t n)
{
	return nosig_get(fd) ? send(fd, b, n, MSG_NOSIGNAL) : write(fd, b, n);
}
ssize_t g_writev(int fd, const struct iovec *v, int n)
{
	if (!nosig_get(fd))
		return writev(fd, v, n);
	struct msghdr m = { .msg_iov = (struct iovec *)v, .msg_iovlen = n };
	return sendmsg(fd, &m, MSG_NOSIGNAL);
}
int g_close(int fd)
{
	kqueue_forget(fd);
	nosig_set(fd, false);
	return close(fd);
}
void fd_copied(int fd, int copy)
{
	nosig_set(copy, nosig_get(fd));
	kqueue_dup(fd, copy);
}
int g_dup(int fd)
{
	int r = dup(fd);
	if (r >= 0)
		fd_copied(fd, r);
	return r;
}
int g_dup2(int a, int b)
{
	if (a != b)
		kqueue_forget(b);
	int r = dup2(a, b);
	if (r >= 0 && a != b)
		fd_copied(a, b);
	return r;
}

/* ---- sockets ---- */

int g_socket(int af, int type, int proto)
{
	int h = af_to_host(af);
	if (h < 0)
		return fail(EAFNOSUPPORT);
	int fd = socket(h, type, proto);
#ifdef __FreeBSD__
	if (fd >= 0 && h == AF_INET6)	/* Darwin's default is dual-stack */
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &(int){ 0 }, sizeof(int));
#endif
	if (fd >= 0)
		nosig_set(fd, false);
	return fd;
}
int g_socketpair(int af, int type, int proto, int sv[2])
{
	int h = af_to_host(af);
	return h < 0 ? fail(EAFNOSUPPORT) : socketpair(h, type, proto, sv);
}
int g_bind(int fd, const void *a, uint32_t len)
{
	struct sockaddr_storage h;
	socklen_t hl;
	int e = addr_to_host(a, len, &h, &hl);
	return e ? fail(e) : bind(fd, (struct sockaddr *)&h, hl);
}
int g_connect(int fd, const void *a, uint32_t len)
{
	struct sockaddr_storage h;
	socklen_t hl;
	int e = addr_to_host(a, len, &h, &hl);
	return e ? fail(e) : connect(fd, (struct sockaddr *)&h, hl);
}
int g_accept(int fd, void *a, uint32_t *len)
{
	struct sockaddr_storage h;
	socklen_t hl = sizeof h;
	int r = accept(fd, (struct sockaddr *)&h, &hl);
	if (r < 0)
		return r;
	nosig_set(r, false);
#ifdef __linux__
	/* On BSDs, and so Darwin, the new socket inherits non-blocking mode. */
	int fl = fcntl(fd, F_GETFL);
	if (fl >= 0 && (fl & O_NONBLOCK))
		fcntl(r, F_SETFL, O_RDWR | O_NONBLOCK);
#endif
	addr_to_darwin(&h, hl, a, len);
	return r;
}
int g_getsockname(int fd, void *a, uint32_t *len)
{
	struct sockaddr_storage h;
	socklen_t hl = sizeof h;
	int r = getsockname(fd, (struct sockaddr *)&h, &hl);
	if (!r)
		addr_to_darwin(&h, hl, a, len);
	return r;
}
int g_getpeername(int fd, void *a, uint32_t *len)
{
	struct sockaddr_storage h;
	socklen_t hl = sizeof h;
	int r = getpeername(fd, (struct sockaddr *)&h, &hl);
	if (!r)
		addr_to_darwin(&h, hl, a, len);
	return r;
}

static const struct { int d, h; } msgf[] = {
	{ 0x1, MSG_OOB }, { 0x2, MSG_PEEK }, { 0x4, MSG_DONTROUTE }, { 0x8, MSG_EOR },
	{ 0x10, MSG_TRUNC }, { 0x20, MSG_CTRUNC }, { 0x40, MSG_WAITALL }, { 0x80, MSG_DONTWAIT },
	{ 0x80000, MSG_NOSIGNAL },
};
static int msg_to_host(int fd, int d)
{
	int h = nosig_get(fd) ? MSG_NOSIGNAL : 0;
	for (size_t i = 0; i < sizeof msgf / sizeof msgf[0]; i++)
		if (d & msgf[i].d)
			h |= msgf[i].h;
	return h;
}
static int msg_to_darwin(int h)
{
	int d = 0;
	for (size_t i = 0; i < sizeof msgf / sizeof msgf[0]; i++)
		if (h & msgf[i].h)
			d |= msgf[i].d;
	return d;
}

ssize_t g_sendto(int fd, const void *b, size_t n, int fl, const void *a, uint32_t len)
{
	struct sockaddr_storage h;
	socklen_t hl = 0;
	int e = a && len ? addr_to_host(a, len, &h, &hl) : 0;
	return e ? fail(e) : sendto(fd, b, n, msg_to_host(fd, fl), hl ? (struct sockaddr *)&h : NULL, hl);
}
ssize_t g_recvfrom(int fd, void *b, size_t n, int fl, void *a, uint32_t *len)
{
	struct sockaddr_storage h;
	socklen_t hl = sizeof h;
	ssize_t r = recvfrom(fd, b, n, msg_to_host(fd, fl) & ~MSG_NOSIGNAL,
	    a ? (struct sockaddr *)&h : NULL, a ? &hl : NULL);
	if (r >= 0 && a)
		addr_to_darwin(&h, hl, a, len);
	return r;
}
static ssize_t g_send(int fd, const void *b, size_t n, int fl) { return g_sendto(fd, b, n, fl, NULL, 0); }
static ssize_t g_recv(int fd, void *b, size_t n, int fl) { return g_recvfrom(fd, b, n, fl, NULL, NULL); }

struct d_msghdr {
	void *name;
	uint32_t namelen;
	struct iovec *iov;
	int32_t iovlen;
	void *control;
	uint32_t controllen;
	int32_t flags;
};
_Static_assert(sizeof(struct d_msghdr) == 48, "d_msghdr");
struct d_cmsghdr { uint32_t len; int32_t level, type; };
#define D_ALIGN(n)	(((n) + 3u) & ~3u)

/* Control messages whose payload is the same on both sides. */
static const struct { int dl, dt, hl, ht; } cmsgs[] = {
	{ 0xffff, 1, SOL_SOCKET, SCM_RIGHTS },
	{ IPPROTO_IPV6, 46, IPPROTO_IPV6, IPV6_PKTINFO },
	{ IPPROTO_IPV6, 36, IPPROTO_IPV6, IPV6_TCLASS },
	{ IPPROTO_IPV6, 47, IPPROTO_IPV6, IPV6_HOPLIMIT },
#ifdef __linux__
	{ IPPROTO_IP, 26, IPPROTO_IP, IP_PKTINFO },
	{ IPPROTO_IP, 27, IPPROTO_IP, IP_TOS },		/* received */
	{ IPPROTO_IP, 3, IPPROTO_IP, IP_TOS },		/* sent */
	{ IPPROTO_IP, 24, IPPROTO_IP, IP_TTL },
#else
	{ IPPROTO_IP, 27, IPPROTO_IP, IP_RECVTOS },
	{ IPPROTO_IP, 3, IPPROTO_IP, IP_TOS },
	{ IPPROTO_IP, 24, IPPROTO_IP, IP_RECVTTL },
	{ IPPROTO_IP, 7, IPPROTO_IP, IP_RECVDSTADDR },
#endif
};
#define NCMSG (sizeof cmsgs / sizeof cmsgs[0])
#define CONTROL_MAX 4096

ssize_t g_sendmsg(int fd, const struct d_msghdr *d, int fl)
{
	struct sockaddr_storage a;
	_Alignas(struct cmsghdr) char ctl[CONTROL_MAX] = { 0 };
	struct msghdr m = { .msg_iov = d->iov, .msg_iovlen = d->iovlen };
	size_t used = 0;

	if (d->name && d->namelen) {
		socklen_t l;
		int e = addr_to_host(d->name, d->namelen, &a, &l);
		if (e)
			return fail(e);
		m.msg_name = &a;
		m.msg_namelen = l;
	}
	for (uint32_t off = 0; d->control && off + sizeof(struct d_cmsghdr) <= d->controllen; ) {
		struct d_cmsghdr c;
		size_t i;
		memcpy(&c, (char *)d->control + off, sizeof c);
		if (c.len < sizeof c || c.len > d->controllen - off)
			return fail(EINVAL);
		size_t n = c.len - sizeof c;
		for (i = 0; i < NCMSG && (cmsgs[i].dl != c.level || cmsgs[i].dt != c.type); i++)
			;
		if (i == NCMSG || used + CMSG_SPACE(n) > sizeof ctl) {
			dbg("sendmsg: unsupported control message %d/%d", c.level, c.type);
			return fail(EINVAL);
		}
		struct cmsghdr *h = (struct cmsghdr *)(ctl + used);
		h->cmsg_len = CMSG_LEN(n);
		h->cmsg_level = cmsgs[i].hl;
		h->cmsg_type = cmsgs[i].ht;
		memcpy(CMSG_DATA(h), (char *)d->control + off + sizeof c, n);
		used += CMSG_SPACE(n);
		off += D_ALIGN(c.len);
	}
	if (used) {
		m.msg_control = ctl;
		m.msg_controllen = used;
	}
	return sendmsg(fd, &m, msg_to_host(fd, fl));
}

ssize_t g_recvmsg(int fd, struct d_msghdr *d, int fl)
{
	struct sockaddr_storage a;
	_Alignas(struct cmsghdr) char ctl[CONTROL_MAX];
	struct msghdr m = { .msg_iov = d->iov, .msg_iovlen = d->iovlen };
	uint32_t off = 0;

	if (d->name) {
		m.msg_name = &a;
		m.msg_namelen = sizeof a;
	}
	if (d->control && d->controllen) {
		m.msg_control = ctl;
		m.msg_controllen = sizeof ctl;
	}
	ssize_t r = recvmsg(fd, &m, msg_to_host(fd, fl) & ~MSG_NOSIGNAL);
	if (r < 0)
		return r;
	if (d->name)
		addr_to_darwin(&a, m.msg_namelen, d->name, &d->namelen);
	d->flags = msg_to_darwin(m.msg_flags);
	for (struct cmsghdr *h = m.msg_control ? CMSG_FIRSTHDR(&m) : NULL; h; h = CMSG_NXTHDR(&m, h)) {
		size_t i, n = h->cmsg_len - CMSG_LEN(0);
		for (i = 0; i < NCMSG && (cmsgs[i].hl != h->cmsg_level || cmsgs[i].ht != h->cmsg_type); i++)
			;
		bool rights = i == 0;
		if (i < NCMSG && off + sizeof(struct d_cmsghdr) + n <= d->controllen) {
			struct d_cmsghdr c = { (uint32_t)(sizeof c + n), cmsgs[i].dl, cmsgs[i].dt };
			memcpy((char *)d->control + off, &c, sizeof c);
			memcpy((char *)d->control + off + sizeof c, CMSG_DATA(h), n);
			off += D_ALIGN(c.len);
			continue;
		}
		if (i < NCMSG)
			d->flags |= 0x20;	/* MSG_CTRUNC */
		if (rights)			/* don't leak descriptors nobody will see */
			for (size_t k = 0; k + sizeof(int) <= n; k += sizeof(int)) {
				int x;
				memcpy(&x, CMSG_DATA(h) + k, sizeof x);
				close(x);
			}
	}
	d->controllen = off < d->controllen ? off : d->controllen;
	return r;
}

/* ---- options ---- */

/* Options that take an int, or a structure that agrees. */
static const struct { int dl, d, hl, h; } opts[] = {
	{ 0xffff, 0x1, SOL_SOCKET, SO_DEBUG }, { 0xffff, 0x2, SOL_SOCKET, SO_ACCEPTCONN },
	{ 0xffff, 0x4, SOL_SOCKET, SO_REUSEADDR }, { 0xffff, 0x8, SOL_SOCKET, SO_KEEPALIVE },
	{ 0xffff, 0x10, SOL_SOCKET, SO_DONTROUTE }, { 0xffff, 0x20, SOL_SOCKET, SO_BROADCAST },
	{ 0xffff, 0x100, SOL_SOCKET, SO_OOBINLINE }, { 0xffff, 0x200, SOL_SOCKET, SO_REUSEPORT },
	{ 0xffff, 0x1001, SOL_SOCKET, SO_SNDBUF }, { 0xffff, 0x1002, SOL_SOCKET, SO_RCVBUF },
	{ 0xffff, 0x1003, SOL_SOCKET, SO_SNDLOWAT }, { 0xffff, 0x1004, SOL_SOCKET, SO_RCVLOWAT },
	{ 0xffff, 0x1008, SOL_SOCKET, SO_TYPE },
	{ IPPROTO_TCP, 0x1, IPPROTO_TCP, TCP_NODELAY }, { IPPROTO_TCP, 0x2, IPPROTO_TCP, TCP_MAXSEG },
	{ IPPROTO_TCP, 0x10, IPPROTO_TCP, TCP_KEEPIDLE },
	{ IPPROTO_TCP, 0x101, IPPROTO_TCP, TCP_KEEPINTVL },
	{ IPPROTO_TCP, 0x102, IPPROTO_TCP, TCP_KEEPCNT },
	{ IPPROTO_TCP, 0x105, IPPROTO_TCP, TCP_FASTOPEN },
	{ IPPROTO_IP, 2, IPPROTO_IP, IP_HDRINCL }, { IPPROTO_IP, 3, IPPROTO_IP, IP_TOS },
	{ IPPROTO_IP, 4, IPPROTO_IP, IP_TTL }, { IPPROTO_IP, 9, IPPROTO_IP, IP_MULTICAST_IF },
	{ IPPROTO_IP, 10, IPPROTO_IP, IP_MULTICAST_TTL },
	{ IPPROTO_IP, 11, IPPROTO_IP, IP_MULTICAST_LOOP },
	{ IPPROTO_IP, 12, IPPROTO_IP, IP_ADD_MEMBERSHIP },
	{ IPPROTO_IP, 13, IPPROTO_IP, IP_DROP_MEMBERSHIP },
	{ IPPROTO_IP, 24, IPPROTO_IP, IP_RECVTTL }, { IPPROTO_IP, 27, IPPROTO_IP, IP_RECVTOS },
	{ IPPROTO_IPV6, 4, IPPROTO_IPV6, IPV6_UNICAST_HOPS },
	{ IPPROTO_IPV6, 9, IPPROTO_IPV6, IPV6_MULTICAST_IF },
	{ IPPROTO_IPV6, 10, IPPROTO_IPV6, IPV6_MULTICAST_HOPS },
	{ IPPROTO_IPV6, 11, IPPROTO_IPV6, IPV6_MULTICAST_LOOP },
	{ IPPROTO_IPV6, 12, IPPROTO_IPV6, IPV6_JOIN_GROUP },
	{ IPPROTO_IPV6, 13, IPPROTO_IPV6, IPV6_LEAVE_GROUP },
	{ IPPROTO_IPV6, 27, IPPROTO_IPV6, IPV6_V6ONLY },
	{ IPPROTO_IPV6, 35, IPPROTO_IPV6, IPV6_RECVTCLASS },
	{ IPPROTO_IPV6, 36, IPPROTO_IPV6, IPV6_TCLASS },
	{ IPPROTO_IPV6, 37, IPPROTO_IPV6, IPV6_RECVHOPLIMIT },
	{ IPPROTO_IPV6, 61, IPPROTO_IPV6, IPV6_RECVPKTINFO },
#ifdef __linux__
	{ IPPROTO_TCP, 0x4, IPPROTO_TCP, TCP_CORK },
	{ IPPROTO_TCP, 0x201, IPPROTO_TCP, TCP_NOTSENT_LOWAT },
	{ IPPROTO_IP, 25, SOL_SOCKET, SO_BINDTOIFINDEX },
	{ IPPROTO_IPV6, 125, SOL_SOCKET, SO_BINDTOIFINDEX },
	{ IPPROTO_IP, 26, IPPROTO_IP, IP_PKTINFO },
#else
	{ IPPROTO_TCP, 0x4, IPPROTO_TCP, TCP_NOPUSH },
	{ IPPROTO_IP, 7, IPPROTO_IP, IP_RECVDSTADDR }, { IPPROTO_IP, 28, IPPROTO_IP, IP_DONTFRAG },
	{ IPPROTO_IPV6, 62, IPPROTO_IPV6, IPV6_DONTFRAG },
#endif
};
static int find_opt(int level, int opt, int *hl, int *h)
{
	for (size_t i = 0; i < sizeof opts / sizeof opts[0]; i++)
		if (opts[i].dl == level && opts[i].d == opt) {
			*hl = opts[i].hl;
			*h = opts[i].h;
			return 0;
		}
	dbg("socket option %d/0x%x is not supported", level, opt);
	return fail(ENOPROTOOPT);
}

int g_setsockopt(int fd, int level, int opt, const void *v, uint32_t len)
{
	int hl, h;

	if (level == 0xffff) switch (opt) {
	case 0x80: case 0x1080: {	/* SO_LINGER (in ticks of 10 ms), SO_LINGER_SEC */
		struct linger l;
		if (len < sizeof l)
			return fail(EINVAL);
		memcpy(&l, v, sizeof l);
		if (opt == 0x80)
			l.l_linger = (l.l_linger + 99) / 100;
		return setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
	}
	case 0x1005: case 0x1006: {	/* SO_SNDTIMEO, SO_RCVTIMEO */
		struct d_timeval t;
		if (len < sizeof t)
			return fail(EINVAL);
		memcpy(&t, v, sizeof t);
		struct timeval ht = { .tv_sec = t.sec, .tv_usec = t.usec };
		return setsockopt(fd, SOL_SOCKET, opt == 0x1005 ? SO_SNDTIMEO : SO_RCVTIMEO,
		    &ht, sizeof ht);
	}
	case 0x1022:			/* SO_NOSIGPIPE */
#ifdef __linux__
		if (len < sizeof(int))
			return fail(EINVAL);
		if (fcntl(fd, F_GETFD) < 0)
			return -1;
		nosig_set(fd, *(const int *)v != 0);
		return 0;
#else
		return setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, v, len);
#endif
	case 0x1116: case 0x1119:	/* traffic class hints for Wi-Fi and the like */
		return 0;
	}
	return find_opt(level, opt, &hl, &h) < 0 ? -1 : setsockopt(fd, hl, h, v, len);
}

int g_getsockopt(int fd, int level, int opt, void *v, uint32_t *len)
{
	int hl, h, r, i = 0;
	socklen_t l = sizeof i;

	if (level == 0xffff) switch (opt) {
	case 0x1007:			/* SO_ERROR */
		r = getsockopt(fd, SOL_SOCKET, SO_ERROR, &i, &l);
		i = i ? errno_to_darwin(i) : 0;
		goto integer;
	case 0x1020:			/* SO_NREAD */
		r = ioctl(fd, FIONREAD, &i);
		goto integer;
	case 0x1024:			/* SO_NWRITE */
#ifdef __linux__
		r = ioctl(fd, SIOCOUTQ, &i);
#else
		r = ioctl(fd, FIONWRITE, &i);
#endif
		goto integer;
#ifdef __linux__
	case 0x1022:
		r = fcntl(fd, F_GETFD) < 0 ? -1 : 0;
		i = nosig_get(fd);
		goto integer;
#else
	case 0x1022:
		r = getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &i, &l);
		goto integer;
#endif
	case 0x80: case 0x1080: {
		struct linger li;
		l = sizeof li;
		r = getsockopt(fd, SOL_SOCKET, SO_LINGER, &li, &l);
		if (!r) {
			if (opt == 0x80)
				li.l_linger *= 100;
			memcpy(v, &li, *len < sizeof li ? *len : sizeof li);
			*len = *len < sizeof li ? *len : sizeof li;
		}
		return r;
	}
	case 0x1005: case 0x1006: {
		struct timeval t;
		l = sizeof t;
		r = getsockopt(fd, SOL_SOCKET, opt == 0x1005 ? SO_SNDTIMEO : SO_RCVTIMEO, &t, &l);
		if (!r) {
			struct d_timeval d = { .sec = t.tv_sec, .usec = (int32_t)t.tv_usec };
			memcpy(v, &d, *len < sizeof d ? *len : sizeof d);
			*len = *len < sizeof d ? *len : sizeof d;
		}
		return r;
	}
	}
	if (find_opt(level, opt, &hl, &h) < 0)
		return -1;
	l = *len;
	r = getsockopt(fd, hl, h, v, &l);
	*len = l;
#ifdef __linux__
	/* Linux reports double what was set, to cover its own bookkeeping. */
	if (!r && hl == SOL_SOCKET && (h == SO_SNDBUF || h == SO_RCVBUF) && l == sizeof(int))
		*(int *)v /= 2;
#endif
	return r;
integer:
	if (!r) {
		memcpy(v, &i, *len < sizeof i ? *len : sizeof i);
		*len = *len < sizeof i ? *len : sizeof i;
	}
	return r;
}

struct d_endpoints {
	uint32_t srcif;
	const void *src;
	uint32_t srclen;
	const void *dst;
	uint32_t dstlen;
};
static int g_connectx(int fd, const struct d_endpoints *e, uint32_t assoc, uint32_t flags,
    const struct iovec *iov, unsigned iovcnt, size_t *sent, uint32_t *connid)
{
	(void)assoc; (void)flags;	/* fast open is only an optimisation */
	if (e->src && g_bind(fd, e->src, e->srclen) < 0)
		return -1;
	int r = g_connect(fd, e->dst, e->dstlen);
	if (sent)
		*sent = 0;
	if (connid)
		*connid = 0;
	if (!r && iov && iovcnt) {
		ssize_t n = g_writev(fd, iov, (int)iovcnt);
		if (n < 0)
			return -1;
		if (sent)
			*sent = (size_t)n;
	}
	return r;
}

/* Darwin's sendfile(file, socket, offset, &length, headers/trailers, 0). */
struct d_sf_hdtr { struct iovec *hdr; int nhdr; struct iovec *trl; int ntrl; };
static int g_sendfile(int file, int s, off_t off, off_t *len, const struct d_sf_hdtr *x, int flags)
{
	off_t want = *len, done = 0;
	char b[65536];
	ssize_t n;
	(void)flags;

	*len = 0;
	if (x && x->hdr && x->nhdr) {
		if ((n = g_writev(s, x->hdr, x->nhdr)) < 0)
			return -1;
		*len += n;
		size_t all = 0;
		for (int i = 0; i < x->nhdr; i++)
			all += x->hdr[i].iov_len;
		if ((size_t)n < all)
			return fail(EAGAIN);
	}
	while (!want || done < want) {
		size_t c = want && want - done < (off_t)sizeof b ? (size_t)(want - done) : sizeof b;
		if ((n = pread(file, b, c, off + done)) <= 0) {
			if (n < 0)
				return -1;
			break;
		}
		ssize_t w = g_write(s, b, (size_t)n);
		if (w < 0)
			return -1;
		done += w;
		*len += w;
		if (w < n)
			return fail(EAGAIN);
	}
	if (x && x->trl && x->ntrl) {
		if ((n = g_writev(s, x->trl, x->ntrl)) < 0)
			return -1;
		*len += n;
	}
	return 0;
}

/* ---- name lookup ---- */

struct d_addrinfo {
	int32_t flags, family, socktype, protocol;
	uint32_t addrlen;
	char *canonname;
	void *addr;
	struct d_addrinfo *next;
};
static const struct { int d, h; const char *text; } eai[] = {
	{ 2, EAI_AGAIN, "Temporary failure in name resolution" },
	{ 3, EAI_BADFLAGS, "Invalid value for ai_flags" },
	{ 4, EAI_FAIL, "Non-recoverable failure in name resolution" },
	{ 5, EAI_FAMILY, "ai_family not supported" },
	{ 6, EAI_MEMORY, "Memory allocation failure" },
	{ 8, EAI_NONAME, "nodename nor servname provided, or not known" },
	{ 9, EAI_SERVICE, "servname not supported for ai_socktype" },
	{ 10, EAI_SOCKTYPE, "ai_socktype not supported" },
	{ 11, EAI_SYSTEM, "System error" },
	{ 14, EAI_OVERFLOW, "argument buffer overflow" },
};
static int eai_to_darwin(int h)
{
	for (size_t i = 0; i < sizeof eai / sizeof eai[0]; i++)
		if (eai[i].h == h)
			return eai[i].d;
	return h ? 8 : 0;		/* NODATA, ADDRFAMILY: "not known" covers them */
}
static const char *g_gai_strerror(int d)
{
	for (size_t i = 0; i < sizeof eai / sizeof eai[0]; i++)
		if (eai[i].d == d)
			return eai[i].text;
	return d ? "Unknown error" : "Success";
}
static void g_freeaddrinfo(struct d_addrinfo *a)
{
	while (a) {
		struct d_addrinfo *n = a->next;
		free(a->canonname);
		free(a);		/* the address is in the same block */
		a = n;
	}
}
static int g_getaddrinfo(const char *host, const char *serv, const struct d_addrinfo *hint,
    struct d_addrinfo **out)
{
	struct addrinfo hh = { 0 }, *res = NULL;
	struct d_addrinfo **tail = out;

	*out = NULL;
	if (hint) {
		int f = hint->flags;
		hh.ai_family = af_to_host(hint->family);
		if (hh.ai_family < 0)
			return 5;
		hh.ai_socktype = hint->socktype;
		hh.ai_protocol = hint->protocol;
		hh.ai_flags = (f & 1 ? AI_PASSIVE : 0) | (f & 2 ? AI_CANONNAME : 0) |
		    (f & 4 ? AI_NUMERICHOST : 0) | (f & 0x1000 ? AI_NUMERICSERV : 0) |
		    (f & 0x100 ? AI_ALL : 0) | (f & 0x400 ? AI_ADDRCONFIG : 0) |
		    (f & 0xa00 ? AI_V4MAPPED : 0);
	}
	int r = getaddrinfo(host, serv, hint ? &hh : NULL, &res);
	if (r)
		return eai_to_darwin(r);
	for (struct addrinfo *a = res; a; a = a->ai_next) {
		uint32_t len = sizeof(struct d_sockaddr);
		struct d_addrinfo *d = xcalloc(1, sizeof *d + len);
		d->flags = hint ? hint->flags : 0;
		d->family = af_to_darwin(a->ai_family);
		d->socktype = a->ai_socktype;
		d->protocol = a->ai_protocol;
		d->addr = d + 1;
		struct sockaddr_storage ss;
		memset(&ss, 0, sizeof ss);
		memcpy(&ss, a->ai_addr, a->ai_addrlen);
		addr_to_darwin(&ss, a->ai_addrlen, d->addr, &len);
		d->addrlen = len;
		d->canonname = a->ai_canonname ? xstrdup(a->ai_canonname) : NULL;
		*tail = d;
		tail = &d->next;
	}
	freeaddrinfo(res);
	return 0;
}
static int g_getnameinfo(const void *a, uint32_t len, char *host, uint32_t hl, char *serv,
    uint32_t sl, int f)
{
	struct sockaddr_storage h;
	socklen_t n;
	if (addr_to_host(a, len, &h, &n))
		return 5;
	return eai_to_darwin(getnameinfo((struct sockaddr *)&h, n, host, hl, serv, sl,
	    (f & 1 ? NI_NOFQDN : 0) | (f & 2 ? NI_NUMERICHOST : 0) | (f & 4 ? NI_NAMEREQD : 0) |
	    (f & 8 ? NI_NUMERICSERV : 0) | (f & 0x10 ? NI_DGRAM : 0)));
}
/* struct hostent agrees apart from the family number inside. */
static struct hostent *fix_host(struct hostent *h)
{
	if (h)
		h->h_addrtype = af_to_darwin(h->h_addrtype);
	return h;
}
static struct hostent *g_gethostbyname(const char *n) { return fix_host(gethostbyname(n)); }
static struct hostent *g_gethostbyname2(const char *n, int af)
{
	return af_to_host(af) < 0 ? NULL : fix_host(gethostbyname2(n, af_to_host(af)));
}
static struct hostent *g_gethostbyaddr(const void *a, uint32_t l, int af)
{
	return af_to_host(af) < 0 ? NULL : fix_host(gethostbyaddr(a, l, af_to_host(af)));
}
static int *g___h_errno(void)
{
	static _Thread_local int e;
	e = h_errno;			/* the values agree */
	return &e;
}
static const char *g_inet_ntop(int af, const void *a, char *b, uint32_t n)
{
	int h = af_to_host(af);
	if (h < 1) {
		errno = EAFNOSUPPORT;
		return NULL;
	}
	return inet_ntop(h, a, b, n);
}
static int g_inet_pton(int af, const char *s, void *a)
{
	int h = af_to_host(af);
	return h < 1 ? fail(EAFNOSUPPORT) : inet_pton(h, s, a);
}

/* ---- interfaces ---- */

struct d_ifaddrs {
	struct d_ifaddrs *next;
	char *name;
	uint32_t flags;
	void *addr, *mask, *dst, *data;
};
struct ifblock { struct d_ifaddrs i; struct d_sockaddr a[3]; char name[IF_NAMESIZE]; };

static void *if_addr(const struct sockaddr *s, const char *name, struct d_sockaddr *d)
{
	struct sockaddr_storage ss;
	socklen_t n;
	uint32_t len = sizeof *d;

	if (!s)
		return NULL;
	if (s->sa_family == AF_INET)
		n = sizeof(struct sockaddr_in);
	else if (s->sa_family == AF_INET6)
		n = sizeof(struct sockaddr_in6);
	else {
#ifdef __linux__
		if (s->sa_family != AF_PACKET)
			return NULL;
		/* sockaddr_dl: index, type, name length, address length, selector, data */
		const struct sockaddr_ll *l = (const void *)s;
		size_t nl = strlen(name), al = l->sll_halen > 8 ? 8 : l->sll_halen;
		if (l->sll_hatype == 772)	/* loopback has no address, not a zero one */
			al = 0;
		uint16_t index = (uint16_t)l->sll_ifindex;
		d->len = (uint8_t)(8 + nl + al < 20 ? 20 : 8 + nl + al);
		d->family = D_AF_LINK;
		memcpy(d->data, &index, 2);
		d->data[2] = l->sll_hatype == 772 ? 24 : 6;	/* IFT_LOOP, IFT_ETHER */
		d->data[3] = (char)nl;
		d->data[4] = (char)al;
		memcpy(d->data + 6, name, nl);
		memcpy(d->data + 6 + nl, l->sll_addr, al);
#else
		(void)name;
		memcpy(d, s, s->sa_len < sizeof *d ? s->sa_len : sizeof *d);
#endif
		return d;
	}
	memset(&ss, 0, sizeof ss);
	memcpy(&ss, s, n);
	addr_to_darwin(&ss, n, d, &len);
	return d;
}
static int g_getifaddrs(struct d_ifaddrs **out)
{
	struct ifaddrs *h;
	struct d_ifaddrs **tail = out;

	*out = NULL;
	if (getifaddrs(&h) < 0)
		return -1;
	for (struct ifaddrs *i = h; i; i = i->ifa_next) {
		struct ifblock *b = xcalloc(1, sizeof *b);
		snprintf(b->name, sizeof b->name, "%s", i->ifa_name);
		b->i.name = b->name;
		unsigned f = i->ifa_flags;
		b->i.flags = (f & IFF_UP ? 1 : 0) | (f & IFF_BROADCAST ? 2 : 0) |
		    (f & IFF_LOOPBACK ? 8 : 0) | (f & IFF_POINTOPOINT ? 0x10 : 0) |
		    (f & IFF_RUNNING ? 0x40 : 0) | (f & IFF_NOARP ? 0x80 : 0) |
		    (f & IFF_PROMISC ? 0x100 : 0) | (f & IFF_MULTICAST ? 0x8000 : 0);
		b->i.addr = if_addr(i->ifa_addr, b->name, &b->a[0]);
		b->i.mask = if_addr(i->ifa_netmask, b->name, &b->a[1]);
		b->i.dst = if_addr(i->ifa_dstaddr, b->name, &b->a[2]);
		*tail = &b->i;
		tail = &b->i.next;
	}
	freeifaddrs(h);
	return 0;
}
static void g_freeifaddrs(struct d_ifaddrs *i);

/*
 * sysctl(CTL_NET, PF_ROUTE, 0, family, NET_RT_IFLIST or IFLIST2, index): the
 * same list as a series of routing messages. Go reads interfaces this way.
 */
struct msgs { uint8_t *b; size_t n, room; };
static void *msg_add(struct msgs *m, const void *p, size_t n)
{
	size_t pad = (n + 3) & ~(size_t)3;
	if (m->n + pad > m->room) {
		m->room = (m->room + pad) * 2;
		uint8_t *bigger = xcalloc(1, m->room);
		if (m->n)
			memcpy(bigger, m->b, m->n);
		free(m->b);
		m->b = bigger;
	}
	void *at = m->b + m->n;
	if (p)
		memcpy(at, p, n);
	m->n += pad;
	return at;
}
static void msg_addr(struct msgs *m, const void *a)
{
	static const uint8_t none[4] = { 4 };		/* an absent address still takes space */
	const struct d_sockaddr *s = a;
	msg_add(m, s ? a : none, s ? s->len : 4);
}
static void put16(uint8_t *p, size_t at, uint16_t v) { memcpy(p + at, &v, 2); }
static void put32(uint8_t *p, size_t at, uint32_t v) { memcpy(p + at, &v, 4); }

int net_iflist(int what, int only, void *old, size_t *len)
{
	struct d_ifaddrs *all, *i, *k;
	struct msgs m = { NULL, 0, 0 };
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), r = 0;

	if (what == 6)
		WARN_ONCE("sysctl: the interface list leaves out multicast addresses");
	if (g_getifaddrs(&all) < 0) {
		if (s >= 0)
			close(s);
		return -1;
	}
	for (i = all; i; i = i->next) {
		unsigned index = if_nametoindex(i->name);
		for (k = all; k != i && strcmp(k->name, i->name); k = k->next)
			;
		if (k != i || !index || (only && (unsigned)only != index))
			continue;		/* each interface once */

		size_t start = m.n, hdr = what == 6 ? 160 : 112, data = what == 6 ? 32 : 16;
		struct d_sockaddr *link = NULL, plain;
		for (k = i; k; k = k->next)
			if (!strcmp(k->name, i->name) && k->addr &&
			    ((struct d_sockaddr *)k->addr)->family == D_AF_LINK)
				link = k->addr;
		if (!link) {			/* the name must be there even so */
			size_t nl = strlen(i->name);
			memset(&plain, 0, sizeof plain);
			plain.len = 20;
			plain.family = D_AF_LINK;
			put16((uint8_t *)plain.data, 0, (uint16_t)index);
			plain.data[2] = i->flags & 8 ? 24 : 6;
			plain.data[3] = (char)nl;
			memcpy(plain.data + 6, i->name, nl > 15 ? 15 : nl);
			if (8 + nl > 20)
				plain.len = (uint8_t)(8 + nl);
			link = &plain;
		}
		struct ifreq q;
		memset(&q, 0, sizeof q);
		snprintf(q.ifr_name, sizeof q.ifr_name, "%s", i->name);
		int mtu = s >= 0 && !ioctl(s, SIOCGIFMTU, &q) ? q.ifr_mtu : 0;
		uint8_t *h = msg_add(&m, NULL, hdr);
		h[2] = 5;			/* RTM_VERSION */
		h[3] = what == 6 ? 0x12 : 0xe;	/* RTM_IFINFO2, RTM_IFINFO */
		put32(h, 4, 0x10);		/* RTA_IFP */
		put32(h, 8, i->flags);
		put16(h, 12, (uint16_t)index);
		h[data] = (uint8_t)link->data[2];
		h[data + 3] = (uint8_t)link->data[4];
		put32(h, data + 8, (uint32_t)mtu);
		msg_addr(&m, link);
		put16(m.b, start, (uint16_t)(m.n - start));

		for (k = all; k; k = k->next) {
			if (strcmp(k->name, i->name) || !k->addr ||
			    ((struct d_sockaddr *)k->addr)->family == D_AF_LINK)
				continue;
			start = m.n;
			h = msg_add(&m, NULL, 20);
			h[2] = 5;
			h[3] = 0xc;		/* RTM_NEWADDR */
			put32(h, 4, 0x4 | 0x20 | 0x80);	/* NETMASK, IFA, BRD, in that order */
			put16(h, 12, (uint16_t)index);
			msg_addr(&m, k->mask);
			msg_addr(&m, k->addr);
			msg_addr(&m, k->dst);
			put16(m.b, start, (uint16_t)(m.n - start));
		}
	}
	if (s >= 0)
		close(s);
	g_freeifaddrs(all);
	if (old && *len < m.n) {
		errno = ENOMEM;
		r = -1;
	} else if (old && m.n)
		memcpy(old, m.b, m.n);
	if (!r)
		*len = m.n;
	free(m.b);
	return r;
}
static void g_freeifaddrs(struct d_ifaddrs *i)
{
	while (i) {
		struct d_ifaddrs *n = i->next;
		free(i);
		i = n;
	}
}

/* ---- the system's DNS settings, for programs with their own resolver ---- */

#pragma pack(push, 4)
struct dns_resolver {
	char *domain;
	int32_t nserver;
	void **server;
	uint16_t port;
	int32_t nsearch;
	char **search;
	int32_t nsort;
	void *sort;
	char *options;
	uint32_t timeout, order, ifindex, flags, reach, reserved[10];
};
struct dns_config {
	int32_t nresolver;
	struct dns_resolver **resolver;
	int32_t nscoped;
	void *scoped;
	uint32_t reserved[10];
};
#pragma pack(pop)

/* One allocation holds everything, so freeing it is simple. */
struct dns_block {
	struct dns_config c;
	struct dns_resolver r, *rp;
	void *server[8];
	struct d_sockaddr addr[8];
	char *search[8], names[1024];
};
static struct dns_config *g_dns_configuration_copy(void)
{
	struct dns_block *b = xcalloc(1, sizeof *b);
	char line[1024], *save, *w;
	size_t used = 0;
	FILE *f = fopen("/etc/resolv.conf", "re");

	while (f && fgets(line, sizeof line, f)) {
		if (!(w = strtok_r(line, " \t\r\n", &save)))
			continue;
		if (!strcmp(w, "nameserver") && b->r.nserver < 8 &&
		    (w = strtok_r(NULL, " \t\r\n", &save))) {
			struct sockaddr_storage s;
			uint32_t len = sizeof b->addr[0];
			struct sockaddr_in *v4 = (void *)&s;
			struct sockaddr_in6 *v6 = (void *)&s;
			memset(&s, 0, sizeof s);
			w[strcspn(w, "%")] = 0;
			if (inet_pton(AF_INET, w, &v4->sin_addr) == 1)
				s.ss_family = AF_INET;
			else if (inet_pton(AF_INET6, w, &v6->sin6_addr) == 1)
				s.ss_family = AF_INET6;
			else
				continue;
			int k = b->r.nserver++;
			addr_to_darwin(&s, s.ss_family == AF_INET ? sizeof *v4 : sizeof *v6,
			    &b->addr[k], &len);
			b->server[k] = &b->addr[k];
		} else if (!strcmp(w, "search") || !strcmp(w, "domain")) {
			while ((w = strtok_r(NULL, " \t\r\n", &save)) && b->r.nsearch < 8 &&
			    used + strlen(w) < sizeof b->names) {
				b->search[b->r.nsearch++] = strcpy(b->names + used, w);
				used += strlen(w) + 1;
			}
		}
	}
	if (f)
		fclose(f);
	b->r.server = b->server;
	b->r.search = b->search;
	b->r.reach = 2;			/* reachable */
	b->rp = &b->r;
	b->c.nresolver = 1;
	b->c.resolver = &b->rp;
	return &b->c;
}
static void g_dns_configuration_free(struct dns_config *c) { free(c); }
static const char *g_dns_configuration_notify_key(void)
{
	return "com.apple.system.SystemConfiguration.dns_configuration";
}

/* System-wide notifications: registering works, but nothing is ever posted. */
static int g_notify_register_file_descriptor(const char *name, int *fd, int flags, int *token)
{
	int p[2];
	(void)name;
	if ((flags & 1) || pipe(p) < 0)		/* NOTIFY_REUSE */
		return 1000000;			/* NOTIFY_STATUS_FAILED */
	fcntl(p[0], F_SETFD, FD_CLOEXEC);
	fcntl(p[1], F_SETFD, FD_CLOEXEC);
	*fd = p[0];
	*token = p[1];		/* held open, so the reader never sees end-of-file */
	return 0;
}
static int g_notify_cancel(int token) { return close(token) < 0 ? 2 : 0; }

static int g___darwin_check_fd_set_overflow(int n, const void *set, int unlimited)
{
	(void)set;
	return n >= 0 && (unlimited || n < 1024);
}

const struct builtin net_builtins[] = {
	F(listen) F(shutdown) F(getservbyname) F(getservbyport) F(getprotobyname)
	F(getprotobynumber) F(if_nametoindex) F(if_indextoname) F(if_nameindex)
	F(if_freenameindex) F(inet_addr) F(inet_aton) F(inet_ntoa) F(hstrerror) F(sockatmark)
	F(htonl) F(htons) F(ntohl) F(ntohs)
	G(write) G(writev) G(close) G(dup) G(dup2) G(socket) G(socketpair) G(bind) G(connect)
	G(connectx) G(accept) G(getsockname) G(getpeername) G(send) G(sendto) G(sendmsg) G(recv)
	G(recvfrom) G(recvmsg) G(setsockopt) G(getsockopt) G(sendfile) G(getaddrinfo)
	G(freeaddrinfo) G(gai_strerror) G(getnameinfo) G(gethostbyname) G(gethostbyname2)
	G(gethostbyaddr) G(__h_errno) G(inet_ntop) G(inet_pton) G(getifaddrs) G(freeifaddrs)
	G(dns_configuration_copy) G(dns_configuration_free) G(dns_configuration_notify_key)
	G(notify_register_file_descriptor) G(notify_cancel) G(__darwin_check_fd_set_overflow)
	N("_in6addr_any", &in6addr_any) N("_in6addr_loopback", &in6addr_loopback)
	{ NULL, NULL }
};
