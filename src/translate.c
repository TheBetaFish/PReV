/* Number and structure translation between Darwin and the host. */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include "darwin.h"

/* Darwin 1-34 match every host we support, except 11 (EDEADLK) on Linux. */
static const struct { int d, h; } errs[] = {
	{ 11, EDEADLK }, { 35, EAGAIN }, { 36, EINPROGRESS }, { 37, EALREADY },
	{ 38, ENOTSOCK }, { 39, EDESTADDRREQ }, { 40, EMSGSIZE }, { 41, EPROTOTYPE },
	{ 42, ENOPROTOOPT }, { 43, EPROTONOSUPPORT }, { 44, ESOCKTNOSUPPORT },
	{ 45, ENOTSUP }, { 46, EPFNOSUPPORT }, { 47, EAFNOSUPPORT }, { 48, EADDRINUSE },
	{ 49, EADDRNOTAVAIL }, { 50, ENETDOWN }, { 51, ENETUNREACH }, { 52, ENETRESET },
	{ 53, ECONNABORTED }, { 54, ECONNRESET }, { 55, ENOBUFS }, { 56, EISCONN },
	{ 57, ENOTCONN }, { 58, ESHUTDOWN }, { 59, ETOOMANYREFS }, { 60, ETIMEDOUT },
	{ 61, ECONNREFUSED }, { 62, ELOOP }, { 63, ENAMETOOLONG }, { 64, EHOSTDOWN },
	{ 65, EHOSTUNREACH }, { 66, ENOTEMPTY }, { 68, EUSERS }, { 69, EDQUOT },
	{ 70, ESTALE }, { 71, EREMOTE }, { 77, ENOLCK }, { 78, ENOSYS },
	{ 84, EOVERFLOW }, { 89, ECANCELED }, { 90, EIDRM }, { 91, ENOMSG },
	{ 92, EILSEQ }, { 94, EBADMSG }, { 95, EMULTIHOP }, { 97, ENOLINK },
	{ 100, EPROTO }, { 102, EOPNOTSUPP }, { 104, ENOTRECOVERABLE }, { 105, EOWNERDEAD },
#ifdef __linux__
	{ 93, ENODATA },	/* how Linux spells ENOATTR */
	{ 96, ENODATA }, { 98, ENOSR }, { 99, ENOSTR }, { 101, ETIME },
#else
	{ 93, ENOATTR },
#endif
};
#define NERR (sizeof errs / sizeof errs[0])

int errno_to_darwin(int h)
{
	for (size_t i = 0; i < NERR; i++)
		if (errs[i].h == h)
			return errs[i].d;
	return h <= 34 ? h : 22;	/* EINVAL for anything Darwin can't express */
}

int errno_to_host(int d)
{
	for (size_t i = 0; i < NERR; i++)
		if (errs[i].d == d)
			return errs[i].h;
	return d;
}

/* Indexed by Darwin signal number. FreeBSD's numbering is the same. */
static const int sigs[32] = {
	0, SIGHUP, SIGINT, SIGQUIT, SIGILL, SIGTRAP, SIGABRT,
#ifdef SIGEMT
	SIGEMT,
#else
	-1,
#endif
	SIGFPE, SIGKILL, SIGBUS, SIGSEGV, SIGSYS, SIGPIPE, SIGALRM, SIGTERM,
	SIGURG, SIGSTOP, SIGTSTP, SIGCONT, SIGCHLD, SIGTTIN, SIGTTOU, SIGIO,
	SIGXCPU, SIGXFSZ, SIGVTALRM, SIGPROF, SIGWINCH,
#ifdef SIGINFO
	SIGINFO,
#else
	-1,
#endif
	SIGUSR1, SIGUSR2,
};

int sig_to_host(int d) { return d >= 0 && d < 32 ? sigs[d] : -1; }

int sig_to_darwin(int h)
{
	for (int i = 0; i < 32; i++)
		if (sigs[i] == h)
			return i;
	return 0;
}

void sigset_to_host(uint32_t d, sigset_t *h)
{
	sigemptyset(h);
	for (int i = 1; i < 32; i++)
		/* SIGSYS carries raw guest syscalls, so it must stay deliverable. */
		if ((d >> (i - 1) & 1) && sigs[i] > 0 && sigs[i] != SIGSYS)
			sigaddset(h, sigs[i]);
}

uint32_t sigset_to_darwin(const sigset_t *h)
{
	uint32_t d = 0;
	for (int i = 1; i < 32; i++)
		if (sigs[i] > 0 && sigismember(h, sigs[i]) == 1)
			d |= 1u << (i - 1);
	return d;
}

void stat_to_darwin(const struct stat *h, struct d_stat *d)
{
	memset(d, 0, sizeof *d);
	d->dev = (int32_t)h->st_dev;
	d->mode = (uint16_t)h->st_mode;
	d->nlink = (uint16_t)(h->st_nlink > 0xffff ? 0xffff : h->st_nlink);
	d->ino = h->st_ino;
	d->uid = h->st_uid;
	d->gid = h->st_gid;
	d->rdev = (int32_t)h->st_rdev;
	d->atim = h->st_atim;
	d->mtim = h->st_mtim;
	d->ctim = h->st_ctim;
#ifdef __FreeBSD__
	d->btim = h->st_birthtim;
	d->flags = h->st_flags & 0xffff;	/* UF_* low bits agree */
#else
	d->btim = h->st_ctim;		/* struct stat has no birth time here */
#endif
	d->size = h->st_size;
	d->blocks = h->st_blocks;
	d->blksize = (int32_t)h->st_blksize;
}

static const struct { int d, h; } ofl[] = {
	{ D_O_NONBLOCK, O_NONBLOCK }, { D_O_APPEND, O_APPEND }, { D_O_ASYNC, O_ASYNC },
	{ D_O_NOFOLLOW, O_NOFOLLOW }, { D_O_CREAT, O_CREAT }, { D_O_TRUNC, O_TRUNC },
	{ D_O_EXCL, O_EXCL }, { D_O_NOCTTY, O_NOCTTY }, { D_O_DIRECTORY, O_DIRECTORY },
	{ D_O_CLOEXEC, O_CLOEXEC }, { D_O_SYNC, O_SYNC }, { D_O_DSYNC, O_DSYNC },
};

int oflags_to_host(int d)
{
	int h = d & 3;
	for (size_t i = 0; i < sizeof ofl / sizeof ofl[0]; i++)
		if (d & ofl[i].d)
			h |= ofl[i].h;
	return h;
}

int oflags_to_darwin(int h)
{
	int d = h & 3;
	for (size_t i = 0; i < sizeof ofl / sizeof ofl[0]; i++)
		if ((h & ofl[i].h) == ofl[i].h)
			d |= ofl[i].d;
	return d;
}
