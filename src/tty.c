/* libSystem: terminal settings. */
#include <errno.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include "darwin.h"
#include "prev.h"

struct d_termios {
	uint64_t iflag, oflag, cflag, lflag;
	uint8_t cc[20];
	uint64_t ispeed, ospeed;
};
_Static_assert(sizeof(struct d_termios) == 72, "d_termios");

struct bit { uint32_t d, h; };
static const struct bit ibits[] = {
	{ 0x1, IGNBRK }, { 0x2, BRKINT }, { 0x4, IGNPAR }, { 0x8, PARMRK }, { 0x10, INPCK },
	{ 0x20, ISTRIP }, { 0x40, INLCR }, { 0x80, IGNCR }, { 0x100, ICRNL }, { 0x200, IXON },
	{ 0x400, IXOFF }, { 0x800, IXANY }, { 0x2000, IMAXBEL },
#ifdef IUTF8
	{ 0x4000, IUTF8 },
#endif
}, obits[] = {
	{ 0x1, OPOST }, { 0x2, ONLCR }, { 0x10, OCRNL }, { 0x20, ONOCR }, { 0x40, ONLRET },
}, cbits[] = {
	{ 0x400, CSTOPB }, { 0x800, CREAD }, { 0x1000, PARENB }, { 0x2000, PARODD },
	{ 0x4000, HUPCL }, { 0x8000, CLOCAL },
}, lbits[] = {
	{ 0x1, ECHOKE }, { 0x2, ECHOE }, { 0x4, ECHOK }, { 0x8, ECHO }, { 0x10, ECHONL },
	{ 0x20, ECHOPRT }, { 0x40, ECHOCTL }, { 0x80, ISIG }, { 0x100, ICANON }, { 0x400, IEXTEN },
	{ 0x400000, TOSTOP }, { 0x800000, FLUSHO }, { 0x20000000, PENDIN }, { 0x80000000u, NOFLSH },
};
/* Indexed by Darwin's V* number. */
static const int ccs[20] = { VEOF, VEOL, VEOL2, VERASE, VWERASE, VKILL, VREPRINT, -1, VINTR, VQUIT,
    VSUSP, -1, VSTART, VSTOP, VLNEXT, VDISCARD, VMIN, VTIME, -1, -1 };
static const tcflag_t sizes[4] = { CS5, CS6, CS7, CS8 };

#define COUNT(a) (sizeof a / sizeof a[0])
static uint64_t get(const struct bit *b, size_t n, tcflag_t h)
{
	uint64_t d = 0;
	for (size_t i = 0; i < n; i++)
		if (h & b[i].h)
			d |= b[i].d;
	return d;
}
/* Change only the bits Darwin knows about; leave the host's others alone. */
static void put(const struct bit *b, size_t n, uint64_t d, tcflag_t *h)
{
	for (size_t i = 0; i < n; i++)
		*h = d & b[i].d ? *h | b[i].h : *h & ~(tcflag_t)b[i].h;
}

static const struct { unsigned n; speed_t h; } speeds[] = {
	{ 0, B0 }, { 300, B300 }, { 1200, B1200 }, { 2400, B2400 }, { 4800, B4800 }, { 9600, B9600 },
	{ 19200, B19200 }, { 38400, B38400 }, { 57600, B57600 }, { 115200, B115200 }, { 230400, B230400 },
};
static uint64_t speed_get(speed_t h)
{
	for (size_t i = 0; i < COUNT(speeds); i++)
		if (speeds[i].h == h)
			return speeds[i].n;
	return 9600;
}

int g_tcgetattr(int fd, struct d_termios *d)
{
	struct termios h;
	if (tcgetattr(fd, &h) < 0)
		return -1;
	memset(d, 0, sizeof *d);
	d->iflag = get(ibits, COUNT(ibits), h.c_iflag);
	d->oflag = get(obits, COUNT(obits), h.c_oflag);
	d->cflag = get(cbits, COUNT(cbits), h.c_cflag);
	d->lflag = get(lbits, COUNT(lbits), h.c_lflag);
	for (unsigned i = 0; i < 4; i++)
		if ((h.c_cflag & CSIZE) == sizes[i])
			d->cflag |= i << 8;
	for (int i = 0; i < 20; i++) {
		cc_t c = ccs[i] < 0 ? (cc_t)_POSIX_VDISABLE : h.c_cc[ccs[i]];
		/* "Off" is 0xff on Darwin; VMIN and VTIME are numbers, not characters. */
		d->cc[i] = c == (cc_t)_POSIX_VDISABLE && i != 16 && i != 17 ? 0xff : c;
	}
	d->ispeed = speed_get(cfgetispeed(&h));
	d->ospeed = speed_get(cfgetospeed(&h));
	return 0;
}
int g_tcsetattr(int fd, int when, const struct d_termios *d)
{
	struct termios h;
	if (tcgetattr(fd, &h) < 0)
		return -1;
	put(ibits, COUNT(ibits), d->iflag, &h.c_iflag);
	put(obits, COUNT(obits), d->oflag, &h.c_oflag);
	put(lbits, COUNT(lbits), d->lflag, &h.c_lflag);
	if (!(when & 0x10)) {		/* TCSASOFT: leave the hardware settings */
		put(cbits, COUNT(cbits), d->cflag, &h.c_cflag);
		h.c_cflag = (h.c_cflag & ~(tcflag_t)CSIZE) | sizes[d->cflag >> 8 & 3];
		for (size_t i = 0; i < COUNT(speeds); i++) {
			if (speeds[i].n == d->ispeed)
				cfsetispeed(&h, speeds[i].h);
			if (speeds[i].n == d->ospeed)
				cfsetospeed(&h, speeds[i].h);
		}
	}
	for (int i = 0; i < 20; i++)
		if (ccs[i] >= 0)
			h.c_cc[ccs[i]] = d->cc[i] == 0xff && i != 16 && i != 17 ?
			    (cc_t)_POSIX_VDISABLE : d->cc[i];
	when &= 0xf;
	return tcsetattr(fd, when == 1 ? TCSADRAIN : when == 2 ? TCSAFLUSH : TCSANOW, &h);
}
static void g_cfmakeraw(struct d_termios *t)
{
	t->iflag &= ~(uint64_t)(0x1 | 0x2 | 0x8 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200);
	t->oflag &= ~(uint64_t)0x1;
	t->lflag &= ~(uint64_t)(0x8 | 0x10 | 0x80 | 0x100 | 0x400);
	t->cflag = (t->cflag & ~(uint64_t)(0x300 | 0x1000)) | 0x300 | 0x800;
	t->cc[16] = 1;
	t->cc[17] = 0;
}
static uint64_t g_cfgetispeed(const struct d_termios *t) { return t->ispeed; }
static uint64_t g_cfgetospeed(const struct d_termios *t) { return t->ospeed; }
static int g_cfsetispeed(struct d_termios *t, uint64_t s) { t->ispeed = s; return 0; }
static int g_cfsetospeed(struct d_termios *t, uint64_t s) { t->ospeed = s; return 0; }
static int g_cfsetspeed(struct d_termios *t, uint64_t s) { t->ispeed = t->ospeed = s; return 0; }
static int g_tcflush(int fd, int q)
{
	return tcflush(fd, q == 1 ? TCIFLUSH : q == 2 ? TCOFLUSH : TCIOFLUSH);
}

const struct builtin tty_builtins[] = {
	G(tcgetattr) G(tcsetattr) G(cfmakeraw) G(cfgetispeed) G(cfgetospeed) G(cfsetispeed)
	G(cfsetospeed) G(cfsetspeed) G(tcflush) F(tcdrain) F(tcsendbreak) F(tcgetsid)
	{ NULL, NULL }
};
