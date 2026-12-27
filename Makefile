# Works with GNU make and BSD make.
CC = cc
CFLAGS = -O2 -g
ZIG = zig
PREFIX = /usr/local
WARN = -Wall -Wextra -Wno-deprecated-declarations
PCFLAGS = -std=gnu11 -D_GNU_SOURCE -fno-strict-aliasing -fno-builtin $(WARN)
OBJS = src/main.o src/image.o src/fixups.o src/tlv.o src/trap.o src/builtin.o \
	src/translate.o src/posix.o src/thread.o src/libc.o src/spawn.o src/locale.o src/runtime.o \
	src/frameworks.o src/net.o src/kqueue.o src/tty.o src/trust.o \
	src/unixapi.o src/sysinfo.o src/dispatch.o \
	src/fsevents.o src/watch.o src/watch_inotify.o src/watch_kqueue.o src/asm.o
HDRS = src/prev.h src/macho.h src/darwin.h

all: prev

prev: $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o prev $(OBJS) -lpthread -lm

$(OBJS): $(HDRS)

.SUFFIXES: .c .S .o
.c.o:
	$(CC) $(PCFLAGS) $(CFLAGS) -c -o $@ $<
.S.o:
	$(CC) $(CFLAGS) -c -o $@ $<

check: prev
	ZIG="$(ZIG)" sh tests/run.sh

install: prev
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 prev $(DESTDIR)$(PREFIX)/bin/prev
	install -d $(DESTDIR)$(PREFIX)/lib/prev
	install -m 644 runtime/* $(DESTDIR)$(PREFIX)/lib/prev

clean:
	rm -rf prev $(OBJS) tests/out

.PHONY: all check install clean
