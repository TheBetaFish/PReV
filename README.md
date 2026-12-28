# PReV

PReV runs macOS command-line programs on Linux and bryairBSD (FreeBSD). It is
to Mach-O roughly what Wine is to PE: the program's own x86-64 code runs
directly on the CPU, and PReV supplies the loader and the system library it
expects. There is no emulation and no Apple code; the C++ library is LLVM's.

    make
    ./prev path/to/macos-program args...

## Why start from scratch

So that all of it can be [0BSD](LICENSE), which we think is the one truly free
license. The GPL makes you share your changes under the GPL. MIT and the other BSD
licenses make you carry their notice around forever. 0BSD asks for nothing: use
PReV, change it, sell it, build it into something closed, and never mention where
it came from.

Starting from somebody else's code usually means taking on their terms. So the rule
is about licenses, not about who wrote what: code that is 0BSD is welcome, and
nothing else goes in. [Darling](https://github.com/darlinghq/darling), the best-known
project of this kind, is under the GPL, so its code can't. Everything else is written
new, from public documentation and headers and from watching what real programs ask
for.

For Metal graphics the plan is to use
[Indium](https://github.com/darlinghq/indium), which implements Metal on top of
Vulkan and is 0BSD. Its tests and one header are under other licenses, so those stay
out. It isn't part of PReV yet: Mac programs reach Metal through Objective-C, which
has to come first.

The few parts that aren't 0BSD are listed under [License](#license).

## Status

Version 0.4. Works for many C, C++, Rust and Go command-line programs. These
official macOS builds run on Linux: `jq` 1.7.1, `ninja` 1.12.1, `protoc` 29.3,
`clang-format` 18.1.8, `ripgrep` 14.1.1, `fd` 10.2.0, `hyperfine` 1.18.0, `uv`
0.14.0, `oha` 1.8.0, `miniserve` 0.29.0, `dufs` 0.43.0, the
[static-curl](https://github.com/stunnel/static-curl) build of `curl` 8.11.0, and
in Go `gh` 2.63.2, `rclone` 1.68.2, `caddy` 2.8.4, `lazygit` 0.44.1, `fzf` 0.56.3,
`yq` 4.44.6, `age` 1.2.0, `hugo` 0.139.4 and `docker-compose` 2.31.0. `mdbook` 0.4.43
is a Rust one that watches files.

| Area | State |
| --- | --- |
| Linux x86-64 | Tested |
| bryairBSD / FreeBSD amd64 | Compiles against the bryairBSD tree; **not yet run there** |
| Mach-O: universal files, dylibs, `@rpath`, both fixup formats, TLS, initialisers | Works |
| libSystem: files, processes, signals, pthreads, stdio, strings, maths | Broad subset (`prev --symbols`) |
| Networking: TCP, UDP, Unix sockets, name lookup, `kqueue` | Works. IPv6 is written, but only its address handling has been tested |
| HTTPS | Works for programs that bring their own TLS (OpenSSL, rustls), as most do |
| Asking macOS to check a certificate, as Go programs do | Works, using the host's `libcrypto` and trusted certificates. Without them every certificate is refused |
| HTTPS through Apple's Secure Transport | Missing: such connections fail |
| Terminal settings (`termios`) | Works |
| Watching files: `EVFILT_VNODE` and FSEvents | Works: `docker-compose watch`, `hugo server`, `mdbook watch` |
| `kqueue` signal events, most of Mach and libdispatch (there are serial queues and semaphores), `dlopen` of files | Missing |
| Raw `syscall` instructions | About 70 common calls |
| C++: `libc++`, exceptions, RTTI, threads, `std::filesystem`; Rust panics | Works |
| Go programs | Works, with or without cgo. Go's own tests pass for the runtime, `net/http`, `crypto/x509` and about 35 other packages, bar a few cases |
| Objective-C, AppKit and other frameworks | Missing, apart from a few functions common in command-line tools |
| arm64-only programs | Out of scope for now: would need an arm64 host or an emulator |

To see what a program needs that PReV lacks:

    ./prev --check path/to/macos-program

Known gaps for Go programs: `ptrace`, extended attributes, and network interfaces'
multicast addresses, which come back empty.

Missing functions don't stop a program from starting. PReV stops it, naming
the function, if it calls one. `PREV_DEBUG=1` shows what the loader does, and
`PREV_ROOT=DIR` makes it look for macOS libraries under `DIR` first.

A few functions only pretend to work, because programs are fine without them. Each
says so once on stderr; `PREV_WARN=0` hides that.

### Watching files

FSEvents uses `inotify` on Linux and `kqueue` on FreeBSD, and differs from a Mac in
a few ways:

- A program can't ask to be spared its own changes (`IgnoreSelf`): it gets them too.
- There is no journal. "What changed since event X" is worked out from the times on
  the files, so it can't name files deleted while nobody was watching.
- Linux limits how many folders can be watched. If a tree is too big, PReV says so;
  raise `fs.inotify.max_user_watches`.
- `kqueue` needs an open descriptor for every file. Past seven eighths of the limit
  (`ulimit -n`) PReV tells the program which files it can't follow.
- `kqueue` can't tell a file moved in from elsewhere from a new one.

`PREV_WATCH=kqueue` uses the FreeBSD way on Linux, for testing.

### Running Mac programs by name

A Mac program started by another Mac program just works. For your shell and other
Linux programs to start one directly, tell Linux that PReV opens such files,
giving the full path to your `prev`:

    printf '%s\n' ':macho:M::\xcf\xfa\xed\xfe\x07\x00\x00\x01::/usr/local/bin/prev:' | sudo tee /etc/binfmt.d/prev.conf
    sudo systemctl restart systemd-binfmt

This covers x86-64 files, not universal ones. To undo it, delete the file and
restart the service again.

PReV is not a sandbox. A Mac program run with it can do anything you can.

## How it works

1. `image.c` maps the program and its dylibs; `fixups.c` relocates them and
   binds each imported symbol to another image or to PReV's libSystem.
2. macOS, Linux and FreeBSD share the x86-64 calling convention, so functions
   whose types agree everywhere (`strlen`, `printf`, `sin`) go straight to the
   host's libc.
3. Where they disagree there is a shim: `posix.c`, `thread.c`, `libc.c`, `net.c`,
   `tty.c`, `spawn.c`, `locale.c`, `runtime.c`, `unixapi.c` and `sysinfo.c`. `darwin.h` describes the Darwin
   side and `translate.c` converts errno values, signals, flags and `struct stat`.
4. `trap.c` handles programs that make system calls directly. On Linux a
   seccomp filter turns Darwin call numbers into `SIGSYS`; FreeBSD kernels
   already send `SIGSYS` for them.
5. C++ programs get a real macOS `libc++.1.dylib`, and anything that unwinds
   the stack gets `libunwind.dylib`. The host's own C++ library wouldn't do:
   its mutexes, locales and stream positions are laid out differently.
6. `kqueue.c` builds `kqueue` out of `epoll`, `timerfd`, `inotify` and friends on
   Linux. FreeBSD has the real one.
7. `frameworks.c` has basic CoreFoundation values and the few SystemConfiguration
   and Security calls that command-line programs share. `trust.c` checks
   certificates for it with the host's `libcrypto`, loaded only when needed.
8. `fsevents.c` is FSEvents. It gets changes from `watch_inotify.c` or
   `watch_kqueue.c` and delivers them through the queues and run loops in `dispatch.c`.
9. Go brings its own runtime and depends on details most programs never see: the
   order of things on the starting stack, a slot at `%gs:0x30` in every thread,
   and signal handlers that change the interrupted code's registers. `main.c`,
   `thread.c` and `posix.c` provide those.

To add a function, write it in the matching file and list it in the table at
the end: `F(name)` passes the host's through, `G(name)` uses `g_name`. Use `F`
only if every argument type and constant is the same on Darwin.

## The C++ runtime

`runtime/` holds LLVM's libc++, libc++abi and libunwind, compiled for macOS.
They are checked in so that building PReV needs only a C compiler. To rebuild
them from the sources that come with Zig:

    ZIG="python3 -m ziglang" tools/build-runtime.sh

`prev` finds them next to itself in `runtime/`, in `../lib/prev` after
`make install`, or in `$PREV_RUNTIME`.

## bryairBSD kernel patch

When FreeBSD sends `SIGSYS`, the number of the attempted call is already lost,
so PReV has to guess it from the instructions before the call.
`patches/bryairbsd-sigsys-syscall.patch` makes the kernel report it in
`si_syscall`. It applies to the current tree but has not been built or booted.
Programs that only use libSystem, which is most of them, don't need it.

## Tests

The tests are compiled for macOS against Apple's real headers, which ship with
Zig, so they check PReV's idea of the ABI against the true one.

    pip install ziglang
    make check ZIG="python3 -m ziglang"

With `ld64.lld` installed they also cover chained fixups, and with `go` a Go
program.

## Credits

0BSD doesn't ask for credit. These are here from the kindness of our hearts:

- [Iglunix](https://github.com/iglunix) (Iglunix Is Like Unix) and Ella Stanforth, who
  started [Indium](https://github.com/iglunix/indium) and made it 0BSD.
- [darlinghq](https://github.com/darlinghq), Darling's developers, whose
  [fork of Indium](https://github.com/darlinghq/indium) grew it into the Metal
  implementation we plan to use.

Thank you!

## License

[BSD Zero Clause](LICENSE) (0BSD): do what you like with it, no attribution
needed. Two parts come from elsewhere: the files in `runtime/` are LLVM's, under
the [Apache License 2.0 with LLVM exceptions](runtime/LICENSE.TXT), and the kernel
patch modifies FreeBSD's code, which keeps its own license.
