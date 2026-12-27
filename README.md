# PReV

PReV runs macOS command-line programs on Linux and bryairBSD (FreeBSD). It is
to Mach-O roughly what Wine is to PE: the program's own x86-64 code runs
directly on the CPU, and PReV supplies the loader and the system library it
expects. There is no emulation and no Apple code; the C++ library is LLVM's.

    make
    ./prev path/to/macos-program args...

## Status

Version 0.3. Works for many C, C++ and Rust command-line programs. These official
macOS builds run on Linux: `jq` 1.7.1, `ninja` 1.12.1, `protoc` 29.3,
`clang-format` 18.1.8, `ripgrep` 14.1.1, `fd` 10.2.0, `hyperfine` 1.18.0, `uv`
0.14.0, `oha` 1.8.0, `miniserve` 0.29.0, `dufs` 0.43.0 and the
[static-curl](https://github.com/stunnel/static-curl) build of `curl` 8.11.0.

| Area | State |
| --- | --- |
| Linux x86-64 | Tested |
| bryairBSD / FreeBSD amd64 | Compiles against the bryairBSD tree; **not yet run there** |
| Mach-O: universal files, dylibs, `@rpath`, both fixup formats, TLS, initialisers | Works |
| libSystem: files, processes, signals, pthreads, stdio, strings, maths | Broad subset (`prev --symbols`) |
| Networking: TCP, UDP, Unix sockets, name lookup, `kqueue` | Works. IPv6 is written, but only its address handling has been tested |
| HTTPS | Works for programs that bring their own TLS (OpenSSL, rustls), as most do |
| HTTPS through Apple's Secure Transport, or asking macOS to check certificates | Missing: such connections are refused, never trusted unchecked |
| Terminal settings (`termios`) | Works |
| `kqueue` signal events, most of Mach and libdispatch, `dlopen` of files | Missing |
| Raw `syscall` instructions | About 70 common calls |
| C++: `libc++`, exceptions, RTTI, threads, `std::filesystem`; Rust panics | Works |
| Go programs (`LC_UNIXTHREAD`) | Missing |
| Objective-C, AppKit and other frameworks | Missing, apart from a few functions common in command-line tools |
| arm64-only programs | Out of scope for now: would need an arm64 host or an emulator |

To see what a program needs that PReV lacks:

    ./prev --check path/to/macos-program

Missing functions don't stop a program from starting. PReV stops it, naming
the function, if it calls one. `PREV_DEBUG=1` shows what the loader does, and
`PREV_ROOT=DIR` makes it look for macOS libraries under `DIR` first.

PReV is not a sandbox. A Mac program run with it can do anything you can.

## How it works

1. `image.c` maps the program and its dylibs; `fixups.c` relocates them and
   binds each imported symbol to another image or to PReV's libSystem.
2. macOS, Linux and FreeBSD share the x86-64 calling convention, so functions
   whose types agree everywhere (`strlen`, `printf`, `sin`) go straight to the
   host's libc.
3. Where they disagree there is a shim: `posix.c`, `thread.c`, `libc.c`, `net.c`,
   `tty.c`, `spawn.c`, `locale.c` and `runtime.c`. `darwin.h` describes the Darwin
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
   and Security calls that command-line programs share. The trusted root
   certificates it reports are the host's.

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

With `ld64.lld` installed they also cover chained fixups.

## License

[BSD Zero Clause](LICENSE) (0BSD): do what you like with it, no attribution
needed. Two parts come from elsewhere: the files in `runtime/` are LLVM's, under
the [Apache License 2.0 with LLVM exceptions](runtime/LICENSE.TXT), and the kernel
patch modifies FreeBSD's code, which keeps its own license.
