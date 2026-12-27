# PReV

PReV runs macOS command-line programs on Linux and bryairBSD (FreeBSD). It is
to Mach-O roughly what Wine is to PE: the program's own x86-64 code runs
directly on the CPU, and PReV supplies the loader and the system library it
expects. There is no emulation and no Apple code.

    make
    ./prev path/to/macos-program args...

## Status

Version 0.1. Works for plain C and many Rust command-line programs. The official
macOS builds of `jq` 1.7.1 and `ripgrep` 14.1.1 run on Linux.

| Area | State |
| --- | --- |
| Linux x86-64 | Tested |
| bryairBSD / FreeBSD amd64 | Compiles against the bryairBSD tree; **not yet run there** |
| Mach-O: universal files, dylibs, `@rpath`, both fixup formats, TLS, initialisers | Works |
| libSystem: files, processes, signals, pthreads, stdio, strings, maths | Broad subset (`prev --symbols`) |
| Raw `syscall` instructions | About 50 common calls |
| Networking, `termios`, `kqueue`, most of Mach and libdispatch, `dlopen` of files | Missing |
| C++ (`libc++`), exceptions, Rust unwinding | Missing |
| Go programs (`LC_UNIXTHREAD`) | Missing |
| Objective-C, CoreFoundation, AppKit and other frameworks | Missing |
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
3. Where they disagree there is a shim: `posix.c`, `thread.c`, `libc.c` and
   `spawn.c`. `darwin.h` describes the Darwin side and `translate.c` converts
   errno values, signals, flags and `struct stat`.
4. `trap.c` handles programs that make system calls directly. On Linux a
   seccomp filter turns Darwin call numbers into `SIGSYS`; FreeBSD kernels
   already send `SIGSYS` for them.

To add a function, write it in the matching file and list it in the table at
the end: `F(name)` passes the host's through, `G(name)` uses `g_name`. Use `F`
only if every argument type and constant is the same on Darwin.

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
needed. The kernel patch modifies FreeBSD's code, which keeps its own license.
