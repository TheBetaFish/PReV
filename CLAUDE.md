# Rules for working on PReV

## 1. Versions are true decimals, and only the owner bumps them

Versions count up towards 1.0 as ordinary decimal numbers:

- 0.1 to 0.9,
- then 0.91 to 0.99,
- then 0.991 to 0.999.

Never use SemVer: no `0.10`, no `0.4.0`. After 0.9 comes 0.91.

Never change the version (`PREV_VERSION` in `src/prev.h`, and the README) without
the owner's explicit approval. Finishing a feature is not approval.

## 2. Only 0BSD code

PReV is written from scratch so that it can be 0BSD, the one license that asks for
nothing back. Code under any other license would bring its terms along, so **no
code goes in unless it is 0BSD**. What counts is the license, not who wrote it: no
project is banned by name.

- **Not allowed:** GPL, LGPL, MPL, Apache, MIT, 2- and 3-clause BSD, Apple's APSL,
  and code with no license at all. Don't copy it, and don't translate or paraphrase
  it either. Darling itself is GPL, so its code is out.
- **Allowed:** code its authors released under 0BSD, whoever they are.
- **Check each file, not just the project.** A repository with a 0BSD `LICENSE` can
  hold files under other terms. Look for `SPDX-License-Identifier` lines, license
  text at the top of files, and `LICENSE` files in subfolders. A file with no notice
  of its own is under the repository's license.
- **Everything else is written new** from public Apple/Darwin ABI specifications
  (Apple's published documentation, public headers and man pages) and from watching
  what real programs do. Facts such as constants, struct layouts and function
  signatures are fine to use.
- **Say where 0BSD code came from** in the README's credits. The license doesn't ask
  for it; we do it to be kind.

### Indium

[darlinghq/indium](https://github.com/darlinghq/indium) (Metal on top of Vulkan) is
0BSD and may be used, although it comes from the Darling developers. Not all of it,
though. As of commit `e0507e1`, leave out:

- `private-include/indium/external-image-ownership.private.hpp`, which is MPL-2.0.
  `src/indium/command-buffer.cpp` includes it, so PReV needs a replacement, written
  from the Vulkan specification without working from that file.
- all of `test/`, which has MPL-2.0 files and Apple's MIT-licensed shaders.

Check again whenever a newer version is taken:

    grep -rnE 'SPDX-License-Identifier|Permission is hereby granted|General Public' . | grep -v 0BSD

This covers Indium only. `darling-metal`, `mslc` and the other Darling projects need
their own check first.

### Already here under other terms

These two are the only exceptions, and the README lists them. Don't add another
without the owner's explicit approval.

- `runtime/`: LLVM's C++ runtime (Apache 2.0 with LLVM exceptions).
- the bryairBSD kernel patch, which changes FreeBSD's own code.

Using a library that is already on the user's system, such as `libc`, `libcrypto` or
Vulkan, is not copying it.

## 3. No silent stubs

Never write a stub that just returns 0 (or any other made-up success) without
logging a warning. Use `STUB("what the caller is missing")` from `src/prev.h`,
which warns on stderr the first time the function is called. Returning an honest
error is better still, when callers can cope with one.
