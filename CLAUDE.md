# Rules for working on PReV

## 1. Versions are true decimals, and only the owner bumps them

Versions count up towards 1.0 as ordinary decimal numbers:

- 0.1 to 0.9,
- then 0.91 to 0.99,
- then 0.991 to 0.999.

Never use SemVer: no `0.10`, no `0.4.0`. After 0.9 comes 0.91.

Never change the version (`PREV_VERSION` in `src/prev.h`, and the README) without
the owner's explicit approval. Finishing a feature is not approval.

## 2. Clean-room code only

Write code from public Apple/Darwin ABI specifications: Apple's published
documentation, public headers and man pages. Do not copy code from Darling or
from any GPL project, and do not translate or paraphrase it either.

## 3. No silent stubs

Never write a stub that just returns 0 (or any other made-up success) without
logging a warning. Use `STUB("what the caller is missing")` from `src/prev.h`,
which warns on stderr the first time the function is called. Returning an honest
error is better still, when callers can cope with one.
