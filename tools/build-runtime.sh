#!/bin/sh
# Builds runtime/*.dylib: LLVM's libc++, libc++abi and libunwind for macOS
# x86_64, from the sources that ship with Zig. You only need this to update
# them; the results are checked in.
#   ZIG="python3 -m ziglang" tools/build-runtime.sh
set -e
cd "$(dirname "$0")/.."
ZIG=${ZIG:-zig}
LIB=$($ZIG env | sed -n 's/.*lib_dir"* *[=:] *"\([^"]*\)".*/\1/p')
OUT=$PWD/runtime
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT" "$TMP/inc"

# The options Apple's libc++ is built with, as far as the ABI is concerned.
cat > "$TMP/inc/__config_site" <<'EOF'
#ifndef _LIBCPP___CONFIG_SITE
#define _LIBCPP___CONFIG_SITE
#define _LIBCPP_ABI_VERSION 1
#define _LIBCPP_ABI_NAMESPACE __1
#define _LIBCPP_ABI_FORCE_ITANIUM 0
#define _LIBCPP_ABI_FORCE_MICROSOFT 0
#define _LIBCPP_HAS_THREADS 1
#define _LIBCPP_HAS_MONOTONIC_CLOCK 1
#define _LIBCPP_HAS_TERMINAL 1
#define _LIBCPP_HAS_MUSL_LIBC 0
#define _LIBCPP_HAS_THREAD_API_PTHREAD 1
#define _LIBCPP_HAS_THREAD_API_EXTERNAL 0
#define _LIBCPP_HAS_THREAD_API_WIN32 0
#define _LIBCPP_HAS_THREAD_API_C11 0
#define _LIBCPP_HAS_VENDOR_AVAILABILITY_ANNOTATIONS 0
#define _LIBCPP_HAS_FILESYSTEM 1
#define _LIBCPP_HAS_RANDOM_DEVICE 1
#define _LIBCPP_HAS_LOCALIZATION 1
#define _LIBCPP_HAS_UNICODE 1
#define _LIBCPP_HAS_WIDE_CHARACTERS 1
#define _LIBCPP_HAS_TIME_ZONE_DATABASE 0
#define _LIBCPP_INSTRUMENTED_WITH_ASAN 0
#define _LIBCPP_PSTL_BACKEND_SERIAL
#define _LIBCPP_HARDENING_MODE_DEFAULT 2
#define _LIBCPP_ASSERTION_SEMANTIC_DEFAULT 2
#define _LIBCPP_LIBC_APPLE 1
#endif
EOF
cat > "$TMP/inc/__assertion_handler" <<'EOF'
#pragma once
#include <__config>
#include <__verbose_abort>
#define _LIBCPP_ASSERTION_HANDLER(message) _LIBCPP_VERBOSE_ABORT("%s", message)
EOF

COMMON="-target x86_64-macos.11.0 -O2 -DNDEBUG -fPIC -funwind-tables -w"
CXX="$COMMON -std=c++23 -nostdinc++ -include $TMP/inc/__config_site -I$TMP/inc -I$LIB/libcxx/include
	-I$LIB/libcxxabi/include -fvisibility-inlines-hidden"

compile() {	# compile DIR FLAGS SOURCE...: objects go to DIR, in parallel
	dir=$TMP/$1 flags=$2
	shift 2
	mkdir -p "$dir"
	printf '%s\n' "$@" | xargs -P "$(getconf _NPROCESSORS_ONLN)" -I SRC sh -c '
		o=$2/$(echo "$1" | tr / _).o
		case $1 in *.cpp) x=c++ ;; *) x=cc ;; esac
		$4 $x $3 -c "$1" -o "$o"' sh SRC "$dir" "$flags" "$ZIG"
}

echo "libunwind"
# shellcheck disable=SC2046
compile unwind "$COMMON -I$LIB/libunwind/include -D_LIBUNWIND_IS_NATIVE_ONLY -fno-exceptions -fno-rtti -nostdinc++" \
	$(for f in libunwind.cpp UnwindLevel1.c UnwindLevel1-gcc-ext.c gcc_personality_v0.c \
	    UnwindRegistersRestore.S UnwindRegistersSave.S; do echo "$LIB/libunwind/src/$f"; done)
$ZIG cc -target x86_64-macos.11.0 -shared -s -Wl,-install_name,/usr/lib/system/libunwind.dylib \
	"$TMP"/unwind/*.o -o "$OUT/libunwind.dylib"

echo "libc++ and libc++abi"
# shellcheck disable=SC2046
compile cxx "$CXX -D_LIBCPP_BUILDING_LIBRARY -D_LIBCXXABI_BUILDING_LIBRARY -DLIBCXX_BUILDING_LIBCXXABI
	-DLIBC_NAMESPACE=__llvm_libc_common_utils -faligned-allocation
	-I$LIB/libcxx/src -I$LIB/libcxx/src/include -I$LIB/libcxxabi/src -I$LIB/libcxx/libc -I$LIB/libunwind/include" \
	$(find "$LIB/libcxx/src" -name '*.cpp' | grep -v -e /win32/ -e /pstl/ -e /experimental/ \
	    -e /new.cpp -e int128_builtins) \
	$(find "$LIB/libcxxabi/src" -name '*.cpp' | grep -v -e cxa_noexception)
$ZIG cc -target x86_64-macos.11.0 -shared -s -Wl,-install_name,/usr/lib/libc++.1.dylib \
	"$TMP"/cxx/*.o -o "$OUT/libc++.1.dylib"

cp "$LIB/libcxx/LICENSE.TXT" "$OUT/LICENSE.TXT"
ls -l "$OUT"
