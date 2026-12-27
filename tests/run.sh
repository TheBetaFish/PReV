#!/bin/sh
# Compiles the cases for macOS with Apple's real headers (shipped with Zig) and
# runs them under prev, once per dynamic-linking format.
# Needs zig (or ZIG="python3 -m ziglang" after `pip install ziglang`); ld64.lld
# is optional and adds the chained-fixups runs.
cd "$(dirname "$0")" || exit 1
ZIG=${ZIG:-zig}
PREV=$PWD/../prev
OUT=$PWD/out
if ! $ZIG version >/dev/null 2>&1; then
	echo "tests need zig; set ZIG to its command" >&2
	exit 2
fi
LLD=${LLD:-$(command -v ld64.lld || command -v ld64.lld-18 || true)}
LIBDIR=$($ZIG env | sed -n 's/.*lib_dir"* *[=:] *"\([^"]*\)".*/\1/p')
rm -rf "$OUT"
mkdir -p "$OUT"
# Older lld versions reject architectures they don't know.
sed 's/arm64e\.x1-/arm64e-/g' "$LIBDIR/libc/darwin/libSystem.tbd" > "$OUT/libSystem.tbd"
pass=0 fail=0

ok() { pass=$((pass + 1)); echo "ok    $1"; }
bad() { fail=$((fail + 1)); echo "FAIL  $1"; [ -z "$2" ] || echo "$2" | sed 's/^/      /'; }
# expect NAME STATUS OUTPUT command...
expect() {
	name=$1 want=$2 text=$3
	shift 3
	{ got=$("$@" 2>&1 </dev/null); st=$?; } 2>/dev/null	# hides "Aborted"
	if [ $st = "$want" ] && [ "$got" = "$text" ]; then ok "$name"
	else bad "$name" "exit $st, wanted $want
$got"; fi
}

suite() {	# suite LABEL linker-args...
	label=$1; shift
	d=$OUT/$label
	mkdir -p "$d/lib"
	for c in cases/*.c; do
		$ZIG cc -target x86_64-macos.11.0 -O1 -fstack-protector-all -w -c "$c" \
		    -o "$d/$(basename "$c" .c).o" || exit 1
	done
	link() {
		if [ "$label" = zig ]; then
			$ZIG cc -target x86_64-macos.11.0 "$@"
		else
			"$LLD" -arch x86_64 -platform_version macos 11.0 11.0 \
			    "$OUT/libSystem.tbd" $FORMAT "$@"
		fi
	}
	FORMAT="$*"
	if [ "$label" = zig ]; then
		link -shared -Wl,-install_name,@rpath/libfoo.dylib "$d/libfoo.o" -o "$d/lib/libfoo.dylib" || exit 1
		rp="-Wl,-rpath,@executable_path/lib" und="-Wl,-undefined,dynamic_lookup"
	else
		link -dylib -install_name @rpath/libfoo.dylib "$d/libfoo.o" -o "$d/lib/libfoo.dylib" || exit 1
		rp="-rpath @executable_path/lib" und="-undefined dynamic_lookup"
	fi
	for t in start files signals threads text rawsys spawn net context apple machine fsevents; do
		link "$d/$t.o" -o "$d/$t" || exit 1
	done
	link "$d/usedylib.o" "$d/lib/libfoo.dylib" $rp -o "$d/usedylib" || exit 1
	link "$d/missing.o" $und -o "$d/missing" || exit 1

	# Zig would link its own static libc++; use the dylib, as Apple's tools do.
	$ZIG c++ -target x86_64-macos.11.0 -std=c++20 -O1 -w -c cases/cxx.cpp -o "$d/cxx.o" || exit 1
	link "$d/cxx.o" ../runtime/libc++.1.dylib -o "$d/cxx" || exit 1

	expect "$label start" 7 "hello 42 3.14 1.500000
bye" env PREV_TEST=yes "$PREV" "$d/start" one "two words"
	for t in files signals threads text rawsys spawn net context apple machine; do
		expect "$label $t" 0 ok "$PREV" "$d/$t"
	done
	# It provokes a warning on purpose. The second is how FreeBSD does it.
	expect "$label fsevents" 0 ok env PREV_WARN=0 "$PREV" "$d/fsevents"
	expect "$label fsevents (kqueue)" 0 ok env PREV_WARN=0 PREV_WATCH=kqueue "$PREV" "$d/fsevents"
	expect "$label usedylib" 0 "libfoo init
main init
ok" "$PREV" "$d/usedylib"
	expect "$label missing" 127 "before
prev: the program called _prev_test_absent, which PReV does not implement yet" "$PREV" "$d/missing"
	expect "$label cxx" 0 "ok
static destroyed" "$PREV" "$d/cxx"
	expect "$label uncaught" 134 "libc++abi: terminating due to uncaught exception of type Oops: oops" \
	    "$PREV" "$d/cxx" throw
	expect "$label --check" 1 "missing symbol   _prev_test_absent" "$PREV" --check "$d/missing"
}

# The suites are independent, so run them side by side.
labels=zig
[ -n "$LLD" ] && labels="zig dyldinfo chained" || echo "skip  lld suites: ld64.lld not found"
for l in $labels; do
	case $l in
	zig) flag= ;;
	dyldinfo) flag=-no_fixup_chains ;;
	chained) flag=-fixup_chains ;;
	esac
	(suite $l $flag; echo "$pass $fail" > "$OUT/$l.count") > "$OUT/$l.log" 2>&1 &
done
wait
for l in $labels; do
	cat "$OUT/$l.log"
	if [ -f "$OUT/$l.count" ]; then read -r p f < "$OUT/$l.count"
	else p=0 f=1; echo "FAIL  $l suite did not finish"; fi
	pass=$((pass + p)) fail=$((fail + f))
done

expect "not mach-o" 127 "prev: $PWD/run.sh: not a Mach-O file" "$PREV" "$PWD/run.sh"

# Go's own linker and runtime, if Go is here to build with.
if command -v go >/dev/null; then
	if (cd cases/go && GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 GOFLAGS=-mod=mod go build -o "$OUT/gotest" .); then
		expect "go" 0 "ok" "$PREV" "$OUT/gotest"
	else bad "go build"; fi
else echo "skip  go: not installed"; fi

# Damaged files must be refused or load, but never crash the loader.
if command -v python3 >/dev/null; then
	r=$(python3 fuzz.py "$PREV" "$OUT"/*/start "$OUT"/*/cxx "$OUT"/*/usedylib 2>&1) && ok "fuzz ($r)" || bad fuzz "$r"
fi

echo "$pass passed, $fail failed"
[ $fail = 0 ]
