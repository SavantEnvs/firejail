#!/usr/bin/env bash
#
# mayhem/build.sh — build firejail's fuzz targets and the oracle tools.
#
# 1) The whole project, in tree, with afl-clang-fast + $SANITIZER_FLAGS + $DEBUG_FLAGS
#    (every firejail tool exit()s on bad input, so all targets are AFL file-input targets;
#    no -standalone reproducers: an AFL target is its own reproducer).
#    The upstream CLIs fsec-print, profstats and etc-cleanup are fuzzed as built.
# 2) Wrappers in mayhem/harnesses/ that link a tool's real objects (its main.c recompiled with
#    -Dmain=...) to put the input where the CLI takes untrusted data, plus harnesses for
#    firejail's own profile / firejail.config / AppImage parsers and the packet parsers.
# 3) A separate copy of the tree under mayhem/out/oracle built with the project's NORMAL flags
#    (plain clang) for mayhem/test.sh.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX MAYHEM_JOBS COVERAGE_FLAGS
export AFL_QUIET=1
AFL_CC=afl-clang-fast

cd "$SRC"
OUT="$SRC/mayhem/out"
BIN="$OUT/bin"
mkdir -p "$OUT" "$BIN"

# LeakSanitizer off at build time (linked into every target).
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"

# ---- 1) instrumented project build (in tree; upstream's .gitignore covers its outputs) ----
FUZZ_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS"
./configure CC="$AFL_CC" CFLAGS="$FUZZ_CFLAGS" LDFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS $OUT/lsan_off.o" \
	--prefix=/usr --disable-apparmor --disable-selinux >/dev/null
make -s -j"$MAYHEM_JOBS" -C src/lib
for t in firejail fseccomp fsec-print fsec-optimize fnettrace fnetfilter fnettrace-sni fnettrace-dns profstats etc-cleanup; do
	make -s -j"$MAYHEM_JOBS" -C "src/$t"
done

# The compile flags / extra objects / libs a tool's Makefile uses.
mkvar() { make -s --no-print-directory -C "src/$1" -f Makefile -f "$SRC/mayhem/print-vars.mk" "mayhem-print-$2"; }
link() { # link <out> <objs...>
	local out="$1"; shift
	$AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS -fPIE -pie -o "$out" "$@" "$OUT/lsan_off.o"
}

# Upstream CLIs fuzzed directly.
cp src/fsec-print/fsec-print src/profstats/profstats src/etc-cleanup/etc-cleanup "$BIN/"

# ---- 2) wrappers over a tool's real main() ----
wrap() { # wrap <tool> <WRAP_MACRO> <out-name>
	local tool="$1" macro="$2" name="$3" d="src/$1"
	local cflags; cflags="$(mkvar "$tool" PROG_CFLAGS) $(mkvar "$tool" CFLAGS)"
	local objs; objs=$(ls "$SRC/$d"/*.o | grep -v '/main\.o$' || true)
	local extra; extra=$(mkvar "$tool" EXTRA_OBJS)
	$AFL_CC $cflags -Dmain=tool_main -c "$d/main.c" -o "$OUT/$name-main.o"
	$AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS -D"$macro" -c mayhem/harnesses/cli_wrap.c -o "$OUT/$name-wrap.o"
	(cd "$d" && link "$BIN/$name" "$OUT/$name-wrap.o" "$OUT/$name-main.o" $objs $extra $(mkvar "$tool" LIBS))
}
wrap fseccomp WRAP_FSECCOMP fseccomp
wrap fsec-optimize WRAP_FSEC_OPTIMIZE fsec-optimize
wrap fnettrace WRAP_FNETTRACE_SQUASH fnettrace-squash-map
wrap fnetfilter WRAP_FNETFILTER fnetfilter

# Packet parsers: main.c #included by the harness.
for p in sni dns; do
	d="src/fnettrace-$p"
	cflags="$(mkvar "fnettrace-$p" PROG_CFLAGS) $(mkvar "fnettrace-$p" CFLAGS)"
	M=$(echo "$p" | tr a-z A-Z)
	$AFL_CC $cflags -DPACKET_$M -I"$d" -c mayhem/harnesses/packet_trace.c -o "$OUT/fnettrace-$p-harness.o"
	(cd "$d" && link "$BIN/fnettrace-$p" "$OUT/fnettrace-$p-harness.o" $(mkvar "fnettrace-$p" EXTRA_OBJS) $(mkvar "fnettrace-$p" LIBS))
done

# firejail's own parsers: every firejail object except main.o (renamed main) / the harnessed TU.
d=src/firejail
FJ_CFLAGS="$(mkvar firejail PROG_CFLAGS) $(mkvar firejail CFLAGS)"
FJ_EXTRA=$(mkvar firejail EXTRA_OBJS)
FJ_LIBS=$(mkvar firejail LIBS)
$AFL_CC $FJ_CFLAGS -Dmain=fj_main -c "$d/main.c" -o "$OUT/fj-main.o"
fj_objs() { ls "$SRC/$d"/*.o | grep -v -e '/main\.o$' "$@"; }
$AFL_CC $FJ_CFLAGS -I"$d" -c mayhem/harnesses/profile_read.c -o "$OUT/profile_read.o"
(cd "$d" && link "$BIN/firejail-profile" "$OUT/profile_read.o" "$OUT/fj-main.o" $(fj_objs -e '/profile\.o$') $FJ_EXTRA $FJ_LIBS)
$AFL_CC $FJ_CFLAGS -USYSCONFDIR -DSYSCONFDIR='"."' -c "$d/checkcfg.c" -o "$OUT/checkcfg-local.o"
$AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/harnesses/checkcfg.c -o "$OUT/checkcfg-harness.o"
(cd "$d" && link "$BIN/checkcfg" "$OUT/checkcfg-harness.o" "$OUT/checkcfg-local.o" "$OUT/fj-main.o" $(fj_objs -e '/checkcfg\.o$') $FJ_EXTRA $FJ_LIBS)
$AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/harnesses/appimage_size.c -o "$OUT/appimage_size-harness.o"
link "$BIN/appimage-size" "$OUT/appimage_size-harness.o" "$d/appimage_size.o"

# ---- 3) oracle build: a copy of the tree with the project's normal flags ----
ORACLE="$OUT/oracle"
rm -rf "$ORACLE"
mkdir -p "$ORACLE"
git ls-files -z -co --exclude-standard -- . ':!:mayhem' | tar --null --ignore-failed-read -T - -cf - | tar -xf - -C "$ORACLE"
(
	cd "$ORACLE"
	env -u CFLAGS -u LDFLAGS ./configure CC="$CC" CFLAGS="-O2 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" \
		--prefix=/usr --disable-apparmor --disable-selinux >/dev/null
	make -s -j"$MAYHEM_JOBS" -C src/lib
	for t in fseccomp fsec-print fsec-optimize fnettrace fnettrace-dns fnettrace-sni fnettrace-icmp fnetfilter profstats etc-cleanup fcopy fbwrap firemon; do
		make -s -j"$MAYHEM_JOBS" -C "src/$t"
	done
)

ls -l "$BIN"
