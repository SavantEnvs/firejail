#!/usr/bin/env bash
#
# mayhem/test.sh — known-answer tests over firejail's helper tools, built by mayhem/build.sh with
# the project's normal flags into mayhem/out/oracle, in two parts:
#  1. Upstream's own expect scripts that drive the helper binaries directly, with no sandbox, root
#     or network: test/fnetfilter/{cmdline,default,copy,template}.exp (as fnetfilter.sh runs them),
#     test/filters/fseccomp.exp (as filters.sh runs it, x86_64 only),
#     test/fcopy/{cmdline,filecopy,linkcopy,dircopy}.exp (as fcopy.sh runs them, in a fresh dest/),
#     test/private-etc/etc-cleanup.exp (as private-etc.sh runs it) and
#     test/fnettrace/fnettrace-check-root.exp (fnettrace, fnettrace-dns, fnettrace-sni and
#     fnettrace-icmp refuse to run without root; skipped when this suite runs as root, where they
#     would start a live capture instead; its "firejail --nettrace" check is dropped, because the
#     oracle builds only the helper tools, not the firejail binary),
#     test/utils/fbwrap.exp (fbwrap runs a program without sandboxing: exit codes, signals,
#     --die-with-parent) and test/utils/firemon-version.exp (as utils.sh runs them).
#     Each runs in a scratch copy of its directory with the oracle build's tools first on PATH, and
#     hard-coded /usr/lib/firejail/<tool> paths rewritten to the oracle binaries; every
#     TESTING ERROR, timeout or missing "all done" counts as a failure.
#  2. Known-answer checks of the tools' output on fixed inputs: seccomp filter generation ->
#     disassembly -> optimization, netfilter template substitution, IP-map squashing, private-etc
#     rewriting and profile statistics.
# The rest of test/ is excluded: it starts firejail sandboxes (including the other
# test/private-etc and test/utils scripts), runs sudo/live packet capture (the rest of
# test/fnettrace) or inspects running sandboxes (the other firemon scripts, jailcheck), which needs
# root, user/mount/net namespaces and often network access.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

O="$SRC/mayhem/out/oracle/src"
for b in fseccomp/fseccomp fsec-print/fsec-print fsec-optimize/fsec-optimize fnettrace/fnettrace \
         fnetfilter/fnetfilter etc-cleanup/etc-cleanup profstats/profstats fcopy/fcopy \
         fnettrace-dns/fnettrace-dns fnettrace-sni/fnettrace-sni fnettrace-icmp/fnettrace-icmp \
         fbwrap/fbwrap firemon/firemon; do
  [ -x "$O/$b" ] || { echo "missing oracle binary $O/$b (mayhem/build.sh did not build it)" >&2; emit_ctrf firejail-expect+kat 0 1; exit 1; }
done
T=$(mktemp -d "${TMPDIR:-/tmp}/fjtest.XXXXXX")
trap 'rm -rf "$T"' EXIT
pass=0 fail=0
check() { # check <name> <expected> <actual>
  if [ "$2" == "$3" ]; then pass=$((pass+1)); echo "PASS $1";
  else fail=$((fail+1)); echo "FAIL $1: expected [$2] got [$3]"; fi
}

# 0. upstream expect scripts (each exits at its first TESTING ERROR, else prints "all done").
for c in expect file; do
  command -v "$c" >/dev/null || { echo "$c is not installed (mayhem/Dockerfile installs it)" >&2; emit_ctrf firejail-expect+kat 0 1; exit 1; }
done
skip=0 other=0
run_exp() { # run_exp <test dir> <script>
  local d="$T/up-$(basename "$1")" n log
  if [ ! -d "$d" ]; then
    cp -rp "$SRC/test/$1" "$d"
    [ "$1" != fcopy ] || mkdir "$d/dest"
    # etc-cleanup.exp calls the installed tool by absolute path: point it at the oracle build.
    [ "$1" != private-etc ] || sed -i "s#/usr/lib/firejail/etc-cleanup#$O/etc-cleanup/etc-cleanup#" "$d/etc-cleanup.exp"
    # fnettrace-check-root.exp: same for the four fnettrace tools; drop the firejail --nettrace
    # check (no firejail binary in the oracle) and the cd /home; its last line says "expect script done".
    [ "$1" != fnettrace ] || sed -i -e "s#/usr/lib/firejail/\(fnettrace[a-z-]*\)#$O/\1/\1#" \
      -e '/firejail --nettrace/,/^after 100/d' -e '/^cd \/home$/d' -e 's/expect script done/all done/' \
      "$d/fnettrace-check-root.exp"
  fi
  n=$(grep -c 'TESTING ERROR' "$d/$2")
  log=$(cd "$d" && chmod 400 outlocked 2>/dev/null; \
        PATH="$O/fnetfilter:$O/fseccomp:$O/fsec-print:$O/fcopy:$O/fbwrap:$O/firemon:$PATH" SHELL=/bin/bash LC_ALL=C \
        timeout 300 expect -f "./$2" 2>&1)
  if grep -q 'TESTING ERROR' <<<"$log" || ! grep -q 'all done' <<<"$log"; then
    # the script stops at the first error: count it as failed, its unreached checks as other.
    fail=$((fail+1)); other=$((other+n-1))
    echo "FAIL test/$1/$2: $(grep -m1 'TESTING ERROR' <<<"$log" || echo 'no "all done" (timeout or crash)')"
  else
    pass=$((pass+n)); echo "PASS test/$1/$2 ($n checks)"
  fi
}
for e in cmdline.exp default.exp copy.exp template.exp; do run_exp fnetfilter "$e"; done
if [ "$(uname -m)" = x86_64 ]; then run_exp filters fseccomp.exp
else skip=$((skip+$(grep -c 'TESTING ERROR' "$SRC/test/filters/fseccomp.exp"))); echo "SKIP test/filters/fseccomp.exp (x86_64 only)"; fi
for e in cmdline.exp filecopy.exp linkcopy.exp dircopy.exp; do run_exp fcopy "$e"; done
run_exp private-etc etc-cleanup.exp
if [ "$(id -u)" != 0 ]; then run_exp fnettrace fnettrace-check-root.exp
else skip=$((skip+4)); echo "SKIP test/fnettrace/fnettrace-check-root.exp (running as root)"; fi
for e in fbwrap.exp firemon-version.exp; do run_exp utils "$e"; done

# 1. fseccomp drop list -> BPF filter, disassembled by fsec-print.
"$O/fseccomp/fseccomp" drop "$T/drop.bpf" "$T/post.bpf" "mount,ptrace:EPERM" >/dev/null 2>&1
check drop-jeq "$(printf 'jeq ptrace\njeq mount\njeq ptrace')" \
  "$("$O/fsec-print/fsec-print" "$T/drop.bpf" | grep -oE 'jeq (mount|ptrace)')"
check drop-last "ret ALLOW" "$("$O/fsec-print/fsec-print" "$T/drop.bpf" | tail -1 | grep -oE 'ret [A-Z]+')"
check drop-errno "4" "$("$O/fsec-print/fsec-print" "$T/drop.bpf" | grep -c 'ret ERRNO(1)')"

# 2. default filter: size, syscall count, then fsec-optimize shrinks it without losing syscalls.
"$O/fseccomp/fseccomp" default "$T/def.bpf" >/dev/null 2>&1
check default-size "1344" "$(stat -c %s "$T/def.bpf" 2>/dev/null)"
check default-jeq "81" "$("$O/fsec-print/fsec-print" "$T/def.bpf" | grep -c jeq)"
"$O/fsec-optimize/fsec-optimize" "$T/def.bpf" >/dev/null 2>&1
check optimized-size "712" "$(stat -c %s "$T/def.bpf" 2>/dev/null)"
check optimized-jeq "81" "$("$O/fsec-print/fsec-print" "$T/def.bpf" | grep -c jeq)"

# 3. keep list: whitelisted syscalls allowed, everything else ERRNO.
"$O/fseccomp/fseccomp" keep "$T/keep.bpf" "$T/kpost.bpf" "read,write" >/dev/null 2>&1
check keep-jeq "$(printf 'jeq read\njeq write')" "$("$O/fsec-print/fsec-print" "$T/keep.bpf" | grep -oE 'jeq (read|write)')"
check keep-last "ret ERRNO" "$("$O/fsec-print/fsec-print" "$T/keep.bpf" | tail -1 | grep -oE 'ret [A-Z]+')"

# 4. netfilter template $ARG1 substitution.
"$O/fnetfilter/fnetfilter" "mayhem/fnetfilter/testsuite/tcpserver.net,8080" "$T/nf" >/dev/null 2>&1
check fnetfilter-arg "-A INPUT -p tcp --dport 8080 -m state --state NEW,ESTABLISHED -j ACCEPT" \
  "$(grep -- '--dport 8080' "$T/nf" 2>/dev/null)"

# 5. IP map squashing.
out=$("$O/fnettrace/fnettrace" --squash-map=mayhem/fnettrace-squash-map/testsuite/map.txt 2>&1)
check squash-count "static ip map: input 149, output 143" "$(grep 'static ip map' <<<"$out")"
check squash-first "1.0.0.0/24 Cloudflare DNS" "$(grep -m1 '^[0-9]' <<<"$out")"

# 6. etc-cleanup private-etc rewrite.
check etc-cleanup "new: private-etc @tls-ca,@x11,mime.types" \
  "$("$O/etc-cleanup/etc-cleanup" mayhem/etc-cleanup/testsuite/private-etc.profile 2>&1 | grep '^new:')"

# 7. profstats counts over two profiles.
out=$("$O/profstats/profstats" mayhem/profstats/testsuite/firefox-common.profile mayhem/profstats/testsuite/vlc.profile 2>/dev/null)
check profstats-profiles "2" "$(awk -F'\t+' '/^ *profiles/{print $2}' <<<"$out" | tr -d ' ')"
check profstats-apparmor "3" "$(awk -F'\t+' '/^ *apparmor/{print $2}' <<<"$out" | tr -d ' ')"
check profstats-dbus-user-filter "2" "$(awk -F'\t+' '/^ *dbus-user filter/{print $2}' <<<"$out" | tr -d ' ')"

emit_ctrf firejail-expect+kat "$pass" "$fail" "$skip" 0 "$other"
