#!/bin/bash
# Overhead benchmarks. The eBPF rows need root:
#   scripts/vmtest.sh -- scripts/bench.sh        (root inside a VM)
#   sudo scripts/bench.sh
set -e
cd "$(dirname "$0")/.."
B=$(mktemp -d)
trap 'kill $bg 2>/dev/null; rm -rf "$B"' EXIT
export XDG_STATE_HOME=$B
gcc -O2 -o "$B/sysloop" testdata/progs/sysloop.c
go build -buildvcs=false -o "$B/faultline" ./cmd/faultline
FL=$B/faultline
ebpf=yes
[ "$(id -u)" = 0 ] || ebpf=

# --- per-syscall cost: read(2) on /dev/null in a loop -----------------------
percall() { # label N cmd...
	local label=$1 n=$2; shift 2
	local r
	r=$("$@" "$B/sysloop" "$n" 2>&1 >/dev/null | sed -n 's/.*calls, \([0-9.]*\) ns\/call/\1/p' | tail -1)
	printf '| %-44s | %10s |\n' "$label" "$r"
}
echo "### Cost per syscall (read of /dev/null; ns, lower is better)"
echo
printf '| %-44s | %10s |\n' "configuration" "ns/call"
printf '|%s|%s|\n' "----------------------------------------------" "------------"
percall "native" 5000000
if [ -n "$ebpf" ]; then
	"$FL" run --backend ebpf -q --report crash sleep 600 & bg=$!
	sleep 2
	percall "native, recorder loaded for another process" 5000000
	kill $bg; wait $bg 2>/dev/null || true; bg=
	percall "faultline, eBPF recorder" 5000000 "$FL" run --backend ebpf -q --report crash
fi
percall "faultline, ptrace recorder" 200000 "$FL" run --backend ptrace -q --report crash
percall "faultline, ptrace, read not recorded" 5000000 "$FL" run --backend ptrace -q --report crash --syscalls default,-read
percall "strace -f" 200000 strace -f -qq -o /dev/null
printf 'set pagination off\ncatch syscall read\ncommands\nsilent\ncontinue\nend\nrun\n' > "$B/catch.gdb"
gdbcatch() { gdb -q -batch -nx -x "$B/catch.gdb" --args "$@"; }
percall "gdb catch syscall (no script)" 2000 gdbcatch

# --- real workloads -----------------------------------------------------------
median() { sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
wall() { # runs cmd... -> median seconds
	local runs=$1; shift
	for _ in $(seq "$runs"); do
		local s e
		s=$(date +%s%N); "$@" >/dev/null 2>&1 || true; e=$(date +%s%N)
		echo "$(( (e - s) / 1000000 ))"
	done | median
}
echo
echo "### Wall time on real workloads (median of 5, ms)"
echo
printf '| %-36s | %8s | %8s | %8s | %8s |\n' workload native ebpf ptrace strace
printf '|%s|%s|%s|%s|%s|\n' "--------------------------------------" "----------" "----------" "----------" "----------"
gcc -O2 -c -o /dev/null testdata/progs/inlined.c # warm caches
for w in "find /usr/include -name *.h" "tar -cf /dev/null /usr/include" "gcc -O2 -c -o /dev/null testdata/progs/inlined.c" "python3 -c pass" "git -C . log --oneline"; do
	set -f
	n=$(wall 5 $w)
	e=-
	[ -n "$ebpf" ] && e=$(wall 5 "$FL" run --backend ebpf -q --report crash $w)
	p=$(wall 5 "$FL" run --backend ptrace -q --report crash $w)
	s=$(wall 5 strace -f -qq -o /dev/null $w)
	set +f
	printf '| %-36s | %8s | %8s | %8s | %8s |\n' "${w:0:36}" "$n" "$e" "$p" "$s"
done
