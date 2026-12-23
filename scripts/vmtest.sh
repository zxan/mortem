#!/bin/sh
# Run the test suite as root inside a VM booted from the host's own kernel
# (virtme-ng), so the eBPF recorder can be tested without root on the host.
#
#   scripts/vmtest.sh                      # e2e suite against the eBPF backend
#   scripts/vmtest.sh -- CMD...            # any command, as root, in the repo
#
# Needs: vng (pip install virtme-ng), qemu, /dev/kvm. Set BUSYBOX to a static
# busybox if virtme-ng cannot find one.
set -e
cd "$(dirname "$0")/.."
kernel=${KERNEL:-/lib/modules/$(uname -r)/vmlinuz}
cmd='FAULTLINE_BACKEND=ebpf GOCACHE=/tmp/gocache GOPROXY=off GOFLAGS=-buildvcs=false go test -count=1 ./test/ 2>&1'
if [ "$1" = "--" ]; then shift; cmd="$* 2>&1"; fi
exec vng --run "$kernel" --memory 4G --cpus 4 ${BUSYBOX:+--busybox "$BUSYBOX"} --user root --cwd "$PWD" \
	--exec "export PATH=$PATH HOME=/tmp XDG_STATE_HOME=/tmp GOMODCACHE=$(go env GOMODCACHE); $cmd"
