#!/bin/bash
set -euo pipefail
umask 077
cache="$HOME/.cache/openwrt-xray-test01/v1"
mkdir -p "$cache"
cd "$(dirname "$0")"
src=$PWD
out="$cache/logs/$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -p "$out"
echo "Logs: $out"
exec > >(tee "$out/run.log") 2>&1
trap 'echo "FAIL infrastructure (line $LINENO)"' ERR
for tool in python3 sha256sum flock openssl tar xz gzip ip unshare qemu-system-x86_64 debugfs; do
    command -v "$tool" >/dev/null || { echo "FAIL missing $tool"; exit 1; }
done
python3 -c 'import os,sys; sys.exit(not hasattr(os,"setns") or not hasattr(os,"unshare"))'
[[ $(uname -m) == x86_64 && -w /dev/kvm && -r /dev/kvm && -c /dev/net/tun ]]
cd "$cache"
exec 9>runner.lock
flock -n 9 || { echo "FAIL another run"; exit 1; }
# Only private, fixed scratch paths under the versioned cache.
rm -rf -- work
mkdir work
trap 'rm -rf -- work' EXIT
trap 'exit 130' INT TERM HUP

fetch() {
    if [[ ! -f $1 && $mode != offline ]]; then
        curl -fLSs --retry 3 "$3" -o work/download
        echo "$2  work/download" | sha256sum -c -
        mv work/download "$1"
    fi
    echo "$2  $1" | sha256sum -c -
}
mode=$1
fetch xray.zip b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 \
    https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip
fetch check.tar.xz 8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198 \
    https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz
if [[ ! -f base.sha256 && $mode != offline ]]; then
    builder=openwrt/imagebuilder@sha256:9c8a0d3d2bc0ec1bf4804b3fdcd1578b15376bea2b3297008773e32be115d96f
    # Preserve the Windows/WSL launcher while allowing native Linux.
    if grep -qi microsoft /proc/sys/kernel/osrelease && command -v docker.exe >/dev/null; then
        docker_cmd=(docker.exe --context desktop-linux)
    else
        docker_cmd=(docker --context default)
    fi
    "${docker_cmd[@]}" run --rm --platform linux/amd64 "$builder" sh -ec '
        make image PROFILE=generic ROOTFS_PARTSIZE=256 PACKAGES="ip-full kmod-nft-tproxy xray-core xray-example jq" >&2
        cd bin/targets/x86/64
        cat *.manifest >&2
        image=openwrt-24.10.5-x86-64-generic-ext4-combined.img.gz
        grep -F " $image" sha256sums > original.sha256 || grep -F "*$image" sha256sums > original.sha256
        sha256sum -c original.sha256 >&2
        cp "$image" base.gz
        # x86 combined.img.gz has a fwtool signature after the gzip member.
        /builder/staging_dir/host/bin/fwtool -t -s image.ucert base.gz
        test -s image.ucert
        wc -c image.ucert >&2
        sha256sum base.gz > base.sha256
        tar -cf - base.gz base.sha256
    ' | tar -xf - -C work base.gz base.sha256
    (cd work && sha256sum -c base.sha256 && gzip -t base.gz)
    mv work/base.gz base.gz
    mv work/base.sha256 base.sha256
fi
sha256sum -c base.sha256
echo "PASS prepare $(cat base.sha256)"
if [[ $mode == prepare ]]; then echo "SKIP scenarios"; exit 0; fi
cd work
tar -xJf ../check.tar.xz --strip-components=1 shellcheck-v0.11.0/shellcheck
python3 -m zipfile -e ../xray.zip .
chmod +x xray
# No network inherited from the host. PID 1 exiting kills all descendants.
unshare --user --map-root-user --net --pid --fork --mount-proc --kill-child \
    python3 -Bu "$src/lab.py" "$2" "$out"
