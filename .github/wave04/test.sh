#!/bin/bash
set -eu
export LC_ALL=C.UTF-8 HOME=/tmp/home PATH="/opt/test/bin:$PATH" SAL_USE_VCLPLUGIN=svp
cd /tmp
mkdir -p "$HOME"
test "$(id -u)" = 1001
test "$(ls /sys/class/net)" = lo
test ! -e /pins/wheels
{
 uname -m
 id
 cat /etc/debian_version /sys/fs/cgroup/{memory.max,cpu.max,pids.max}
 python --version
 getconf GNU_LIBC_VERSION
 fc-match ':lang=ar'
 tesseract --version
 qpdf --version
 soffice --version
} > /out/platform.txt
dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' > /out/dpkg.tsv
{
 for f in /usr/bin/qpdf /usr/lib/*/libqpdf.so.* /opt/test/lib/python*/site-packages/pikepdf/_core*.so /opt/test/lib/python*/site-packages/pikepdf.libs/libqpdf*; do
  test -f "$f" || continue
  echo "$f"
  sha256sum "$f"
  readelf -d "$f"
  ldd -v "$f"
 done
} > /out/links.txt
find /opt/test/ -type f -name '*.so*' -exec sh -c 'for p do echo "$p"; readelf -h "$p" | grep -E "Machine:|Class:"; ldd "$p"; done' sh {} + > /out/native.txt 2>&1
python /probes/functional.py
