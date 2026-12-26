#!/bin/bash
set -euo pipefail
umask 022
export LC_ALL=C.UTF-8 TZ=UTC HOME=/tmp/home
mkdir -p "$HOME"
test "$(id -u)" -ne 0
test "$(uname -m)" = "$1"
test "$(ls /sys/class/net)" = lo
test ! -e /usr/bin/qpdf
! command -v npm || exit 1
cd /tmp
mkdir src build
tar --no-same-owner -xzf /inputs/qpdf.tar.gz -C src --strip-components=1
cd /tmp/src
test -s LICENSE.txt && test -s NOTICE.md
cp LICENSE.txt NOTICE.md Artistic-2.0 /out/
sha256sum LICENSE.txt NOTICE.md Artistic-2.0 > /out/rights.sha256
{
  uname -m
  id
  cat /etc/debian_version
  cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/cpu.max /sys/fs/cgroup/pids.max
  cmake --version
  g++ --version
  getconf GNU_LIBC_VERSION
  dpkg-query -W gcc g++ libc6 libstdc++6 cmake make perl zlib1g-dev libjpeg62-turbo-dev libgnutls28-dev pkg-config
} | tee /out/toolchain.txt
cd /tmp
cmake -S src -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/dip-qpdf \
  -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_DOC=OFF -DBUILD_STATIC_LIBS=OFF \
  -DBUILD_SHARED_LIBS=ON -DINSTALL_EXAMPLES=OFF -DUSE_IMPLICIT_CRYPTO=OFF \
  -DREQUIRE_CRYPTO_GNUTLS=ON -DDEFAULT_CRYPTO=gnutls -DUSE_INSECURE_RANDOM=OFF \
  -DCMAKE_INSTALL_RPATH='$ORIGIN/../lib' > /out/configure.txt
grep -E 'GnuTLS|GNU TLS|crypto|qpdf version' /out/configure.txt || true
grep -q 'Default crypto: gnutls' /out/configure.txt
echo "BUILD_START $1"
cmake --build build --parallel 2 > /tmp/compile.txt 2>&1 || { tail -40 /tmp/compile.txt; exit 1; }
DESTDIR=/out/stage cmake --install build > /out/install.txt
echo "BUILD_DONE $1"
cd /out/stage/opt/dip-qpdf
find . -printf '%y %m %s %p %l\n' | sort > /out/files.txt
find . -type f -print0 | sort -z | xargs -0 sha256sum > /out/staged.sha256
cli=$PWD/bin/qpdf
lib=$(readlink -e lib/libqpdf.so.30)
test "$lib" = "$PWD/lib/libqpdf.so.30.4.4"
{
  readelf -h "$cli" | grep -E 'Class:|Machine:'
  readelf -d "$cli"
  readelf -d "$lib"
  ldd -v "$cli"
  ldd -v "$lib"
} > /out/elf.txt
grep -F 'libqpdf.so.30 => /out/stage/opt/dip-qpdf/' /out/elf.txt
grep -F '(SONAME)' /out/elf.txt | grep -F '[libqpdf.so.30]'
if grep -q 'not found' /out/elf.txt; then exit 1; fi
"$cli" --version | tee /out/version.txt
grep -Fx 'qpdf version 12.4.4' /out/version.txt
"$cli" --show-crypto | tee /out/crypto.txt
grep -q gnutls /out/crypto.txt
cd /tmp
python3 /inputs/functional.py "$cli" | tee /out/functional.txt
echo "FUNCTIONAL_DONE $1"
cd build
ctest -N > /out/discovery.txt
# Public release suite only. No fuzz seed corpus or issue-specific crash collections.
result=0
ctest --timeout 700 -R '^(check-assert|libtests|examples|zlib-flate)$' --no-tests=error > /out/upstream-other.txt 2>&1 || result=1
TESTS="$(find /tmp/src/qpdf/qtest -maxdepth 1 -name '*.test' ! -name specific-bugs.test ! -name specific-file.test -printf '%f\n' | sed 's/\.test$//' | sort | xargs)"
export TESTS
echo "$TESTS" > /out/qtest-selected.txt
ctest --timeout 900 -R '^qpdf$' --no-tests=error > /out/upstream-cli.txt 2>&1 || result=1
cat /out/upstream-*.txt
if [ "$result" -ne 0 ]; then
  grep -E 'FAILED|failed|FAIL|not ok|No such file|Can.t locate' Testing/Temporary/LastTest.log | head -30 || true
  exit 1
fi
echo "UPSTREAM_DONE $1"
