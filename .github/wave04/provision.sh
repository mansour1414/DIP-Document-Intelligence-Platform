#!/bin/bash
set -euo pipefail
test "$(dpkg --print-architecture)" = "$1"
test "$(uname -m)" = "$2"
test ! -x /usr/bin/node
test ! -x /usr/bin/npm
apt4() {
  apt-get -o Dir::Etc::sourcelist=/pins/verified.list -o Dir::Etc::sourceparts=- \
    -o Acquire::https::CaInfo=/runner-ca.crt -o Acquire::Check-Valid-Until=true \
    -o Acquire::Retries=3 -o APT::Update::Error-Mode=any "$@"
}
export DEBIAN_FRONTEND=noninteractive
apt4 update
for suite in trixie trixie-security trixie-updates; do
  sig=$(find /var/lib/apt/lists -name "*_dists_${suite}_InRelease" -print -quit)
  test -n "$sig"
  cmp "$sig" "/pins/$suite.asc"
done
apt4 install -y --no-install-recommends \
  python3 python3-venv python3-uno ca-certificates libmagic1 \
  libreoffice-writer libreoffice-calc libreoffice-impress \
  tesseract-ocr tesseract-ocr-ara tesseract-ocr-eng \
  poppler-utils qpdf fonts-dejavu-core fonts-noto-core fonts-noto-extra \
  fontconfig pango1.0-tools binutils
python3 -c 'import sys; assert sys.version_info[:2]==(3,13)'
python3 -m venv /opt/test
/opt/test/bin/python -m pip --isolated --disable-pip-version-check install \
  --no-cache-dir --no-index --no-deps --only-binary=:all: --find-links=/pins/wheels \
  --require-hashes -r /pins/requirements.txt
test ! -e /usr/bin/npm
test ! -e /usr/bin/node
