#!/bin/sh
# Build from a Mac or Linux Docker host. Never copies/deploys credentials.
set -eu
cd "$(dirname "$0")"
command -v docker >/dev/null || { echo 'Docker with BuildKit is required.' >&2; exit 1; }
test ! -e ./dist || { echo 'Keep the previous build by renaming dist first.' >&2; exit 1; }
out=$(mktemp -d ./lq-build.XXXXXX)
trap 'rm -rf "$out"' EXIT
DOCKER_BUILDKIT=1 docker build --pull -f Dockerfile.arm64 --output "type=local,dest=$out" .
if command -v shasum >/dev/null; then
  (cd "$out" && shasum -a 256 -c SHA256SUMS)
else
  (cd "$out" && sha256sum -c SHA256SUMS)
fi
cp keygen.sh openwrt/lq-route openwrt/lq-fw openwrt/lqudp.init "$out/"
mv "$out" dist
trap - EXIT
echo 'Build verified. Transfer the six files in dist to your router over a trusted channel.'
