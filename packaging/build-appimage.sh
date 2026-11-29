#!/usr/bin/env bash
# Build dist/LanScanMan-x86_64.AppImage: a self-contained app with its own
# Python (manylinux, so it runs on most distros) and all Python libraries.
# nmap, rsync, ssh and a terminal still come from the host system.
#
#   ./packaging/build-appimage.sh            (uses ./.venv)
#   PY=python3 ./packaging/build-appimage.sh (any Python with `build` and
#                                             `python-appimage` installed; used by CI)
#
# BASE_IMAGE=/abs/path/python3.12.N-cp312-cp312-manylinux2014_x86_64.AppImage
#   uses that Python base image instead of asking api.github.com which one is
#   current. That request is anonymous, and on GitHub's shared runners it
#   fails with "403 rate limit exceeded", so CI downloads the image itself.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-.venv/bin/python}
# Absolute path WITHOUT resolving symlinks (resolving a venv's python would
# escape the venv); a bare name like "python" is looked up on PATH.
case "$PY" in
    */*) PY="$(cd "$(dirname "$PY")" && pwd)/$(basename "$PY")" ;;
    *)   PY="$(command -v "$PY")" ;;
esac
PYVER=${PYVER:-3.12}

# Never leave an old AppImage around to be tested or published by mistake
rm -rf build/appimage dist/*.whl dist/LanScanMan-x86_64.AppImage
"$PY" -m build --wheel --outdir dist >/dev/null
WHEEL=$(ls "$PWD"/dist/lanscanman-*.whl)

# Recipe = static files + a requirements.txt pointing at the fresh wheel
mkdir -p build/appimage
cp -r packaging/appimage/lanscanman build/appimage/
echo "$WHEEL" > build/appimage/lanscanman/requirements.txt

BASE_ARGS=(-p "$PYVER")
if [ -n "${BASE_IMAGE:-}" ]; then
    case "$BASE_IMAGE" in /*) ;; *) echo "BASE_IMAGE must be an absolute path" >&2; exit 1 ;; esac
    [ -f "$BASE_IMAGE" ] || { echo "BASE_IMAGE not found: $BASE_IMAGE" >&2; exit 1; }
    BASE_ARGS=(-b "$BASE_IMAGE")
fi
(cd build/appimage && "$PY" -m python_appimage build app "${BASE_ARGS[@]}" lanscanman)
mv build/appimage/*.AppImage dist/LanScanMan-x86_64.AppImage
echo "Built dist/LanScanMan-x86_64.AppImage"
