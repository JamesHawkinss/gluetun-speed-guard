#!/bin/sh
set -e
cd "$(dirname "$0")"
mkdir -p dist
rm -f dist/gluetun_speed_guard.zip
cp LICENSE README.md gluetun_speed_guard/
zip -qrX dist/gluetun_speed_guard.zip gluetun_speed_guard -x '*__pycache__*' '*.DS_Store'
rm gluetun_speed_guard/LICENSE gluetun_speed_guard/README.md
unzip -l dist/gluetun_speed_guard.zip
