#!/bin/bash

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

version=$(grep -E '^\s*version\s*=' ./config.go | sed -E 's/.*"([^"]+)".*/\1/')
echo "creating cow binary version $version"

mkdir -p bin
build() {
    local goos="$1"
    local goarch="$2"
    local arch="$3"
    local cgo="CGO_ENABLED=0"
    local name="cow-${arch}-${version}"

    if [[ "$goos" == "darwin" ]]; then
        cgo="CGO_ENABLED=1"
    fi

    echo "building $name"
    if [[ "$goos" == "windows" ]]; then
        env $cgo GOOS="$goos" GOARCH="$goarch" go build -o cow.exe .
        mv cow.exe script/
        pushd script >/dev/null
        sed -e 's/$/\r/' ../doc/sample-config/rc > rc.txt
        zip -q "$name.zip" cow.exe cow-taskbar.exe cow-hide.exe rc.txt
        rm -f cow.exe rc.txt
        mv "$name.zip" ../bin/
        popd >/dev/null
    else
        env $cgo GOOS="$goos" GOARCH="$goarch" go build -o "bin/$name" .
        gzip -f "bin/$name"
    fi
}

build darwin amd64 mac64
build darwin arm64 mac-arm64
build linux amd64 linux64
build linux arm64 linux-arm64
build windows amd64 win64
build windows 386 win32
