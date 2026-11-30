#!/bin/bash

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

gofmt_files=$(gofmt -l *.go)
if [[ -n "$gofmt_files" ]]; then
    echo "gofmt needed:"
    echo "$gofmt_files"
    exit 1
fi

go vet ./...
go test -race ./...
