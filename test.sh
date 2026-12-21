#!/bin/bash

set -eu

go build -o /tmp/factotum-keyring .
/tmp/factotum-keyring &
pid=$!

trap 'kill "$pid"; exit 1' 1 2 3 15
go -C demo run .
kill "$pid"
rm -f /tmp/factotum-keyring
exit 0
