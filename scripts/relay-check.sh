#!/bin/sh
# SPDX-License-Identifier: MIT
# What the relay must pass before a build of it is used: vet, the tests, and
# the tests under the race detector. CI and the feed both run this.
#
# Usage: relay-check.sh
#
# The library the relay uses builds on plain Linux only with the overlay
# build.sh sets up, so all three go through it.
set -eu
build=$(cd "$(dirname "$0")/.." && pwd)/relay/build.sh
sh "$build" vet ./...
sh "$build" test ./...
sh "$build" test -race ./...
