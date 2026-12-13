#!/bin/sh
# A fixture: a library example. Running it would fail; it must only be parsed.
# requires: python3 node npm
# ci: syntax
set -eu
echo "must not run" >&2
exit 1
