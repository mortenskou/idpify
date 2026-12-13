#!/bin/sh
# A fixture that needs a tool nobody has.
# requires: sh idpify-no-such-tool
# ci: run
set -eu
echo "must not run" >&2
exit 1
