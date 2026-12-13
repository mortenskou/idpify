#!/bin/sh
# A fixture whose check fails.
# requires: sh
# ci: run
set -eu
echo "FAIL: the expected outcome did not occur" >&2
exit 1
