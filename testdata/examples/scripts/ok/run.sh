#!/bin/sh
# A fixture: a script that parses.
# requires: sh
# ci: run
set -eu
if [ -n "${HOME:-}" ]; then
  echo ok
fi
