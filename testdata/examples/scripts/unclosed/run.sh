#!/bin/sh
# A fixture: an if without fi.
# ci: run
set -eu
if true; then
  echo never
