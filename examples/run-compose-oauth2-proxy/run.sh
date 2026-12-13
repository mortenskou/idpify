#!/bin/sh
# Starts IdPify, oauth2-proxy and the app with Docker Compose, waits for
# IdPify and the proxy, runs the scripted sign-in, and stops everything.
# requires: docker curl
# ci: run
set -eu

here=$(cd "$(dirname "$0")" && pwd)
project=idpify-example-$$

compose() {
  docker compose -p "$project" -f "$here/compose.yaml" --env-file "$here/example.env" "$@"
}
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- Compose logs"
    compose logs --no-color || true
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Polls a URL from the host: the IdPify image has no shell for a
# health check of its own.
wait_for() {
  i=0
  until curl -sf "$1" >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -le 150 ] || fail "$1 did not answer"
    sleep 0.2
  done
}

compose up -d
wait_for http://localhost:8080/healthz
echo "IdPify is up"
wait_for http://localhost:4180/ping
echo "oauth2-proxy is up"

compose run --rm signin

echo "run-compose-oauth2-proxy: ok"
