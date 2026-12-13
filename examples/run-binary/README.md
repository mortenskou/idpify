# Run the release binary

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

How to install IdPify from a release without Go or Docker: download the archive for your system and the release's `SHA256SUMS`, check the download, unpack it and start it with a small configuration. Then check that it is up with `/healthz` and the discovery document.

## Run it

```sh
IDPIFY_VERSION=1.0.0
os=linux arch=amd64     # or darwin, windows; arm64
base=https://github.com/mortenskou/idpify/releases/download/v$IDPIFY_VERSION
curl -fsSLO "$base/idpify_${IDPIFY_VERSION}_${os}_${arch}.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS      # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
tar -xzf "idpify_${IDPIFY_VERSION}_${os}_${arch}.tar.gz"

export IDP_ADMIN_PASSWORD=test-only-admin-password
"./idpify_${IDPIFY_VERSION}_${os}_${arch}/idpify" -config config.json
```

On Windows the archive is a `.zip` with `idpify.exe`. Then open <http://localhost:8080/admin> and sign in as `admin` with that password.

`sh run.sh` does all of this in a temporary folder, checks the server and stops it. With `IDPIFY_BIN` set to a binary you already have, it skips the download.

## What to expect

`sha256sum` prints `idpify_1.0.0_linux_amd64.tar.gz: OK` (an archive that does not match stops the script). `curl http://localhost:8080/healthz` answers `ok`, and `curl http://localhost:8080/.well-known/openid-configuration` names the issuer `http://localhost:8080`. The script ends with `run-binary: ok`.

`config.json` keeps everything in memory, so each start is a clean slate. Remove `"in_memory": true` to keep users, clients and the signing key in `./data`.
