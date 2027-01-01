#!/bin/sh
# Generate artifacts with the Go tests, then verify them independently.
# Run from the repository root: sh tools/crosscheck/run.sh
# Python packages: pip install --require-hashes -r tools/crosscheck/requirements.txt
set -e
OUT="${CROSSCHECK_OUT:-$(mktemp -d)}"
mkdir -p "$OUT/enc" "$OUT/qr" "$OUT/rot" "$OUT/soap" "$OUT/jwt"
SAML_OUT="$OUT/unit.xml" go test -count=1 -run SelfConsistent ./internal/saml >/dev/null
SAML_E2E_OUT="$OUT/e2e.xml" go test -count=1 -run TestSAMLRedirectBinding$ ./internal/server >/dev/null
SAML_E2E_OUT="$OUT/adfs.xml" go test -count=1 -run TestADFSSAML$ ./internal/server >/dev/null
SAML_ENC_OUT="$OUT/enc" go test -count=1 -run 'TestSAMLEncrypted(Assertions|IdentifiersMatrix)$' ./internal/server >/dev/null
SAML_ROT_OUT="$OUT/rot" go test -count=1 -run 'TestSAMLMetadata(AfterRotation|SeveralKeys)$' ./internal/server >/dev/null
SAML_SOAP_OUT="$OUT/soap" go test -count=1 -run TestSOAPCrossCheckArtifacts ./internal/server >/dev/null
JWT_ALG_OUT="$OUT/jwt" go test -count=1 -run TestWriteAlgCrossCheck ./internal/jose >/dev/null
JWT_ALG_OUT="$OUT/jwt" go test -count=1 -run TestWriteServerAlgCrossCheck ./internal/server >/dev/null
JWT_ALG_OUT="$OUT/jwt" go test -count=1 -run 'TestEncryptedIDTokenEveryEnc|TestSignedUserinfo$|TestEncryptionFaults' ./internal/server >/dev/null
JWT_ALG_OUT="$OUT/jwt" go test -count=1 -run TestKeycloakCrossCheckArtifacts ./internal/server >/dev/null
JWT_ALG_OUT="$OUT/jwt" go test -count=1 -run TestMTLSCrossCheckArtifacts ./internal/server >/dev/null
QR_OUT="$OUT/qr" go test -count=1 -run TestWriteSamples ./internal/qr >/dev/null
python3 -I "$(dirname "$0")/crosscheck.py" "$OUT"
