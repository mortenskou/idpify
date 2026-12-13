# Firebase Authentication with the Firebase Admin SDK (Python)

> IdPify is a test identity provider. Not for production: use this setup only in test environments.

## What it shows

A backend that accepts Firebase ID tokens and verifies them with the [Firebase Admin SDK for Python](https://pypi.org/project/firebase-admin/) 7.8.0, tested against IdPify's [Firebase profile](../../docs/profiles.md#replacing-firebase-authentication) with the SDK's production checks:

- ID tokens have `iss` `https://securetoken.google.com/demo-idpify` and `aud` `demo-idpify`, and the `firebase` claim;
- the SDK's key URL is a module constant, which the test points at IdPify's certificate map before `initialize_app`; no real credential is needed;
- not `FIREBASE_AUTH_EMULATOR_HOST`: in emulator mode the SDK checks neither the signature nor the times, so the faults below would pass;
- one token from the [Identity Toolkit sign-in](../../docs/profiles.md#signing-in-with-the-firebase-client-sdks) (`accounts:signInWithPassword`, as the client SDK's `signInWithEmailAndPassword` sends it, with `emulate.firebase.toolkit_client`), and one per client from the [test API](../../docs/test-api.md);
- the faults `firebase_wrong_project`, `bad_signature`, `unknown_kid` and `expired`, each refused.

## Run it

```sh
sh run.sh
```

It starts IdPify (`IDPIFY_BIN`, default `idpify` on the `PATH`), installs the pinned packages from `requirements.txt` with `pip install --require-hashes` in a temporary virtual environment, and runs `app.py`. To run `app.py` against an IdPify you started yourself, set `IDP_URL` and `IDP_TEST_API_KEY`.

This repository's CI only parses `app.py`; it does not install the packages or run it.

## What to expect

```
toolkit sign-in        accepted (uid alice-uid-1, provider password)
web                    accepted (uid alice-uid-1, provider password)
web-wrong-project      refused: Firebase ID token has incorrect "aud" (audience) claim
web-bad-signature      refused: Could not verify token signature.
web-unknown-kid        refused: Certificate for key id idpify-unknown-kid not found.
web-expired            refused: Token expired, ...
```

`app.py` exits with 1 when a token is accepted or refused against expectation. The script ends with `emulate-firebase-admin-python: ok`.
