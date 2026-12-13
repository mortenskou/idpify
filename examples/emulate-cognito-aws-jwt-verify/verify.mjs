// Verifies IdPify's tokens with aws-jwt-verify's CognitoJwtVerifier, as an
// API behind a Cognito user pool does. The verifier builds the issuer
// https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Example1 itself, so
// IdPify runs under that host name (a network alias in compose.yaml) with a
// certificate Node trusts (NODE_EXTRA_CA_CERTS).
//   IDP_URL           where to reach IdPify (default: the Cognito host). Any
//                     other URL: the keys are fetched from there and handed
//                     to the verifier with cacheJwks, as the verifier
//                     cannot fetch them from another host.
//   IDP_TEST_API_KEY  the test API key
import { CognitoJwtVerifier } from "aws-jwt-verify";

const userPoolId = "us-east-1_Example1";
const cognitoHost = "https://cognito-idp.us-east-1.amazonaws.com";
const idp = process.env.IDP_URL ?? cognitoHost;
let failed = false;

function check(ok, message) {
  console.log(`${ok ? "ok  " : "FAIL"} ${message}`);
  if (!ok) failed = true;
}

async function tokens(client) {
  const res = await fetch(`${idp}/test/token`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${process.env.IDP_TEST_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ client_id: client, username: "alice", scope: "openid email" }),
  });
  if (!res.ok) throw new Error(`/test/token for ${client}: ${res.status} ${await res.text()}`);
  return res.json();
}

// One verifier per token type, for the app client "web" and its fault
// clients (the clientId list says which app clients this API accepts).
const clients = ["web", "web-wrong-token-use", "web-expired", "web-bad-signature", "web-wrong-audience"];
const idVerifier = CognitoJwtVerifier.create({ userPoolId, tokenUse: "id", clientId: clients });
const accessVerifier = CognitoJwtVerifier.create({ userPoolId, tokenUse: "access", clientId: clients });

if (idp !== cognitoHost) {
  const jwks = await (await fetch(`${idp}/${userPoolId}/.well-known/jwks.json`)).json();
  idVerifier.cacheJwks(jwks);
  accessVerifier.cacheJwks(jwks);
}

async function refused(what, promise) {
  try {
    await promise;
    check(false, `${what}: accepted, must be refused`);
  } catch (err) {
    check(true, `${what}: refused (${err.message.split("\n")[0]})`);
  }
}

const good = await tokens("web");
const id = await idVerifier.verify(good.id_token);
check(id.token_use === "id" && id["cognito:username"] === "alice", `ID token: iss ${id.iss}, cognito:username ${id["cognito:username"]}`);
const at = await accessVerifier.verify(good.access_token);
check(at.token_use === "access" && at.client_id === "web", `access token: client_id ${at.client_id}, scope ${at.scope}`);
await refused("an access token as an ID token", idVerifier.verify(good.access_token));

// cognito_wrong_token_use: validly signed, token_use swapped.
const swapped = await tokens("web-wrong-token-use");
await refused("web-wrong-token-use ID token", idVerifier.verify(swapped.id_token));
await refused("web-wrong-token-use access token", accessVerifier.verify(swapped.access_token));

// The other faults: the verifier checks exp, the signature, aud and client_id.
for (const client of ["web-expired", "web-bad-signature"]) {
  const t = await tokens(client);
  await refused(`${client} ID token`, idVerifier.verify(t.id_token));
  await refused(`${client} access token`, accessVerifier.verify(t.access_token));
}
const wrong = await tokens("web-wrong-audience");
await refused("web-wrong-audience ID token", idVerifier.verify(wrong.id_token));
await refused("web-wrong-audience access token", accessVerifier.verify(wrong.access_token));

if (failed) process.exit(1);
console.log("all checks passed");
