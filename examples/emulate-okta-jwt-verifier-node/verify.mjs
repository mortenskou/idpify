// Verifies IdPify's tokens with @okta/jwt-verifier, as an Okta-protected
// API and web app do: good tokens are accepted, broken ones refused.
// Tokens come from IdPify's test API.
//   IDP_URL           IdPify (default https://localhost:8080; https, as the
//                     verifier requires); trust its certificate with
//                     NODE_EXTRA_CA_CERTS
//   IDP_TEST_API_KEY  the test API key
import OktaJwtVerifier from "@okta/jwt-verifier";

const idp = process.env.IDP_URL ?? "https://localhost:8080";
const issuer = `${idp}/oauth2/default`;
const audience = "api://default";
let failed = false;

function check(ok, message) {
  console.log(`${ok ? "ok  " : "FAIL"} ${message}`);
  if (!ok) failed = true;
}

// An ID token and an access token for alice from the given client.
async function tokens(clientId, nonce) {
  const res = await fetch(`${idp}/test/token`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${process.env.IDP_TEST_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ client_id: clientId, username: "alice", scope: "openid profile groups", nonce }),
  });
  if (!res.ok) throw new Error(`/test/token for ${clientId}: ${res.status} ${await res.text()}`);
  return res.json();
}

async function refused(what, promise) {
  try {
    await promise;
    check(false, `${what}: accepted, must be refused`);
  } catch (err) {
    check(true, `${what}: refused (${err.message})`);
  }
}

// The keys come from {issuer}/v1/keys.
const verifier = new OktaJwtVerifier({ issuer });

const nonce = "n-0S6_WzA2Mj";
const good = await tokens("web", nonce);
const at = await verifier.verifyAccessToken(good.access_token, audience);
check(at.claims.cid === "web" && at.claims.uid === "00uexample0alice0001", `access token: cid ${at.claims.cid}, uid ${at.claims.uid}, sub ${at.claims.sub}`);
check(Array.isArray(at.claims.scp), `access token: scp is an array ${JSON.stringify(at.claims.scp)}`);
const id = await verifier.verifyIdToken(good.id_token, "web", nonce);
check(id.claims.sub === "00uexample0alice0001", `ID token: sub ${id.claims.sub}, groups ${JSON.stringify(id.claims.groups)}`);
await refused("ID token with another nonce", verifier.verifyIdToken(good.id_token, "web", "another-nonce"));

for (const client of ["web-expired", "web-wrong-audience", "web-bad-signature"]) {
  const t = await tokens(client, nonce);
  await refused(`${client} access token`, verifier.verifyAccessToken(t.access_token, audience));
  await refused(`${client} ID token`, verifier.verifyIdToken(t.id_token, client, nonce));
}

// okta_scp_string: scp as one string. The verifier accepts it (the token is
// valid), and assertClaims "scp.includes" would match a substring, so the
// API must check that scp is an array itself.
const s = await tokens("web-scp-string", nonce);
const sat = await verifier.verifyAccessToken(s.access_token, audience);
check(!Array.isArray(sat.claims.scp), `web-scp-string: scp is the string ${JSON.stringify(sat.claims.scp)}; an API that wants an array refuses it`);

if (failed) process.exit(1);
console.log("all checks passed");
