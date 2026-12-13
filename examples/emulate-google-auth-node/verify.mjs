// Verifies IdPify's tokens with google-auth-library, as a backend that
// signs users in with Google does, with every Google URL pointed at IdPify.
// Tokens come from IdPify's test API.
//   IDP_URL           IdPify (default http://localhost:8080)
//   IDP_TEST_API_KEY  the test API key
import { OAuth2Client } from "google-auth-library";

const idp = process.env.IDP_URL ?? "http://localhost:8080";
const clientId = "web.apps.example.test";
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
    body: JSON.stringify({ client_id: client, username: "alice", scope: "openid email profile" }),
  });
  if (!res.ok) throw new Error(`/test/token for ${client}: ${res.status} ${await res.text()}`);
  return res.json();
}

// The library's endpoints, all at IdPify. Nothing else changes.
const google = new OAuth2Client({
  clientId,
  endpoints: {
    oauth2AuthBaseUrl: `${idp}/o/oauth2/v2/auth`,
    oauth2TokenUrl: `${idp}/token`,
    oauth2RevokeUrl: `${idp}/revoke`,
    tokenInfoUrl: `${idp}/tokeninfo`,
    oauth2FederatedSignonPemCertsUrl: `${idp}/oauth2/v1/certs`,
    oauth2FederatedSignonJwkCertsUrl: `${idp}/oauth2/v3/certs`,
  },
});

// What an app should check after the library: a verified e-mail address in
// its own Workspace domain.
const appAccepts = (p) => p.email_verified === true && p.hd === "example.test";

async function verify(client) {
  const ticket = await google.verifyIdToken({ idToken: (await tokens(client)).id_token, audience: client });
  return ticket.getPayload();
}

async function refused(client) {
  try {
    await verify(client);
    check(false, `${client}: accepted, must be refused`);
  } catch (err) {
    check(true, `${client}: refused by the library (${err.message.split(":")[0]})`);
  }
}

const good = await tokens(clientId);
const ticket = await google.verifyIdToken({ idToken: good.id_token, audience: clientId });
const p = ticket.getPayload();
check(p.iss === "https://accounts.google.com" && p.sub === "109876543210987654321", `ID token: iss ${p.iss}, sub ${p.sub}, hd ${p.hd}`);
check(appAccepts(p), "ID token: verified e-mail address in example.test");
// The access token is opaque, as Google's: tokeninfo says what it is for.
const info = await (await fetch(`${idp}/tokeninfo?access_token=${encodeURIComponent(good.access_token)}`)).json();
check(info.aud === clientId && info.email === "alice@example.test", `tokeninfo for the access token: aud ${info.aud}, email ${info.email}`);

for (const client of ["web-expired", "web-wrong-audience", "web-bad-signature"]) {
  await refused(client);
}

// Google also issues iss without its scheme; the library accepts both forms.
const plain = await verify("web-issuer-without-scheme");
check(plain.iss === "accounts.google.com", `web-issuer-without-scheme: accepted, iss ${plain.iss}`);

// Valid tokens that the app itself must refuse.
for (const client of ["web-wrong-hd", "web-email-unverified"]) {
  const q = await verify(client);
  check(!appAccepts(q), `${client}: valid for the library, refused by the app (hd ${q.hd}, email_verified ${q.email_verified})`);
}

if (failed) process.exit(1);
console.log("all checks passed");
