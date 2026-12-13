// Browser tests of IdPify's sign-in: a password, a TOTP code computed from
// the user's fixed seed, and a passkey made by Chrome's virtual
// authenticator. Point your own tests at your app instead of /account.
import { test, expect } from "@playwright/test";
import { createHmac } from "node:crypto";

// RFC 6238: SHA-1, 6 digits, 30-second steps, as IdPify and authenticator
// apps use them. The seed is base32, as in the configuration.
function totp(seed, now = Date.now()) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of seed.replace(/=+$/, "").toUpperCase()) {
    bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  }
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / 30)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const code = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(code).padStart(6, "0");
}

async function signInWithPassword(page, username, password) {
  await page.goto("/account");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

const account = (page) => page.getByRole("heading", { name: "Your account" });

test("alice signs in with her password", async ({ page }) => {
  await signInWithPassword(page, "alice", "alice-pass");
  await expect(account(page)).toBeVisible();
});

test("bob signs in with his password and a TOTP code", async ({ page }) => {
  await signInWithPassword(page, "bob", "bob-pass");
  await expect(page.getByRole("heading", { name: "Verify it's you" })).toBeVisible();
  await page.getByLabel("Code from your authenticator app").fill(totp("JBSWY3DPEHPK3PXP"));
  await page.getByRole("button", { name: "Verify code" }).click();
  await expect(account(page)).toBeVisible();
});

test("alice adds a passkey and signs in with it", async ({ page }) => {
  // A virtual authenticator in this page's browser, over the Chrome
  // DevTools Protocol: it creates and uses passkeys without a person.
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  await signInWithPassword(page, "alice", "alice-pass");
  await expect(account(page)).toBeVisible();
  await page.getByLabel("Name for a new passkey").fill("Test passkey");
  await page.getByRole("button", { name: "Add passkey" }).click();
  await expect(page.getByText("Test passkey", { exact: true })).toBeVisible();

  await page.locator('form[action="/logout"] button').click();
  await expect(page.getByRole("heading", { name: "You're signed out" })).toBeVisible();

  await page.goto("/account");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(account(page)).toBeVisible();
});
