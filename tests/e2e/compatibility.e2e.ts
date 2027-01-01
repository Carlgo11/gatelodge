import { expect, test } from "@playwright/test";
import { type Claims, DEMO, enroll, type Provider, signIn, start } from "./probe.ts";

test("B03 Bun verifies a browser-created credential and rejects a wrong origin", async ({
  page,
}) => {
  expect(JSON.parse((await enroll(page)) ?? "")).toEqual({
    verified: true,
    userVerified: true,
    acceptedWrongOrigin: false,
  });
});

test("B03 passkey login completes code + PKCE once", async ({ page }) => {
  await enroll(page);
  const { claims, codeReused, provider, ...rest } = await signIn(page);
  // Accepting again after a lost answer is not an error. Challenges are over 1 KB.
  expect(provider.replayed).toEqual([200, 200]);
  for (const length of provider.lengths) expect(length).toBeGreaterThan(1000);
  expect(codeReused).toBe(false);
  expect(rest).toEqual({ refreshToken: false });
  expect(claims).toMatchObject({ iss: "https://issuer.example.test", acr: "urn:sso:probe:uv" });
  expect([claims.amr, claims["urn:sso:session_ref"].length]).toEqual([["user"], 36]);
  console.log(`claims: ${Object.keys(claims).sort().join(" ")}`);
});

test("B03 Hydra refuses a request without PKCE, but only after login", async ({ page }) => {
  await enroll(page);
  expect(await signIn(page, "?without_pkce=1")).toEqual({ error: "invalid_request" });
});

test("B03 Hydra refuses a wrong PKCE verifier", async ({ page }) => {
  await enroll(page);
  expect(await signIn(page, "?wrong_verifier=1")).toEqual({ error: "invalid_grant" });
});

test("B03 remembered consent is still checked and cannot restore denied access", async ({
  page,
}) => {
  await enroll(page);
  const { claims } = await signIn(page);
  await page.request.get(`${DEMO}/deny?subject=${claims.sub}`);
  for (const query of ["", "?prompt=none"]) {
    expect(await start(page, query)).toEqual({ error: "access_denied" });
  }
});

test("B03 reused SSO keeps the original authentication time", async ({ page }) => {
  await enroll(page);
  const first = (await signIn(page)).claims;
  await page.waitForTimeout(2100);
  const second = (await start(page)).claims as Claims;
  console.log(
    `reuse: auth_time +${second.auth_time - first.auth_time}s, iat +${second.iat - first.iat}s, acr ${second.acr}, amr ${second.amr}`,
  );
  expect(second.sub).toBe(first.sub);
  expect([second.acr, second.amr]).toEqual([first.acr, first.amr]);
  expect(second.iat).toBeGreaterThan(first.iat);
  expect(second.auth_time).toBe(first.auth_time);
  expect(second["urn:sso:session_ref"]).not.toBe(first["urn:sso:session_ref"]);
});

for (const query of ["?max_age=0", "?prompt=login"]) {
  test(`B03 ${query} requires a new authentication`, async ({ page }) => {
    await enroll(page);
    const first = (await signIn(page)).claims;
    await page.waitForTimeout(1100);
    const second = (await signIn(page, query)).claims;
    console.log(`${query}: auth_time +${second.auth_time - first.auth_time}s`);
    expect(second.auth_time).toBeGreaterThan(first.auth_time);
  });
}

test("B03 a silent request fails without a session and after revocation", async ({ page }) => {
  expect((await start(page, "?prompt=none")).error).toBe("login_required");

  await enroll(page);
  const { claims } = await signIn(page);
  expect((await start(page, "?prompt=none")).claims.sub).toBe(claims.sub);

  const revoked = await page.request.get(`${DEMO}/revoke?subject=${claims.sub}`);
  expect(await revoked.text()).toBe("204");
  expect((await start(page, "?prompt=none")).error).toBe("login_required");
});

test("B03 provider sessions are per login and end one at a time", async ({ page, browser }) => {
  await enroll(page);
  const first = (await signIn(page)).provider;
  const reused = (await start(page)).provider as Provider;
  expect([reused.sid, reused.skip]).toEqual([first.sid, true]);
  const forced = (await signIn(page, "?prompt=login")).provider;
  expect(forced.skip).toBe(false);
  expect(forced.sid).not.toBe(first.sid);
  expect((await start(page)).provider.sid).toBe(forced.sid);

  const other = await (await browser.newContext()).newPage();
  await enroll(other);
  const elsewhere = await signIn(other);
  // Ending the replaced session leaves the current one alone. Repeated and unknown IDs succeed too.
  const end = async (sid: string) => (await page.request.get(`${DEMO}/revoke?sid=${sid}`)).text();
  expect([await end(first.sid), await end(first.sid), await end(crypto.randomUUID())]).toEqual([
    "204",
    "204",
    "204",
  ]);
  expect((await start(page, "?prompt=none")).provider.sid).toBe(forced.sid);
  expect(await end(forced.sid)).toBe("204");
  expect((await start(page, "?prompt=none")).error).toBe("login_required");
  expect((await start(other, "?prompt=none")).claims.sub).toBe(elsewhere.claims.sub);
});

test("B03 another person can sign in over a remembered session", async ({ page }) => {
  await enroll(page);
  const first = await signIn(page);
  await enroll(page);
  const second = await signIn(page, "?prompt=login");
  expect(second.claims.sub).not.toBe(first.claims.sub);
  expect(second.provider.sid).not.toBe(first.provider.sid);
  const next = await start(page);
  expect([next.claims.sub, next.provider.sid]).toEqual([second.claims.sub, second.provider.sid]);
});

test("O03 a remembered login can be sent back for a new one without a loop", async ({ page }) => {
  await enroll(page);
  const first = await signIn(page);
  await page.request.get(`${DEMO}/restart?subject=${first.claims.sub}`);
  await page.waitForTimeout(1100);
  // Hydra remembers the login, but the login application asks for a passkey after all.
  const second = await signIn(page);
  expect(second.provider.skip).toBe(false);
  expect(second.claims.auth_time).toBeGreaterThan(first.claims.auth_time);
  expect(second.provider.sid).not.toBe(first.provider.sid);
});

test("O03 max_age is judged against the original login", async ({ page }) => {
  await enroll(page);
  const first = await signIn(page);
  const within = await start(page, "?max_age=60");
  expect(within.provider.skip).toBe(true);
  expect(within.claims.auth_time).toBe(first.claims.auth_time);
  await page.waitForTimeout(3100);
  expect((await start(page, "?max_age=2&prompt=none")).error).toBe("login_required");
  const beyond = await signIn(page, "?max_age=2");
  expect(beyond.claims.auth_time).toBeGreaterThan(first.claims.auth_time);
});

test("O02 the ID token names the provider session that the login application saw", async ({
  page,
}) => {
  await enroll(page);
  const { claims, provider } = await signIn(page);
  expect(claims.sid).toBe(provider.sid);
});

test("O01 refresh and offline access are refused", async ({ page }) => {
  expect(await (await page.request.get(`${DEMO}/refresh`)).text()).toBe("unauthorized_client");
  expect(await start(page, "?scope=openid+offline_access")).toEqual({ error: "invalid_scope" });
});

test("O04 an issued token outlives its login but not the end of consent", async ({ page }) => {
  await enroll(page);
  const text = async (path: string) => (await page.request.get(`${DEMO}/${path}`)).text();
  // Presenting a code twice ends the token it gave.
  const twice = await signIn(page);
  expect(await text(`token?subject=${twice.claims.sub}`)).toBe("401");
  const { claims, provider } = await signIn(page, "?prompt=login&once=1");
  expect(await text(`token?subject=${claims.sub}`)).toBe("200");
  expect(await text(`revoke?sid=${provider.sid}`)).toBe("204");
  expect(await text(`token?subject=${claims.sub}`)).toBe("200");
  expect(await text(`revoke-consent?subject=${claims.sub}`)).toBe("204");
  expect(await text(`token?subject=${claims.sub}`)).toBe("401");
});
