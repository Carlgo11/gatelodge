import { createHash, createHmac, randomBytes } from "node:crypto";
import { expect, type Locator, type Page, test } from "@playwright/test";
import { openMenu, signOut } from "../enroll.ts";
import { Keys } from "../keys.ts";

import { DEMO, ID, newcomer, OTHER, passkey, steward } from "./helpers.ts";

async function signIn(page: Page, app: string, query = "") {
  await page.goto(`${app}/auth/login${query}`);
  await passkey(page).click();
  await expect(page).toHaveURL(`${app}/`);
  await expect(page.locator("#state")).toHaveText("Signed in");
}
const verifiedAt = async (page: Page, app: string) => {
  await page.goto(app);
  return Date.parse((await page.locator("#verified").textContent()) ?? "");
};
const read = async (page: Page, app: string) => {
  const project = app === DEMO ? "staging" : "elsewhere";
  return (await page.request.get(`${app}/api/projects/${project}`)).status();
};
const silent = async (page: Page, app: string) => {
  await page.goto(`${app}/auth/login?silent=1`);
  return page.locator("#error, #state").textContent();
};

test("O01 O02 one passkey opens two applications, each with its own session", async ({ page }) => {
  await newcomer(page);
  await page.goto(`${DEMO}/auth/login`);
  await expect(page.getByText("To continue to Demo")).toBeVisible();
  await passkey(page).click();
  await expect(page).toHaveURL(`${DEMO}/`);
  // No prompt the second time.
  await page.goto(`${OTHER}/auth/login`);
  await expect(page).toHaveURL(`${OTHER}/`);
  await expect(page.locator("#state")).toHaveText("Signed in");
  expect([await read(page, DEMO), await read(page, OTHER)]).toEqual([200, 200]);
  expect((await page.request.get(`${DEMO}/api/projects/production`)).status()).toBe(403);
  expect(await verifiedAt(page, OTHER)).toBe(await verifiedAt(page, DEMO));

  // Signing out of one leaves the other, and signing out centrally ends both.
  await page.goto(OTHER);
  await page.getByRole("button", { name: "Sign out of Other" }).click();
  await expect(page.locator("#state")).toHaveText("Signed out");
  expect([await read(page, DEMO), await read(page, OTHER)]).toEqual([200, 401]);
  // The login site lists what this person can open, and a press opens it without another sign-in.
  await page.goto(ID);
  await page.getByRole("link", { name: "Demo" }).click();
  await expect(page).toHaveURL(`${DEMO}/`);
  await expect(page.locator("#state")).toHaveText("Signed in");
  await page.goto(`${ID}/profile`);
  await expect(page.locator("[data-session]")).toContainText("Demo");
  await signOut(page);
  expect(await read(page, DEMO)).toBe(401);
  expect(await silent(page, DEMO)).toBe("login_required");
});

test("CL5 an application learns what its entry says, in the signed token only, and another learns nothing", async ({
  page,
}) => {
  const me = await newcomer(page);
  const groupId = me.otherGroup ?? "";
  const role = await steward("role", { groupId, version: me.otherVersion ?? "" });
  await page.goto(`${OTHER}/auth/login`);
  await passkey(page).click();
  await expect(page.locator("#state")).toHaveText("Signed in");
  const told = () => page.locator("[data-claim]").allTextContents();
  const person = [
    `name: ${JSON.stringify(me.username)}`,
    `email: ${JSON.stringify(`${me.username}@example.test`)}`,
    "email_verified: false",
  ];
  expect(await told()).toEqual([...person, 'groups: ["admin"]']);
  await page.goto(`${DEMO}/auth/login`);
  await expect(page.locator("#state")).toHaveText("Signed in");
  expect(await told()).toEqual([]);

  // A role that was taken away is gone at the next sign-in, also a silent one, as an empty list.
  await steward("revoke", { groupId, version: role.version ?? "", grantId: role.grantId ?? "" });
  await page.goto(`${OTHER}/auth/login?silent=1`);
  await expect(page.locator("#state")).toHaveText("Signed in");
  expect(await told()).toEqual([...person, "groups: []"]);
  await page.goto(ID);
  await expect(page.getByText("Gets your name, email address and roles in it")).toBeVisible();
});

test("O01 a callback works once and only in the browser that started it", async ({
  page,
  browser,
}) => {
  await newcomer(page);
  const callbacks: string[] = [];
  page.on("request", (request) => {
    if (request.url().startsWith(`${DEMO}/auth/callback`)) callbacks.push(request.url());
  });
  await signIn(page, DEMO);
  const [callback = ""] = callbacks;
  expect(callback).toContain("code=");
  await page.goto(callback);
  await expect(page.locator("#error")).toHaveText("no_transaction");
  const stranger = await (await browser.newContext()).newPage();
  await stranger.goto(callback);
  await expect(stranger.locator("#error")).toHaveText("no_transaction");
  expect(await read(page, DEMO)).toBe(200);
});

test("U1-4 O05 O06 a missing nonce and a repeated challenge are refused with a reason", async ({
  page,
}) => {
  await newcomer(page);
  await signIn(page, OTHER);
  /** Where the browser ends up at the application, which knows nothing of this request. */
  const request = async (change: Record<string, string> = {}) => {
    const arrived = page.waitForRequest((sent) => sent.url().startsWith(`${OTHER}/auth/callback`));
    const query = new URLSearchParams({
      client_id: "other",
      redirect_uri: `${OTHER}/auth/callback`,
      response_type: "code",
      scope: "openid",
      state: "synthetic-state",
      code_challenge: createHash("sha256").update(crypto.randomUUID()).digest("base64url"),
      code_challenge_method: "S256",
      ...change,
    });
    await page.goto(`https://issuer.example.test/oauth2/auth?${query}`);
    const answer = new URL((await arrived).url()).searchParams;
    return { code: answer.has("code"), why: answer.get("error_description") ?? "" };
  };
  const missing = { code: false, why: expect.stringContaining("The nonce is missing") };
  expect(await request()).toEqual(missing);
  await steward("nonce", { clientId: "other", nonce: "optional" });
  const constant = { code_challenge: "c".repeat(43 - 36) + crypto.randomUUID() };
  expect(await request(constant)).toEqual({ code: true, why: "" });
  const repeated = { code: false, why: expect.stringContaining("code_challenge was used before") };
  expect(await request(constant)).toEqual(repeated);
  expect(await request({ ...constant, prompt: "none" })).toEqual(repeated);
  expect(await request()).toEqual({ code: true, why: "" });
  await steward("nonce", { clientId: "other", nonce: "optional", challenge: "session" });
  const kept = { code_challenge: "d".repeat(43 - 36) + crypto.randomUUID() };
  // As long as that of Cloudflare Access, whose answers have to get through every proxy.
  // Random, because the issuer packs what repeats.
  const state = randomBytes(1012).toString("base64url").slice(0, 1349);
  const sizes: Promise<number>[] = [];
  page.on("response", (one) =>
    sizes.push(
      one
        .request()
        .sizes()
        .then((s) => s.responseHeadersSize),
    ),
  );
  for (const _ of [1, 2])
    expect(await request({ ...kept, state })).toEqual({ code: true, why: "" });
  // More than nginx takes by itself, or this would prove nothing.
  expect(Math.max(...(await Promise.all(sizes)))).toBeGreaterThan(4096);
  expect((await request({ nonce: "short" })).why).toContain("The nonce is shorter");
  await steward("nonce", { clientId: "other", nonce: "required" });
  expect(await request()).toEqual(missing);
});

test("O02 a silent request without a sign-in fails without a prompt", async ({ page }) => {
  expect(await silent(page, DEMO)).toBe("login_required");
  await expect(page).toHaveURL(new RegExp(`^${DEMO}/auth/callback`));
});

test("O03 S07 a forced login renews one application's evidence and leaves the other signed in", async ({
  page,
}) => {
  await newcomer(page);
  await signIn(page, DEMO);
  await page.goto(`${OTHER}/auth/login`);
  const first = await verifiedAt(page, DEMO);
  await page.waitForTimeout(1100);
  await signIn(page, OTHER, "?fresh=1");
  expect(await verifiedAt(page, OTHER)).toBeGreaterThan(first);
  expect(await verifiedAt(page, DEMO)).toBe(first);
  // Both still belong to one session, so one sign-out ends both.
  await page.goto(`${ID}/profile`);
  await expect(page.locator("[data-session]")).toHaveCount(1);
  await signOut(page);
  expect([await read(page, DEMO), await read(page, OTHER)]).toEqual([401, 401]);
});

test("S03 O03 losing one application denies the next request there and nowhere else", async ({
  page,
}) => {
  const robin = await newcomer(page);
  await signIn(page, DEMO);
  await page.goto(`${OTHER}/auth/login`);
  await expect(page).toHaveURL(`${OTHER}/`);
  await steward("revoke", {
    groupId: robin.demoGroup ?? "",
    version: robin.demoVersion ?? "",
    grantId: robin.demoGrant ?? "",
  });
  expect([await read(page, DEMO), await read(page, OTHER)]).toEqual([403, 200]);
  // Hydra remembers both the login and the consent. Neither brings the access back.
  expect(await silent(page, DEMO)).toBe("access_denied");
  await page.goto(`${DEMO}/auth/login`);
  await expect(page.locator("#error")).toHaveText("access_denied");
  expect(await read(page, OTHER)).toBe(200);
});

test("S03 S06 suspension ends both, also after the SSO session went idle", async ({ page }) => {
  const robin = await newcomer(page);
  await signIn(page, DEMO);
  await page.goto(`${OTHER}/auth/login`);
  await steward("idle", { principalId: robin.principalId ?? "" });
  expect([await read(page, DEMO), await read(page, OTHER)]).toEqual([200, 200]);
  await steward("suspend", { principalId: robin.principalId ?? "" });
  expect([await read(page, DEMO), await read(page, OTHER)]).toEqual([401, 401]);
  expect(await silent(page, OTHER)).toBe("login_required");
  await page.goto(`${DEMO}/auth/login`);
  await passkey(page).click();
  await expect(page.getByRole("status")).toContainText("couldn't be verified");
});

test("S04 an idle SSO session gives no new sign-ins, though Hydra remembers the person", async ({
  page,
}) => {
  const robin = await newcomer(page);
  await signIn(page, DEMO);
  await steward("idle", { principalId: robin.principalId ?? "" });
  for (let i = 0; i < 3; i++) expect(await read(page, DEMO)).toBe(200);
  await page.goto(DEMO);
  expect(await silent(page, OTHER)).toBe("login_required");
  // Asked again once, and the application that was open stays open.
  await signIn(page, OTHER);
  expect([await read(page, DEMO), await read(page, OTHER)]).toEqual([200, 200]);
});

test("O03 another person in the same browser never inherits the first one's sign-in", async ({
  page,
}) => {
  const first = await newcomer(page);
  await signIn(page, DEMO);
  // The login site forgets the browser, but Hydra still remembers the first person.
  await page.context().clearCookies({ domain: "id.example.test" });
  await newcomer(page, first.keys);
  await page.goto(`${OTHER}/auth/login`);
  await expect(passkey(page)).toBeVisible();
  await passkey(page).click();
  await expect(page).toHaveURL(`${OTHER}/`);
  await page.goto(`${ID}/profile`);
  await expect(page.getByText(first.username, { exact: false })).toHaveCount(0);
});

const PASSWORD = "canary horse battery";
/** An authenticator app, written apart from the service's own code. */
function appCode(key: string, ahead = 0): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...key.replace(/\s/g, "")]
    .map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0"))
    .join("");
  const bytes = (bits.match(/.{8}/g) ?? []).map((byte) => Number.parseInt(byte, 2));
  const counter = Buffer.alloc(8);
  counter.writeUInt32BE(Math.floor(Date.now() / 30_000) + ahead, 4);
  const mac = createHmac("sha1", Buffer.from(bytes)).update(counter).digest();
  const at = (mac[19] ?? 0) & 15;
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1e6).padStart(6, "0");
}

test("K01 K02 a password and a code open what accepts them, and a passkey opens the rest", async ({
  page,
}) => {
  const username = `sam-${crypto.randomUUID().slice(0, 8)}`;
  const person = await steward("newcomer", { username });
  const keys = await Keys.on(page);
  await keys.use(username);
  await page.goto(`${ID}/enroll`);
  await page.getByLabel("Invitation code").fill(person.secret ?? "");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByText("Password and code").click();
  await expect(page.getByRole("img", { name: /QR code/ })).toBeVisible();
  const key = (await page.locator("code").textContent()) ?? "";
  await page.getByLabel("Choose a password").fill(PASSWORD);
  await page.getByLabel("Code from the app").fill(appCode(key));
  await page.getByRole("button", { name: "Save password" }).click();
  await expect(page.getByRole("button", { name: "Finish" })).toBeVisible();
  // A second way to sign in, in the same sitting.
  await page.getByText("Recommended. Nothing to remember").click();
  await page.getByLabel("Name this passkey").fill("Laptop");
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.getByText("Laptop")).toBeVisible();
  await page.getByRole("button", { name: "Finish" }).click();
  await expect(page).toHaveURL(`${ID}/login`);
  await expect(page.locator('input[value="password"]')).toBeDisabled();

  await page.goto(`${DEMO}/auth/login`);
  const [email, password, code] = [
    page.getByLabel("Email address"),
    page.getByLabel("Password", { exact: true }),
    page.getByRole("textbox", { name: "Code from your authenticator app" }),
  ];
  const only = async (shown: Locator | null) => {
    if (shown) await expect(shown).toBeFocused();
    for (const field of [email, password, code])
      if (field !== shown) await expect(field).toBeHidden();
  };
  await page.locator('input[value="password"]').check({ force: true });
  await only(null);
  // One question at a time. Nothing is sent before the last one.
  const sent: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST") sent.push(new URL(request.url()).pathname);
  });
  await passkey(page).click();
  await only(email);
  await expect(page.locator("label", { hasText: "Use this device" })).toBeHidden();
  await email.fill("typo");
  await passkey(page).click();
  await only(email);
  await email.fill(`${username}@example.test`);
  await email.press("Enter");
  await only(password);
  await page.getByRole("button", { name: "Back" }).click();
  await only(email);
  await passkey(page).click();
  await password.fill(PASSWORD);
  await passkey(page).click();
  await only(code);
  expect(sent).toEqual([]);
  await code.fill("000000");
  await passkey(page).click();
  await expect(page.getByText("Those details don't match")).toBeVisible();
  // The code of this half minute was used for the setup.
  await only(code);
  await code.fill(appCode(key, 1));
  await passkey(page).click();
  await expect(page).toHaveURL(`${DEMO}/`);
  await expect(page.locator("#state")).toHaveText("Signed in");
  expect(await read(page, DEMO)).toBe(200);

  // A password shows the applications, but never the page that manages passkeys.
  await page.goto(`${ID}/profile`);
  await expect(page).toHaveURL(`${ID}/`);
  await expect(page.getByRole("link", { name: "Demo" })).toBeVisible();
  await openMenu(page);
  await expect(page.getByRole("link", { name: "My apps" })).toBeVisible();
  for (const name of ["My profile", "Administration"])
    await expect(page.getByRole("link", { name })).toHaveCount(0);
  expect(await silent(page, OTHER)).toBe("login_required");
  await page.goto(`${OTHER}/auth/login`);
  await expect(page.getByText("To continue to Other")).toBeVisible();
  await expect(page.locator('input[value="password"]')).toBeDisabled();
  await passkey(page).click();
  await expect(page).toHaveURL(`${OTHER}/`);
  expect([await read(page, DEMO), await read(page, OTHER)]).toEqual([200, 200]);
});
