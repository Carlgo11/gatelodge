import { expect, type Page, test } from "@playwright/test";
import { enroll, redeem } from "../enroll.ts";
import { operator } from "../operator.ts";
import { ADMIN, DEMO, ID, newcomer, passkey, steward } from "../sso/helpers.ts";

// The edge describes the issuer without asking it, so only its keys show whether it answers.
const KEYS = "https://issuer.example.test/.well-known/jwks.json";
/** Whether a page comes back, after any redirects. The edge waits long for an issuer that is gone. */
const answers = (page: Page, url: string) =>
  page.request.get(url, { timeout: 5000 }).then(
    (response) => response.ok(),
    () => false,
  );
/** Longer than the minute for which an application does not ask again about an unknown key. */
const aMinute = (page: Page) => page.waitForTimeout(62_000);

test("R02 sessions survive a rotation, and an owner recovers without the issuer", async ({
  page,
}) => {
  test.setTimeout(300_000);
  page.setDefaultTimeout(15_000);
  const me = await newcomer(page);
  await steward("promote", { principalId: me.principalId ?? "" });
  const read = async () => (await page.request.get(`${DEMO}/api/projects/staging`)).status();
  const portal = async () => {
    await page.goto(`${ADMIN}/people`);
    await expect(page.getByRole("heading", { name: "People" })).toBeVisible();
  };
  const sessionsWork = async () => {
    expect(await read()).toBe(200);
    await portal();
  };
  const demoAccepts = async () => {
    await page.goto(`${DEMO}/auth/login`);
    await expect(page).toHaveURL(`${DEMO}/`);
    await expect(page.locator("#state")).toHaveText("Signed in");
  };
  const portalAccepts = async () => {
    await page.goto(`${ADMIN}/auth/login`);
    await expect(page).toHaveURL(`${ADMIN}/people`);
  };
  await page.goto(`${DEMO}/auth/login`);
  await passkey(page).click();
  await expect(page).toHaveURL(`${DEMO}/`);
  await portalAccepts();
  await sessionsWork();

  // A key that signs at once shuts new sign-ins out for up to a minute, but ends no session.
  await operator("create");
  await page.goto(`${DEMO}/auth/login`);
  await expect(page.locator("#error")).toHaveText("verification_failed");
  const refused = await page.goto(`${ADMIN}/auth/login`);
  expect(refused?.status()).toBe(403);
  await expect(page).toHaveURL(new RegExp(`^${ADMIN}/auth/callback`));
  await sessionsWork();
  await aMinute(page);
  await demoAccepts();
  await portalAccepts();

  // Published first, a new key is accepted from its first signature.
  await operator("publish");
  await demoAccepts();
  await portalAccepts();
  await aMinute(page);
  await operator("activate");
  await demoAccepts();
  await portalAccepts();
  await operator("delete-old");
  await sessionsWork();
  await demoAccepts();
  await portalAccepts();

  // Emergency access: the issuer is off, and IAM still answers for open sessions.
  expect(await answers(page, KEYS)).toBe(true);
  await operator("stop-issuer");
  expect(await answers(page, KEYS)).toBe(false);
  expect(await read()).toBe(200);
  const code = await operator("recover", `${me.username}@example.test`);
  expect(await read()).toBe(401);
  await page.goto(`${ID}/login`);
  await passkey(page).click();
  await expect(page.getByRole("status")).toContainText("couldn't be verified");
  await redeem(page, code);
  for (const [name, left] of [
    ["New laptop", "2 passkeys left to add."],
    ["New spare", "1 passkey left to add."],
  ] as const) {
    await expect(page.locator("#needed")).toHaveText(left);
    await me.keys.use(name);
    await enroll(page, name);
  }
  await expect(page).toHaveURL(`${ID}/login`);
  await passkey(page).click();
  await expect(page.getByRole("heading", { name: "My apps" })).toBeVisible();
  // The portal signs in through the issuer, so it stays closed until that is back.
  expect(await answers(page, `${ADMIN}/auth/login`)).toBe(false);
  await operator("start-issuer");
  // The issuer remembers only the login that recovery ended, so it asks for the new passkey.
  await page.goto(`${ADMIN}/auth/login`);
  await expect(page.getByText("To continue to Administration")).toBeVisible();
  await passkey(page).click();
  await expect(page).toHaveURL(`${ADMIN}/people`);
});
