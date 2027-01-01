import { readFileSync } from "node:fs";
import { expect, type Page, test } from "@playwright/test";
import { Keys } from "../e2e/keys.ts";

const ID = "https://id.sso.localhost";
const ADMIN = "https://admin.sso.localhost";
const DEMO = "https://demo.sso.localhost";

const passkey = (page: Page) => page.getByRole("button", { name: "Continue" });
async function useCode(page: Page, code: string) {
  await page.goto(`${ID}/enroll`);
  await page.getByLabel("Invitation code").fill(code);
  await page.getByRole("button", { name: "Continue" }).click();
}
async function addPasskey(page: Page, name: string) {
  await page.getByLabel("Name this passkey").fill(name);
  await page.getByRole("button", { name: "Create passkey" }).click();
}
async function confirm(page: Page) {
  await page.getByRole("button", { name: "Review", exact: true }).click();
  await page.getByRole("button", { name: "Confirm with your passkey" }).click();
}

// What docs/getting-started/evaluate.md tells a newcomer to do, in the same order.
test("U1-9 the owner, the portal, a guest of the demo, and access taken away", async ({
  page,
  browser,
}) => {
  test.setTimeout(120_000);
  page.setDefaultTimeout(15_000);
  const plain: string[] = [];
  const watch = (seen: Page) =>
    seen.on("request", (request) => {
      if (!request.url().startsWith("https://")) plain.push(new URL(request.url()).origin);
    });
  watch(page);
  const started = performance.now();
  const step = (name: string) =>
    console.log(`step ${name}: ${((performance.now() - started) / 1000).toFixed(1)} s`);

  const mine = await Keys.on(page);
  await useCode(page, readFileSync("/exchange/owner", "utf8"));
  await mine.use("laptop");
  await addPasskey(page, "Laptop");
  await expect(page.locator("#needed")).toHaveText("1 passkey left to add.");
  await mine.use("spare");
  await addPasskey(page, "Spare");
  await expect(page).toHaveURL(`${ID}/login`);
  step("owner enrolled");

  await page.goto(ADMIN);
  await passkey(page).click();
  await expect(page.getByRole("heading", { name: "People" })).toBeVisible();
  step("portal");

  await page.getByRole("link", { name: "Invite someone" }).click();
  await page.getByLabel("Email address").fill("kim@example.test");
  await page.getByLabel("Name", { exact: true }).fill("Kim Nyberg");
  await confirm(page);
  const code = (await page.locator("#code").textContent()) ?? "";
  await page.getByRole("link", { name: "Done, go to this person" }).click();
  await expect(page.getByRole("heading", { name: "Kim Nyberg" })).toBeVisible();

  const kim = await (await browser.newContext()).newPage();
  kim.setDefaultTimeout(15_000);
  watch(kim);
  await (await Keys.on(kim)).use("kim");
  await useCode(kim, code);
  await addPasskey(kim, "Kim's laptop");
  await kim.getByRole("button", { name: "Finish" }).click();
  await expect(kim).toHaveURL(`${ID}/login`);
  await kim.goto(`${DEMO}/auth/login`);
  await passkey(kim).click();
  // Known here, but nobody has given access yet.
  await expect(kim.locator("#error")).toBeVisible();
  await expect(kim).toHaveURL(new RegExp(`^${DEMO}/auth/callback`));
  step("someone invited, without access");

  await page.getByRole("button", { name: "Give access" }).click();
  await page.getByRole("dialog").getByLabel("Demo, Staging: read").check();
  await page.locator("[data-forever]:visible").check();
  await confirm(page);
  await page.locator("summary", { hasText: "Demo" }).click();
  await expect(page.locator(".paths")).toContainText("Given directly");
  await kim.goto(`${DEMO}/auth/login`);
  await expect(kim.locator("#state")).toHaveText("Signed in");
  const readStaging = async () => (await kim.goto(`${DEMO}/api/projects/staging`))?.status();
  expect(await readStaging()).toBe(200);
  await kim.goto(DEMO);
  await expect(kim.locator("#state")).toHaveText("Signed in");
  step("access given and used");

  await page.getByRole("button", { name: "End Demo, given directly" }).click();
  await confirm(page);
  await expect(page.locator("#done")).toBeVisible();
  // Nothing but a reload. The session of the application was open.
  await kim.reload();
  await expect(kim.locator("#state")).toHaveText("Signed out");
  expect(await readStaging()).toBe(403);
  step("access taken away, next request refused");

  expect(plain).toEqual([]);
  await expect(kim.goto("http://id.sso.localhost/login")).rejects.toThrow("ERR_CONNECTION_REFUSED");
});
