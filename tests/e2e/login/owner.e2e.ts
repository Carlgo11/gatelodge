import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { expect, type Page, test } from "@playwright/test";
import { enroll, LOGIN, redeem } from "../enroll.ts";
import { Keys } from "../keys.ts";

async function signIn(page: Page) {
  await page.goto(`${LOGIN}/login`);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "My apps" })).toBeVisible();
  await page.getByRole("link", { name: "Profile", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Profile" })).toBeVisible();
}

test("I01 I05 owner bootstrap, key replacement and recovery", async ({ page, browser }) => {
  test.setTimeout(60_000);
  const violations: string[] = [];
  page.on("console", (message) => {
    if (/content security policy/i.test(message.text())) violations.push(message.text());
  });
  const keys = await Keys.on(page);
  const code = readFileSync("/exchange/bootstrap", "utf8");

  // A signed-out visitor ends up at the sign-in page.
  await page.goto(LOGIN);
  await expect(page).toHaveURL(`${LOGIN}/login`);

  await redeem(page, code);
  await expect(page.locator("#needed")).toHaveText("2 passkeys left to add.");
  await keys.use("laptop");
  await enroll(page, "Laptop");
  await expect(page.locator("#needed")).toHaveText("1 passkey left to add.");
  // The same authenticator cannot count twice.
  await enroll(page, "Laptop again");
  await expect(page.getByRole("status")).not.toBeEmpty();
  await keys.use("spare");
  await enroll(page, "Spare");
  await expect(page).toHaveURL(`${LOGIN}/login`);

  // The code is spent.
  const visitor = await (await browser.newContext()).newPage();
  await redeem(visitor, code);
  await expect(visitor.getByRole("status")).toContainText("can't be used");

  await signIn(page);
  await expect(page.getByText("Spare", { exact: true })).toBeVisible();
  // The last owner keeps two keys.
  await page.locator("summary", { hasText: "Laptop" }).click();
  await page.getByRole("button", { name: "Remove Laptop" }).click();
  await expect(page.getByRole("status")).toContainText("Add another one first");

  // Replace a lost key: add first, then remove, then the lost key no longer works.
  await page.locator("summary", { hasText: "Add a passkey" }).click();
  // A name that can't be kept is refused before a passkey is made for it.
  await page.getByLabel("Name for a new passkey").fill("Re\u202eplacement");
  await page.getByRole("button", { name: "Add passkey" }).click();
  await expect(page.getByRole("status")).toContainText("hidden characters");
  await page.getByLabel("Name for a new passkey").fill("Replacement");
  const added = page.waitForEvent("load");
  await page
    .evaluate(() => {
      // Verify with the spare, then create on the new key.
      const create = navigator.credentials.create.bind(navigator.credentials);
      navigator.credentials.create = async (options) => {
        await (window as unknown as { swap: () => Promise<void> }).swap();
        return create(options);
      };
    })
    .catch(() => undefined);
  await page.exposeFunction("swap", () => keys.use("replacement"));
  await page.getByRole("button", { name: "Add passkey" }).click();
  await added;
  await expect(page.locator("[data-credential]")).toHaveCount(3);
  await page.locator("summary", { hasText: "Laptop" }).click();
  await page.locator("input[name=label]:visible").first().fill("Old laptop");
  await page.getByRole("button", { name: "Rename" }).click();
  await page.locator("summary", { hasText: "Old laptop" }).click();
  await keys.use("spare");
  await page.getByRole("button", { name: "Remove Old laptop" }).click();
  await expect(page.locator("[data-credential]")).toHaveCount(2);

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(`${LOGIN}/login`);
  await keys.use("laptop");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("status")).toContainText("couldn't be verified");
  await keys.use("replacement");
  await signIn(page);

  // Offline recovery while this browser is still signed in.
  writeFileSync("/exchange/lost-keys", "");
  await expect.poll(() => existsSync("/exchange/recovery"), { timeout: 20_000 }).toBe(true);
  await page.goto(`${LOGIN}/profile`);
  await expect(page).toHaveURL(`${LOGIN}/login`);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("status")).toContainText("couldn't be verified");

  await redeem(page, readFileSync("/exchange/recovery", "utf8"));
  await expect(page.locator("#needed")).toHaveText("2 passkeys left to add.");
  for (const name of ["New laptop", "New spare"]) {
    await keys.use(name);
    await enroll(page, name);
    if (name === "New laptop")
      await expect(page.locator("#needed")).toHaveText("1 passkey left to add.");
  }
  await expect(page).toHaveURL(`${LOGIN}/login`);
  await signIn(page);
  await expect(page.locator("[data-credential]")).toHaveCount(2);
  expect(violations).toEqual([]);
});
