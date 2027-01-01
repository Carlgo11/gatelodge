import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { expect, type Page, test } from "@playwright/test";
import { enroll, finish, LOGIN, openMenu, redeem, signOut } from "../enroll.ts";
import { Keys } from "../keys.ts";

async function signIn(page: Page) {
  await page.goto(`${LOGIN}/login`);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "My apps" })).toBeVisible();
  await openMenu(page);
  await page.getByRole("link", { name: "My profile" }).click();
  await expect(page.getByRole("heading", { name: "My profile" })).toBeVisible();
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
  const title = (name: string) => page.getByRole("heading", { level: 1, name });
  await expect(title("Create your passkey")).toBeVisible();
  await keys.use("laptop");
  await enroll(page, "Laptop");
  // One is enough, but a spare is offered before anything is finished.
  await expect(title("Your passkey works")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Add a spare (recommended)" })).toBeVisible();
  // The same authenticator cannot count twice.
  await enroll(page, "Laptop again");
  await expect(page.getByRole("status")).not.toBeEmpty();
  await page.getByRole("button", { name: "Finish with one passkey" }).click();
  await expect(page).toHaveURL(`${LOGIN}/login`);

  // The code is spent.
  const visitor = await (await browser.newContext()).newPage();
  await redeem(visitor, code);
  await expect(visitor.getByRole("status")).toContainText("can't be used");

  await signIn(page);
  await expect(page.getByText("You have one passkey.")).toBeVisible();
  // The only one stays.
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
      // Verify with the laptop, then create on the new key.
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
  await expect(page.locator("[data-credential]")).toHaveCount(2);
  await expect(page.getByText("Lost one? Remove it here.")).toBeVisible();
  await expect(page.getByText("You have one passkey.")).toBeHidden();
  await page.locator("summary", { hasText: "Laptop" }).click();
  await page.locator("input[name=label]:visible").first().fill("Old laptop");
  await page.getByRole("button", { name: "Rename" }).click();
  await expect(page.locator("summary", { hasText: "Old laptop" })).toBeVisible();
  // A session ends with the passkey it was opened with, so the new one opens another first.
  await signOut(page);
  await keys.use("replacement");
  await signIn(page);
  await page.locator("summary", { hasText: "Old laptop" }).click();
  await page.getByRole("button", { name: "Remove Old laptop" }).click();
  await expect(page.locator("[data-credential]")).toHaveCount(1);

  await signOut(page);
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
  // W2-3: the operator asked for two meanwhile.
  for (const [name, before] of [
    ["New laptop", "Create your passkeys"],
    ["New spare", "Add one more passkey"],
  ] as const) {
    await expect(title(before)).toBeVisible();
    await expect(page.getByRole("button", { name: "Finish" })).toBeHidden();
    await keys.use(name);
    await enroll(page, name);
  }
  await expect(title("Your passkeys work")).toBeVisible();
  await finish(page);
  await signIn(page);
  await expect(page.locator("[data-credential]")).toHaveCount(2);
  expect(violations).toEqual([]);
});
