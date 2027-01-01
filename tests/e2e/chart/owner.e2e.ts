import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { enroll, LOGIN, redeem } from "../enroll.ts";
import { Keys } from "../keys.ts";

const ADMIN = "https://admin.example.test";

test("D01 PV10 the first owner signs in to the portal, before and after an upgrade and a lockout", async ({
  page,
}) => {
  test.setTimeout(600_000);
  // Else a missing button is waited for until the end, and nobody learns which one.
  page.setDefaultTimeout(30_000);
  const keys = await Keys.on(page);
  await redeem(page, readFileSync("/exchange/bootstrap", "utf8"));
  await expect(page.locator("#needed")).toHaveText("2 passkeys left to add.");
  await keys.use("laptop");
  await enroll(page, "Laptop");
  await expect(page.locator("#needed")).toHaveText("1 passkey left to add.");
  await keys.use("spare");
  await enroll(page, "Spare");
  await expect(page).toHaveURL(`${LOGIN}/login`);

  const signIn = async () => {
    await page.goto(ADMIN);
    // The issuer makes its signing keys at the first sign-in, which takes seconds.
    await expect(page.getByText("To continue to Administration")).toBeVisible({ timeout: 20_000 });
    await page.getByRole("button", { name: "Continue" }).click();
  };
  const people = page.getByRole("heading", { name: "People" });
  await signIn();
  await expect(people).toBeVisible({ timeout: 20_000 });

  const seen = (moment: string) => writeFileSync(`/exchange/${moment}`, "");
  const when = (moment: string) =>
    expect.poll(() => existsSync(`/exchange/${moment}`), { timeout: 300_000 }).toBe(true);
  const signInAgain = async () => {
    await page.goto(`${LOGIN}/`);
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(`${LOGIN}/login`);
    await signIn();
  };
  seen("signed-in");
  await when("upgraded");
  // The session survived, and so did the keys.
  await page.goto(ADMIN);
  await expect(people).toBeVisible();
  await signInAgain();
  await expect(people).toBeVisible();
  seen("upgraded-seen");

  await when("locked-out");
  await signInAgain();
  await expect(page.getByText("This account can't open the portal")).toBeVisible();
  seen("locked-out-seen");

  await when("recovered");
  await signInAgain();
  await expect(people).toBeVisible();
  seen("recovered-seen");

  await when("no-policies");
  await signInAgain();
  await expect(page.getByText("This didn't work")).toBeVisible();
  seen("no-policies-seen");

  await when("repaired");
  await signInAgain();
  await expect(people).toBeVisible();
  seen("repaired-seen");
});
