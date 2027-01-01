import { readFileSync } from "node:fs";
import { expect, type Page } from "@playwright/test";
import { enroll, LOGIN, redeem } from "../enroll.ts";
import { Keys } from "../keys.ts";

export const ADMIN = "https://admin.example.test";

/** The first owner sets up both passkeys and opens the portal. */
export async function firstSignIn(page: Page) {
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
  return { signIn, people };
}
