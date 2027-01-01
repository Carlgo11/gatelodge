import { readFileSync } from "node:fs";
import { expect, type Page } from "@playwright/test";
import { enroll, finish, redeem } from "../enroll.ts";
import { Keys } from "../keys.ts";

export const ADMIN = "https://admin.example.test";

/** The first owner sets up a passkey and a spare, and opens the portal. */
export async function firstSignIn(page: Page) {
  // Else a missing button is waited for until the end, and nobody learns which one.
  page.setDefaultTimeout(30_000);
  const keys = await Keys.on(page);
  await redeem(page, readFileSync("/exchange/bootstrap", "utf8"));
  await keys.use("laptop");
  await enroll(page, "Laptop");
  await expect(page.getByRole("heading", { name: "Your passkey works" })).toBeVisible();
  await keys.use("spare");
  await enroll(page, "Spare");
  await finish(page);

  const signIn = async () => {
    await page.goto(ADMIN);
    // The issuer makes its signing keys at the first sign-in, which takes seconds.
    await expect(page.getByText("To continue to Administration")).toBeVisible({ timeout: 20_000 });
    await page.getByRole("button", { name: "Continue" }).click();
  };
  const people = page.getByRole("navigation", { name: "Administration" });
  await signIn();
  await expect(people).toBeVisible({ timeout: 20_000 });
  return { signIn, people };
}
