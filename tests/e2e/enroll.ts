import { expect, type Page } from "@playwright/test";

export const LOGIN = "https://id.example.test";

export async function redeem(page: Page, code: string) {
  await page.goto(`${LOGIN}/enroll`);
  await page.getByLabel("Invitation code").fill(code);
  await page.getByRole("button", { name: "Continue" }).click();
}
/** Only this activates the account. */
export async function finish(page: Page) {
  await page.getByRole("button", { name: "Finish" }).click();
  await page.waitForURL(`${LOGIN}/login`);
}
export async function enroll(page: Page, label: string) {
  await page.getByLabel("Name this passkey").fill(label);
  await page.getByRole("button", { name: /^Create (another )?passkey$/ }).click();
}
export const openMenu = (page: Page) => page.locator("summary[aria-label^=Account]").click();
/** Signs out on one of the person's own pages, and goes back to where they can sign in. */
export async function signOut(page: Page) {
  await openMenu(page);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(`${LOGIN}/signed-out`);
  await page.getByRole("link", { name: "Sign in again" }).click();
  await expect(page).toHaveURL(`${LOGIN}/login`);
}
