import type { Page } from "@playwright/test";

export const LOGIN = "https://id.example.test";

export async function redeem(page: Page, code: string) {
  await page.goto(`${LOGIN}/enroll`);
  await page.getByLabel("Invitation code").fill(code);
  await page.getByRole("button", { name: "Continue" }).click();
}
export async function enroll(page: Page, label: string) {
  await page.getByLabel("Name this passkey").fill(label);
  await page.getByRole("button", { name: "Create passkey" }).click();
}
