import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { expect, type Page } from "@playwright/test";
import { Keys } from "../keys.ts";

export const ID = "https://id.example.test";
export const ADMIN = "https://admin.example.test";
export const DEMO = "https://demo.example.test";
export const OTHER = "https://other.example.test";

/** Asks the test owner to do something. */
export async function steward(action: string, input: Record<string, string>) {
  const path = `/exchange/${crypto.randomUUID()}`;
  writeFileSync(`${path}.tmp`, JSON.stringify({ action, ...input }));
  renameSync(`${path}.tmp`, `${path}.request`);
  await expect.poll(() => existsSync(`${path}.answer`), { timeout: 10_000 }).toBe(true);
  const answer = JSON.parse(readFileSync(`${path}.answer`, "utf8")) as Record<string, string>;
  if (answer.failed) throw new Error(`steward: ${answer.failed}`);
  return answer;
}
/** Uses an invitation code with a passkey in this browser. */
export async function enroll(page: Page, code: string) {
  await page.goto(`${ID}/enroll`);
  await page.getByLabel("Invitation code").fill(code);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByLabel("Name this passkey").fill("Laptop");
  await page.getByRole("button", { name: "Create passkey" }).click();
  await page.getByRole("button", { name: "Finish" }).click();
  await expect(page).toHaveURL(`${ID}/login`);
}
/** Someone new, enrolled with their own passkey in this browser, but signed in nowhere. */
export async function newcomer(page: Page, keys?: Keys) {
  const username = `robin-${crypto.randomUUID().slice(0, 8)}`;
  const person = await steward("newcomer", { username });
  const mine = keys ?? (await Keys.on(page));
  await mine.use(username);
  await enroll(page, person.secret ?? "");
  return { ...person, username, keys: mine } as typeof person & { username: string; keys: Keys };
}
export const passkey = (page: Page) => page.getByRole("button", { name: "Continue" });

/** Someone who became an owner, signed in to the portal with a passkey. */
export async function ownerIn(page: Page) {
  const me = await newcomer(page);
  await steward("promote", { principalId: me.principalId ?? "" });
  await page.goto(ADMIN);
  await expect(page.getByText("To continue to Administration")).toBeVisible();
  await passkey(page).click();
  await expect(page.getByRole("navigation", { name: "Administration" })).toBeVisible();
  return me;
}
/** The page has to fit a phone, too. Pictures are only kept on request. */
export const shoot = async (page: Page, name: string) => {
  const wide = page.viewportSize() ?? { width: 1280, height: 720 };
  const keep = async (kind: string) => {
    if (!process.env.SHOTS) return;
    // In a window as high as the page, or what stays in view would cover something.
    const { width, height } = page.viewportSize() ?? wide;
    const whole = await page.evaluate(() => document.documentElement.scrollHeight);
    await page.setViewportSize({ width, height: whole });
    await page.screenshot({ path: `/exchange/${name}${kind}.png` });
    await page.setViewportSize({ width, height });
  };
  await keep("");
  await page.emulateMedia({ colorScheme: "dark" });
  await keep("-dark");
  await page.setViewportSize({ width: 390, height: 844 });
  await keep("-phone");
  const over = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(over, `${name} scrolls sideways on a phone`).toBe(0);
  await page.emulateMedia({ colorScheme: "light" });
  await page.setViewportSize(wide);
};
