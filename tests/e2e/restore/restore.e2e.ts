import { expect, type Page, test } from "@playwright/test";
import { enroll as addPasskey, redeem } from "../enroll.ts";
import { operator } from "../operator.ts";
import { ADMIN, DEMO, enroll, ID, newcomer, passkey, steward } from "../sso/helpers.ts";

test("R01 after a restore old access stays dead, and people come back one by one", async ({
  page,
  browser,
}) => {
  test.setTimeout(180_000);
  const theirs = async () => {
    const tab = await (await browser.newContext()).newPage();
    tab.setDefaultTimeout(15_000);
    return tab;
  };
  const [robins, lees] = [await theirs(), await theirs()];
  page.setDefaultTimeout(15_000);
  const read = async (tab: Page) =>
    (await tab.request.get(`${DEMO}/api/projects/staging`)).status();
  const open = async (tab: Page) => {
    await tab.goto(`${DEMO}/auth/login`);
    await passkey(tab).click();
    await expect(tab).toHaveURL(`${DEMO}/`);
    await expect.poll(() => read(tab)).toBe(200);
  };
  const refused = async (tab: Page) => {
    await tab.goto(`${ID}/login`);
    await passkey(tab).click();
    await expect(tab.getByRole("status")).toContainText("couldn't be verified");
  };

  const boss = await newcomer(page);
  await steward("promote", { principalId: boss.principalId ?? "" });
  const robin = await newcomer(robins);
  const lee = await newcomer(lees);
  await open(robins);
  await open(lees);

  await operator("backup");
  // Robin lost the passkey, and Lee left.
  await steward("reset", { principalId: robin.principalId ?? "" });
  await steward("remove", { principalId: lee.principalId ?? "" });
  for (const tab of [robins, lees]) {
    expect(await read(tab)).toBe(401);
    await refused(tab);
  }

  // Why a restore alone is not enough: both are back in, without signing in.
  await operator("restore");
  for (const tab of [robins, lees]) expect(await read(tab)).toBe(200);

  await operator("secure");
  for (const tab of [robins, lees]) {
    expect(await read(tab)).toBe(401);
    await refused(tab);
    // The issuer remembers nobody either.
    await tab.goto(`${DEMO}/auth/login`);
    await expect(tab.getByText("To continue to Demo")).toBeVisible();
  }
  await refused(page);

  const code = await operator("recover", `${boss.username}@example.test`);
  await redeem(page, code);
  for (const [name, left] of [
    ["New laptop", "2 passkeys left to add."],
    ["New spare", "1 passkey left to add."],
  ] as const) {
    await expect(page.locator("#needed")).toHaveText(left);
    await boss.keys.use(name);
    await addPasskey(page, name);
  }
  await expect(page).toHaveURL(`${ID}/login`);
  await page.goto(ADMIN);
  await passkey(page).click();
  await expect(page.getByRole("heading", { name: "People" })).toBeVisible();

  await page.goto(`${ADMIN}/people/${robin.principalId}`);
  await page.getByRole("button", { name: "New invitation" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Review" }).click();
  await page.getByRole("button", { name: "Confirm with your passkey" }).click();
  const invitation = (await page.locator("#code").textContent()) ?? "";
  await robin.keys.use("replacement");
  await enroll(robins, invitation);
  // Applications hold the issuer's old keys for a while, so they are restarted.
  await operator("restart-applications");
  await robins.goto(`${DEMO}/auth/login`);
  await passkey(robins).click();
  // Known again, but with none of the access from before.
  await expect(robins).toHaveURL(new RegExp(`^${DEMO}`));
  expect(await read(robins)).toBe(401);
});
