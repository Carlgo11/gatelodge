// Runs alone, because the login service restarts twice while it does. See wrong.ts.
import { existsSync, writeFileSync } from "node:fs";
import { expect, type Page, test } from "@playwright/test";
import { ADMIN, DEMO, ID, newcomer, OTHER, passkey, steward } from "./helpers.ts";

const restarted = async (policies: "wrong" | "right") => {
  writeFileSync(`/exchange/${policies}`, "");
  await expect.poll(() => existsSync(`/exchange/${policies}.done`), { timeout: 60_000 }).toBe(true);
};
const APPS = [
  { site: DEMO, project: "staging" },
  { site: OTHER, project: "elsewhere" },
];
const read = async (page: Page, { site, project }: (typeof APPS)[number]) =>
  (await page.request.get(`${site}/api/projects/${project}`)).status();
/** How a way into an application ends. */
const enter = async (page: Page, site: string, query = "") => {
  await page.goto(`${site}/auth/login${query}`);
  if (page.url().startsWith(ID)) await passkey(page).click();
  await expect(page).toHaveURL(new RegExp(`^${site}/`));
  return page.locator("#error, #state").textContent();
};
const NOTHING = "temporarily_unavailable";

test("PV7 with wrong policies people sign in, and no application opens in any way", async ({
  page,
  browser,
}) => {
  test.setTimeout(180_000);
  page.setDefaultTimeout(15_000);
  const me = await newcomer(page);
  await steward("promote", { principalId: me.principalId ?? "" });
  await steward("deployer", { groupId: me.demoGroup ?? "", version: me.demoVersion ?? "" });
  for (const app of APPS) {
    expect(await enter(page, app.site)).toBe("Signed in");
    expect(await read(page, app)).toBe(200);
  }
  await page.goto(ADMIN);
  await expect(page.getByRole("navigation", { name: "Administration" })).toBeVisible();
  // Confirmed with a passkey, and not carried out yet.
  const askToDeploy = async (version: string) => {
    await page.goto(DEMO);
    await page.getByLabel("Version").first().fill(version, { timeout: 2000 });
    await page.getByRole("button", { name: "Deploy to staging" }).click();
  };
  await askToDeploy("1.0");
  await page.getByRole("button", { name: "Confirm with your passkey" }).click();
  await expect(page.getByRole("button", { name: "Deploy now" })).toBeVisible();
  const confirmed = page.url();

  await restarted("wrong");
  // Demo says this only when the service has answered. Its old connections to it may fail first.
  await expect(async () => {
    await askToDeploy("2.0");
    await expect(page.locator("#error")).toHaveText("Try again later.", { timeout: 1000 });
  }).toPass({ timeout: 45_000 });
  const deployNow = async () => {
    await page.goto(confirmed);
    await page.getByRole("button", { name: "Deploy now" }).click();
  };
  await deployNow();
  await expect(page.locator("#error")).toContainText("Nothing was deployed");
  for (const app of APPS) {
    expect(await read(page, app)).toBe(503);
    // Remembered, silent, and with a new passkey check.
    for (const query of ["", "?silent=1", "?fresh=1"])
      expect(await enter(page, app.site, query), `${app.site}${query}`).toBe(NOTHING);
  }
  // The portal is an application too. Who has it open goes on, and is told what is wrong.
  await page.goto(`${ADMIN}/auth/login`);
  await expect(page.getByRole("heading")).toHaveText("This didn't work");
  await page.goto(`${ADMIN}/people`);
  await expect(page.locator(".warning")).toContainText("nobody can open an application");
  await page.getByRole("link", { name: "See why" }).click();
  await expect(page).toHaveURL(`${ADMIN}/policies`);
  await expect(page.getByRole("main")).toContainText("Nobody can open an application");
  await expect(page.getByRole("main")).toContainText("not the expected office_1");
  await page.getByText("Versions so far").click();
  await expect(page.locator(".versions li").first()).toContainText("not the expected office_1");
  await page.goto(`${ADMIN}/audit?view=decisions`);
  await page.locator("main details summary").first().click();
  await expect(page.getByRole("main")).toContainText("Expected policiesNone.");

  // Someone new enrolls, signs in and sees their own page, and nothing else.
  const theirs = await (await browser.newContext()).newPage();
  await newcomer(theirs);
  await theirs.goto(`${ID}/login`);
  await passkey(theirs).click();
  await expect(theirs).toHaveURL(`${ID}/`);
  await theirs.goto(`${ID}/profile`);
  await expect(theirs.locator("[data-session]")).toHaveCount(1);
  for (const { site } of APPS) expect(await enter(theirs, site)).toBe(NOTHING);

  await restarted("right");
  await expect.poll(() => read(page, { site: DEMO, project: "staging" })).toBe(200);
  // Nothing used up what was confirmed.
  await deployNow();
  await expect(page.getByText("Runs version 1.0")).toBeVisible();
  for (const app of APPS) {
    await expect.poll(() => read(page, app)).toBe(200);
    expect(await enter(page, app.site, "?silent=1")).toBe("Signed in");
    expect(await enter(theirs, app.site)).toBe("Signed in");
  }
});
