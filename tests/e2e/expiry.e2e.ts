import { expect, type Page, test } from "@playwright/test";
import { DEMO, enroll, start } from "./probe.ts";

/** Signs in, but holds the browser back after the login was accepted. */
async function pauseAfterLogin(page: Page, meanwhile: (sid: string) => Promise<unknown>) {
  let state = "";
  page.on("request", (request) => {
    state ||= new URL(request.url()).searchParams.get("state") ?? "";
  });
  await enroll(page);
  let held = false;
  await page.route(/\/oauth2\/auth\?.*login_verifier=/, async (route) => {
    held = true;
    const sid = await (await page.request.get(`${DEMO}/sid?state=${state}`)).text();
    await meanwhile(sid);
    await route.continue();
  });
  await page.goto(`${DEMO}/start`);
  await page.click("#signin");
  await page.waitForURL(/\/(callback|error)/, { timeout: 20_000 });
  expect(held).toBe(true);
}
const remembered = async (page: Page) =>
  (await start(page, "?prompt=none")).error !== "login_required";

// The worker's second delivery depends on both of these.
test("O04 a login ended before the browser returns is stored all the same, until ended again", async ({
  page,
}) => {
  let sid = "";
  const end = async () => (await page.request.get(`${DEMO}/revoke?sid=${sid}`)).text();
  await pauseAfterLogin(page, async (name) => {
    sid = name;
    expect(await end()).toBe("204");
  });
  expect(await remembered(page)).toBe(true);
  expect(await end()).toBe("204");
  expect(await remembered(page)).toBe(false);
});

test("O04 a login is not stored once its request has expired", async ({ page }) => {
  await pauseAfterLogin(page, () => new Promise((resolve) => setTimeout(resolve, 9000)));
  expect(await remembered(page)).toBe(false);
});
