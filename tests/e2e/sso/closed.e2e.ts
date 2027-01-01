// Runs alone, because it turns off an application that the other tests use.
import { expect, test } from "@playwright/test";
import { ADMIN, DEMO, ID, newcomer, OTHER, ownerIn, passkey, shoot, steward } from "./helpers.ts";

test("U2-6 a code from before the application was closed opens nothing while it is closed", async ({
  page,
}) => {
  await newcomer(page);
  // The browser holds the way back to the application, so that the code exists but nobody used it.
  let meanwhile = async () => {};
  let held = 0;
  const cdp = await page.context().newCDPSession(page);
  cdp.on("Fetch.requestPaused", async ({ requestId, request }) => {
    if (request.url.includes("code=")) held++;
    await meanwhile();
    await cdp.send("Fetch.continueRequest", { requestId });
  });
  await cdp.send("Fetch.enable", { patterns: [{ urlPattern: `${DEMO}/auth/callback*` }] });
  const read = async () => (await page.request.get(`${DEMO}/api/projects/staging`)).status();
  const enter = async () => {
    await page.goto(`${DEMO}/auth/login?fresh=1`);
    await passkey(page).click();
    await expect(page).toHaveURL(new RegExp(`^${DEMO}/`));
    return page.locator("#error, #state").textContent();
  };
  expect(await enter()).toBe("Signed in");
  expect([held, await read()]).toEqual([1, 200]);
  await page.context().clearCookies({ domain: new URL(DEMO).host });
  expect(await read()).toBe(401);

  meanwhile = async () => {
    await steward("enabled", { clientId: "demo", enabled: "" });
  };
  // The issuer knows nothing of it and takes the code. Every question of the application is denied.
  await enter();
  expect(held).toBe(2);
  expect(await read()).toBe(403);
  await page.goto(`${OTHER}/auth/login`);
  await expect(page.locator("#state")).toHaveText("Signed in");

  meanwhile = async () => {};
  await steward("enabled", { clientId: "demo", enabled: "yes" });
  // It was only paused, so this session counts again, like every other one within its limits.
  expect(await read()).toBe(200);
});

test("U2-6 a closed application says so, and the portal shows who gets access back", async ({
  page,
}) => {
  const me = await ownerIn(page);
  await steward("enabled", { clientId: "demo", enabled: "" });
  await page.goto(`${ADMIN}/applications`);
  await expect(page.getByRole("main")).toContainText(
    /Nobody now, \d+ (person|people) once it is on/,
  );
  await shoot(page, "21-closed-applications");
  await page.getByRole("link", { name: "Demo", exact: true }).click();
  await page.getByRole("link", { name: "Access", exact: true }).click();
  await expect(page.getByRole("main")).toContainText("Who gets access back");
  await expect(page.getByRole("main")).toContainText(me.username);
  await shoot(page, "22-closed-application");

  const says = async () => {
    await expect(
      page.getByRole("heading", { name: "This application can't be opened" }),
    ).toBeVisible();
    return (await page.locator("main").innerText()).replace(/Reference: .*/, "");
  };
  await page.goto(`${DEMO}/auth/login?fresh=1`);
  await expect(page).toHaveURL(new RegExp(`^${ID}/login`));
  const closed = await says();
  await shoot(page, "23-closed");
  // The issuer finds this one itself.
  const stranger = new URL("https://issuer.example.test/oauth2/auth");
  stranger.search = String(new URLSearchParams({ client_id: "stranger", response_type: "code" }));
  await page.goto(stranger.href);
  expect(await says()).toBe(closed);
  await steward("enabled", { clientId: "demo", enabled: "yes" });
});
