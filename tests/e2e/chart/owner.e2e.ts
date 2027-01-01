import { existsSync, writeFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { LOGIN } from "../enroll.ts";
import { ADMIN, firstSignIn } from "./first.ts";

test("D01 PV10 the first owner signs in to the portal, before and after an upgrade and a lockout", async ({
  page,
}) => {
  test.setTimeout(600_000);
  const { signIn, people } = await firstSignIn(page);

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
