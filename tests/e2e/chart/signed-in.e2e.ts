import { test } from "@playwright/test";
import { firstSignIn } from "./first.ts";

test("R01 an owner with passkeys and open sessions, for the backup to hold", async ({ page }) => {
  test.setTimeout(120_000);
  await firstSignIn(page);
});
