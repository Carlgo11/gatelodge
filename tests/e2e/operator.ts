import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { expect } from "@playwright/test";

/** Has the runner outside do something to the installation, and waits until it is done. */
export async function operator(step: string, detail = "") {
  writeFileSync(`/exchange/ask-${step}`, detail);
  const done = `/exchange/done-${step}`;
  const failed = `/exchange/failed-${step}`;
  await expect.poll(() => existsSync(done) || existsSync(failed), { timeout: 60_000 }).toBe(true);
  expect(existsSync(failed), `the runner could not ${step}`).toBe(false);
  return readFileSync(done, "utf8");
}
