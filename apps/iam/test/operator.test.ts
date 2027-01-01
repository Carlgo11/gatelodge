import { expect, test } from "bun:test";
import { join } from "node:path";

test("an unknown operator command gets the usage text, even if every object has that name", () => {
  for (const name of ["constructor", "missing"]) {
    const { exitCode, stderr } = Bun.spawnSync(
      [process.execPath, join(import.meta.dir, "../src/operator.ts"), name],
      { env: { SSO_CONFIG: "/nowhere", SSO_OPERATOR_PASSWORD_FILE: "/nowhere" } },
    );
    expect(exitCode, name).toBe(2);
    expect(stderr.toString(), name).toStartWith("Usage: operator");
  }
});

test("W2-3 a number of passkeys outside 1 to 5 is wrong use, and a change needs a person or --expect", () => {
  const run = (...args: string[]) => {
    const { exitCode, stderr } = Bun.spawnSync(
      [process.execPath, join(import.meta.dir, "../src/operator.ts"), "owner-passkeys", ...args],
      {
        env: { SSO_CONFIG: "/nowhere", SSO_OPERATOR_PASSWORD_FILE: "/nowhere" },
        stdin: "ignore",
      },
    );
    return [exitCode, stderr.toString().split(":")[0]];
  };
  for (const wrong of [
    ["0"],
    ["6"],
    ["1.5"],
    ["two"],
    ["2", "3"],
    ["--expect=1,0"],
    ["2", "--expect=1"],
    ["2", "--json"],
    ["2", "--confirm=2"],
  ])
    expect(run(...wrong), wrong.join(" ")).toEqual([2, "Usage"]);
  expect(run("2")).toEqual([2, "Run this in an interactive terminal.\n"]);
});
