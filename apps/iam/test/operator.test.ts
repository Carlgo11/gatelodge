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
