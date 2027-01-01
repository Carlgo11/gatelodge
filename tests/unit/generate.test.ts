import { expect, test } from "bun:test";
import { chmod, mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("generated secrets are private even in an existing directory", async () => {
  const out = await mkdtemp(join(tmpdir(), "sso-generate-"));
  try {
    await chmod(out, 0o755);
    const script = join(import.meta.dir, "../../deploy/dev/generate.sh");
    expect(Bun.spawnSync([script, out]).exitCode).toBe(0);
    expect((await stat(out)).mode & 0o777).toBe(0o700);
  } finally {
    await rm(out, { recursive: true, force: true });
  }
});
