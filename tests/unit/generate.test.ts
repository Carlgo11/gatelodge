import { expect, test } from "bun:test";
import { chmod, mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const script = join(import.meta.dir, "../../deploy/dev/generate.sh");

async function generate(use: (out: string) => Promise<void>, ...args: string[]) {
  const out = await mkdtemp(join(tmpdir(), "sso-generate-"));
  try {
    await chmod(out, 0o755);
    expect(Bun.spawnSync([script, out, ...args]).exitCode).toBe(0);
    await use(out);
  } finally {
    await rm(out, { recursive: true, force: true });
  }
}

test("generated secrets are private even in an existing directory", () =>
  generate(async (out) => {
    expect((await stat(out)).mode & 0o777).toBe(0o700);
  }));

test("a site can have names of its own, and its CA is valid for no others", () =>
  generate(
    async (out) => {
      for (const file of ["iam.json", "demo.json", "other.json", "hydra.yml"])
        expect(await Bun.file(join(out, file)).text(), file).not.toContain("example.test");
      const iam = await Bun.file(join(out, "iam.json")).json();
      expect(iam).toMatchObject({
        issuer: "https://issuer.gatelodge.local",
        loginOrigin: "https://sso.gatelodge.local",
        adminOrigin: "https://admin.gatelodge.local",
        rpId: "sso.gatelodge.local",
      });
      const show = (name: string, extension: string) =>
        Bun.spawnSync([
          "openssl",
          ...["x509", "-noout", "-ext", extension, "-in", join(out, "public", name)],
        ]).stdout.toString();
      const names = show("edge.pem", "subjectAltName").match(/DNS:[^\s,]+/g) ?? [];
      expect([...names].sort()).toEqual(
        ["admin", "demo", "issuer", "other", "sso"].map((name) => `DNS:${name}.gatelodge.local`),
      );
      expect([...(show("ca.pem", "nameConstraints").match(/DNS:\S+/g) ?? [])]).toEqual([
        "DNS:gatelodge.local",
      ]);
    },
    "",
    "gatelodge.local",
    "sso",
  ));
