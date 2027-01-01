import { afterAll, expect, test } from "bun:test";
import { chmod, mkdtemp, readdir, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const script = join(import.meta.dir, "../../deploy/helm/create-secrets.sh");
const base = await mkdtemp(join(tmpdir(), "sso-secrets-"));
afterAll(() => rm(base, { recursive: true, force: true }));

function createWith(env: Record<string, string>, ...args: string[]) {
  const options = { cwd: base, env: { ...process.env, ...env } };
  const { exitCode, stdout, stderr } = Bun.spawnSync([script, ...args], options);
  return { exitCode, output: `${stdout}${stderr}` };
}
const create = (...args: string[]) => createWith({}, ...args);
interface Secret {
  metadata: { name: string };
  stringData: Record<string, string>;
}
async function secretsIn(directory: string) {
  const text = await Bun.file(join(base, directory, "secrets.yaml")).text();
  const secrets = Bun.YAML.parse(text) as Secret[];
  return Object.fromEntries(secrets.map((s) => [s.metadata.name, s.stringData]));
}

test("D01 makes every secret once, privately and at random", async () => {
  const made = create("first", "wiki", "git.example");
  expect(made).toMatchObject({ exitCode: 0 });
  expect((await stat(join(base, "first"))).mode & 0o777).toBe(0o700);
  for (const file of await readdir(join(base, "first")))
    expect((await stat(join(base, "first", file))).mode & 0o777, file).toBe(0o600);

  const first = await secretsIn("first");
  const database = ["hydra", "iam-migrate", "iam-operator", "iam-runtime", "iam-worker"];
  expect(Object.keys(first["gatelodge-database"] ?? {}).sort()).toEqual(database);
  expect(Object.keys(first["gatelodge-keys"] ?? {}).sort()).toEqual([
    "hydra-cookie",
    "hydra-system",
    "password-key",
  ]);
  expect(Object.keys(first["gatelodge-clients"] ?? {}).sort()).toEqual([
    "admin",
    "git.example",
    "wiki",
  ]);
  expect(Buffer.from(first["gatelodge-keys"]?.["password-key"] ?? "", "base64")).toHaveLength(32);

  expect(create("second", "wiki").exitCode).toBe(0);
  const values = [first, await secretsIn("second")]
    .flatMap((secrets) => Object.values(secrets))
    .flatMap((secret) => Object.values(secret));
  expect(new Set(values).size).toBe(values.length);
  for (const value of values) {
    expect(value.length).toBeGreaterThanOrEqual(44);
    expect(made.output).not.toContain(value);
  }
  // The database gets the same passwords as the cluster.
  const roles = await Bun.file(join(base, "first/roles.sql")).text();
  for (const password of Object.values(first["gatelodge-database"] ?? {}))
    expect(roles).toContain(`'${password}'`);
  expect(roles).toContain("CREATE ROLE iam_worker LOGIN PASSWORD :'worker'");
  expect(roles.trim()).toEndWith("TO iam_runtime, iam_operator, iam_worker;");
});

test("D01 never overwrites and refuses names the service would refuse", async () => {
  expect(create("kept").exitCode).toBe(0);
  const before = await secretsIn("kept");
  expect(create("kept")).toMatchObject({ exitCode: 1 });
  expect(await secretsIn("kept")).toEqual(before);
  for (const args of [[], ["bad", "admin"], ["bad", 'x"y'], ["bad", "-x"], ["bad", "a", "a"]])
    expect(create(...args).exitCode, args.join(" ")).toBe(1);
  expect(await readdir(base)).not.toContain("bad");
});

test("D01 writes only into the directory it made, wherever CDPATH leads", async () => {
  const elsewhere = join(base, "elsewhere");
  await Bun.write(join(elsewhere, "secrets/secrets.yaml"), "in use");
  expect(createWith({ CDPATH: elsewhere }, "secrets").exitCode).toBe(0);
  expect(await Bun.file(join(elsewhere, "secrets/secrets.yaml")).text()).toBe("in use");
  expect((await readdir(join(base, "secrets"))).sort()).toEqual(["roles.sql", "secrets.yaml"]);
});

test("D01 fails if any one of the values cannot be made", async () => {
  const real = Bun.which("openssl") ?? "";
  // Five passwords, three keys and the portal's secret.
  for (let broken = 1; broken <= 9; broken++) {
    const bin = join(base, `bin-${broken}`);
    await Bun.write(
      join(bin, "openssl"),
      `#!/bin/sh\necho x >> "${bin}/calls"\n[ "$(wc -l < "${bin}/calls")" -eq ${broken} ] && exit 1\nexec ${real} "$@"\n`,
    );
    await chmod(join(bin, "openssl"), 0o755);
    const { exitCode } = createWith({ PATH: `${bin}:${process.env.PATH}` }, `broken-${broken}`);
    expect(exitCode, `value ${broken}`).not.toBe(0);
  }
});
