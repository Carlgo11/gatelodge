import { expect, test } from "bun:test";
import { join } from "node:path";
import { buildEvaluation, imagesIn, LOCAL_IMAGES } from "../../scripts/build-evaluation.ts";

const ROOT = join(import.meta.dir, "../..");
interface Service {
  image: string;
  networks?: string[] | Record<string, unknown>;
  network_mode?: string;
  volumes?: string[];
  ports?: string[];
  logging?: { driver: string };
  configs?: { source: string }[];
  [key: string]: unknown;
}
interface Topology {
  services: Record<string, Service>;
  networks: Record<string, { internal?: boolean }>;
  configs: Record<string, { content: string }>;
}
const read = (path: string) => Bun.file(join(ROOT, path)).text();
const parse = (text: string) => Bun.YAML.parse(text) as Topology;
const text = await buildEvaluation(LOCAL_IMAGES);
const site = parse(text);
const service = (name: string) => {
  const found = site.services[name];
  if (!found) throw new Error(`no service ${name}`);
  return found;
};
const mounts = (name: string) => service(name).volumes ?? [];

test("U1-9 the committed evaluation file is what its sources give", async () => {
  const same = (await read("deploy/evaluate/compose.yml")) === text;
  expect(same, "run: bun scripts/build-evaluation.ts").toBe(true);
});

test("U1-9 a released file can be compared with its sources, and any difference shows", async () => {
  const digest = `sha256:${"a".repeat(64)}`;
  const images = { iam: `registry.example/sso@${digest}`, demo: `registry.example/demo@${digest}` };
  const released = await buildEvaluation(images);
  expect(imagesIn(released)).toEqual(images);
  expect(await buildEvaluation(imagesIn(released))).toBe(released);
  expect(released).not.toContain(LOCAL_IMAGES.iam);
  // Only the release build knows a digest, and it must never publish a name that can move.
  const check = async (content: string) => {
    const path = join(ROOT, "node_modules/.evaluation-test.yml");
    await Bun.write(path, content);
    try {
      return Bun.spawnSync(["bun", "scripts/build-evaluation.ts", "--check", path], { cwd: ROOT })
        .exitCode;
    } finally {
      await Bun.file(path).delete();
    }
  };
  expect(await check(released)).toBe(0);
  expect(await check(released.replace("127.0.0.1:443:443", "443:443"))).toBe(1);
  expect(await check(text)).toBe(1);
});

test("U1-9 the containers stay as isolated as in development", async () => {
  const dev = parse(await read("deploy/dev/compose.yml"));
  const demo = parse(await read("deploy/dev/compose.demo.yml"));
  const networks = (of: Service) =>
    Array.isArray(of.networks) ? of.networks : Object.keys(of.networks ?? {});
  for (const [name, original] of Object.entries({ ...demo.services, ...dev.services })) {
    const now = service(name);
    for (const key of ["read_only", "cap_drop", "security_opt", "network_mode"])
      expect([name, key, now[key]]).toEqual([name, key, original[key]]);
    const extra = name === "edge" ? ["demo-front", "local-edge"] : [];
    expect(networks(now).sort()).toEqual([...networks(original), ...extra].sort());
  }
  // The edge has the one published port, for this machine only.
  const published = Object.entries(site.services).filter(([, { ports }]) => ports);
  expect(published.map(([name, { ports }]) => [name, ports])).toEqual([
    ["edge", ["127.0.0.1:443:443"]],
  ]);
  for (const [name, network] of Object.entries(site.networks))
    expect([name, network.internal === true]).toEqual([name, name !== "local-edge"]);
  for (const name of Object.keys(site.services)) {
    const { security_opt, privileged, cap_add } = service(name);
    expect([name, security_opt]).toEqual([name, ["no-new-privileges:true"]]);
    expect([name, privileged, cap_add]).toEqual([name, undefined, undefined]);
  }
});

test("U1-9 every service gets only its own secrets, and nothing from this machine", () => {
  for (const name of Object.keys(site.services)) {
    for (const mount of mounts(name)) {
      // A named volume, never a folder of this machine.
      expect(mount).toMatch(/^[a-z][a-z-]+:\//);
      if (name !== "setup" && /-files:/.test(mount)) expect(mount).toEndWith(":ro,nocopy");
    }
  }
  const plan = (site.configs.files?.content ?? "").trim().split("\n");
  const given = (volume: string) =>
    plan
      .map((line) => line.split(" "))
      .filter(([name]) => name === volume)
      .map(([, , target]) => target)
      .sort();
  expect(given("postgres-files")).toEqual(
    ["hydra", "iam-migrate", "iam-operator", "iam-runtime", "iam-worker", "postgres"].sort(),
  );
  // Who holds a private key or a secret, by the file it is made as.
  const holders = (source: string) => {
    const volumes = plan.map((l) => l.split(" ")).filter(([, from]) => from === `/site/${source}`);
    return Object.keys(site.services)
      .filter((name) => name !== "setup")
      .filter((name) => mounts(name).some((m) => volumes.some(([v]) => m.startsWith(`${v}:`))))
      .sort();
  };
  // Whatever the setup makes for a service is mounted there.
  for (const volume of new Set(plan.map((line) => line.split(" ")[0])))
    expect(
      Object.keys(site.services).filter((n) => mounts(n).some((m) => m.startsWith(`${volume}:`)))
        .length,
      volume,
    ).toBeGreaterThan(1);
  expect(holders("public/edge.key")).toEqual(["edge"]);
  expect(holders("service/hydra-provisioner.key")).toEqual(["provision"]);
  expect(holders("secrets/password-key")).toEqual(["iam"]);
  expect(holders("clients/demo")).toEqual(["demo"]);
  expect(holders("secrets/iam-operator")).toEqual(["operator", "postgres", "register"]);
  expect(holders("hydra.yml")).toEqual(["hydra", "hydra-migrate"]);
});

test("U1-9 the owner's code never reaches a log", () => {
  expect(service("operator").logging).toEqual({ driver: "none" });
});

test("U1-10 the file, the first screen and the guide say what this is not", async () => {
  const guide = await read("docs/getting-started/evaluate.md");
  const { notice, welcome } = site.configs;
  for (const said of [text.slice(0, 700), notice?.content, welcome?.content, guide.slice(0, 700)]) {
    const words = (said ?? "").replace(/[#*>\s]+/g, " ");
    expect(words).toMatch(/never use it for real accounts/i);
    expect(words).toMatch(/not independently audited/i);
    expect(words).toMatch(/not ready for production/i);
  }
});

test("U1-9 nothing of the development names or variables is left", () => {
  expect(text).not.toContain("example.test");
  expect(text).not.toContain("SSO_GENERATED");
  // Compose would fill these in from the environment of whoever starts it.
  expect(text.replaceAll("$$", "")).not.toContain("$");
});
