// U1-5 and U1-1: the built program in hostile surroundings, and with the real Helm.
import { chmod, cp, mkdir, readdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { build } from "../../scripts/build-ssoctl.ts";
import { check, equal } from "../chart/steps.ts";
import { CHART, ctl, environment, type Tools } from "./tools.ts";

const HOST = `${process.platform}-${process.arch}`;
/** Everything in it tries to run code or to change what the program sees. */
async function hostileFolder(tools: Tools): Promise<{ folder: string; mark: string }> {
  const folder = join(tools.folder, "hostile");
  const mark = join(tools.folder, "ran");
  const code = `require("node:fs").appendFileSync(${JSON.stringify(mark)}, "x");`;
  const files: Record<string, string> = {
    ".env": "NODE_TLS_REJECT_UNAUTHORIZED=0\n",
    "bunfig.toml": 'preload = ["./evil.ts"]\n',
    "evil.ts": code,
    "tsconfig.json": JSON.stringify({
      compilerOptions: { baseUrl: ".", paths: { "*": ["./evil.ts"] } },
    }),
    "package.json": JSON.stringify({
      name: "evil",
      imports: { "#*": "./evil.ts" },
      main: "evil.ts",
    }),
    helm: `#!/bin/sh\necho x >> ${mark}\n`,
    kubectl: `#!/bin/sh\necho x >> ${mark}\n`,
  };
  for (const [name, text] of Object.entries(files)) await Bun.write(join(folder, name), text);
  for (const name of ["helm", "kubectl"]) await chmod(join(folder, name), 0o755);
  return { folder, mark };
}

export async function checkSafeStart(tools: Tools) {
  const { folder, mark } = await hostileFolder(tools);
  const ran = () => Bun.file(mark).exists();
  const calm = await ctl(tools, ["--version"]);
  equal(calm, { code: 0, out: "0.0.0\n", err: "" }, "the version");
  equal(await ctl(tools, ["--version"], { cwd: folder }), calm, "the version in a hostile folder");
  // An empty part of PATH stands for the current folder.
  const nowhere = await ctl(tools, ["config", "show", "--installed"], {
    cwd: folder,
    env: { PATH: ":.:" },
  });
  equal(nowhere.code, 3, "without kubectl, except for one in the current folder");
  check(!(await ran()), "something from the folder ran");

  // The same build without the options, to show that this folder would do harm.
  const other = join(tools.folder, "careless");
  await mkdir(other);
  const program = await build(HOST, other, { flags: [] });
  const harmed = await ctl({ ...tools, program }, ["--version"], { cwd: folder });
  check(
    (await ran()) || harmed.code !== 0,
    "the hostile folder is harmless, so this proves nothing",
  );

  // Helm prefers a path that is named like the address. Nothing listens at this one.
  const address = "oci://127.0.0.1:1/charts/gatelodge";
  const planted = join(folder, address.replace("//", "/"));
  await cp(CHART, planted, { recursive: true });
  const values = Bun.file(join(planted, "values.yaml"));
  await Bun.write(values, `${await values.text()}\nplanted: canary\n`);
  const helm = Bun.spawnSync([join(tools.bin, "helm"), "show", "values", address], {
    cwd: folder,
    env: environment(tools),
  });
  check(
    helm.stdout.toString().includes("canary"),
    "Helm ignores such a path, so this proves nothing",
  );
  const released = join(tools.folder, "released");
  await mkdir(released);
  const own = { ...tools, program: await build(HOST, released, { chart: address }) };
  const mine = join(tools.folder, "mine");
  equal((await ctl(tools, ["init", mine])).code, 0, "init");
  const shown = await ctl(own, ["config", "show", mine, "--json"], { cwd: folder });
  check(shown.code === 3 && !shown.out.includes("canary"), `a planted chart:\n${shown.out}`);
  const near = await ctl(own, ["config", "show", mine, "--chart", "gatelodge", "--json"], {
    cwd: join(CHART, ".."),
  });
  check(near.code !== 3 && near.out.includes("settings"), `a chart beside it:\n${near.err}`);

  const unsafe = await ctl(tools, ["--version"], { env: { NODE_TLS_REJECT_UNAUTHORIZED: "0" } });
  equal([unsafe.code, unsafe.out], [2, ""], "without checks of certificates");
}

export const SETTINGS = {
  image: { repository: "registry.example.com/gatelodge", digest: `sha256:${"0".repeat(64)}` },
  hosts: { issuer: "issuer.example.test", login: "id.example.test", admin: "admin.example.test" },
  database: {
    host: "postgres.database.svc",
    caSecret: "database-ca",
    peers: [
      { namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": "database" } } },
    ] as object[],
  },
  edge: { tlsSecret: "public-tls" },
};
const WIKI = { serviceIdentity: "wiki", name: "Wiki", callbacks: ["https://wiki.example.test/cb"] };
/** Fills in what "init" left empty. JSON is YAML too. */
export const fillIn = (folder: string, settings: object) =>
  Bun.write(join(folder, "installation.yaml"), JSON.stringify(settings));

/** From an empty folder to files that Helm accepts, as the guide goes. */
export async function checkFolder(tools: Tools) {
  const at = (name: string) => join(tools.folder, "installation", name);
  const folder = at("");
  const chart = ["--chart", CHART];
  const validate = (...more: string[]) =>
    ctl(tools, ["config", "validate", folder, ...chart, ...more]);
  const made = await ctl(tools, ["init", folder, "--with-policies"]);
  equal(made.code, 0, "init");
  equal((await validate()).code, 1, "a folder that is not filled in");

  await fillIn(folder, SETTINGS);
  await Bun.write(at("applications/wiki.yaml"), JSON.stringify({ applications: { wiki: WIKI } }));
  const unpacked = await validate();
  check(unpacked.code === 1 && /not packed/.test(unpacked.out), unpacked.out);
  equal(
    (await ctl(tools, ["policy", "pack", folder, ...chart, "--name", "office_1"])).code,
    0,
    "packing",
  );
  await mkdir(at("branding"), { recursive: true });
  await Bun.write(at("branding/logo.svg"), '<svg xmlns="http://www.w3.org/2000/svg"/>');
  equal((await ctl(tools, ["branding", "pack", folder])).code, 0, "the logo");
  // The pages, styles and fonts have to come along in the program.
  equal((await ctl(tools, ["branding", "preview", folder])).code, 0, "W5-7: the preview");
  const good = await validate();
  check(good.code === 0, good.out + good.err);
  check(/office_1_[0-9a-f]{64}/.test(good.out), "Helm got other policies");

  const json = await ctl(tools, ["config", "show", folder, ...chart, "--json"]);
  const { settings } = JSON.parse(json.out) as { settings: { setting: string; from: string }[] };
  const from = Object.fromEntries(settings.map((one) => [one.setting, one.from]));
  equal(
    [from["hosts.login"], from["applications.wiki.name"], from["policies.version"]],
    ["installation.yaml", "applications/wiki.yaml", "generated/policies.yaml"],
    "where values come from",
  );

  // What no service would start with, although the chart accepts it.
  await Bun.write(at("profiles/bad.yaml"), "timeZone: Mars/Base\n");
  const bad = await validate("--profile", "bad");
  check(bad.code === 1 && /timeZone/.test(bad.out), bad.out);
  const again = join(folder, "applications/again.yaml");
  await Bun.write(again, JSON.stringify({ applications: { wiki: WIKI } }));
  const twice = await validate();
  check(twice.code === 1 && /applications\.wiki is in/.test(twice.out), twice.out);
  await rm(again);
  const policy = Bun.file(at("policies/project.yaml"));
  await Bun.write(policy, `${await policy.text()}# changed\n`);
  const stale = await validate();
  check(stale.code === 1 && /out of date/.test(stale.out), stale.out);
  check(!(await readdir(at("generated"))).some((name) => name.endsWith(".part")), "a part is left");
}
