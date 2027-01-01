// Builds deploy/evaluate/compose.yml, the whole evaluation site in one file, from the development
// topology, its scripts, the proxies of the chart and the policies. Never edit the result.
//
//   bun scripts/build-evaluation.ts                                  the committed copy
//   bun scripts/build-evaluation.ts --iam IMAGE --demo IMAGE FILE    a release, by digest
//   bun scripts/build-evaluation.ts --check FILE                     is this released file genuine?
import { createHash } from "node:crypto";
import { join, normalize } from "node:path";

const ROOT = join(import.meta.dir, "..");
const DEV = "deploy/dev";
const OWN = "deploy/evaluate";
const DOMAIN = "sso.localhost";
const DAYS = "30";

export interface Images {
  iam: string;
  demo: string;
}
/** Built from a checkout. Nobody publishes these names. */
export const LOCAL_IMAGES: Images = { iam: "gatelodge:local", demo: "gatelodge-demo:local" };

type Json = string | number | boolean | null | Json[] | { [key: string]: Json };
interface Service {
  [key: string]: unknown;
  image?: string;
  entrypoint?: string[];
  command?: string[];
  user?: string;
  read_only?: boolean;
  profiles?: string[];
  attach?: boolean;
  volumes?: string[];
  configs?: { source: string; target: string; mode?: string }[];
  healthcheck?: { test: string[]; [key: string]: unknown };
  depends_on?: Record<string, { condition: string }>;
}
interface Topology {
  services: Record<string, Service>;
  networks: Record<string, unknown>;
  volumes: Record<string, unknown>;
}

/** Fails when a source no longer has what is replaced here, instead of leaving it as it was. */
function swap(text: string, from: string, to: string): string {
  if (!text.includes(from)) throw new Error(`"${from}" is gone from the sources`);
  return text.replaceAll(from, to);
}
/** A file of the repository, with the names of the evaluation site. */
async function source(path: string): Promise<string> {
  const text = await Bun.file(join(ROOT, path)).text();
  const local = text.replaceAll("example.test", DOMAIN);
  return path === `${DEV}/certificates.sh`
    ? swap(local, "Disposable public test CA", "Gatelodge evaluation CA")
    : local;
}
const topology = async (path: string) => {
  const {
    services = {},
    networks = {},
    volumes = {},
  } = Bun.YAML.parse(await source(path)) as Partial<Topology>;
  return { services, networks, volumes };
};
const isMap = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
/** Maps are merged, mounts are added, null removes, and everything else replaces. */
function merge(under: unknown, over: unknown): unknown {
  if (!isMap(under) || !isMap(over)) return over;
  const merged = { ...under };
  for (const [key, value] of Object.entries(over)) {
    const there = merged[key];
    if (value === null) delete merged[key];
    else if (key === "volumes" && Array.isArray(there) && Array.isArray(value))
      merged[key] = [...there, ...value];
    else merged[key] = merge(there, value);
  }
  return merged;
}

/** Turns the files a service mounts from the disk into volumes that the setup fills. */
class Files {
  readonly configs = new Map<string, string>();
  /** Lines of "volume, made file, name in the volume". */
  readonly plan: string[] = [];
  private readonly volumes = new Map<string, string>();
  readonly setup: string[] = [];

  get volumeNames() {
    return [...this.volumes.values()];
  }
  /** Puts a file of the repository into the result, and returns its name there. */
  async embed(
    path: string,
    name = path.replace(/^deploy\//, "").replace(/[^a-z0-9]+/gi, "-"),
  ): Promise<string> {
    this.configs.set(name, await source(path));
    return name;
  }
  async move(name: string, service: Service) {
    const kept: string[] = [];
    const wanted = new Map<string, [string, string][]>();
    for (const mount of service.volumes ?? []) {
      const generated = /^\$\{SSO_GENERATED:\?\}\/(.+?):(\/.+):ro$/.exec(mount);
      const policies = /^\$\{SSO_POLICIES:-.+?\}:(\/.+):ro$/.exec(mount);
      const file = /^(\.\.?\/.+?):(\/.+):ro$/.exec(mount);
      let from: string;
      let target: string;
      if (generated) [from, target] = [`/site/${generated[1]}`, generated[2] ?? ""];
      else if (policies) [from, target] = ["/repo/policies", policies[1] ?? ""];
      else if (file) {
        const path = normalize(join(DEV, file[1] ?? ""));
        target = file[2] ?? "";
        // Part of the published images.
        if (/^(apps|node_modules|migrations)(\/|$)/.test(path)) continue;
        if (!service.read_only) {
          const mode = path.endsWith(".sh") ? { mode: "0555" } : {};
          service.configs ??= [];
          service.configs.push({ source: await this.embed(path), target, ...mode });
          continue;
        }
        // Docker cannot put a config into a read-only container.
        from = `/repo/${path}`;
      } else {
        kept.push(mount);
        continue;
      }
      // A volume cannot cover all of /etc.
      const alone = /^\/etc\/([^/]+)\.ya?ml$/.exec(target);
      if (alone) {
        const moved = `/etc/${alone[1]}/${alone[0].slice(5)}`;
        service.command = service.command?.map((word) => word.replace(target, moved)) ?? [];
        target = moved;
      }
      const folder = generated?.[1] === "secrets" ? target : target.replace(/\/[^/]+$/, "");
      const files = wanted.get(folder) ?? [];
      wanted.set(folder, files);
      // The database needs the passwords of its roles, and none of the other secrets there.
      if (generated?.[1] === "secrets")
        for (const role of (await source(`${DEV}/postgres/init.sh`)).matchAll(/\$s\/([a-z-]+)/g))
          files.push([`${from}/${role[1]}`, role[1] ?? ""]);
      else files.push([from, target.slice(folder.length + 1)]);
      if (generated?.[1] === "secrets") files.push([`${from}/postgres`, "postgres"]);
    }
    for (const [target, files] of wanted) {
      const contents = JSON.stringify(files);
      const volume = this.volumes.get(contents) ?? `${name}-files`;
      if (!this.volumes.has(contents)) {
        if ([...this.volumes.values()].includes(volume)) throw new Error(`two folders in ${name}`);
        this.volumes.set(contents, volume);
        for (const [from, to] of files) this.plan.push(`${volume} ${from} ${to}`);
        this.setup.push(`${volume}:/volumes/${volume}:nocopy`);
      }
      // Nothing of the image may end up in it.
      kept.push(`${volume}:${target}:ro,nocopy`);
      if (!service.profiles)
        service.depends_on = {
          setup: { condition: "service_completed_successfully" },
          ...service.depends_on,
        };
    }
    if (kept.length > 0) service.volumes = kept;
    else delete service.volumes;
  }
}

/** The published images hold the same folders below /app, and start Bun themselves. */
function useImage(service: Service, images: Images) {
  if (!service.image?.startsWith("oven/bun:")) return;
  const all = JSON.stringify([service.entrypoint, service.command]);
  service.image = all.includes("apps/demo/") ? images.demo : images.iam;
  if (service.user === "bun") delete service.user;
  if (!service.entrypoint) {
    service.entrypoint = service.command ?? [];
    delete service.command;
  }
  service.entrypoint = service.entrypoint.map((word) => word.replace(/^\/repo\//, "/app/"));
}

const PLAIN = /^[A-Za-z/][A-Za-z0-9_./@:-]*$/;
const WORDS = /^(true|false|null|yes|no|on|off|y|n)$/i;
/** Compose reads this, and so do people. Files keep their lines. */
function yaml(value: Json, indent = "", key = ""): string {
  if (typeof value === "string") {
    // As a number with a leading zero, which every version of Compose takes.
    if (key === "mode") return ` ${value}`;
    if (value.includes("\n")) {
      if (/^\s/.test(value) || !/[^\n]\n$/.test(value))
        throw new Error(`${key} is not a text file`);
      return ` |\n${value.replace(/^(?=.)/gm, indent).trimEnd()}`;
    }
    const plain = PLAIN.test(value) && !WORDS.test(value) && !value.endsWith(":");
    return ` ${plain ? value : JSON.stringify(value)}`;
  }
  if (Array.isArray(value)) {
    // Inside brackets a comma would end the word.
    const words = value.map((item) => (isMap(item) ? "" : yaml(item).trim()));
    const line = ` [${words.join(", ")}]`;
    if (value.every((item) => !isMap(item)) && line.length < 100) return line;
    return `\n${value.map((item) => `${indent}- ${yaml(item, `${indent}  `).trimStart()}`).join("\n")}`;
  }
  if (isMap(value)) {
    const entries = Object.entries(value as Record<string, Json>);
    if (entries.length === 0) return " {}";
    const [[name, only] = ["", null]] = entries;
    const short = isMap(only) ? "\n" : yaml(only, indent, name);
    if (entries.length === 1 && !short.includes("\n")) return ` { ${name}:${short} }`;
    return `\n${entries.map(([k, v]) => `${indent}${k}:${yaml(v, `${indent}  `, k)}`).join("\n")}`;
  }
  return ` ${value}`;
}

const ISSUED = "ISSUED_WITH_THIS_FILE";
export async function buildEvaluation(images: Images): Promise<string> {
  const [dev, demo, local] = await Promise.all(
    ["compose.yml", "compose.demo.yml", "compose.local.yml"].map((f) => topology(`${DEV}/${f}`)),
  );
  if (!dev || !demo || !local) throw new Error("unreachable");
  const nginx = dev.services.edge?.image;
  let site = merge(merge(dev, demo), local) as Topology;
  // Only for a terminal in a checkout.
  delete site.services["local-access"];
  const { profiles: _offline, ...register } = structuredClone(site.services.operator as Service);
  site.services.register = register;

  const files = new Files();
  for (const [name, service] of Object.entries(site.services)) {
    await files.move(name, service);
    useImage(service, images);
    const { healthcheck } = service;
    // Often while it starts, and then seldom, because this may stay open for days.
    if (healthcheck)
      service.healthcheck = {
        test: healthcheck.test,
        interval: "30s",
        start_period: "120s",
        start_interval: "1s",
      };
  }
  const revision = /^ {2}version: (\S+)$/m.exec(await source("policies/application.yaml"))?.[1];
  if (!revision) throw new Error("the policies have no version");
  const own = swap(await source(`${OWN}/services.yml`), "POLICY_VERSION", revision);
  site = merge(site, Bun.YAML.parse(own)) as Topology;

  const setup = site.services.setup as Service;
  setup.configs = [];
  const policies = [...new Bun.Glob("*").scanSync(join(ROOT, "policies"))].sort();
  for (const path of [
    `${DEV}/generate.sh`,
    `${DEV}/certificates.sh`,
    `${OWN}/setup.sh`,
    ...new Set(files.plan.map((l) => /\/repo\/(deploy\S+)/.exec(l)?.[1] ?? "").filter(Boolean)),
    ...policies.map((name) => `policies/${name}`),
  ])
    setup.configs.push({
      source: await files.embed(path),
      target: `/repo/${path}`,
      ...(path.endsWith(".sh") ? { mode: "0555" } : {}),
    });
  await files.embed(`${OWN}/notice.txt`, "notice");
  files.configs.set("files", `${files.plan.join("\n")}\n`);
  for (const name of ["notice", "files"])
    setup.configs.push({ source: name, target: `/repo/${name}` });
  setup.environment = { ISSUED_WITH: ISSUED, DAYS };
  setup.volumes = files.setup;
  await files.embed(`${OWN}/relay.conf`, "relay");
  await files.embed(`${OWN}/welcome.txt`, "welcome");
  const text = (name: string) => files.configs.get(name) ?? "";
  files.configs.set("welcome", swap(text("welcome"), "NOTICE\n", text("notice")));

  const services: Record<string, Service> = {};
  for (const [name, service] of Object.entries({ setup, ...site.services })) {
    // Only the setup and the last step speak on the screen.
    const quiet = ["setup", "ready"].includes(name) ? {} : { attach: false };
    services[name] = { ...service, image: service.image ?? nginx ?? "", ...quiet };
  }
  const made = Object.fromEntries(files.volumeNames.map((name) => [name, {}]));
  const document = {
    name: "sso-evaluation",
    services,
    networks: site.networks,
    volumes: { ...site.volumes, ...made },
    configs: Object.fromEntries(
      // Compose would otherwise fill in variables.
      [...files.configs].map(([name, content]) => [
        name,
        { content: content.replaceAll("$", "$$$$") },
      ]),
    ),
  };
  const usable = images.iam.includes("@")
    ? "# Needs Docker and port 443 of this computer. How to use it: docs/getting-started/evaluate.md of the project."
    : "# This copy names images that are built from a checkout. To try the site, take the file of a release.";
  const result = [
    text("notice").trimEnd().replace(/^/gm, "# "),
    "#",
    usable,
    "# Made by scripts/build-evaluation.ts. Do not edit it.",
    yaml(document as unknown as Json).trimStart(),
    "",
  ].join("\n");
  if (result.includes("${SSO_")) throw new Error("a variable was left over");
  // Another file must not go on with what this one has made.
  const digest = createHash("sha256").update(result).digest("hex").slice(0, 16);
  return swap(result, ISSUED, digest);
}

/** The images that a built file names. */
export function imagesIn(text: string): Images {
  const { services } = Bun.YAML.parse(text) as Topology;
  return { iam: services.iam?.image ?? "", demo: services.demo?.image ?? "" };
}

if (import.meta.main) {
  const usage = () => {
    console.error(
      "Usage: build-evaluation.ts [--iam IMAGE@DIGEST --demo IMAGE@DIGEST FILE | --check FILE]",
    );
    process.exit(2);
  };
  const byDigest = (image: string) => /^[a-z0-9][a-z0-9./_-]*@sha256:[0-9a-f]{64}$/.test(image);
  const args = process.argv.slice(2);
  const [first, second = "", third, fourth = "", path = ""] = args;
  if (args.length === 0)
    await Bun.write(join(ROOT, OWN, "compose.yml"), await buildEvaluation(LOCAL_IMAGES));
  else if (first === "--check" && args.length === 2) {
    const text = await Bun.file(second).text();
    let images: Images | undefined;
    try {
      images = imagesIn(text);
    } catch {
      // Not even YAML.
    }
    if (!images || !byDigest(images.iam) || !byDigest(images.demo)) {
      console.error("This file does not name its images by digest, so it is no release.");
      process.exit(1);
    }
    if ((await buildEvaluation(images)) !== text) {
      console.error("This file differs from the sources of this checkout.");
      process.exit(1);
    }
    console.log(`Same as the sources, with the images\n${images.iam}\n${images.demo}`);
  } else if (first === "--iam" && third === "--demo" && args.length === 5) {
    if (!byDigest(second) || !byDigest(fourth)) usage();
    await Bun.write(path, await buildEvaluation({ iam: second, demo: fourth }));
  } else usage();
}
