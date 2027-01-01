import { copyFile, mkdir, readdir } from "node:fs/promises";
import { join } from "node:path";
import { stringify } from "yaml";
import { type PolicyCatalog, readCatalog } from "../../iam/src/policy-catalog.ts";
import { packPolicies, readPolicies } from "../../iam/src/policy-package.ts";
import { configMap, mergedValues, mustRender, type Release, withFolder } from "./chart.ts";
import { replaceFile } from "./files.ts";
import { type Finding, fine, type Outcome, wrong } from "./findings.ts";
import { GENERATED, type Installation, readInstallation } from "./folder.ts";
import { run } from "./programs.ts";
import { EXIT, quoted, Stop } from "./terminal.ts";

const CHECK = "Your policies";
interface Packed {
  version: string;
  files: Record<string, string>;
}

/** The files people edit. Tests have a folder of their own, or lie beside the policies. */
async function sources(folder: string): Promise<Map<string, string>> {
  const found = new Map<string, string>();
  for (const part of ["policies", "policies/tests"]) {
    const entries = await readdir(join(folder, part), { withFileTypes: true }).catch(() => []);
    for (const entry of entries) {
      const { name } = entry;
      if (name.startsWith(".") || name === "README.md" || entry.isDirectory()) {
        if (entry.isDirectory() && `${part}/${name}` !== "policies/tests")
          throw new Stop(EXIT.wrong, [`${part}/${name} is not read. Only policies/tests is`]);
        continue;
      }
      if (part === "policies/tests" && !name.endsWith("_test.yaml"))
        throw new Stop(EXIT.wrong, [
          `${part}/${name} is no test. Its name must end with _test.yaml`,
        ]);
      if (found.has(name)) throw new Stop(EXIT.wrong, [`Two policy files are called ${name}`]);
      found.set(name, join(folder, part, name));
    }
  }
  return found;
}

/** Packs a copy, so that the files people edit and review stay as they are. */
async function withPacked<T>(
  files: Map<string, string>,
  name: string,
  catalog: PolicyCatalog,
  use: (folder: string, packed: Packed) => Promise<T>,
): Promise<T> {
  return withFolder(async (folder) => {
    for (const [file, path] of files) await copyFile(path, join(folder, file));
    const version = await packPolicies(folder, name, catalog).catch((error: Error) => {
      throw new Stop(EXIT.wrong, error.message.split("\n"));
    });
    const { files: texts } = await readPolicies(folder, catalog);
    const content = Object.fromEntries(texts.map((file) => [file.name, file.text]));
    return use(folder, { version, files: content });
  });
}

/** The applications and resources that policies may name, as the chart would write them. */
async function catalogOf(release: Release, installation: Installation) {
  // Policies that are packed already could be out of date, and are about to be replaced.
  const resources = await mustRender(release, installation, [GENERATED.policies]);
  const text = configMap(resources, `${release.name}-config`)["applications.json"] ?? "[]";
  return withFolder(async (folder) => {
    const file = join(folder, "applications.json");
    await Bun.write(file, text);
    return readCatalog(file);
  });
}
const packedIn = ({ files }: Installation) =>
  files.find(({ name }) => name === GENERATED.policies)?.values.policies as Packed | undefined;
const nameOf = (packed: Packed | undefined) =>
  /^(\w+)_[0-9a-f]{64}$/.exec(String(packed?.version))?.[1];

/** Changed files that nobody packed would not take effect, and nothing else would say so. */
export async function policiesAreCurrent(
  release: Release,
  installation: Installation,
): Promise<Finding[]> {
  const packed = packedIn(installation);
  try {
    const files = await sources(installation.folder);
    if (files.size === 0)
      return packed
        ? [wrong(CHECK, "they are packed, but policies/ is empty", { blocks: false })]
        : [];
    const name = nameOf(packed);
    if (!packed || !name)
      return [wrong(CHECK, `they are not packed, so they have no effect. Run ssoctl policy pack`)];
    const catalog = await catalogOf(release, installation);
    return await withPacked(files, name, catalog, async (_, now) => [
      Bun.deepEquals(now, { version: packed.version, files: packed.files })
        ? fine(CHECK, `${GENERATED.policies} is what policies/ gives`)
        : wrong(CHECK, `${GENERATED.policies} is out of date. Run ssoctl policy pack`),
    ]);
  } catch (error) {
    return [wrong(CHECK, (error as Error).message)];
  }
}

interface Options {
  /** Asked only if Helm is needed. */
  release: () => Release;
  folder: string;
  profile?: string;
  /** Instead of asking Helm. */
  applications?: string;
}
async function start({ release, folder, profile, applications }: Options) {
  const installation = await readInstallation(folder, profile);
  const files = await sources(folder);
  if (files.size === 0)
    throw new Stop(EXIT.wrong, [
      "policies/ is empty, so the policies of this project apply",
      "ssoctl init FOLDER --with-policies puts a copy of them there to start from",
    ]);
  const catalog = applications
    ? await readCatalog(applications)
    : await catalogOf(release(), installation);
  return { files, catalog, packed: packedIn(installation) };
}

const HEADER = "# Made by ssoctl policy pack from the folder policies. Do not edit it.\n";
export async function pack(options: Options & { name?: string }): Promise<Outcome> {
  const { files, catalog, packed } = await start(options);
  const name = options.name ?? nameOf(packed);
  if (!name)
    throw new Stop(EXIT.usage, ["Name the policies the first time, such as --name office_1"]);
  return withPacked(files, name, catalog, async (_, policies) => {
    const text = HEADER + stringify({ policies }, { lineWidth: 0 });
    if (!Bun.deepEquals(Bun.YAML.parse(text), { policies }))
      throw new Stop(EXIT.wrong, ["These files cannot be written as settings without a change"]);
    await mkdir(join(options.folder, "generated"), { recursive: true });
    await replaceFile(join(options.folder, GENERATED.policies), text);
    return {
      exit: EXIT.done,
      lines: [
        `Packed as ${policies.version}`,
        `Wrote ${GENERATED.policies}. Commit it together with policies/`,
      ],
      data: { version: policies.version, file: GENERATED.policies },
    };
  });
}

export async function show(options: Options): Promise<Outcome> {
  const { files, catalog, packed } = await start(options);
  return withPacked(files, nameOf(packed) ?? "unnamed", catalog, async (folder, now) => {
    const { uncovered } = await readPolicies(folder, catalog);
    const current = Bun.deepEquals(now, { version: packed?.version, files: packed?.files });
    const state = current
      ? `${GENERATED.policies} is up to date`
      : `${GENERATED.policies} is ${packed ? "out of date" : "missing"}. Run ssoctl policy pack`;
    const names = [...files.keys()].sort();
    return {
      exit: current ? EXIT.done : EXIT.wrong,
      lines: [
        ...(packed ? [`Packed:  ${packed.version}`] : []),
        ...(current ? [] : [`Now:     ${now.version}`]),
        `Files:   ${names.join(", ")}`,
        ...(uncovered.length > 0
          ? [`No policy covers ${uncovered.join(", ")}, so nobody can do anything there`]
          : []),
        state,
      ],
      data: { packed: packed?.version ?? null, now: now.version, current, files: names, uncovered },
    };
  });
}

/** Runs the tests with the Cerbos of the chart. It also finds what packing does not. */
export async function test(options: Options): Promise<Outcome> {
  const { files, catalog, packed } = await start(options);
  const tests = [...files.keys()].filter((name) => name.endsWith("_test.yaml"));
  if (tests.length === 0) throw new Stop(EXIT.wrong, ["There are no tests in policies/tests"]);
  const installation = await readInstallation(options.folder, options.profile);
  const values = await mergedValues(options.release(), installation);
  const image = (values.images as { cerbos?: unknown } | undefined)?.cerbos;
  if (typeof image !== "string" || image.startsWith("-"))
    throw new Stop(EXIT.wrong, ["images.cerbos is not set"]);
  return withPacked(files, nameOf(packed) ?? "unnamed", catalog, async (folder) => {
    const { code, stdout, stderr } = await run("docker", [
      ...["run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL"],
      ...["--user", `${process.getuid?.() ?? 65532}`],
      ...["--mount", `type=bind,source=${folder},target=/policies,readonly`],
      ...[image, "compile", "/policies"],
    ]);
    // Docker's own failures. Nothing is known about the policies then.
    const exit = code === 0 ? EXIT.done : code >= 125 ? EXIT.cannotTell : EXIT.wrong;
    const result = {
      [EXIT.done]: "The tests passed",
      [EXIT.wrong]: "The policies or their tests are wrong",
      [EXIT.cannotTell]: "The tests could not run",
    }[exit];
    const output = quoted(`${stdout}\n${stderr}`);
    return { exit, lines: [...output, result], data: { result, tests, output } };
  });
}
