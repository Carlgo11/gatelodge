// The folder of one installation. Helm merges the files. This only finds what Helm cannot see: two
// files that say the same thing, a key given twice, and which file a value came from.
import { readdir, stat } from "node:fs/promises";
import { join } from "node:path";
import { isMap, LineCounter, parseAllDocuments, visit } from "yaml";
import { type Finding, wrong } from "./findings.ts";
import { EXIT, Stop } from "./terminal.ts";

export const MAIN = "installation.yaml";
export const GENERATED = {
  policies: "generated/policies.yaml",
  branding: "generated/branding.yaml",
} as const;

type Path = string[];
interface ValuesFile {
  /** Relative to the folder. */
  name: string;
  values: Record<string, unknown>;
}
export interface Installation {
  folder: string;
  /** In the order Helm gets them. The later one wins. */
  files: ValuesFile[];
  findings: Finding[];
}
const CHECK = "Files";
const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** Client IDs may hold dots, so those parts are quoted. */
export const dotted = (path: Path) =>
  path.map((part) => (/^[\w-]+$/.test(part) ? part : JSON.stringify(part))).join(".");

/** Every value that Helm replaces as a whole. Lists are such values, and so is an empty map. */
export function* leaves(value: unknown, path: Path = []): Generator<[Path, unknown]> {
  if (!isObject(value) || Object.keys(value).length === 0) {
    if (path.length > 0) yield [path, value];
  } else for (const [key, inner] of Object.entries(value)) yield* leaves(inner, [...path, key]);
}

const NEW_FORM = `write "applications: { wiki: { name: Wiki, ... } }" and not "- clientId: wiki"`;
async function readValues(folder: string, name: string, findings: Finding[]): Promise<ValuesFile> {
  const file: ValuesFile = { name, values: {} };
  const problem = (message: string) => {
    findings.push(wrong(CHECK, `${name}${message}`));
    return file;
  };
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(
      await Bun.file(join(folder, name)).bytes(),
    );
  } catch {
    return problem(" cannot be read as text");
  }
  const lines = new LineCounter();
  const documents = parseAllDocuments(text, { lineCounter: lines, merge: true });
  const [document, ...more] = Array.isArray(documents) ? documents : [];
  if (!document) return file;
  if (more.length > 0) return problem(" holds more than one document. Helm would read only one");
  // The messages of the parser quote the file, which could hold a secret by mistake.
  for (const { code, pos } of document.errors)
    problem(
      ` line ${lines.linePos(pos[0]).line}: ${code === "DUPLICATE_KEY" ? "this key is given twice" : "not valid YAML"}`,
    );
  if (document.errors.length > 0) return file;
  let odd = false;
  visit(document, {
    Pair(_, { key }) {
      if (isMap(key)) odd = true;
    },
  });
  let values: unknown;
  try {
    values = document.toJS();
  } catch {
    odd = true;
  }
  if (odd) return problem(" uses YAML that is not supported here");
  if (values === null || values === undefined) return file;
  if (!isObject(values)) return problem(" does not hold settings, such as hosts: { ... }");
  file.values = values;
  if (Array.isArray(values.applications)) problem(`: applications is a list. ${NEW_FORM}`);
  return file;
}

const isFile = async (path: string) =>
  stat(path).then(
    (found) => found.isFile(),
    () => false,
  );
async function listed(folder: string, name: string): Promise<string[]> {
  try {
    return (await readdir(join(folder, name))).filter((file) => !file.startsWith(".")).sort();
  } catch {
    return [];
  }
}

export async function readInstallation(folder: string, profile?: string): Promise<Installation> {
  if (!(await isFile(join(folder, MAIN))))
    throw new Stop(EXIT.wrong, [
      `${join(folder, MAIN)} is missing. "ssoctl init FOLDER" makes a folder to start from`,
    ]);
  const findings: Finding[] = [];
  const names = [MAIN];
  for (const file of await listed(folder, "applications")) {
    const name = `applications/${file}`;
    if (file === "README.md") continue;
    if (file.endsWith(".yaml") && (await isFile(join(folder, name)))) names.push(name);
    else findings.push(wrong(CHECK, `${name} is not read. Its name must end with .yaml`));
  }
  for (const file of await listed(folder, "generated")) {
    const name = `generated/${file}`;
    if (name === GENERATED.policies || name === GENERATED.branding) names.push(name);
    else findings.push(wrong(CHECK, `${name} is not made by ssoctl, and nothing reads it`));
  }
  if (profile !== undefined) {
    const name = `profiles/${profile}.yaml`;
    if (!/^[\w-]+$/.test(profile) || !(await isFile(join(folder, name))))
      throw new Stop(EXIT.wrong, [`There is no ${name}`]);
    names.push(name);
  }
  const files: ValuesFile[] = [];
  for (const name of names) files.push(await readValues(folder, name, findings));
  findings.push(...misplaced(files), ...repeated(files));
  return { folder, files, findings };
}

/** A file must not hold what nobody expects in it. */
function misplaced(files: ValuesFile[]): Finding[] {
  const found: Finding[] = [];
  const report = (name: string, message: string, blocks = true) =>
    found.push(wrong(CHECK, `${name}${message}`, { blocks }));
  for (const { name, values } of files) {
    const place = name.split("/")[0];
    for (const [path, value] of leaves(values)) {
      const [top = "", second = ""] = path;
      if (place === "applications" && top !== "applications")
        report(name, `: ${dotted(path)} belongs into ${MAIN}`);
      const own =
        name === GENERATED.policies ? top === "policies" : ["logo", "logoDark"].includes(second);
      if (place === "generated" && !own)
        report(name, `: ${dotted(path)} is not made by ssoctl. Make the file again`);
      if (top === "applications" && path.length === 2 && value === null)
        report(name, `: ${second} is left out, because it is null`, false);
    }
  }
  return found;
}
/** Helm lets the last one win without a word. Only a profile is meant to do that. */
function repeated(files: ValuesFile[]): Finding[] {
  const found: Finding[] = [];
  const seen = new Map<string, string>();
  for (const { name, values } of files.filter((file) => !file.name.startsWith("profiles/"))) {
    const applications = isObject(values.applications) ? Object.keys(values.applications) : [];
    const { applications: _, ...others } = values;
    const given = [
      ...applications.map((id) => ["applications", id]),
      ...[...leaves(others)].map(([path]) => path),
    ];
    for (const path of given) {
      const key = dotted(path);
      const earlier = seen.get(key);
      if (earlier)
        found.push(wrong(CHECK, `${key} is in ${earlier} and in ${name}. Only one would count`));
      seen.set(key, name);
    }
  }
  return found;
}

/** The last file that says something about it, or null for the chart itself. */
export function originOf(files: ValuesFile[], path: Path): string | null {
  const says = ({ values }: ValuesFile) => {
    let at: unknown = values;
    for (const part of path) {
      if (!isObject(at)) return at !== undefined;
      if (!Object.hasOwn(at, part)) return false;
      at = at[part];
    }
    return true;
  };
  return files.findLast(says)?.name ?? null;
}
