import { open, readdir, rename, rm } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { defused, isPlain } from "./plain.ts";
import type { PolicyCatalog } from "./policy-catalog.ts";
import { requireKnownFacts } from "./policy-facts.ts";
import { policyFile, requireAllowOnly, requireOneMeaning } from "./policy-format.ts";

/** What is shown is what was hashed: both come from the same bytes. */
export interface PolicyFiles {
  /** Kinds in the catalog that no policy is about. Everything in them is denied. */
  uncovered: string[];
  /** A readable name and the digest. It is the version written in every policy. */
  revision: string;
  digest: string;
  files: { name: string; text: string }[];
}

/** Stands for the version while hashing. No policy file may hold it. */
const PLACE = "\0";
/** What this project released. Its names are for nothing else, so that nobody mistakes the files. */
const RELEASED: ReadonlySet<string> = new Set([
  "r1_d6a46ed1f0650094c47382578551c58d8c485767fd90c59cd05029f3203d19e7",
  "r2_d93a4548a41b6b22db3e787ad614ad14da039b5566dc1c43e90c2b3eb246b2ab",
  "recovery_1_7601dab5e82fb3fc6246517e9dc2ea2f0675b11401b7faf54e75c44131c6e0c0",
]);
const OURS = /^(r\d+|recovery)(_|$)/i;

/** Refuses whatever is not a policy file, so that none is left out without a word. */
export async function readTexts(directory: string): Promise<{ name: string; text: string }[]> {
  const entries = await readdir(directory, { withFileTypes: true });
  const texts: { name: string; text: string }[] = [];
  for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const { name } = entry;
    if (!entry.isFile()) throw new Error(`Unexpected policy file: ${defused(name)}`);
    const bytes = await Bun.file(join(directory, name)).bytes();
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    texts.push({ name, text });
  }
  requirePlain(texts);
  return texts;
}
function requirePlain(texts: readonly { name: string; text: string }[]): void {
  for (const { name, text } of texts) {
    if (!/^[a-z]+(_test)?\.yaml$/.test(name))
      throw new Error(`Unexpected policy file: ${defused(name)}`);
    // They could show a reviewer something else than what is decided.
    // The policy service leaves out a tab, or the space after a backslash, where this parser keeps it.
    // Spaces before a line break inside quotes can still differ. That changes only a text.
    if (/\t|\\\s/.test(text))
      throw new Error(`${name}: a tab, or a space after a backslash, is not allowed`);
    if (!isPlain(text.replace(/[\r\n]/g, "")))
      throw new Error(`${name}: hidden characters are not allowed`);
  }
}
const isTest = ({ name }: { name: string }) => name.endsWith("_test.yaml");

function parsePolicy(name: string, text: string) {
  let policy: unknown;
  try {
    policy = Bun.YAML.parse(text);
  } catch {
    throw new Error(`${name} is not valid YAML`);
  }
  requireAllowOnly(name, policy);
  try {
    return policyFile(policy);
  } catch (error) {
    if (!(error instanceof z.ZodError)) throw error;
    const reasons = error.issues.map(({ path, message }) => defused([...path, message].join(": ")));
    throw new Error(`${name} holds what is not supported:\n${reasons.join("\n")}`);
  }
}

/**
 * Checks files and works out their digest, whatever version they name. The digest covers everything
 * that can change a decision, shared definitions included. The version is left out, because it holds
 * the digest. The first line is part of the audit log: a change to the format needs another one.
 */
function inspect(texts: { name: string; text: string }[], catalog: PolicyCatalog) {
  const hash = new Bun.CryptoHasher("sha256").update("gatelodge policies 2\n");
  const conditions = new Map<string, { name: string; meaning: string }>();
  const versions = new Map<string, string>();
  const kinds = new Set<string>();
  const policies: Parameters<typeof requireKnownFacts>[0] = [];
  // The policy service reads YAML and JSON at any depth and follows links. It ignores tests.
  for (const { name, text } of texts) {
    const policy = parsePolicy(name, text);
    requireOneMeaning(name, policy, conditions);
    policies.push({ name, policy });
    let content = text;
    if ("resourcePolicy" in policy) {
      const { version, resource } = policy.resourcePolicy;
      // Once, so that the digest cannot leave out anything but the version.
      if (text.split(version).length !== 2)
        throw new Error(`${name}: the version ${version} must be written once, and nowhere else`);
      content = text.replace(version, PLACE);
      versions.set(name, version);
      kinds.add(resource);
    }
    hash.update(`${name} ${Buffer.byteLength(content)}\n`).update(content);
  }
  // After all are read, because one can use the variables of another.
  requireKnownFacts(policies, catalog);
  if (!kinds.has("application"))
    throw new Error("No policy for the kind application, so nobody could open anything");
  return { digest: hash.digest("hex"), versions, kinds };
}

/** Policy files that keep every promise and whose version is what their content says. */
export async function readPolicies(
  directory: string,
  catalog: PolicyCatalog = [],
): Promise<PolicyFiles> {
  const files = (await readTexts(directory)).filter((file) => !isTest(file));
  const { digest, versions, kinds } = inspect(files, catalog);
  const [revision = ""] = versions.values();
  for (const [name, version] of versions)
    if (
      version !== revision ||
      !/^[A-Za-z]\w{0,59}_[0-9a-f]{64}$/.test(version) ||
      !version.endsWith(digest)
    )
      throw new Error(
        `${name}: the version ${version} does not belong to these files. Their digest is ${digest}. Pack them again`,
      );
  requireOwnName(revision);
  const known = new Set(catalog.flatMap(({ actions }) => Object.keys(actions)));
  return { revision, digest, files, uncovered: [...known.difference(kinds)] };
}
function requireOwnName(revision: string): void {
  if (OURS.test(revision) && !RELEASED.has(revision))
    throw new Error(`${revision} is a name of the project, for other files`);
}

/** The policies of the revision a deployment names. Any other is an error. */
export async function expectedPolicies(
  directory: string,
  revision: string,
  catalog?: PolicyCatalog,
): Promise<PolicyFiles> {
  const policies = await readPolicies(directory, catalog);
  if (policies.revision !== revision)
    throw new Error(`The files are ${policies.revision}, not the expected ${revision}`);
  return policies;
}

/** Writes the version that belongs to the content into every file, tests included. */
export async function packPolicies(
  directory: string,
  name: string,
  catalog: PolicyCatalog = [],
): Promise<string> {
  const { revision, files } = packTexts(await readTexts(directory), name, catalog);
  for (const file of files) await Bun.write(join(directory, file.name), file.text);
  await expectedPolicies(directory, revision, catalog);
  return revision;
}
/** The same for files that are on no disk. */
export function packTexts(
  given: readonly { name: string; text: string }[],
  name: string,
  catalog: PolicyCatalog = [],
): { revision: string; files: { name: string; text: string }[] } {
  if (!/^[A-Za-z]\w{0,59}$/.test(name))
    throw new Error("Give the policies a name of letters, digits and _, such as office_1");
  const texts = given.toSorted((a, b) => (a.name < b.name ? -1 : 1));
  requirePlain(texts);
  const plain = texts.map((file) => ({ ...file, text: withVersion(file, UNPACKED) }));
  const { digest } = inspect(
    plain.filter((file) => !isTest(file)),
    catalog,
  );
  const revision = `${name}_${digest}`;
  requireOwnName(revision);
  return {
    revision,
    files: plain.map((file) => ({ ...file, text: withVersion(file, revision) })),
  };
}
const UNPACKED = "unpacked_version";
/** Changes the version of a policy, or those that a test asks for, and nothing that looks like one. */
function withVersion(file: { name: string; text: string }, version: string): string {
  const { name, text } = file;
  if (isTest(file))
    return text.replace(/((?<!\w)policyVersion["']?\s*:\s*["']?)[\w.-]+/g, `$1${version}`);
  const policy = parsePolicy(name, text);
  if (!("resourcePolicy" in policy)) return text;
  const old = RegExp.escape(policy.resourcePolicy.version);
  const place = new RegExp(`((?<!\\w)version["']?\\s*:\\s*["']?)${old}(?![\\w.:/-])`, "g");
  if (text.match(place)?.length !== 1)
    throw new Error(`${name}: write the version once, as version: and a name`);
  return text.replace(place, `$1${version}`);
}

/**
 * Copies what was checked, not what is on the disk a moment later. The policy service reads only the
 * copy, which nothing changes while it runs. A policy that is cut off can still be valid and allow
 * more, so nothing gets a name the policy service reads before all of it is on the disk.
 */
export async function copyPolicies(
  directory: string,
  target: string,
  revision: string,
  catalog?: PolicyCatalog,
): Promise<PolicyFiles> {
  const policies = await expectedPolicies(directory, revision, catalog);
  // Of its own, so that two at once never write into the same file. The later one then fails loudly.
  const mark = `.${crypto.randomUUID()}`;
  const waiting = (name: string) => join(target, name + mark);
  for (const name of await readdir(target))
    if (!name.endsWith(".yaml")) await rm(join(target, name), { recursive: true, force: true });
  for (const { name, text } of policies.files) {
    const file = await open(waiting(name), "wx", 0o444);
    try {
      await file.writeFile(text);
      await file.chmod(0o444);
      await file.sync();
    } finally {
      await file.close();
    }
  }
  for (const name of await readdir(target))
    if (!name.endsWith(mark)) await rm(join(target, name), { recursive: true });
  for (const { name } of policies.files) await rename(waiting(name), join(target, name));
  return policies;
}
