import { explainPolicy, type PolicyView, type RuleView } from "../../iam/src/explain.ts";
import type { Catalog } from "../../iam/src/policy-catalog.ts";
import { type Match, requireOneMeaning } from "../../iam/src/policy-format.ts";
import { grantFor, meaningOf, type Node, partsOf, type Rule, rulesOf } from "./rules.ts";
import { addRule, newPolicy, removeRule, replaceMatch } from "./text.ts";

// A draft is nothing but files. Every change goes from files to files, and what the page shows is
// always read from them, so nothing can be there that an export would leave out.

export interface File {
  name: string;
  text: string;
}
export const isTest = ({ name }: { name: string }) => name.endsWith("_test.yaml");

/** One rule in a file. The page shows its rules, or its source and why. */
export type Block = { file: string; kind: string; index: number; actions: string[] } & (
  | { rules: Rule[] }
  | { locked: string }
);
export interface Page {
  blocks: Block[];
  /** Files that can only be shown as they are. */
  unread: string[];
}
type Resource = Extract<PolicyView, { type: "resource" }>;

const views = ({ selectors }: Catalog, files: readonly File[]) =>
  files
    .filter((file) => !isTest(file))
    .map(({ name, text }) => ({ name, view: explainPolicy(text, selectors) }));

function blockOf(
  { view, file, index }: { view: Resource; file: string; index: number },
  taken: ReadonlyMap<string, number>,
): Block {
  const { actions, condition } = view.rules[index] as RuleView;
  const at = { file, kind: view.kind, index, actions };
  const [action = ""] = actions;
  if (actions.length !== 1) return { ...at, locked: "It is about several actions at once" };
  if ((taken.get(action) ?? 0) > 1)
    return { ...at, locked: "Another rule is about the same action. Either is enough" };
  const rules = rulesOf(condition, action);
  return Array.isArray(rules) ? { ...at, rules } : { ...at, ...rules };
}
export function readPage(files: readonly File[], catalog: Catalog): Page {
  const read = views(catalog, files);
  const kinds = new Map<string, number>();
  for (const { view } of read)
    if (view?.type === "resource") kinds.set(view.kind, (kinds.get(view.kind) ?? 0) + 1);
  const blocks = read.flatMap(({ name, view }) => {
    if (view?.type !== "resource") return [];
    const taken = new Map<string, number>();
    for (const action of view.rules.flatMap(({ actions }) => [...new Set(actions)]))
      taken.set(action, (taken.get(action) ?? 0) + 1);
    return view.rules.map((_, index): Block => {
      const block = blockOf({ view, file: name, index }, taken);
      const { rules: _rules, ...at } = { rules: undefined, ...block };
      return (kinds.get(view.kind) ?? 0) > 1
        ? { ...at, locked: "Another file is about the same kind" }
        : block;
    });
  });
  const unread = read.filter(({ view }) => view?.type !== "resource").map(({ name }) => name);
  return { blocks, unread };
}

export type Change =
  /** All rules of the page for one action. None means that the grant is enough. */
  | { type: "rules"; kind: string; action: string; rules: Rule[] }
  /** Takes a rule out of its file, whatever is in it. Its action is then refused. */
  | { type: "remove"; file: string; index: number };
/** What a change would lead to cannot be written, or says something else. The draft stays. */
export class NotChanged extends Error {}
const BY_HAND = "can't be read here. Change it in a text editor";

const sorted = (rules: readonly Rule[]) => {
  // A digest at each level, because a text in a text in a text doubles in size each time.
  const plain = (value: unknown): string =>
    new Bun.CryptoHasher("sha256")
      .update(
        JSON.stringify(value, (key, inner) =>
          ["of", "when", "values", "keys"].includes(key) && Array.isArray(inner)
            ? inner.map(plain).sort()
            : inner,
        ),
      )
      .digest("hex");
  // Conditions for everyone are one rule, in however many they were given.
  const everywhere = rules.filter(({ place }) => !place.applications).flatMap(({ when }) => when);
  const places = rules.filter(({ place }) => place.applications);
  return [...(everywhere.length > 0 ? [{ place: {}, when: everywhere }] : []), ...places]
    .map(plain)
    .sort();
};
/** Expressions can be kept and dropped here. To write one, a person edits the file. */
function requireKept(rules: readonly Rule[], block: Block | undefined): void {
  const sources = (nodes: readonly Node[]): string[] =>
    nodes.flatMap((node) =>
      node.type === "source"
        ? [node.expression]
        : node.type === "condition"
          ? []
          : sources(node.of),
    );
  const all = (given: readonly Rule[]) => given.flatMap(({ when }) => sources(when));
  const kept = new Set(block && "rules" in block ? all(block.rules) : []);
  if (all(rules).some((expression) => !kept.has(expression)))
    throw new NotChanged("An expression can only be kept or removed here");
}
function requireNoMixUp(files: readonly File[]): void {
  const seen = new Map();
  for (const file of files)
    if (!isTest(file)) requireOneMeaning(file.name, Bun.YAML.parse(file.text), seen);
}
/** A file name as IAM takes it, which no other file has. */
function nameFor(kind: string, files: readonly File[]): string {
  const name = kind.toLowerCase().replace(/[^a-z]/g, "") || "policy";
  const taken = new Set(files.map((file) => file.name));
  for (let more = ""; ; more += "x")
    if (!taken.has(`${name}${more}.yaml`)) return `${name}${more}.yaml`;
}

export function changeDraft(files: readonly File[], change: Change, catalog: Catalog): File[] {
  const before = readPage(files, catalog);
  if (change.type === "remove") {
    const file = files.find(({ name }) => name === change.file);
    if (!file) throw new NotChanged("There is no such file");
    if (before.unread.includes(file.name)) throw new NotChanged(`${file.name} ${BY_HAND}`);
    const text = written(() => removeRule(file.text, change.index));
    const next = files.map((one) => (one === file ? { ...file, text } : one));
    const rest = before.blocks.filter(
      (block) => block.file === change.file && block.index !== change.index,
    );
    const after = readPage(next, catalog);
    const left = after.blocks.filter((block) => block.file === change.file);
    if (
      !Bun.deepEquals(after.unread, before.unread) ||
      left.length !== rest.length ||
      rest.some(({ actions }, i) => !Bun.deepEquals(actions, left[i]?.actions))
    )
      throw new NotChanged("The file can't be changed here. Remove the rule in a text editor");
    return next;
  }

  const { kind, action, rules } = change;
  const parts = written(() => partsOf(rules, catalog.selectors));
  const block = before.blocks.find((one) => one.kind === kind && one.actions.includes(action));
  if (block && "locked" in block) throw new NotChanged(block.locked);
  requireKept(rules, block);
  const known = files.find(({ name }) => name === block?.file) ?? fileOf(kind, files, catalog);
  // It may be about the same kind, and two files about one can't work.
  const odd = files.find((one) => !isTest(one) && !explainPolicy(one.text, catalog.selectors));
  if (!known && odd) throw new NotChanged(`${odd.name} ${BY_HAND}`);
  const file = known ?? {
    name: nameFor(kind, files),
    text: newPolicy(kind, versionOf(files, catalog)),
  };
  const view = explainPolicy(file.text, catalog.selectors);
  if (view?.type !== "resource") throw new NotChanged(`${file.name} can't be read`);
  const about = { local: localsOf(file.text), selectors: catalog.selectors };
  const meaning = (match: Match) => meaningOf(match, about);
  let problem: unknown;
  // Cerbos mixes up two conditions with the same expressions in the same order. The grant can stand
  // anywhere, and the page shows no difference.
  for (let at = 0; at <= parts.length; at++) {
    const wanted = [...parts.slice(0, at), grantFor(action), ...parts.slice(at)];
    const text = written(() =>
      block
        ? replaceMatch(file.text, block.index, wanted, meaning)
        : addRule(file.text, action, wanted),
    );
    const next = known
      ? files.map((one) => (one === known ? { ...file, text } : one))
      : [...files, { ...file, text }];
    try {
      requireNoMixUp(next);
    } catch (error) {
      problem = error;
      continue;
    }
    requireOnly(readPage(next, catalog), before, change);
    return next;
  }
  throw new NotChanged((problem as Error).message);
}
function written<T>(write: () => T): T {
  try {
    return write();
  } catch (error) {
    throw new NotChanged((error as Error).message);
  }
}
/** What was asked for is there, and nothing else is different. */
function requireOnly(after: Page, before: Page, change: Extract<Change, { type: "rules" }>): void {
  const isIt = ({ kind, actions }: Block) =>
    kind === change.kind && actions.includes(change.action);
  const now = after.blocks.filter(isIt);
  const [block] = now;
  const others = (page: Page) => page.blocks.filter((one) => !isIt(one));
  if (
    now.length !== 1 ||
    !block ||
    !("rules" in block) ||
    !Bun.deepEquals(sorted(block.rules), sorted(change.rules)) ||
    !Bun.deepEquals(others(after), others(before)) ||
    !Bun.deepEquals(after.unread, before.unread)
  )
    throw new NotChanged("This can't be written so that it is read back the same");
}
const fileOf = (kind: string, files: readonly File[], catalog: Catalog) => {
  const found = views(catalog, files).find(
    ({ view }) => view?.type === "resource" && view.kind === kind,
  );
  return files.find(({ name }) => name === found?.name);
};
/** Packing replaces it. Until then all files have to name the same. */
const versionOf = (files: readonly File[], catalog: Catalog): string => {
  const view = views(catalog, files).find((one) => one.view?.type === "resource")?.view;
  return view?.type === "resource" ? view.version : "draft_1";
};
const localsOf = (text: string): Record<string, string> => {
  const policy = Bun.YAML.parse(text) as {
    resourcePolicy?: { variables?: { local?: Record<string, string> } };
  };
  return policy.resourcePolicy?.variables?.local ?? {};
};
