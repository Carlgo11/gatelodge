import {
  type Check,
  type Comparison,
  type ConditionView,
  explainPolicy,
  nameWords,
  type PolicyView,
  type RuleView,
} from "./explain.ts";
import type { PolicyReport } from "./policies.ts";
import type { Selector } from "./selectors.ts";

// What policies ask for besides a grant, in one place at a time. Nothing is decided here. Only names
// and the grant are filled in, because those are known before anyone asks. The rest is only shown.

export type PolicyFacts = Pick<PolicyReport, "revision" | "files" | "selectors">;
/** What is asked about. Whatever is left out is not known. */
export interface Target {
  kind?: string;
  application?: string;
  key?: string;
  action?: string;
}
/** A condition that is left, with the file it is from. */
export type Need =
  | { type: "all" | "any"; of: Need[] }
  /** Never: why it cannot be true here. It still stands, because this does not decide. */
  | (Check & { file: string; never?: string; notAtSignIn?: true });
export interface Needs {
  /** A group of "any" if there is more than one way. Refused if no rule can apply. */
  needs: Need | "nothing" | "refused";
  /** Files that nobody could put into words. Each may hold another way. */
  unread: string[];
}

const views = new WeakMap<PolicyFacts["files"], ExplainedFile[]>();
interface ExplainedFile {
  name: string;
  view: PolicyView | null;
}
/** The files stay the same while the service runs, so each is read once. */
export function explained({
  files,
  selectors,
}: Pick<PolicyFacts, "files" | "selectors">): ExplainedFile[] {
  const known = views.get(files);
  if (known) return known;
  const read = files.map(({ name, text }) => ({ name, view: explainPolicy(text, selectors) }));
  views.set(files, read);
  return read;
}

type Name = Comparison["name"];
/** What is known about names. Without an entry it can be any. */
type Known = Partial<Record<Name, Comparison>>;
const NAMES: Name[] = ["application", "key"];
const opposite = (one: Comparison): Comparison => ({ ...one, not: !one.not });
const isEmpty = ({ not, values }: Comparison) => !not && values.length === 0;
/** The names that fit both. */
function both(one: Comparison, other: Comparison): Comparison {
  if (one.not && other.not)
    return { ...one, values: [...new Set([...one.values, ...other.values])] };
  const [from, by] = one.not ? [other, one] : [one, other];
  const values = new Set(by.values);
  return { ...from, values: from.values.filter((value) => values.has(value) !== by.not) };
}
const either = (one: Comparison, other: Comparison) =>
  opposite(both(opposite(one), opposite(other)));

/** What a name still has to be, or true or false if what is known settles it. */
function settled(wanted: Comparison, known: Comparison | undefined): Comparison | boolean {
  if (isEmpty(known ? both(known, wanted) : wanted)) return false;
  const others = opposite(wanted);
  return isEmpty(known ? both(known, others) : others) ? true : wanted;
}
type Part = ConditionView | boolean;
const targetOf = (part: Part) =>
  typeof part === "object" && part.type === "check" ? part.target : undefined;
function joined(names: Known, more: Comparison[], join: typeof both): Known {
  const all = { ...names };
  for (const one of more) {
    const before = all[one.name];
    all[one.name] = before ? join(before, one) : one;
  }
  return all;
}
/** What is left of merged names, as checks. */
const settledNames = (names: Known, known: Known): Part[] =>
  NAMES.flatMap((name) => {
    const wanted = names[name];
    if (!wanted) return [];
    const left = settled(wanted, known[name]);
    if (typeof left === "boolean") return left;
    const words = nameWords(left);
    return { type: "check", expression: words, words, target: left };
  });
/** Equal groups inside each other are one. */
const flat = (type: "all" | "any", parts: ConditionView[]) =>
  parts.flatMap((part) => (part.type === type ? part.of : [part]));

/** What remains of a condition once names and the grant are filled in. */
export function remaining(view: ConditionView, known: Known, action?: string): Part {
  if (view.type === "check") {
    // IAM asks for the grant, or in the portal for an owner, before any policy. It sends no other.
    if (view.grant !== undefined && action !== undefined) return view.grant === action;
    const left = view.target && settled(view.target, known[view.target.name]);
    return typeof left === "boolean" ? left : view;
  }
  const decisive = view.type === "any";
  let parts = flat(view.type, view.of);
  let names: Known = {};
  // A group that shrinks to a name can settle others, so this goes on until none is new.
  do {
    const found = parts
      .flatMap((part) => targetOf(part) ?? [])
      .map((target) => settled(target, known[target.name]));
    if (found.includes(decisive)) return decisive;
    const open = found.filter((target) => typeof target !== "boolean");
    names = joined(names, open, decisive ? either : both);
    if (settledNames(names, known).includes(decisive)) return decisive;
    // Only what stands beside a name in "all" can rely on it.
    const inner = decisive ? known : joined(known, Object.values(names), both);
    const left = parts
      .filter((part) => !targetOf(part))
      .map((part) => remaining(part, inner, action));
    if (left.includes(decisive)) return decisive;
    parts = flat(
      view.type,
      left.filter((part) => typeof part !== "boolean"),
    );
  } while (parts.some(targetOf));
  const of = [...settledNames(names, known), ...parts].filter((part) => typeof part !== "boolean");
  const [first] = of;
  if (!first) return !decisive;
  return of.length === 1 ? first : { type: view.type, of };
}

/** Every application is a resource with the same key. */
function knownOf({ kind, application, key }: Target): Known {
  const known: Known = {};
  if (application !== undefined)
    known.application = { name: "application", not: false, values: [application] };
  const only = kind === "application" ? "self" : key;
  if (only !== undefined) known.key = { name: "key", not: false, values: [only] };
  return known;
}
/** What is left of a rule, or false if it cannot apply to this. */
export function ruleFor(kind: string, rule: RuleView, target: Target): Part {
  if (target.kind !== undefined && target.kind !== kind) return false;
  if (kind === "application" && target.key !== undefined && target.key !== "self") return false;
  if (target.action !== undefined && !rule.actions.includes(target.action)) return false;
  return rule.condition
    ? remaining(rule.condition, knownOf({ ...target, kind }), target.action)
    : true;
}

/** A rule as it is listed, for the actions that need the same. */
export interface Line {
  actions: string[];
  /** No name and no facts could make it apply. */
  never: boolean;
  /** Which applications and resources it is about. Any, if one is not in here. */
  names: Comparison[];
  needs: ConditionView[];
}
const grantsIn = (view: ConditionView): string[] =>
  view.type === "check"
    ? view.grant === undefined
      ? []
      : [view.grant]
    : view.of.flatMap(grantsIn);
export function linesOf(kind: string, rule: RuleView): Line[] {
  const named = new Set(rule.condition ? grantsIn(rule.condition) : []);
  const lines = new Map<string, { actions: string[]; left: Part }>();
  let others: Part | undefined;
  for (const action of new Set(rule.actions)) {
    let left = named.has(action) ? undefined : others;
    left ??= ruleFor(kind, rule, { action });
    // Those that no grant in it is about all need the same.
    if (!named.has(action)) others = left;
    const same = JSON.stringify(left);
    const line = lines.get(same) ?? { actions: [], left };
    line.actions.push(action);
    lines.set(same, line);
  }
  return [...lines.values()].map(({ actions, left }) => {
    const parts = typeof left === "boolean" ? [] : flat("all", [left]);
    return {
      actions,
      never: left === false,
      names: parts.flatMap((part) => targetOf(part) ?? []),
      needs: parts.filter((part) => !targetOf(part)),
    };
  });
}

/** With what a reader has to know about each check in it. */
export function noted(
  view: ConditionView,
  { file, kind, selectors }: { file: string; kind: string; selectors: readonly Selector[] },
): Need {
  const about = { file, kind, selectors };
  if (view.type !== "check") return { ...view, of: view.of.map((part) => noted(part, about)) };
  const never =
    view.signal !== undefined && !selectors.some(({ id }) => id === view.signal)
      ? "nothing supplies this"
      : undefined;
  // Only an application that is open already can ask for a check of an operation.
  const notAtSignIn = view.proof && kind === "application";
  return {
    ...view,
    file,
    ...(never ? { never } : {}),
    ...(notAtSignIn ? { notAtSignIn } : {}),
  };
}

export function needsOf(
  report: PolicyFacts,
  target: Required<Pick<Target, "kind" | "action">> & Target,
): Needs {
  const files = explained(report);
  const unread = files.filter(({ view }) => !view).map(({ name }) => name);
  const ways: Need[] = [];
  for (const { name, view } of files) {
    // Rules for another version never apply.
    if (view?.type !== "resource" || view.version !== report.revision) continue;
    for (const rule of view.rules) {
      const left = ruleFor(view.kind, rule, target);
      if (left === true) return { needs: "nothing", unread };
      if (left)
        ways.push(noted(left, { file: name, kind: view.kind, selectors: report.selectors }));
    }
  }
  const of = ways.flatMap((way) => (way.type === "any" ? way.of : [way]));
  const [first] = of;
  return { needs: !first ? "refused" : of.length === 1 ? first : { type: "any", of }, unread };
}
