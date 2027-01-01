import { PORTAL_CLIENT } from "../../iam/src/config.ts";
import type { Catalog } from "../../iam/src/policy-catalog.ts";
import type { Condition, Selector } from "../../iam/src/selectors.ts";
import type { Block, File } from "./draft.ts";
import { type Facts, questionFor, USUAL, type Value } from "./question.ts";
import type { Node, Rule } from "./rules.ts";
import type { Question } from "./simulate.ts";

// Makes up test cases from the rules: for each condition cases on both sides of its limits, without
// its signal, and one without a grant. What a case expects is worked out from the words of the rule,
// and only to have something to compare with. What is decided always comes from Cerbos.

export interface Case {
  name: string;
  question: Question;
  expected: "allow" | "deny";
}
const MAX_CASES = 1500;
const MAX_SOLUTIONS = 12;

const SECONDS: Record<string, number> = { s: 1, m: 60, h: 3600 };
const secondsOf = (age: unknown) =>
  Number.parseInt(String(age), 10) * (SECONDS[String(age).slice(-1)] ?? 1);

function holds(
  { selector, operator, values }: Condition,
  facts: Facts,
  unknown: readonly string[],
) {
  const [first, second] = values.map(Number) as [number, number];
  const isIn = (value: Value) => values.some((one) => one === value);
  switch (selector) {
    case "boundProof":
      return facts.proof === true;
    case "signIn.age":
      return Number(facts.age) < secondsOf(values[0]);
    case "signIn.passkeyAge":
      return facts.method === "passkey" && Number(facts.age) < secondsOf(values[0]);
    case "local.weekday":
      return isIn(facts.weekday);
    case "local.time": {
      const time = Number(facts.time);
      return first < second ? time >= first && time < second : time >= first || time < second;
    }
  }
  const value = selector === "signIn.method" ? facts.method : facts[selector];
  if (value === undefined) return false;
  const all = Array.isArray(value) ? value : [];
  switch (operator) {
    case "is":
    case "oneOf":
      return isIn(value);
    case "isNot":
    case "noneOf":
      return value !== "" && !unknown.includes(String(value)) && !isIn(value);
    case "less":
      return Number(value) < first;
    case "atMost":
      return Number(value) <= first;
    case "more":
      return Number(value) > first;
    case "atLeast":
      return Number(value) >= first;
    case "between":
      return Number(value) >= first && Number(value) <= second;
    case "containsAny":
      return values.some((one) => all.includes(String(one)));
    case "containsAll":
      return values.every((one) => all.includes(String(one)));
    case "containsNone":
      return !values.some((one) => all.includes(String(one)));
    case "within":
      return false;
  }
}
/** Null if an expression nobody here understands settles it. */
function fits(
  nodes: readonly Node[],
  facts: Facts,
  selectors: readonly Selector[],
): boolean | null {
  const one = (node: Node): boolean | null => {
    if (node.type === "source") return null;
    if (node.type === "condition")
      return holds(node.condition, facts, unknownOf(node.condition, selectors));
    const all = node.of.map(one);
    const decisive = node.type === "any";
    return all.includes(decisive) ? decisive : all.includes(null) ? null : !decisive;
  };
  return one({ type: "all", of: [...nodes] });
}
const unknownOf = ({ selector: id }: Condition, selectors: readonly Selector[]) =>
  selectors.find((one) => one.id === id)?.unknown ?? [];

interface Variant {
  words: string;
  change: Facts;
}
const clock = (time: number) =>
  `${String(Math.floor(time / 60)).padStart(2, "0")}:${String(time % 60).padStart(2, "0")}`;
const DAYS = ["", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
/** Values around what a condition is about, and no value at all. */
function variantsOf(condition: Condition, selectors: readonly Selector[]): Variant[] {
  const { selector: id, operator, values } = condition;
  const selector = selectors.find((one) => one.id === id);
  const name = selector?.name ?? id;
  const limit = secondsOf(values[0]);
  const ages = (method: string): Variant[] =>
    [limit - 1, limit].map((age) => ({
      words: `${method === "passkey" ? "passkey" : "password"} ${age} s ago`,
      change: { method, age },
    }));
  switch (id) {
    case "boundProof":
      return [true, false].map((proof) => ({
        words: proof ? "with the passkey check for it" : "without the passkey check for it",
        change: { proof },
      }));
    case "signIn.method":
      return ["passkey", "password"].map((method) => ({
        words: `signed in with ${method}`,
        change: { method },
      }));
    case "signIn.age":
      return ages("password");
    case "signIn.passkeyAge":
      return [...ages("passkey"), ...ages("password").slice(0, 1)];
    case "local.weekday":
      return [1, 2, 3, 4, 5, 6, 7].map((weekday) => ({
        words: DAYS[weekday] ?? "",
        change: { weekday },
      }));
    case "local.time":
      return values
        .map(Number)
        .flatMap((at) =>
          [at - 1, at]
            .filter((time) => time >= 0 && time < 1440)
            .map((time) => ({ words: `at ${clock(time)}`, change: { time } })),
        );
  }
  const given = (() => {
    switch (selector?.kind) {
      case "boolean":
        return [true, false];
      case "number":
        return values.map(Number).flatMap((value) => [value - 1, value, value + 1]);
      case "texts": {
        const texts = values.map(String);
        return [
          texts,
          ...(operator === "containsNone" || texts.length > 1 ? texts.map((text) => [text]) : []),
          [],
          ["something else"],
        ];
      }
      default: {
        const known = Object.keys(selector?.values ?? {}).filter(
          (value) => !values.includes(value),
        );
        return [
          ...values.map(String),
          known[0] ?? "something else",
          "",
          ...(selector?.unknown ?? []),
        ];
      }
    }
  })();
  return [
    ...given.map((value) => ({
      words: `${name} ${Array.isArray(value) ? `[${value.join(", ")}]` : value === "" ? "empty" : value}`,
      change: { [id]: value },
    })),
    { words: `${name} missing`, change: { [id]: undefined } },
  ];
}
/** For a signal that an expression mentions: something to have and to leave out. */
function mentioned(expression: string, selectors: readonly Selector[]): Condition[] {
  return selectors.flatMap(({ id, kind, values = {} }) => {
    const [source = "", fact] = id.split(".");
    if (
      !fact ||
      ["signIn", "local"].includes(source) ||
      // What a variable stands for can be in another file, so it could be about anything.
      (!/\b(?:V|variables)\b/.test(expression) && !new RegExp(`\\b${source}\\b`).test(expression))
    )
      return [];
    const [known = "something"] = Object.keys(values);
    const value = { boolean: true, number: 1 }[kind as "number"] ?? known;
    const operator = kind === "texts" ? "containsAny" : "is";
    return [{ selector: id, operator, values: [value] }];
  });
}
const conditionsIn = (nodes: readonly Node[], selectors: readonly Selector[]): Condition[] =>
  nodes.flatMap((node) =>
    node.type === "condition"
      ? [node.condition]
      : node.type === "source"
        ? mentioned(node.expression, selectors)
        : conditionsIn(node.of, selectors),
  );

const sourcesIn = (nodes: readonly Node[]): string[] =>
  nodes.flatMap((node) =>
    node.type === "source"
      ? [node.expression]
      : node.type === "condition"
        ? []
        : sourcesIn(node.of),
  );

/** Facts with which everything holds, for each way through the alternatives as far as it goes. */
function solutions(
  nodes: readonly Node[],
  selectors: readonly Selector[],
): { found: Facts[]; isCut: boolean } {
  const ways: Condition[][] = [];
  const walk = (left: readonly Node[], found: Condition[]): void => {
    if (ways.length >= 200) return;
    const [next, ...rest] = left;
    if (!next) return void ways.push(found);
    if (next.type === "condition") walk(rest, [...found, next.condition]);
    else if (next.type === "all") walk([...next.of, ...rest], found);
    else if (next.type === "source")
      walk(rest, [...found, ...mentioned(next.expression, selectors)]);
    else for (const one of next.of) walk([one, ...rest], found);
  };
  walk(nodes, []);
  let isCut = false;
  const found = new Map<string, Facts>();
  for (const way of ways) {
    if (found.size >= MAX_SOLUTIONS) {
      isCut = true;
      break;
    }
    let facts: Facts = { ...USUAL };
    const open = way.filter(
      (condition) => !holds(condition, facts, unknownOf(condition, selectors)),
    );
    // Everything about the same fact is settled together, with the values any of them names.
    const groups = Map.groupBy(open, ({ selector }) =>
      selector.startsWith("signIn.") ? "signIn" : selector,
    );
    for (const group of groups.keys()) {
      const all = way.filter(({ selector }) =>
        group === "signIn" ? selector.startsWith("signIn.") : selector === group,
      );
      const variants = all.flatMap((condition) => variantsOf(condition, selectors));
      const texts = all.filter(
        ({ operator }) => operator === "containsAll" || operator === "containsAny",
      );
      const none = new Set(
        all.filter(({ operator }) => operator === "containsNone").flatMap(({ values }) => values),
      );
      if (texts.length > 0)
        variants.unshift({
          words: "",
          change: {
            [group]: [...new Set(texts.flatMap(({ values }) => values))]
              .filter((one) => !none.has(one))
              .map(String),
          },
        });
      const all2 =
        group === "signIn"
          ? variants.flatMap(({ change }) =>
              ["passkey", "password"].map((method) => ({
                words: "",
                change: { ...change, method },
              })),
            )
          : variants;
      const good = all2.find(({ change }) =>
        all.every((condition) =>
          holds(condition, { ...facts, ...change }, unknownOf(condition, selectors)),
        ),
      );
      if (good) facts = { ...facts, ...good.change };
    }
    if (fits(nodes, facts, selectors) !== false) found.set(JSON.stringify(facts), facts);
  }
  return { found: [...found.values()], isCut: isCut || ways.length >= 200 };
}

/** Everything of a kind in an installation. The portal is an application too. */
export function placesOf(kind: string, { applications }: Catalog) {
  if (kind === "application")
    return [...new Set([PORTAL_CLIENT, ...applications.map(({ clientId }) => clientId)])].map(
      (application) => ({ kind, application, key: "self" }),
    );
  return applications.flatMap(({ clientId: application, resources }) =>
    resources.filter((one) => one.kind === kind).map(({ key }) => ({ kind, application, key })),
  );
}
export const isAbout = (
  { place: { applications, keys } }: Rule,
  at: { application: string; key: string },
) =>
  !applications ||
  (applications.values.includes(at.application) !== applications.not &&
    (!keys || keys.includes(at.key)));

const whereOf = (action: string, { kind, application, key }: Question["resource"]) =>
  kind === "application" ? `${action} ${application}` : `${action} ${application} ${kind} ${key}`;
/** For a rule without words: the signals its file mentions, with a few values each. */
function blindly({ kind, actions }: Block, text: string, catalog: Catalog): MadeCases["unsure"] {
  const { selectors } = catalog;
  const mentions = mentioned(text, selectors);
  const all = Object.fromEntries(
    mentions.map(({ selector, operator, values }) => [
      selector,
      operator === "containsAny" ? values.map(String) : values[0],
    ]),
  ) as Facts;
  const variants = mentions.flatMap((condition) => variantsOf(condition, selectors));
  const people: [string, Facts][] = [
    ["", {}],
    ["with a new passkey check, ", { method: "passkey", age: 0, proof: true }],
  ];
  return placesOf(kind, catalog).flatMap((place) =>
    [...new Set(actions)].flatMap((action) =>
      people.flatMap(([who, person]) =>
        [{ words: "every signal there", change: {} }, ...variants].map(({ words, change }) => ({
          name: `${whereOf(action, place)}: ${who}${words}`,
          question: questionFor(place, action, { ...USUAL, ...person, ...all, ...change }),
        })),
      ),
    ),
  );
}

export interface MadeCases {
  cases: Case[];
  /** Nobody here can say what these should give. They still show what a missing signal does. */
  unsure: Omit<Case, "expected">[];
  /** What no case was made for, and why. */
  left: string[];
}
export function makeCases(
  blocks: readonly Block[],
  catalog: Catalog,
  files: readonly File[] = [],
): MadeCases {
  const { selectors } = catalog;
  const cases: Case[] = [];
  const unsure: MadeCases["unsure"] = [];
  const left: string[] = [];
  const names = new Set<string>();
  /** Two cases can sound the same, such as for a text that holds a comma. */
  const named = (name: string) => {
    let free = name;
    for (let n = 2; names.has(free); n++) free = `${name} (${n})`;
    names.add(free);
    return free;
  };
  for (const block of blocks) {
    const { kind, actions } = block;
    const [action = ""] = actions;
    const about = `${kind} ${actions.join(", ")}`;
    if (!("rules" in block)) {
      left.push(`${about}: only missing signals were tried, because this rule can only be read`);
      const text = files.find(({ name }) => name === block.file)?.text ?? "";
      for (const one of blindly(block, text, catalog))
        unsure.push({ ...one, name: named(one.name) });
      continue;
    }
    // One place for each set of rules is enough, unless an expression could be about the place.
    const seen = new Set<string>();
    for (const place of placesOf(kind, catalog)) {
      const rules = block.rules.filter((rule) => isAbout(rule, place));
      const isOpen = rules.some(({ when }) => sourcesIn(when).length > 0);
      const same = isOpen
        ? JSON.stringify(place)
        : rules.map((rule) => block.rules.indexOf(rule)).join();
      if (seen.has(same)) continue;
      seen.add(same);
      const nodes = rules.flatMap(({ when }) => when);
      const where = whereOf(action, place);
      const { found, isCut } = solutions(nodes, selectors);
      if (isCut)
        left.push(
          `${where}: not every way through its alternatives was tried, because there are too many`,
        );
      for (const expression of sourcesIn(nodes))
        left.push(`${where}: no case can say whether this is right: ${expression.slice(0, 200)}`);
      const [good] = found;
      if (!good) {
        left.push(`${where}: no case, because no request was found that it allows`);
        continue;
      }
      const known = new Set<string>();
      const add = (words: string, facts: Facts) => {
        const expected = facts.granted ? fits(nodes, facts, selectors) : false;
        const question = questionFor(place, action, facts);
        const key = JSON.stringify(question);
        if (known.has(key)) return;
        known.add(key);
        if (expected === null)
          return void unsure.push({ name: named(`${where}: ${words}`), question });
        cases.push({
          name: named(`${where}: ${words}`),
          question,
          expected: expected ? "allow" : "deny",
        });
      };
      for (const [at, facts] of found.entries())
        add(at === 0 ? "everything fits" : `everything fits, way ${at + 1}`, facts);
      add("without a grant", { ...good, granted: false });
      found.forEach((facts, at) => {
        for (const condition of conditionsIn(nodes, selectors))
          for (const { words, change } of variantsOf(condition, selectors))
            add(at === 0 ? words : `way ${at + 1}, ${words}`, { ...facts, ...change });
      });
    }
  }
  const over = Math.max(0, cases.length - MAX_CASES) + Math.max(0, unsure.length - MAX_CASES);
  if (over > 0) left.push(`${over} cases were left out, because there are more than can be run`);
  return { cases: cases.slice(0, MAX_CASES), unsure: unsure.slice(0, MAX_CASES), left };
}
