import { isMap, isSeq, parseDocument, type YAMLMap, type YAMLSeq } from "yaml";
import type { Match } from "../../iam/src/policy-format.ts";

// Writes a condition into a policy file and leaves every other character as it was. The parser here
// only says where something stands. What it means comes from the one that IAM uses.

type Meaning = (match: Match) => string;
const PLACES = ["all", "any"] as const;

/** One that Cerbos and every other reader take as the same text. */
const scalar = (value: string) => (/['\r\n]/.test(value) ? JSON.stringify(value) : `'${value}'`);
function block(match: Match, indent: string): string[] {
  if ("expr" in match) return [`${indent}expr: ${scalar(match.expr)}`];
  const [type, { of }] =
    "all" in match ? (["all", match.all] as const) : (["any", match.any] as const);
  return [
    `${indent}${type}:`,
    `${indent}  of:`,
    ...of.flatMap((one) => item(one, `${indent}    `)),
  ];
}
/** As an entry of a list. */
function item(match: Match, indent: string): string[] {
  const [first = "", ...rest] = block(match, `${indent}  `);
  return [`${indent}- ${first.trimStart()}`, ...rest];
}

interface Entry {
  match: Match;
  /** With its lines of comment above it, and the line break at the end. */
  start: number;
  end: number;
  /** The list inside it, if it is a group over several lines. */
  inner?: List;
}
interface List {
  type: (typeof PLACES)[number];
  entries: Entry[];
  indent: string;
  start: number;
  end: number;
}
type Ranged = { range?: [number, number, number] | null };
const rangeOf = (node: unknown): [number, number] => {
  const [start, end] = (node as Ranged).range ?? [];
  if (start === undefined || end === undefined) throw new Error("It has no place in the file");
  return [start, end];
};
const lineAt = (text: string, at: number) => text.lastIndexOf("\n", at - 1) + 1;
function afterLine(text: string, at: number): number {
  // A block text ends after its line break already.
  if (at > 0 && text[at - 1] === "\n") return at;
  const next = text.indexOf("\n", at);
  return next < 0 ? text.length : next + 1;
}

/** A group written as a list over several lines. Anything else is written anew as a whole. */
function listIn(text: string, node: unknown): List | undefined {
  if (!isMap(node) || node.flow || node.items.length !== 1) return;
  const [type] = PLACES.filter((name) => node.has(name));
  const group = type && node.get(type);
  const seq = isMap(group) && !group.flow && group.items.length === 1 && group.get("of");
  if (!type || !isSeq(seq) || seq.flow || seq.items.length === 0) return;
  const entries: Entry[] = [];
  let before = afterLine(text, text.lastIndexOf("\n", rangeOf(seq)[0]));
  let indent = "";
  for (const one of (seq as YAMLSeq).items) {
    const [from, to] = rangeOf(one);
    let start = lineAt(text, from);
    const dash = /^( *)- +\S/.exec(text.slice(start));
    // The dash on a line of its own, or two on one line.
    if (!dash || (entries.length > 0 && dash[1] !== indent)) return;
    if (start + dash[0].length - 1 !== from) return;
    indent = dash[1] ?? "";
    for (;;) {
      const above = lineAt(text, start - 1);
      if (start === 0 || above < before || !/^ *#/.test(text.slice(above, start))) break;
      start = above;
    }
    const end = afterLine(text, to);
    const inner = listIn(text, one);
    entries.push({
      match: (one as YAMLMap).toJSON() as Match,
      start,
      end,
      ...(inner ? { inner } : {}),
    });
    before = end;
  }
  const [first, last] = [entries[0], entries.at(-1)];
  if (!first || !last) return;
  return { type, entries, indent, start: first.start, end: last.end };
}

function writeList(
  text: string,
  { entries, indent, end }: List,
  wanted: readonly Match[],
  meaning: Meaning,
): string {
  const free = new Set(entries);
  const take = (test: (entry: Entry) => boolean) => {
    const found = [...free].find(test);
    if (found) free.delete(found);
    return found;
  };
  const kept = wanted.map((match) => {
    const same = meaning(match);
    return take((entry) => meaning(entry.match) === same);
  });
  // What lies between two entries, such as an empty line, stays with the one above it.
  const spaceAfter = (entry: Entry) => {
    const next = entries[entries.indexOf(entry) + 1];
    return next ? text.slice(entry.end, next.start) : "";
  };
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const whole = (part: string) => (part.endsWith("\n") || part === "" ? part : part + eol);
  // Order means nothing in a group, so what is there keeps its place. New parts follow the one
  // they come after.
  let place = -1;
  const parts = wanted.map((match, at) => {
    const same = kept[at];
    if (same) {
      place = entries.indexOf(same);
      return { place, text: whole(text.slice(same.start, same.end)) + spaceAfter(same) };
    }
    // The next group of the same kind is most likely the one that was changed.
    const group = PLACES.find((name) => name in match);
    const old = group && take(({ inner }) => inner?.type === group);
    if (!old?.inner || !group) return { place, text: item(match, indent).join(eol) + eol };
    place = entries.indexOf(old);
    const { of } = (match as Record<string, { of: Match[] }>)[group] as { of: Match[] };
    const changed =
      text.slice(old.start, old.inner.start) +
      writeList(text, old.inner, of, meaning) +
      text.slice(old.inner.end, old.end);
    return { place, text: whole(changed) + spaceAfter(old) };
  });
  const written = parts
    .sort((one, other) => one.place - other.place)
    .map((part) => part.text)
    .join("");
  // Without a line break at the end of the file, none is added.
  return end === text.length && !text.endsWith("\n") ? written.replace(/\r?\n$/, "") : written;
}

const rulesIn = (text: string): YAMLSeq => {
  const document = parseDocument(text, { uniqueKeys: true });
  const rules = document.getIn(["resourcePolicy", "rules"]);
  if (document.errors.length > 0 || !isSeq(rules)) throw new Error("It has no list of rules");
  return rules;
};
const ruleAt = (text: string, index: number): YAMLMap => {
  const rule = rulesIn(text).items[index];
  if (!isMap(rule)) throw new Error("There is no such rule");
  return rule;
};

/** Gives a rule another condition: all of these have to hold. */
export function replaceMatch(
  text: string,
  index: number,
  wanted: readonly Match[],
  meaning: Meaning,
): string {
  const rule = ruleAt(text, index);
  const match = rule.getIn(["condition", "match"]);
  if (!isMap(match)) throw new Error("The rule has no condition");
  const whole: Match = wanted.length === 1 ? (wanted[0] as Match) : { all: { of: [...wanted] } };
  if (meaning(match.toJSON() as Match) === meaning(whole)) return text;
  const list = listIn(text, match);
  if (list?.type === "all" && wanted.length > 1)
    return (
      text.slice(0, list.start) + writeList(text, list, wanted, meaning) + text.slice(list.end)
    );
  const [start, end] = rangeOf(match);
  const line = lineAt(text, start);
  const isBlock = !match.flow && /^ *$/.test(text.slice(line, start));
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  if (!isBlock) return text.slice(0, start) + JSON.stringify(whole) + text.slice(end);
  const after = afterLine(text, end);
  const lines = block(whole, text.slice(line, start)).join(eol);
  return (
    text.slice(0, line) +
    lines +
    (after < text.length || text.endsWith("\n") ? eol : "") +
    text.slice(after)
  );
}

const ruleFor = (action: string, wanted: readonly Match[]) => ({
  actions: [action],
  effect: "EFFECT_ALLOW",
  roles: ["authenticated"],
  condition: { match: wanted.length === 1 ? wanted[0] : { all: { of: wanted } } },
});
export function addRule(text: string, action: string, wanted: readonly Match[]): string {
  const rules = rulesIn(text);
  const last = rules.items.at(-1);
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const lines = (indent: string) => [
    `${indent}- actions: [${JSON.stringify(action)}]`,
    `${indent}  effect: EFFECT_ALLOW`,
    `${indent}  roles: ["authenticated"]`,
    `${indent}  condition:`,
    `${indent}    match:`,
    ...block(whole, `${indent}      `),
  ];
  const whole: Match = wanted.length === 1 ? (wanted[0] as Match) : { all: { of: [...wanted] } };
  const [start, end] = rangeOf(rules);
  // An empty list on the line of its key becomes one over several lines.
  const key = /^( *)rules: $/.exec(text.slice(lineAt(text, start), start));
  if (!last && key)
    return text.slice(0, start - 1) + eol + lines(`${key[1]}  `).join(eol) + text.slice(end);
  if (rules.flow || !last) {
    const all = [...(rules.toJSON() as unknown[]), ruleFor(action, wanted)];
    return text.slice(0, start) + JSON.stringify(all) + text.slice(end);
  }
  const line = lineAt(text, rangeOf(last)[0]);
  const indent = /^ */.exec(text.slice(line))?.[0] ?? "";
  const at = afterLine(text, rangeOf(last)[1]);
  const before = text.slice(0, at);
  return `${before}${before.endsWith("\n") ? "" : eol}${lines(indent).join(eol)}${eol}${text.slice(at)}`;
}
export function removeRule(text: string, index: number): string {
  const rules = rulesIn(text);
  const rule = ruleAt(text, index);
  const [start, end] = rangeOf(rule);
  if (rules.flow || rules.items.length === 1) {
    const [from, to] = rangeOf(rules);
    const left = (rules.toJSON() as unknown[]).filter((_, at) => at !== index);
    const line = lineAt(text, from);
    // An empty list can't be written as a block.
    return !rules.flow && /^ *$/.test(text.slice(line, from).replace(/- .*/, ""))
      ? `${text.slice(0, line).replace(/\r?\n$/, "")} []${text.slice(afterLine(text, to) - 1)}`
      : text.slice(0, from) + JSON.stringify(left) + text.slice(to);
  }
  return text.slice(0, lineAt(text, start)) + text.slice(afterLine(text, end));
}
/** Where a rule stands, for the source beside it. */
export function rangeOfRule(text: string, index: number): [number, number] {
  const [start, end] = rangeOf(ruleAt(text, index));
  return [lineAt(text, start), afterLine(text, end)];
}
export const newPolicy = (kind: string, version: string) =>
  `apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: ${version}
  resource: ${JSON.stringify(kind)}
  rules: []
`;
