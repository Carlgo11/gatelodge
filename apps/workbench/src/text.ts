import { isMap, isSeq, Lexer, parseDocument, type YAMLMap, type YAMLSeq } from "yaml";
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

const MARKS = ["\u0002", "\u0018", "\u001f"];
/** Where comments stand. Only the parser can tell them from a "#" inside a text. */
function commentsIn(text: string): { text: string; at: number }[] {
  const found: { text: string; at: number }[] = [];
  let at = 0;
  for (const token of new Lexer().lex(text)) {
    // Marks of the parser itself take no place in the file.
    if (MARKS.includes(token)) continue;
    if (token.startsWith("#")) found.push({ text: token.trimEnd(), at });
    at += token.length;
  }
  return found;
}
/** What is written anew as a whole has no place for them. */
function requireNoComment(text: string, start: number, end: number): void {
  if (commentsIn(text).some(({ at }) => at >= start && at < end)) throw new Error(LOST);
}

const LOST = "A comment in the file would be lost. Change it in a text editor";

interface Entry {
  match: Match;
  /** Around the condition itself: the comments above it with the dash, and one behind it. */
  above: string;
  behind: string;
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
      above: text.slice(start, lineAt(text, from)),
      behind:
        /^ +#[^\r\n]*/.exec(text.slice(rangeOf((one as YAMLMap).items.at(-1)?.value)[1]))?.[0] ??
        "",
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

/** The fact that one condition is about. */
const aboutOf = (meaning: string) => /^\{"selector":"([^"]+)"/.exec(meaning)?.[1] ?? null;

function writeList(
  text: string,
  { entries, indent, end }: List,
  wanted: readonly Match[],
  meaning: Meaning,
  /** Gets what is left out, with the comments in it. */
  gone: Entry[],
): string {
  const free = new Set(entries);
  const notes = ({ start, end }: Entry) =>
    commentsIn(text).filter(({ at }) => at >= start && at < end).length;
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
    if (!old?.inner || !group) {
      // One about the same thing was changed, so what people wrote beside it still belongs there.
      const about = aboutOf(meaning(match));
      const isIt = (entry: Entry) => about !== null && aboutOf(meaning(entry.match)) === about;
      const candidates = group ? [] : [...free].filter(isIt);
      // Nobody can tell which of them it was, so their comments could end up at the wrong one.
      if (candidates.length > 1 && candidates.some((entry) => notes(entry) > 0))
        throw new Error(
          "It is not clear where a comment in the file belongs. Change it in a text editor",
        );
      const was = group ? undefined : take(isIt);
      if (was && notes(was) > commentsIn(was.above + was.behind).length) throw new Error(LOST);
      if (was) place = entries.indexOf(was);
      const text = (was?.above ?? "") + item(match, indent).join(eol) + (was?.behind ?? "") + eol;
      return { place, text: text + (was ? spaceAfter(was) : "") };
    }
    place = entries.indexOf(old);
    const { of } = (match as Record<string, { of: Match[] }>)[group] as { of: Match[] };
    const changed =
      text.slice(old.start, old.inner.start) +
      writeList(text, old.inner, of, meaning, gone) +
      text.slice(old.inner.end, old.end);
    return { place, text: whole(changed) + spaceAfter(old) };
  });
  // A comment set apart between two stays, whichever of them goes.
  for (const entry of free) {
    gone.push(entry);
    const space = spaceAfter(entry);
    if (commentsIn(space).length > 0) parts.push({ place: entries.indexOf(entry), text: space });
  }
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
  if (list?.type === "all") {
    const gone: Entry[] = [];
    const next =
      text.slice(0, list.start) +
      writeList(text, list, wanted, meaning, gone) +
      text.slice(list.end);
    const left = commentsIn(next).map((one) => one.text);
    for (const { text: note, at } of commentsIn(text)) {
      if (gone.some(({ start, end }) => at >= start && at < end)) continue;
      const found = left.indexOf(note);
      if (found < 0) throw new Error(LOST);
      left.splice(found, 1);
    }
    return next;
  }
  const [start, end] = rangeOf(match);
  const line = lineAt(text, start);
  const isBlock = !match.flow && /^ *$/.test(text.slice(line, start));
  requireNoComment(text, start, end);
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
    requireNoComment(text, start, end);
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
  if (rules.flow) {
    const [from, to] = rangeOf(rules);
    requireNoComment(text, from, to);
    const left = (rules.toJSON() as unknown[]).filter((_, at) => at !== index);
    return text.slice(0, from) + JSON.stringify(left) + text.slice(to);
  }
  if (rules.items.length === 1) {
    // An empty list can't be written as a block. What stands above the rule stays below the key.
    const key = /^( *rules:)(.*)$/m.exec(text);
    const from = lineAt(text, start);
    if (!key || key.index > from) throw new Error("It has no list of rules");
    const at = key.index + (key[1]?.length ?? 0);
    if (at > from) throw new Error("The rule stands beside its key. Remove it in a text editor");
    return `${text.slice(0, at)} []${text.slice(at, from)}${text.slice(afterLine(text, end))}`;
  }
  return text.slice(0, withAbove(text, lineAt(text, start))) + text.slice(afterLine(text, end));
}
/** The start of the comments right above a line, which are about what stands in it. */
function withAbove(text: string, line: number): number {
  let start = line;
  while (start > 0) {
    const above = lineAt(text, start - 1);
    if (!/^ *#/.test(text.slice(above, start))) break;
    start = above;
  }
  return start;
}
/** Where each rule stands, for the source beside it. */
export const rangesOfRules = (text: string): [number, number][] =>
  rulesIn(text).items.map((rule) => {
    const [start, end] = rangeOf(rule);
    return [lineAt(text, start), afterLine(text, end)];
  });
export const newPolicy = (kind: string, version: string) =>
  `apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: ${version}
  resource: ${JSON.stringify(kind)}
  rules: []
`;
