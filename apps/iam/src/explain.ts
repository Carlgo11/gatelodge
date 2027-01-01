import { split, type Token, tokensOf, unwrap } from "./expression.ts";
import { isPlain } from "./plain.ts";
import { type Match, policyFile } from "./policy-format.ts";
import {
  type Condition,
  conditionWords,
  isQuotable,
  plainText,
  readCondition,
  SELECTORS,
  type Selector,
} from "./selectors.ts";

/** The application or key next to fixed names. */
export interface Comparison {
  name: "application" | "key";
  not: boolean;
  values: string[];
}
/** What a check is about, next to its words. Nothing without words has any of these. */
interface About {
  /** A fact that a source has to supply, such as "country.code". */
  signal?: string;
  /** The action of the grant it asks for. */
  grant?: string;
  /** Asks for a passkey check of its own. */
  proof?: true;
  /** Depends on the time zone. */
  clock?: true;
  target?: Comparison;
}
export interface Check extends About {
  type: "check";
  expression: string;
  /** Without words it is shown as it is written. It is never left out. */
  words: string | null;
  /** The same as parts, if it is one of those that the policy workspace can write. */
  condition?: Condition;
}
/** A condition, as far as this project can say it in words. */
export type ConditionView = { type: "all" | "any"; of: ConditionView[] } | Check;
export interface RuleView {
  actions: string[];
  roles: string[];
  /** Null if the rule has none. IAM asks for a grant before any policy, so that is still needed. */
  condition: ConditionView | null;
}
export type PolicyView =
  | { type: "resource"; kind: string; version: string; rules: RuleView[] }
  /** Definitions that other files use. */
  | { type: "shared"; name: string };

// Limits, so that no file takes long. The largest policy of this project has a few dozen lines.
const MAX_TEXT = 64 * 1024;
const MAX_NODES = 10_000;
const MAX_DEPTH = 40;

/** Escapes, merges, keys set apart and aliases: spellings that hide a key from the count below. */
const ODD_KEYS = /\\[xuU\r\n]|<<|(?:^|[{,[-])[ \t]*\?\s|(?<![^\s{,?[-])\*[^\s,*]/m;
/**
 * The parser keeps the last of two equal keys, which would hide the first. So every key has to be
 * in the text as often as in the result. Aliases would upset the count, so they are refused. A
 * comment that names a key is too, because telling it apart takes a parser.
 */
function requireEveryKey(text: string, file: unknown): void {
  const counts = new Map<string, number>();
  const seen = new Set<object>();
  let nodes = 0;
  const walk = (value: unknown, depth: number) => {
    if (++nodes > MAX_NODES || depth > MAX_DEPTH) throw new Error("too large");
    if (typeof value !== "object" || value === null) return;
    if (seen.has(value)) throw new Error("alias");
    seen.add(value);
    for (const [key, inner] of Object.entries(value)) {
      if (!Array.isArray(value)) {
        if (key === "__proto__" || !/^[\w.-]+$/.test(key)) throw new Error("odd key");
        counts.set(key, (counts.get(key) ?? 0) + 1);
      }
      walk(inner, depth + 1);
    }
  };
  if (ODD_KEYS.test(text)) throw new Error("odd spelling");
  walk(file, 0);
  for (const [, key = ""] of text.matchAll(/(?<![\w.-])([\w.-]+)["']?\s*:/g)) {
    const count = counts.get(key);
    if (count !== undefined) counts.set(key, count - 1);
  }
  for (const count of counts.values()) if (count !== 0) throw new Error("repeated key");
}

type Variables = Record<string, string>;
/**
 * What a path stands for, with "@" for the facts about the person and "@@" for the resource. Cerbos
 * defines "P", "R" and "V".
 */
function resolve(path: string, local: Variables): string {
  const facts = (full: string) =>
    full
      .replace(/^(request\.principal|P)\.attr(\.|$)/, "@")
      .replace(/^(request\.resource|R)\.attr\./, "@@");
  const [, key = "", rest = ""] = /^(?:V|variables)\.(\w+)(.*)$/.exec(path) ?? [];
  if (!Object.hasOwn(local, key)) return facts(path);
  // Only a name for a fact or its time is replaced. For anything else brackets would matter.
  const [, time, fact] =
    /^\s*(?:timestamp\(\s*((?:request\.principal|P)[\w.]*)\s*\)|((?:request\.principal|P)[\w.]*))\s*$/.exec(
      local[key] ?? "",
    ) ?? [];
  if (fact) return facts(fact + rest);
  return time && !rest ? `timestamp ( ${facts(time)} )` : path;
}

const quoted = (value: string) => `"${value}"`;

/** Exact, because IAM always sends both names. */
const NAMES = { application: "Application", key: "Resource" };
export const nameWords = ({ name, not, values }: Comparison) =>
  `${NAMES[name]} ${not ? "is not" : "is"} ${values.map(quoted).join(" or ")}`;

/** Words for one expression, or null if nobody can say it exactly. */
function wordsFor(tokens: Token[], { local, selectors }: Reading): Partial<Check> | null {
  const text = plainText(tokens, (path) => resolve(path, local));
  if (text === null) return null;
  const values = tokens.flatMap(({ type, value }) => (type === "text" ? [value] : []));
  const condition = readCondition(text, selectors);
  if (condition) {
    const { selector } = condition;
    return {
      words: conditionWords(condition, selectors),
      condition,
      ...(selector === "boundProof" ? { proof: true } : {}),
      ...(selector.startsWith("local.") ? { clock: true } : {}),
      ...(SELECTORS.some(({ id }) => id === selector) ? {} : { signal: selector }),
    };
  }
  if (!values.every(isQuotable)) return null;
  const shape = text.replaceAll(/"[^"]*"/g, '"');
  const [first = ""] = values;
  if (shape === '" in @actionsHere') return { words: `A grant for ${quoted(first)}`, grant: first };
  const named = /^@@(application|key) ([!=]= "|in \[ "(?: , ")* \])$/.exec(shape);
  if (!named) return null;
  const name = named[1] as Comparison["name"];
  const target = { name, not: named[2]?.startsWith("!") ?? false, values };
  return { words: nameWords(target), target };
}

export interface Reading {
  local: Variables;
  selectors: readonly Selector[];
}
function explainExpression(source: string, about: Reading): ConditionView {
  const whole: ConditionView = { type: "check", expression: source, words: null };
  const check = (tokens: Token[]): Check => ({
    type: "check",
    expression: source.slice(tokens[0]?.start, tokens.at(-1)?.end),
    words: null,
    ...wordsFor(unwrap(tokens), about),
  });
  const view = (tokens: Token[]): ConditionView => {
    const all = check(tokens);
    if (all.words !== null) return all;
    const inner = unwrap(tokens);
    // "or" first, because "and" binds more tightly.
    for (const [operator, type] of [
      ["||", "any"],
      ["&&", "all"],
    ] as const) {
      const parts = split(inner, operator);
      if (parts.length < 2 || parts.some((part) => part.length === 0)) continue;
      const of: ConditionView[] = [];
      for (let at = 0; at < parts.length; ) {
        // Some conditions are written as several parts, such as a time from and to.
        let end = Math.min(parts.length, at + MAX_JOINED);
        let joined: Check | undefined;
        for (; end > at + 1 && !joined; end--) {
          const last = parts[end - 1]?.at(-1);
          const one = check(
            inner.filter(
              (t) => t.start >= (parts[at]?.[0]?.start ?? 0) && t.end <= (last?.end ?? 0),
            ),
          );
          if (one.words !== null) joined = one;
        }
        of.push(joined ?? view(parts[at] ?? []));
        at = joined ? end + 1 : at + 1;
      }
      return { type, of };
    }
    return all;
  };
  const tokens = tokensOf(source);
  return tokens && tokens.length > 0 ? view(tokens) : whole;
}
/** So that a long list of parts does not take long. */
const MAX_JOINED = 20;

export function explainMatch(match: Match, about: Reading): ConditionView {
  if ("expr" in match) return explainExpression(match.expr, about);
  const [type, { of }] =
    "all" in match ? (["all", match.all] as const) : (["any", match.any] as const);
  return { type, of: of.map((inner) => explainMatch(inner, about)) };
}

/** One policy file in words, with times in the configured time zone, or null if any part of it would be left out or misread. */
export function explainPolicy(
  text: string,
  selectors: readonly Selector[] = SELECTORS,
): PolicyView | null {
  try {
    // Hidden characters could make two keys or values look alike.
    if (text.length > MAX_TEXT || !isPlain(text.replace(/[\t\r\n]/g, ""))) return null;
    const parsed: unknown = Bun.YAML.parse(text);
    requireEveryKey(text, parsed);
    const file = policyFile(parsed);
    if ("exportVariables" in file) return { type: "shared", name: file.exportVariables.name };
    const { resource: kind, version, variables, rules } = file.resourcePolicy;
    return {
      type: "resource",
      kind,
      version,
      rules: rules.map(({ actions, roles, condition }) => ({
        actions,
        roles,
        condition: condition
          ? explainMatch(condition.match, { local: variables?.local ?? {}, selectors })
          : null,
      })),
    };
  } catch {
    return null;
  }
}
