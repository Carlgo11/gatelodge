import { split, type Token, tokensOf, unwrap } from "./expression.ts";
import { isPlain } from "./plain.ts";
import { type Match, policyFile } from "./policy-format.ts";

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
/** Quotes and odd spaces could forge the sentence around a value, and some letters look like others. */
const isQuotable = (value: string) => /^[!#-~]+( [!#-~]+)*$/.test(value);

/** Exact, because IAM always sends both names. */
const NAMES = { application: "Application", key: "Resource" };
export const nameWords = ({ name, not, values }: Comparison) =>
  `${NAMES[name]} ${not ? "is not" : "is"} ${values.map(quoted).join(" or ")}`;

const DAYS = ["", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const CLOCK = { weekday: [1, 7], hour: [0, 23], minute: [0, 59] } as const;
function clockWords(unit: keyof typeof CLOCK, sign: string, value: number): string | null {
  const [min, max] = CLOCK[unit];
  const low = sign === ">" ? value + 1 : sign === ">=" || sign === "==" ? value : min;
  const high = sign === "<" ? value - 1 : sign === "<=" || sign === "==" ? value : max;
  // Always or never true, or not a time. That is hardly what the author meant.
  if (low < min || high > max || low > high || (low === min && high === max)) return null;
  const hour = (at: number) => String(at).padStart(2, "0");
  if (unit === "weekday") return low === high ? `${DAYS[low]}` : `${DAYS[low]} to ${DAYS[high]}`;
  if (unit === "minute") return `Minute ${low === high ? low : `${low} to ${high}`} of the hour`;
  if (low === min) return `Before ${hour(high + 1)}:00`;
  if (high === max) return `${hour(low)}:00 or later`;
  return `From ${hour(low)}:00 to ${hour(high)}:59`;
}

const AGE =
  /^timestamp \( @signals\.now \) - timestamp \( @signals\.signIn\.time \) (<=?) duration \( " \)$/;
const UNITS: Record<string, string> = { s: "second", m: "minute", h: "hour" };

/** Matches the whole expression, with a quote for each text and "#" for each number. */
function wordsFor(tokens: Token[], local: Variables): ({ words: string | null } & About) | null {
  const values = tokens.flatMap(({ type, value }) => (type === "text" ? [value] : []));
  const number = Number(tokens.find(({ type }) => type === "number")?.value);
  const shape = tokens
    .map(({ type, value }) =>
      type === "text"
        ? '"'
        : type === "number"
          ? "#"
          : type === "path"
            ? resolve(value, local)
            : value,
    )
    .join(" ");
  const [first = ""] = values;

  if (shape === '" in @actionsHere')
    return isQuotable(first) ? { words: `A grant for ${quoted(first)}`, grant: first } : null;
  if (shape === "@boundProof == true")
    return { words: "A passkey check for exactly this operation", proof: true };
  if (shape === '@signals.signIn.method == "')
    return first === "passkey" ? { words: "Signed in with a passkey" } : null;

  const named = /^@@(application|key) ([!=]= "|in \[ "(?: , ")* \])$/.exec(shape);
  if (named) {
    if (!values.every(isQuotable)) return null;
    const name = named[1] as Comparison["name"];
    const not = named[2]?.startsWith("!") ?? false;
    const target = { name, not, values };
    return { words: nameWords(target), target };
  }

  const age = AGE.exec(shape);
  if (age) {
    const [, count, unit = ""] = /^([1-9]\d{0,3})([smh])$/.exec(first) ?? [];
    if (!count) return null;
    const limit = age[1] === "<" ? "less than" : "at most";
    const units = `${UNITS[unit]}${count === "1" ? "" : "s"}`;
    return { words: `Signed in ${limit} ${count} ${units} ago` };
  }
  const clock = /^@signals\.local\.(weekday|hour|minute) (==|<=?|>=?) #$/.exec(shape);
  if (clock) {
    const words = clockWords(clock[1] as keyof typeof CLOCK, clock[2] ?? "", number);
    return words === null ? null : { words, clock: true };
  }

  const [, source = "", fact = "", test = ""] =
    /^@signals\.(\w+)\.(\w+) (== (?:"|#|true|false)|in \[ "(?: , ")* \])$/.exec(shape) ?? [];
  if (!source || ["now", "local", "signIn"].includes(source)) return null;
  if (!values.every(isQuotable) || (test === "== #" && !Number.isSafeInteger(number))) return null;
  const answer =
    values.length > 0 ? values.map(quoted).join(" or ") : test === "== #" ? number : test.slice(3);
  const signal = `${source}.${fact}`;
  return { words: `${signal} is ${answer}`, signal };
}

function explainExpression(source: string, local: Variables): ConditionView {
  const whole: ConditionView = { type: "check", expression: source, words: null };
  const view = (tokens: Token[]): ConditionView => {
    const inner = unwrap(tokens);
    // "or" first, because "and" binds more tightly.
    for (const [operator, type] of [
      ["||", "any"],
      ["&&", "all"],
    ] as const) {
      const parts = split(inner, operator);
      if (parts.length > 1 && parts.every((part) => part.length > 0))
        return { type, of: parts.map(view) };
    }
    const expression = source.slice(tokens[0]?.start, tokens.at(-1)?.end);
    return { type: "check", expression, words: null, ...wordsFor(inner, local) };
  };
  const tokens = tokensOf(source);
  return tokens && tokens.length > 0 ? view(tokens) : whole;
}

function explainMatch(match: Match, local: Variables): ConditionView {
  if ("expr" in match) return explainExpression(match.expr, local);
  const [type, { of }] =
    "all" in match ? (["all", match.all] as const) : (["any", match.any] as const);
  return { type, of: of.map((inner) => explainMatch(inner, local)) };
}

/** One policy file in words, with times in the configured time zone, or null if any part of it would be left out or misread. */
export function explainPolicy(text: string): PolicyView | null {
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
        condition: condition ? explainMatch(condition.match, variables?.local ?? {}) : null,
      })),
    };
  } catch {
    return null;
  }
}
