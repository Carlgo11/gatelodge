import type { Token } from "./expression.ts";
import type { SignalSource } from "./signals.ts";

// What a condition can be about, how it is written in a policy, and how it is said to people. The
// portal and the policy workspace both use this, so a condition reads the same in both.

type Kind = "text" | "number" | "boolean" | "texts" | "weekday" | "time" | "age" | "proof";
export interface Selector {
  /** As in policies, such as "country.code". Those of the service itself have names no source can have. */
  id: string;
  kind: Kind;
  /** For people. */
  name: string;
  hint?: string;
  /** Who says it. None for what the service itself knows. */
  provider?: string;
  maxAgeSeconds?: number;
  optional?: boolean;
  /** Names for the values that are known beforehand. Others stay possible. */
  values?: Record<string, string>;
  /** Values that say nothing, such as a code for "unknown". An exclusion refuses them. */
  unknown?: readonly string[];
}
export const SELECTORS: readonly Selector[] = [
  {
    id: "signIn.method",
    kind: "text",
    name: "Sign-in method",
    values: { passkey: "Passkey", password: "Password and code" },
  },
  {
    id: "signIn.passkeyAge",
    kind: "age",
    name: "Passkey check",
    hint: "If it is longer ago, the person is asked for the passkey again",
  },
  { id: "signIn.age", kind: "age", name: "Sign-in" },
  { id: "local.weekday", kind: "weekday", name: "Weekday" },
  { id: "local.time", kind: "time", name: "Time" },
  {
    id: "boundProof",
    kind: "proof",
    name: "Passkey check for exactly this operation",
    hint: "Only for operations that an application has confirmed. Nobody can open an application with it",
  },
];
export const selectorsOf = (sources: readonly Omit<SignalSource, "read">[]): Selector[] => [
  ...SELECTORS,
  ...sources.flatMap(({ name: source, provider, maxAgeSeconds, attributes }) =>
    Object.entries(attributes).map(([fact, { type, name, hint, optional, values, unknown }]) => {
      const id = `${source}.${fact}`;
      return {
        id,
        kind: type,
        name: name ?? id,
        provider,
        maxAgeSeconds,
        ...(hint ? { hint } : {}),
        ...(optional ? { optional } : {}),
        ...(values ? { values } : {}),
        ...(unknown ? { unknown } : {}),
      };
    }),
  ),
];

export type Value = string | number | boolean;
/**
 * Values are in the order they are written. A time is in minutes since midnight, and 1440 is the end
 * of the day. A weekday is from 1 for Monday to 7. An age is as Cerbos writes it, such as "5m".
 */
export interface Condition {
  selector: string;
  operator: Operator;
  values: Value[];
}
export const OPERATORS = {
  text: ["is", "oneOf", "isNot", "noneOf"],
  number: ["is", "less", "atMost", "more", "atLeast", "between"],
  boolean: ["is"],
  texts: ["containsAny", "containsAll", "containsNone"],
  weekday: ["oneOf"],
  time: ["between"],
  age: ["within"],
  proof: ["is"],
} as const satisfies Record<Kind, readonly string[]>;
export type Operator = (typeof OPERATORS)[Kind][number];

const DAY = 24 * 60;
const AGE = /^([1-9]\d{0,3})([smh])$/;
/** Quotes and odd spaces could forge the sentence around a value, and some letters look like others. */
export const isQuotable = (value: unknown): value is string =>
  typeof value === "string" && /^[!#-[\]-~]+( [!#-[\]-~]+)*$/.test(value);
const isUnique = (values: readonly Value[]) => new Set(values).size === values.length;

/** Why this can't be written, or null. */
export function problemWith(
  { kind, unknown = [] }: Pick<Selector, "kind" | "unknown">,
  condition: Condition,
): string | null {
  const { operator, values } = condition;
  if (!(OPERATORS[kind] as readonly string[]).includes(operator))
    return "This comparison does not fit";
  const all = (test: (value: Value) => boolean) => values.length > 0 && values.every(test);
  const isMany = ["oneOf", "noneOf", "containsAny", "containsAll", "containsNone"].includes(
    operator,
  );
  const count = operator === "between" ? 2 : 1;
  if (!isMany && values.length !== count) return count === 2 ? "Give two values" : "Give one value";
  if (isMany && (values.length === 0 || values.length > 300)) return "Give 1 to 300 values";
  if (!isUnique(values)) return "A value is there twice";
  // Every exclusion refuses these. Alone they are what "known" means.
  const silent = unknown.filter((value) => values.includes(value));
  if (["isNot", "noneOf"].includes(operator) && silent.length > 0)
    if (silent.length < unknown.length || values.length > silent.length)
      return `${silent[0]} says nothing, so it is refused anyway. Leave it out`;
  switch (kind) {
    case "text":
    case "texts":
      return all(isQuotable)
        ? null
        : "A text can have letters without accents, digits, signs and single spaces, but no quotes and backslashes";
    case "number":
      if (!all(Number.isSafeInteger)) return "Give whole numbers";
      return count === 2 && Number(values[0]) > Number(values[1])
        ? "The first number has to be the smaller one"
        : null;
    case "boolean":
      return all((value) => typeof value === "boolean") ? null : "Choose yes or no";
    case "proof":
      return values[0] === true ? null : "It can only be required";
    case "weekday":
      return all((day) => Number.isInteger(day) && Number(day) >= 1 && Number(day) <= 7)
        ? null
        : "Choose weekdays";
    case "time": {
      const [from, to] = values.map(Number) as [number, number];
      const isTime = all((at) => Number.isInteger(at) && Number(at) >= 0 && Number(at) <= DAY);
      return isTime && from < DAY && to > 0 && !(from === 0 && to === DAY)
        ? null
        : "Give two times between 00:00 and 24:00";
    }
    case "age":
      return all((age) => AGE.test(String(age))) ? null : "Give a time such as 30s, 5m or 2h";
  }
}

const SIGNALS = "request.principal.attr.signals";
const PASSKEY = `${SIGNALS}.signIn.method == "passkey"`;
const literal = (value: Value) => (typeof value === "string" ? `"${value}"` : String(value));
const list = (values: readonly Value[]) => `[${values.map(literal).join(", ")}]`;
function from(minutes: number): string {
  const [hour, minute] = [Math.floor(minutes / 60), minutes % 60];
  const at = `${SIGNALS}.local`;
  return minute === 0
    ? `${at}.hour >= ${hour}`
    : `(${at}.hour > ${hour} || ${at}.hour == ${hour} && ${at}.minute >= ${minute})`;
}
function before(minutes: number): string {
  const [hour, minute] = [Math.floor(minutes / 60), minutes % 60];
  const at = `${SIGNALS}.local`;
  return minute === 0
    ? `${at}.hour < ${hour}`
    : `(${at}.hour < ${hour} || ${at}.hour == ${hour} && ${at}.minute < ${minute})`;
}

/**
 * The one way the workspace writes a condition. Each form denies what is missing, null or of another
 * type. An exclusion also denies an empty text and values that say nothing: "greater than an empty
 * text" holds only for a text that is not empty, and only to a list can another list be added.
 */
export function writeCondition(
  selector: Pick<Selector, "kind" | "unknown">,
  condition: Condition,
): string {
  const problem = problemWith(selector, condition);
  if (problem) throw new Error(problem);
  const { selector: id, operator, values } = condition;
  const fact = `${SIGNALS}.${id}`;
  const [first = ""] = values;
  const each = (one: (value: Value) => string, operator: string) =>
    values.map(one).join(` ${operator} `);
  if (selector.kind === "proof") return "request.principal.attr.boundProof == true";
  if (selector.kind === "age") {
    const age = `timestamp(${SIGNALS}.now) - timestamp(${SIGNALS}.signIn.time) < duration(${literal(first)})`;
    return id === "signIn.passkeyAge" ? `${PASSKEY} && ${age}` : age;
  }
  if (selector.kind === "time") {
    const [start, end] = values.map(Number) as [number, number];
    if (start === 0) return before(end);
    if (end === DAY) return from(start);
    return `${from(start)} ${start < end ? "&&" : "||"} ${before(end)}`;
  }
  switch (operator) {
    case "is":
      return `${fact} == ${literal(first)}`;
    case "oneOf":
      return `${fact} in ${list(values)}`;
    case "isNot":
    case "noneOf": {
      const unknown = (selector.unknown ?? []).filter((value) => value && !values.includes(value));
      return `${fact} > "" && !(${fact} in ${list([...unknown, ...values])})`;
    }
    case "less":
      return `${fact} < ${first}`;
    case "atMost":
      return `${fact} <= ${first}`;
    case "more":
      return `${fact} > ${first}`;
    case "atLeast":
      return `${fact} >= ${first}`;
    case "between":
      return `${fact} >= ${first} && ${fact} <= ${values[1]}`;
    case "containsAny":
      return each((value) => `${literal(value)} in ${fact}`, "||");
    case "containsAll":
      return each((value) => `${literal(value)} in ${fact}`, "&&");
    case "containsNone":
      return each((value) => `!(${literal(value)} in ${fact} + [""])`, "&&");
    case "within":
      throw new Error("Only an age can be within");
  }
}

const NUMBER = String.raw`(?:- )?\d+`;
const TEXT = String.raw`"[^"]*"`;
const TEXTS = String.raw`\[ ${TEXT}(?: , ${TEXT})* \]`;
const H = String.raw`@signals\.local\.hour`;
const M = String.raw`@signals\.local\.minute`;
const shapes = {
  fact: new RegExp(
    String.raw`^@signals\.(\w+\.\w+) (?:(==|<=?|>=?) (${NUMBER}|true|false)|(==) (${TEXT})|(in) (${TEXTS}))$`,
  ),
  numbers: new RegExp(
    String.raw`^@signals\.(\w+\.\w+) >= (${NUMBER}) && @signals\.\1 <= (${NUMBER})$`,
  ),
  not: new RegExp(
    String.raw`^@signals\.(\w+\.\w+) > "" && ! \( @signals\.\1 (?:in (${TEXTS})|== (${TEXT})) \)$`,
  ),
  has: new RegExp(String.raw`^(${TEXT}) in @signals\.(\w+\.\w+)$`),
  hasNot: new RegExp(String.raw`^! \( (${TEXT}) in @signals\.(\w+\.\w+) \+ \[ "" \] \)$`),
  age: /^(@signals\.signIn\.method == "passkey" && )?timestamp \( @signals\.now \) - timestamp \( @signals\.signIn\.time \) < duration \( "([^"]*)" \)$/,
  days: /^@signals\.local\.weekday (?:in \[ ([1-7](?: , [1-7])*) \]|(==|<=?|>=?) (\d))$/,
  hour: new RegExp(`^${H} (==|<=?|>=?) (\\d+)$`),
  from: new RegExp(`^\\( ${H} > (\\d+) \\|\\| ${H} == (\\d+) && ${M} >= (\\d+) \\)$`),
  before: new RegExp(`^\\( ${H} < (\\d+) \\|\\| ${H} == (\\d+) && ${M} < (\\d+) \\)$`),
};
const numberOf = (text: string) => Number(text.replace(" ", ""));
const textsIn = (text = "") => [...text.matchAll(/"([^"]*)"/g)].map(([, value = ""]) => value);
const fits = (sign: string, value: number, limit: number) =>
  sign === "=="
    ? value === limit
    : sign.startsWith("<")
      ? value < limit || (sign === "<=" && value === limit)
      : value > limit || (sign === ">=" && value === limit);

/** The minutes of a day in which this holds, from and before. */
function span(text: string): [number, number] | null {
  const [, sign, hour] = shapes.hour.exec(text) ?? [];
  if (sign) {
    const hours = Array.from({ length: 24 }, (_, at) => at).filter((at) =>
      fits(sign, at, Number(hour)),
    );
    const [first] = hours;
    // Always or never true is hardly what the author meant.
    if (first === undefined || hours.length === 24 || Number(hour) > 23) return null;
    return [first * 60, (first + hours.length) * 60];
  }
  for (const side of ["from", "before"] as const) {
    const [, hour, same, minute] = shapes[side].exec(text) ?? [];
    const at = Number(hour) * 60 + Number(minute);
    // From or before the first minute is always or never true.
    if (hour !== undefined && hour === same && at > 0 && at < DAY && Number(minute) < 60)
      return side === "from" ? [at, DAY] : [0, at];
  }
  return null;
}
function readTime(text: string): Condition | null {
  const between = (start: number, end: number): Condition => ({
    selector: "local.time",
    operator: "between",
    values: [start, end],
  });
  // Brackets around all of it are gone here.
  const one = span(text) ?? span(`( ${text} )`);
  if (one) return between(...one);
  // The operator between both sides is the only one outside brackets.
  const [, left = "", operator, right = ""] =
    /^(@\S+ \S+ \d+|\( [^()]* \)) (&&|\|\|) (@\S+ \S+ \d+|\( [^()]* \))$/.exec(text) ?? [];
  const [start, end] = [span(left), span(right)];
  if (!start || !end || start[1] !== DAY || end[0] !== 0) return null;
  // Always or never true.
  if (start[0] === end[1]) return null;
  const isOverNight = start[0] > end[1];
  return isOverNight === (operator === "||") ? between(start[0], end[1]) : null;
}

/**
 * Reads what writeCondition writes, and a few other spellings of the same. The text is as in
 * explain.ts: "@signals" for the signals, one space between all parts and texts in double quotes.
 */
export function readCondition(text: string, selectors: readonly Selector[]): Condition | null {
  if (text === "@boundProof == true")
    return { selector: "boundProof", operator: "is", values: [true] };
  const age = shapes.age.exec(text);
  if (age)
    return AGE.test(age[2] ?? "")
      ? {
          selector: age[1] ? "signIn.passkeyAge" : "signIn.age",
          operator: "within",
          values: [age[2] ?? ""],
        }
      : null;
  const days = shapes.days.exec(text);
  if (days) {
    const [, some, sign = "", limit] = days;
    const values = some
      ? some.split(" , ").map(Number)
      : [1, 2, 3, 4, 5, 6, 7].filter((day) => fits(sign, day, Number(limit)));
    return values.length > 0 && values.length < 7 && isUnique(values)
      ? { selector: "local.weekday", operator: "oneOf", values }
      : null;
  }
  const time = readTime(text);
  if (time) return time;

  const ofSource = (id: string, operator: Operator, values: Value[]): Condition | null => {
    const [source = ""] = id.split(".");
    if (["now", "local"].includes(source) || (source === "signIn" && id !== "signIn.method"))
      return null;
    const condition = { selector: id, operator, values };
    const declared = selectors.find((one) => one.id === id);
    // What nothing declares is taken as it is written. Its type says what it is about.
    const kinds: Kind[] = declared ? [declared.kind] : ["text", "number", "boolean", "texts"];
    return kinds.some((kind) => problemWith({ kind }, condition) === null) ? condition : null;
  };
  const fact = shapes.fact.exec(text);
  if (fact) {
    const [, id = "", sign = "", value = "", , one, , some] = fact;
    if (one !== undefined) return ofSource(id, "is", textsIn(one));
    if (some !== undefined) return ofSource(id, "oneOf", textsIn(some));
    if (value === "true" || value === "false")
      return sign === "==" ? ofSource(id, "is", [value === "true"]) : null;
    const operators = { "==": "is", "<": "less", "<=": "atMost", ">": "more", ">=": "atLeast" };
    return ofSource(id, operators[sign as "=="] as Operator, [numberOf(value)]);
  }
  const numbers = shapes.numbers.exec(text);
  if (numbers)
    return ofSource(
      numbers[1] ?? "",
      "between",
      numbers.slice(2).map((one) => numberOf(one ?? "")),
    );
  const not = shapes.not.exec(text);
  if (not) {
    const [, id = ""] = not;
    const all = textsIn(not[2] ?? not[3]);
    const unknown = selectors.find((one) => one.id === id)?.unknown ?? [];
    // Without all of them it lets in what says nothing, so it is not the same.
    if (unknown.some((value) => !all.includes(value))) return null;
    // If nothing but those are excluded, they are what it is about.
    const wanted = all.filter((value) => !unknown.includes(value));
    const values = wanted.length > 0 ? wanted : all;
    return ofSource(id, values.length === 1 ? "isNot" : "noneOf", values);
  }
  for (const [operator, shape, joined] of [
    ["containsNone", shapes.hasNot, " && "],
    ["containsAny", shapes.has, " || "],
    ["containsAll", shapes.has, " && "],
  ] as const) {
    // Not at one inside a text.
    const parts = (text.match(/"[^"]*"|[^"]/g) ?? [])
      .map((part) => (part.startsWith('"') ? part : part === joined[1] ? "\0" : part))
      .join("")
      .split(" \0\0 ")
      .map((part) => shape.exec(part));
    const [, , id = ""] = parts[0] ?? [];
    if (parts.every((part) => part?.[2] === id))
      return ofSource(
        id,
        operator,
        parts.flatMap((part) => textsIn(part?.[1])),
      );
  }
  return null;
}

const DAYS = ["", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const UNITS: Record<string, string> = { s: "second", m: "minute", h: "hour" };
const clock = (minutes: number) =>
  [Math.floor(minutes / 60), minutes % 60].map((part) => String(part).padStart(2, "0")).join(":");
const alternatives = (words: string[], last = "or") =>
  words.length < 2 ? (words[0] ?? "") : `${words.slice(0, -1).join(", ")} ${last} ${words.at(-1)}`;

/** One sentence, the same in the portal and in the workspace. */
export function conditionWords(condition: Condition, selectors: readonly Selector[]): string {
  const { selector: id, operator, values } = condition;
  const selector = selectors.find((one) => one.id === id);
  const name = selector?.name ?? id;
  const [first, second] = values;
  const word = (value: Value) => {
    if (typeof value === "boolean") return value ? "yes" : "no";
    const known = selector?.values;
    return known && Object.hasOwn(known, value)
      ? (known[value] ?? "")
      : typeof value === "string"
        ? `"${value}"`
        : String(value);
  };
  const some = (last?: string) => alternatives(values.map(word), last);
  if (operator === "within") {
    const [, count, unit = ""] = AGE.exec(String(first)) ?? [];
    return `${name} within the last ${count} ${UNITS[unit]}${count === "1" ? "" : "s"}`;
  }
  if (id === "boundProof") return "A passkey check for exactly this operation";
  if (id === "local.weekday") {
    const days = values.map(Number).sort((a, b) => a - b);
    const isRun = days.length > 2 && days.every((day, at) => day === Number(days[0]) + at);
    return isRun
      ? `${DAYS[Number(days[0])]} to ${DAYS[Number(days.at(-1))]}`
      : alternatives(days.map((day) => DAYS[day] ?? ""));
  }
  if (id === "local.time") {
    const [start, end] = [Number(first), Number(second)];
    if (start === 0) return `Before ${clock(end)}`;
    return end === DAY ? `${clock(start)} or later` : `From ${clock(start)} to ${clock(end)}`;
  }
  switch (operator) {
    case "is":
    case "oneOf":
      return `${name} is ${some()}`;
    case "isNot":
    case "noneOf":
      return `${name} is known, and not ${some()}`;
    case "less":
      return `${name} is less than ${first}`;
    case "atMost":
      return `${name} is at most ${first}`;
    case "more":
      return `${name} is more than ${first}`;
    case "atLeast":
      return `${name} is at least ${first}`;
    case "between":
      return `${name} is from ${first} to ${second}`;
    case "containsAny":
      return values.length === 1 ? `${name} has ${some()}` : `${name} has any of ${some()}`;
    case "containsAll":
      return `${name} has all of ${some("and")}`;
    case "containsNone":
      return values.length === 1
        ? `${name} is known, and lacks ${some()}`
        : `${name} is known, and has none of ${some()}`;
  }
}

/** The text that readCondition takes. Null if a text has a quote in it, which then has two meanings. */
export function plainText(
  tokens: readonly Token[],
  resolve: (path: string) => string,
): string | null {
  const parts = tokens.map(({ type, value }) =>
    type === "text" ? `"${value}"` : type === "path" ? resolve(value) : value,
  );
  return tokens.some(({ type, value }) => type === "text" && value.includes('"'))
    ? null
    : parts.join(" ");
}
