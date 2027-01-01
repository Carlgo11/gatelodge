import { PORTAL_CLIENT } from "./config.ts";
import { tokensOf } from "./expression.ts";
import { defused, isPlain } from "./plain.ts";
import type { PolicyCatalog } from "./policy-catalog.ts";
import type { Match, policyFile } from "./policy-format.ts";

// A policy can rely only on facts that are named here. It never learns who the person is or what a
// resource's ID is, and it uses the time IAM sends. Everything that is not known is refused, because
// Cerbos knows many ways to reach the rest.

type Name = "application" | "key";
type Part =
  | { type: "and" | "or" | "not"; of: Part[] }
  /** A name from the catalog next to the texts it is compared with. */
  | { type: "test"; name: Name; not: boolean; values: string[] }
  | { type: "name"; name: Name }
  | { type: "text" | "texts"; values: string[] }
  | { type: "value" };
const VALUE: Part = { type: "value" };

const NOW = "request.principal.attr.signals.now";
const FUNCTIONS = ["timestamp", "duration"];
/** The whole of what IAM sends, in both spellings, apart from the names. */
const FACT =
  /^(?:(?:request\.principal|P)\.attr\.(?:actionsHere|boundProof|signals(?:\.\w+)*)|(?:request\.resource|R)\.kind)$/;
const NAME = /^(?:request\.resource|R)\.attr\.(application|key)$/;
const VARIABLE = /^(?:V|variables)\.(\w+)(?:\.\w+)*$/;
const MAX_BRACKETS = 40;

const holdsName = (part: Part): boolean =>
  part.type === "name" || part.type === "test" || ("of" in part && part.of.some(holdsName));
function withoutName(part: Part): Part {
  if (holdsName(part))
    throw new Error(
      `application and key can only be compared directly, such as request.resource.attr.application == "name", or with != or in and texts`,
    );
  return VALUE;
}
/** A name is not true or false by itself. */
const condition = (part: Part) => (part.type === "name" ? withoutName(part) : part);

/** Reads all of an expression. A form that is not here is refused. */
function read(source: string, variables: ReadonlySet<string>): Part {
  const tokens = isPlain(source.replace(/[\t\r\n]/g, "")) ? tokensOf(source) : null;
  if (!tokens || tokens.length === 0)
    throw new Error(
      "It is written in a way that is not supported, such as an escape, a comment, a name in backticks, a condition with ? or more than 2000 characters",
    );
  let at = 0;
  let brackets = 0;
  const unexpected = () => {
    const token = tokens[at];
    return new Error(
      token ? `Unexpected ${source.slice(token.start, token.end)}` : "Unexpected end",
    );
  };
  /** The next token, if it is one of these and not a text that looks like it. */
  const take = (...wanted: string[]): string | undefined => {
    const token = tokens[at];
    if (!token || token.type === "text" || !wanted.includes(token.value)) return;
    at++;
    return token.value;
  };
  const close = (bracket: string) => {
    if (!take(bracket)) throw unexpected();
    brackets--;
  };
  const inside = (): Part => {
    if (++brackets > MAX_BRACKETS) throw new Error("It has too many brackets inside each other");
    const part = or();
    close(")");
    return part;
  };

  const chain = (operator: string, type: "and" | "or", next: () => Part) => (): Part => {
    const first = next();
    const of = [first];
    while (take(operator)) of.push(next());
    return of.length === 1 ? first : { type, of: of.map(condition) };
  };
  const relation = (): Part => {
    const left = sum();
    const operator = take("==", "!=", "<", "<=", ">", ">=", "in");
    if (!operator) return left;
    const right = sum();
    if (left.type === "name" && right.type === (operator === "in" ? "texts" : "text"))
      if (["==", "!=", "in"].includes(operator))
        return { type: "test", name: left.name, not: operator === "!=", values: right.values };
    withoutName(left);
    return withoutName(right);
  };
  const and = chain("&&", "and", relation);
  const or = chain("||", "or", and);
  const sum = (): Part => {
    let left = unary();
    while (take("+", "-")) {
      withoutName(left);
      left = withoutName(unary());
    }
    return left;
  };
  const unary = (): Part => {
    if (take("!")) return { type: "not", of: [condition(operand())] };
    return take("-") ? withoutName(operand()) : operand();
  };
  const operand = (): Part => {
    if (take("(")) return inside();
    if (take("[")) return list();
    const token = tokens[at];
    if (!token || token.type === "sign") throw unexpected();
    at++;
    if (token.type === "text") return { type: "text", values: [token.value] };
    if (token.type === "number" || ["true", "false"].includes(token.value)) return VALUE;
    if (take("(")) {
      requireFunction(token.value);
      return withoutName(inside());
    }
    return fact(token.value, variables);
  };
  /** Fixed values only, so that no fact goes somewhere else in one. */
  const list = (): Part => {
    const values: string[] = [];
    let texts = true;
    do {
      const token = tokens[at];
      const isText = token?.type === "text";
      if (!isText && token?.type !== "number" && !["true", "false"].includes(token?.value ?? ""))
        throw unexpected();
      at++;
      if (isText) values.push(token.value);
      else texts = false;
    } while (take(","));
    if (!take("]")) throw unexpected();
    return texts ? { type: "texts", values } : VALUE;
  };

  const whole = or();
  if (at < tokens.length) throw unexpected();
  return condition(whole);
}
const useTime = (path: string) =>
  /(^|\.)(now|timeSince)$/.test(path) ? `. For the time use ${NOW}` : "";
function requireFunction(path: string): void {
  if (!FUNCTIONS.includes(path))
    throw new Error(
      `The only functions are ${FUNCTIONS.join(" and ")}, not ${path}${useTime(path)}`,
    );
}
function fact(path: string, variables: ReadonlySet<string>): Part {
  const name = NAME.exec(path)?.[1];
  if (name) return { type: "name", name: name as Name };
  const variable = VARIABLE.exec(path)?.[1];
  if (variable && !variables.has(variable))
    throw new Error(`There is no variable ${variable} in this file or in one it imports`);
  if (!variable && !FACT.test(path))
    throw new Error(
      `${path} is not a fact a policy can use. Those are actionsHere, boundProof and signals in request.principal.attr, kind in request.resource, and application and key in request.resource.attr. Access for one person belongs in a grant`,
    );
  return VALUE;
}

/** Runs a check of one expression, and says where it was if that fails. */
function about<T>(file: string, source: string, check: () => T): T {
  try {
    return check();
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    throw new Error(`${file}: ${error.message}. In: ${defused(source.slice(0, 200))}`);
  }
}
const partOf = (match: Match, one: (expression: string) => Part): Part => {
  if ("expr" in match) return one(match.expr);
  const [type, { of }] =
    "all" in match ? (["and", match.all] as const) : (["or", match.any] as const);
  return { type, of: of.map((inner) => partOf(inner, one)) };
};

/** The applications of which one is certain where this holds. None if it can hold in any. */
function applicationsIn(part: Part): string[] {
  if (part.type === "test") return part.name === "application" && !part.not ? part.values : [];
  if (part.type === "and") return part.of.flatMap(applicationsIn);
  const each = part.type === "or" ? part.of.map(applicationsIn) : [];
  return each.every((names) => names.length > 0) ? each.flat() : [];
}
/**
 * A misspelt name in != would allow silently, so each has to exist. A key is unique only in one
 * application and kind, so it counts only together with its application.
 */
function requireNames(
  part: Part,
  kind: string,
  keys: ReadonlyMap<string, ReadonlySet<string>>,
  around: string[] = [],
): void {
  if (part.type === "test")
    for (const value of part.values) {
      if (part.name === "application") {
        if (!keys.has(value))
          throw new Error(
            `There is no application "${value}" in the catalog. If it is being removed, first take it out of the policies`,
          );
      } else if (around.length === 0)
        throw new Error(
          `A rule for the key "${value}" has to name its application too, with == or in, and joined by && or all`,
        );
      else if (!around.some((application) => keys.get(application)?.has(value)))
        throw new Error(`There is no ${kind} "${value}" in ${around.join(" or ")}`);
    }
  if (!("of" in part)) return;
  const here = part.type === "and" ? [...around, ...applicationsIn(part)] : around;
  for (const inner of part.of) requireNames(inner, kind, keys, here);
}

/** Every expression in these files uses only known facts, and names only what is in the catalog. */
export function requireKnownFacts(
  files: { name: string; policy: ReturnType<typeof policyFile> }[],
  catalog: PolicyCatalog,
): void {
  const exported = new Map<string, string[]>();
  for (const { policy } of files)
    if ("exportVariables" in policy) {
      const { name, definitions } = policy.exportVariables;
      exported.set(name, [...(exported.get(name) ?? []), ...Object.keys(definitions)]);
    }
  for (const { name: file, policy } of files) {
    const { local = {}, import: imports = [] } =
      "exportVariables" in policy
        ? { local: policy.exportVariables.definitions }
        : (policy.resourcePolicy.variables ?? {});
    const variables = new Set([
      ...Object.keys(local),
      ...imports.flatMap((name) => exported.get(name) ?? []),
    ]);
    for (const source of Object.values(local))
      about(file, source, () => {
        if (holdsName(read(source, variables)))
          throw new Error("application and key belong in the rule itself, not in a variable");
      });
    if ("exportVariables" in policy) continue;
    const { resource: kind, rules } = policy.resourcePolicy;
    const keys = new Map<string, Set<string>>();
    for (const { clientId, resources } of [{ clientId: PORTAL_CLIENT, resources: [] }, ...catalog])
      keys.set(
        clientId,
        // Every application is a resource of the kind application, which the catalog leaves out.
        new Set(
          kind === "application"
            ? ["self"]
            : resources.filter((entry) => entry.kind === kind).map(({ key }) => key),
        ),
      );
    for (const { condition: given } of rules) {
      if (!given) continue;
      const whole = partOf(given.match, (expression) =>
        about(file, expression, () => read(expression, variables)),
      );
      about(file, JSON.stringify(given.match), () => requireNames(whole, kind, keys));
    }
  }
}
