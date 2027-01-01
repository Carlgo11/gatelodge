import { z } from "zod";

// What a policy file may hold. Cerbos knows more, also under second names such as derived_roles. All
// of that is refused, because nobody has shown that it keeps the promises below. Wildcards are not
// names. Nor is what looks like a number, because Cerbos reads 1_0 without quotes as 10.
const name = z.string().regex(/^[A-Za-z][\w.:/-]{0,127}$/);
const names = z.array(name).min(1);
const expression = z.string().regex(/^(?!\s*[-+]?\.?\d[\w.]*\s*$)/);
const variables = z.strictObject({
  import: z.array(name).optional(),
  local: z.record(z.string(), expression).optional(),
});
export type Match = { expr: string } | { all: { of: Match[] } } | { any: { of: Match[] } };
const match: z.ZodType<Match> = z.lazy(() => {
  const list = z.strictObject({ of: z.array(match).min(1) });
  return z.union([
    z.strictObject({ expr: expression }),
    z.strictObject({ all: list }),
    z.strictObject({ any: list }),
  ]);
});
const apiVersion = z.literal("api.cerbos.dev/v1");
const rules = z.strictObject({
  apiVersion,
  resourcePolicy: z.strictObject({
    version: name,
    resource: name,
    variables: variables.optional(),
    rules: z.array(
      z.strictObject({
        actions: names,
        effect: z.literal("EFFECT_ALLOW"),
        // The only one IAM sends.
        roles: z.array(z.literal("authenticated")).length(1),
        condition: z.strictObject({ match }).optional(),
      }),
    ),
  }),
});
const shared = z.strictObject({
  apiVersion,
  exportVariables: z.strictObject({ name, definitions: z.record(z.string(), expression) }),
});
/** Rules or shared variables, or an error. */
export const policyFile = (value: unknown): z.infer<typeof rules> | z.infer<typeof shared> =>
  typeof value === "object" && value !== null && "exportVariables" in value
    ? shared.parse(value)
    : rules.parse(value);

/**
 * A rule that cannot be evaluated is skipped. For one that denies, a missing signal would then let
 * people in. So rules only say what is allowed, and everything else is denied. "none" and "has" turn
 * a missing signal into a match, so they are refused too. Other ways to write that remain possible,
 * and only a test without signals finds them.
 */
export function requireAllowOnly(name: string, value: unknown): void {
  if (typeof value === "string" && /\bhas\s*\(/.test(value))
    throw new Error(`${name}: has() would allow what is unknown`);
  if (typeof value !== "object" || value === null) return;
  for (const [key, inner] of Object.entries(value)) {
    if (key === "effect" && inner !== "EFFECT_ALLOW")
      throw new Error(`${name}: rules may use only EFFECT_ALLOW`);
    if (key === "none") throw new Error(`${name}: none would allow what is unknown`);
    requireAllowOnly(name, inner);
  }
}

/** What a condition means: a group of one is that one, and equal groups inside each other are one. */
function meaningOf(match: unknown, texts: string[]): unknown {
  if (typeof match !== "object" || match === null) return match;
  const [[kind = "", value] = []] = Object.entries(match);
  const of: unknown = value?.of;
  if (!Array.isArray(of)) {
    texts.push(JSON.stringify(value ?? null).replaceAll(/\\[nrt]|\s/g, ""));
    // Its place says which one it is.
    return texts.length;
  }
  const parts = of.flatMap((part) => {
    const meaning = meaningOf(part, texts);
    return Array.isArray(meaning) && meaning[0] === kind ? meaning.slice(1) : [meaning];
  });
  return parts.length === 1 ? parts[0] : [kind, ...parts];
}
/**
 * Cerbos from 0.52.0 to 0.58.0 uses one condition for two rules if they list the same expressions in
 * the same order, however these are grouped. Which one can change with every start, so a strict rule
 * could allow what a lax one does. tests/cerbos keeps the fault on record. This refuses more than was
 * seen to go wrong, such as rules for different actions, to be safe.
 */
export function requireOneMeaning(
  name: string,
  value: unknown,
  seen: Map<string, { name: string; meaning: string }>,
): void {
  if (typeof value !== "object" || value === null) return;
  for (const [key, inner] of Object.entries(value)) {
    if (key === "match") {
      const texts: string[] = [];
      const meaning = JSON.stringify(meaningOf(inner, texts));
      const list = JSON.stringify(texts);
      const other = seen.get(list);
      if (other && other.meaning !== meaning)
        throw new Error(
          `${name}: the same expressions as ${other.name}, grouped in another way. Put them in another order`,
        );
      seen.set(list, { name, meaning });
    }
    requireOneMeaning(name, inner, seen);
  }
}
