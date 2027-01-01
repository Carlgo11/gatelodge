import { z } from "zod";
import { isPlain } from "../../iam/src/plain.ts";
import { OPERATORS, type Operator } from "../../iam/src/selectors.ts";
import { question } from "./files.ts";
import type { Node } from "./rules.ts";
import type { Given, Work } from "./work.ts";

// What the page may send. Every request brings the whole draft, because the server keeps none.

export const MOST = { request: 2_000_000, files: 60, file: 200_000 } as const;
const files = z
  .array(
    z.strictObject({
      name: z.string().regex(/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}\.yaml$/),
      text: z.string().max(MOST.file),
    }),
  )
  .max(MOST.files)
  .refine((all) => new Set(all.map(({ name }) => name)).size === all.length);

const word = z.string().min(1).max(200);
const operators = [...new Set(Object.values(OPERATORS).flat())] as [Operator, ...Operator[]];
const condition = z.strictObject({
  selector: word,
  operator: z.enum(operators),
  values: z.array(z.union([z.string().max(1000), z.number(), z.boolean()])).max(300),
});
const node: z.ZodType<Node> = z.lazy(() =>
  z.discriminatedUnion("type", [
    z.strictObject({ type: z.enum(["all", "any"]), of: z.array(node).min(1).max(50) }),
    z.strictObject({ type: z.literal("condition"), condition }),
    z.strictObject({ type: z.literal("source"), expression: z.string().max(10_000) }),
  ]),
);
const names = z.array(word).min(1).max(300);
const rule = z.strictObject({
  place: z.strictObject({
    applications: z.strictObject({ not: z.boolean(), values: names }).exactOptional(),
    keys: names.exactOptional(),
  }),
  when: z.array(node).min(1).max(50),
});
const change = z.discriminatedUnion("type", [
  z.strictObject({
    type: z.literal("rules"),
    kind: word,
    action: word,
    rules: z.array(rule).max(50),
  }),
  z.strictObject({ type: z.literal("remove"), file: word, index: z.int().min(0) }),
]);
const own = z.strictObject({
  name: z.string().trim().min(1).max(200).refine(isPlain),
  question,
  expected: z.enum(["allow", "step_up", "deny"]),
});
export const requests = {
  read: z.strictObject({ files }),
  change: z.strictObject({ files, change }),
  check: z.strictObject({ files }),
  try: z.strictObject({ files, question }),
  compare: z.strictObject({ before: files, after: files }),
  pack: z.strictObject({ files, name: z.string().max(60) }),
  /** Without cases it only says which there are. */
  cases: z.strictObject({ files, own: z.array(own).max(500).exactOptional() }),
};

/** A few deep or wide ones would make the schema need far more than they are long. */
const MAX_DEPTH = 100;
const MAX_VALUES = 50_000;
function isSmall(value: unknown): boolean {
  let values = 0;
  const walk = (one: unknown, depth: number): boolean => {
    if (++values > MAX_VALUES || depth > MAX_DEPTH) return false;
    return (
      typeof one !== "object" || !one || Object.values(one).every((inner) => walk(inner, depth + 1))
    );
  };
  return walk(value, 0);
}
/** Null if it is not what the page sends. Only for a job, because this too can need much memory. */
export function readRequest(name: Work, text: string): Given | null {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return null;
  }
  const schema: z.ZodType<unknown> = requests[name];
  const read = isSmall(value) ? schema.safeParse(value) : undefined;
  return read?.success ? (read.data as Given) : null;
}
