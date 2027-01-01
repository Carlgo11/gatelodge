import { z } from "zod";
import { SELECTORS, type Selector, selectorsOf } from "./selectors.ts";
import type { SignalSource } from "./signals.ts";

const catalog = z.array(
  z.object({
    clientId: z.string(),
    resources: z.array(z.object({ kind: z.string(), key: z.string() })),
    actions: z.record(z.string(), z.array(z.string())),
  }),
);
/** The names policies may use, from the reviewed file the applications are registered with. */
export type PolicyCatalog = z.infer<typeof catalog>;
export async function readCatalog(path: string): Promise<PolicyCatalog> {
  try {
    const all: unknown = await Bun.file(path).json();
    // Removed applications hold little more than their name. For policies they no longer exist.
    return catalog.parse(Array.isArray(all) ? all.filter((one) => one?.state !== "removed") : all);
  } catch (error) {
    // A message about broken JSON would quote the file, which could be another one by mistake.
    const why = error instanceof z.ZodError ? z.prettifyError(error) : "missing or not valid JSON";
    throw new Error(`The catalog of applications ${path} can't be used: ${why}`);
  }
}

const selector = z.strictObject({
  id: z.string().regex(/^[a-z][A-Za-z0-9]{0,31}\.[a-z][A-Za-z0-9]{0,31}$/),
  kind: z.enum(["text", "number", "boolean", "texts"]),
  name: z.string(),
  hint: z.string().optional(),
  provider: z.string(),
  maxAgeSeconds: z.number(),
  optional: z.boolean().optional(),
  values: z.record(z.string(), z.string()).optional(),
  unknown: z.array(z.string()).optional(),
});
const described = z.strictObject({
  gatelodge: z.literal("policy catalog 1"),
  /** For the hours and days in rules. */
  timeZone: z.string(),
  applications: catalog,
  signals: z.array(selector),
});
/** What conditions can be about in one installation. It names no person, group or grant. */
export interface Catalog {
  applications: PolicyCatalog;
  selectors: readonly Selector[];
  timeZone: string;
  /** Of the text, so that an export can say which one it was made with. */
  digest: string;
}
/** For the policy workspace, which has no connection to this service. */
export const describeCatalog = (
  applications: PolicyCatalog,
  sources: readonly Omit<SignalSource, "read">[],
  timeZone: string,
): string =>
  `${JSON.stringify(
    described.parse({
      gatelodge: "policy catalog 1",
      timeZone,
      applications,
      signals: selectorsOf(sources).slice(SELECTORS.length),
    }),
    null,
    2,
  )}\n`;
export function parseCatalog(text: string): Catalog {
  const { applications, signals, timeZone } = described.parse(JSON.parse(text));
  const ids = signals.map(({ id }) => id);
  if (new Set(ids).size !== ids.length) throw new Error("A signal is there twice");
  return {
    applications,
    selectors: [...SELECTORS, ...(signals as Selector[])],
    timeZone,
    digest: new Bun.CryptoHasher("sha256").update(text).digest("hex"),
  };
}
