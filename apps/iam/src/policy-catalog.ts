import { z } from "zod";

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
