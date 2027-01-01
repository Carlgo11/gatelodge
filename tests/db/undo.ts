import { join } from "node:path";

/** The statements that take a migration back, as its own comment gives them. */
export async function undoOf(name: string): Promise<string> {
  const text = await Bun.file(join(import.meta.dir, "../../migrations/iam", name)).text();
  const statements = text.split("\n").flatMap((line) => /^-- {3}(.+)$/.exec(line)?.[1] ?? []);
  if (statements.length === 0) throw new Error(`${name} does not say how to take it back`);
  return `${statements.join("\n")}\nDELETE FROM public.iam_migrations WHERE name = '${name}';`;
}
