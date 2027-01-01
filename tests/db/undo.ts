import { join } from "node:path";

/** The statements that take a migration back, as its own comment gives them. */
export async function undoOf(name: string): Promise<string> {
  const text = await Bun.file(join(import.meta.dir, "../../migrations/iam", name)).text();
  const statements = text.split("\n").flatMap((line) => /^-- {3}(.+)$/.exec(line)?.[1] ?? []);
  if (statements.length === 0) throw new Error(`${name} does not say how to take it back`);
  return `${statements.join("\n")}\nDELETE FROM public.iam_migrations WHERE name = '${name}';`;
}

/** Takes back a migration and every later one, the newest first. */
export async function undoSince(name: string): Promise<{ sql: string; names: string[] }> {
  const all = [...new Bun.Glob("*.sql").scanSync(join(import.meta.dir, "../../migrations/iam"))];
  const names = all.sort().slice(all.indexOf(name));
  const statements = await Promise.all(names.toReversed().map(undoOf));
  return { sql: statements.join("\n"), names };
}
