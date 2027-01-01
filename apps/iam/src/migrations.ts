import { readdir } from "node:fs/promises";
import { join } from "node:path";

export interface Migration {
  name: string;
  sha256: string;
}
/** All of them, in the order in which they are made. */
export async function readMigrations(directory: string): Promise<(Migration & { text: string })[]> {
  const names = (await readdir(directory)).sort();
  const misnamed = names.find((name) => !/^\d{4}_[a-z0-9_]+\.sql$/.test(name));
  if (misnamed) throw new Error(`${misnamed}: file name must look like 0001_name.sql`);
  if (names.length === 0) throw new Error("no migrations found");
  return Promise.all(
    names.map(async (name) => {
      const text = await Bun.file(join(directory, name)).text();
      const sha256 = new Bun.CryptoHasher("sha256").update(text).digest("hex");
      return { name, sha256, text };
    }),
  );
}
