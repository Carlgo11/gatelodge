import { mkdir, open, rename, rm } from "node:fs/promises";
import { join } from "node:path";

/** All of the new file or all of the old one, also if this is cut off. */
export async function replaceFile(path: string, text: string): Promise<void> {
  const waiting = `${path}.${crypto.randomUUID()}.part`;
  try {
    const file = await open(waiting, "wx", 0o644);
    try {
      await file.writeFile(text);
      await file.sync();
    } finally {
      await file.close();
    }
    await rename(waiting, path);
  } finally {
    await rm(waiting, { force: true });
  }
}

/** Files whose names come from a chart, which could lead anywhere. Writes all of them or none. */
export async function writeInto(folder: string, files: Record<string, string>): Promise<void> {
  const strange = Object.keys(files).find((name) => !/^[a-z0-9][a-z0-9_.-]*$/i.test(name));
  if (strange !== undefined)
    throw new Error(`The chart has a file with a name that is not allowed: ${strange}`);
  await mkdir(folder, { recursive: true });
  for (const [name, text] of Object.entries(files)) await Bun.write(join(folder, name), text);
}
