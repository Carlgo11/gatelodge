import { join } from "node:path";
import known from "simple-icons/icons.json" with { type: "json" };
import { z } from "zod";
import { contrast, type Image, readImage } from "./branding.ts";

/** A name of Simple Icons, or an image file. Never an address, because pages load nothing from other sites. */
const FILE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.(svg|png|webp)$/;
export const iconSchema = z
  .string()
  .refine(
    (icon) => /^[a-z0-9_]{1,100}$/.test(icon) || FILE.test(icon),
    "must be a name from simpleicons.org, such as grafana, or the name of an SVG, PNG or WebP file",
  );

const colors = new Map(known.map(({ slug, hex }) => [slug, `#${hex.toLowerCase()}`]));
/** Why this icon can't be shown, as far as the settings tell. */
export function iconProblem(icon: string, folder: string | undefined): string | null {
  if (!FILE.test(icon))
    return colors.has(icon) ? null : `${icon} is not in the Simple Icons of this version`;
  return folder ? null : "It names a file, so branding.icons has to say where the files are";
}

/** On the color of the brand, so that it can be seen on light and dark pages alike. */
async function draw(slug: string): Promise<Image> {
  const ground = colors.get(slug) ?? "";
  const file = Bun.file(new URL(import.meta.resolve(`simple-icons/icons/${slug}.svg`)));
  const [path] = /<path d="[^"]+"\/>/.exec(await file.text()) ?? [];
  if (!path) throw new Error(`${slug} can't be drawn`);
  // White is how most brands are known. The name stands beside it, so it need not be read like text.
  const ink = contrast("#ffffff", ground) >= 2.5 ? "#ffffff" : "#000000";
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" fill="${ground}"/><g fill="${ink}" transform="translate(5 5) scale(.5833)">${path}</g></svg>`;
  return { type: "image/svg+xml", body: new TextEncoder().encode(svg) };
}

interface Client {
  clientId: string;
  icon?: string | undefined;
}
/** By client ID. One that can't be used is left out, because no picture is worth a sign-in that does not start. */
export async function loadAppIcons(clients: readonly Client[], folder?: string) {
  const icons = new Map<string, Image>();
  const problems: string[] = [];
  for (const { clientId, icon } of clients) {
    if (!icon) continue;
    const setting = `applications.${clientId}.icon`;
    const problem = iconProblem(icon, folder);
    if (problem) problems.push(`${setting}: ${problem}`);
    else
      try {
        icons.set(
          clientId,
          folder && FILE.test(icon)
            ? await readImage(join(folder, icon), setting)
            : await draw(icon),
        );
      } catch (error) {
        problems.push((error as Error).message);
      }
  }
  return { icons, problems };
}
