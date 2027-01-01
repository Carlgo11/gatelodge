import { mkdir, readdir } from "node:fs/promises";
import { join, resolve } from "node:path";
import { brandingSchema, loadBrand } from "../../iam/src/web/branding.ts";
import { replaceFile } from "./files.ts";
import { type Finding, fine, type Outcome, wrong } from "./findings.ts";
import { GENERATED, type Installation, readInstallation } from "./folder.ts";
import { EXIT, Stop } from "./terminal.ts";

const CHECK = "Your logo";
/** As settings it has to fit into what Kubernetes accepts as a note on a resource. */
const LARGEST = 96 * 1024;

async function readLogo(folder: string): Promise<{ type: string; data: string } | null> {
  const names = await readdir(join(folder, "branding")).catch(() => []);
  const logos = names.filter((name) => /^logo\./.test(name));
  const [name, ...more] = logos;
  if (!name) return null;
  if (more.length > 0)
    throw new Stop(EXIT.wrong, [`branding/ has more than one logo: ${logos.sort().join(", ")}`]);
  const [, type] = /^logo\.(png|webp|svg)$/.exec(name) ?? [];
  if (!type) throw new Stop(EXIT.wrong, [`branding/${name} must be a .png, .webp or .svg file`]);
  const path = resolve(folder, "branding", name);
  // As the service will read it, so that both accept the same files.
  const { logo } = await loadBrand(brandingSchema.parse({ logoFile: path })).catch(() => {
    throw new Stop(EXIT.wrong, [`branding/${name} is not the kind of image its name says`]);
  });
  if (!logo || logo.body.length > LARGEST)
    throw new Stop(EXIT.wrong, [`branding/${name} is larger than 96 KB`]);
  return { type, data: Buffer.from(logo.body).toString("base64") };
}

export async function brandingIsCurrent(installation: Installation): Promise<Finding[]> {
  const packed = installation.files.find(({ name }) => name === GENERATED.branding)?.values;
  try {
    const logo = await readLogo(installation.folder);
    if (!logo && !packed) return [];
    if (Bun.deepEquals(packed, { branding: { logo } }))
      return [fine(CHECK, `${GENERATED.branding} is what branding/ gives`)];
    const why = logo ? "is out of date or missing" : "has a logo, but branding/ does not";
    return [wrong(CHECK, `${GENERATED.branding} ${why}. Run ssoctl branding pack`)];
  } catch (error) {
    return [wrong(CHECK, (error as Error).message)];
  }
}

export async function pack(folder: string): Promise<Outcome> {
  await readInstallation(folder);
  const logo = await readLogo(folder);
  if (!logo)
    throw new Stop(EXIT.wrong, [
      `There is no branding/logo.png, logo.webp or logo.svg. To go without one, delete ${GENERATED.branding}`,
    ]);
  const text = [
    "# Made by ssoctl branding pack from the folder branding. Do not edit it.",
    "branding:",
    "  logo:",
    `    type: ${logo.type}`,
    `    data: ${logo.data}`,
    "",
  ].join("\n");
  await mkdir(join(folder, "generated"), { recursive: true });
  await replaceFile(join(folder, GENERATED.branding), text);
  return {
    exit: EXIT.done,
    lines: [`Wrote ${GENERATED.branding}. Commit it together with branding/`],
    data: { file: GENERATED.branding, type: logo.type },
  };
}
