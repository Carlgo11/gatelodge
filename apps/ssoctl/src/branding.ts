import { mkdir, mkdtemp, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { LARGEST_LOGO } from "../../iam/src/check-settings.ts";
import { defused } from "../../iam/src/plain.ts";
import { brandingSchema, loadBrand } from "../../iam/src/web/branding.ts";
import { replaceFile } from "./files.ts";
import { type Finding, fine, type Outcome, wrong } from "./findings.ts";
import { GENERATED, type Installation, readInstallation } from "./folder.ts";
import { writePreview } from "./preview.ts";
import { EXIT, Stop } from "./terminal.ts";

const CHECK = "Your logo";

/** The one image with this name in the folder, and its kind. */
async function findImage(folder: string, image: string, kinds: string[]) {
  const names = await readdir(join(folder, "branding")).catch(() => []);
  const [name, ...more] = names.filter((one) => one.startsWith(`${image}.`)).sort();
  if (!name) return null;
  const found = `branding/ has more than one ${image}: ${[name, ...more].join(", ")}`;
  if (more.length > 0) throw new Stop(EXIT.wrong, [found]);
  const type = kinds.find((kind) => name === `${image}.${kind}`);
  const allowed = `${kinds
    .slice(0, -1)
    .map((kind) => `.${kind}`)
    .join(", ")} or .${kinds.at(-1)}`;
  if (!type) throw new Stop(EXIT.wrong, [`branding/${name} must be a ${allowed} file`]);
  return { type, name, path: resolve(folder, "branding", name) };
}
const LOGO_KINDS = ["png", "webp", "svg"];

interface Logo {
  type: string;
  data: string;
}
async function readLogo(folder: string, image: string): Promise<Logo | null> {
  const found = await findImage(folder, image, LOGO_KINDS);
  if (!found) return null;
  // As the service will read it, so that both accept the same files.
  const { logo } = await loadBrand(brandingSchema.parse({ logoFile: found.path })).catch(() => {
    throw new Stop(EXIT.wrong, [`branding/${found.name} is not the kind of image its name says`]);
  });
  if (!logo || logo.body.length > LARGEST_LOGO)
    throw new Stop(EXIT.wrong, [`branding/${found.name} is larger than 96 KB`]);
  return { type: found.type, data: Buffer.from(logo.body).toString("base64") };
}
/** As settings they have to fit into what Kubernetes accepts as a note on a resource. */
async function readLogos(folder: string): Promise<{ logo?: Logo; logoDark?: Logo }> {
  const logo = await readLogo(folder, "logo");
  const logoDark = await readLogo(folder, "logo-dark");
  if (!logo && logoDark)
    throw new Stop(EXIT.wrong, ["branding/ has a logo-dark, but no logo for light pages"]);
  const size = [logo, logoDark].reduce(
    (sum, one) => sum + Buffer.byteLength(one?.data ?? "", "base64"),
    0,
  );
  if (size > LARGEST_LOGO)
    throw new Stop(EXIT.wrong, ["The two logos in branding/ are larger than 96 KB together"]);
  return { ...(logo ? { logo } : {}), ...(logoDark ? { logoDark } : {}) };
}

export async function brandingIsCurrent(installation: Installation): Promise<Finding[]> {
  const packed = installation.files.find(({ name }) => name === GENERATED.branding)?.values;
  try {
    const logos = await readLogos(installation.folder);
    if (!logos.logo && !packed) return [];
    if (Bun.deepEquals(packed, { branding: logos }))
      return [fine(CHECK, `${GENERATED.branding} is what branding/ gives`)];
    const why = logos.logo ? "is out of date or missing" : "has a logo, but branding/ does not";
    return [wrong(CHECK, `${GENERATED.branding} ${why}. Run ssoctl branding pack`)];
  } catch (error) {
    return [wrong(CHECK, (error as Error).message)];
  }
}

export async function pack(folder: string): Promise<Outcome> {
  await readInstallation(folder);
  const logos = await readLogos(folder);
  if (!logos.logo)
    throw new Stop(EXIT.wrong, [
      `There is no branding/logo.png, logo.webp or logo.svg. To go without one, delete ${GENERATED.branding}`,
    ]);
  const text = [
    "# Made by ssoctl branding pack from the folder branding. Do not edit it.",
    "branding:",
    ...Object.entries(logos).flatMap(([name, { type, data }]) => [
      `  ${name}:`,
      `    type: ${type}`,
      `    data: ${data}`,
    ]),
    "",
  ].join("\n");
  await mkdir(join(folder, "generated"), { recursive: true });
  await replaceFile(join(folder, GENERATED.branding), text);
  return {
    exit: EXIT.done,
    lines: [`Wrote ${GENERATED.branding}. Commit it together with branding/`],
    data: { file: GENERATED.branding, type: logos.logo.type },
  };
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
/** As Helm does it: a later file wins, one value at a time. */
const merged = (a: unknown, b: unknown): unknown =>
  isObject(a) && isObject(b)
    ? Object.entries(b).reduce(
        (all, [key, value]) => ({ ...all, [key]: merged(all[key], value) }),
        a,
      )
    : b;

/** Needs neither Helm nor a cluster, and leaves the folder of the installation alone. */
export async function preview(folder: string, profile?: string): Promise<Outcome> {
  const { files, findings } = await readInstallation(folder, profile);
  const [broken] = findings.filter(({ blocks }) => blocks);
  if (broken) throw new Stop(EXIT.wrong, [broken.message]);
  const given = files.reduce<unknown>(
    (all, { values }) => ("branding" in values ? merged(all, values.branding) : all),
    {},
  );
  // The images themselves come from branding/, so that they can be tried before they are packed.
  const {
    logo: _,
    logoDark: __,
    background: ___,
    icons: ____,
    ...settings
  } = isObject(given) ? given : {};
  const images = {
    logoFile: (await findImage(folder, "logo", LOGO_KINDS))?.path,
    logoDarkFile: (await findImage(folder, "logo-dark", LOGO_KINDS))?.path,
    backgroundFile: (await findImage(folder, "background", ["webp", "png"]))?.path,
  };
  const result = brandingSchema.safeParse({ ...settings, ...images });
  if (!result.success)
    throw new Stop(
      EXIT.wrong,
      result.error.issues.map(({ path, message }) =>
        defused(`branding.${path.join(".")}: ${message}`),
      ),
    );
  const place = await mkdtemp(join(tmpdir(), "gatelodge-preview-"));
  const problems = await writePreview(result.data, place).catch((error: Error) => {
    throw new Stop(EXIT.wrong, [error.message]);
  });
  if (problems.length > 0) throw new Stop(EXIT.wrong, problems);
  const page = join(place, "index.html");
  return {
    exit: EXIT.done,
    lines: [`Open ${page} in a browser. Delete the folder when you are done`],
    data: { file: page },
  };
}
