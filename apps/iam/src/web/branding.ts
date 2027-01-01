import { z } from "zod";
// In the program of ssoctl there is no folder to read it from.
import projectIcon from "./icon.svg" with { type: "text" };

/**
 * How the pages look. Presentation only: nothing here changes who gets in. The sign-in pages and My apps
 * can look like the organization. Administration always looks like Gatelodge.
 */
const text = (max: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .regex(/^\P{C}*$/u, "must be plain text on one line");
const color = z
  .string()
  .regex(/^#[0-9a-f]{6}$/i, "must look like #1a2b3c")
  .toLowerCase();
const TYPES: Record<string, { type: string; matches: (head: Buffer) => boolean }> = {
  svg: { type: "image/svg+xml", matches: (head) => /<svg[\s>]/.test(head.toString("utf8")) },
  png: { type: "image/png", matches: (head) => head.toString("latin1", 1, 4) === "PNG" },
  webp: { type: "image/webp", matches: (head) => head.toString("latin1", 8, 12) === "WEBP" },
};
const LARGEST_LOGO = 256 * 1024;
const LARGEST_BACKGROUND = 700 * 1024;
/** This project. Whoever gives another name does not get its mark on the pages. */
export const PROJECT = "Gatelodge";

const appearance = z.enum(["auto", "light", "dark"]);
const backdrop = z.tuple([color, color, color]);
const logoFile = z
  .string()
  .regex(/^\/[^\0]*\.(svg|png|webp)$/, "must be an absolute path to an SVG, PNG or WebP file")
  .optional();

const settings = z.strictObject({
  /** Shown on every page, in the window title and as the logo's description. */
  name: text(60).default(PROJECT),
  logoFile,
  /** In place of the other one on dark pages. */
  logoDarkFile: logoFile,
  /** Behind the sign-in pages only. Elsewhere text lies directly on the ground. */
  backgroundFile: z
    .string()
    .regex(/^\/[^\0]*\.(png|webp)$/, "must be an absolute path to a PNG or WebP file")
    .optional(),
  /** Where the images are that applications name as their icon. */
  iconsFolder: z
    .string()
    .regex(/^\/[^\0]*$/, "must be an absolute path")
    .optional(),
  /** "auto" follows the visitor's device. */
  appearance: appearance.default("auto"),
  colors: z
    .strictObject({
      /** Buttons and links. Without it they are pale on dark and dark on light. */
      accent: color.optional(),
      /** The light behind the glass: top left, top right, bottom right. */
      backdrop: backdrop.default(["#3f6fa8", "#8a5674", "#3c8f96"]),
    })
    .prefault({}),
  messages: z
    .strictObject({
      signInTitle: text(60).default("Sign in"),
      signInMessage: text(280).optional(),
      /** Where to turn for help, at the bottom of every page. */
      help: text(280).default("Need help? Contact your administrator."),
    })
    .prefault({}),
  /** A link beside the text for help. Anyone can read these pages. */
  supportEmail: z.email().max(254).optional(),
  /** A small mark of Gatelodge at the foot of the sign-in pages. */
  attribution: z.boolean().default(true),
  /** My apps and My profile. What is missing comes from above. */
  apps: z
    .strictObject({
      /** Without it they look like Gatelodge. */
      branded: z.boolean().default(true),
      appearance: appearance.optional(),
      colors: z
        .strictObject({ accent: color.optional(), backdrop: backdrop.optional() })
        .prefault({}),
    })
    .prefault({}),
});
/** Two logos, or the one for every page. Dark pages alone would leave the others without. */
export const brandingSchema = settings.refine(
  ({ logoFile, logoDarkFile }) => !logoDarkFile || logoFile,
  { path: ["logoDarkFile"], message: "needs a logo for light pages too" },
);
type Branding = z.infer<typeof brandingSchema>;
type DeepReadonly<T> = T extends object ? { readonly [K in keyof T]: DeepReadonly<T[K]> } : T;

export interface Image {
  type: string;
  body: Uint8Array<ArrayBuffer>;
}
export interface Brand {
  /** Where the browser finds the files of this look. */
  at: string;
  name: string;
  appearance: Branding["appearance"];
  supportEmail: string | null;
  attribution: boolean;
  logoDark: Image | null;
  background: Image | null;
  messages: DeepReadonly<Branding["messages"]>;
  logo: Image | null;
  /** What the browser shows beside the title. */
  icon: Image;
  /** The stylesheet that carries the colors. Inline styles are not allowed on these pages. */
  css: string;
  /** Pairs of text and ground that the colors above produce, for checking. */
  readable: [text: string, ground: string][];
}

type Rgb = [number, number, number];
const rgb = (hex: string) =>
  [1, 3, 5].map((at) => Number.parseInt(hex.slice(at, at + 2), 16)) as Rgb;
const hexOf = (value: Rgb) =>
  `#${value.map((part) => Math.round(part).toString(16).padStart(2, "0")).join("")}`;
const mix = (from: string, to: string, share: number) => {
  const target = rgb(to);
  return hexOf(rgb(from).map((part, i) => part + ((target[i] ?? 0) - part) * share) as Rgb);
};
function luminance(hex: string): number {
  const [r, g, b] = rgb(hex).map((part) => {
    const share = part / 255;
    return share <= 0.04045 ? share / 12.92 : ((share + 0.055) / 1.055) ** 2.4;
  }) as Rgb;
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
/** The WCAG contrast ratio, from 1 to 21. */
export function contrast(a: string, b: string): number {
  const [low, high] = [luminance(a), luminance(b)].sort((x, y) => x - y) as [number, number];
  return (high + 0.05) / (low + 0.05);
}

/** The panes in app.css at their worst, with the least favorable color behind the glass. */
const WORST_PANE = { light: "#cccccc", dark: "#3d454b" };
const onColor = (ground: string) =>
  contrast("#ffffff", ground) >= contrast("#000000", ground) ? "#ffffff" : "#000000";
/** Moves the accent only as far as it must to be read as text on the pane. */
function legible(accent: string, scheme: "light" | "dark"): string {
  const towards = scheme === "light" ? "#000000" : "#ffffff";
  for (let share = 0; share < 1; share += 0.05) {
    const candidate = mix(accent, towards, share);
    if (contrast(candidate, WORST_PANE[scheme]) >= 4.5) return candidate;
  }
  return towards;
}

/** The type a logo is served as, or nothing if it is not the kind of image its name says. */
export function logoType(path: string, body: Uint8Array): string | undefined {
  const expected = TYPES[path.split(".").at(-1) ?? ""];
  return expected?.matches(Buffer.from(body.subarray(0, 2048))) ? expected.type : undefined;
}
export async function readImage(
  path: string,
  setting: string,
  most = LARGEST_LOGO,
): Promise<Image> {
  const file = Bun.file(path);
  if (!(await file.exists()) || file.size > most)
    throw new Error(`${setting} must be a readable image of at most ${most / 1024} KB`);
  const body = new Uint8Array(await file.arrayBuffer());
  const type = logoType(path, body);
  if (!type) throw new Error(`${setting} does not contain the kind of image its name says`);
  return { type, body };
}

export async function loadBrand(branding: DeepReadonly<Branding>, at = "/assets"): Promise<Brand> {
  const { name, messages, colors, appearance, logoFile, logoDarkFile, backgroundFile } = branding;
  const accent = { light: colors.accent ?? "#1b2836", dark: colors.accent ?? "#e1e8f2" };
  const links = { light: legible(accent.light, "light"), dark: legible(accent.dark, "dark") };
  const scheme = appearance === "auto" ? "light dark" : appearance;
  const logo = logoFile ? await readImage(logoFile, "branding.logoFile") : null;
  const background = backgroundFile
    ? await readImage(backgroundFile, "branding.backgroundFile", LARGEST_BACKGROUND)
    : null;
  return {
    at,
    name,
    appearance,
    supportEmail: branding.supportEmail ?? null,
    attribution: branding.attribution && (name !== PROJECT || logo !== null),
    logoDark: logoDarkFile ? await readImage(logoDarkFile, "branding.logoDarkFile") : null,
    background,
    messages,
    logo,
    icon: logo ?? { type: "image/svg+xml", body: new TextEncoder().encode(projectIcon) },
    css: `:root {
  color-scheme: ${scheme};
  --accent: light-dark(${accent.light}, ${accent.dark});
  --on-accent: light-dark(${onColor(accent.light)}, ${onColor(accent.dark)});
  --link: light-dark(${links.light}, ${links.dark});
${colors.backdrop.map((glow, i) => `  --glow-${i + 1}: ${glow};`).join("\n")}
}
${background ? `body::before {\n  background: url(${at}/background) center / cover;\n  opacity: 1;\n}\n` : ""}`,
    readable: [
      [onColor(accent.light), accent.light],
      [onColor(accent.dark), accent.dark],
      [links.light, WORST_PANE.light],
      [links.dark, WORST_PANE.dark],
    ],
  };
}

export interface Brands {
  signIn: Brand;
  apps: Brand;
  administration: Brand;
  /** What the organization calls itself, if it says so. */
  organization: string | null;
  /** What is left out. The service works without it. */
  problems: string[];
}
export async function loadBrands(branding: DeepReadonly<Branding>): Promise<Brands> {
  const { name, messages, supportEmail, apps, backgroundFile, ...shared } = branding;
  const problems: string[] = [];
  let signIn: Brand;
  try {
    signIn = await loadBrand(branding);
  } catch (error) {
    if (!backgroundFile) throw error;
    // It may come from elsewhere, and no picture is worth a sign-in that does not start.
    signIn = await loadBrand({ ...branding, backgroundFile: undefined });
    problems.push((error as Error).message);
  }
  // Only the words that help somebody are taken over.
  const own = { ...brandingSchema.parse({}), messages, supportEmail };
  const { accent = shared.colors.accent, backdrop = shared.colors.backdrop } = apps.colors;
  const { appearance = shared.appearance } = apps;
  const organizations = { ...shared, name, messages, supportEmail, apps, appearance };
  return {
    signIn,
    apps: await loadBrand(
      apps.branded ? { ...organizations, colors: { accent, backdrop } } : own,
      "/assets/apps",
    ),
    administration: await loadBrand(own, "/assets/gatelodge"),
    organization: name === PROJECT ? null : name,
    problems,
  };
}
