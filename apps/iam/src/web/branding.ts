import { join } from "node:path";
import { z } from "zod";

/** How an organization's sign-in pages look. Presentation only: nothing here changes who gets in. */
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
/** This project. Whoever gives another name does not get its mark on the pages. */
export const PROJECT = "Gatelodge";

export const brandingSchema = z.strictObject({
  /** Shown on every page, in the window title and as the logo's description. */
  name: text(60).default(PROJECT),
  logoFile: z
    .string()
    .regex(/^\/[^\0]*\.(svg|png|webp)$/, "must be an absolute path to an SVG, PNG or WebP file")
    .optional(),
  /** "auto" follows the visitor's device. */
  appearance: z.enum(["auto", "light", "dark"]).default("auto"),
  colors: z
    .strictObject({
      /** Buttons and links. Without it they are pale on dark and dark on light. */
      accent: color.optional(),
      /** The light behind the glass: top left, top right, bottom right. */
      backdrop: z.tuple([color, color, color]).default(["#3f6fa8", "#8a5674", "#3c8f96"]),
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
});
type Branding = z.infer<typeof brandingSchema>;
type DeepReadonly<T> = T extends object ? { readonly [K in keyof T]: DeepReadonly<T[K]> } : T;

interface Image {
  type: string;
  body: Uint8Array<ArrayBuffer>;
}
export interface Brand {
  name: string;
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
async function readLogo(path: string): Promise<Image> {
  const file = Bun.file(path);
  if (!(await file.exists()) || file.size > LARGEST_LOGO)
    throw new Error("branding.logoFile must be a readable image of at most 256 KB");
  const body = new Uint8Array(await file.arrayBuffer());
  const type = logoType(path, body);
  if (!type) throw new Error("branding.logoFile does not contain the kind of image its name says");
  return { type, body };
}

export async function loadBrand(branding: DeepReadonly<Branding>): Promise<Brand> {
  const { name, messages, colors, appearance, logoFile } = branding;
  const accent = { light: colors.accent ?? "#1b2836", dark: colors.accent ?? "#e1e8f2" };
  const links = { light: legible(accent.light, "light"), dark: legible(accent.dark, "dark") };
  const scheme = appearance === "auto" ? "light dark" : appearance;
  const logo = logoFile ? await readLogo(logoFile) : null;
  return {
    name,
    messages,
    logo,
    icon: logo ?? (await readLogo(join(import.meta.dir, "icon.svg"))),
    css: `:root {
  color-scheme: ${scheme};
  --accent: light-dark(${accent.light}, ${accent.dark});
  --on-accent: light-dark(${onColor(accent.light)}, ${onColor(accent.dark)});
  --link: light-dark(${links.light}, ${links.dark});
${colors.backdrop.map((glow, i) => `  --glow-${i + 1}: ${glow};`).join("\n")}
}
`,
    readable: [
      [onColor(accent.light), accent.light],
      [onColor(accent.dark), accent.dark],
      [links.light, WORST_PANE.light],
      [links.dark, WORST_PANE.dark],
    ],
  };
}
