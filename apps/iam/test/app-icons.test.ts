import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { iconSchema, loadAppIcons } from "../src/web/app-icons.ts";
import { appsPage } from "../src/web/home.ts";
import { shell } from "./portal-shell.ts";

let folder: string;
beforeAll(async () => {
  folder = await mkdtemp(join(tmpdir(), "sso-icons-"));
  await Bun.write(join(folder, "wiki.svg"), "<svg></svg>");
  await Bun.write(join(folder, "wrong.png"), "<html>");
  await Bun.write(join(folder, "large.svg"), `<svg>${" ".repeat(300_000)}</svg>`);
});
afterAll(() => rm(folder, { recursive: true, force: true }));
const load = (icon: string, iconsFolder: string | undefined = folder) =>
  loadAppIcons([{ clientId: "wiki", icon }], iconsFolder);

describe("W5-8 the icon of an application", () => {
  test("is a name of Simple Icons, or an image file without a path", () => {
    for (const good of ["grafana", "dotnet", "uniqlo_ja", "wiki.svg", "a-b_c.1.png", "x.webp"])
      expect(iconSchema.safeParse(good).success, good).toBe(true);
    for (const bad of [
      ...["", "Grafana", "a b", "../wiki.svg", "/etc/wiki.svg", "a/b.svg", ".svg", "..svg"],
      ...["wiki.gif", "wiki.svg\n", "https://example.test/wiki.svg", "x".repeat(200)],
    ])
      expect(iconSchema.safeParse(bad).success, bad).toBe(false);
  });

  test("of Simple Icons stands on its own color, in black or white", async () => {
    const drawn = async (icon: string) => {
      const { icons, problems } = await load(icon, undefined);
      expect(problems).toEqual([]);
      const image = icons.get("wiki");
      expect(image?.type).toBe("image/svg+xml");
      return new TextDecoder().decode(image?.body);
    };
    expect(await drawn("github")).toMatch(/fill="#181717".*fill="#ffffff".*<path d="M/s);
    expect(await drawn("cloudflare")).toContain('fill="#ffffff"');
    expect(await drawn("dotenv")).toMatch(/fill="#ecd53f".*fill="#000000".*<path d="M/s);
  });

  test("from a file is served as the type its content has", async () => {
    const { icons, problems } = await load("wiki.svg");
    expect(problems).toEqual([]);
    expect(icons.get("wiki")?.type).toBe("image/svg+xml");
  });

  test("that cannot be used is left out and named, and stops nothing", async () => {
    for (const icon of ["nosuchicon", "none.svg", "wrong.png", "large.svg", "constructor"]) {
      const { icons, problems } = await load(icon);
      expect(icons.size, icon).toBe(0);
      expect(problems, icon).toEqual([expect.stringContaining("applications.wiki.icon")]);
    }
    const { icons, problems } = await loadAppIcons([{ clientId: "wiki", icon: "wiki.svg" }]);
    expect([icons.size, problems.length]).toEqual([0, 1]);
  });

  test("takes the place of the letter on My apps, where no grants are listed", async () => {
    const app = { clientId: "wiki", name: "Wiki", claims: {} };
    const page = async (icons: string[]) =>
      String(await appsPage(shell, [app], () => null, new Set(icons)));
    expect(await page(["wiki"])).toContain('<img class="tile" src="/icons/wiki" alt="" />');
    expect(await page(["wiki"])).toContain('<img class="glow" src="/icons/wiki" alt="" />');
    expect(await page([])).not.toContain("glow");
    expect(await page([])).toMatch(/<span class="tile tint-\d" aria-hidden="true">W</);
  });
});
