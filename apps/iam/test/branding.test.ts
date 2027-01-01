import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { brandingSchema, contrast, loadBrand } from "../src/web/branding.ts";
import { offered } from "../src/web/methods.ts";
import { loginPage } from "../src/web/pages.ts";
import { mark } from "../src/web/shell.ts";

const parse = (input: object = {}) => brandingSchema.parse(input);
let folder: string;
beforeAll(async () => {
  folder = await mkdtemp(join(tmpdir(), "sso-brand-"));
});
afterAll(() => rm(folder, { recursive: true }));
const file = async (name: string, content: string | Uint8Array) => {
  await Bun.write(join(folder, name), content);
  return join(folder, name);
};

describe("branding", () => {
  test("everything is optional", async () => {
    const brand = await loadBrand(parse());
    expect(brand.name).toBe("Gatelodge");
    expect(brand.logo).toBeNull();
  });

  test("the mark of the project stands only beside its own name", async () => {
    const shown = async (input: object) => String(await mark(await loadBrand(parse(input))));
    expect(await shown({})).toContain("<svg");
    const own = await shown({ name: "Example" });
    expect(own).not.toContain("<svg");
    expect(own).toContain(">E</span>");
  });

  test("the icon of the window is the logo, or else that of the project", async () => {
    const logoFile = await file("icon.svg", "<svg></svg>");
    const { icon, logo } = await loadBrand(parse({ logoFile }));
    expect(icon).toEqual(logo as NonNullable<typeof logo>);
    const { icon: usual } = await loadBrand(parse({ name: "Example" }));
    expect(usual.type).toBe("image/svg+xml");
    expect(new TextDecoder().decode(usual.body)).toStartWith("<svg");
  });

  test.each([
    { colors: { accent: "red" } },
    { colors: { accent: "#fff;} body{display:none" } },
    { colors: { backdrop: ["#112233"] } },
    { name: "" },
    { name: "Two\nlines" },
    { messages: { help: "x".repeat(281) } },
    { messages: { unknown: "x" } },
    { logoFile: "relative.svg" },
    { logoFile: "/etc/sso/logo.html" },
  ])("refuses %j", (input) => {
    expect(brandingSchema.safeParse(input).success).toBe(false);
  });

  test.each(["#ffffff", "#000000", "#ffee00", "#777777", "#0b5f6b", "#ff0044"])(
    "text stays readable with the accent %s",
    async (accent) => {
      const { readable } = await loadBrand(parse({ colors: { accent } }));
      for (const [text, ground] of readable)
        expect(contrast(text, ground)).toBeGreaterThanOrEqual(4.5);
    },
  );

  test("a logo is served as the type its content has", async () => {
    const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0]);
    const good = await loadBrand(parse({ logoFile: await file("a.png", png) }));
    expect(good.logo?.type).toBe("image/png");
    const wrong = parse({ logoFile: await file("b.png", "<html>") });
    await expect(loadBrand(wrong)).rejects.toThrow("branding.logoFile");
    const large = parse({ logoFile: await file("c.svg", `<svg>${" ".repeat(300_000)}</svg>`) });
    await expect(loadBrand(large)).rejects.toThrow("branding.logoFile");
    const missing = parse({ logoFile: join(folder, "none.svg") });
    await expect(loadBrand(missing)).rejects.toThrow("branding.logoFile");
  });
});

describe("the list of sign-in methods", () => {
  const rows = [
    { id: "passkey", label: "Passkey", description: "Strong" },
    { id: "example", label: "Example", description: "Weaker" },
  ];
  const render = async (accepted: string[], branding: object = {}) =>
    String(
      await loginPage(
        { brand: await loadBrand(parse(branding)), csrf: "" },
        { methods: offered(accepted, ["passkey", "example"], rows), application: "Demo" },
      ),
    );
  const input = (text: string, id: string) =>
    text.match(new RegExp(`<input[^>]*value="${id}"[^>]*>`))?.[0] ?? "";

  test("only offers what the service can verify", () => {
    expect(offered(["passkey", "unknown"], ["passkey"])).toMatchObject([
      { id: "passkey", usable: true },
    ]);
  });

  test("a method the application does not accept is shown but cannot be chosen", async () => {
    const text = await render(["passkey"], { name: "A <b>" });
    expect(input(text, "passkey")).toContain("checked");
    expect(input(text, "passkey")).not.toContain("disabled");
    expect(input(text, "example")).toContain("disabled");
    expect(text).toContain("Not accepted by Demo");
    expect(text).toContain("A &lt;b&gt;");
  });

  test("the first accepted method is chosen", async () => {
    const text = await render(["example"]);
    expect(input(text, "passkey")).not.toContain("checked");
    expect(input(text, "example")).toContain("checked");
  });

  test("the sign-in page does not send people to invitations", async () => {
    expect(await render(["passkey"])).not.toContain("/enroll");
  });
});
