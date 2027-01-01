import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { brandingSchema, contrast, loadBrand, loadBrands } from "../src/web/branding.ts";
import { offered } from "../src/web/methods.ts";
import { errorPage, loginPage } from "../src/web/pages.ts";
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
    { logoDarkFile: "/etc/sso/logo.html" },
    { backgroundFile: "/etc/sso/background.svg" },
    { supportEmail: "x@example.test?bcc=y@example.test" },
    { supportEmail: "javascript:alert(1)" },
    { apps: { name: "Another" } },
    { apps: { colors: { accent: "red" } } },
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

describe("W5 three looks", () => {
  const footer = async (input: object) => {
    const { signIn } = await loadBrands(parse(input));
    return (
      /<footer.*<\/footer>/s.exec(String(await errorPage(signIn, "1", "unavailable")))?.[0] ?? ""
    );
  };

  test("W5-1 Administration never takes the look of an organization, but says its name", async () => {
    const plain = await loadBrands(parse());
    const logoFile = await file("own.svg", "<svg></svg>");
    const given = await loadBrands(
      parse({
        ...{ name: "Example", logoFile, appearance: "dark", messages: { help: "Call 4400." } },
        colors: { accent: "#ff0044", backdrop: ["#ff0000", "#ff0000", "#ff0000"] },
      }),
    );
    const { name, logo, css, icon } = given.administration;
    expect([name, logo, css, icon]).toEqual([
      "Gatelodge",
      null,
      plain.administration.css,
      plain.administration.icon,
    ]);
    // Where to turn for help is no decoration.
    expect(given.administration.messages.help).toBe("Call 4400.");
    expect([plain.organization, given.organization]).toEqual([null, "Example"]);
  });

  test("W5-2 My apps falls back to what is shared, can differ, and can stay with Gatelodge", async () => {
    const shared = { name: "Example", appearance: "dark", colors: { accent: "#ff0044" } };
    const looks = async (apps: object) => loadBrands(parse({ ...shared, apps }));
    const same = await looks({});
    expect([same.apps.name, same.apps.css]).toEqual(["Example", same.signIn.css]);
    const other = await looks({ appearance: "light", colors: { accent: "#0058a3" } });
    expect(other.apps.css).toContain("color-scheme: light;");
    expect(other.apps.css).toContain("--accent: light-dark(#0058a3");
    expect(other.signIn.css).toBe(same.signIn.css);
    const without = await looks({ branded: false });
    expect([without.apps.name, without.apps.css]).toEqual(["Gatelodge", same.administration.css]);
  });

  test("W5-2 a logo for dark pages follows the device, or the appearance that was chosen", async () => {
    const logoFile = await file("light.svg", "<svg id='light'></svg>");
    const logoDarkFile = await file("dark.svg", "<svg id='dark'></svg>");
    const shown = async (appearance: string) =>
      String(
        mark((await loadBrands(parse({ name: "E", logoFile, logoDarkFile, appearance }))).signIn),
      );
    expect(await shown("auto")).toMatch(
      /<source srcset="\/assets\/logo-dark" media="\(prefers-color-scheme: dark\)".*src="\/assets\/logo"/s,
    );
    expect(await shown("light")).not.toContain("logo-dark");
    expect(await shown("dark")).toContain('<img src="/assets/logo-dark"');
    expect(brandingSchema.safeParse({ logoDarkFile }).success).toBe(false);
  });

  test("W5-4 a background image belongs to the sign-in pages only, and may be missing", async () => {
    const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0]);
    const backgroundFile = await file("ground.png", png);
    const { signIn, apps, administration, problems } = await loadBrands(parse({ backgroundFile }));
    expect(signIn.css).toContain("url(/assets/background)");
    expect(signIn.background?.type).toBe("image/png");
    for (const look of [apps, administration]) expect(look.css).not.toContain("url(");
    expect(problems).toEqual([]);
    const gone = await loadBrands(parse({ backgroundFile: join(folder, "gone.png") }));
    expect(gone.signIn.css).not.toContain("url(");
    expect(gone.problems).toHaveLength(1);
  });

  test("W5-6 the small mark stands only beside an organization's branding, and can be hidden", async () => {
    expect(await footer({})).not.toContain("Gatelodge");
    expect(await footer({ name: "Example" })).toContain("Gatelodge");
    expect(await footer({ name: "Example", attribution: false })).not.toContain("Gatelodge");
  });

  test("W5-2 the address for help is a link", async () => {
    expect(await footer({ supportEmail: "help@example.test" })).toContain(
      '<a href="mailto:help@example.test">help@example.test</a>',
    );
    expect(await footer({})).not.toContain("mailto:");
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
