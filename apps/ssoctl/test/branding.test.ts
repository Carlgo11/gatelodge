import { beforeEach, expect, test } from "bun:test";
import { readdir, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { brandingIsCurrent, pack, preview } from "../src/branding.ts";
import { readInstallation } from "../src/folder.ts";
import { scratch, write } from "./helpers.ts";

const base = await scratch();
const folder = join(base, "installation");
beforeEach(() => rm(folder, { recursive: true, force: true }));
const svg = (id: string, size = 0) =>
  `<svg xmlns="http://www.w3.org/2000/svg" id="${id}">${" ".repeat(size)}</svg>`;
const given = (files: Record<string, string>) =>
  write(folder, { "installation.yaml": "", ...files });
const refused = async (attempt: Promise<unknown>) =>
  attempt.then(
    () => "nothing",
    (error: Error) => error.message,
  );

test("W5-3 both logos are packed, and a change of either is found out", async () => {
  await given({ "branding/logo.svg": svg("a"), "branding/logo-dark.svg": svg("b") });
  await pack(folder);
  const installation = await readInstallation(folder);
  expect(installation.findings).toEqual([]);
  expect(Object.keys(installation.files.at(-1)?.values.branding ?? {})).toEqual([
    "logo",
    "logoDark",
  ]);
  const current = async () => (await brandingIsCurrent(installation)).map(({ result }) => result);
  expect(await current()).toEqual(["fine"]);
  await write(folder, { "branding/logo-dark.svg": svg("c") });
  expect(await current()).toEqual(["wrong"]);
});

test("W5-3 what does not fit or is missing is refused by name", async () => {
  await given({ "branding/logo-dark.svg": svg("b") });
  expect(await refused(pack(folder))).toContain("no logo for light pages");
  await write(folder, {
    "branding/logo.svg": svg("a", 50_000),
    "branding/logo-dark.svg": svg("b", 50_000),
  });
  expect(await refused(pack(folder))).toContain("96 KB together");
});

test("W5-7 the preview shows the service's own pages, and nothing in them runs or leads away", async () => {
  await given({
    "installation.yaml":
      "branding: { name: 'Example <b>', colors: { accent: '#0058a3' }, apps: { colors: { accent: '#a30058' } } }",
    "branding/logo.svg": svg("own-logo"),
  });
  const before = (await readdir(folder, { recursive: true })).sort();
  const { data } = await preview(folder);
  expect((await readdir(folder, { recursive: true })).sort()).toEqual(before);
  const place = dirname((data as { file: string }).file);
  const read = (name: string) => Bun.file(join(place, name)).text();
  for (const scheme of ["light", "dark"]) {
    for (const page of ["sign-in", "enroll", "error", "apps"]) {
      const text = await read(`${scheme}/${page}.html`);
      expect(text).toContain("Example &lt;b&gt;");
      expect(text).not.toMatch(/<script|<noscript|"\/|https?:/);
      for (const [, file = ""] of text.matchAll(/"(assets\/[^"]+)"/g))
        expect(await Bun.file(join(place, scheme, file)).exists(), file).toBe(true);
    }
    expect(await read(`${scheme}/assets/brand.css`)).toContain(`color-scheme: ${scheme};`);
    expect(await read(`${scheme}/assets/brand.css`)).toContain("#0058a3");
    expect(await read(`${scheme}/assets/apps/brand.css`)).toContain("#a30058");
    expect(await read(`${scheme}/assets/logo.svg`)).toContain("own-logo");
  }
  await rm(place, { recursive: true });
});

test("W5-7 settings the service would refuse are refused here, without a forged line", async () => {
  await given({ "installation.yaml": "branding: { colors: { accent: red }, 'a\\nWRONG b': 1 }" });
  const said = await refused(preview(folder));
  expect(said).toContain("branding.colors.accent: must look like #1a2b3c");
  expect(said).not.toContain("\nWRONG b");
});
