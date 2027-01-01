import { beforeEach, expect, test } from "bun:test";
import { rm } from "node:fs/promises";
import { join } from "node:path";
import { originOf, readInstallation } from "../src/folder.ts";
import { init } from "../src/init.ts";
import { scratch, write } from "./helpers.ts";

const base = await scratch();
const folder = join(base, "installation");
beforeEach(() => rm(folder, { recursive: true, force: true }));

async function problems(files: Record<string, string>, profile?: string) {
  await write(folder, { "installation.yaml": "", ...files });
  const { findings } = await readInstallation(folder, profile);
  return findings.map(({ message, blocks }) => `${blocks ? "" : "warning: "}${message}`);
}
const wiki = "applications: { wiki: { name: Wiki } }";

test("U1-1 a value that is given twice is refused, because Helm takes the last one in silence", async () => {
  expect(await problems({ "applications/a.yaml": wiki, "applications/b.yaml": wiki })).toEqual([
    "applications.wiki is in applications/a.yaml and in applications/b.yaml. Only one would count",
  ]);
  expect(await problems({ "applications/b.yaml": "", "installation.yaml": wiki })).toEqual([
    "applications.wiki is in installation.yaml and in applications/a.yaml. Only one would count",
  ]);
});

test("U1-1 a key given twice is refused with its line and without its value", async () => {
  const twice = "hosts:\n  login: canary-one\n  login: canary-two\n";
  const found = await problems({ "installation.yaml": twice });
  expect(found).toEqual(["installation.yaml line 3: this key is given twice"]);
});

test("U1-1 files that Helm would read in another way or not at all are refused", async () => {
  const cases: [Record<string, string>, RegExp][] = [
    [{ "applications/a.yaml": "applications: [{ clientId: wiki }]" }, /applications is a list/],
    [{ "applications/a.yml": wiki }, /a\.yml is not read/],
    [{ "applications/a.yaml": "hosts: { login: x }" }, /hosts\.login belongs into/],
    [{ "applications/a.yaml": `${wiki}\n---\n${wiki}` }, /more than one document/],
    [{ "applications/a.yaml": "a: [" }, /line 1: not valid YAML/],
    [{ "applications/a.yaml": "- a" }, /does not hold settings/],
    [{ "generated/other.yaml": "a: 1" }, /not made by ssoctl/],
    [{ "generated/branding.yaml": "branding: { name: x }" }, /branding\.name is not made/],
    [{ "generated/policies.yaml": "hosts: { login: x }" }, /hosts\.login is not made/],
  ];
  for (const [files, expected] of cases) {
    await rm(folder, { recursive: true, force: true });
    const found = await problems(files);
    expect(found, JSON.stringify(files)).toHaveLength(1);
    expect(found[0]).toMatch(expected);
  }
});

test("U1-1 a profile may repeat, comes last and says what it leaves out", async () => {
  const files = {
    "installation.yaml": "hosts: { login: a, issuer: b }",
    "applications/a.yaml": wiki,
    "profiles/test.yaml": "hosts: { login: c }\napplications: { wiki: null }",
  };
  expect(await problems(files, "test")).toEqual([
    "warning: profiles/test.yaml: wiki is left out, because it is null",
  ]);
  const { files: read } = await readInstallation(folder, "test");
  expect(originOf(read, ["hosts", "login"])).toBe("profiles/test.yaml");
  expect(originOf(read, ["hosts", "issuer"])).toBe("installation.yaml");
  expect(originOf(read, ["hosts", "admin"])).toBeNull();
  await expect(readInstallation(folder, "../x")).rejects.toThrow("There is no");
});

test("U1-8 init makes what is missing and never changes what is there", async () => {
  await write(folder, { "installation.yaml": "hosts: { login: mine }" });
  const { data } = await init(folder, true);
  expect(data).toMatchObject({ kept: ["installation.yaml"] });
  expect(await Bun.file(join(folder, "installation.yaml")).text()).toBe("hosts: { login: mine }");
  expect((await readInstallation(folder)).findings).toEqual([]);
  expect((await init(folder, true)).data).toMatchObject({ made: [] });
});
