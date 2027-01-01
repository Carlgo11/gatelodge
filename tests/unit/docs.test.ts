import { expect, test } from "bun:test";
import { dirname, join, normalize } from "node:path";

const ROOT = join(import.meta.dir, "../..");
/** Where GitHub leads out of the files, and nothing here can follow. */
const OUTSIDE = /^(https:\/\/|(\.\.\/)+releases$)/;
type Pages = Record<string, string>;

/** Text without what is shown as code, which holds neither headings nor links. */
const prose = (page: string) => page.replace(/^( *)(```+)[^\n]*\n.*?^ *\2 *$/gms, "");
/** The names GitHub gives to headings. A second one with the same words gets a number. */
function anchors(page: string): Set<string> {
  const seen = new Map<string, number>();
  const names = [...prose(page).matchAll(/^#{1,6} +(.+?) *$/gm)].map(([, heading = ""]) => {
    const name = heading
      .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
      .toLowerCase()
      .replace(/[^\p{L}\p{N}\s_-]/gu, "")
      .replaceAll(" ", "-");
    const before = seen.get(name) ?? 0;
    seen.set(name, before + 1);
    return before === 0 ? name : `${name}-${before}`;
  });
  return new Set(names);
}
/** Every link in the pages that leads nowhere. */
function broken(pages: Pages, exists: (path: string) => boolean): string[] {
  return Object.entries(pages).flatMap(([from, page]) =>
    [
      ...prose(page)
        .replace(/`[^`\n]*`/g, "")
        .matchAll(/\]\(([^)\s]*)\)|^\[[^\]]+\]: *(\S+)/gm),
    ]
      .map(([, inline, reference]) => inline ?? reference ?? "")
      .filter((link) => {
        if (OUTSIDE.test(link)) return false;
        const [path = "", anchor] = link.split("#");
        const target = path === "" ? from : normalize(join(dirname(from), path));
        if (!exists(target)) return true;
        const text = pages[target];
        return anchor !== undefined && !(text !== undefined && anchors(text).has(anchor));
      })
      .map((link) => `${from}: ${link}`),
  );
}

test("G01 a link to a missing page or heading is found", () => {
  const pages = {
    "README.md": "[a](docs/a.md) [b](docs/b.md) [`c`](docs/a.md#the-ssoctl-way) [d](#none)",
    "docs/a.md":
      "# The `ssoctl` way\n## Twice?\n## Twice?\n```sh\n# Not a heading\n[no](link.md)\n```\n" +
      "[e](#twice-1) [f](#twice-2) [g](#not-a-heading) [h](../README.md) `[no](link.md)`\n" +
      "[i](https://example.com/x) [j](../../../releases) [k](../LICENSE#x)\n[l]: gone.md\n",
  };
  const files = new Set([...Object.keys(pages), "LICENSE"]);
  expect(broken(pages, (path) => files.has(path))).toEqual([
    "README.md: docs/b.md",
    "README.md: #none",
    "docs/a.md: #twice-2",
    "docs/a.md: #not-a-heading",
    "docs/a.md: ../LICENSE#x",
    "docs/a.md: gone.md",
  ]);
});

const listed = Bun.spawnSync(
  ["git", "ls-files", "--cached", "--others", "--exclude-standard", "--deduplicate"],
  { cwd: ROOT },
);
const files: string[] = [];
for (const path of listed.stdout.toString().trim().split("\n"))
  if (await Bun.file(join(ROOT, path)).exists()) files.push(path);
const read = async (paths: string[]): Promise<Pages> =>
  Object.fromEntries(
    await Promise.all(
      paths.map(async (path) => [path, await Bun.file(join(ROOT, path)).text()] as const),
    ),
  );
const isPage = (path: string) => path.endsWith(".md");

test("G01 every link in the documentation leads somewhere", async () => {
  const pages = await read(files.filter(isPage));
  expect(Object.keys(pages).length).toBeGreaterThan(10);
  // A folder is a target too.
  const known = new Set(files.flatMap((path) => [path, dirname(path), `${dirname(path)}/`]));
  expect(broken(pages, (path) => known.has(path))).toEqual([]);
});

test("G01 every page and heading that a program, a setting or a comment names is there", async () => {
  const others = await read(
    files.filter((path) => !isPage(path) && path !== "tests/unit/docs.test.ts"),
  );
  const pages = await read(files.filter(isPage));
  const missing = Object.entries(others).flatMap(([from, text]) =>
    [...text.matchAll(/\bdocs\/[\w./-]+?\.md\b(?:#([\w-]+))?/g)]
      .filter(([link, heading]) => {
        const page = pages[link.replace(/#.*/, "")];
        return page === undefined || (heading !== undefined && !anchors(page).has(heading));
      })
      .map(([link]) => `${from}: ${link}`),
  );
  expect(missing).toEqual([]);
});
