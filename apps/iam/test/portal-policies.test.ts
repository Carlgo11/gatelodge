import { expect, test } from "bun:test";
import { join } from "node:path";
import type { PolicyReport } from "../src/policies.ts";
import { highlighted } from "../src/portal/highlight.ts";
import {
  attachment,
  policiesPage,
  sourceOf,
  sourcePage,
  targetOf,
} from "../src/portal/policies.ts";
import {
  at,
  COUNTRY,
  DIGEST,
  file,
  has,
  type Match,
  mainOf,
  ODD,
  PROOF,
  REVISION,
  RISK,
  report,
  shell,
  textOf,
  UNREAD,
} from "./portal-shell.ts";

const page = async (
  change: Partial<PolicyReport>,
  ...asked: [
    target?: Parameters<typeof policiesPage>[1],
    search?: string,
    unusable?: Parameters<typeof policiesPage>[3],
  ]
) => mainOf(await policiesPage({ ...shell, policies: report(change) }, ...asked));
const show = async (...given: Parameters<typeof page>) => textOf(await page(...given));
const times = (text: string, part: string) => text.split(part).length - 1;
const project = file("project", [
  ["read", has("read")],
  ["deploy", { all: [has("deploy"), at("demo", "staging"), PROOF] }],
  ["deploy", { all: [has("deploy"), at("wiki"), { any: [PROOF, COUNTRY] }] }],
]);
const files = [file("application", [["open", has("open")]]), project];

test("PV1 the page belongs to Applications and is no section of its own", async () => {
  const markup = String(await policiesPage({ ...shell, policies: report() }));
  expect(markup).toMatch(/href="\/applications" aria-current="true">.*?Applications/s);
  expect(/<nav.*?<\/nav>/s.exec(markup)?.[0]).not.toContain("Policies");
  expect(mainOf(markup)).toContain('class="back" href="/applications"');
});

test("PV1 one line says what is expected, and nothing claims to know what was loaded", async () => {
  const text = await show({ files });
  expect(text).toContain(
    "Read-only Expected version office_1_54442b8a2cc4… Last answered 2026-01-02 05:06 UTC Details",
  );
  expect(text).toContain(`Digest of the expected files ${DIGEST}`);
  expect(text).toContain("Service started with them 2026-01-02 03:04 UTC");
  expect(text).toContain("What the policy service loaded Not verified");
  expect(text).toContain("Time zone Europe/Stockholm");
  expect(text.match(/verif/gi)).toHaveLength(1);
  expect(text).not.toMatch(/\bactive\b/i);
  expect(await show({ files, answeredAt: null })).toContain("Not answered since the start");
});

test("PV1 a time names its zone, once in each line and below each list", async () => {
  const L = "P.attr.signals.local";
  const clock = { all: [`${L}.weekday <= 5`, `${L}.hour < 5`] };
  const of = (match: unknown) => show({ files: [file("project", [["read", match as never]])] });
  expect(await of(clock)).toContain("Monday to Friday · Before 05:00 (Europe/Stockholm)");
  const nested = await of({ any: [clock, "R.attr.boundProof == true"] });
  expect(nested).toContain("Times are in Europe/Stockholm.");
  expect(nested.match(/Stockholm/g)).toHaveLength(2);
  expect((await show({ files })).match(/Stockholm/g)).toHaveLength(1);
});

test("PV1 each rule is a line: action, where, and what it needs besides the grant", async () => {
  const text = await show({ files });
  expect(text).toContain(
    "Opening applications application.yaml open Every application Nothing more",
  );
  expect(text).toContain("project project.yaml read Every resource Nothing more");
  expect(text).toContain(
    'deploy "staging" in "demo" A passkey check for exactly this operation deploy',
  );
  expect(text).toContain('deploy Everything in "wiki" one of 2 alternatives');
  expect(text).toContain(
    'any of A passkey check for exactly this operation or country.code is "SE"',
  );
  // The grant is said once, for all of them.
  expect(text).not.toContain("A grant for");
  expect(times(text, "Every line also needs a grant, or for this portal an owner.")).toBe(1);
  expect(text).toContain("Lines for the same action are alternatives.");
  // Only what has alternatives can be opened.
  expect(
    times((await page({ files })).replace(/<div class="state".*?<\/div>\s*<sec/s, ""), "<details"),
  ).toBe(1);
});

test("PV1 where a rule applies names every comparison", async () => {
  const where = async (match: string, kind = "project") =>
    /open (.*) Nothing more/.exec(await show({ files: [file(kind, [["open", match]])] }))?.[1];
  const not = (name: string) => `R.attr.application != "${name}"`;
  expect(await where(`${not("a")} && ${not("b")}`, "application")).toBe('All but "a" and "b"');
  expect(await where('R.attr.application in ["a", "b"] && R.attr.key != "x"')).toBe(
    'All but "x" in "a" or "b"',
  );
  expect(await where('R.attr.key == "x"')).toBe('"x" in every application');
  // Inside alternatives it is a part of the condition.
  const inner = await show({ files: [file("project", [["read", { any: [at("a"), PROOF] }]])] });
  expect(inner).toContain('read Every resource one of 2 alternatives any of Application is "a" or');
});

test("PV1 a condition without words is shown as written, with the way to its file", async () => {
  const markup = await page({ files: [file("project", [["read", ODD]])] });
  expect(textOf(markup)).toContain(`${ODD} As written`);
  expect(markup).toContain('<a href="/policies/source?file=project.yaml">As written</a>');
});

test("PV1 a line that can never apply says so, and actions that need something else are apart", async () => {
  const both = {
    all: [has("read"), 'R.attr.application == "demo"', 'R.attr.application == "wiki"'],
  };
  const text = await show({ files: [file("project", [["read", both]])] });
  expect(text).toContain("read Never applies");
  expect(text).not.toMatch(/Nothing more|"demo" and/);
  // Only a grant for the action that is asked about is sent.
  const two = [file("project", [[["read", "open"], has("open")]])];
  expect(await show({ files: two })).toContain(
    "read Never applies open Every resource Nothing more",
  );
  expect(await show({ files: two }, { action: "read" })).toContain(
    "No line can apply to this, so it is refused.",
  );
});

test("PV1 many conditions are counted in the line and all listed below it", async () => {
  const all = Array.from({ length: 5 }, (_, i) => `P.attr.signals.country.code == "C${i}"`);
  const markup = await page({ files: [file("project", [["read", { all }]])] });
  const [line = "", below = ""] = markup.split("</summary>").slice(-2);
  expect(textOf(line)).toContain('country.code is "C2" · and 2 more');
  expect(textOf(line)).not.toContain('"C3"');
  for (let i = 0; i < 5; i++) expect(textOf(below)).toContain(`country.code is "C${i}"`);
});

test("PV1 what can never be true here says so, also inside alternatives", async () => {
  const text = async (match: Match) => show({ files: [file("project", [["read", match]])] });
  expect(await text(COUNTRY)).not.toContain("never true");
  expect(await text(RISK)).toContain("risk.score is 3 (never true here: nothing supplies this)");
  expect(await text({ any: [RISK, COUNTRY] })).toContain(
    "one of 2 alternatives (1 of them never possible here)",
  );
  expect(await text({ any: [RISK, { all: [RISK, COUNTRY] }] })).toContain(
    "one of 2 alternatives (none of them ever possible here)",
  );
  expect(await text({ any: [{ all: [ODD, COUNTRY] }, PROOF] })).toContain(
    "one of 2 alternatives, not all of them in words",
  );
  // An open application can ask for a passkey check, so this is not impossible.
  const opening = async (match: Match) => show({ files: [file("application", [["open", match]])] });
  expect(await opening(PROOF)).toContain("(signing in does not meet this)");
  expect(await opening({ any: [PROOF, COUNTRY] })).not.toContain("possible here");
});

test("PV4 a kind that no policy is about is named as a warning", async () => {
  expect(await show({ files })).not.toContain("No policy is about");
  expect(await show({ files, uncovered: ["report", "<b>"] })).toContain(
    "No policy is about report or &lt;b&gt;. Everything in them is refused.",
  );
});

test("PV1 files without words, for another version or for others say so", async () => {
  const markup = await page({ files: [UNREAD, project] });
  expect(textOf(markup)).toContain("odd.yaml Source This file can't be shown in words.");
  expect(markup).toContain('<a href="/policies/source?file=odd.yaml">Source</a>');
  const old = [file("project", [["read"]], { version: "r0" })];
  const says = `These rules are for version r0. This service asks for ${REVISION}, so they never apply.`;
  expect(await show({ files })).not.toContain("never apply");
  expect(await show({ files: old })).toContain(says);
  expect(await show({ files: old }, { kind: "project" })).toContain(says);
  const shared = JSON.stringify({
    apiVersion: "api.cerbos.dev/v1",
    exportVariables: { name: "signals", definitions: {} },
  });
  expect(await show({ files: [{ name: "shared.yaml", text: shared }] })).toContain(
    "Shared: signals shared.yaml Definitions that other files use.",
  );
  expect(await show({ files: [file("project", [])] })).toContain("No rules.");
});

test("PV1 a target shows only what can apply to it, and the way back", async () => {
  const text = await show({ files }, { application: "demo", kind: "project", action: "deploy" });
  expect(text).toContain(
    'Only what can apply to application "demo", kind "project", action "deploy". Show all',
  );
  expect(text).toContain('"staging" in "demo"');
  expect(text).not.toContain("wiki");
  expect(text).not.toContain("Opening applications");
  expect(text).not.toContain("read Every");
  const none = { kind: "project", action: "deploy", application: "other" };
  expect(await show({ files }, none)).toContain("No line can apply to this, so it is refused.");
  // A file without words could hold one, so nothing is said to be refused.
  const unsure = await show({ files: [...files, UNREAD] }, none);
  expect(unsure).toContain("odd.yaml Source");
  expect(unsure).toContain("No other line can apply to this.");
  expect(unsure).not.toContain("so it is refused");
});

test("PV1 every name of the catalog can be a target, and no other is dropped without a word", async () => {
  const asked = (given: Record<string, string>) => targetOf((name) => given[name]);
  for (const key of ["<b>", "a b/ö", "x".repeat(200), "\u202e", "?&=#%"])
    expect(asked({ key })).toEqual({ target: { key }, unusable: [] });
  const names = { application: "Demo.a-b_1", kind: "project_2", action: "read_all" };
  expect(asked(names)).toEqual({ target: names, unusable: [] });
  expect(asked({ kind: "A", key: "x".repeat(201), application: "a b", action: "" })).toEqual({
    target: {},
    unusable: ["action", "key", "application", "kind"],
  });
  const text = await show({ files }, { kind: "project" }, "", ["key", "application"]);
  expect(text).toContain(
    "The resource and application asked for can't be names here, so this shows more than that.",
  );
  expect(await show({ files }, { kind: "project" })).not.toContain("shows more");
  // Hidden letters can't turn the sentence around.
  expect(await show({ files }, { key: "a\u202eb" })).toContain('resource "a?b"');
});

test("PV1 a long list can be searched, and a file without words is always found", async () => {
  expect(await page({ files })).not.toContain("<form");
  const many = [
    ...files,
    UNREAD,
    ...["a", "b", "c", "d"].map((kind) =>
      file(
        kind,
        ["x", "y", "z"].map((action) => [action, COUNTRY]),
      ),
    ),
  ];
  expect(await page({ files: many })).toContain(
    '<form class="tools" method="get" action="/policies"',
  );
  const found = await show({ files: many }, {}, "PASSKEY check");
  expect(found).toContain('"staging" in "demo"');
  expect(found).toContain("odd.yaml");
  expect(found).not.toContain('country.code is "SE" x');
  expect(found).not.toContain("Opening applications");
  const markup = await page({ files: many }, {}, 'no"thing');
  expect(textOf(markup)).toContain("Nothing matches that.");
  expect(markup).toContain('value="no&quot;thing"');
});

test("PV7 wrong policies are said to let nobody in, with the reason and nothing else", async () => {
  const wrong = { problem: "a.yaml: <b>wrong", startedAt: new Date("2026-01-02T03:04:00Z") };
  for (const make of [policiesPage, sourcePage]) {
    const text = textOf(mainOf(await make({ ...shell, policies: wrong })));
    expect(times(text, "obody can open an application")).toBe(1);
    expect(text).toContain("a.yaml: &lt;b&gt;wrong");
    expect(text).toContain("2026-01-02 03:04 UTC");
    expect(text).not.toMatch(/Expected version|Rules/);
  }
  expect(() => sourceOf(wrong)).toThrow("not_found");
});

test("PV1 nothing on the pages can change, reload or upload anything", async () => {
  const all = await page({ files: [...files, UNREAD] });
  const source = mainOf(await sourcePage({ ...shell, policies: report({ files }) }));
  expect(all).not.toMatch(/<(form|button|input|select|textarea|dialog|script)\b/i);
  // Copy is the only button.
  expect(source.match(/<(form|button|input|select|textarea|dialog|script)\b[^>]*>/gi)).toEqual([
    '<button type="button" class="button quiet" data-copies="source" hidden>',
  ]);
  for (const markup of [all, source])
    expect(markup).not.toMatch(/\sstyle=|data-(opens|action|change)|\son\w+=/i);
});

test("PV1 names, values, expressions and sources are only ever text", async () => {
  const bad = `<img src=x onerror="x">'&`;
  const odd = file("project", [["read", `x == "${bad.replaceAll('"', "")}"`]], { name: `n${bad}` });
  const files = [odd, { name: `u${bad}`, text: `t${bad}` }];
  const change = { files, revision: `r${bad}`, digest: `d${bad}`, uncovered: [bad], timeZone: bad };
  const policies = report(change);
  const pages = [
    await page(change),
    await page(change, {}, bad),
    ...(await Promise.all(files.map(({ name }) => sourcePage({ ...shell, policies }, name)))),
  ];
  expect(pages.map(String).join("")).not.toContain("<img");
  expect(String(pages[3])).toContain("t&lt;img src=x");
});

test("PV1 the headings are in order", async () => {
  const pages = [
    await page({ files: [...files, UNREAD] }),
    mainOf(await sourcePage({ ...shell, policies: report({ files }) })),
  ];
  for (const markup of pages) {
    const levels = [...markup.matchAll(/<h(\d)/g)].map(([, level]) => Number(level));
    expect(levels[0]).toBe(1);
    expect(levels.length).toBeGreaterThan(1);
    levels.forEach((level, i) => {
      expect(level - (levels[i - 1] ?? 0)).toBeLessThanOrEqual(1);
    });
  }
});

/** What a browser makes of it: a carriage return becomes a line feed, unless it is written as a number. */
const contentOf = (markup: string) =>
  markup
    .replace(/\r\n?/g, "\n")
    .replace(/<[^>]*>/g, "")
    .replace(/&(?:#(\d+)|(\w+));/g, (_, code, name) =>
      code
        ? String.fromCodePoint(Number(code))
        : ({ amp: "&", lt: "<", gt: ">", quot: '"' }[name as string] ?? "?"),
    );
const example = await Bun.file(
  join(import.meta.dir, "../../../examples/policies/application.yaml"),
).text();
test.each([
  example,
  "",
  "\n",
  "\n\n  a: 1\n\n",
  "no line at the end",
  "a: 1\r\nb: '2'\r\n# c\r\n",
  "lone\rreturn\r",
  '&amp; &#13; <b class="x">\'</b> </code></pre><script>',
  'a: "x # y\n  z"\nb: \'it\'\'s\' # don\'t\nc: "\\"" # "\n',
  "\"'\"'\"'[\"{'",
  "å: \u{1f600} 0x1 1.5 -2 v1.2\n",
])("PV1 the source in the page is exactly the file: %j", (text) => {
  expect(contentOf(String(highlighted(text)))).toBe(text);
});

test("PV1 the source has colors only where they cannot mislead, and a number for each line", () => {
  const markup = String(highlighted('# one\nkey: "text" # two\nn: 12\nodd: "a\n  # b"\n'));
  for (const part of [
    '<span class="comment"># one</span>',
    '<span class="key">key</span>: <span class="text">&quot;text&quot;</span> <span class="comment"># two</span>',
    '<span class="number">12</span>',
    '<span class="line">  # b&quot;\n</span>',
  ])
    expect(markup).toContain(part);
  expect(times(markup, 'class="line"')).toBe(5);
});

test("PV1 the source page shows the file that was asked for, and no other than those there are", async () => {
  const policies = report({ files });
  const markup = mainOf(await sourcePage({ ...shell, policies }, "project.yaml"));
  expect(markup).toMatch(/file=project\.yaml" aria-current="page">project\.yaml/);
  expect(markup).toContain('href="/policies/source/download?file=project.yaml"');
  expect(textOf(markup)).toContain('"resource" : "project"');
  expect(sourceOf(policies).name).toBe("application.yaml");
  for (const name of ["", "../project.yaml", "PROJECT.yaml", "none"])
    expect(() => sourceOf(policies, name)).toThrow("not_found");
});

test("PV1 a download has the name of the file only if that is plain", () => {
  expect(attachment("project.yaml")).toBe('attachment; filename="project.yaml"');
  for (const name of ['a".yaml', "a\r\nx: y.yaml", "../a.yaml", "a.html", "", "a.yaml\n"])
    expect(attachment(name)).toBe("attachment");
});

test("PV12 the page lists the versions so far, and never calls one verified", async () => {
  const startedAt = new Date("2026-01-02T03:04:00Z");
  const one = { revision: REVISION, digest: DIGEST, problem: null, startedAt };
  const history = [
    { ...one, answeredAt: null },
    { revision: null, digest: null, problem: "<b>bad</b>", startedAt, answeredAt: null },
    { ...one, answeredAt: new Date("2026-01-02T05:06:00Z") },
  ];
  const markup = mainOf(
    await policiesPage({ ...shell, policies: report({ files }) }, {}, "", [], history),
  );
  const text = textOf(markup.slice(markup.indexOf("Versions so far")));
  expect(text).toMatch(/Never answered.*Wrong files.*First answered 2026-01-02 05:06 UTC/s);
  expect(text).not.toMatch(/verified|active|loaded/i);
  expect(markup).toContain("&lt;b&gt;bad");

  const policies = { problem: "broken", startedAt };
  const wrong = mainOf(await policiesPage({ ...shell, policies }, {}, "", [], history));
  expect(wrong).toContain("Versions so far");
  expect(await page({})).not.toContain("Versions so far");
});
