import { expect, test } from "bun:test";
import type {
  ApplicationDetail,
  Choices,
  GroupDetail,
  PersonDetail,
  PersonRow,
} from "../src/directory.ts";
import type { PolicyReport } from "../src/policies.ts";
import { accessPage, applicationsPage, requirementsPage } from "../src/portal/applications.ts";
import { groupPage, groupsPage, peoplePage, personPage } from "../src/portal/pages.ts";
import {
  at,
  COUNTRY,
  file,
  has,
  type Match,
  mainOf,
  ODD,
  PROOF,
  RISK,
  report,
  shell,
  textOf,
  UNREAD,
} from "./portal-shell.ts";

const files = [
  file("application", [
    ["open", at("admin")],
    ["open", { all: [has("open"), 'R.attr.application != "admin"', { any: [COUNTRY, RISK] }] }],
  ]),
  file("project", [
    ["read", has("read")],
    ["deploy", { all: [has("deploy"), at("demo", "staging"), PROOF] }],
    ["deploy", { all: [has("deploy"), at("demo", "production"), PROOF, ODD] }],
  ]),
];
const signed = (change: Partial<PolicyReport> = {}) => ({
  ...shell,
  policies: report({ files, ...change }),
});
const WRONG = { ...shell, policies: { problem: "x", startedAt: new Date() } };

const right = (resource: string, key: string, action: string) => ({
  application: "Demo",
  resource,
  action,
  clientId: "demo",
  kind: key === "self" ? "application" : "project",
  key,
  permission: `${key}.${action}`,
  resourceId: `${key}-${action}`,
});
type Right = ReturnType<typeof right>;
const rights = [
  right("", "self", "open"),
  right("Staging", "staging", "read"),
  right("Staging", "staging", "deploy"),
  right("Production", "production", "deploy"),
];
const demo: ApplicationDetail = {
  name: "Demo",
  clientId: "demo",
  enabled: true,
  methods: ["passkey"],
  absoluteMinutes: 60,
  idleMinutes: 60,
  verifiedMinutes: null,
  needsDevice: false,
  nonce: "required",
  challenge: "once",
  claims: {},
  groups: [],
  people: [],
  kept: [],
  total: 0,
  rights,
  everyGroup: [],
  groupTotal: 0,
  everyone: [],
};
const admin = { ...demo, name: "Administration", clientId: "admin", rights: [] };
const card = async (of: Parameters<typeof requirementsPage>[0], app = demo) =>
  /<section class="card" aria-labelledby="requirements">.*?<\/section>/s.exec(
    String(await requirementsPage(of, app)),
  )?.[0] ?? "";

test("PV11 an application's page says what the policies ask for, for each thing to give", async () => {
  const markup = await card(signed());
  const text = textOf(markup);
  expect(text).toContain('Policy requirements Open Also needs any of country.code is "SE" or risk');
  expect(text).toContain("risk.score is 3 (never true here: nothing supplies this)");
  expect(text).toContain("Staging: read Only the grant");
  expect(text).toContain("Staging: deploy Also needs A passkey check for exactly this operation P");
  expect(text).toContain(
    `Production: deploy Also needs A passkey check for exactly this operation · ${ODD} As written`,
  );
  expect(markup).toContain('<a href="/policies?application=demo">See these policies</a>');
  expect(markup).not.toMatch(/allowed|let in|\bcan\b/i);
});

test("U2-6 an application that is off names who gets access back, not who has it", async () => {
  const kept = [{ id: "k", name: "Kim", rights: [{ resource: "", action: "open" }] }];
  const off = { ...demo, enabled: false, kept, total: 1 };
  const text = textOf(mainOf(await accessPage(signed(), off)));
  expect(text).toContain("Turned off. Nobody can use it. The access given in it is kept.");
  expect(text).toContain("Who gets access back");
  expect(text).toContain("Not now, but once it is on");
  expect(text).toContain("Kim");
  expect(textOf(mainOf(await accessPage(signed(), demo)))).not.toContain("back");
  const row = { name: "Demo", clientId: "demo", groups: 2 };
  const listed = async (more: { enabled: boolean; people: number; kept: number }) =>
    textOf(mainOf(await applicationsPage(signed(), [{ ...row, ...more }])));
  expect(await listed({ enabled: false, people: 0, kept: 1 })).toContain(
    "Nobody now, 1 person once it is on · 2 groups Turned off",
  );
  expect(await listed({ enabled: true, people: 3, kept: 0 })).toContain("3 people · 2 groups");
});

test("PV11 the portal needs no grant but an owner", async () => {
  expect(textOf(await card(signed(), admin))).toContain("Open Only being an owner");
  const strict = [file("application", [["open", COUNTRY]])];
  expect(textOf(await card(signed({ files: strict }), admin))).toContain(
    'Open Also needs country.code is "SE"',
  );
});

test("PV11 what no policy gives is said to be refused, unless a file has no words", async () => {
  const [opening = UNREAD] = files;
  expect(textOf(await card(signed({ files: [opening] })))).toContain(
    "Staging: read Always refused by the policies",
  );
  const unsure = textOf(await card(signed({ files: [opening, UNREAD] })));
  expect(unsure).toContain(
    "Staging: read Not known. No other policy gives this. odd.yaml can't be shown in words and may give another way.",
  );
  expect(unsure).not.toContain("Always refused");
  const more = textOf(await card(signed({ files: [...files, UNREAD] })));
  expect(more).toContain("this operation. odd.yaml can't be shown in words and may give another");
  expect(more).toContain("Staging: read Only the grant");
});

const always = { from: new Date("2026-01-01"), until: null };
const path = (item: (typeof rights)[number]) => ({
  ...item,
  ...always,
  groupId: "g",
  direct: false,
  group: "Team",
  reason: null,
});
const kim: PersonDetail = {
  id: "k",
  name: "Kim",
  email: "kim@example.test",
  state: "active",
  guest: false,
  owner: true,
  expiresAt: null,
  sponsor: null,
  invitationUntil: null,
  credentials: [],
  memberships: [],
  sponsors: [],
  access: [
    { clientId: "demo", name: "Demo", claims: {}, can: [], paths: rights.map(path), blocked: [] },
    { clientId: "admin", name: "Administration", claims: {}, can: [], paths: [], blocked: [] },
  ],
  sessions: [],
};
const choices: Choices = { people: [], sponsors: [], groups: [], rights };

test("PV11 a person's page says it under each path, in short", async () => {
  const markup = mainOf(await personPage(signed(), kim, choices));
  const text = textOf(markup);
  expect(markup).toContain('<h2 id="access">Assigned access</h2>');
  expect(text).toContain("Policies decide each time access is asked for. See them");
  expect(text).toContain(
    "Open Demo Team Also needs one of 2 alternatives (1 of them never possible here)",
  );
  expect(text).toContain(
    "Demo, Staging: read Team Demo, Staging: deploy Team Also needs A passkey",
  );
  expect(text).toContain("a condition without words, as written");
  expect(text).toContain("Every owner has this.");
  expect(markup).toContain('<a href="/policies/source?file=project.yaml">as written</a>');
});

const group: GroupDetail = {
  id: "g",
  label: "Team",
  archived: false,
  members: [],
  total: 0,
  grants: rights.map((item) => ({ ...item, ...always, id: `g-${item.resourceId}`, reason: null })),
  people: [],
  rights,
};
test("PV11 every form with rights to tick says it beside the box, not in its name", async () => {
  const forms = {
    person: await personPage(signed(), kim, choices),
    application: await accessPage(signed(), demo),
    group: await groupPage(signed(), group),
    groups: await groupsPage(signed(), { groups: [], total: 0 }, choices, ""),
  };
  for (const [name, page] of Object.entries(forms)) {
    const markup = String(page);
    const boxes = [
      ...markup.matchAll(/<label class="check"><input[^>]*name="rights".*?<\/label>/gs),
    ];
    expect(boxes.length, name).toBe(name === "application" ? 8 : 4);
    expect(boxes.map(([box]) => box).join(""), name).not.toContain("Also needs");
    const described = [...markup.matchAll(/aria-describedby="([^"]+)"/g)].map(([, id]) => id);
    expect(described.length, name).toBe((boxes.length * 3) / 4);
    // Two forms in one page have names of their own.
    expect(new Set(described).size, name).toBe(described.length);
    for (const id of described)
      expect(markup.split(`<div class="also" id="${id}"><b>Also needs</b>`), name).toHaveLength(2);
  }
});

test("PV11 a group says it under what it gives, and shortly where someone is added", async () => {
  const says = "Policies limit some of what this group gives. See Access.";
  const text = textOf(mainOf(await groupPage(signed(), group)));
  expect(text).toMatch(/Access D Open Demo Also needs one of 2 alternatives/);
  expect(text).toMatch(/D Demo, Staging: read End/);
  expect(text).toMatch(/D Demo, Staging: deploy Also needs A passkey check/);
  expect(text).toContain(says);
  const plain = { ...group, grants: group.grants.filter(({ action }) => action === "read") };
  expect(textOf(mainOf(await groupPage(signed(), plain)))).not.toContain(says);
  expect(textOf(mainOf(await groupPage(WRONG, group)))).not.toContain(says);
});

test("PV11 a group to pick has a hint only if one of its rights needs more", async () => {
  const [open, read, deploy] = rights as [Right, Right, Right];
  const groups = [
    { id: "a", label: "Readers", gives: ["Demo"], rights: [read] },
    { id: "b", label: "Makers", gives: ["Demo"], rights: [read, deploy] },
    { id: "c", label: "Empty", gives: [], rights: [] },
  ];
  const offered = async (of: Parameters<typeof personPage>[0]) =>
    [
      ...String(await personPage(of, kim, { ...choices, groups })).matchAll(
        /<option value="[abc]">([^<]*)/g,
      ),
    ].map(([, text]) => text);
  expect(await offered(signed())).toEqual([
    "Readers (Demo)",
    "Makers (Demo; policies limit some of it)",
    "Empty",
  ]);
  expect(await offered(WRONG)).toEqual(["Readers (Demo)", "Makers (Demo)", "Empty"]);
  // On the page of an application, its groups can give more in others.
  const app = {
    ...demo,
    groups: [{ id: "b", label: "Makers", rights: [read], all: [read, open] }],
  };
  expect(String(await accessPage(signed(), app))).toContain(
    "Makers (Staging: read; policies limit some of it)",
  );
});

test("PV11 many or long conditions are cut short with the way to all of them", async () => {
  const all = Array.from({ length: 1200 }, (_, i) => `P.attr.signals.country.code == "C${i}"`);
  const list = `P.attr.signals.country.code in [${all
    .slice(0, 60)
    .map((_, i) => `"C${i}"`)
    .join(", ")}]`;
  const many = Array.from({ length: 200 }, () => rights[1] as Right);
  for (const [match, says] of [
    [{ all }, 'country.code is "C2" · and 1197 more'],
    [{ all: [...all, RISK] }, "and 1198 more (1 of them never true here)"],
    [{ all: [COUNTRY, PROOF, PROOF, ODD] }, "and 1 more , not all of them in words"],
    [list, "a long condition"],
    [`${ODD} && !(${list})`, "a condition without words"],
  ] as const) {
    const of = signed({ files: [file("project", [["read", match as Match]])] });
    const pages = [
      await groupsPage(of, { groups: [], total: 0 }, { ...choices, rights: many }, ""),
      await personPage(of, kim, { ...choices, rights: many }),
      await accessPage(of, { ...demo, rights: many }),
    ];
    for (const page of pages) {
      expect(textOf(String(page))).toContain(says);
      expect(String(page).length).toBeLessThan(700_000);
    }
  }
  const markup = await card(signed({ files: [file("project", [["read", { all }]])] }));
  expect(markup).toContain(
    '<a href="/policies?application=demo&amp;kind=project&amp;key=staging&amp;action=read">and 1197 more</a>',
  );
});

test("PV11 many files without words are counted, with the way to them", async () => {
  const odd = Array.from({ length: 5 }, (_, i) => ({ ...UNREAD, name: `odd${i}.yaml` }));
  const text = textOf(await card(signed({ files: [...files, ...odd] })));
  expect(text).toContain("5 files can't be shown in words and may give another way.");
});

test("PV11 a time names its zone, once and only where one is shown", async () => {
  const clock = { all: ["P.attr.signals.local.hour >= 7", "P.attr.signals.local.hour < 18"] };
  const text = async (match: Match) =>
    textOf(await card(signed({ files: [file("project", [["read", match]])] })));
  expect(await text({ all: [clock, PROOF] })).toContain(
    "07:00 or later · Before 18:00 (Europe/Stockholm) · A passkey",
  );
  expect(await text({ any: [clock, PROOF] })).toContain("Times are in Europe/Stockholm.");
  expect(await text(PROOF)).not.toContain("Stockholm");
  const paths = async (match: Match) =>
    textOf(
      mainOf(
        await personPage(signed({ files: [file("project", [["read", match]])] }), kim, choices),
      ),
    );
  expect(await paths("P.attr.signals.local.weekday <= 5")).toContain(
    "Monday to Friday (Europe/Stockholm)",
  );
  // Alternatives are only counted there.
  expect(await paths({ any: [clock, PROOF] })).not.toContain("Stockholm");
});

test("PV11 with wrong policy files every page warns, and none says what is needed", async () => {
  const people = { people: [] as PersonRow[], total: 0 };
  const pages = {
    people: await peoplePage(WRONG, people, { search: "", state: undefined }),
    person: await personPage(WRONG, kim, choices),
    applications: await applicationsPage(WRONG, []),
    application: await accessPage(WRONG, demo),
    requirements: await requirementsPage(WRONG, demo),
    group: await groupPage(WRONG, group),
  };
  for (const [name, page] of Object.entries(pages)) {
    const markup = mainOf(page);
    expect(markup, name).toContain(
      '<p class="warning">The policy files are wrong, so nobody can open an application. <a href="/policies">See why</a></p>',
    );
    expect(markup, name).not.toMatch(/Also needs|Only the grant|refused by/);
  }
  expect(textOf(mainOf(pages.requirements))).toContain("Not known, because the policy files");
  expect(
    String(await peoplePage(signed(), people, { search: "", state: undefined })),
  ).not.toContain("warning");
});

test("PV1 the list of applications leads to the policies", async () => {
  expect(mainOf(await applicationsPage(signed(), []))).toMatch(
    /href="\/policies">.*Policies<\/a>/s,
  );
});
