import { expect, test } from "bun:test";
import type { Overview } from "../src/directory.ts";
import { overviewPage } from "../src/portal/overview.ts";
import { mainOf, report, shell, textOf } from "./portal-shell.ts";

const calm: Overview = {
  at: new Date("2026-01-02T05:08:00Z"),
  keys: 2,
  needed: 1,
  owners: 1,
  sent: { waiting: 0, failed: 0 },
  applications: [{ clientId: "wiki", name: "Wiki", enabled: true }],
  done: { application: true, group: true, person: true, session: true },
  recent: [],
};
const shown = async (
  facts: Partial<Overview> = {},
  more: Partial<Parameters<typeof overviewPage>[1]> = {},
  policies: ReturnType<typeof report> = report(),
) =>
  textOf(
    mainOf(
      await overviewPage(
        { ...shell, policies },
        { facts: { ...calm, ...facts }, differences: [], named: ["wiki"], hidden: false, ...more },
      ),
    ),
  );
const CALM = "Nothing that this service can see. It can't see everything";

test("W3-2 nothing to do always says what that covers", async () => {
  const text = await shown();
  expect(text).toContain(CALM);
  for (const said of [
    "Backups",
    "Certificates, versions",
    "ssoctl status",
    "As of 2026-01-02 05:08",
  ])
    expect(text).toContain(said);
  expect(text).not.toMatch(/healthy|all good|working/i);
});

test("W3-2 each thing that is wrong is named, and then not nothing", async () => {
  const wrong: [string, string][] = [
    ["You have only one passkey", await shown({ keys: 1 })],
    ["You have 2 of 3", await shown({ needed: 3 })],
    ["1 sign-out could not be delivered", await shown({ sent: { waiting: 0, failed: 1 } })],
    ["Wiki is in no settings file", await shown({}, { named: [] })],
    [
      "New is not registered yet",
      await shown({}, { differences: [{ clientId: "new", name: "New", kind: "new" }] }),
    ],
    [
      "Wiki differs from its settings file",
      await shown({}, { differences: [{ clientId: "wiki", name: "Wiki", kind: "apply" }] }),
    ],
    [
      "ssoctl app remove wiki",
      await shown({}, { differences: [{ clientId: "wiki", name: "Wiki", kind: "unfinished" }] }),
    ],
    [
      "The policy service did not answer last time",
      await shown({}, {}, report({ failedAt: new Date("2026-01-02T05:07:00Z") })),
    ],
    ["The policy service has not answered", await shown({}, {}, report({ answeredAt: null }))],
    ["Some kinds of access have no policy", await shown({}, {}, report({ uncovered: ["x"] }))],
  ];
  // In no file is a difference too.
  expect(await shown({}, { named: [] })).toContain("Compared with their files 1 differ");
  expect(await shown({}, {}, report({ failedAt: new Date("2026-01-02T05:05:00Z") }))).toContain(
    CALM,
  );
  for (const [says, text] of wrong) {
    expect(text).toContain(says);
    expect(text, says).not.toContain(CALM);
  }
});

test("W3-1 putting the steps away never hides what is wrong", async () => {
  const facts = { keys: 1, done: { ...calm.done, session: false } };
  const first = await shown(facts);
  expect(first).toContain("Get started");
  expect(first).toContain("Add a spare passkey (recommended)");
  const hidden = await shown(facts, { hidden: true });
  expect(hidden).not.toContain("Get started");
  expect(hidden).toContain("You have only one passkey");
  expect(hidden).toContain("Show the first steps");
  expect(await shown({ ...facts, needed: 2 })).toContain("You have 1 of 2");
});
