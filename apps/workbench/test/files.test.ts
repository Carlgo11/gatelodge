import { expect, test } from "bun:test";
import { join } from "node:path";
import { makeCases } from "../src/cases.ts";
import { readPage } from "../src/draft.ts";
import { caseFile, GENERATED, OWN, type OwnCase, readCases } from "../src/files.ts";
import { catalog, makeUp } from "./made-up.ts";

const example = await Bun.file(
  join(import.meta.dir, "../../../examples/policies/application.yaml"),
).text();
const made = (text = example) =>
  makeCases(readPage([{ name: "application.yaml", text }], catalog).blocks, catalog).cases;

test("P2-7 written cases are read back as they were", () => {
  const cases = made();
  expect(cases.length).toBeGreaterThan(10);
  const byName = (all: readonly { name: string }[]) =>
    all.toSorted((a, b) => (a.name < b.name ? -1 : 1));
  const read = readCases(caseFile(GENERATED, cases, "draft_1")) ?? [];
  expect(byName(read)).toEqual(byName(cases));
});

test("P2-6 a case can expect to be asked for the passkey, and says so as two to Cerbos", () => {
  const question = made().find(({ expected }) => expected === "deny")?.question;
  if (!question) throw new Error("No case");
  const signals = {
    ...question.signals,
    signIn: { method: "password" as const, time: "2030-01-02T08:00:00.000Z" },
  };
  const one: OwnCase = { name: "old", question: { ...question, signals }, expected: "step_up" };
  const { text } = caseFile(OWN, [one], "draft_1");
  expect(text).toContain("old, with a new passkey check");
  expect(text.match(/EFFECT_DENY/g)).toHaveLength(1);
  expect(text.match(/EFFECT_ALLOW/g)).toHaveLength(1);
  expect(readCases({ name: OWN, text })).toEqual([one]);
});

test("P2-3 a test file in another form is not read, and two cases cannot share a name", () => {
  const [one] = made();
  if (!one) throw new Error("No case");
  const { text } = caseFile(OWN, [one], "draft_1");
  expect(readCases({ name: OWN, text: "" })).toEqual([]);
  for (const other of [
    "a: [",
    "name: a",
    `${text}options: {}\n`,
    text.replace("resources: [", "resources: [a, "),
  ])
    expect(readCases({ name: OWN, text: other })).toBeNull();
  expect(() => caseFile(OWN, [one, one], "draft_1")).toThrow("Two cases have the name");
});

test("P2-7 no rule gives a case without a grant that is allowed, and names stay apart", () => {
  for (let seed = 1; seed <= 200; seed++) {
    const { rules } = makeUp(seed);
    const block = {
      file: "application.yaml",
      kind: "application",
      actions: ["open"],
      rules: rules("application"),
    };
    const { cases } = makeCases([block as never], catalog);
    expect(
      cases.filter(
        ({ question, expected }) => question.actionsHere.length === 0 && expected === "allow",
      ),
    ).toEqual([]);
    expect(() => caseFile(GENERATED, cases, "draft_1")).not.toThrow();
  }
});

test("P2-7 a file of one's own that says more than the page can write is left to people", () => {
  const [one] = made();
  if (!one) throw new Error("No case");
  const { text } = caseFile(OWN, [one], "draft_1");
  const read = (given: string, name = OWN) => readCases({ name, text: given });
  expect(read(text)).toHaveLength(1);
  expect(read(text.replaceAll("\n", "\r\n"))).toHaveLength(1);
  expect(read(text.replace("principals:", "# Asked for by the office\nprincipals:"))).toBeNull();
  for (const [from, to] of [
    ['"roles":["authenticated"]', '"roles":["authenticated","admin"]'],
    ['"id":"person"', '"id":"robin"'],
    [one.name, `${one.name}\u202e`],
  ] as const) {
    expect(text).toContain(from);
    expect(read(text.replaceAll(from, to)), to).toBeNull();
    expect(read(text.replaceAll(from, to), "theirs_test.yaml"), to).toBeNull();
  }
});

test("P2-6 two cases that only sound like one that asks again stay two", () => {
  const question = made().find(({ expected }) => expected === "deny")?.question;
  if (!question) throw new Error("No case");
  const other = { ...question, resource: { ...question.resource, application: "wiki" } };
  const cases: OwnCase[] = [
    { name: "late", question, expected: "deny" },
    { name: "late, with a new passkey check", question: other, expected: "allow" },
  ];
  expect(readCases(caseFile(OWN, cases, "draft_1"))).toEqual(cases);
});

test("P2-7 cases for places in any order are read back, and a file without cases keeps what it says", () => {
  const question = made()[0]?.question;
  if (!question) throw new Error("No case");
  const at = (name: string, application: string): OwnCase => ({
    name,
    question: { ...question, resource: { ...question.resource, application } },
    expected: "deny",
  });
  const cases = [at("first", "demo"), at("2", "wiki"), at("third", "demo"), at("1", "wiki")];
  const read = readCases(caseFile(OWN, cases, "draft_1"));
  expect(read?.map(({ name }) => name).toSorted()).toEqual(["1", "2", "first", "third"]);
  expect(readCases(caseFile(OWN, [...(read ?? []), at("last", "demo")], "draft_1"))).toHaveLength(
    5,
  );
  const text = "# Asked for\nname: a\nprincipals: {}\nresources: {}\ntests: []\n";
  expect(readCases({ name: OWN, text })).toBeNull();
});
