import { expect, test } from "bun:test";
import { explainMatch } from "../src/explain.ts";
import { tokensOf } from "../src/expression.ts";
import {
  type Condition,
  conditionWords,
  OPERATORS,
  plainText,
  problemWith,
  readCondition,
  type Selector,
  selectorsOf,
  writeCondition,
} from "../src/selectors.ts";
import { checkSources } from "../src/signals.ts";
import { CONDITIONS, SOURCES } from "./conditions.ts";

const selectors = selectorsOf(SOURCES);
const selectorOf = (id: string) => selectors.find((one) => one.id === id) as Selector;
const resolve = (path: string) => path.replace(/^request\.principal\.attr\./, "@");
const read = (text: string, known = selectors) =>
  readCondition(plainText(tokensOf(text) ?? [], resolve) ?? "", known);
const write = (condition: Condition) => writeCondition(selectorOf(condition.selector), condition);

test("P2-1 what the service knows and every declared signal is there, with or without a name", () => {
  const ids = selectors.map(({ id }) => id);
  expect(new Set(ids).size).toBe(ids.length);
  expect(ids).toEqual(expect.arrayContaining(["signIn.method", "local.time", "boundProof"]));
  expect(selectorOf("country.code")).toMatchObject({ name: "Country", kind: "text" });
  expect(selectorOf("device.score").name).toBe("device.score");
  checkSources(SOURCES.map((source) => ({ ...source, read: async () => null })));
  const [source] = SOURCES;
  const odd = { ...source, attributes: { a: { type: "number" as const, unknown: ["-1"] } } };
  expect(() => checkSources([{ ...odd, read: async () => null } as never])).toThrow("only texts");
});

test("P2-2 every condition that can be written is read back as the same one", () => {
  const seen = new Set(CONDITIONS.map(({ condition }) => condition.operator));
  const all = new Set(Object.values(OPERATORS).flat());
  expect([...all.difference(seen)], "without a case").toEqual([]);
  for (const { condition, words } of CONDITIONS) {
    const text = write(condition);
    expect(read(text), text).toEqual(condition);
    expect(conditionWords(condition, selectors)).toBe(words);
  }
});

test("P2-2 other spellings are read only if they mean the same", () => {
  const S = "request.principal.attr.signals";
  const time = (values: number[]) => ({ selector: "local.time", operator: "between", values });
  for (const [text, condition] of [
    [`${S}.local.hour <= 17`, time([0, 18 * 60])],
    [`${S}.local.hour == 7`, time([7 * 60, 8 * 60])],
    [`${S}.local.weekday <= 5`, { selector: "local.weekday", values: [1, 2, 3, 4, 5] }],
    [`${S}.device.os > '' && !(${S}.device.os == 'x')`, { operator: "isNot" }],
  ] as const)
    expect(read(text), text).toMatchObject(condition as object);
  for (const text of [
    // Always, never, or not a time.
    `${S}.local.hour >= 0`,
    `${S}.local.hour < 0`,
    `${S}.local.hour < 24`,
    `${S}.local.weekday >= 1`,
    `${S}.local.hour >= 18 && ${S}.local.hour < 7`,
    `${S}.local.hour >= 7 || ${S}.local.hour < 18`,
    `(${S}.local.hour > 7 || ${S}.local.hour == 8 && ${S}.local.minute >= 30)`,
    // These let in what is empty or unknown.
    `${S}.country.code != "SE"`,
    `!(${S}.country.code in ["SE"])`,
    `${S}.country.code > "" && !(${S}.country.code in ["XX", "SE"])`,
    `!("a" in ${S}.device.tags)`,
    // Two facts, or another type than declared.
    `${S}.country.code > "" && !(${S}.device.os in ["SE"])`,
    `"a" in ${S}.device.tags || "b" in ${S}.country.code`,
    `"a" in ${S}.device.tags && "b" in ${S}.device.tags || "c" in ${S}.device.tags`,
    `${S}.country.code == 5`,
    `${S}.now == "x"`,
    `${S}.country.code == 'a"b'`,
  ])
    expect(read(text), text).toBeNull();
  // Nothing declares it, so it is taken as it is written.
  expect(read(`${S}.other.fact == "x"`)).toMatchObject({ selector: "other.fact" });
});

test("P2-2 what has no one meaning is refused before it is written", () => {
  const no = (selector: string, operator: Condition["operator"], ...values: Condition["values"]) =>
    expect(
      problemWith(selectorOf(selector), { selector, operator, values }),
      `${selector} ${operator} ${values}`,
    ).toBeString();
  no("country.code", "is");
  no("country.code", "is", 'a" || true || "');
  no("country.code", "is", "a\\");
  no("country.code", "is", "Ѕweden");
  no("country.code", "is", 5);
  no("country.code", "less", "a");
  no("country.code", "oneOf", "a", "a");
  no("device.score", "is", 1.5);
  no("device.score", "between", 5, 1);
  no("device.managed", "is", "true");
  no("local.time", "between", 0, 1440);
  no("local.time", "between", 60, 60);
  no("local.weekday", "oneOf", 8);
  no("signIn.age", "within", "5 minutes");
  no("boundProof", "is", false);
});

const S = "request.principal.attr.signals";
test("P2-2 a time that is always or never true gets no words", () => {
  const L = `${S}.local`;
  const from = `(${L}.hour > 0 || ${L}.hour == 0 && ${L}.minute >= 0)`;
  const before = `(${L}.hour < 0 || ${L}.hour == 0 && ${L}.minute < 0)`;
  const said = (expr: string) => JSON.stringify(explainMatch({ expr }, { local: {}, selectors }));
  for (const joined of ["||", "&&"])
    expect(said(`${L}.hour >= 5 ${joined} ${L}.hour < 5`)).not.toContain("From");
  // Its parts can still have words of their own, but not a limit at midnight.
  for (const one of [from, before]) expect(said(one)).not.toMatch(/"words":"[^"]*(00|24):00/);
});
