import { expect, test } from "bun:test";
import { join } from "node:path";
import {
  type Check,
  type Comparison,
  type ConditionView,
  explainPolicy as explainWithParts,
} from "../src/explain.ts";

/** The parts of a condition are tested in selectors.test.ts. */
const explainPolicy = (text: string) =>
  JSON.parse(
    JSON.stringify(explainWithParts(text), (key, value) =>
      key === "condition" && value && "selector" in value ? undefined : value,
    ),
  ) as ReturnType<typeof explainWithParts>;
const root = join(import.meta.dir, "../../..");
const file = (name: string) => Bun.file(join(root, name)).text();
const check = (
  expression: string,
  words: string | null,
  about: Partial<Check> = {},
): ConditionView => ({ type: "check", expression, words, ...about });

const LOCAL = {
  p: "request.principal",
  signals: "request.principal.attr.signals",
  now: "timestamp(request.principal.attr.signals.now)",
  office: "request.principal.attr.signals.local.hour < 18",
  again: "V.signals",
  r: "request.resource",
  application: "request.resource.attr.application",
};
/** JSON is YAML too, and it keeps the quoting out of the way. */
const policy = (match: unknown, rule: object = {}, inner: object = {}, outer: object = {}) =>
  JSON.stringify({
    apiVersion: "api.cerbos.dev/v1",
    resourcePolicy: {
      version: "t_1",
      resource: "application",
      variables: { local: LOCAL },
      rules: [
        {
          actions: ["open"],
          effect: "EFFECT_ALLOW",
          roles: ["authenticated"],
          condition: { match },
          ...rule,
        },
      ],
      ...inner,
    },
    ...outer,
  });
function conditionOf(text: string): ConditionView | null {
  const view = explainPolicy(text);
  if (view?.type !== "resource") throw new Error("no view");
  return view.rules[0]?.condition ?? null;
}
const explained = (expr: string) => conditionOf(policy({ expr }));
function wordsOf(expr: string): string | null {
  const view = explained(expr);
  if (view?.type !== "check") throw new Error("not one check");
  expect(view.expression).toBe(expr);
  // Nothing may be decided or left out by what nobody could say.
  if (view.words === null) expect(Object.keys(view)).toEqual(["type", "expression", "words"]);
  return view.words;
}

const A = "request.principal.attr";
const L = "V.signals.local";
const R = "request.resource.attr";
const GRANT = `"open" in ${A}.actionsHere`;
const FRESH = 'V.now - timestamp(V.signals.signIn.time) < duration("5m")';

test("PV1 the project's own policies are explained completely", async () => {
  const grant = (action: string) =>
    check(`"${action}" in ${A}.actionsHere`, `A grant for "${action}"`, { grant: action });
  expect(explainPolicy(await file("policies/application.yaml"))).toEqual({
    type: "resource",
    kind: "application",
    version: expect.stringMatching(/^r1_[0-9a-f]{64}$/),
    rules: [{ actions: ["open"], roles: ["authenticated"], condition: grant("open") }],
  });
  expect(explainPolicy(await file("policies/project.yaml"))).toEqual({
    type: "resource",
    kind: "project",
    version: expect.stringMatching(/^r1_[0-9a-f]{64}$/),
    rules: [
      { actions: ["read"], roles: ["authenticated"], condition: grant("read") },
      {
        actions: ["deploy"],
        roles: ["authenticated"],
        condition: {
          type: "all",
          of: [
            grant("deploy"),
            check(`${A}.boundProof == true`, "A passkey check for exactly this operation", {
              proof: true,
            }),
          ],
        },
      },
    ],
  });
});

test("PV1 the example policy is explained completely", async () => {
  expect(explainPolicy(await file("examples/policies/application.yaml"))).toEqual({
    type: "resource",
    kind: "application",
    version: expect.stringMatching(/^example_1_/),
    rules: [
      {
        actions: ["open"],
        roles: ["authenticated"],
        condition: {
          type: "all",
          of: [
            check(GRANT, 'A grant for "open"', { grant: "open" }),
            check('V.signals.country.code in ["SE", "NO"]', 'country.code is "SE" or "NO"', {
              signal: "country.code",
            }),
            check("V.signals.device.managed == true", "device.managed is yes", {
              signal: "device.managed",
            }),
            {
              type: "any",
              of: [
                {
                  type: "all",
                  of: [
                    check("V.local.weekday <= 5", `Monday to Friday`, { clock: true }),
                    check("V.local.hour >= 7 && V.local.hour < 18", "From 07:00 to 18:00", {
                      clock: true,
                    }),
                  ],
                },
                check(
                  `V.signals.signIn.method == "passkey" && ${FRESH}`,
                  "Passkey check within the last 5 minutes",
                ),
              ],
            },
          ],
        },
      },
    ],
  });
});

test.each([
  [`${L}.hour < 18`, `Before 18:00`],
  [`${L}.hour <= 18`, `Before 19:00`],
  [`${L}.hour > 18`, `19:00 or later`],
  [`${L}.hour >= 18`, `18:00 or later`],
  [`${L}.hour == 18`, `From 18:00 to 19:00`],
  [`${L}.hour == 0`, `Before 01:00`],
  [`${L}.hour == 23`, `23:00 or later`],
  [`${L}.weekday < 5`, `Monday to Thursday`],
  [`${L}.weekday <= 5`, `Monday to Friday`],
  [`${L}.weekday > 5`, `Saturday or Sunday`],
  [`${L}.weekday >= 5`, `Friday to Sunday`],
  [`${L}.weekday == 5`, `Friday`],
  [`${L}.hour >= 7 && ${L}.hour < 18`, "From 07:00 to 18:00"],
  [`V.signals.signIn.method == "passkey" && ${FRESH}`, "Passkey check within the last 5 minutes"],
  ['V.signals.signIn.method == "password"', "Sign-in method is Password and code"],
  ['V.signals.signIn.method in ["passkey"]', "Sign-in method is Passkey"],
  [FRESH, "Sign-in within the last 5 minutes"],
  [FRESH.replace("5m", "1h"), "Sign-in within the last 1 hour"],
  ["variables.signals.device.managed == false", "device.managed is no"],
  ["P.attr.signals.country.code == 'SE'", 'country.code is "SE"'],
  ["V.p.attr.signals.risk.score == 3", "risk.score is 3"],
  [`"open"  in\n${A}.actionsHere`, 'A grant for "open"'],
  [`(${L}.hour < 18)`, `Before 18:00`],
  [`${R}.application == "demo"`, 'Application is "demo"'],
  ["R.attr.application != 'admin'", 'Application is not "admin"'],
  [`${R}.application in ["demo", "wiki"]`, 'Application is "demo" or "wiki"'],
  [`${R}.key == "staging"`, 'Resource is "staging"'],
  ["R.attr.key != 'staging'", 'Resource is not "staging"'],
  [`${R}.key in ["staging"]`, 'Resource is "staging"'],
])("PV1 %s has exact words", (expr, words) => {
  expect(wordsOf(expr)).toBe(words);
});

test.each<[string, Comparison]>([
  [`${R}.application == "demo"`, { name: "application", not: false, values: ["demo"] }],
  ["R.attr.application != 'admin'", { name: "application", not: true, values: ["admin"] }],
  [`${R}.key in ["staging", "x"]`, { name: "key", not: false, values: ["staging", "x"] }],
])("PV11 %s says which names it compares", (expr, target) => {
  expect(explained(expr)).toMatchObject({ target });
});

test.each([
  // Something else than what it resembles.
  `"å" in ${A}.actionsHere`,
  `"open" in request.resource.attr.actionsHere`,
  `"open" in ${A}.actionsHere.x`,
  `"open" in x.${A}.actionsHere`,
  `"open" in .${A}.actionsHere`,
  `"open" in ${A}.actionsHere == false`,
  `r"open" in ${A}.actionsHere`,
  `"""open""" in ${A}.actionsHere`,
  `"op\\145n" in ${A}.actionsHere`,
  `${GRANT} // && false`,
  `${A}.application == "demo"`,
  `${R}.application == "demo" == true`,
  `"demo" == ${R}.application`,
  `!(${R}.application == "demo")`,
  `${R}.application == demo`,
  `${R}.application in []`,
  `${R}.application.x == "demo"`,
  `${R}.application == 'a" or "b'`,
  `${R}.kind == "demo"`,
  `${R}.key == ""`,
  `V.r.attr.key == "staging"`,
  `V.application == "demo"`,
  // Negations match when nothing is known.
  `!(${GRANT})`,
  `!("country" in V.signals)`,
  `${A}.boundProof != true`,
  `${A}.boundProof == false`,
  `V.signals.country.code != "SE"`,
  // Always, never or not a clock.
  `${L}.hour < 24`,
  `${L}.hour < 0`,
  `${L}.hour >= 0`,
  `${L}.hour == 24`,
  `${L}.weekday <= 7`,
  `${L}.weekday == 0`,
  `${L}.hour != 18`,
  `${L}.hour < 18.5`,
  `${L}.hour < 18u`,
  `${L}.hour < 018`,
  `${L}.hour < -18`,
  `${L}.hour < 18 == true`,
  `18 > ${L}.hour`,
  `${L}.zone == "UTC"`,
  // The other way round this is nearly always true.
  'timestamp(V.signals.signIn.time) - V.now < duration("5m")',
  FRESH.replace("<", ">"),
  FRESH.replace("<", "<="),
  FRESH.replace("5m", "0m"),
  FRESH.replace("5m", "-5m"),
  FRESH.replace("5m", "1h30m"),
  FRESH.replace("V.now", "now()"),
  FRESH.replace("V.now", "V.now.x"),
  'V.signals.signIn.method == ""',
  `${L}.minute < 30`,
  // Variables that are unknown, inherited or more than a name.
  "V.missing.signals.device.managed == true",
  "V.toString.device.managed == true",
  "V.again.device.managed == true",
  "V.office",
  "V.office.device.managed == true",
  'V["signals"].device.managed == true',
  "x.V.signals.device.managed == true",
  // Values that would forge or hide part of the sentence.
  `V.signals.country.code == 'SE" or "NO'`,
  'V.signals.country.code == "SE“"',
  'V.signals.country.code == "SE＂ or ＂NO"',
  'V.signals.country.code == "\u0405\u0415"',
  'V.signals.country.code == ""',
  'V.signals.country.code == " SE"',
  'V.signals.country.code == "S  E"',
  'V.signals.country.code == "S\u00a0E"',
  "V.signals.country.code in []",
  'V.signals.country.code in ["SE", 1]',
  'V.signals.country.code == "SE" "NO"',
  "V.signals.a.b.c == true",
  "V.signals.now == true",
  // Precedence that a simple split gets wrong, and what Cerbos would refuse.
  "true ? a : b && c",
  `[${GRANT} && true]`,
  `${GRANT} &&`,
  `(${GRANT}`,
  `${GRANT})(`,
  "[1).x(]",
  'x == "a && b"',
  "",
  " ",
  "\t|",
])("PV1 %j has no words", (expr) => {
  expect(wordsOf(expr)).toBeNull();
});

test("PV1 and binds more tightly than or, brackets come first and texts are left alone", () => {
  const a = check("a", null);
  const b = check('b == "x || (y"', null);
  const c = check("c", null);
  expect(explained('a || b == "x || (y" && c')).toEqual({
    type: "any",
    of: [a, { type: "all", of: [b, c] }],
  });
  expect(explained('(a || b == "x || (y") && c')).toEqual({
    type: "all",
    of: [{ type: "any", of: [a, b] }, c],
  });
  expect(explained("(a) && (c)")).toEqual({
    type: "all",
    of: [check("(a)", null), check("(c)", null)],
  });
  expect(explained("!a && f(a || c)")).toEqual({
    type: "all",
    of: [check("!a", null), check("f(a || c)", null)],
  });
});

const fine = { expr: GRANT };
/** Rules in flow style, for what JSON cannot say. */
const written = (...rules: string[]) =>
  `apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: a
  resource: a
  rules:
${rules.map((rule) => `    - {effect: EFFECT_ALLOW, roles: [authenticated], ${rule}}\n`).join("")}`;
const TWICE = "actions: [w], condition: {match: {expr: X}, match: {expr: Y}}";
test("PV1 the written form itself has a view", () => {
  expect(explainPolicy(written("actions: [r], condition: {match: {expr: X}}"))).not.toBeNull();
});
test.each<[string, string]>([
  ["alias", written("actions: &a [r]", "actions: *a")],
  [
    "alias that makes up for a key given twice",
    written("actions: [r], condition: &c {match: {expr: A}}", "actions: [s], condition: *c", TWICE),
  ],
  [
    "merge that makes up for a key given twice",
    written(
      "actions: [r], condition: {match: &m {expr: A}}",
      "actions: [s], condition: {match: {<<: *m}}",
      "actions: [w], condition: {match: {expr: X, expr: Y}}",
    ),
  ],
  [
    "alias as a key",
    written(
      "actions: [r], condition: {&k match: {expr: A}}",
      "actions: [s], condition: {*k : {expr: A}}",
      TWICE,
    ),
  ],
  ["key set apart", `${written("actions: [r]")}  ? rules # x\n  : []\n`],
  [
    "key set apart in a list",
    `${written()}    - ? roles # x\n      : [b]\n      roles: [authenticated]\n      effect: EFFECT_ALLOW\n      actions: [r]\n`,
  ],
  ["key over two lines", `${written("actions: [r]")}  "ru\\\n  les": []\n`],
  ["denying effect", policy(fine, { effect: "EFFECT_DENY" })],
  ["output", policy(fine, { output: {} })],
  ["rule name", policy(fine, { name: "x" })],
  ["derived roles in a rule", policy(fine, { derivedRoles: ["x"] })],
  ["wildcard action", policy(fine, { actions: ["*"] })],
  ["wildcard after an action", policy(fine, { actions: ["open", "op*"] })],
  ["pattern in an action", policy(fine, { actions: ["open:{a,b}"] })],
  ["single wildcard in an action", policy(fine, { actions: ["ope?"] })],
  ["wildcard role", policy(fine, { roles: ["*"] })],
  ["wildcard next to a role", policy(fine, { roles: ["authenticated", "*"] })],
  ["wildcard in a role", policy(fine, { roles: ["auth*"] })],
  ["no roles", policy(fine, { roles: [] })],
  ["no actions", policy(fine, { actions: [] })],
  ["empty condition", policy(fine, { condition: null })],
  ["script", policy(fine, { condition: { script: "x" } })],
  ["none", policy({ none: { of: [fine] } })],
  ["two in one match", policy({ ...fine, any: { of: [fine] } })],
  ["empty all", policy({ all: { of: [] } })],
  ["empty any", policy({ any: { of: [] } })],
  ["empty all further in", policy({ any: { of: [fine, { all: { of: [] } }] } })],
  ["expression that is no text", policy({ expr: true })],
  ["scope", policy(fine, {}, { scope: "a" })],
  ["schemas", policy(fine, {}, { schemas: {} })],
  ["constants", policy(fine, {}, { constants: { local: {} } })],
  ["imported derived roles", policy(fine, {}, { importDerivedRoles: ["x"] })],
  ["disabled", policy(fine, {}, {}, { disabled: true })],
  ["old variables", policy(fine, {}, {}, { variables: {} })],
  ["two kinds of policy", policy(fine, {}, {}, { exportVariables: {} })],
  ["other API", policy(fine, {}, {}, { apiVersion: "api.cerbos.dev/v2" })],
  ["principal policy", '{"apiVersion": "api.cerbos.dev/v1", "principalPolicy": {}}'],
  ["number as version", policy(fine, {}, { version: 1 })],
  ["hidden character", policy(fine).replace("t_1", "t_1\u200b")],
  ["escaped hidden character", policy(fine).replace("t_1", "t_1\\u200b")],
  ["reordered expression", policy({ expr: 'x == "\u202e"' })],
  ["prototype key", policy(fine).replace('"version"', '"__proto__":{"scope":"a"},"version"')],
  ["key given twice", policy(fine).replace('"rules"', '"rules":[],"rules"')],
  [
    "key given twice in block style",
    `${Bun.YAML.stringify(JSON.parse(policy(fine)), null, 2)}\n  rules: []`,
  ],
  [
    "key given twice, once escaped",
    policy(fine).replace('"rules"', '"\\x72ules":[{"actions":["read"]}],"rules"'),
  ],
  ["cycle", "a: &a [*a]"],
  ["two documents", `${policy(fine)}\n---\n${policy(fine)}`],
  ["empty", ""],
  ["no YAML", "{"],
  ["a word", "policy"],
])("PV1 no view at all: %s", (_, text) => {
  expect(explainPolicy(text)).toBeNull();
});

test("PV1 a rule without a condition says so", () => {
  expect(conditionOf(policy(undefined, { condition: undefined }))).toBeNull();
});

test("PV1 a grant is known by its action, also in a rule for more of them", () => {
  // Only the action that is asked about is sent. Whoever reads this fills it in for each.
  expect(conditionOf(policy(fine, { actions: ["read", "open"] }))).toEqual(
    check(GRANT, 'A grant for "open"', { grant: "open" }),
  );
});

test("PV1 imported variables get no words, and local ones keep theirs", () => {
  const variables = { import: ["common"], local: LOCAL };
  const of = [{ expr: "V.shared.device.managed == true" }, { expr: `${L}.hour < 18` }];
  expect(conditionOf(policy({ all: { of } }, {}, { variables }))).toEqual({
    type: "all",
    of: [
      check("V.shared.device.managed == true", null),
      check(`${L}.hour < 18`, `Before 18:00`, { clock: true }),
    ],
  });
});

test("PV1 shared definitions are named, unless something in them is unknown", () => {
  const shared = (body: object) =>
    explainPolicy(JSON.stringify({ apiVersion: "api.cerbos.dev/v1", ...body }));
  const variables = { name: "common", definitions: { a: "P.attr.a" } };
  expect(shared({ exportVariables: variables })).toEqual({ type: "shared", name: "common" });
  expect(shared({ derivedRoles: { name: "staff", definitions: [] } })).toBeNull();
  expect(shared({ exportConstants: variables })).toBeNull();
  expect(shared({ exportVariables: { ...variables, scope: "x" } })).toBeNull();
  expect(shared({ exportVariables: variables, resourcePolicy: {} })).toBeNull();
});

test("PV1 changing one operator of the example changes the words", async () => {
  const text = await file("examples/policies/application.yaml");
  const views = [text];
  const swaps: [RegExp, string][] = [
    [/<=/g, "<"],
    [/<(?!=)/g, "<="],
    [/>=/g, ">"],
    [/==/g, "!="],
    [/&&/g, "||"],
    [/\ball:/g, "any:"],
    [/\bany:/g, "all:"],
    [/true/g, "false"],
    [/"NO"/g, '"DK"'],
    [/"5m"/g, '"5h"'],
  ];
  for (const [from, to] of swaps) {
    const before = views.length;
    for (const { index, 0: found } of text.matchAll(from))
      views.push(text.slice(0, index) + to + text.slice(index + found.length));
    expect(views.length).toBeGreaterThan(before);
  }
  // The words alone must differ, not only the expressions next to them.
  const seen = views.map((view) =>
    JSON.stringify(explainPolicy(view), (key, value) => (key === "expression" ? undefined : value)),
  );
  expect(seen).not.toContain("null");
  expect(new Set(seen).size).toBe(views.length);
});

test("PV1 odd and huge files are answered quickly and without an error", () => {
  const n = 60_000;
  const deep = (depth: number) => {
    let match: object = fine;
    for (let i = 0; i < depth; i++) match = { all: { of: [match] } };
    return policy(match);
  };
  const aliases = Array.from({ length: 60 }, (_, i) => `a${i + 1}: &a${i + 1} [*a${i},*a${i}]`);
  const texts = [
    ...Array.from("[{(\"' a:-#&|\n", (c) => c.repeat(n)),
    "a ".repeat(n / 2),
    `# ${",*".repeat(n / 2)}`,
    `# ${",*a".repeat(n / 3)}`,
    `# ${"- ".repeat(n / 2)}`,
    "\ud800",
    "\0",
    "[".repeat(n) + "]".repeat(n),
    ["a0: &a0 [x]", ...aliases].join("\n"),
    deep(2000),
    "x".repeat(20_000_000),
    ...["(", ")", '"', "a", "a.", " ", "!", "a&&", "a||", "(a&&", "1", "/", "["].flatMap((c) =>
      [500, 1900, n].map((length) => policy({ expr: c.repeat(length / c.length) })),
    ),
    policy({ expr: `${"(".repeat(900)}a${")".repeat(900)}` }),
  ];
  for (const text of texts) {
    const start = performance.now();
    explainPolicy(text);
    expect(performance.now() - start).toBeLessThan(200);
  }
  expect(explainPolicy(deep(5))).not.toBeNull();
  expect(explainPolicy(deep(2000))).toBeNull();
  expect(wordsOf("a&&".repeat(5000))).toBeNull();
});
