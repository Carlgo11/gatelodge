import { expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { PolicyCatalog } from "../../apps/iam/src/policy-catalog.ts";
import { packPolicies, readPolicies } from "../../apps/iam/src/policy-package.ts";

const project = (key: string) => ({ kind: "project", key });
const actions = { project: ["read"] };
const CATALOG: PolicyCatalog = [
  { clientId: "admin", resources: [], actions: {} },
  { clientId: "demo", resources: [project("staging"), project("production")], actions },
  { clientId: "other", resources: [project("elsewhere")], actions },
];
type Match = { expr: string } | { all: { of: Match[] } } | { any: { of: Match[] } };
interface Options {
  kind?: string;
  local?: Record<string, string>;
  shared?: Record<string, string>;
  catalog?: PolicyCatalog;
}
const API = { apiVersion: "api.cerbos.dev/v1" };
const policy = (resource: string, match: Match, variables: object = {}) =>
  JSON.stringify({
    ...API,
    resourcePolicy: {
      version: "v",
      resource,
      variables,
      rules: [
        {
          actions: ["open"],
          effect: "EFFECT_ALLOW",
          roles: ["authenticated"],
          condition: { match },
        },
      ],
    },
  });
/** Hidden characters as escapes, as a file could hold them. */
const escaped = (text: string) =>
  text.replace(/[^ -~]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
/** Packs policies with this condition, which checks them. */
async function pack(match: Match | string, options: Options = {}): Promise<string> {
  const { kind = "project", local = {}, shared, catalog = CATALOG } = options;
  const folder = await mkdtemp(join(tmpdir(), "facts-"));
  const condition = typeof match === "string" ? { expr: match } : match;
  const variables = { local, ...(shared ? { import: ["shared"] } : {}) };
  const files: Record<string, string> = {
    "application.yaml": policy("application", { expr: "true" }),
    [`${kind}.yaml`]: policy(kind, condition, variables),
    // Read after the file that imports it.
    ...(shared
      ? {
          "shared.yaml": JSON.stringify({
            ...API,
            exportVariables: { name: "shared", definitions: shared },
          }),
        }
      : {}),
  };
  try {
    for (const [name, text] of Object.entries(files))
      await Bun.write(join(folder, name), escaped(text));
    return await packPolicies(folder, "own", catalog);
  } finally {
    await rm(folder, { recursive: true });
  }
}
const A = "request.principal.attr";
const S = `${A}.signals`;
const APP = "request.resource.attr.application";
const KEY = "request.resource.attr.key";
const DEMO = `${APP} == "demo"`;

test.each([
  `"open" in ${A}.actionsHere`,
  '"open" in P.attr.actionsHere && P.attr.boundProof == true',
  `"open"  in\n${A}.actionsHere`,
  `${S}.country.code in ["SE", 'NO']`,
  `${S}.risk.score <= -5 || !(${S}.device.managed != true)`,
  `timestamp(${S}.now) - timestamp ( ${S}.signIn.time ) < duration("5m")`,
  `timestamp(${S}.now) < timestamp("2031-01-01T00:00:00Z")`,
  'request.resource.kind == "project" || R.kind == "report"',
  // A text is only a text.
  `${S}.x.y == "now() P.id // request.principal"`,
  "true",
])("PV6 named facts can be used: %s", async (expr) => {
  await pack(expr);
});

const FACT = "is not a fact";
const FUNCTION = "The only functions";
const SPELLING = "is written in a way that is not supported";
const UNEXPECTED = "Unexpected";
test.each<[string, string]>([
  // Who the person is, or a raw ID.
  ['P.id == "a"', FACT],
  ['request.principal.id == "a"', FACT],
  ['R.id == "a"', FACT],
  ['request.resource.id != "a"', FACT],
  ['"a" in P.roles', FACT],
  ['P.attr.name == "a"', FACT],
  ['R.attr.owner == "a"', FACT],
  ["P.attr.actionsHere.x == 1", FACT],
  ['R.policyVersion == "a"', FACT],
  // Other sources of facts.
  ["request.auxData.jwt.sub == 'a'", FACT],
  ["request.aux_data.jwt.sub == 'a'", FACT],
  ["C.a", FACT],
  ["constants.a", FACT],
  ["G.a", FACT],
  ["globals.a", FACT],
  ["runtime.effectiveDerivedRoles == []", FACT],
  ["x == 1", FACT],
  ["null == null", FACT],
  // Whole objects.
  ["P == P", FACT],
  ["request.principal == request.principal", FACT],
  ["request.resource != R", FACT],
  ["request == request", FACT],
  ["P.attr == P.attr", FACT],
  ["request.resource.attr == R.attr", FACT],
  ["V == V", FACT],
  ["variables == variables", FACT],
  // The clock and other functions.
  ['now() > timestamp("2020-01-01T00:00:00Z")', `${S}.now`],
  [`timestamp(${S}.now).timeSince() > duration("1s")`, UNEXPECTED],
  [`V.now.timeSince() > duration("1s")`, `${S}.now`],
  ['string(P) == ""', FUNCTION],
  ["dyn(true)", FUNCTION],
  ["type(1) == int", FUNCTION],
  ['hierarchy("a") == hierarchy("a")', FUNCTION],
  ['P.id.startsWith("a")', FUNCTION],
  [`${A}.actionsHere.exists(P, P == "open")`, FUNCTION],
  ["cel.bind(x, 1, x == 1)", FUNCTION],
  ["timestamp", FACT],
  ["timestamp()", UNEXPECTED],
  ['timestamp("a", "UTC")', UNEXPECTED],
  // Computed names, and paths that are not in one piece.
  ['request["principal"].id == "a"', FACT],
  ['P["id"] == "a"', FACT],
  [`${A}["signals"].x.y == 1`, FACT],
  [`${S}["x"].y == 1`, UNEXPECTED],
  [`${A}.actionsHere[0] == "open"`, UNEXPECTED],
  ['P .id == "a"', FACT],
  ['P. id == "a"', FACT],
  ['P\n.\nid == "a"', FACT],
  ['(P).id == "a"', FACT],
  [`${S} .x == 1`, UNEXPECTED],
  ['.request.principal.id == "a"', UNEXPECTED],
  ['[P.id] == ["a"]', UNEXPECTED],
  ['[P][0].id == "a"', UNEXPECTED],
  // Spellings that nothing here reads.
  ['P.`id` == "a"', SPELLING],
  ['P.?id.orValue("") == "a"', SPELLING],
  ['P[?"id"].orValue("") == "a"', SPELLING],
  ['{"a": P}["a"].id == "a"', SPELLING],
  ['"\\x61" == "a"', SPELLING],
  ['"""a""" == "a"', SPELLING],
  ["'''a''' == 'a'", SPELLING],
  ['r"a" == "a"', FACT],
  ['b"a" == b"a"', FACT],
  ["true // x", SPELLING],
  ["true ? true : false", SPELLING],
  ['P.\u0456d == "a"', SPELLING],
  ['"a\u200b" == "a"', SPELLING],
  ["1 / 1 == 1", SPELLING],
  ["", SPELLING],
  ["1.5 == 1", UNEXPECTED],
  ["1u == 1", UNEXPECTED],
  ['"a" "b" == "a"', UNEXPECTED],
  ["true &&", UNEXPECTED],
  ["1 == 1 == true", UNEXPECTED],
  [`${"(".repeat(900)}true${")".repeat(900)}`, "too many brackets"],
])("PV6 anything else is refused with a reason: %j", async (expr, reason) => {
  await expect(pack(expr, { local: { now: `timestamp(${S}.now)` } })).rejects.toThrow(reason);
});

test("PV6 variables stand only for what a rule could say itself", async () => {
  const local = { signals: S, now: "timestamp(V.signals.now)" };
  const recent = 'V.now - timestamp(variables.signals.signIn.time) < duration("5m")';
  await pack(recent, { local });
  await pack(recent, { shared: local });
  const wrong: [string, Options, string][] = [
    ["true", { local: { p: "request.principal" } }, FACT],
    ["true", { local: { p: "P.attr" } }, FACT],
    ["true", { shared: { p: "P.id" } }, FACT],
    ["true", { local: { P: "R", x: "V.P.id" }, shared: { y: "V.x" } }, FACT],
    ["V.other", { local }, "no variable"],
    ["V.toString", { local }, "no variable"],
    ["true", { local: { x: "V.other" }, shared: { y: "true" } }, "no variable"],
    // The name of the resource would be out of sight of the rule.
    ["V.demo", { local: { demo: DEMO } }, "not in a variable"],
    ["V.name == 'demo'", { local: { name: APP } }, "compared"],
    ["V.x", { shared: { x: `${KEY} != "staging"` } }, "not in a variable"],
  ];
  for (const [expr, options, reason] of wrong)
    await expect(pack(expr, options), JSON.stringify(options)).rejects.toThrow(reason);
});

const all = (...of: (string | Match)[]): Match => ({ all: { of: of.map(asMatch) } });
const any = (...of: (string | Match)[]): Match => ({ any: { of: of.map(asMatch) } });
const asMatch = (match: string | Match) => (typeof match === "string" ? { expr: match } : match);

test.each<[string | Match, string?]>([
  [DEMO],
  [`${APP} != "admin"`],
  [`R.attr.application in ["demo", "other"]`],
  [`!(${DEMO}) || ${APP} == 'other'`],
  [`${DEMO} && ${KEY} != "staging"`],
  [`!(${DEMO} && ${KEY} == "staging")`],
  [`${DEMO} && (${KEY} == "staging" || ${KEY} == "production")`],
  [`(${DEMO} || ${APP} == "other") && R.attr.key in ["staging", "elsewhere"]`],
  [all(DEMO, any(`${KEY} == "staging"`, `${KEY} == "production"`))],
  [all(all(DEMO), `${KEY} == "staging"`)],
  [`${DEMO} && ${KEY} == "self"`, "application"],
])("PV6 a policy can name what is in the catalog: %j", async (match, kind = "project") => {
  await pack(match, { kind });
});

const COMPARED = "can only be compared";
const NEXT = "has to name its application";
test.each<[string | Match, string]>([
  [`${APP} == "dem0"`, "There is no application"],
  [`${APP} != "Demo"`, "There is no application"],
  [`${APP} in ["demo", "x"]`, "There is no application"],
  [`${DEMO} && ${KEY} == "stagin"`, 'There is no project "stagin"'],
  [`${DEMO} && ${KEY} != "elsewhere"`, 'There is no project "elsewhere"'],
  [`${DEMO} && ${KEY} == "self"`, 'There is no project "self"'],
  [`${KEY} == "staging"`, NEXT],
  [`${DEMO} || ${KEY} == "staging"`, NEXT],
  [`${APP} != "demo" && ${KEY} == "elsewhere"`, NEXT],
  [`!(${DEMO}) && ${KEY} == "elsewhere"`, NEXT],
  [any(DEMO, `${KEY} == "staging"`), NEXT],
  [all(any(DEMO, "true"), `${KEY} == "staging"`), NEXT],
  // Only next to a text.
  [APP, COMPARED],
  [`!${APP}`, COMPARED],
  [`${APP} == ${KEY}`, COMPARED],
  [`${APP} == "demo" + ""`, COMPARED],
  [`${APP} + "" == "demo"`, COMPARED],
  [`"demo" == ${APP}`, COMPARED],
  [`"dem" in ${APP}`, COMPARED],
  [`${APP} < "demo"`, COMPARED],
  [`${APP} in "demo"`, COMPARED],
  [`${APP} == ["demo"]`, COMPARED],
  [`${APP} in ["demo", 1]`, COMPARED],
  [`${APP} == ${S}.x.y`, COMPARED],
  [`(${APP} == "dem0") == false`, COMPARED],
  [`timestamp(${APP}) == timestamp("a")`, COMPARED],
  [`${APP}.x == "demo"`, FACT],
])("PV6 names that are not in the catalog, or hidden, are refused: %j", async (match, reason) => {
  await expect(pack(match)).rejects.toThrow(reason);
});

test("PV6 without a catalog only the portal can be named", async () => {
  await pack(`${APP} == "admin"`, { catalog: [] });
  await expect(pack(DEMO, { catalog: [] })).rejects.toThrow("There is no application");
  for (const ours of ["policies", "recovery-policies", "examples/policies"])
    await readPolicies(join(import.meta.dir, "../..", ours));
});

test("PV6 the command packs and shows policies that name an application, if it gets the catalog", async () => {
  const folder = await mkdtemp(join(tmpdir(), "facts-"));
  const catalog = join(await mkdtemp(join(tmpdir(), "catalog-")), "applications.json");
  const tool = async (...args: string[]) => {
    const path = join(import.meta.dir, "../../apps/iam/src/policy-tool.ts");
    const { exitCode, stdout, stderr } = await Bun.$`bun ${path} ${args}`.nothrow().quiet();
    return { exitCode, stdout: stdout.toString().trim(), stderr: stderr.toString() };
  };
  try {
    await Bun.write(join(folder, "application.yaml"), policy("application", { expr: DEMO }));
    await Bun.write(catalog, JSON.stringify(CATALOG));
    const refused = await tool("pack", folder, "own");
    expect(refused).toMatchObject({ exitCode: 1, stdout: "" });
    expect(refused.stderr).toContain("There is no application");
    const packed = await tool("pack", folder, "own", catalog);
    expect(packed).toMatchObject({ exitCode: 0, stdout: expect.stringMatching(/^own_/) });
    expect(await tool("show", folder, catalog)).toEqual(packed);
    expect((await tool("show", folder)).exitCode).toBe(1);
    expect((await tool("show", folder, catalog, "more")).exitCode).toBe(2);
    expect((await tool("pack", folder)).exitCode).toBe(2);
    // An application that was removed can't be named any more, also by the check before a start.
    await Bun.write(
      catalog,
      JSON.stringify(
        CATALOG.map((one) =>
          one.clientId === "demo" ? { clientId: "demo", state: "removed" } : one,
        ),
      ),
    );
    for (const args of [
      ["pack", folder, "own", catalog],
      ["copy", folder, join(folder, "copy"), packed.stdout, catalog],
    ])
      expect(await tool(...args)).toMatchObject({
        exitCode: 1,
        stderr: expect.stringContaining("first take it out of the policies"),
      });
  } finally {
    await rm(folder, { recursive: true });
    await rm(join(catalog, ".."), { recursive: true });
  }
});
