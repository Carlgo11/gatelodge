import { expect, test } from "bun:test";
import { type ConditionView, explainPolicy } from "../src/explain.ts";
import { linesOf, type Need, needsOf, type PolicyFacts, type Target } from "../src/requirements.ts";
import { SELECTORS } from "../src/selectors.ts";

const A = "request.principal.attr";
const R = "request.resource.attr";
const PROOF = `${A}.boundProof == true`;
const COUNTRY = `${A}.signals.country.code == "SE"`;
const DEVICE = `${A}.signals.device.managed == true`;
const grant = (action = "deploy") => `"${action}" in ${A}.actionsHere`;
const app = (name: string) => `${R}.application == "${name}"`;
const key = (name: string) => `${R}.key == "${name}"`;
type Match = string | { all: Match[] } | { any: Match[] };
const matchOf = (match: Match): object =>
  typeof match === "string"
    ? { expr: match }
    : Object.fromEntries(
        Object.entries(match).map(([type, of]) => [type, { of: of.map(matchOf) }]),
      );
const file = (
  rules: (Match | null)[],
  { kind = "project", version = "v_1", actions = ["deploy"] } = {},
) => ({
  name: `${kind}.yaml`,
  text: JSON.stringify({
    apiVersion: "api.cerbos.dev/v1",
    resourcePolicy: {
      version,
      resource: kind,
      rules: rules.map((match) => ({
        actions,
        effect: "EFFECT_ALLOW",
        roles: ["authenticated"],
        ...(match === null ? {} : { condition: { match: matchOf(match) } }),
      })),
    },
  }),
});
const UNREAD = { name: "odd.yaml", text: "# nothing" };
const facts = (...files: PolicyFacts["files"]): PolicyFacts => ({
  revision: "v_1",
  files,
  selectors: [
    ...SELECTORS,
    { id: "country.code", kind: "text", name: "country.code" },
    { id: "device.managed", kind: "boolean", name: "device.managed" },
  ],
});
const staging = { kind: "project", application: "demo", key: "staging", action: "deploy" };
const needs = (rules: (Match | null)[], target: Target & typeof staging = staging) =>
  needsOf(facts(file(rules)), target).needs;
/** Only what a person would read. */
const said = (view: ReturnType<typeof needs> | ConditionView): unknown =>
  typeof view === "string"
    ? view
    : view.type === "check"
      ? (view.words ?? view.expression)
      : { [view.type]: view.of.map(said) };
const PASSKEY = "A passkey check for exactly this operation";
const SWEDEN = 'country.code is "SE"';
const MANAGED = "device.managed is yes";

test("PV11 a rule that asks for the grant needs nothing more, nor does one without a condition", () => {
  expect(needs([grant()])).toBe("nothing");
  expect(needs([null])).toBe("nothing");
  // The grant is asked for anyway, so the other way in this rule adds nothing.
  expect(needs([{ any: [grant(), PROOF] }])).toBe("nothing");
});

test("PV11 what a rule asks for besides the grant is left", () => {
  expect(said(needs([{ all: [grant(), PROOF] }]))).toBe(PASSKEY);
  expect(said(needs([`${grant()} && ${PROOF} && (${COUNTRY} || ${DEVICE})`]))).toEqual({
    all: [PASSKEY, { any: [SWEDEN, MANAGED] }],
  });
});

test("PV11 rules add up: each is another way, and one that asks for nothing is enough", () => {
  expect(said(needs([PROOF, { all: [grant(), COUNTRY, DEVICE] }]))).toEqual({
    any: [PASSKEY, { all: [SWEDEN, MANAGED] }],
  });
  expect(needs([PROOF, grant()])).toBe("nothing");
  const split = facts(file([PROOF]), { ...file([COUNTRY]), name: "more.yaml" });
  expect(said(needsOf(split, staging).needs)).toEqual({ any: [PASSKEY, SWEDEN] });
});

test("PV11 rules for other applications and resources are left out, and names that fit are not repeated", () => {
  const rules = [
    { all: [grant(), app("demo"), key("staging"), PROOF] },
    { all: [grant(), app("demo"), key("production"), DEVICE] },
    { all: [grant(), app("wiki")] },
  ];
  expect(said(needs(rules))).toBe(PASSKEY);
  expect(said(needs(rules, { ...staging, key: "production" }))).toBe(MANAGED);
  expect(needs(rules, { ...staging, application: "wiki" })).toBe("nothing");
  expect(needs(rules, { ...staging, application: "other" })).toBe("refused");
});

test("PV11 != and in are read exactly", () => {
  const but = [{ all: [`${R}.application != "demo"`, PROOF] }];
  expect(needs(but)).toBe("refused");
  expect(said(needs(but, { ...staging, application: "wiki" }))).toBe(PASSKEY);
  const list = [`${R}.application in ["wiki", "demo"] && ${COUNTRY}`];
  expect(said(needs(list))).toBe(SWEDEN);
  expect(needs(list, { ...staging, application: "other" })).toBe("refused");
  // Inside alternatives too.
  expect(needs([{ any: [app("demo"), PROOF] }])).toBe("nothing");
  expect(said(needs([{ any: [app("wiki"), PROOF] }]))).toBe(PASSKEY);
});

test("PV11 a key is not guessed while only the application is known", () => {
  const { key: _, ...unsure } = staging;
  const of = facts(file([{ all: [app("demo"), key("staging"), PROOF] }, app("wiki")]));
  expect(said(needsOf(of, unsure).needs)).toEqual({ all: ['Resource is "staging"', PASSKEY] });
  // Where every resource has the same key, it is known.
  const opening = facts(file([key("self")], { kind: "application" }));
  expect(needsOf(opening, { ...unsure, kind: "application" }).needs).toBe("nothing");
});

test("PV11 a condition without words is never counted as met or left out", () => {
  const odd = `${A}.signals.country.code != "SE"`;
  expect(said(needs([{ all: [grant(), odd] }]))).toBe(odd);
  expect(said(needs([{ all: [app("demo"), { any: [odd, PROOF] }] }]))).toEqual({
    any: [odd, PASSKEY],
  });
  // This compares a name, but not in a form that is read.
  const turned = `!(${app("demo")})`;
  expect(said(needs([turned]))).toBe(turned);
  // It leads to the file that has it.
  expect(needs([odd])).toMatchObject({ file: "project.yaml" });
});

test("PV11 only a grant for the action that is asked about is ever sent", () => {
  expect(needs([{ all: [grant("read"), PROOF] }])).toBe("refused");
  const either = `${grant("read")} || ${grant("deploy")}`;
  const both = facts(file([either], { actions: ["read", "deploy", "delete"] }));
  expect(needsOf(both, staging).needs).toBe("nothing");
  expect(needsOf(both, { ...staging, action: "read" }).needs).toBe("nothing");
  expect(needsOf(both, { ...staging, action: "delete" }).needs).toBe("refused");
});

/** Each line of a rule: its actions, the names it is about and the rest. */
const lines = (match: Match, { kind = "project", actions = ["deploy"] } = {}): unknown => {
  const view = explainPolicy(file([match], { kind, actions }).text);
  if (view?.type !== "resource") throw new Error("No view");
  return view.rules
    .flatMap((rule) => linesOf(kind, rule))
    .map((line) => [
      line.actions.join(" "),
      line.never || [
        ...line.names.map(({ name, not, values }) => `${name}${not ? " not" : ""} ${values}`),
        ...line.needs.map(said),
      ],
    ]);
};
test("PV1 names that can't all hold leave a line that never applies", () => {
  const never: unknown = [["deploy", true]];
  expect(lines({ all: [grant(), app("demo"), app("wiki")] })).toEqual(never);
  expect(lines(`${key("a")} && ${key("b")}`)).toEqual(never);
  expect(lines(`${app("a")} && ${R}.application != "a"`)).toEqual(never);
  expect(lines({ all: [app("a"), { any: [app("b"), app("c")] }] })).toEqual(never);
  expect(lines(`(${app("a")} || ${app("b")}) && (${app("c")} || ${app("d")})`)).toEqual(never);
  // The only key of an application.
  expect(lines(key("other"), { kind: "application", actions: ["open"] })).toEqual([["open", true]]);
  // Never, however deep it is. The way that is left stays.
  expect(lines({ any: [{ all: [app("a"), app("b")] }, PROOF] })).toEqual([["deploy", [PASSKEY]]]);
});

test("PV1 names for one thing become one, and known ones are used further in", () => {
  expect(lines(`${R}.application in ["a", "b"] && ${R}.application != "b"`)).toEqual([
    ["deploy", ["application a"]],
  ]);
  expect(lines(`${R}.application != "a" && ${R}.application != "b" && ${key("x")}`)).toEqual([
    ["deploy", ["application not a,b", "key x"]],
  ]);
  expect(lines(`${app("a")} || ${app("b")}`)).toEqual([["deploy", ["application a,b"]]]);
  expect(lines(`${app("a")} || ${R}.application != "a"`)).toEqual([["deploy", []]]);
  expect(lines({ all: [app("a"), { any: [app("b"), PROOF] }] })).toEqual([
    ["deploy", ["application a", PASSKEY]],
  ]);
  expect(lines({ all: [app("a"), { any: [app("a"), PROOF] }] })).toEqual([
    ["deploy", ["application a"]],
  ]);
});

test("PV1 a rule for several actions has a line for each that needs something else", () => {
  const actions = ["read", "deploy", "delete", "share"];
  expect(lines(PROOF, { actions })).toEqual([["read deploy delete share", [PASSKEY]]]);
  expect(lines(`${grant("read")} || ${grant("deploy")}`, { actions })).toEqual([
    ["read deploy", []],
    ["delete share", true],
  ]);
  expect(lines(`${grant("read")} || ${PROOF}`, { actions })).toEqual([
    ["read", []],
    ["deploy delete share", [PASSKEY]],
  ]);
});

test("PV11 without a rule or a policy it is refused, and a rule for more actions counts for each", () => {
  expect(needs([])).toBe("refused");
  expect(needs([grant()], { ...staging, action: "delete" })).toBe("refused");
  expect(needs([grant()], { ...staging, kind: "report" })).toBe("refused");
  const both = facts(file([PROOF], { actions: ["read", "deploy"] }));
  for (const action of ["read", "deploy"])
    expect(said(needsOf(both, { ...staging, action }).needs)).toBe(PASSKEY);
});

test("PV11 rules for another version never apply", () => {
  expect(needsOf(facts(file([grant()], { version: "v_0" })), staging)).toEqual({
    needs: "refused",
    unread: [],
  });
});

test("PV11 a file without words is named, because it may hold another way", () => {
  expect(needsOf(facts(file([]), UNREAD), staging)).toEqual({
    needs: "refused",
    unread: ["odd.yaml"],
  });
  expect(needsOf(facts(file([PROOF]), UNREAD), staging).unread).toEqual(["odd.yaml"]);
  const shared = JSON.stringify({
    apiVersion: "api.cerbos.dev/v1",
    exportVariables: { name: "common", definitions: { a: "P.attr.signals" } },
  });
  expect(needsOf(facts({ name: "shared.yaml", text: shared }), staging).unread).toEqual([]);
});

test("PV11 what can never be true here stays, and says why", () => {
  const never = (view: Need | string) =>
    typeof view === "object" && view.type === "check" ? view.never : "no check";
  const risk = `${A}.signals.risk.score == 3`;
  expect(never(needs([risk]))).toBe("nothing supplies this");
  expect(never(needs([COUNTRY]))).toBeUndefined();
  const opening = (kind: string) =>
    needsOf(facts(file([PROOF], { kind })), { ...staging, kind, key: "self" }).needs;
  // Signing in brings no such check, but an application that is open can ask for one.
  const atSignIn = (view: Need | string) =>
    typeof view === "object" && view.type === "check" && view.notAtSignIn === true;
  for (const kind of ["application", "project"])
    expect([kind, never(opening(kind)), atSignIn(opening(kind))]).toEqual([
      kind,
      undefined,
      kind === "application",
    ]);
});
