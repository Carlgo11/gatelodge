/**
 * PV11: compares what the portal says a policy needs with what the pinned Cerbos does, for policies
 * that a program made up. "Nothing more" has to be allowed with only the grant, and "refused" denied
 * with everything supplied. Anything else is denied with only the grant and allowed with everything,
 * because each check here is true once its fact is there. The lines of the list of policies are
 * compared too: together they have to allow exactly what Cerbos allows, and a line that never applies
 * is one that nothing here could make true. SEED tries other policies.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type ConditionView, explainPolicy } from "../../apps/iam/src/explain.ts";
import { requireOneMeaning } from "../../apps/iam/src/policy-format.ts";
import { type Line, linesOf, needsOf } from "../../apps/iam/src/requirements.ts";
import { SELECTORS, type Selector } from "../../apps/iam/src/selectors.ts";
import { compile } from "./image.ts";

const seed = Number(process.env.SEED ?? 1);
let state = seed;
/** Repeatable, so that a finding can be looked at again. */
function below(limit: number): number {
  state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
  return Math.floor((state / 2 ** 32) * limit);
}
const pick = <T>(from: readonly T[]): T => from[below(from.length)] as T;

const A = "request.principal.attr";
const R = "request.resource.attr";
const NAMES = [
  `${R}.application == "demo"`,
  `${R}.application != "demo"`,
  `${R}.application in ["demo", "wiki"]`,
  `R.attr.application != "wiki"`,
  `${R}.key == "staging"`,
  `R.attr.key in ["production"]`,
  `${R}.key != "staging"`,
];
const FACTS = [
  `${A}.boundProof == true`,
  `${A}.signals.country.code in ["SE", "NO"]`,
  `${A}.signals.device.managed == true`,
  `${A}.signals.local.hour < 18`,
  `${A}.signals.signIn.method == "passkey"`,
  // Without words, so it has to stay.
  `${A}.signals.country.code != "XX"`,
  `!(${A}.signals.device.managed == false)`,
];
const ACTIONS = ["read", "deploy"];
type Match = { expr: string } | { all: { of: Match[] } } | { any: { of: Match[] } };
const simple = () =>
  pick([
    `"${pick(ACTIONS)}" in ${A}.actionsHere`,
    pick(NAMES),
    pick(NAMES),
    pick(FACTS),
    pick(FACTS),
  ]);
/** Both ways to join conditions: in one expression, and as groups. */
function madeUp(depth = 0): Match {
  const several = () => Array.from({ length: 1 + below(3) }, () => madeUp(depth + 1));
  const kind = depth > 2 ? 0 : below(5);
  if (kind < 2) return { expr: simple() };
  if (kind === 2)
    return {
      expr: `${simple()} ${pick(["&&", "||"])} (${simple()} ${pick(["&&", "||"])} ${simple()})`,
    };
  return kind === 3 ? { all: { of: several() } } : { any: { of: several() } };
}

const TARGETS = ["demo", "wiki", "other"].flatMap((application) =>
  ["staging", "production"].map((key) => ({ application, key })),
);
type Target = (typeof TARGETS)[number];
const nameOf = ({ application, key }: Target) => `${application}_${key}`;
const everything = {
  boundProof: true,
  signals: {
    country: { code: "SE" },
    device: { managed: true },
    local: { weekday: 1, hour: 10, minute: 0, zone: "UTC" },
    signIn: { method: "passkey", time: "2030-01-07T08:58:00Z" },
  },
};
const only = { boundProof: false, signals: {} };

/** Only for this comparison: names are read, and any other check is true once its fact is there. */
const fits = (target: Target, { name, not, values }: Line["names"][number]) =>
  values.includes(target[name]) !== not;
function holds(view: ConditionView, target: Target, facts: boolean): boolean {
  if (view.type !== "check")
    return view.type === "all"
      ? view.of.every((part) => holds(part, target, facts))
      : view.of.some((part) => holds(part, target, facts));
  if (view.grant !== undefined) throw new Error("A line still names a grant");
  return view.target ? fits(target, view.target) : facts;
}
const allows = ({ never, names, needs }: Line, target: Target, facts: boolean) =>
  !never &&
  names.every((name) => fits(target, name)) &&
  needs.every((need) => holds(need, target, facts));

const folder = await mkdtemp(join(tmpdir(), "cerbos-needs-"));
const problems: string[] = [];
const seen = { nothing: 0, refused: 0, more: 0, lines: 0, never: 0 };
try {
  const files: { name: string; text: string }[] = [];
  // Cerbos mixes up some conditions, which the service refuses. See run.ts.
  const meanings = new Map<string, { name: string; meaning: string }>();
  for (let i = 0; i < 150; i++) {
    const policy = {
      apiVersion: "api.cerbos.dev/v1",
      resourcePolicy: {
        version: "v",
        resource: `k${i}`,
        rules: Array.from({ length: 1 + below(3) }, () => {
          return {
            actions: below(3) === 0 ? ACTIONS : [pick(ACTIONS)],
            effect: "EFFECT_ALLOW",
            roles: ["authenticated"],
            ...(below(12) === 0 ? {} : { condition: { match: madeUp() } }),
          };
        }),
      },
    };
    try {
      requireOneMeaning(`k${i}.yaml`, policy, meanings);
    } catch {
      continue;
    }
    files.push({ name: `k${i}.yaml`, text: JSON.stringify(policy) });
  }
  const linesFor = new Map<string, Line[]>();
  for (const { name, text } of files) {
    const view = explainPolicy(text);
    if (view?.type !== "resource") throw new Error(`No view of ${text}`);
    const lines = view.rules.flatMap((rule) => linesOf(view.kind, rule));
    linesFor.set(view.kind, lines);
    for (const line of lines) {
      seen.lines++;
      if (line.never) seen.never++;
      else if (!TARGETS.some((target) => allows(line, target, true)))
        problems.push(`A line of ${text} never applies and does not say so`);
    }
    await Bun.write(join(folder, name), text);
  }
  const kinds = files.map(({ name }) => name.replace(".yaml", ""));
  const asked = kinds.flatMap((kind) => TARGETS.map((target) => ({ kind, target })));
  const principals = Object.entries({ only, everything }).flatMap(([name, facts]) =>
    ACTIONS.map((action) => [
      `${name}_${action}`,
      { id: "a", roles: ["authenticated"], attr: { ...facts, actionsHere: [action] } },
    ]),
  );
  const suite = {
    name: "needs",
    principals: Object.fromEntries(principals),
    resources: Object.fromEntries(
      asked.map(({ kind, target }) => [
        `${kind}_${nameOf(target)}`,
        { id: "x", kind, policyVersion: "v", attr: target },
      ]),
    ),
    // One expectation is needed. The report names the real answer, whatever is expected.
    tests: ["only", "everything"].flatMap((facts) =>
      ACTIONS.map((action) => ({
        name: `${facts} ${action}`,
        input: {
          principals: [`${facts}_${action}`],
          resources: asked.map(({ kind, target }) => `${kind}_${nameOf(target)}`),
          actions: [action],
        },
        expected: [
          {
            principal: `${facts}_${action}`,
            resource: `${kinds[0]}_${nameOf(TARGETS[0] as (typeof TARGETS)[number])}`,
            actions: { [action]: "EFFECT_ALLOW" },
          },
        ],
      })),
    ),
  };
  await Bun.write(join(folder, "needs_test.yaml"), JSON.stringify(suite));
  await Bun.$`chmod -R a+rX ${folder}`;
  const report = await compile(folder);
  if (report.compileErrors || report.suites?.[0]?.error)
    throw new Error(JSON.stringify(report).slice(0, 2000));
  const effects = new Map<string, string>();
  for (const { name, principals } of report.suites?.[0]?.testCases ?? [])
    for (const { resources } of principals)
      for (const { name: resource, actions } of resources)
        for (const { details } of actions)
          effects.set(
            `${name} ${resource}`,
            details.success?.effect ?? details.failure?.actual ?? "",
          );
  const selectors: Selector[] = [
    ...SELECTORS,
    { id: "country.code", kind: "text", name: "Country" },
    { id: "device.managed", kind: "boolean", name: "Managed device" },
  ];
  for (const { kind, target } of asked)
    for (const action of ACTIONS) {
      const { needs } = needsOf({ revision: "v", files, selectors }, { kind, action, ...target });
      const at = `${action} ${kind}_${nameOf(target)}`;
      const answers = [effects.get(`only ${at}`), effects.get(`everything ${at}`)];
      if (!answers.every((effect) => effect === "EFFECT_ALLOW" || effect === "EFFECT_DENY"))
        throw new Error(`No answer for ${at}`);
      const allowed = answers.map((effect) => effect === "EFFECT_ALLOW");
      const lines = linesFor.get(kind)?.filter(({ actions }) => actions.includes(action)) ?? [];
      const listed = [false, true].map((facts) =>
        lines.some((line) => allows(line, target, facts)),
      );
      if (!Bun.deepEquals(allowed, listed))
        problems.push(`The list allows ${listed}, but Cerbos ${allowed} for ${at}`);
      const says = typeof needs === "string" ? needs : "more";
      seen[says]++;
      const expected = { nothing: [true, true], refused: [false, false], more: [false, true] }[
        says
      ];
      if (!Bun.deepEquals(allowed, expected))
        problems.push(
          `${says}, but Cerbos allows ${allowed} for ${at}: ${files.find(({ name }) => name === `${kind}.yaml`)?.text}`,
        );
    }
} finally {
  await rm(folder, { recursive: true });
}
console.log(`What policies need, compared with Cerbos (seed ${seed}): ${JSON.stringify(seen)}`);
const { never, ...others } = seen;
if (never < 20 || Math.min(...Object.values(others)) < 50)
  problems.push("Too few of one kind to prove anything");
if (problems.length > 0) {
  console.error(problems.slice(0, 20).join("\n"));
  process.exit(1);
}
