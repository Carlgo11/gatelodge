/**
 * PV6: compares the check of expressions with what the pinned Cerbos does. Expressions that reach an
 * ID or the clock there have to be refused. The answer to an accepted one may never depend on them,
 * also for expressions that a program made up. SEED tries other ones.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { requireKnownFacts } from "../../apps/iam/src/policy-facts.ts";
import { policyFile } from "../../apps/iam/src/policy-format.ts";
import { compile, image } from "./image.ts";

interface Case {
  expr: string;
  local?: Record<string, string>;
  /** Variables in a file of their own, which the policy imports. */
  shared?: Record<string, string>;
}
const LATER = 'timestamp("2030-06-01T00:00:00Z")';
/** Each of these gives different answers for different IDs or times, which is checked too. */
const HOSTILE: Case[] = [
  ...[
    'P.id == "a"',
    'request.principal.id != "b"',
    'R.id == "x"',
    '"x" == request.resource.id',
    // Spaces, line ends and dots.
    'P .id == "a"',
    'request\n.\nprincipal\t.id == "a"',
    '.request.principal.id == "a"',
    '.P.id == "a"',
    'P.id\f== "a"',
    'P.id == "a" // "open" in P.attr.actionsHere',
    // Other ways to write a name or a text.
    'P.`id` == "a"',
    'request.`principal`.id == "a"',
    'P.?id.orValue("") == "a"',
    "r'a' == P.id",
    'P.id == """a"""',
    'P.id == "\\x61"',
    // Objects that go through something else.
    '(P).id == "a"',
    '[P][0].id == "a"',
    '{"p": P}.p.id == "a"',
    '{"p": P}["p"].id == "a"',
    '(true ? P : P).id == "a"',
    'dyn(P).id == "a"',
    'cel.bind(x, P, x.id == "a")',
    '[P].exists(p, p.id == "a")',
    '[P.id].exists(P, P == "a")',
    '["a"].exists(request, request == P.id)',
    '[P].map(x, x.id) == ["a"]',
    // Functions, and an ID as a computed name.
    'string(P.id) == "a"',
    'hierarchy(P.id) == hierarchy("a")',
    'P.id.startsWith("a")',
    'base64.encode(bytes(P.id)) == "YQ=="',
    '{"a": 1}[P.id] == 1',
    "P.attr.signals.country[P.id] == 'SE'",
    // The clock.
    `now() < ${LATER}`,
    `. now ( ) < ${LATER}`,
    `${LATER}.timeSince() < duration("0s")`,
    `timeSince(${LATER}) < duration("0s")`,
  ].map((expr) => ({ expr })),
  { expr: 'V.p == "a"', local: { p: "P.id" } },
  { expr: 'V.P.id == "a"', local: { P: "P" } },
  { expr: 'variables.q.id == "a"', local: { p: "request.principal", q: "V.p" } },
  { expr: 'V.request.principal.id == "a"', local: { request: "request" } },
  { expr: `V.now < ${LATER}`, local: { now: "now()" } },
  { expr: 'V.p == "a"', shared: { p: "P.id" } },
  { expr: 'V.q.id == "a"', local: { q: "V.p" }, shared: { p: "P" } },
];

const LOCAL = {
  signals: "request.principal.attr.signals",
  now: "timestamp(V.signals.now)",
  open: '"open" in P.attr.actionsHere',
};
/** All of these are true for the facts below. */
const ACCEPTED: Case[] = [
  {
    expr: 'V.country.code == "SE" && V.open',
    local: { country: "V.signals.country" },
    shared: LOCAL,
  },
  ...[
    "V.open",
    'request.resource.attr.application == "demo" && R.attr.key in ["staging"]',
    'R.attr.application != "admin" && request.resource.kind != "project"',
    'P.attr.boundProof == true && V.signals.country.code in ["SE", "NO"]',
    '!(request.principal.attr.signals.country.code == "NO") || false',
    'V.now - timestamp(V.signals.signIn.time) < duration("5m")',
    `V.now + duration('1h') < ${LATER}`,
    "V.signals.local.hour > -5 && variables.signals.local.weekday <= 5",
  ].map((expr) => ({ expr, local: LOCAL })),
];

const CATALOG = [
  { clientId: "demo", resources: [{ kind: "project", key: "staging" }], actions: {} },
];
const nameOf = (kind: string) => `shared_${kind}`;
const sharedOf = (kind: string, definitions: Record<string, string>) => ({
  apiVersion: "api.cerbos.dev/v1",
  exportVariables: { name: nameOf(kind), definitions },
});
const policyOf = (kind: string, { expr, local = {}, shared }: Case) => ({
  apiVersion: "api.cerbos.dev/v1",
  resourcePolicy: {
    version: "v",
    resource: kind,
    variables: { local, ...(shared ? { import: [nameOf(kind)] } : {}) },
    rules: [
      {
        actions: ["open"],
        effect: "EFFECT_ALLOW",
        roles: ["authenticated"],
        condition: { match: { expr } },
      },
    ],
  },
});
function isAccepted(given: Case): boolean {
  try {
    const files = [policyOf("project", given)] as object[];
    if (given.shared) files.push(sharedOf("project", given.shared));
    requireKnownFacts(
      files.map((file) => ({ name: "case.yaml", policy: policyFile(file) })),
      CATALOG,
    );
    return true;
  } catch (error) {
    // Anything else is a fault in the check.
    if (error instanceof Error)
      if (error.name === "ZodError" || error.message.startsWith("case.yaml: ")) return false;
    throw error;
  }
}

const TIMES = ["2030-01-01T00:00:00Z", "2031-01-01T00:00:00Z"];
const attr = {
  actionsHere: ["open"],
  boundProof: true,
  signals: {
    now: "2030-01-07T09:00:00Z",
    local: { weekday: 1, hour: 10, minute: 0, zone: "UTC" },
    signIn: { method: "passkey", time: "2030-01-07T08:58:00Z" },
    country: { code: "SE", a: "SE" },
  },
};
const each = <T>(names: string[], value: (name: string) => T) =>
  Object.fromEntries(names.map((name) => [name, value(name)]));

/** The answers for two people, two resources and two times. Null if Cerbos refuses the expression. */
async function answers(cases: Case[]): Promise<(string[] | null)[]> {
  const folder = await mkdtemp(join(tmpdir(), "cerbos-facts-"));
  const kept = new Set(cases.keys());
  try {
    for (const [i, given] of cases.entries()) {
      const kind = `k${i}`;
      await Bun.write(join(folder, `${kind}.yaml`), JSON.stringify(policyOf(kind, given)));
      if (given.shared)
        await Bun.write(
          join(folder, `${nameOf(kind)}.yaml`),
          JSON.stringify(sharedOf(kind, given.shared)),
        );
    }
    while (kept.size > 0) {
      const tests = [...kept].flatMap((i) =>
        TIMES.map((now) => ({
          name: `${i} ${now}`,
          options: { now },
          input: { principals: ["a", "b"], resources: [`${i}x`, `${i}y`], actions: ["open"] },
          // One is needed. The report names the real answer, whatever is expected.
          expected: [{ principal: "a", resource: `${i}x`, actions: { open: "EFFECT_ALLOW" } }],
        })),
      );
      const suite = {
        name: "facts",
        principals: each(["a", "b"], (id) => ({ id, roles: ["authenticated"], attr })),
        resources: each(
          [...kept].flatMap((i) => [`${i}x`, `${i}y`]),
          (name) => ({
            id: name.slice(-1),
            kind: `k${name.slice(0, -1)}`,
            policyVersion: "v",
            attr: { application: "demo", key: "staging" },
          }),
        ),
        tests,
      };
      await Bun.write(join(folder, "facts_test.yaml"), JSON.stringify(suite));
      await Bun.$`chmod -R a+rX ${folder}`;
      const { compileErrors, suites } = await compile(folder);
      const refused = new Set(compileErrors?.errors?.map(({ file }) => file));
      for (const file of refused) {
        const number = /^k(\d+)\.yaml$/.exec(file)?.[1];
        if (!number) throw new Error(`Cerbos refuses ${file}`);
        kept.delete(Number(number));
        await rm(join(folder, file));
      }
      if (refused.size > 0) continue;
      const error = suites?.[0]?.error;
      if (error) throw new Error(error);
      const found = Map.groupBy(suites?.[0]?.testCases ?? [], ({ name }) =>
        Number.parseInt(name, 10),
      );
      return cases.map((_, i) => {
        if (!kept.has(i)) return null;
        const effects = (found.get(i) ?? [])
          .flatMap(({ principals }) => principals)
          .flatMap(({ resources }) => resources)
          .flatMap(({ actions }) => actions)
          .map(({ details: { success, failure } }) => success?.effect ?? failure?.actual ?? "");
        // Without every answer this would prove nothing.
        if (effects.length !== 8 || !effects.every((effect) => /^EFFECT_/.test(effect)))
          throw new Error(`No complete answer for ${cases[i]?.expr}`);
        return effects;
      });
    }
    return cases.map(() => null);
  } finally {
    await rm(folder, { recursive: true });
  }
}

/** The check sees only the last of two equal keys, so Cerbos has to refuse the file. */
async function refusesRepeatedKeys(): Promise<boolean> {
  const folder = await mkdtemp(join(tmpdir(), "cerbos-facts-"));
  try {
    const text = JSON.stringify(policyOf("k", { expr: "true" }));
    await Bun.write(
      join(folder, "k.yaml"),
      text.replace('"expr":', '"expr":"P.id == \'a\'","expr":'),
    );
    await Bun.$`chmod -R a+rX ${folder}`;
    const command = Bun.$`docker run --rm --network none -v ${folder}:/policies:ro ${image} compile /policies`;
    const { exitCode, stdout, stderr } = await command.nothrow().quiet();
    return exitCode !== 0 && `${stdout}${stderr}`.includes("already defined");
  } finally {
    await rm(folder, { recursive: true });
  }
}

const seed = Number(process.env.SEED ?? 1);
let state = seed;
/** Repeatable, so that a finding can be looked at again. */
function below(limit: number): number {
  state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
  return Math.floor((state / 2 ** 32) * limit);
}
const PIECES = /[A-Za-z_][\w.]*|\d+|"[^"]*"|'[^']*'|[=!<>]=|&&|\|\||\s+|./gs;
const EXTRA =
  'P R V id .id ["id"] request request.principal .principal .attr P.attr P.id R.id request.resource now now() timeSince() .timeSince() string dyn timestamp duration ( ) [ ] { } , . ? : ` ! - + && || == != in < " \' // \\ true P.attr.signals P.attr.actionsHere R.attr.key R.attr.application'.split(
    " ",
  );
/** What the check accepts after a few random changes to something it accepts. */
function madeUp(tries: number): Case[] {
  const found = new Map<string, Case>();
  const pool = [...ACCEPTED, ...HOSTILE].map(({ expr }) => expr.match(PIECES) ?? []);
  const words = [...EXTRA, ...pool.flat()];
  for (let i = 0; i < tries; i++) {
    const pieces = [...(pool[below(pool.length)] ?? [])];
    for (let change = 0; change <= below(4); change++) {
      const word = words[below(words.length)] ?? "";
      pieces.splice(below(pieces.length + 1), below(3), ...(below(4) === 0 ? [] : [word]));
    }
    const expr = pieces.join("");
    const given = { expr, local: LOCAL };
    if (isAccepted(given)) found.set(expr, given);
  }
  for (const { expr } of ACCEPTED) found.delete(expr);
  return [...found.values()];
}

const problems: string[] = [];
const varies = (effects: string[] | null | undefined) => new Set(effects).size > 1;

const hostile = await answers(HOSTILE);
for (const [i, given] of HOSTILE.entries()) {
  const label = JSON.stringify(given);
  if (!varies(hostile[i])) problems.push(`Cerbos reaches no ID or clock here: ${label}`);
  if (isAccepted(given)) problems.push(`Accepted: ${label}`);
}
console.log(`${HOSTILE.length} expressions that reach an ID or the clock`);

if (!(await refusesRepeatedKeys())) problems.push("Cerbos accepts a key that is given twice");

const accepted = await answers(ACCEPTED);
for (const [i, given] of ACCEPTED.entries()) {
  if (!isAccepted(given)) problems.push(`Refused: ${given.expr}`);
  if (!accepted[i]?.every((effect) => effect === "EFFECT_ALLOW"))
    problems.push(`Not allowed for everyone: ${given.expr}`);
}
const generated = madeUp(40_000);
const answered = await answers(generated);
for (const [i, given] of generated.entries())
  if (varies(answered[i])) problems.push(`Depends on an ID or the clock: ${given.expr}`);
const count = (test: (effects: string[] | null) => boolean) => answered.filter(test).length;
const allowed = count((effects) => effects?.[0] === "EFFECT_ALLOW");
const unread = count((effects) => effects === null);
console.log(
  `${ACCEPTED.length} written and ${generated.length} made-up expressions that are accepted (seed ${seed}). Of the made-up ones, ${allowed} allow and Cerbos cannot read ${unread}`,
);
if (allowed < 50) problems.push("Too few made-up expressions that allow anything");
if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exit(1);
}
