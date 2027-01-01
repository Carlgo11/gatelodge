import { z } from "zod";
import { isPlain } from "../../iam/src/plain.ts";
import type { Step } from "../../iam/src/policy-step.ts";
import { betterEvidence } from "../../iam/src/policy-step.ts";
import type { Case } from "./cases.ts";
import type { File } from "./draft.ts";
import type { Question } from "./simulate.ts";

// Test cases are files in the form of Cerbos, so that CI can run them without this program.

/** Made anew with every change. Every other test file belongs to people. */
export const GENERATED = "generated_test.yaml";
/** Where the page puts the cases that people write in it. */
export const OWN = "cases_test.yaml";
/** One that a person wrote may also expect to be asked for the passkey. */
export interface OwnCase {
  name: string;
  question: Question;
  expected: Step;
}
const AGAIN = ", with a new passkey check";

const HEAD = {
  [GENERATED]: "# Made from the rules by the policy workspace, and made again with every change.\n",
  [OWN]: "# Cases of your own. The policy workspace changes them only when you do.\n",
};
/** As many lines as cases, so that a difference can be read. */
const flow = (value: unknown) => JSON.stringify(value);
export function caseFile(
  name: keyof typeof HEAD,
  cases: readonly (Case | OwnCase)[],
  version: string,
): File {
  const principals = new Map<string, Pick<Question, "actionsHere" | "boundProof" | "signals">>();
  const tests = new Map<
    string,
    { place: Question["resource"]; action: string; expected: Map<string, string> }
  >();
  const add = (title: string, { resource, action, ...attr }: Question, allowed: boolean) => {
    if (principals.has(title)) throw new Error(`Two cases have the name ${title}`);
    principals.set(title, {
      actionsHere: attr.actionsHere,
      boundProof: attr.boundProof,
      signals: attr.signals,
    });
    const key = flow([resource, action]);
    const test = tests.get(key) ?? { place: resource, action, expected: new Map() };
    test.expected.set(title, allowed ? "EFFECT_ALLOW" : "EFFECT_DENY");
    tests.set(key, test);
  };
  for (const { name: title, question, expected } of cases) {
    add(title, question, expected === "allow");
    if (expected !== "step_up") continue;
    const better = betterEvidence(question.resource.kind, question.signals);
    if (!better) throw new Error(`${title}: nobody is asked again right after a passkey check`);
    add(title + AGAIN, { ...question, ...better }, true);
  }
  const all = [...tests.values()];
  // By place, as they are read, so that the order they were added in makes no other file.
  const titles = all.flatMap(({ expected }) => [...expected.keys()]);
  const names = (place: Question["resource"]) => `${place.application} ${place.key}`;
  const resources = new Map(all.map(({ place }) => [`${place.kind} ${names(place)}`, place]));
  const lines = [
    `name: ${flow(name.replace("_test.yaml", ""))}`,
    "principals:",
    ...titles.map(
      (title) =>
        `  ${flow(title)}: ${flow({ id: "person", roles: ["authenticated"], attr: principals.get(title) })}`,
    ),
    "resources:",
    ...[...resources].map(
      ([title, { kind, application, key }]) =>
        `  ${flow(title)}: { id: resource, kind: ${flow(kind)}, policyVersion: ${version}, attr: ${flow({ application, key })} }`,
    ),
    "tests:",
    ...all.flatMap(({ place, action, expected }) => [
      `  - name: ${flow(`${place.kind} ${names(place)}, ${action}`)}`,
      "    input:",
      "      principals:",
      ...[...expected.keys()].map((title) => `        - ${flow(title)}`),
      `      resources: [${flow(`${place.kind} ${names(place)}`)}]`,
      `      actions: [${flow(action)}]`,
      "    expected:",
      ...[...expected].map(
        ([principal, effect]) =>
          `      - ${flow({ principal, resource: `${place.kind} ${names(place)}`, actions: { [action]: effect } })}`,
      ),
    ]),
  ];
  return { name, text: cases.length === 0 ? "" : `${HEAD[name]}${lines.join("\n")}\n` };
}

const facts = z.record(
  z.string(),
  z.union([z.string(), z.number(), z.boolean(), z.array(z.string())]),
);
export const question = z.strictObject({
  resource: z.strictObject({ kind: z.string(), application: z.string(), key: z.string() }),
  action: z.string(),
  actionsHere: z.array(z.string()),
  boundProof: z.boolean(),
  signals: z
    .object({
      now: z.iso.datetime(),
      local: z.strictObject({
        weekday: z.int().min(1).max(7),
        hour: z.int().min(0).max(23),
        minute: z.int().min(0).max(59),
        zone: z.string(),
      }),
      signIn: z.strictObject({ method: z.enum(["passkey", "password"]), time: z.iso.datetime() }),
    })
    .catchall(facts),
});
const suite = z.strictObject({
  name: z.string(),
  principals: z.record(
    z.string(),
    z.strictObject({
      id: z.literal("person"),
      roles: z.tuple([z.literal("authenticated")]),
      attr: question.pick({ actionsHere: true, boundProof: true, signals: true }),
    }),
  ),
  resources: z.record(
    z.string(),
    z.strictObject({
      id: z.literal("resource"),
      kind: z.string(),
      policyVersion: z.string(),
      attr: z.strictObject({ application: z.string(), key: z.string() }),
    }),
  ),
  tests: z.array(
    z.strictObject({
      name: z.string(),
      input: z.strictObject({
        principals: z.array(z.string()),
        resources: z.tuple([z.string()]),
        actions: z.tuple([z.string()]),
      }),
      expected: z.array(
        z.strictObject({
          principal: z.string(),
          resource: z.string(),
          actions: z.record(z.string(), z.enum(["EFFECT_ALLOW", "EFFECT_DENY"])),
        }),
      ),
    }),
  ),
});
/**
 * The cases in a file of this form, or null if it is written in another one. Cerbos runs it then. The
 * file that the page writes has to be exactly what it would write, or something in it would be lost.
 */
export function readCases({ name, text }: File): OwnCase[] | null {
  if (text.trim() === "") return [];
  const cases = casesIn(text);
  if (name !== OWN || !cases) return cases;
  const version = /policyVersion: (\w+), attr/.exec(text)?.[1] ?? "";
  const same = (one: string) => one.replaceAll("\r\n", "\n");
  try {
    return same(caseFile(OWN, cases, version).text) === same(text) ? cases : null;
  } catch {
    return null;
  }
}
function casesIn(text: string): OwnCase[] | null {
  let parsed: unknown;
  try {
    parsed = Bun.YAML.parse(text);
  } catch {
    return null;
  }
  const read = suite.safeParse(parsed);
  if (!read.success) return null;
  const { principals, resources, tests } = read.data;
  const cases = new Map<string, OwnCase>();
  for (const { input, expected } of tests) {
    const [resource] = input.resources;
    const [action] = input.actions;
    const place = resources[resource];
    if (!place) return null;
    for (const name of input.principals) {
      const person = principals[name];
      const effect = expected.find((one) => one.principal === name)?.actions[action];
      if (!person || !effect || cases.has(name) || !isPlain(name)) return null;
      cases.set(name, {
        name,
        question: {
          resource: { kind: place.kind, ...place.attr },
          action,
          ...person.attr,
        } as Question,
        expected: effect === "EFFECT_ALLOW" ? "allow" : "deny",
      });
    }
  }
  for (const [name, one] of cases) {
    const again = cases.get(name + AGAIN);
    if (again?.expected !== "allow" || one.expected !== "deny") continue;
    // Somebody may have given two cases such names.
    const better = betterEvidence(one.question.resource.kind, one.question.signals);
    if (!better || !Bun.deepEquals(again.question, { ...one.question, ...better })) continue;
    one.expected = "step_up";
    cases.delete(name + AGAIN);
  }
  return [...cases.values()];
}
