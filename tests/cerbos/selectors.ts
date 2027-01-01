/**
 * P2-2: the pinned Cerbos decides every condition that the workspace can write as its words say, on
 * both sides of each limit, and denies what is missing, empty, unknown or of another type. The file
 * with them also has to pass every check that IAM does at its start.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { packPolicies } from "../../apps/iam/src/policy-package.ts";
import { selectorsOf, writeCondition } from "../../apps/iam/src/selectors.ts";
import { CONDITIONS, SOURCES } from "../../apps/iam/test/conditions.ts";
import { compile } from "./image.ts";

const selectors = selectorsOf(SOURCES);
const usual = {
  now: "2030-01-02T12:00:00Z",
  local: { weekday: 3, hour: 12, minute: 0, zone: "UTC" },
  signIn: { method: "password", time: "2030-01-02T00:00:00Z" },
};
const cases = CONDITIONS.map((one, i) => {
  const { selector: id } = one.condition;
  const proof = id === "boundProof";
  const isBuiltIn = proof || id.startsWith("local.") || id.startsWith("signIn.");
  const no = one.no.map((signals) => ({ signals, proof: false }));
  return {
    action: `a${i}`,
    expr: writeCondition(selectors.find((known) => known.id === id) as never, one.condition),
    asked: [
      ...one.yes.map((signals) => ({ signals, proof: false, effect: "EFFECT_ALLOW" })),
      ...(proof ? [{ signals: {}, proof: true, effect: "EFFECT_ALLOW" }] : []),
      // Nothing supplies it at all, or only the source is there.
      ...[...no, ...(isBuiltIn && !proof ? [] : [{ signals: {}, proof: false }])].map((given) => ({
        ...given,
        effect: "EFFECT_DENY",
      })),
    ],
  };
});

const folder = await mkdtemp(join(tmpdir(), "cerbos-selectors-"));
try {
  const policy = {
    apiVersion: "api.cerbos.dev/v1",
    resourcePolicy: {
      version: "v",
      resource: "application",
      rules: cases.map(({ action, expr }) => ({
        actions: [action],
        effect: "EFFECT_ALLOW",
        roles: ["authenticated"],
        condition: { match: { expr } },
      })),
    },
  };
  await Bun.write(join(folder, "application.yaml"), JSON.stringify(policy));
  const policyVersion = await packPolicies(folder, "written_1");
  const principals = Object.fromEntries(
    cases.flatMap(({ action, asked }) =>
      asked.map(({ signals, proof }, at) => [
        `${action}_${at}`,
        {
          id: "person",
          roles: ["authenticated"],
          attr: { actionsHere: [], boundProof: proof, signals: { ...usual, ...signals } },
        },
      ]),
    ),
  );
  const test = {
    name: "written",
    principals,
    resources: { it: { id: "resource", kind: "application", policyVersion } },
    tests: cases.map(({ action, asked }) => ({
      name: action,
      input: {
        principals: asked.map((_, at) => `${action}_${at}`),
        resources: ["it"],
        actions: [action],
      },
      expected: asked.map(({ effect }, at) => ({
        principal: `${action}_${at}`,
        resource: "it",
        actions: { [action]: effect },
      })),
    })),
  };
  await Bun.write(join(folder, "application_test.yaml"), JSON.stringify(test));
  await Bun.$`chmod -R a+rX ${folder}`;
  const { compileErrors, suites } = await compile(folder);
  if (compileErrors) throw new Error(JSON.stringify(compileErrors, null, 2));
  const wrong: string[] = [];
  let count = 0;
  for (const { name, principals: answered } of suites?.[0]?.testCases ?? [])
    answered.forEach(({ resources }, at) => {
      count++;
      const { failure } = resources[0]?.actions[0]?.details ?? {};
      const one = cases.find(({ action }) => action === name);
      if (failure)
        wrong.push(`${failure.actual} for ${JSON.stringify(one?.asked[at])}: ${one?.expr}`);
    });
  const expected = cases.reduce((sum, { asked }) => sum + asked.length, 0);
  if (count !== expected) wrong.push(`${count} answers instead of ${expected}`);
  if (wrong.length > 0) throw new Error(wrong.join("\n"));
  console.log(`${cases.length} written conditions, ${count} answers as their words say`);
} finally {
  await rm(folder, { recursive: true });
}
