import { expect, test } from "bun:test";
import { makeCases } from "../src/cases.ts";
import { type File, readPage } from "../src/draft.ts";
import { caseFile, GENERATED } from "../src/files.ts";
import { catalog } from "./made-up.ts";

const S = "request.principal.attr.signals";
const policy = (kind: string, actions: string[], ...expressions: string[]): File => ({
  name: `${kind}.yaml`,
  text: `apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: a_1
  resource: ${kind}
  rules:
    - actions: ${JSON.stringify(actions)}
      effect: EFFECT_ALLOW
      roles: [authenticated]
      condition:
        match:
          all:
            of:
              - expr: '"${actions[0]}" in request.principal.attr.actionsHere'
${expressions.map((one) => `              - expr: '${one}'\n`).join("")}`,
});
const made = (...files: File[]) => makeCases(readPage(files, catalog).blocks, catalog, files);

test("P2-5 an expression that could be about any place is tried in every one", () => {
  const files = policy("application", ["open"], `!("device" in ${S}) || ${S}.device.managed`);
  const { unsure } = made(files);
  const places = new Set(unsure.map(({ question }) => question.resource.application));
  expect(places.size).toBe(4);
});

test("P2-5 a rule without words is tried with and without what it mentions", () => {
  const { cases, unsure } = made(policy("project", ["read", "deploy"], `${S}.device.managed`));
  expect(cases).toEqual([]);
  const has = (isThere: boolean) =>
    unsure.some(({ question: { signals } }) => "managed" in Object(signals.device) === isThere);
  expect([has(true), has(false)]).toEqual([true, true]);
  expect(new Set(unsure.map(({ question }) => question.action))).toEqual(
    new Set(["read", "deploy"]),
  );
});

test("P2-7 no two made cases have the same name, whatever a kind or value is called", () => {
  const tags = `["a, b", "a", "b"].exists(x, x in ${S}.device.tags)`;
  const files = [policy("application", ["open"], tags)];
  const { cases } = made(...files);
  expect(new Set(cases.map(({ name }) => name)).size).toBe(cases.length);
  const twoKinds = {
    ...catalog,
    applications: catalog.applications.map((one) => ({
      ...one,
      resources: [...one.resources, { kind: "folder", key: "staging" }],
      actions: { ...one.actions, folder: ["read"] },
    })),
  };
  const both = [policy("project", ["read"]), policy("folder", ["read"])];
  const all = makeCases(readPage(both, twoKinds).blocks, twoKinds, both).cases;
  expect(all.length).toBeGreaterThan(2);
  expect(() => caseFile(GENERATED, all, "draft_1")).not.toThrow();
});
