import { expect, test } from "bun:test";
import { join } from "node:path";
import { ROOT, run } from "../integration/stack.ts";

const read = (path: string) => Bun.file(join(ROOT, path)).text();

test("every part of a suite runs before a release and in verify", async () => {
  const [workflow, verify] = await Promise.all([
    read(".github/workflows/ci.yml"),
    read("scripts/verify.ts"),
  ]);
  const { jobs } = Bun.YAML.parse(workflow) as {
    jobs: { kubernetes: { strategy: { matrix: { suite: string[] } } } };
  };
  const expected: string[] = [];
  for (const suite of ["chart", "ssoctl"]) {
    // Without starting anything, it names its parts.
    const { code, stderr } = await run(["bun", join(ROOT, `tests/${suite}/run.ts`), "?"]);
    const parts = /usage: \S+ \[([a-z|]+)\]/.exec(stderr)?.[1]?.split("|") ?? [];
    expect([code, parts.length > 1]).toEqual([1, true]);
    expected.push(...parts.map((part) => `test:${suite} ${part}`));
  }
  expect(jobs.kubernetes.strategy.matrix.suite.toSorted()).toEqual(expected.toSorted());
  const lanes = [...verify.matchAll(/"(test:(?:chart|ssoctl)[^"]*)"/g)].map(([, suite]) => suite);
  expect(lanes.toSorted()).toEqual(expected.toSorted());
});
