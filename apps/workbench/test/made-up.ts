import { type Catalog, describeCatalog, parseCatalog } from "../../iam/src/policy-catalog.ts";
import { CONDITIONS, SOURCES } from "../../iam/test/conditions.ts";
import type { Node, Rule } from "../src/rules.ts";

/** Rules that a program made up. The same seed gives the same ones. */
export function makeUp(seed: number) {
  let state = seed;
  const below = (limit: number) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 2 ** 32) * limit);
  };
  const pick = <T>(from: readonly T[]): T => from[below(from.length)] as T;
  const several = <T>(most: number, one: () => T): T[] =>
    Array.from({ length: 1 + below(most) }, one);
  const condition = (kind: string): Node => {
    // Nobody can open an application with the proof for an operation.
    const usable = CONDITIONS.filter(
      (one) => kind !== "application" || one.condition.selector !== "boundProof",
    );
    return { type: "condition", condition: pick(usable).condition };
  };
  const other = { all: "any", any: "all" } as const;
  const group = (kind: string, type: "all" | "any", depth: number): Node => {
    const of = Array.from({ length: 2 + below(2) }, () =>
      depth < 3 && below(3) === 0 ? group(kind, other[type], depth + 1) : condition(kind),
    );
    return { type, of };
  };
  const rule = (kind: string): Rule => {
    const place = pick<Rule["place"]>([
      {},
      { applications: { not: false, values: ["demo"] } },
      { applications: { not: false, values: ["demo", "wiki"] } },
      { applications: { not: true, values: ["wiki"] } },
      ...(kind === "application"
        ? []
        : [
            { applications: { not: false, values: ["demo"] }, keys: ["staging"] },
            { applications: { not: false, values: ["demo"] }, keys: ["staging", "production"] },
          ]),
    ]);
    const when = several(3, () => (below(3) === 0 ? group(kind, "any", 1) : condition(kind)));
    return { place, when };
  };
  return { below, pick, several, rules: (kind: string) => several(3, () => rule(kind)) };
}

const project = ["staging", "production"].map((key) => ({ kind: "project", key }));
export const catalog: Catalog = parseCatalog(
  describeCatalog(
    ["demo", "wiki", "other"].map((clientId) => ({
      clientId,
      resources: project,
      actions: { project: ["read", "deploy"] },
    })),
    SOURCES,
    "UTC",
  ),
);
