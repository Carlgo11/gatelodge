import type { Config } from "./config.ts";
import { type PolicyEvaluator, PolicyUnavailable } from "./policy.ts";
import { readCatalog } from "./policy-catalog.ts";
import { expectedPolicies, type PolicyFiles } from "./policy-package.ts";

/** Stands in the audit log for a version and a digest. A digest never looks like this. */
export const NO_POLICIES = "none";

interface StartedPolicies {
  evaluator: PolicyEvaluator;
  revision: string;
  digest: string;
  /** The applications to ask questions about. */
  clientIds: string[];
  expected: PolicyFiles | { problem: string };
}

/**
 * Wrong policies must not keep anyone from signing in, and must not give anyone anything. So nothing
 * but the evaluator changes: this one never answers, which every decision treats as an outage.
 */
export async function startPolicies(
  {
    policyVersion,
    policyService: { policies, applications },
    clients,
  }: Pick<Config, "policyVersion" | "clients"> & {
    policyService: Pick<Config["policyService"], "policies" | "applications">;
  },
  evaluator: PolicyEvaluator,
): Promise<StartedPolicies> {
  try {
    const catalog = applications ? await readCatalog(applications) : [];
    const expected = await expectedPolicies(policies, policyVersion, catalog);
    const { revision, digest } = expected;
    // Without a catalog, the configuration names them too.
    const clientIds = (
      applications ? catalog : clients.filter(({ state }) => state !== "removed")
    ).map(({ clientId }) => clientId);
    return { evaluator, revision, digest, clientIds, expected };
  } catch (error) {
    return {
      evaluator: () => Promise.reject(new PolicyUnavailable("no policies")),
      revision: NO_POLICIES,
      digest: NO_POLICIES,
      clientIds: [],
      expected: { problem: error instanceof Error ? error.message : "unknown" },
    };
  }
}
