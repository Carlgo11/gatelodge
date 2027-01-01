import type { PolicyEvaluator, PolicyInput } from "./policy.ts";

// When a denial becomes a request for the passkey. The service and the simulation in the policy
// workspace both use this, so that the simulation cannot say something else than what happens.

/** A passkey check this recent cannot be improved, so nobody is sent around in circles. */
const NEW_SIGN_IN_SECONDS = 60;

type Better = Partial<Pick<PolicyInput, "boundProof" | "signals">>;
/** What a new passkey check would change. Null if it would change nothing. */
export function betterEvidence(kind: string, signals: PolicyInput["signals"]): Better | null {
  // An open application confirms one operation. Opening one takes a new sign-in.
  if (kind !== "application") return { boundProof: true };
  const { method, time } = signals.signIn;
  const age = Date.parse(signals.now) - Date.parse(time);
  if (method === "passkey" && age < NEW_SIGN_IN_SECONDS * 1000) return null;
  return { signals: { ...signals, signIn: { method: "passkey", time: signals.now } } };
}

export type Step = "allow" | "step_up" | "deny";
/**
 * Whether better evidence would help matters only after the plain question was denied. That answer
 * never allows. It only says what to ask the person for.
 */
export async function askWithStep(
  evaluator: PolicyEvaluator,
  plain: PolicyInput,
  better: Better | null,
): Promise<Step> {
  if ((await evaluator(plain)) === "allow") return "allow";
  return better && (await evaluator({ ...plain, ...better })) === "allow" ? "step_up" : "deny";
}
