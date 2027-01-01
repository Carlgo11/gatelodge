import { setTimeout as sleep } from "node:timers/promises";
import { PORTAL_CLIENT } from "./config.ts";
import type { PolicyEvaluator, PolicyInput } from "./policy.ts";
import { localTime } from "./signals.ts";

export type Answer = "allow" | "deny" | "unavailable";
export interface PolicyAnswers {
  /** May an owner open the portal? */
  portal: Answer;
  /** May someone with a grant open an application? Left out where the portal is the only one. */
  granted?: Answer;
  /** May someone without a grant? */
  refused: Answer;
}
export interface Asking {
  evaluator: PolicyEvaluator;
  /** The applications of the installation, with or without the portal. */
  clientIds: readonly string[];
  timeZone: string;
}

/** About nobody: someone who used a passkey this moment, and either has the grant or not. */
function questionsFor({ clientIds, timeZone }: Asking) {
  const at = new Date();
  const now = at.toISOString();
  const open = (application: string, granted: boolean): PolicyInput => ({
    resource: { kind: "application", application, key: "self" },
    action: "open",
    actionsHere: granted ? ["open"] : [],
    boundProof: false,
    signals: {
      now,
      local: localTime(at, timeZone),
      signIn: { method: "passkey", time: now },
    },
  });
  const application = clientIds.find((id) => id !== PORTAL_CLIENT);
  return {
    portal: open(PORTAL_CLIENT, true),
    ...(application ? { granted: open(application, true) } : {}),
    refused: open(application ?? PORTAL_CLIENT, false),
  };
}

async function askOnce(asking: Asking): Promise<PolicyAnswers> {
  const answerTo = async (question: PolicyInput): Promise<Answer> => {
    try {
      return await asking.evaluator(question);
    } catch {
      return "unavailable";
    }
  };
  const answers = Object.entries(questionsFor(asking)).map(
    async ([name, question]) => [name, await answerTo(question)] as const,
  );
  return Object.fromEntries(await Promise.all(answers)) as unknown as PolicyAnswers;
}
const isAnswered = (answers: PolicyAnswers) => !Object.values(answers).includes("unavailable");

interface Patience {
  /** How long to go on asking a service that does not answer, in milliseconds. */
  wait?: number;
  pause?: number;
}
export async function askUntilAnswered(
  asking: Asking,
  { wait = 30_000, pause = 500, signal }: Patience & { signal?: AbortSignal } = {},
): Promise<PolicyAnswers> {
  const end = performance.now() + wait;
  for (;;) {
    const answers = await askOnce(asking);
    if (isAnswered(answers) || signal?.aborted || performance.now() + pause > end) return answers;
    // Rejects only when it is told to stop.
    await sleep(pause, undefined, signal ? { signal } : {}).catch(() => undefined);
  }
}

/** A warning may be right: a policy can need a signal that no question here has. */
export function judge(answers: PolicyAnswers): { problems: string[]; warnings: string[] } {
  if (!isAnswered(answers))
    return {
      problems: ["The policy service gives no answer with the expected version"],
      warnings: [],
    };
  const { portal, granted = "allow", refused } = answers;
  return {
    problems: [
      ...(portal === "allow" ? [] : ["An owner can't open the portal"]),
      ...(refused === "deny" ? [] : ["The policies let in someone without a grant"]),
    ],
    warnings:
      granted === "allow" ? [] : ["Someone with a grant can't open an application right now"],
  };
}

/** Changes nothing, whatever the answers are. It only writes them to the log. */
export async function askAtStart(
  asking: Asking,
  log: (line: object) => void,
  signal: AbortSignal,
  { wait = 30_000, pause = 1000 }: Patience = {},
): Promise<void> {
  const tell = (answers: PolicyAnswers) => {
    const { problems, warnings } = judge(answers);
    log({
      policyAnswers: answers,
      ...(problems.length > 0 ? { problems } : {}),
      ...(warnings.length > 0 ? { warnings } : {}),
    });
  };
  const first = await askUntilAnswered(asking, { wait, pause, signal });
  if (signal.aborted) return;
  tell(first);
  if (isAnswered(first)) return;
  // The service may come up much later, or never. Either way one line is enough until it does.
  const later = await askUntilAnswered(asking, {
    wait: Number.POSITIVE_INFINITY,
    pause: wait,
    signal,
  });
  if (!signal.aborted) tell(later);
}
