// Asks the running policy service the questions that matter, as the login service does at its start.
import { POLICY_VERDICTS } from "../../iam/src/operator-answers.ts";
import { describe, execute, pin, reason, runningPod, type Target } from "./cluster.ts";
import type { Outcome } from "./findings.ts";
import { shortened } from "./operator-job.ts";
import { need, type Ran } from "./programs.ts";
import { EXIT, Stop, tell } from "./terminal.ts";
import { VERSION } from "./version.ts";

const GRANTED = "May someone with a grant open an application";
/** The command itself waits half a minute for the policy service. */
const SECONDS = 90;

export async function askPolicies(asked: Target): Promise<Outcome> {
  need("kubectl");
  const target = await pin(asked);
  tell(describe(target));
  const pod = await runningPod(target, "iam", "iam");
  if ("none" in pod) throw new Stop(EXIT.cannotTell, [pod.none]);
  const inPod = (args: string[], seconds?: number) =>
    execute(target, pod, "iam", ["bun", ...args], seconds);
  const asking = await inPod(["apps/ssoctl/src/main.ts", "--version"]);
  const version = asking.code === 0 ? asking.stdout.trim() : "of an unknown version";
  if (version !== VERSION)
    tell(`Warning: the installed image is ${version}, and this program is ${VERSION}`);
  return judgeAnswers(await inPod(["apps/iam/src/policy-tool.ts", "ask"], SECONDS));
}

/** Its exit code says whether the answers are right. No answer is not knowing. */
export function judgeAnswers(ran: Ran): Outcome {
  const answers = Object.fromEntries(
    [...ran.stdout.matchAll(/^([A-Z][a-z ]+): (yes|no|no answer)$/gm)].map(
      ([, question = "", answer = ""]) => [question, answer],
    ),
  );
  const lines = Object.entries(answers).map(([question, answer]) => `${question}: ${answer}`);
  const warnings = ran.stderr
    .split("\n")
    .filter((line) => line.startsWith("Warning: "))
    .map((line) => line.trim());
  const data = { answers, warnings };
  const refused = Object.keys(answers).filter((question) => answers[question] === "no");
  // Only this one can be right, and the command in the pod knows it by its own code.
  const strict = ran.code === 0 && refused.every((question) => question === GRANTED);
  const wrong = refused.length > 0 && !strict;
  if (ran.code === 0 && lines.length > 0 && !wrong)
    return {
      exit: EXIT.done,
      lines: [
        ...lines,
        ...warnings,
        `The policies ${refused.length > 0 ? POLICY_VERDICTS.strict : POLICY_VERDICTS.good}`,
      ],
      data,
    };
  const own = /command terminated with exit code 1$/m.test(ran.stderr);
  if ((!own && !wrong) || Object.values(answers).includes("no answer") || lines.length === 0)
    return {
      exit: own && lines.length === 0 ? EXIT.wrong : EXIT.cannotTell,
      lines: [
        ...lines,
        own
          ? "The policy service gave no answer that counts:"
          : `The questions could not be asked: ${ran.cut ? "no answer in time" : reason(ran)}`,
        ...(own ? shortened(ran.stderr.replace(/^command terminated.*$/m, "")) : []),
      ],
      data,
    };
  return {
    exit: EXIT.wrong,
    lines: [...lines, ...warnings, `The policies ${POLICY_VERDICTS.wrong}`],
    data,
  };
}
