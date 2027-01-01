// The one way to run a command of the operator: in a pod made for it, with the caller's rights.
import { hostname, userInfo } from "node:os";
import { type OperatorAnswer, OWNER_EXIT, operatorAnswer } from "../../iam/src/operator-answers.ts";
import {
  chartVersion,
  commands,
  create,
  describe,
  execute,
  inContainer,
  kubectl,
  look,
  parsed,
  pin,
  podOf,
  reason,
  removeJob,
  type Target,
  targetArguments,
} from "./cluster.ts";
import type { Outcome } from "./findings.ts";
import {
  type CronJob,
  cronJob as cronJobSchema,
  type Job,
  job as jobSchema,
  type Pod,
} from "./objects.ts";
import { type Guard, guarded, need, type Ran } from "./programs.ts";
import { ask, EXIT, quoted, Stop, tell } from "./terminal.ts";
import { VERSION } from "./version.ts";

/** The name the guide uses too, so that a job made by hand and this never run at once. */
const NAME = "sso-operator";
const RUN = "gatelodge/run";
const HOLDER = "gatelodge/holder";
/** Long enough for one command. It also ends a job whose owner lost the connection. */
const CHANGE_SECONDS = 900;
const READ_SECONDS = 300;
const START_SECONDS = 120;
/** For one command in the pod, which is a few statements. A dead connection can be silent for hours. */
const COMMAND_SECONDS = 120;

/** Only one change at a time. Reading never stands in the way of anyone. */
type Kind = "change" | "read";
export type Done = Exclude<OperatorAnswer, { result: "refused" }>;
export interface Operator {
  target: Target;
  goOn: () => void;
  /** Runs it in this terminal, for what only a person may see. */
  inTerminal: (command: string, findOut: string[]) => Promise<Outcome>;
  /** Without an answer: cannot tell. */
  read: (...command: string[]) => Promise<Done>;
  /** Without an answer: unknown, because it may have happened. */
  change: (command: string[], findOut: string[]) => Promise<Done>;
  /** The same for a command that has no answer for programs. Gives what the first group matched. */
  changeInWords: (command: string[], said: RegExp, findOut: string[]) => Promise<string>;
  /** Asks before a change. Anything but a yes ends it. */
  confirm: (question: string, isYes?: (answer: string) => boolean) => Promise<void>;
}

export function withOperator<T>(
  asked: Target,
  kind: Kind,
  use: (operator: Operator) => Promise<T>,
): Promise<T> {
  need("kubectl");
  return guarded(async (guard) => {
    const run = crypto.randomUUID();
    const name = kind === "change" ? NAME : `sso-status-${run.slice(0, 8)}`;
    const seconds = kind === "change" ? CHANGE_SECONDS : READ_SECONDS;
    const goOn = () => {
      if (guard.interrupted) throw new Stop(EXIT.interrupted, ["Interrupted. Nothing was changed"]);
    };
    // Whatever a cut call is taken for, the reason is the signal.
    const target = await pin(asked).finally(goOn);
    tell(describe(target));
    let job: Job | "none" | "unknown" = "none";
    try {
      const template = await cronJob(target, kind, goOn);
      goOn();
      const who = await holder(target);
      goOn();
      job = "unknown";
      const started = await startJob(target, template, { name, run, seconds, who });
      if (started instanceof Stop) {
        job = "none";
        throw started;
      }
      if ("unclear" in started) {
        goOn();
        throw new Stop(EXIT.wrong, ["The operator could not be started", ...started.unclear]);
      }
      job = started;
      goOn();
      const end = performance.now() + seconds * 1000;
      const pod = await ready(target, job, goOn);
      await requireSameImage(target, pod, kind, goOn);
      return await use(operatorIn(target, pod, guard, goOn, end));
    } finally {
      guard.cleaning();
      if (job === "unknown") job = await mine(target, name, run, seconds);
      if (job !== "none") await cleanUp(target, job, seconds);
    }
  });
}
function operatorIn(
  target: Target,
  pod: Pod,
  guard: Guard,
  goOn: () => void,
  end: number,
): Operator {
  const captured = (command: string[]) =>
    execute(target, pod, "operator", [...PROGRAM, ...command], COMMAND_SECONDS);
  return {
    target,
    goOn,
    inTerminal: (command, findOut) => inTerminal(target, pod, command, findOut, guard),
    read: async (...command) => {
      goOn();
      const ran = await captured([...command, "--json"]);
      goOn();
      const answer = answerOf(ran, command[0] ?? "");
      if (answer?.result === "refused")
        throw new Stop(EXIT.wrong, [`The operator refused to look: ${answer.message}`]);
      if (answer) return answer;
      throw new Stop(EXIT.cannotTell, [
        ran.cut ? "The operator did not answer in time" : "The operator gave no answer",
        ...shortened(ran.stderr),
      ]);
    },
    change: async (command, findOut) => {
      goOn();
      const ran = await captured([...command, "--json"]);
      // Its own words decide. Without them even an error can have come after the change.
      const answer = answerOf(ran, command[0] ?? "");
      if (answer?.result === "refused")
        throw new Stop(EXIT.wrong, [`Refused, so nothing was changed: ${answer.message}`]);
      if (answer) return answer;
      throw noAnswer(ran, findOut);
    },
    changeInWords: async (command, said, findOut) => {
      goOn();
      const ran = await captured(command);
      const found = ran.code === 0 ? said.exec(ran.stdout) : null;
      if (found) return found[1] ?? "";
      throw noAnswer(ran, findOut);
    },
    confirm: async (question, isYes = (answer) => /^y(es)?$/i.test(answer)) => {
      const answer = await ask(question, guard.enough);
      goOn();
      if (answer === null || !isYes(answer.trim()))
        throw new Stop(EXIT.wrong, ["Not confirmed. Nothing was changed"]);
      // Otherwise the job could end in the middle of the change.
      if (performance.now() > end - COMMAND_SECONDS * 1000)
        throw new Stop(EXIT.wrong, ["This took too long. Nothing was changed. Run it again"]);
    },
  };
}

/** What the command itself said about its end. Null if it said nothing that can be relied on. */
export function answerOf(ran: Ran, command: string): OperatorAnswer | null {
  if (ran.cut) return null;
  const data = parsed(ran.stdout.trimEnd().split("\n").at(-1) ?? "", operatorAnswer);
  return data?.command === command ? data : null;
}
/** The words of a failure are for whoever wrote the program. They can be long and hold addresses. */
export const shortened = (text: string) =>
  quoted(text)
    .slice(-5)
    .map((line) => line.replace(/[^\s()=<>"',;]+@[^\s()=<>"',;]+/g, "(address)").slice(0, 200));
/** The cluster's own refusal, before anything ran in the pod, and nothing after it. */
export const notAllowed = ({ stderr, cut }: Ran) =>
  !cut && /^Error from server \(Forbidden\): [^\n]*$/.test(stderr.trim());
export function noAnswer(ran: Ran, findOut: string[]): Stop {
  if (notAllowed(ran)) return new Stop(EXIT.wrong, [reason(ran), "Nothing was changed"]);
  return new Stop(EXIT.unknown, [
    "Outcome unknown: the command did not say how it ended, and may have finished",
    ...shortened(ran.stderr),
    ...findOut,
  ]);
}

async function cronJob(target: Target, kind: Kind, goOn: () => void): Promise<CronJob> {
  const name = `${target.release}-operator`;
  const looked = await look(target, "cronjob", name, cronJobSchema);
  goOn();
  if ("denied" in looked) throw new Stop(EXIT.cannotTell, [looked.denied, "Nothing was started"]);
  if ("missing" in looked)
    throw new Stop(EXIT.wrong, [`There is no ${name}. Is this the right namespace and release?`]);
  differs(kind, "chart", chartVersion(looked.found.metadata.labels), "Nothing was started");
  return looked.found;
}
/** Reading goes on with another version. Changing something does not. */
function differs(kind: Kind, what: string, version: string, state: string): void {
  if (version === VERSION) return;
  const said = `The installed ${what} is ${version}, and this program is ${VERSION}`;
  if (kind === "change")
    throw new Stop(EXIT.wrong, [`${said}. Use the program of that version. ${state}`]);
  tell(`Warning: ${said}. The answer may be incomplete`);
}

/** For whoever is refused meanwhile. The name in the cluster can be the same for everyone. */
async function holder(target: Target): Promise<string> {
  const asked = await kubectl(target, [
    "auth",
    "whoami",
    "-o",
    "jsonpath={.status.userInfo.username}",
  ]);
  let user = "unknown";
  try {
    user = userInfo().username;
  } catch {
    // Some containers have no name for their user.
  }
  return `${asked.code === 0 ? asked.stdout.trim() : "unknown"} (${user} on ${hostname()})`;
}
/** The job, why there is none, or what was said if there may be one. */
async function startJob(
  target: Target,
  cron: CronJob,
  { name, run, seconds, who }: { name: string; run: string; seconds: number; who: string },
): Promise<Job | Stop | { unclear: string[] }> {
  const { metadata, spec } = cron.spec.jobTemplate;
  const made = await create(
    target,
    {
      apiVersion: "batch/v1",
      kind: "Job",
      metadata: {
        name,
        namespace: target.namespace,
        labels: metadata?.labels ?? {},
        annotations: { [RUN]: run, [HOLDER]: who },
      },
      spec: { ...spec, activeDeadlineSeconds: seconds },
    },
    jobSchema,
  );
  if (!("refused" in made)) return made;
  const { stderr } = made.refused;
  // Only the cluster knows that there is none, and it begins with these words.
  if (/^Error from server \(AlreadyExists\)/m.test(stderr)) return taken(target, name);
  if (notAllowed(made.refused))
    return new Stop(EXIT.wrong, [reason(made.refused), "Nothing was started"]);
  if (/^Error from server \((BadRequest|Invalid|NotFound)\)|^The Job /m.test(stderr))
    return new Stop(EXIT.wrong, ["The operator could not be started", ...shortened(stderr)]);
  return { unclear: shortened(stderr) };
}
async function taken(target: Target, name: string): Promise<Stop> {
  const looked = await look(target, "job", name, jobSchema);
  if (!("found" in looked))
    return new Stop(EXIT.wrong, ["Another operator was running and is ending. Try again soon"]);
  const { annotations, creationTimestamp } = looked.found.metadata;
  const who = annotations?.[HOLDER] ?? "someone who started it by hand";
  return new Stop(EXIT.wrong, [
    `The operator is in use by ${who}${creationTimestamp ? `, since ${creationTimestamp}` : ""}. Nothing was started`,
    `If nobody uses it any more, it ends by itself, or: ${commands(target).kubectl("delete", "job", name)}`,
  ]);
}
/** After a creation without an answer. The cluster knows whether there is a job of this run. */
async function mine(
  target: Target,
  name: string,
  run: string,
  seconds: number,
): Promise<Job | "none"> {
  const looked = await look(target, "job", name, jobSchema);
  if ("denied" in looked)
    throw new Stop(EXIT.unknown, [
      `The job ${name} may exist, because the cluster did not answer. It changes nothing by itself, and ends within ${seconds / 60} minutes`,
      `Look with: ${commands(target).kubectl("get", "job", name)}`,
    ]);
  return "found" in looked && looked.found.metadata.annotations?.[RUN] === run
    ? looked.found
    : "none";
}

async function ready(target: Target, job: Job, goOn: () => void): Promise<Pod> {
  const end = performance.now() + START_SECONDS * 1000;
  let last = "it has no pod yet";
  while (performance.now() < end) {
    goOn();
    const pod = await podOf(target, job).finally(goOn);
    const status = pod?.status?.containerStatuses?.find(({ name }) => name === "operator");
    if (pod && status?.ready) return pod;
    const { waiting } = status?.state ?? {};
    if (waiting) last = `${waiting.reason ?? "waiting"} ${waiting.message ?? ""}`;
    await Bun.sleep(500);
  }
  throw new Stop(EXIT.wrong, [`The operator did not start: ${last}`, "Nothing was changed"]);
}
const PROGRAM = ["bun", "apps/iam/src/operator.ts"];

async function requireSameImage(
  target: Target,
  pod: Pod,
  kind: Kind,
  goOn: () => void,
): Promise<void> {
  const command = ["bun", "apps/ssoctl/src/main.ts", "--version"];
  const asked = await execute(target, pod, "operator", command);
  goOn();
  if (notAllowed(asked)) throw new Stop(EXIT.wrong, [reason(asked), "Nothing was changed"]);
  const version = asked.code === 0 ? asked.stdout.trim() : "of an unknown version";
  differs(kind, "image", version, "Nothing was changed");
}

async function inTerminal(
  target: Target,
  pod: Pod,
  command: string,
  findOut: string[],
  guard: Guard,
): Promise<Outcome> {
  const child = Bun.spawn(
    [
      need("kubectl"),
      ...targetArguments(target),
      ...inContainer(pod.metadata.name, "operator", [...PROGRAM, command], "-it"),
    ],
    // With a terminal, everything the command itself prints arrives on standard output.
    { stdin: "inherit", stdout: "inherit", stderr: "pipe" },
  );
  const said = new Response(child.stderr).text();
  const ended = await Promise.race([child.exited, guard.enough.then(() => null)]);
  if (ended === null) child.kill("SIGKILL");
  const [code, stderr] = [await child.exited, await said];
  return judge(ended === null ? null : code, stderr, findOut);
}
/** Only the command's own exit code says how it ended. A lost connection says nothing. */
export function judge(code: number | null, stderr: string, findOut: string[]): Outcome {
  const answer = (exit: Outcome["exit"], ...lines: string[]): Outcome => ({
    exit,
    lines,
    data: {},
  });
  if (code === 0) return answer(EXIT.done, "Done");
  const own = Number(/command terminated with exit code (\d+)/.exec(stderr)?.[1] ?? Number.NaN);
  if (code !== null) {
    if (own === OWNER_EXIT.interrupted)
      return answer(EXIT.interrupted, "Interrupted. Nothing was changed");
    if (own === OWNER_EXIT.refused || own === OWNER_EXIT.usage)
      return answer(EXIT.wrong, "Refused. Nothing was changed. The reason is above");
    if (notAllowed({ code, stdout: "", stderr }))
      return answer(EXIT.wrong, "Nothing was started", ...shortened(stderr));
  }
  // A crash or a signal can come after the change, just like the end of the connection.
  return answer(
    EXIT.unknown,
    "Outcome unknown: the command ended without saying how, and may have finished",
    ...shortened(stderr),
    ...findOut,
  );
}

async function cleanUp(target: Target, job: Job, seconds: number): Promise<void> {
  const removed = await removeJob(target, job);
  if (removed.code !== 0)
    tell(
      `The operator's job is still there and ends by itself within ${seconds / 60} minutes: ${reason(removed)}`,
    );
}
