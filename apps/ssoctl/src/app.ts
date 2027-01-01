// The life of an application. What to do is decided by the operator's program in the image. This shows
// it, asks, and says what is known about how it ended.
import type { ApplicationAnswer } from "../../iam/src/operator-answers.ts";
import { commands, execute, parsed, reason, runningPod, type Target } from "./cluster.ts";
import type { Outcome } from "./findings.ts";
import { issuerClient } from "./objects.ts";
import { type Done, type Operator, withOperator } from "./operator-job.ts";
import type { Ran } from "./programs.ts";
import { CLIENT_ID, CLIENTS, PORTAL } from "./secrets.ts";
import { judgeApplications } from "./status.ts";
import { EXIT, requirePerson, Stop, tell } from "./terminal.ts";

const YES = "Run it in a terminal, or add --yes. Nothing was started";
const count = (number: number, what: string) => `${number} ${what}${number === 1 ? "" : "s"}`;
const requireId = (id: string, change: "enable" | "close") => {
  if (!CLIENT_ID.test(id)) throw new Stop(EXIT.usage, [`Not a client ID: ${id}`]);
  if (id === PORTAL && change === "close")
    throw new Stop(EXIT.wrong, ["The portal stays open, or no owner could get in"]);
};

export function describePlan(applications: ApplicationAnswer[]): string[] {
  return applications.flatMap(({ clientId, settings, database, changes, openSessions, grants }) => [
    `${clientId}: ${settings ?? "missing"} in the settings, ${database ?? "not registered"}${
      database ? " in the database" : ""
    }. ${count(openSessions, "open session")}, ${count(grants, "grant")}`,
    ...changes.map(({ what, refused }) => `  ${refused ? "can't" : "will"}: ${what}`),
    ...(settings === null && database !== null && database !== "removed"
      ? ["  Its file is missing. Put it back, or give it state: removed"]
      : []),
  ]);
}
export const planOf = async ({ read }: Operator) => {
  const { applications, digest } = await read("plan-applications");
  if (!applications || !digest)
    throw new Stop(EXIT.cannotTell, ["The operator gave no whole plan. Nothing was changed"]);
  return { applications, digest };
};
const oneOf = async (operator: Operator, id: string): Promise<ApplicationAnswer> => {
  const found = (await planOf(operator)).applications.find(({ clientId }) => clientId === id);
  if (found) return found;
  throw new Stop(EXIT.wrong, [
    `Neither the settings nor the database know ${id}. Nothing was changed`,
  ]);
};
const isRefused = ({ changes }: ApplicationAnswer) => changes.some(({ refused }) => refused);
const outcome = (exit: Outcome["exit"], lines: string[], data: object): Outcome => ({
  exit,
  lines,
  data,
});
const nothing = (why: string, applications: ApplicationAnswer[]) =>
  outcome(EXIT.done, [`Nothing to do: ${why}`], { result: "nothing", applications });
const findOut = ({ target }: Operator, id: string) => [
  `Look with "${commands(target).ssoctl("app plan")}" what ${id} is now, or run it again`,
];
/** What is still not as the settings say, whatever applying them can do about it. */
export const unfinished = ({ target }: Operator, applications: ApplicationAnswer[]) =>
  judgeApplications(applications)
    .filter(({ result, blocks }) => result === "wrong" && blocks)
    .map(({ message, fix }) => `  ${message}. ${commands(target).within(fix?.next ?? "")}`);

export const plan = (asked: Target): Promise<Outcome> =>
  withOperator(asked, "read", async (operator) => {
    const { applications } = await planOf(operator);
    const refused = applications.some(isRefused);
    // What only waits for "app apply" is what a plan is for. Applying can't bring back a file.
    const rest = applications.map((one) => ({ ...one, changes: [] }));
    const missing = unfinished(
      operator,
      rest.filter(({ settings, database }) => settings !== "enabled" || database !== null),
    );
    return outcome(
      refused || missing.length > 0 ? EXIT.wrong : EXIT.done,
      [
        ...describePlan(applications),
        ...(missing.length > 0 ? ["Applying does not settle this:", ...missing] : []),
        ...(refused ? ["What can't be done has to change in the settings first"] : []),
      ],
      { applications },
    );
  });

export function apply(asked: Target, yes: boolean): Promise<Outcome> | Outcome {
  if (!yes) requirePerson(YES);
  return withOperator(asked, "change", async (operator) => {
    const { applications: before, digest } = await planOf(operator);
    const waits = before.filter(
      ({ changes }) => changes.length > 0 && !changes.some(({ refused }) => refused),
    );
    const stuck = before.filter(isRefused);
    if (waits.length === 0 && stuck.length === 0) {
      const missing = unfinished(operator, before);
      if (missing.length === 0)
        return nothing("everything is registered as the settings say", before);
      return outcome(
        EXIT.wrong,
        ["Nothing here can be applied. This is not as the settings say:", ...missing],
        { result: "nothing", applications: before },
      );
    }
    for (const line of describePlan([...waits, ...stuck])) tell(line);
    if (waits.length === 0)
      throw new Stop(EXIT.wrong, ["None of this can be done. Nothing was changed"]);
    if (!yes) await operator.confirm("Register this? [y/N]");
    const look = commands(operator.target).ssoctl("app plan");
    const done = await operator.change(
      ["apply-applications", `--expect=${digest}`],
      [`Look with "${look}" what is still missing, or run it again`],
    );
    if (!done.applications)
      throw new Stop(EXIT.unknown, [
        "It was applied, and the operator did not say what is left",
        `Look with "${look}"`,
      ]);
    const left = unfinished(operator, done.applications);
    const refused = done.applications.filter(isRefused);
    if (left.length === 0)
      return outcome(EXIT.done, ["Done. All is registered as the settings say"], resultOf(done));
    return outcome(
      EXIT.wrong,
      ["What could be done is done. This is left:", ...left, ...describePlan(refused)],
      resultOf(done),
    );
  });
}
const resultOf = ({ result, applications = [] }: Done) => ({ result, applications });

/** Opening again shows what comes back with it, and is refused if that has changed meanwhile. */
export function enable(asked: Target, id: string, yes: boolean): Promise<Outcome> {
  requireId(id, "enable");
  if (!yes) requirePerson(YES);
  return withOperator(asked, "change", async (operator) => {
    const now = await oneOf(operator, id);
    if (now.database === "removed")
      throw new Stop(EXIT.wrong, [
        `${id} was removed for good. Use a new client ID. Nothing was changed`,
      ]);
    if (now.settings !== "enabled")
      throw new Stop(EXIT.wrong, [
        `The installed settings say ${now.settings ?? "nothing"} about ${id}. Nothing was changed`,
        "First let its file say enabled, and upgrade",
      ]);
    if (now.database === "enabled") return nothing(`${id} is enabled`, [now]);
    for (const line of describePlan([now])) tell(line);
    tell(
      `With it come back ${count(now.openSessions, "open session")} and ${count(now.grants, "grant")}`,
    );
    if (!yes) await operator.confirm(`Enable ${id}? [y/N]`);
    const done = await operator.change(
      ["enable-application", id, `--expect=${now.openSessions},${now.grants}`],
      findOut(operator, id),
    );
    return outcome(EXIT.done, [`Done. ${id} is open`], resultOf(done));
  });
}

export function disable(asked: Target, id: string, yes: boolean): Promise<Outcome> {
  requireId(id, "close");
  if (!yes) requirePerson(YES);
  return withOperator(asked, "change", async (operator) => {
    const now = await oneOf(operator, id);
    if (now.database === null)
      throw new Stop(EXIT.wrong, [
        `${id} is not registered. Give it state: disabled in its file. Nothing was changed`,
      ]);
    if (now.database !== "enabled") return nothing(`${id} is ${now.database}`, [now]);
    for (const line of describePlan([now])) tell(line);
    tell("From then on nobody can sign in to it, and it can ask nothing. Its grants stay");
    if (!yes) await operator.confirm(`Disable ${id}? [y/N]`);
    const done = await operator.change(["disable-application", id], findOut(operator, id));
    return outcome(
      EXIT.done,
      [
        `Done. ${id} is closed. No file opens it again, only "${commands(operator.target).ssoctl(`app enable ${id}`)}"`,
      ],
      resultOf(done),
    );
  });
}

type AtIssuer = "there" | "gone" | { unknown: string };
/** Hydra's own words. Anything else, such as no connection, is not knowing. */
export function readIssuer(ran: Ran, id: string): AtIssuer {
  if (ran.cut) return { unknown: "the issuer did not answer in time" };
  if (ran.code === 0 && parsed(ran.stdout, issuerClient)?.client_id === id) return "there";
  if (
    /"error": "Unable to locate the resource"/.test(ran.stderr) &&
    /command terminated with exit code 1$/m.test(ran.stderr)
  )
    return "gone";
  return { unknown: `the issuer gave no clear answer: ${reason(ran)}` };
}
/** Its own administration, which listens only inside its pod. */
async function atIssuer({ target }: Operator, verb: "get" | "delete", id: string): Promise<Ran> {
  const pod = await runningPod(target, "hydra", "hydra");
  if ("none" in pod) return { code: 1, stdout: "", stderr: pod.none };
  return execute(target, pod, "hydra", [
    ...["hydra", verb, "oauth2-client", id],
    ...["--endpoint", "http://127.0.0.1:4445", "--format", "json"],
  ]);
}
const lookAtIssuer = async (operator: Operator, id: string) =>
  readIssuer(await atIssuer(operator, "get", id), id);

/** Does no harm if it is gone already. */
const withoutSecret = (target: Target, id: string) =>
  commands(target).kubectl(
    ...["patch", "secret", CLIENTS, "-p", JSON.stringify({ data: { [id]: null } })],
  );
/** Closed in the database first, so that nothing is open while the rest is not done yet. */
export function remove(asked: Target, id: string): Promise<Outcome> {
  requireId(id, "close");
  requirePerson("A removal has to be typed in a terminal. Nothing was started");
  return withOperator(asked, "change", async (operator) => {
    const [now, client] = [await oneOf(operator, id), await lookAtIssuer(operator, id)];
    operator.goOn();
    if (typeof client === "object")
      throw new Stop(EXIT.cannotTell, [client.unknown, "Nothing was changed"]);
    if (now.settings !== "removed")
      throw new Stop(EXIT.wrong, [
        `The installed settings say ${now.settings ?? "nothing"} about ${id}. Nothing was changed`,
        "First write state: removed into its file and upgrade",
      ]);
    // One that was never registered has nothing to close, but can still be known to the issuer.
    const closed =
      now.database === null || (now.database === "removed" && now.grants + now.openSessions === 0);
    if (closed && client === "gone") return nothing(`${id} is gone from both`, [now]);
    tell(`${id} will be removed for good. Nothing brings it back but a backup`);
    if (!closed)
      tell(
        `1. In the database: ends ${count(now.grants, "grant")} and ${count(now.openSessions, "open session")}`,
      );
    tell(
      `${closed ? "Left to do" : "2. At the issuer"}: deletes its client and that client's tokens`,
    );
    await operator.confirm(`Type ${id} to remove it:`, (answer) => answer === id);

    const again = `Run "${commands(operator.target).ssoctl(`app remove ${id}`)}" again until it says done`;
    if (!closed) await operator.change(["remove-application", id, `--confirm=${id}`], [again]);
    try {
      let deleted: Ran | null = null;
      if (client === "there") deleted = await atIssuer(operator, "delete", id);
      // Only looking proves it, whatever the deletion answered.
      const [after, left] = [await oneOf(operator, id), await lookAtIssuer(operator, id)];
      if ((after.database === "removed" || now.database === null) && left === "gone")
        return outcome(
          EXIT.done,
          [
            `Done. ${id} is gone from the database and the issuer`,
            "Keep its file with state: removed as long as your oldest backup, and at least a year",
            "Its client secret is of no use any more. Take it out of the Secret for the clients:",
            `  ${withoutSecret(operator.target, id)}`,
          ],
          { result: "done", applications: [after] },
        );
      const why =
        typeof left === "object"
          ? left.unknown
          : left === "there"
            ? `the issuer still has it${deleted && deleted.code !== 0 ? `: ${reason(deleted)}` : ""}`
            : `the database says ${after.database}`;
      throw new Stop(EXIT.unknown, [why]);
    } catch (error) {
      const lines = error instanceof Stop ? error.lines : [(error as Error).message];
      throw new Stop(EXIT.unknown, [
        closed
          ? "Outcome unknown: the issuer may still have the client"
          : `${id} is closed in the database. Outcome unknown at the issuer`,
        // Said for a command that changed nothing yet, which is not true here any more.
        ...lines.filter((line) => !/Nothing was changed/.test(line)),
        again,
      ]);
    }
  });
}

/** Sign-outs that the worker gave up. */
export function retryRevocations(asked: Target, yes: boolean): Promise<Outcome> {
  if (!yes) requirePerson(YES);
  return withOperator(asked, "change", async (operator) => {
    const { status } = await operator.read("status");
    if (!status) throw new Stop(EXIT.cannotTell, ["The operator said nothing about sign-outs"]);
    const { failed } = status.deliveries;
    if (failed === 0)
      return outcome(EXIT.done, ["Nothing to do: no sign-out was given up"], {
        result: "nothing",
        queued: 0,
      });
    tell(`${count(failed, "sign-out")} will be sent to the issuer again`);
    if (!yes) await operator.confirm("Do this? [y/N]");
    const queued = Number(
      await operator.changeInWords(["retry-revocations"], /^Queued again: (\d+)$/m, [
        "Run it again. A sign-out that is sent twice does no harm",
      ]),
    );
    return outcome(
      EXIT.done,
      [
        `Queued again: ${queued}`,
        `The worker sends them now. "${commands(operator.target).ssoctl("status --database")}" shows what is left`,
      ],
      { result: "done", queued },
    );
  });
}
