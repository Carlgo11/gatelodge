// The restore of docs/operations/backup-restore.md, one stage after the other. It stops where something
// fails or a person has to act, and goes on there the next time. Until the end nobody can reach anything.
import { join } from "node:path";
import { z } from "zod";
import { describePlan, planOf, unfinished } from "./app.ts";
import {
  type Backup,
  changedFiles,
  hydraSystem,
  isSameKey,
  readBackup,
  unsupported,
} from "./backup.ts";
import {
  commands,
  describe,
  execute,
  kubectl,
  list,
  parsed,
  pasted,
  pin,
  readInstalled,
  reason,
  runningPod,
  type Target,
} from "./cluster.ts";
import { type Component, componentOf, labelsOf } from "./facts.ts";
import { replaceFile } from "./files.ts";
import type { Outcome } from "./findings.ts";
import { deployment, issuerClients, pod } from "./objects.ts";
import { withOperator } from "./operator-job.ts";
import { DATABASES, dumpOf, load, mark, requireReady, type Server, serverOf } from "./postgres.ts";
import { type Guard, guarded, need } from "./programs.ts";
import { PORTAL } from "./secrets.ts";
import { ask, EXIT, quoted, requirePerson, Stop, say, tell } from "./terminal.ts";
import { VERSION } from "./version.ts";

const STAGES = [
  "stop",
  "load",
  "migrate",
  "distrust",
  "applications",
  "issuer",
  "start",
  "owner",
] as const;
type Stage = (typeof STAGES)[number];
const TITLES: Record<Stage, string> = {
  stop: "Stop everything that people or applications can reach",
  load: "Replace both databases",
  migrate: "Bring them to the version of the chart, with everything stopped",
  distrust: "End everything that came back",
  applications: "Look at the applications",
  issuer: "Clean up the issuer, while nobody can reach it",
  start: "Start everything",
  owner: "Recover an owner",
};
const PROGRESS = "restore.json";
const progress = z.strictObject({
  version: z.literal(1),
  /** Of the manifest, so that it never goes on with another backup. */
  backup: z.string(),
  target: z.strictObject({
    context: z.string().optional(),
    namespace: z.string(),
    release: z.string(),
  }),
  done: z.array(z.enum(STAGES)),
  /** From before the first is replaced. Neither may be as it was from then on. */
  loading: z.literal(true).optional(),
  /** The mark that the load left in both databases. */
  load: z.uuid().optional(),
  finishedAt: z.iso.datetime().optional(),
});
type Progress = z.infer<typeof progress>;

/** What anyone could reach, or what changes the database by itself. */
const STOPPED: Component[] = ["edge", "iam", "worker", "hydra"];
const WAIT_SECONDS = 120;
const STAY_STOPPED = "Until stage 7, upgrade only with --set stopped=true";

interface Doing {
  target: Target;
  backup: Backup;
  server: () => Server;
  state: Progress;
  /** This run loaded them, so what is there without another answer is from the backup. */
  loadedNow?: true;
}
const isYes = (answer: string | null) => /^y(es)?$/i.test(answer?.trim() ?? "");
const question = (text: string) =>
  guarded(async (guard) => {
    const answer = await ask(text, guard.enough);
    if (guard.interrupted) throw new Stop(EXIT.interrupted, ["Interrupted"]);
    return answer;
  });
/** Runs what has no clean-up of its own, and says what a signal leaves behind. */
const working = <T>(left: string, use: (goOn: () => void) => Promise<T>) =>
  guarded(async (guard: Guard) => {
    const goOn = () => {
      if (guard.interrupted) throw new Stop(EXIT.interrupted, ["Interrupted", left]);
    };
    try {
      return await use(goOn);
    } finally {
      goOn();
    }
  });

export async function restore(
  asked: Target,
  given: string,
  text: string | undefined,
): Promise<Outcome> {
  requirePerson("Nothing was started");
  need("kubectl");
  const backup = await readBackup(given);
  // Before anything is asked of the cluster, and again each time, because much can change in between.
  const old = unsupported(backup.manifest.migrations);
  if (old) throw new Stop(EXIT.wrong, [old, "Nothing was changed"]);
  const target = await pin(asked);
  const state = await readProgress(backup, target);
  const isLoaded = state.done.includes("load");
  const again = commands(target).ssoctl(
    `restore ${pasted(backup.folder)}${isLoaded ? "" : ' --server "..."'}`,
  );
  const doing: Doing = { target, backup, server: () => serverOf(text), state };
  tell(describe(target));
  await requireSupported(doing);
  // Now, and not when everything is stopped, it has to show whether it can be kept.
  await writeProgress(backup, state);
  if (isLoaded) {
    await requireNotReplaced(doing);
    say(`Done before: ${state.done.map((stage) => TITLES[stage]).join(". ")}`);
  } else await confirmLoss(doing);
  for (const stage of STAGES) {
    if (state.done.includes(stage)) continue;
    say(`${STAGES.indexOf(stage) + 1} of ${STAGES.length}: ${TITLES[stage]}`);
    try {
      await RUN[stage](doing);
      state.done.push(stage);
      await writeProgress(backup, state);
    } catch (error) {
      const [exit, lines] =
        error instanceof Stop
          ? [error.exit, error.lines]
          : [EXIT.wrong, [(error as Error).message.split("\n")[0] ?? "Failed"]];
      throw new Stop(exit, [
        ...lines,
        `The restore is not finished. ${await whoGetsIn(doing)}`,
        ...(error instanceof CannotGoOn ? [] : [`Go on with: ${again}`]),
      ]);
    }
  }
  await writeProgress(backup, { ...state, finishedAt: new Date().toISOString() });
  return {
    exit: EXIT.done,
    lines: [
      "Done. The installation runs, and an owner can sign in",
      "What no program can do, before you invite anyone. In the portal:",
      "- Remove everyone who has left, owners too",
      "- Remove and erase again whoever was erased since the backup. Their name is back",
      "- Review what each group may do. Access that was taken from a group is back",
      "Then invite people again, and give them their groups and direct access",
      "Restart your applications, because they may still know the old signing key",
      "Let Argo CD or Flux go on, if you paused it",
    ],
    data: {},
  };
}

/** After a failure. What came back must not stay within reach. */
async function whoGetsIn(doing: Doing): Promise<string> {
  const { target, state } = doing;
  const look = () => stillThere(target, ["edge", "iam"]).catch(() => null);
  const there = await look();
  if (there === null)
    return `It is not known whether people can reach the service. Look with: ${commands(target).kubectl("get", "pods")}`;
  if (there.length === 0) return "Nobody can sign in meanwhile";
  if (!state.loading) return "People may still reach the service as it was";
  // Only the databases can say it. Another restore may have finished since, and its service is fine.
  const loaded = await loadedIn(target).catch(() => null);
  if (loaded && !isOurs(loaded, state) && state.load)
    return "The service runs with other databases than this restore loaded. It was left as it is";
  if (loaded?.ended && isOurs(loaded, state))
    return "The service runs, or is starting. What came back with the backup was ended";
  if (!loaded && !doing.loadedNow)
    return `People may reach the service with what came back. If so, stop it now: ${stopping(target, STOPPED)}`;
  await scale(target, STOPPED, 0).catch(() => null);
  for (let attempt = 0; attempt < 30 && (await look())?.length !== 0; attempt++)
    await Bun.sleep(1000);
  return (await look())?.length === 0
    ? "The service ran with what came back, and was stopped again"
    : `People may reach the service with what came back. Stop it now: ${stopping(target, STOPPED)}`;
}
const stopping = (target: Target, which: Component[]) =>
  commands(target).kubectl(
    "scale",
    ...which.map((one) => `deployment/${target.release}-${one}`),
    "--replicas=0",
  );

async function readProgress(
  backup: Backup,
  { context, namespace, release }: Target,
): Promise<Progress> {
  const path = join(backup.folder, PROGRESS);
  const place = { ...(context === undefined ? {} : { context }), namespace, release };
  const text = await Bun.file(path)
    .text()
    .catch(() => null);
  const fresh: Progress = { version: 1, backup: backup.id, target: place, done: [] };
  if (text === null) return fresh;
  let found: Progress;
  try {
    found = progress.parse(JSON.parse(text));
  } catch {
    throw new Stop(EXIT.wrong, [`${path} can't be read. Delete it to begin again`]);
  }
  // Until something is replaced, everything may have been started again on purpose.
  if (!found.done.includes("load")) return found.loading ? { ...fresh, loading: true } : fresh;
  const anew = `To begin again, delete ${path}`;
  if (found.backup !== backup.id)
    throw new Stop(EXIT.wrong, [`${path} is about another backup. ${anew}`]);
  if (!Bun.deepEquals(found.target, place))
    throw new Stop(EXIT.wrong, [
      `A restore of this backup was begun elsewhere: ${describe(found.target as Target)}`,
      anew,
    ]);
  if (found.finishedAt)
    throw new Stop(EXIT.wrong, [`This backup was restored on ${found.finishedAt}. ${anew}`]);
  // Each stage needs those before it.
  const isInOrder = found.done.every((stage, at) => stage === STAGES[at]);
  if (!isInOrder) throw new Stop(EXIT.wrong, [`${path} makes no sense. ${anew}`]);
  return found;
}
const writeProgress = ({ folder }: Backup, state: Progress) =>
  replaceFile(join(folder, PROGRESS), `${JSON.stringify(state, null, 2)}\n`);

/** The chart and the key. Without an installation there is nothing to compare with yet. */
async function requireSupported({ target, backup }: Doing, isInstalled = false): Promise<void> {
  const [installed, key] = await Promise.all([readInstalled(target), hydraSystem(target)]);
  for (const one of [installed, key])
    if ("denied" in one) throw new Stop(EXIT.cannotTell, [one.denied, "Nothing was started"]);
  if ("missing" in installed) {
    if (isInstalled) throw new Stop(EXIT.wrong, ["Nothing is installed there yet"]);
    tell("Nothing is installed there yet. Is this the right cluster, namespace and release?");
  }
  if ("found" in installed && installed.found.chart !== VERSION)
    throw new Stop(EXIT.wrong, [
      `The installed chart is ${installed.found.chart}, and this program is ${VERSION}. Use the program of that version. Nothing was started`,
    ]);
  const made = backup.manifest.hydraSystem;
  if (!made) return tell("Warning: this backup does not say which hydra-system it needs");
  if ("key" in key && !isSameKey(key.key, made))
    throw new Stop(EXIT.wrong, [
      "hydra-system is not the one from the time of the backup, so the issuer could not read its database",
      "Put the old one into the Secret for the keys. Nothing was started",
    ]);
}

async function confirmLoss(doing: Doing): Promise<void> {
  const { backup } = doing;
  const server = doing.server();
  for (const program of ["pg_restore", "psql"] as const) need(program);
  const changed = await changedFiles(backup);
  if (changed.length > 0) throw new Stop(EXIT.wrong, [...changed, "Nothing was changed"]);
  await requireReady(server, dumpOf(backup.folder, "iam"));
  const installed = await readInstalled(doing.target);
  const used =
    "found" in installed ? installedDatabase.safeParse(installed.found.iam.database).data : null;
  const theirs = used && `${used.host}:${used.port}`;
  if (theirs && theirs !== `${server.host}:${server.port}`)
    say(`Careful: the installation uses ${theirs}. Go on only if ${server.name} leads there`);
  say(
    `This replaces the databases iam and hydra on ${server.name} with those of ${backup.manifest.madeAt}`,
  );
  say("Everyone is signed out and needs a new invitation. Whatever happened since is lost");
  say("If Argo CD, Flux or anything else applies the chart by itself, pause it first");
  const answer = await question(`Type ${server.name} to do this:`);
  if (answer?.trim() !== server.name)
    throw new Stop(EXIT.wrong, ["Not confirmed. Nothing was changed"]);
}

const installedDatabase = z.object({ host: z.string(), port: z.number() });
const deploymentsOf = async (target: Target) => {
  const seen = await list(target, "deployments", labelsOf(target), deployment);
  if ("denied" in seen) throw new Stop(EXIT.cannotTell, [seen.denied]);
  return seen.found;
};
/** Those that exist, also while they end. */
async function stillThere(target: Target, which: Component[]): Promise<string[]> {
  const seen = await list(target, "pods", labelsOf(target), pod);
  if ("denied" in seen) throw new Stop(EXIT.cannotTell, [seen.denied]);
  return seen.found
    .filter(({ metadata }) => which.some((one) => one === componentOf(metadata)))
    .filter(({ status }) => !["Succeeded", "Failed"].includes(status?.phase ?? ""))
    .map(({ metadata }) => metadata.name);
}
async function requireStopped(target: Target, which: Component[] = STOPPED): Promise<void> {
  const there = await stillThere(target, which);
  if (there.length > 0)
    throw new Stop(EXIT.wrong, [
      `Something started it again: ${there.join(", ")}`,
      "Pause Argo CD, Flux or whatever applies the chart by itself",
      `Then stop it: ${stopping(target, which)}`,
    ]);
}
async function scale(target: Target, which: Component[], replicas: number): Promise<void> {
  const names = (await deploymentsOf(target))
    .filter(({ metadata }) => which.some((one) => one === componentOf(metadata)))
    .map(({ metadata }) => `deployment/${metadata.name}`);
  if (names.length === 0) return;
  const ran = await kubectl(target, ["scale", `--replicas=${replicas}`, "--", ...names]);
  if (ran.code !== 0) throw new Stop(EXIT.wrong, [reason(ran)]);
}
/** Until nothing is left to wait for, or the time is over. */
async function until(
  look: () => Promise<string | null>,
  goOn: () => void,
  seconds = WAIT_SECONDS,
): Promise<string | null> {
  const end = performance.now() + seconds * 1000;
  for (;;) {
    const waits = await look();
    goOn();
    if (waits === null || performance.now() > end) return waits;
    await Bun.sleep(1000);
  }
}
const readyOr = async (target: Target, which?: Component[]) => {
  const all = (await deploymentsOf(target)).filter(
    ({ metadata }) => !which || which.some((one) => one === componentOf(metadata)),
  );
  const waits = all.filter(
    ({ metadata, spec, status }) =>
      (spec.replicas ?? 1) < 1 ||
      (status?.readyReplicas ?? 0) < (spec.replicas ?? 1) ||
      (status?.updatedReplicas ?? 0) < (spec.replicas ?? 1) ||
      (status?.observedGeneration ?? 0) < (metadata.generation ?? 0),
  );
  if (all.length < (which?.length ?? 1)) return "They are not installed";
  return waits.length === 0
    ? null
    : `Not ready: ${waits.map(({ metadata }) => metadata.name).join(", ")}`;
};

const person = async (lines: string[], text: string) => {
  for (const line of lines) say(line);
  if (!isYes(await question(`${text} [y/N]`))) throw new Stop(EXIT.wrong, ["Waiting for you"]);
};
const UPGRADE = "with the files of last time, in the order that ssoctl config validate prints";
const upgrade = ({ target }: Doing, ...more: string[]) =>
  [
    `  ${commands(target).helm("upgrade", "--install", target.release)}`,
    "CHART -f FILE...",
    ...more,
    "--wait",
  ].join(" ");

/** The installation uses the two databases of this load. Another restore, or another server, shows here. */
async function requireOurs({ target, state }: Doing) {
  const status = await statusOf(target);
  if (!isOurs(status.loaded, state)) throw new CannotGoOn(EXIT.wrong, NOT_OURS);
  return status;
}
const NOT_OURS = [
  "The installation does not use the databases that this restore loaded. Either --server was another one, or something was restored after it",
  "If another restore is under way, go on with that one. To begin this one again, delete restore.json in its folder",
];
/** The same command would only fail again. */
class CannotGoOn extends Stop {}
type Status = NonNullable<Awaited<ReturnType<typeof statusOf>>>;
async function statusOf(target: Target) {
  const { status } = await withOperator(target, "read", ({ read }) => read("status"));
  if (!status) throw new Stop(EXIT.cannotTell, ["The operator did not say what it sees"]);
  return status;
}
const loadedIn = async (target: Target) => (await statusOf(target)).loaded;
const isOurs = ({ iam, hydra }: Status["loaded"], { load }: Progress) =>
  load !== undefined && iam === load && hydra === load;
/** Before a resume touches anything. Without an answer each stage still looks for itself. */
async function requireNotReplaced({ target, state }: Doing) {
  const loaded = await loadedIn(target).catch((error) => {
    if (error instanceof Stop && error.exit === EXIT.interrupted) throw error;
    tell("Warning: the databases could not be asked whether they are still those of this restore");
    return null;
  });
  if (loaded && !isOurs(loaded, state))
    throw new Stop(EXIT.wrong, [...NOT_OURS, "Nothing was changed"]);
}
async function requireEnded(doing: Doing): Promise<void> {
  if (!(await requireOurs(doing)).loaded.ended)
    throw new CannotGoOn(EXIT.wrong, [
      "The database does not say that what came back was ended",
      "Begin again: delete restore.json in the folder of the backup",
    ]);
}

const RUN: Record<Stage, (doing: Doing) => Promise<void>> = {
  stop: ({ target }) =>
    working("Some of it may be stopped already", async (goOn) => {
      await scale(target, STOPPED, 0);
      const left = await until(async () => {
        const there = await stillThere(target, STOPPED);
        return there.length > 0 ? there.join(", ") : null;
      }, goOn);
      if (left) throw new Stop(EXIT.wrong, [`Still there after ${WAIT_SECONDS} seconds: ${left}`]);
    }),
  load: async (doing) => {
    const { target, backup, server, state } = doing;
    const to = server();
    const id = crypto.randomUUID();
    await requireStopped(target);
    const half =
      "The databases may be half replaced. The next attempt replaces both from the start";
    state.loading = true;
    await writeProgress(backup, state);
    await working(half, async (goOn) => {
      for (const database of DATABASES) {
        tell(`Replacing the database ${database} on ${to.host}`);
        const ran = await load(to, dumpOf(backup.folder, database));
        goOn();
        if (ran.code !== 0)
          throw new Stop(EXIT.wrong, [
            `The database ${database} could not be replaced:`,
            ...quoted(ran.stderr),
            ...(/role "\w+" does not exist/.test(ran.stderr)
              ? ["On a new database server, first run roles.sql from the folder with your secrets"]
              : []),
            ...(/being accessed by other users/.test(ran.stderr)
              ? ["Something still uses it. Look for an operator job, or a program of your own"]
              : []),
            half,
          ]);
        const marked = await mark(to, database, id);
        goOn();
        if (marked.code !== 0)
          throw new Stop(EXIT.wrong, [
            `The database ${database} was replaced, but could not be marked:`,
            ...quoted(marked.stderr),
          ]);
      }
      state.load = id;
      doing.loadedNow = true;
    });
  },
  migrate: async (doing) => {
    const { target } = doing;
    await requireStopped(target);
    await person(
      [
        `In another terminal, run this ${UPGRADE}:`,
        upgrade(doing, "--set stopped=true"),
        "If policies of your own are refused, add --set policies.recovery=true, and repair them later",
      ],
      "Did it go through?",
    );
    await requireSupported(doing, true);
    await requireStopped(target);
    const status = await requireOurs(doing);
    if (status.pendingMigrations > 0)
      throw new Stop(EXIT.wrong, [
        `The database still lacks ${status.pendingMigrations} migrations, so the upgrade did not go through`,
      ]);
  },
  distrust: async (doing) => {
    const { target, state } = doing;
    await requireStopped(target);
    const installed = await readInstalled(target);
    const origin = "found" in installed ? String(installed.found.iam.loginOrigin) : "";
    if (!URL.canParse(origin))
      throw new Stop(EXIT.cannotTell, ["The installed settings do not say the login host"]);
    const { restored } = await withOperator(target, "change", ({ change }) =>
      change(
        ["distrust-restored", `--confirm=${new URL(origin).host}`, `--load=${state.load}`],
        ["It can be repeated without harm"],
      ),
    );
    if (!restored) throw new Stop(EXIT.unknown, ["The operator did not say what it did"]);
    say(`People who need a new invitation or recovery: ${restored.people}`);
    for (const email of restored.suspendedOwners)
      say(`This owner was suspended. Recovering them ends that: ${email}`);
  },
  applications: async (doing) => {
    const { target } = doing;
    await requireStopped(target);
    await requireEnded(doing);
    const look = () =>
      withOperator(target, "read", async (operator) => {
        const { applications } = await planOf(operator);
        // Those can be finished only once the issuer runs, and their files keep them closed.
        const others = applications.filter(({ settings }) => settings !== "removed");
        return { applications, left: unfinished(operator, others) };
      });
    const { ssoctl } = commands(target);
    for (const line of describePlan((await look()).applications)) say(line);
    await person(
      [
        "The backup may have one open that you had closed, or the other way round. In another terminal:",
        `  ${ssoctl("app apply")}  registers what the backup lacks`,
        `  ${ssoctl("app enable CLIENT_ID")}  or disable, for each that should be otherwise`,
        STAY_STOPPED,
      ],
      "Is every application as it should be now?",
    );
    const { left } = await look();
    if (left.length > 0)
      throw new Stop(EXIT.wrong, ["This is not as the settings say:", ...left, STAY_STOPPED]);
  },
  issuer: async (doing) => {
    const { target } = doing;
    await requireStopped(target, ["edge", "iam"]);
    await requireEnded(doing);
    await working("The issuer may run already. Nobody can reach it", async (goOn) => {
      await scale(target, ["hydra", "worker"], 1);
      const waits = await until(() => readyOr(target, ["hydra", "worker"]), goOn);
      if (waits) throw new Stop(EXIT.wrong, [waits, "Read its log"]);
      // Applications trust every key the issuer publishes, also those that sign nothing.
      for (const set of ["hydra.openid.id-token", "hydra.jwt.access-token"]) {
        const gone = await atIssuer(target, ["delete", "jwk", set]);
        if (gone.code !== 0 && !/Unable to locate the resource/.test(gone.stderr + gone.stdout))
          throw new Stop(EXIT.wrong, ["The old signing keys could not be deleted:", reason(gone)]);
      }
    });
    tell("Waiting until the issuer has forgotten everyone");
    await withOperator(target, "read", async ({ read, goOn }) => {
      const waits = await until(async () => {
        const { status } = await read("status");
        if (!status) return "The operator said nothing about sign-outs";
        const { waiting, failed } = status.deliveries;
        if (failed > 0)
          throw new Stop(EXIT.wrong, [
            `${failed} sign-outs were given up. Send them again: ${commands(target).ssoctl("retry-revocations")}`,
          ]);
        return waiting === 0 ? null : `${waiting} sign-outs still wait`;
      }, goOn);
      if (waits) throw new Stop(EXIT.wrong, [waits, "Read the worker's log"]);
    });
    await requireKnownClients(target);
    const left = await withOperator(target, "read", async (operator) =>
      unfinished(operator, (await planOf(operator)).applications),
    );
    if (left.length > 0)
      throw new Stop(EXIT.wrong, ["Something is left to do:", ...left, STAY_STOPPED]);
  },
  start: async (doing) => {
    const { target } = doing;
    await requireEnded(doing);
    await person(
      [
        `In another terminal, run the same without stopped=true, ${UPGRADE}:`,
        upgrade(doing),
        "If it fails, correct it and run it again. Going back to an earlier version is not supported",
      ],
      "Did it go through?",
    );
    await working("It may be starting", async (goOn) => {
      const waits = await until(() => readyOr(target), goOn);
      if (waits)
        throw new Stop(EXIT.wrong, [waits, `See "${commands(target).ssoctl("diagnose")}"`]);
    });
    // Another restore may have loaded something while this one waited.
    await requireEnded(doing);
  },
  owner: async (doing) => {
    const { target } = doing;
    await requireEnded(doing);
    await person(
      [
        `In another terminal: ${commands(target).ssoctl("owner recover")}`,
        "The owner opens the address it prints, enters the code and sets up a passkey",
      ],
      "Has an owner finished?",
    );
    const { status } = await withOperator(target, "read", ({ read }) => read("status"));
    if (!status) throw new Stop(EXIT.cannotTell, ["The operator said nothing about owners"]);
    if (status.owners.active < 1) throw new Stop(EXIT.wrong, ["No owner has finished yet"]);
  },
};

async function atIssuer(target: Target, command: string[]) {
  const found = await runningPod(target, "hydra", "hydra");
  if ("none" in found) throw new Stop(EXIT.wrong, [found.none]);
  const admin = ["--endpoint", "http://127.0.0.1:4445"];
  return execute(target, found, "hydra", ["hydra", ...command, ...admin]);
}
/** One that was removed since the backup is back at the issuer, and would stop the next upgrade. */
async function requireKnownClients(target: Target): Promise<void> {
  const listing = ["list", "oauth2-clients", "--format", "json", "--page-size", "500"];
  const [listed, installed] = [await atIssuer(target, listing), await readInstalled(target)];
  const known = listed.code === 0 ? parsed(listed.stdout, issuerClients) : null;
  if (!known?.is_last_page || !("found" in installed))
    throw new Stop(EXIT.cannotTell, ["It is not known which applications the issuer has"]);
  const wanted = new Map(
    (installed.found.iam.clients ?? []).map(({ clientId, state = "enabled" }) => [clientId, state]),
  );
  const { ssoctl } = commands(target);
  const left = known.items
    .map(({ client_id }) => client_id)
    .filter((id) => id !== PORTAL)
    .flatMap((id) => {
      if (!wanted.has(id))
        return [`${id} has no file. Put it back, or give it one with state: removed, and upgrade`];
      return wanted.get(id) === "removed"
        ? [`${id} was removed since the backup: ${ssoctl(`app remove ${id}`)}`]
        : [];
    });
  if (left.length > 0)
    throw new Stop(EXIT.wrong, [
      "The issuer has applications that should be gone:",
      ...left,
      STAY_STOPPED,
    ]);
}
