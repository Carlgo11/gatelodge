// The operator's program. It has the rights of whoever starts it, and keeps none.
import { parseArgs } from "node:util";
import * as app from "./app.ts";
import * as backup from "./backup.ts";
import { pack as packBranding, preview } from "./branding.ts";
import { chartOf, type Release } from "./chart.ts";
import { requireName, type Target } from "./cluster.ts";
import { show, showInstalled, validate } from "./config.ts";
import { diagnose } from "./diagnose.ts";
import type { Outcome } from "./findings.ts";
import { init } from "./init.ts";
import { owner, ownerPasskeys } from "./owner.ts";
import * as policy from "./policy.ts";
import { askPolicies } from "./policy-ask.ts";
import { preflight } from "./preflight.ts";
import { restore } from "./restore.ts";
import { clientSecret, create } from "./secrets.ts";
import { status } from "./status.ts";
import { EXIT, type Exit, Stop, safeJson, say, tell } from "./terminal.ts";
import { VERSION } from "./version.ts";

const OPTIONS = {
  profile: { type: "string" },
  chart: { type: "string" },
  "chart-version": { type: "string" },
  namespace: { type: "string", short: "n" },
  release: { type: "string" },
  context: { type: "string" },
  name: { type: "string" },
  applications: { type: "string" },
  "with-policies": { type: "boolean" },
  installed: { type: "boolean" },
  all: { type: "boolean" },
  yes: { type: "boolean" },
  database: { type: "boolean" },
  server: { type: "string" },
  json: { type: "boolean" },
} as const;
type Name = keyof typeof OPTIONS;
type Given = { [K in Name]?: (typeof OPTIONS)[K]["type"] extends "boolean" ? boolean : string };

const CLUSTER = ["namespace", "release", "context"] as const;
const CHANGE = [...CLUSTER, "yes", "json"] as const;
const CHART = ["profile", "chart", "chart-version", "namespace", "release", "json"] as const;
interface Command {
  /** Its arguments, for the usage text. */
  takes: string;
  about: string;
  arguments: [least: number, most: number];
  options: readonly Name[];
  run: (given: Given, args: string[]) => Outcome | Promise<Outcome>;
}
const targetOf = (given: Given): Target => {
  if (given.context === "") throw new Stop(EXIT.usage, ["--context is empty"]);
  return {
    namespace: requireName(given.namespace ?? "gatelodge", "The namespace"),
    release: requireName(given.release ?? "gatelodge", "The release"),
    ...(given.context === undefined ? {} : { context: given.context }),
  };
};
const releaseOf = (given: Given): Release => {
  const { namespace, release: name } = targetOf(given);
  return { ...chartOf(given.chart, given["chart-version"]), namespace, name };
};
const policyOptions = (given: Given, [folder = "."]: string[]) => ({
  release: () => releaseOf(given),
  folder,
  ...(given.profile === undefined ? {} : { profile: given.profile }),
  ...(given.applications === undefined ? {} : { applications: given.applications }),
});

const COMMANDS: Record<string, Command> = {
  init: {
    takes: "FOLDER",
    about: "make the folder of an installation, or what is missing in it",
    arguments: [1, 1],
    options: ["with-policies", "json"],
    run: (given, [folder = ""]) => init(folder, given["with-policies"] ?? false),
  },
  "config show": {
    takes: "[FOLDER] | --installed",
    about: "show every setting and which file it comes from, or what is installed",
    arguments: [0, 1],
    options: [...CHART, "all", "installed", "context"],
    run: (given, [folder = "."]) =>
      given.installed
        ? showInstalled(targetOf(given))
        : show(releaseOf(given), folder, given.profile, given.all ?? false),
  },
  "config validate": {
    takes: "[FOLDER]",
    about: "check the files without a cluster",
    arguments: [0, 1],
    options: CHART,
    run: (given, [folder = "."]) => validate(releaseOf(given), folder, given.profile),
  },
  "secrets create": {
    takes: "NEW_FOLDER [CLIENT_ID...]",
    about: "make every secret once, outside the installation",
    arguments: [1, Number.POSITIVE_INFINITY],
    options: [...CLUSTER, "json"],
    run: (given, [folder = "", ...clients]) => create(targetOf(given), folder, clients),
  },
  "policy pack": {
    takes: "[FOLDER]",
    about: "write your policies as settings. --name the first time",
    arguments: [0, 1],
    options: [...CHART, "name", "applications"],
    run: (given, args) =>
      policy.pack({
        ...policyOptions(given, args),
        ...(given.name === undefined ? {} : { name: given.name }),
      }),
  },
  "policy show": {
    takes: "[FOLDER]",
    about: "show the version of your policies and whether they are packed",
    arguments: [0, 1],
    options: [...CHART, "applications"],
    run: (given, args) => policy.show(policyOptions(given, args)),
  },
  "policy test": {
    takes: "[FOLDER]",
    about: "run the tests of your policies. Needs Docker",
    arguments: [0, 1],
    options: CHART,
    run: (given, args) => policy.test(policyOptions(given, args)),
  },
  "branding pack": {
    takes: "[FOLDER]",
    about: "write your logos as settings",
    arguments: [0, 1],
    options: ["json"],
    run: (_, [folder = "."]) => packBranding(folder),
  },
  "branding preview": {
    takes: "[FOLDER]",
    about: "make pages that show your branding. Open them in a browser",
    arguments: [0, 1],
    options: ["json", "profile"],
    run: (given, [folder = "."]) => preview(folder, given.profile),
  },
  "backup create": {
    takes: "NEW_FOLDER",
    about: "copy both databases, and say what the copy needs. Needs pg_dump",
    arguments: [1, 1],
    options: [...CLUSTER, "server", "json"],
    run: (given, [folder = ""]) => backup.create(targetOf(given), folder, given.server),
  },
  "backup verify": {
    takes: "FOLDER",
    about: "compare a backup with its manifest, and restore it for a trial. Needs Docker",
    arguments: [1, 1],
    options: ["json"],
    run: (_, [folder = ""]) => backup.verify(folder),
  },
  restore: {
    takes: "FOLDER",
    about: "restore a backup step by step. Goes on where it stopped. Needs pg_restore",
    arguments: [1, 1],
    options: [...CLUSTER, "server"],
    run: (given, [folder = ""]) => restore(targetOf(given), folder, given.server),
  },
  preflight: {
    takes: "[FOLDER]",
    about: "check files, cluster, Secrets, database and network before you deploy",
    arguments: [0, 1],
    options: [...CHART, "context"],
    run: (given, [folder = "."]) =>
      preflight(releaseOf(given), targetOf(given), folder, given.profile),
  },
  "owner init": {
    takes: "",
    about: "make the first owner. Shows a one-time code",
    arguments: [0, 0],
    options: CLUSTER,
    run: (given) => owner("init", targetOf(given)),
  },
  "owner rotate": {
    takes: "",
    about: "give the first owner a new code, if the first setup was never finished",
    arguments: [0, 0],
    options: CLUSTER,
    run: (given) => owner("rotate", targetOf(given)),
  },
  "owner add": {
    takes: "",
    about: "make another owner. Shows a one-time code",
    arguments: [0, 0],
    options: CLUSTER,
    run: (given) => owner("add", targetOf(given)),
  },
  "owner recover": {
    takes: "",
    about: "remove every key of an owner and give them a new code",
    arguments: [0, 0],
    options: CLUSTER,
    run: (given) => owner("recover", targetOf(given)),
  },
  "owner passkeys": {
    takes: "[NUMBER]",
    about: "show how many passkeys an owner needs, or change it. From 1 to 5",
    arguments: [0, 1],
    options: CLUSTER,
    run: (given, [number]) => ownerPasskeys(targetOf(given), number),
  },
  "app plan": {
    takes: "",
    about: "show what is registered and what the installed settings would change",
    arguments: [0, 0],
    options: [...CLUSTER, "json"],
    run: (given) => app.plan(targetOf(given)),
  },
  "app apply": {
    takes: "",
    about: "register the applications as the installed settings say",
    arguments: [0, 0],
    options: CHANGE,
    run: (given) => app.apply(targetOf(given), given.yes ?? false),
  },
  "app enable": {
    takes: "CLIENT_ID",
    about: "open an application again, with the sessions and grants it still has",
    arguments: [1, 1],
    options: CHANGE,
    run: (given, [id = ""]) => app.enable(targetOf(given), id, given.yes ?? false),
  },
  "app disable": {
    takes: "CLIENT_ID",
    about: "close an application at once, until it is enabled again",
    arguments: [1, 1],
    options: CHANGE,
    run: (given, [id = ""]) => app.disable(targetOf(given), id, given.yes ?? false),
  },
  "app remove": {
    takes: "CLIENT_ID",
    about: "end an application for good, after its file says state: removed",
    arguments: [1, 1],
    options: [...CLUSTER, "json"],
    run: (given, [id = ""]) => app.remove(targetOf(given), id),
  },
  "app secret": {
    takes: "CLIENT_ID [NEW_FILE]",
    about: "make a new client secret in a new file, and say what to do with it",
    arguments: [1, 2],
    options: [...CLUSTER, "json"],
    run: (given, [id = "", file]) => clientSecret(targetOf(given), id, file),
  },
  "policy ask": {
    takes: "",
    about: "ask the running policy service whether the right people get in",
    arguments: [0, 0],
    options: [...CLUSTER, "json"],
    run: (given) => askPolicies(targetOf(given)),
  },
  status: {
    takes: "",
    about: "show how the installation is. --database asks the database too, with a pod",
    arguments: [0, 0],
    options: [...CLUSTER, "database", "json"],
    run: (given) => status(targetOf(given), given.database ?? false),
  },
  diagnose: {
    takes: "",
    about: "explain what is wrong, the first cause first, and what to do next",
    arguments: [0, 0],
    options: [...CLUSTER, "json"],
    run: (given) => diagnose(targetOf(given)),
  },
  "retry-revocations": {
    takes: "",
    about: "send sign-outs again that the issuer never got",
    arguments: [0, 0],
    options: CHANGE,
    run: (given) => app.retryRevocations(targetOf(given), given.yes ?? false),
  },
};

const HELP = [
  "Usage: ssoctl COMMAND [ARGUMENTS] [OPTIONS]",
  "",
  ...Object.entries(COMMANDS).flatMap(([name, { takes, about, options }]) => [
    `  ${name} ${takes}`.trimEnd(),
    `      ${about}`,
    `      ${options.map((option) => `--${option}`).join(" ")}`,
  ]),
  "",
  "Exit codes: 0 done, 1 refused or wrong, 2 wrong use, 3 cannot tell, 4 outcome unknown,",
  "130 interrupted.",
  "This version is in early development, not audited, and not for production.",
];

function parse(args: string[]) {
  let parsed: ReturnType<typeof parseArgs<{ options: typeof OPTIONS; allowPositionals: true }>>;
  try {
    parsed = parseArgs({ args, options: OPTIONS, allowPositionals: true });
  } catch (error) {
    throw new Stop(EXIT.usage, [(error as Error).message]);
  }
  const { positionals, values } = parsed;
  const name = [positionals.slice(0, 2).join(" "), positionals[0] ?? ""].find((known) =>
    Object.hasOwn(COMMANDS, known),
  );
  const command = name === undefined ? undefined : COMMANDS[name];
  if (name === undefined || !command)
    throw new Stop(EXIT.usage, ['No such command. "ssoctl --help" lists them']);
  const rest = positionals.slice(name.split(" ").length);
  const [least, most] = command.arguments;
  if (rest.length < least || rest.length > most)
    throw new Stop(EXIT.usage, [`Usage: ssoctl ${name} ${command.takes}`.trimEnd()]);
  const strange = Object.keys(values).find((option) => !command.options.includes(option as Name));
  if (strange) throw new Stop(EXIT.usage, [`${name} has no option --${strange}`]);
  return { command, rest, values: values as Given };
}

/** Everything goes through here, so nothing from a file or the cluster reaches the terminal raw. */
function finish({ exit, lines, data }: Outcome, json: boolean): Exit {
  if (json) console.log(safeJson({ exit, ...(data as object) }));
  else for (const line of lines) say(line);
  return exit;
}

export async function main(args: string[]): Promise<Exit> {
  const json = args.includes("--json");
  try {
    if (!["", "1", undefined].includes(process.env.NODE_TLS_REJECT_UNAUTHORIZED))
      throw new Stop(EXIT.usage, [
        "NODE_TLS_REJECT_UNAUTHORIZED turns off the check of certificates. Unset it first",
      ]);
    if (args.length === 1 && args[0] === "--version") {
      say(VERSION);
      return EXIT.done;
    }
    if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
      for (const line of HELP) say(line);
      return args.length === 0 ? EXIT.usage : EXIT.done;
    }
    const { command, rest, values } = parse(args);
    return finish(await command.run(values, rest), json);
  } catch (error) {
    const stop =
      error instanceof Stop
        ? error
        : new Stop(EXIT.wrong, (error instanceof Error ? error.message : "Failed").split("\n"));
    if (json) console.log(safeJson({ exit: stop.exit, error: stop.lines }));
    else for (const line of stop.lines) tell(line);
    return stop.exit;
  }
}

process.exitCode = await main(process.argv.slice(2));
