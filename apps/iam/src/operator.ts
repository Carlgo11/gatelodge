// Offline administration. Run it from a protected shell with the iam_operator database role.
import { join } from "node:path";
import { parseArgs } from "node:util";
import { SQL } from "bun";
import { configuredApplications, enabledMethods, loadConfig, openApplications } from "./config.ts";
import { connectDatabase, dropAmbientDatabaseSettings } from "./database.ts";
import {
  addOwner,
  distrustRestored,
  type Issued,
  initialize,
  LENGTHS,
  ownerAddresses,
  recoverOwner,
  rotateBootstrap,
} from "./enrollment.ts";
import {
  applyApplications,
  disableApplication,
  enableApplication,
  type Outcome,
  planApplications,
  planChanges,
  removeApplication,
} from "./lifecycle.ts";
import {
  type ApplicationAnswer,
  type OperatorAnswer,
  OWNER_EXIT,
  operatorAnswer,
} from "./operator-answers.ts";
import { retryFailedWork } from "./outbox.ts";
import { defused } from "./plain.ts";
import { asking, MISTAKES } from "./questions.ts";
import { applyCatalog, CatalogError } from "./registry.ts";
import { type Context, Refused, systemRuntime } from "./runtime.ts";
import { readStatus } from "./status.ts";

const ask = (question: string) => prompt(question)?.trim() ?? "";
const askFor = asking(
  (question) => prompt(question),
  (line) => console.log(line),
);
/**
 * Until here Ctrl-C ends the program the usual way, which says that nothing was changed. From here on
 * it can come after the change, so it ends like a crash. Call it after the last question.
 */
function begin(): void {
  process.on("SIGINT", () => process.exit(1));
}
function askOwner() {
  const email = askFor("Owner email address:", MISTAKES.email);
  const displayName = askFor("Owner display name:", MISTAKES.name);
  begin();
  return { email, displayName };
}
const commands: Record<string, (context: Context) => Promise<Issued>> = {
  init: (context) => initialize(context, askOwner()),
  "add-owner": (context) => addOwner(context, askOwner()),
  "rotate-bootstrap": (context) => {
    begin();
    return rotateBootstrap(context);
  },
  "recover-owner": async (context) => {
    // Shown first, because the address may have changed since bootstrap.
    const owners = await ownerAddresses(context);
    console.log(`Owners: ${owners.join(", ") || "none"}`);
    // Nobody to ask for, and no answer would be right.
    if (owners.length === 0) throw new Refused("not_found");
    const email = askFor("Owner email address:", MISTAKES.ownerIn(owners));
    const reason = askFor(
      `Reason, ${LENGTHS.reason.join(" to ")} characters, kept in the audit log:`,
      MISTAKES.reason,
    );
    // Recovery ends every session and key the owner has.
    if (ask(`Type ${email} again to remove all of this owner's keys:`) !== email)
      throw new Refused("invalid_input");
    begin();
    return recoverOwner(context, email, reason);
  },
};
/** Those for other programs too. They take the client ID as an argument, and --json for one answer. */
const ABOUT_APPLICATIONS = {
  "plan-applications": "",
  "apply-applications": "[--expect=DIGEST]",
  "enable-application": "[ID] [--expect=SESSIONS,GRANTS]",
  "disable-application": "[ID]",
  "remove-application": "ID --confirm=ID",
  status: "",
} as const;
type AboutApplications = keyof typeof ABOUT_APPLICATIONS;
const isAbout = (name: string): name is AboutApplications =>
  Object.hasOwn(ABOUT_APPLICATIONS, name);
const EXPLANATIONS: Partial<Record<Refused["code"], string>> = {
  already_initialized: "This installation is already initialized.",
  not_pending: "There is no unfinished bootstrap to rotate.",
  conflict: "Someone here has that address. Use another one, or remove that account first.",
  not_found: "Nothing with that name exists.",
  invalid_input: "That input is not valid. Nothing changed.",
};

const REGISTER = "register-applications";
const RETRY = "retry-revocations";
const RESTORED = "distrust-restored";
const [name = "", ...rest] = process.argv.slice(2);
const command = Object.hasOwn(commands, name) ? commands[name] : undefined;
const { SSO_CONFIG, SSO_OPERATOR_PASSWORD_FILE, SSO_APPLICATIONS } = process.env;

interface Given {
  id?: string | undefined;
  json: boolean;
  expected?: { openSessions: number; grants: number } | undefined;
  digest?: string | undefined;
}
/** Null if it is not exactly how the command is used. */
function given(): Given | null {
  if (!isAbout(name))
    return rest.length === 0 && (command || [REGISTER, RETRY, RESTORED].includes(name))
      ? { json: false }
      : null;
  try {
    const { values, positionals } = parseArgs({
      args: rest,
      allowPositionals: true,
      options: {
        json: { type: "boolean", default: false },
        confirm: { type: "string" },
        expect: { type: "string" },
      },
    });
    const { json, confirm, expect } = values;
    const [id, ...more] = positionals;
    const takesId = name.endsWith("-application");
    if (more.length > 0 || (id !== undefined && !takesId)) return null;
    // Only a person can be asked for it.
    if (id === undefined && takesId && (json || name === "remove-application")) return null;
    if (name === "remove-application" ? confirm !== id : confirm !== undefined) return null;
    if (name === "apply-applications" && expect !== undefined)
      return /^[0-9a-f]{64}$/.test(expect) ? { json, digest: expect } : null;
    const numbers = expect === undefined ? undefined : /^(\d{1,9}),(\d{1,9})$/.exec(expect);
    if (numbers === null || (numbers && name !== "enable-application")) return null;
    return {
      id,
      json,
      expected: numbers && { openSessions: Number(numbers[1]), grants: Number(numbers[2]) },
    };
  } catch {
    return null;
  }
}
const asked = given();
if (!asked || !SSO_CONFIG || !SSO_OPERATOR_PASSWORD_FILE) {
  console.error(
    `Usage: operator ${[...Object.keys(commands), REGISTER, RETRY, RESTORED].join(" | ")}`,
  );
  for (const [about, takes] of Object.entries(ABOUT_APPLICATIONS))
    console.error(`       operator ${[about, takes, "[--json]"].filter(Boolean).join(" ")}`);
  console.error("Set SSO_CONFIG and SSO_OPERATOR_PASSWORD_FILE.");
  console.error("Those about applications also need SSO_APPLICATIONS, the reviewed catalog file.");
  process.exit(2);
}
// The secret is shown once. A pipe or log file must never receive it.
if (command && (!process.stdin.isTTY || !process.stdout.isTTY)) {
  console.error("Run this in an interactive terminal.");
  process.exit(2);
}
const config = await loadConfig(SSO_CONFIG);

/** What to tell whoever started this, or null for a failure nobody expected. */
function explain(error: unknown): string | null {
  if (error instanceof CatalogError) return defused(error.message);
  if (error instanceof Refused) return EXPLANATIONS[error.code] ?? `Refused: ${error.code}`;
  if (error instanceof SQL.PostgresError && error.errno === "55P03")
    return "The database is busy. Stop the login service, then run this again.";
  return null;
}
async function settings() {
  if (!SSO_APPLICATIONS) throw new CatalogError("Set SSO_APPLICATIONS to the catalog file");
  const catalog: unknown = await Bun.file(SSO_APPLICATIONS)
    .json()
    .catch(() => {
      throw new CatalogError("The catalog of applications is missing or not valid JSON");
    });
  return { configured: configuredApplications(config), catalog, methods: enabledMethods(config) };
}
type Said = OperatorAnswer extends infer One
  ? One extends OperatorAnswer
    ? Omit<One, "version" | "command">
    : never
  : never;
/** Always the last line. Its form is a promise to other programs, so it is checked. */
const answer = (said: Said) =>
  console.log(JSON.stringify(operatorAnswer.parse({ version: 1, command: name, ...said })));

function show(applications: ApplicationAnswer[]) {
  for (const one of applications) {
    const { clientId, openSessions, grants, changes } = one;
    console.log(
      `${defused(clientId)}: settings ${one.settings ?? "have none"}, database ${one.database ?? "has none"}, ${openSessions} open sessions, ${grants} grants`,
    );
    for (const { what, refused } of changes)
      console.log(defused(`  ${refused ? "CANNOT: " : ""}${what}`));
  }
}
async function aboutApplications(
  name: AboutApplications,
  context: Context,
  { id, json, expected, digest: seen }: Given,
) {
  if (name === "status") {
    const status = await readStatus(context, join(import.meta.dir, "../../../migrations/iam"));
    // The questions about applications need the tables of this version.
    const applications =
      status.pendingMigrations === 0
        ? await planApplications(context, await settings())
        : undefined;
    if (json) return answer({ result: "done", status, ...(applications ? { applications } : {}) });
    const { owners, deliveries, pendingMigrations } = status;
    console.log(`Migrations still to make: ${pendingMigrations}`);
    console.log(
      `Owners: ${owners.active} active, ${owners.recovering} recovering${owners.bootstrapPending ? ". The first one has not finished the setup" : ""}`,
    );
    console.log(
      `Sign-outs at the issuer: ${deliveries.waiting} waiting${deliveries.oldestWaitingSince ? ` since ${deliveries.oldestWaitingSince}` : ""}, ${deliveries.failed} failed`,
    );
    return show(applications ?? []);
  }
  if (name === "plan-applications" || name === "apply-applications") {
    const read = await settings();
    const { result, applications, digest }: Outcome =
      name === "plan-applications"
        ? { result: "done", ...(await planChanges(context, read)) }
        : await applyApplications(context, read, seen);
    // Whatever could be done is done. Only what can't be is left.
    if (name === "apply-applications" && applications.some(({ changes }) => changes.length > 0))
      process.exitCode = 1;
    const left = applications.flatMap(({ clientId, changes }) =>
      changes.filter(({ refused }) => refused).map(({ what }) => `${clientId}: ${what}`),
    );
    // "nothing" would tell another program that all is as the settings say.
    if (name === "apply-applications" && result === "nothing" && left.length > 0)
      throw new CatalogError(`Nothing changed. ${left.join("; ")}`);
    if (json) return answer({ result, applications, ...(digest ? { digest } : {}) });
    return show(applications);
  }
  const clientId = id ?? ask("Client ID of the application:");
  if (name === "remove-application") {
    const configured = configuredApplications(config);
    const { result, sessions, grants } = await removeApplication(context, configured, clientId);
    if (json) return answer({ result });
    return console.log(
      result === "done"
        ? `${clientId}: removed. Ended ${sessions} sessions and ${grants} grants. Now delete it at the issuer`
        : `${clientId}: nothing was left to end`,
    );
  }
  const enable = name === "enable-application";
  const result = enable
    ? await enableApplication(context, await settings(), clientId, expected)
    : await disableApplication(context, clientId);
  if (json) return answer({ result });
  const state = enable ? "enabled" : "disabled";
  const how = enable
    ? ", under the rules of the settings. If the login service closed it at its start, restart that too"
    : "";
  console.log(
    result === "done" ? `${clientId}: ${state}${how}` : `${clientId}: was ${state} already`,
  );
}
dropAmbientDatabaseSettings();
const database = {
  ...config.database,
  user: "iam_operator",
  passwordFile: SSO_OPERATOR_PASSWORD_FILE,
};
const sql = await connectDatabase(database, 1);
try {
  // A service that is stuck or compromised could hold the lock recovery needs.
  await sql`SET lock_timeout = '5s'`;
  const context = { sql, runtime: systemRuntime, open: openApplications(config) };
  if (command) {
    const issued = await command(context);
    console.log(`\nOpen ${config.loginOrigin}/enroll and enter this code:\n\n  ${issued.secret}\n`);
    console.log(
      `It works once and expires at ${issued.expiresAt.toISOString()}. It is not shown again.`,
    );
  } else if (isAbout(name)) {
    await aboutApplications(name, context, asked);
  } else if (name === RETRY) {
    console.log(`Queued again: ${await retryFailedWork(context)}`);
  } else if (name === RESTORED) {
    console.log("Ends every passkey, password, invitation, session and membership of everyone.");
    const host = new URL(config.loginOrigin).host;
    if (ask(`Type ${host} to do this:`) !== host) throw new Refused("invalid_input");
    const { count, suspendedOwners } = await distrustRestored(context);
    console.log(`People who need a new invitation or recovery: ${count}`);
    for (const email of suspendedOwners)
      console.log(`This owner was suspended. Recovering them ends that: ${email}`);
    console.log("Next: go on with the restore steps in docs/operations/backup-restore.md.");
  } else {
    const { configured, catalog, methods } = await settings();
    const results = await applyCatalog(context, configured, catalog, methods);
    for (const { clientId, change } of results) console.log(`${clientId}: ${change}`);
    if (results.some(({ refused }) => refused)) process.exitCode = 1;
  }
} catch (error) {
  const message = explain(error);
  if (message === null) throw error;
  if (asked.json) answer({ result: "refused", message });
  else console.error(message);
  process.exitCode = command ? OWNER_EXIT.refused : 1;
} finally {
  await sql.close();
}
