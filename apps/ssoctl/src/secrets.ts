// Every secret an installation needs, once, in a new private folder. The same files as
// deploy/helm/create-secrets.sh makes, without other programs.
import {
  closeSync,
  existsSync,
  fchmodSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import initScript from "../../../deploy/dev/postgres/init.sh" with { type: "text" };
import { commands, type Target } from "./cluster.ts";
import type { Outcome } from "./findings.ts";
import { MAIN } from "./folder.ts";
import { EXIT, Stop } from "./terminal.ts";

/** The Secret with one entry for each application, as the chart calls it if the settings do not. */
export const CLIENTS = "gatelodge-clients";
export const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
export const PORTAL = "admin";
/** The statements the development stack uses too. */
const ROLES = /<<'SQL'\n(.*?)^SQL$/ms.exec(initScript)?.[1];

const random = () => crypto.getRandomValues(new Uint8Array(32));
const hex = () => random().toHex();

const newPasswords = () => ({
  migrate: hex(),
  runtime: hex(),
  operator: hex(),
  worker: hex(),
  hydra: hex(),
});
/** The roles and empty databases, for psql. */
export const rolesWith = (passwords: Record<string, string> = newPasswords()) =>
  [
    ...Object.entries(passwords).map(([role, value]) => `\\set ${role} '${value}'`),
    "\\set ON_ERROR_STOP on",
    // Whatever the server logs otherwise, it leaves out these statements and their passwords.
    "SET log_statement = 'none';",
    "SET log_min_duration_statement = -1;",
    "SET log_min_error_statement = 'panic';",
    ROLES,
  ].join("\n");

function contents(clients: string[]): Record<string, string> {
  if (!ROLES) throw new Error("the statements for the database are missing");
  const passwords = newPasswords();
  const secret = (name: string, values: Record<string, string>) =>
    [
      "---",
      "apiVersion: v1",
      "kind: Secret",
      `metadata: { name: ${name} }`,
      "stringData:",
      ...Object.entries(values).map(([key, value]) => `  "${key}": "${value}"`),
      "",
    ].join("\n");
  const { hydra, ...iam } = passwords;
  return {
    "secrets.yaml": [
      secret("gatelodge-database", {
        ...Object.fromEntries(Object.entries(iam).map(([role, value]) => [`iam-${role}`, value])),
        hydra,
      }),
      // Losing hydra-system or password-key makes stored data unreadable.
      secret("gatelodge-keys", {
        "hydra-system": hex(),
        "hydra-cookie": hex(),
        "password-key": random().toBase64(),
      }),
      secret(CLIENTS, Object.fromEntries(clients.map((client) => [client, hex()]))),
    ].join(""),
    "roles.sql": rolesWith(passwords),
  };
}

export const exists = (path: string) => lstatSync(path, { throwIfNoEntry: false }) !== undefined;
/** Secrets in a folder that is kept in Git, or meant to be, are soon everywhere. */
function requireApart(parent: string): void {
  for (let folder = parent; ; folder = dirname(folder)) {
    if (existsSync(join(folder, MAIN)))
      throw new Stop(EXIT.wrong, [`${folder} is an installation folder. Keep secrets elsewhere`]);
    if (exists(join(folder, ".git")))
      throw new Stop(EXIT.wrong, [`${folder} is a Git work tree. Keep secrets elsewhere`]);
    if (folder === dirname(folder)) return;
  }
}

/** The real place of something new, if secrets may be kept there. */
export function placeFor(target: string): string {
  const path = resolve(target);
  let parent: string;
  try {
    // Where it really is, because a link could lead into a work tree.
    parent = realpathSync(dirname(path));
  } catch {
    throw new Stop(EXIT.wrong, [`${dirname(path)} does not exist`]);
  }
  requireApart(parent);
  return join(parent, basename(path));
}
/** Only for its owner, and never over something that is there. */
function writePrivate(path: string, text: string): void {
  const file = openSync(path, "wx", 0o600);
  try {
    fchmodSync(file, 0o600);
    writeSync(file, text);
    fsyncSync(file);
  } finally {
    closeSync(file);
  }
}
/** Without a pause, so that Ctrl-C comes either before all of it or after all of it. */
function uninterrupted(write: () => void): void {
  const ignore = () => {};
  const signals = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
  for (const signal of signals) process.on(signal, ignore);
  try {
    write();
  } finally {
    for (const signal of signals) process.off(signal, ignore);
  }
}

/** A new client secret, as a change for the Secret, which keeps those of all others. */
export function clientSecret(
  target: Target,
  clientId: string,
  wanted = `${clientId}-client-secret.yaml`,
): Outcome {
  if (!CLIENT_ID.test(clientId)) throw new Stop(EXIT.usage, [`Not a client ID: ${clientId}`]);
  const file = placeFor(wanted);
  if (exists(file)) throw new Stop(EXIT.wrong, [`${file} exists. Nothing was written`]);
  uninterrupted(() => writePrivate(file, `stringData:\n  "${clientId}": "${hex()}"\n`));
  const own = clientId === PORTAL;
  const { kubectl } = commands(target);
  const load = kubectl("patch", "secret", CLIENTS, "--patch-file", file);
  const restart = kubectl("rollout", "restart", `deployment/${target.release}-iam`);
  // Only its owner can read it, but whoever can write here can put another one in its place.
  const open = (statSync(dirname(file)).mode & 0o022) !== 0;
  const warnings = open
    ? [`Warning: others can write in ${dirname(file)}, and replace the file`]
    : [];
  return {
    exit: EXIT.done,
    lines: [
      `Made ${file}`,
      ...warnings,
      `1. Load it: ${load}`,
      own
        ? "2. Upgrade with Helm and the same files as last time, which gives it to the issuer"
        : `2. Upgrade with Helm and the same files as last time, with its own file among them if ${clientId} is new. That gives it to the issuer`,
      own
        ? `3. Restart the login service, which reads it only at its start: ${restart}`
        : "3. Put the same value into the application. Between 2 and 3 nobody can sign in there",
      // This looks at no cluster, so it can't know.
      `If ${clientId} is registered already, what it has now works until step 2`,
      "Then keep the file where you keep the other secrets, or delete it",
    ],
    data: { file, clientId, warnings },
  };
}

export function create(target: Target, wanted: string, names: string[]): Outcome {
  for (const name of names)
    if (!CLIENT_ID.test(name)) throw new Stop(EXIT.usage, [`Not a client ID: ${name}`]);
  const clients = [PORTAL, ...names];
  if (new Set(clients).size !== clients.length)
    throw new Stop(EXIT.usage, [
      `Name each client once. The portal's, ${PORTAL}, is always included`,
    ]);
  const folder = placeFor(wanted);
  if (exists(folder))
    throw new Stop(EXIT.wrong, [
      `${folder} exists. Other values would break an installation that already uses these`,
    ]);
  const waiting = join(dirname(folder), `.${basename(folder)}.${crypto.randomUUID()}.part`);
  const made = contents(clients);
  uninterrupted(() => {
    try {
      mkdirSync(waiting, { mode: 0o700 });
      for (const [name, text] of Object.entries(made)) writePrivate(join(waiting, name), text);
      renameSync(waiting, folder);
    } finally {
      rmSync(waiting, { recursive: true, force: true });
    }
  });
  const files = Object.keys(made).map((name) => join(folder, name));
  return {
    exit: EXIT.done,
    lines: [
      `Made ${files.join(" and ")}`,
      `The first is for the cluster: ${commands(target).kubectl("create", "-f", join(folder, "secrets.yaml"))}`,
      "The second is for the database: psql -f roles.sql",
      "Then move the folder to where you keep other keys. Without it a backup is of little use",
    ],
    data: { files, clients },
  };
}
