// A backup of both databases, with a manifest that says what it is and what it needs.
import { scryptSync, timingSafeEqual } from "node:crypto";
import { mkdirSync } from "node:fs";
import { chmod, rename, rm } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { z } from "zod";
import type { Migration } from "../../iam/src/migrations.ts";
import {
  describe,
  entryOnly,
  get,
  look,
  pasted,
  pin,
  readInstalled,
  reason,
  type Target,
} from "./cluster.ts";
import { replaceFile } from "./files.ts";
import { cannotTell, type Finding, fine, type Outcome, report, wrong } from "./findings.ts";
import { deployment } from "./objects.ts";
import {
  DATABASES,
  dump,
  dumpOf,
  migrationsIn,
  serverOf,
  TRIAL_VERSION,
  tryOut,
} from "./postgres.ts";
import { find, type Guard, guarded, must, need } from "./programs.ts";
import { exists, placeFor } from "./secrets.ts";
import { EXIT, quoted, Stop, tell } from "./terminal.ts";
import { MIGRATIONS, VERSION } from "./version.ts";

const MANIFEST = "backup.json";
const sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const file = z.strictObject({ bytes: z.int().positive(), sha256 });
const manifest = z.strictObject({
  version: z.literal(1),
  madeAt: z.iso.datetime(),
  /** Null if the cluster did not say. */
  installation: z
    .strictObject({
      namespace: z.string(),
      release: z.string(),
      chart: z.string(),
      policies: z.string(),
    })
    .nullable(),
  /** To recognize hydra-system, without which the issuer can't read its database. */
  hydraSystem: z.strictObject({ salt: z.string(), hash: z.string() }).nullable(),
  postgres: z.int().positive(),
  migrations: z.array(z.strictObject({ name: z.string(), sha256 })).min(1),
  files: z.strictObject({ iam: file, hydra: file }),
});
export type Manifest = z.infer<typeof manifest>;
export interface Backup {
  folder: string;
  manifest: Manifest;
  /** Of the manifest itself. */
  id: string;
}

async function describeFile(path: string) {
  const hash = new Bun.CryptoHasher("sha256");
  let bytes = 0;
  for await (const part of Bun.file(path).stream()) {
    hash.update(part);
    bytes += part.length;
  }
  return { bytes, sha256: hash.digest("hex") };
}

const scrypt = (key: string, salt: Uint8Array) => scryptSync(key, salt, 32);
export function fingerprint(key: string, salt = crypto.getRandomValues(new Uint8Array(16))) {
  return { salt: salt.toBase64(), hash: scrypt(key, salt).toString("base64") };
}
export function isSameKey(key: string, { salt, hash }: { salt: string; hash: string }): boolean {
  const expected = Buffer.from(hash, "base64");
  return (
    expected.length === 32 && timingSafeEqual(scrypt(key, Buffer.from(salt, "base64")), expected)
  );
}
/** The key that the installed issuer uses, from the Secret its deployment names. */
export async function hydraSystem(
  target: Target,
): Promise<{ key: string } | { missing: true } | { denied: string }> {
  const looked = await look(target, "deployment", `${target.release}-hydra`, deployment);
  if (!("found" in looked)) return looked;
  const used = looked.found.spec.template.spec.containers
    .flatMap(({ env = [] }) => env)
    .find(({ name }) => name === "SECRETS_SYSTEM")?.valueFrom?.secretKeyRef;
  if (!used || !/^[\w.-]+$/.test(used.key))
    return { denied: "the issuer does not name its key in a way that is known here" };
  const asked = await get(target, "secret", used.name, "-o", entryOnly(used.key));
  if (asked.code !== 0) return { denied: reason(asked) };
  const key = Buffer.from(asked.stdout, "base64").toString();
  return key === "" ? { denied: `${used.name} has no ${used.key}` } : { key };
}

async function aboutCluster(asked: Target) {
  const unknown = { installation: null, hydraSystem: null };
  if (!find("kubectl")) return { ...unknown, why: ["kubectl was not found"] };
  const target = await pin(asked);
  tell(describe(target));
  const [installed, key] = await Promise.all([readInstalled(target), hydraSystem(target)]);
  const why = [installed, key].flatMap((one) =>
    "denied" in one ? [one.denied] : "missing" in one ? ["nothing is installed there"] : [],
  );
  return {
    installation:
      "found" in installed
        ? {
            namespace: target.namespace,
            release: target.release,
            chart: installed.found.chart,
            policies: String(installed.found.iam.policyVersion),
          }
        : null,
    hydraSystem: "key" in key ? fingerprint(key.key) : null,
    why: [...new Set(why)],
  };
}
const stopIf = (guard: Guard, ...lines: string[]) => {
  if (guard.interrupted) throw new Stop(EXIT.interrupted, ["Interrupted", ...lines]);
};

export async function create(asked: Target, wanted: string, text?: string): Promise<Outcome> {
  const server = serverOf(text);
  const folder = placeFor(wanted);
  if (exists(folder)) throw new Stop(EXIT.wrong, [`${folder} exists. Nothing was written`]);
  need("pg_restore");
  const postgres = Number(/ (\d+)/.exec(await must("pg_dump", ["--version"]))?.[1]);
  const waiting = join(dirname(folder), `.${basename(folder)}.${crypto.randomUUID()}.part`);
  return guarded(async (guard) => {
    const left = "No backup was made";
    const { why, ...cluster } = await aboutCluster(asked);
    stopIf(guard, left);
    try {
      mkdirSync(waiting, { mode: 0o700 });
      for (const database of DATABASES) {
        tell(`Copying the database ${database} from ${server.host}`);
        const path = dumpOf(waiting, database);
        // Made here, so that it is private from its first byte.
        await Bun.write(path, "");
        await chmod(path, 0o600);
        const made = await dump(server, database, path);
        stopIf(guard, left);
        if (made.code !== 0)
          throw new Stop(EXIT.wrong, [
            `The database ${database} could not be copied. ${left}`,
            ...quoted(made.stderr),
          ]);
      }
      const [iam, hydra, migrations] = [
        await describeFile(dumpOf(waiting, "iam")),
        await describeFile(dumpOf(waiting, "hydra")),
        await migrationsIn(dumpOf(waiting, "iam")),
      ];
      const made: Manifest = {
        version: 1,
        madeAt: new Date().toISOString(),
        ...cluster,
        postgres,
        migrations,
        files: { iam, hydra },
      };
      await replaceFile(join(waiting, MANIFEST), `${JSON.stringify(made, null, 2)}\n`);
      stopIf(guard, left);
      await rename(waiting, folder);
      return {
        exit: EXIT.done,
        lines: [
          `Made ${folder}`,
          ...(why.length > 0
            ? [
                "Warning: the cluster did not say everything, so a restore can't compare the version or the key:",
                ...why.map((one) => `  ${one}`),
              ]
            : []),
          `Try it: ssoctl backup verify ${pasted(folder)}`,
          "It holds names, addresses and password hashes. Encrypt it, and keep it where nobody can change it",
          "Keep the folder with your secrets and the one with your settings too. They are not in it",
        ],
        data: { folder, manifest: made, warnings: why },
      };
    } finally {
      await rm(waiting, { recursive: true, force: true });
    }
  });
}

export async function readBackup(given: string): Promise<Backup> {
  const folder = resolve(given);
  const path = join(folder, MANIFEST);
  const text = await Bun.file(path)
    .text()
    .catch(() => null);
  if (text === null)
    throw new Stop(EXIT.wrong, [
      `${path} is missing, so this is no backup that "ssoctl backup create" finished`,
    ]);
  try {
    const id = new Bun.CryptoHasher("sha256").update(text).digest("hex");
    return { folder, manifest: manifest.parse(JSON.parse(text)), id };
  } catch {
    throw new Stop(EXIT.wrong, [`${path} can't be read. A newer ssoctl may have made it`]);
  }
}
/** What in the files is not as the manifest says. */
export async function changedFiles({ folder, manifest }: Backup): Promise<string[]> {
  const wrongs: string[] = [];
  for (const database of DATABASES) {
    const now = await describeFile(dumpOf(folder, database)).catch(() => null);
    if (!now) wrongs.push(`${database}.dump is missing or can't be read`);
    else if (!Bun.deepEquals(now, manifest.files[database]))
      wrongs.push(`${database}.dump is not the file that was made`);
  }
  return wrongs;
}
/** Why this version can't take over such a database, or null. */
export function unsupported(made: Migration[], known = MIGRATIONS): string | null {
  const strange = made.find(
    ({ name, sha256 }, at) => known[at]?.name !== name || known[at]?.sha256 !== sha256,
  );
  return strange
    ? `The backup has ${strange.name}, which is not the same in version ${VERSION}. Going back to an earlier version is not supported. Use the version that made the backup, or a later one`
    : null;
}

export async function verify(given: string): Promise<Outcome> {
  const backup = await readBackup(given);
  const { manifest, folder } = backup;
  const findings: Finding[] = [];
  const changed = await changedFiles(backup);
  findings.push(
    ...(changed.length > 0
      ? changed.map((what) => wrong("Files", what))
      : [
          fine("Files", "both are as they were made", {
            unproven: "that nobody replaced them together with the manifest",
          }),
        ]),
  );
  const old = unsupported(manifest.migrations);
  findings.push(
    old
      ? wrong("Version", old)
      : fine(
          "Version",
          `${VERSION} can take it over, after ${MIGRATIONS.length - manifest.migrations.length} more migrations`,
        ),
  );
  findings.push(await trial(folder, changed.length > 0, manifest));
  const about = manifest.installation;
  const last = [
    `Made ${manifest.madeAt}${about ? ` from ${about.release} in ${about.namespace}, chart ${about.chart}` : ""}`,
  ];
  return report(findings, last, { manifest });
}
async function trial(folder: string, changed: boolean, made: Manifest): Promise<Finding> {
  const check = "Restore";
  if (changed) return cannotTell(check, "not tried with files that are not as they were made");
  if (!find("docker")) return cannotTell(check, "docker was not found, so it was not tried");
  if (made.postgres > TRIAL_VERSION)
    return cannotTell(
      check,
      `it was made with PostgreSQL ${made.postgres}, and can be tried only with ${TRIAL_VERSION}`,
    );
  tell("Restoring both into a disposable database on this computer");
  const tried = await guarded(async (guard) => {
    const result = await tryOut(folder, () => guard.cleaning());
    stopIf(guard, "The disposable database was removed");
    return result;
  });
  if ("failed" in tried)
    return tried.where === "here"
      ? cannotTell(check, "the disposable database did not work", { details: tried.failed })
      : wrong(check, "it can't be restored", { details: tried.failed });
  if (!Bun.deepEquals(tried.migrations, made.migrations))
    return wrong(check, "the restored database is not the one the manifest describes");
  return fine(check, "both databases were restored in a disposable one", {
    unproven:
      "that you still have hydra-system, your other secrets and your settings, and that your server knows the language settings of both databases",
  });
}
