// Notices new certificates of the login service and the worker. Both read their files only at the
// start, and open connections would keep an old CA unnoticed. So the process ends in its ordinary way
// and is started again, but only with files that it could start with.
import { createPrivateKey, X509Certificate } from "node:crypto";
import { type Config, isUsableRoot } from "./config.ts";
import { connectDatabase } from "./database.ts";
import { type CertificateEvent, isExpiring } from "./operator-answers.ts";
import { MINUTE, systemRuntime } from "./runtime.ts";

const DAY = 24 * 60 * MINUTE;
const CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";

export interface CertificateFiles {
  /** What the proxies of the other services know this one by. */
  name: string;
  certificate: string;
  key: string;
  roots: readonly string[];
  /** The CA of the database. May hold several, so that the server can change over. */
  database?: string | undefined;
}
interface Contents {
  certificate: string;
  key: string;
  roots: string[];
  database: string | undefined;
}
interface Loaded extends Contents {
  files: CertificateFiles;
}
type File = CertificateEvent["file"];
type Problem = { file: File; reason: NonNullable<CertificateEvent["reason"]> };

/** A missing file reads as an empty one, which nothing below can use. */
async function readOnce(files: CertificateFiles): Promise<Contents> {
  const text = (path: string) =>
    Bun.file(path)
      .text()
      .catch(() => "");
  return {
    certificate: await text(files.certificate),
    key: await text(files.key),
    roots: await Promise.all(files.roots.map(text)),
    database: files.database ? await text(files.database) : undefined,
  };
}
/** Kubernetes can change the files between two of them. Then the second round differs from the first. */
async function read(files: CertificateFiles): Promise<Contents | undefined> {
  let before = await readOnce(files);
  for (let round = 0; round < 10; round++) {
    const again = await readOnce(files);
    if (Bun.deepEquals(again, before)) return again;
    before = again;
  }
  return undefined;
}
/** Call it before anything else reads these files. What changes in between then counts as a change. */
export async function readCertificates(files: CertificateFiles): Promise<Loaded> {
  const contents = await read(files);
  if (!contents) throw new Error("The certificate files change all the time");
  return { ...contents, files };
}
/** The CA of the database, unless the connection has no TLS, as in development. */
export const databaseCa = ({ tls }: Config["database"]) =>
  tls.mode === "verify" ? tls.caFile : undefined;

const bundle = (pem: string) =>
  (pem.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g) ?? []).map(
    (one) => new X509Certificate(one),
  );
const ends = (certificate: X509Certificate) => Date.parse(certificate.validTo);
const isCurrent = (certificate: X509Certificate, now: number) =>
  Date.parse(certificate.validFrom) <= now && now < ends(certificate);
/** With several nobody here knows which one is needed, so the one that lasts longest counts. */
const longest = (certificates: X509Certificate[]) =>
  certificates.reduce((a, b) => (ends(b) > ends(a) ? b : a));

/**
 * With the others nginx does not load the certificate, or loads it and then no connection works.
 * files/nginx/certificates.sh in the chart has the same list.
 */
function isUsableKey({ publicKey }: X509Certificate): boolean {
  const { modulusLength = 0, namedCurve = "" } = publicKey.asymmetricKeyDetails ?? {};
  if (publicKey.asymmetricKeyType === "rsa") return modulusLength >= 2048;
  if (publicKey.asymmetricKeyType === "ed25519") return true;
  return ["prime256v1", "secp384r1", "secp521r1"].includes(namedCurve);
}

/** At least as strict as the start, or a process that works would end and not come back. */
function problemIn(next: Contents, name: string, now: number): Problem | undefined {
  let file: File = "service-ca";
  try {
    const roots = next.roots.map((pem) => new X509Certificate(pem));
    if (!roots.every((root) => isCurrent(root, now))) return { file, reason: "dates" };
    if (!next.roots.every((pem) => isUsableRoot(pem, now))) return { file, reason: "unreadable" };
    if (!roots.every(isUsableKey)) return { file, reason: "configuration" };
    file = "client";
    const own = new X509Certificate(next.certificate);
    if (!own.checkPrivateKey(createPrivateKey(next.key))) return { file, reason: "pair" };
    if (!isUsableKey(own)) return { file, reason: "configuration" };
    if (!isCurrent(own, now)) return { file, reason: "dates" };
    if (own.subject !== `CN=${name}`) return { file, reason: "names" };
    // Node calls the extended key usage by this name.
    const isClient = own.keyUsage?.includes(CLIENT_AUTH) ?? true;
    if (!isClient || !roots.some((root) => own.checkIssued(root) && own.verify(root.publicKey)))
      return { file, reason: "chain" };
    if (next.database === undefined) return undefined;
    file = "database-ca";
    const database = bundle(next.database);
    if (database.length === 0) return { file, reason: "unreadable" };
    if (!database.some((root) => isCurrent(root, now))) return { file, reason: "dates" };
    return undefined;
  } catch {
    return { file, reason: "unreadable" };
  }
}

const keysOf = (roots: string[]) =>
  roots
    .map((pem) => new X509Certificate(pem).publicKey.export({ type: "spki", format: "pem" }))
    .sort();
function changedFile(next: Contents, loaded: Contents): File {
  if (!Bun.deepEquals(next.roots, loaded.roots)) return "service-ca";
  return next.certificate === loaded.certificate ? "database-ca" : "client";
}

/** Whether the database accepts a connection that trusts these: yes, not with them, or it is away. */
export type Answer = "yes" | "refused" | "away";
export interface Surroundings {
  log: (line: CertificateEvent) => void;
  /** The longest random wait. Undefined where nothing starts the process again: then it never ends. */
  restartWithin: number | undefined;
  opens: (databaseRoots: string) => Promise<Answer>;
  end: () => void;
  now: () => number;
  /** From 0 to 1. */
  random: () => number;
}

/** What is in use, by file. */
function inUse(loaded: Contents): [File, X509Certificate][] {
  const used: [File, X509Certificate][] = [
    ["client", new X509Certificate(loaded.certificate)],
    ...loaded.roots.map((pem): [File, X509Certificate] => ["service-ca", new X509Certificate(pem)]),
  ];
  if (loaded.database !== undefined) {
    const roots = bundle(loaded.database);
    if (roots.length > 0) used.push(["database-ca", longest(roots)]);
  }
  return used;
}
/** When each of them ends. Of several for one purpose, the first to end. */
export function certificateEnds(loaded: Contents): [File, Date][] {
  const first = new Map<File, number>();
  for (const [file, one] of inUse(loaded))
    first.set(file, Math.min(first.get(file) ?? Number.POSITIVE_INFINITY, ends(one)));
  return [...first].map(([file, at]) => [file, new Date(at)]);
}

/** Returns the look at the files, for a timer. The first one says what is loaded. */
export function watcher({ files, ...loaded }: Loaded, around: Surroundings): () => Promise<void> {
  const { log, now } = around;
  const used = inUse(loaded);
  const about = (event: CertificateEvent["event"], file: File, certificate: X509Certificate) =>
    log({ event, file, expiresAt: new Date(ends(certificate)).toISOString() });
  const firstEnd = Math.min(...used.map(([, certificate]) => ends(certificate)));

  let warnedAt: number | undefined;
  let rejected: { next: Contents; reason: string; at: number } | undefined;
  let endsAt: number | undefined;
  let ending = false;

  const sayLoaded = () => {
    for (const [file, one] of used) about("certificate.loaded", file, one);
  };
  const warn = () => {
    if (warnedAt === undefined) sayLoaded();
    else if (now() < warnedAt + DAY) return;
    warnedAt = now();
    for (const [file, one] of used) {
      if (isExpiring(Date.parse(one.validFrom), ends(one), now()))
        about("certificate.expiring", file, one);
    }
  };
  const reject = (next: Contents, problem: Problem) => {
    endsAt = undefined;
    const known = rejected?.reason === problem.reason && Bun.deepEquals(rejected.next, next);
    if (known && rejected && now() < rejected.at + 60 * MINUTE) return;
    rejected = { next, reason: problem.reason, at: now() };
    log({ event: "certificate.rejected", ...problem });
  };

  return async () => {
    if (ending) return;
    warn();
    const next = await read(files);
    if (!next) return;
    if (Bun.deepEquals(next, loaded)) {
      // Otherwise the refusal would be the last word about files that are right again.
      if (rejected) sayLoaded();
      rejected = undefined;
      endsAt = undefined;
      return;
    }
    const problem = problemIn(next, files.name, now());
    if (problem) return reject(next, problem);
    if (around.restartWithin === undefined) return;
    // Tells whether a connection would work. False also after a refusal, which it logs.
    const databaseWorks = async (roots: string) => {
      const answer = await around.opens(roots);
      if (answer === "refused") reject(next, { file: "database-ca", reason: "chain" });
      return answer === "yes";
    };
    const { database } = next;
    const otherDatabase = database !== undefined && database !== loaded.database;
    if (otherDatabase && !(await databaseWorks(database))) return;
    // With another CA the other services refuse this process until it starts again.
    const urgent = !Bun.deepEquals(keysOf(next.roots), keysOf(loaded.roots));
    if (urgent) endsAt = now();
    endsAt ??=
      now() + around.random() * Math.min(around.restartWithin, Math.max(0, firstEnd - now()) / 2);
    if (now() < endsAt) return;
    // It could not start again without the database, and until then the old files still work.
    if (!urgent && !otherDatabase && database !== undefined && !(await databaseWorks(database)))
      return;
    ending = true;
    const file = changedFile(next, loaded);
    log({ event: "certificate.restarting", file });
    around.end();
  };
}

/** Tries a connection of its own. Whatever PostgreSQL itself answers says nothing about the CA. */
export const databaseOpens =
  (settings: Config["database"]) =>
  async (roots: string): Promise<Answer> => {
    const sql = await connectDatabase(settings, 1, roots);
    try {
      await sql`SELECT 1`;
      return "yes";
    } catch (error) {
      const { code } = error as { code?: unknown };
      return typeof code !== "string" || code.startsWith("ERR_POSTGRES_") ? "away" : "refused";
    } finally {
      await sql.close({ timeout: 0 });
    }
  };

/** Looks every half minute, and never keeps the process running by itself. */
export function endForNewCertificates(
  loaded: Loaded,
  settings: Config["database"],
  end: () => void,
  failed: (error: unknown) => void,
): void {
  const look = watcher(loaded, {
    log: (line) => console.log(JSON.stringify(line)),
    restartWithin: restartMinutes(process.env.SSO_CERTIFICATE_RESTART_MINUTES),
    opens: databaseOpens(settings),
    end,
    now: () => systemRuntime.now().getTime(),
    random: () => systemRuntime.random(4).readUInt32BE() / 2 ** 32,
  });
  const again = () =>
    look()
      .catch(failed)
      .finally(() => setTimeout(again, MINUTE / 2).unref());
  again();
}

/** Only the chart sets it, because only there something starts the process again. */
export function restartMinutes(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  if (!/^\d{1,4}$/.test(value) || Number(value) > 1440)
    throw new Error("SSO_CERTIFICATE_RESTART_MINUTES must be a number of minutes, at most 1440");
  return Number(value) * MINUTE;
}

/** Ends a process whose ordinary end hangs, before Kubernetes would after 30 seconds. */
export function endBy(
  log: (line: object) => void,
  milliseconds = 20_000,
  exit: (code: number) => void = process.exit,
): void {
  setTimeout(() => {
    log({ failure: "stop_timeout" });
    exit(1);
  }, milliseconds).unref();
}
