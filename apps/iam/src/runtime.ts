import { SQL, type TransactionSQL } from "bun";

/** Time and randomness, so tests can control the clock. */
export interface Runtime {
  now(): Date;
  random(bytes: number): Buffer;
}
export const systemRuntime: Runtime = {
  now: () => new Date(),
  random: (bytes) => Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))),
};

export interface Context {
  sql: SQL;
  runtime: Runtime;
  /**
   * Client IDs of the applications that the settings let in, see openApplications. One that is not here
   * does nothing, whatever the database says.
   */
  open: readonly string[];
}
export type Tx = TransactionSQL;

export type Refusal =
  | "already_initialized"
  | "not_pending"
  | "invalid_input"
  | "invalid_invitation"
  | "invalid_session"
  | "invalid_ceremony"
  | "invalid_credential"
  | "weak_password"
  | "proof_required"
  | "last_credential"
  | "last_owner"
  | "not_authorized"
  | "invalid_operation"
  | "too_many_operations"
  | "stale_version"
  | "issuer_remembers"
  | "too_slow"
  | "unchanged"
  | "conflict"
  | "not_found";

/** An expected refusal. The code is safe to log. Callers choose the public message. */
export class Refused extends Error {
  override readonly name = "Refused";
  constructor(readonly code: Refusal) {
    super(code);
  }
}

export const isUniqueViolation = (error: unknown) =>
  error instanceof SQL.PostgresError && error.errno === "23505";

export const MINUTE = 60_000;
export const after = (from: Date, milliseconds: number) => new Date(from.getTime() + milliseconds);

/** A bearer secret. Only its digest is ever stored. */
export function newSecret(runtime: Runtime): { secret: string; digest: Buffer } {
  const secret = runtime.random(32).toString("base64url");
  return { secret, digest: digestOf(secret) };
}
export const digestOf = (secret: string) =>
  Buffer.from(new Bun.CryptoHasher("sha256").update(secret).digest());

/** The same digest for the same content, whatever the order of its keys. */
export function canonicalDigest(value: unknown): Buffer {
  const sort = (_: string, v: unknown) =>
    v !== null && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1)))
      : v;
  return digestOf(JSON.stringify(value, sort));
}

/** Serializes every change to who may administer or sign in. Take it before reading state. */
export async function lockAdministration(tx: Tx): Promise<void> {
  await tx`SELECT pg_advisory_xact_lock(hashtext('iam-administration'))`;
}

/**
 * Lock order everywhere: administration, then the person, then anything of theirs. A sign-in shares
 * the person's lock, so it finishes before an exclusive change starts or sees its result.
 */
export async function lockPrincipal(tx: Tx, id: string): Promise<void> {
  await tx`SELECT 1 FROM iam.principals WHERE id = ${id} FOR NO KEY UPDATE`;
}

/**
 * Holds application policies still while a session is opened or extended under one. The service
 * cannot lock the registry itself, because it has no right to change it. Take it last.
 */
export async function lockPolicies(tx: Tx, mode: "read" | "change"): Promise<void> {
  if (mode === "read")
    await tx`SELECT pg_advisory_xact_lock_shared(hashtext('iam-application-policies'))`;
  else await tx`SELECT pg_advisory_xact_lock(hashtext('iam-application-policies'))`;
}

export const isUuid = (value: string) => /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value);
