import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { audit, auditRefusal } from "./audit.ts";
import { ASSURANCE_VERSION } from "./authentication.ts";
import { correlation } from "./correlation.ts";
import { canonicalEmail, isEmail } from "./enrollment.ts";
import type { Site } from "./passkeys.ts";
import { type Context, isUniqueViolation, lockAdministration, Refused } from "./runtime.ts";
import {
  type Established,
  establishSession,
  findPrevious,
  holdSession,
  type Login,
  requireSession,
  type SessionView,
  shareForSignIn,
} from "./sessions.ts";
import { Slots } from "./slots.ts";
import { base32, matchingStep } from "./totp.ts";

const PASSWORD_LABEL = "Password and authenticator app";
/** Only someone who knows the password can use these up, so strangers cannot lock anyone out. */
const MAX_WRONG_CODES = 10;
// OWASP's minimum for Argon2id: slow and 19 MB on purpose, so only a few run at once.
const HASHING = { algorithm: "argon2id", memoryCost: 19_456, timeCost: 2 } as const;

/** Protects authenticator secrets with a key kept outside the database. */
export class Vault {
  constructor(private readonly key: Uint8Array) {
    if (key.length !== 32) throw new Error("passwords.keyFile must hold 32 bytes in base64");
  }
  static async load(file: string): Promise<Vault> {
    return new Vault(Buffer.from((await Bun.file(file).text()).trim(), "base64"));
  }
  /** The purpose names the one place where the result can be opened again. */
  seal(plain: Uint8Array, purpose: string): Buffer {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.key, iv).setAAD(Buffer.from(purpose));
    const body = Buffer.concat([cipher.update(plain), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), body]);
  }
  open(sealed: Uint8Array, purpose: string): Buffer {
    const bytes = Buffer.from(sealed);
    const decipher = createDecipheriv("aes-256-gcm", this.key, bytes.subarray(0, 12), {
      authTagLength: 16,
    });
    decipher.setAAD(Buffer.from(purpose)).setAuthTag(bytes.subarray(12, 28));
    return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]);
  }
}

const hashing = new Slots(4);
const canonical = (password: string) => password.normalize("NFKC");
function requireStrong(password: string, names: string[]): void {
  const length = [...password].length;
  const lower = password.toLowerCase();
  const personal = names
    .map((name) => (name.split("@")[0] ?? "").toLowerCase())
    .some((name) => name.length >= 4 && lower.includes(name));
  if (length < 12 || length > 128 || new Set(password).size < 5 || personal)
    throw new Refused("weak_password");
}

export interface PasswordSetup {
  /** Goes to the browser and back. It opens only in the same enrollment session. */
  setup: string;
  secret: string;
  uri: string;
}
/** A new authenticator secret for an account that is being set up. Nothing is stored yet. */
export function beginPasswordSetup(
  { runtime }: Context,
  vault: Vault,
  session: SessionView,
  issuer: string,
): PasswordSetup {
  const bytes = runtime.random(20);
  const secret = base32(bytes);
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(session.email)}`;
  return {
    setup: vault.seal(bytes, `setup:${session.id}`).toString("base64url"),
    secret,
    uri: `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}`,
  };
}

/** Stores a password together with an authenticator app that has just shown a valid code. */
export async function finishPasswordSetup(
  context: Context,
  vault: Vault,
  sessionSecret: string,
  input: { setup: string; password: string; code: string },
): Promise<void> {
  const session = await requireSession(context, sessionSecret, "enrollment");
  const actor = { kind: "principal", id: session.principalId } as const;
  const event = { type: "credential.added", actor, details: { kind: "password" } } as const;
  await auditRefusal(context, event, async () => {
    let secret: Buffer;
    try {
      secret = vault.open(Buffer.from(input.setup, "base64url"), `setup:${session.id}`);
    } catch {
      throw new Refused("invalid_credential");
    }
    const [person] = await context.sql<
      [{ email: string; display_name: string; is_owner: boolean }]
    >`SELECT email, display_name,
        EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = p.id) AS is_owner
      FROM iam.principals p WHERE id = ${session.principalId}`;
    if (person.is_owner) throw new Refused("not_authorized");
    const password = canonical(input.password);
    requireStrong(password, [person.email, ...person.display_name.split(/\s+/)]);
    const step = matchingStep(secret, input.code, context.runtime.now());
    if (step === null) throw new Refused("invalid_credential");
    const hash = await hashing.run(() => Bun.password.hash(password, HASHING));
    const id = crypto.randomUUID();
    try {
      await context.sql.begin(async (tx) => {
        await lockAdministration(tx);
        const now = await holdSession(tx, context, session);
        await tx`INSERT INTO iam.credentials (id, kind, principal_id, label, created_at)
          VALUES (${id}, 'password', ${session.principalId}, ${PASSWORD_LABEL}, ${now})`;
        await tx`INSERT INTO iam.password_secrets (credential_id, password_hash, totp_secret, last_step)
          VALUES (${id}, ${hash}, ${vault.seal(secret, `totp:${id}`)}, ${step})`;
        await audit(tx, { at: now, ...event, targetId: id });
      });
    } catch (error) {
      if (isUniqueViolation(error)) throw new Refused("conflict");
      throw error;
    }
  });
}

/** Hashing an unknown person's password too, so the time taken does not tell who exists. */
const decoy = Bun.password.hash(randomBytes(32).toString("hex"), HASHING);

/**
 * Signs in with a password and a code. Every failure looks the same to the caller. Wrong codes count
 * only after a correct password.
 */
export async function signInWithPassword(
  context: Context,
  site: Site,
  vault: Vault,
  input: { email: string; password: string; code: string },
  previousSession?: string,
): Promise<Established> {
  const correlationId = correlation();
  const actor = { kind: "anonymous" } as const;
  const refusal = { type: "authentication.failed", actor, correlationId } as const;
  return auditRefusal(context, refusal, async () => {
    const previous = await findPrevious(context, previousSession);
    const typed = canonicalEmail(input.email);
    // Nobody has what is not an address, and the database cannot hold every character.
    const email = isEmail(typed) ? typed : null;
    const [known] = await context.sql<
      { id: string; principal_id: string; password_hash: string; totp_secret: Uint8Array }[]
    >`
      SELECT c.id, c.principal_id, s.password_hash, s.totp_secret
      FROM iam.credentials c JOIN iam.password_secrets s ON s.credential_id = c.id
      JOIN iam.principals p ON p.id = c.principal_id
      WHERE c.kind = 'password' AND c.revoked_at IS NULL AND p.state = 'active'
        AND lower(p.email) = ${email}`;
    const hash = known?.password_hash ?? (await decoy);
    const correct = await hashing.run(() => Bun.password.verify(canonical(input.password), hash));
    if (!known || !correct) throw new Refused("invalid_credential");
    let secret: Buffer;
    try {
      secret = vault.open(known.totp_secret, `totp:${known.id}`);
    } catch {
      // Told apart only in the audit log, or the answer would confirm the password.
      const at = context.runtime.now();
      await context.sql.begin((tx) =>
        audit(tx, {
          at,
          type: "credential.unreadable",
          actor,
          targetId: known.principal_id,
          correlationId,
        }),
      );
      throw new Refused("invalid_credential");
    }

    const established = await context.sql.begin(async (tx) => {
      // The person before the credential, like every other change.
      await shareForSignIn(tx, known.principal_id, previous);
      // Gone when the credential was revoked in the meantime.
      const [state] = await tx<{ last_step: number; wrong_codes: number }[]>`
        SELECT last_step::float8 AS last_step, wrong_codes FROM iam.password_secrets
        WHERE credential_id = ${known.id} FOR UPDATE`;
      const now = context.runtime.now();
      if (!state || state.wrong_codes >= MAX_WRONG_CODES) return null;
      const step = matchingStep(secret, input.code, now);
      if (step === null) {
        const wrong = state.wrong_codes + 1;
        await tx`UPDATE iam.password_secrets SET wrong_codes = ${wrong} WHERE credential_id = ${known.id}`;
        const type = wrong >= MAX_WRONG_CODES ? "credential.locked" : "credential.code_rejected";
        await audit(tx, { at: now, type, actor, targetId: known.principal_id, correlationId });
        return null;
      }
      if (step <= state.last_step) return null;
      const [principal] = await tx<
        { id: string; session_epoch: string; expires_at: Date | null }[]
      >`
        SELECT p.id, p.session_epoch, p.expires_at FROM iam.principals p
        WHERE p.id = ${known.principal_id} AND p.state = 'active' AND (p.expires_at IS NULL OR p.expires_at > ${now})
          AND (p.sponsor_id IS NULL OR EXISTS (SELECT 1 FROM iam.principals s
            WHERE s.id = p.sponsor_id AND s.state = 'active' AND (s.expires_at IS NULL OR s.expires_at > ${now})))`;
      if (!principal) return null;
      await tx`UPDATE iam.password_secrets SET last_step = ${step}, wrong_codes = 0
        WHERE credential_id = ${known.id}`;
      await tx`UPDATE iam.credentials SET last_used_at = ${now} WHERE id = ${known.id}`;
      const eventId = crypto.randomUUID();
      await tx`INSERT INTO iam.authentication_events (id, principal_id, credential_id, method, user_verified,
          purpose, assurance_version, occurred_at, correlation_id)
        VALUES (${eventId}, ${principal.id}, ${known.id}, 'password_totp', false, 'login',
          ${ASSURANCE_VERSION}, ${now}, ${correlationId})`;
      await audit(tx, {
        at: now,
        type: "authentication.succeeded",
        actor: { kind: "principal", id: principal.id },
        targetId: principal.id,
        correlationId,
        details: { purpose: "login", method: "password" },
      });
      const login: Login = {
        now,
        eventId,
        method: "password",
        correlationId,
        credentialId: known.id,
        principalId: principal.id,
        epoch: principal.session_epoch,
        accountExpiresAt: principal.expires_at,
      };
      return establishSession(tx, context, site.sessions, login, previous);
    });
    // Outside the transaction, so that a wrong code stays counted.
    if (!established) throw new Refused("invalid_credential");
    return established;
  });
}

/** Stops a start with another key than the stored secrets need, for example after a restore. */
export async function requireMatchingKey({ sql }: Context, vault: Vault): Promise<void> {
  const [newest] = await sql<{ credential_id: string; totp_secret: Uint8Array }[]>`
    SELECT s.credential_id, s.totp_secret FROM iam.password_secrets s
    JOIN iam.credentials c ON c.id = s.credential_id ORDER BY c.created_at DESC LIMIT 1`;
  if (!newest) return;
  try {
    vault.open(newest.totp_secret, `totp:${newest.credential_id}`);
  } catch {
    throw new Error(
      "passwords.keyFile does not open the stored authenticator secrets. Restore the right key, or remove passwords from the configuration and wipe the people who have one",
    );
  }
}
