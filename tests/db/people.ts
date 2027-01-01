import { initialize, invite, type NewPerson, redeem } from "../../apps/iam/src/enrollment.ts";
import {
  beginLogin,
  beginRegistration,
  beginStepUp,
  finishEnrollment,
  finishLogin,
  finishRegistration,
  finishStepUp,
  type StepUp,
} from "../../apps/iam/src/passkeys.ts";
import { beginPasswordSetup, finishPasswordSetup, Vault } from "../../apps/iam/src/passwords.ts";
import { resolveSession } from "../../apps/iam/src/sessions.ts";
import { codeAt, stepOf } from "../../apps/iam/src/totp.ts";
import { SoftAuthenticator, LOGIN_SITE as site } from "./authenticator.ts";
import type { freshDatabase } from "./database.ts";

export const PASSWORD = "correct horse battery";
export const vault = new Vault(new Uint8Array(32).fill(7));
/** What a phone does with the key it scanned. */
export class AuthenticatorApp {
  private readonly key: Buffer;
  constructor(secret: string) {
    const bits = [...secret]
      .map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0"))
      .join("");
    this.key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => Number.parseInt(byte, 2)));
  }
  code(at: Date): string {
    return codeAt(this.key, stepOf(at));
  }
  /** Certainly not valid now or a step away. */
  wrongCode(at: Date): string {
    const near = [-1, 0, 1].map((step) => codeAt(this.key, stepOf(at) + step));
    return ["000000", "111111", "222222", "333333"].find((c) => !near.includes(c)) ?? "";
  }
}

type Database = Awaited<ReturnType<typeof freshDatabase>>;

/** People who go through the real enrollment and sign-in, with software keys. */
export function people(db: Database) {
  const enroll = async (session: string, key: SoftAuthenticator) => {
    const { ceremony, options } = await beginRegistration(db.runtime, site, session);
    const response = key.register(options);
    return finishRegistration(db.runtime, site, session, { ceremony, label: "key", response });
  };
  const login = async (key: SoftAuthenticator, previous?: string) => {
    const { binding, ceremony, options } = await beginLogin(db.runtime, site);
    const response = key.authenticate(options);
    return (await finishLogin(db.runtime, site, binding, { ceremony, response }, previous)).session;
  };
  const stepUp = async (session: string, key: SoftAuthenticator, target: StepUp) => {
    const { ceremony, options } = await beginStepUp(db.runtime, site, session, target);
    const response = key.authenticate(options);
    return (await finishStepUp(db.runtime, site, session, { ceremony, response })).session;
  };
  const owner = async () => {
    const issued = await initialize(db.operator, {
      email: "owner@example.test",
      displayName: "Owner",
    });
    const { session } = await redeem(db.runtime, issued.secret);
    const key = new SoftAuthenticator();
    await enroll(session, key);
    await enroll(session, new SoftAuthenticator());
    await finishEnrollment(db.runtime, session);
    return { id: issued.principalId, key };
  };
  const person = async (ownerId: string, username: string, extra: Partial<NewPerson> = {}) => {
    const base = {
      displayName: username,
      kind: "member" as const,
      email: `${username}@example.test`,
    };
    const issued = await invite(db.runtime, ownerId, { ...base, ...extra });
    const key = new SoftAuthenticator();
    const { session } = await redeem(db.runtime, issued.secret);
    await enroll(session, key);
    await finishEnrollment(db.runtime, session);
    return { id: issued.principalId, key };
  };
  /** Sets up a password and an authenticator app in an enrollment session. */
  const setPassword = async (session: string, password = PASSWORD) => {
    const view = await resolveSession(db.runtime, session);
    if (!view) throw new Error("no session");
    const { setup, secret } = beginPasswordSetup(db.runtime, vault, view, "Test");
    const app = new AuthenticatorApp(secret);
    const code = app.code(db.clock.now());
    await finishPasswordSetup(db.runtime, vault, session, { setup, password, code });
    return app;
  };
  /** Someone who has a password and an authenticator app, and no passkey unless given one. */
  const passwordPerson = async (ownerId: string, username: string, key?: SoftAuthenticator) => {
    const base = { displayName: username, kind: "member" as const };
    const email = `${username}@example.test`;
    const issued = await invite(db.runtime, ownerId, { ...base, email });
    const { session } = await redeem(db.runtime, issued.secret);
    const app = await setPassword(session);
    if (key) await enroll(session, key);
    await finishEnrollment(db.runtime, session);
    // The code used for the setup does not work again.
    db.clock.advance(30_000);
    return { id: issued.principalId, email, app };
  };
  return { enroll, login, stepUp, owner, person, setPassword, passwordPerson };
}
