import { beginRegistration, finishRegistration } from "../../apps/iam/src/passkeys.ts";
import { LOGIN_SITE, SoftAuthenticator } from "./authenticator.ts";
import type { freshDatabase } from "./database.ts";
import { people } from "./people.ts";

/** A second owner with two passkeys, assigned the way only the database administrator can. */
export async function anotherOwner(
  db: Awaited<ReturnType<typeof freshDatabase>>,
  invitedBy: string,
) {
  const second = await people(db).person(invitedBy, "second");
  const session = await people(db).login(second.key);
  const renewed = await people(db).stepUp(session, second.key, { purpose: "add_key" });
  const { ceremony, options } = await beginRegistration(db.runtime, LOGIN_SITE, renewed);
  const response = new SoftAuthenticator().register(options);
  await finishRegistration(db.runtime, LOGIN_SITE, renewed, { ceremony, label: "b", response });
  await db.root`INSERT INTO iam.owners (principal_id, assigned_at) VALUES (${second.id}, now())`;
  return second;
}
