import { afterEach, beforeEach, expect, test } from "bun:test";
import { signInWithPassword } from "../../apps/iam/src/passwords.ts";
import { LOGIN_SITE as site } from "./authenticator.ts";
import { freshDatabase, whileLocked } from "./database.ts";
import { PASSWORD, people, vault } from "./people.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let folk: ReturnType<typeof people>;
beforeEach(async () => {
  db = await freshDatabase();
  folk = people(db);
});
afterEach(() => db.close());

/** An owner's change locks two people in the order of their IDs, so a sign-in has to do the same. */
async function waitsWithoutHolding(first: string, signer: string, signIn: () => Promise<unknown>) {
  expect(first < signer).toBe(true);
  const lock = (id: string) => `SELECT 1 FROM iam.principals WHERE id = '${id}' FOR NO KEY UPDATE`;
  await whileLocked(db.root, lock(first), signIn, () =>
    // Fails at once when the waiting sign-in already holds the person who signs in.
    db.root.begin((tx) => tx.unsafe(`${lock(signer)} NOWAIT`)),
  );
}

test("S04 a passkey over someone else's session locks both people in one order", async () => {
  const boss = await folk.owner();
  const robin = await folk.person(boss.id, "robin");
  const [first, signer] = boss.id < robin.id ? [boss, robin] : [robin, boss];
  const theirs = await folk.login(first.key);
  await waitsWithoutHolding(first.id, signer.id, () => folk.login(signer.key, theirs));
});

test("S04 a password over someone else's session locks both people in one order", async () => {
  const boss = await folk.owner();
  const both = [
    await folk.passwordPerson(boss.id, "robin"),
    await folk.passwordPerson(boss.id, "sam"),
  ];
  const [first, signer] = both.sort((a, b) => (a.id < b.id ? -1 : 1));
  if (!first || !signer) throw new Error("nobody");
  const signIn = ({ email, app }: typeof first, previous?: string) => {
    const typed = { email, password: PASSWORD, code: app.code(db.clock.now()) };
    return signInWithPassword(db.runtime, site, vault, typed, previous);
  };
  const { session } = await signIn(first);
  await waitsWithoutHolding(first.id, signer.id, () => signIn(signer, session));
});
