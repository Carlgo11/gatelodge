// U2-8: when the login service and the worker end themselves for new certificates, and when they never do.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdirSync, renameSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type Authority,
  authority,
  GOOD_KEYS,
  type Pair,
  WEAK_KEYS,
} from "../../../tests/authority.ts";
import {
  type Answer,
  endBy,
  readCertificates,
  restartMinutes,
  watcher,
} from "../src/certificates.ts";
import { type CertificateEvent, certificateEvent } from "../src/operator-answers.ts";
import { MINUTE } from "../src/runtime.ts";

let work: string;
let ca: Authority;
let database: Authority;
let first: Pair;
const client = (issuer: Authority, more = {}) =>
  issuer.issue({ cn: "iam", usage: "clientAuth", ...more });
beforeAll(async () => {
  work = await mkdtemp(join(tmpdir(), "sso-certificates-"));
  [ca, database] = await Promise.all([authority(work), authority(work)]);
  first = await client(ca);
});
afterAll(() => rm(work, { recursive: true, force: true }));

async function service({
  restartWithin = (30 * MINUTE) as number | undefined,
  random = 0.5,
  own = first,
} = {}) {
  const folder = await mkdtemp(join(work, "service-"));
  const at = (name: string) => join(folder, name);
  const give = async (files: Record<string, string>) => {
    for (const [name, content] of Object.entries(files)) await Bun.write(at(name), content);
  };
  const good = {
    "tls.crt": own.cert,
    "tls.key": own.key,
    "ca.crt": ca.cert,
    "db.crt": database.cert,
  };
  await give(good);
  const lines: CertificateEvent[] = [];
  const state = { now: Date.now(), ended: 0, answer: "yes" as Answer, asked: [] as string[] };
  const look = watcher(
    await readCertificates({
      name: "iam",
      certificate: at("tls.crt"),
      key: at("tls.key"),
      roots: [at("ca.crt")],
      database: at("db.crt"),
    }),
    {
      log: (line) => lines.push(certificateEvent.parse(line)),
      restartWithin,
      opens: async (roots) => {
        state.asked.push(roots);
        return state.answer;
      },
      end: () => state.ended++,
      now: () => state.now,
      random: () => random,
    },
  );
  /** Looks again after some minutes. */
  const later = async (minutes: number) => {
    state.now += minutes * MINUTE;
    await look();
  };
  await look();
  return { give, good, lines, state, later, at };
}
const events = (lines: CertificateEvent[]) => lines.map(({ event, file }) => `${event} ${file}`);
const LOADED = ["client", "service-ca", "database-ca"].map((file) => `certificate.loaded ${file}`);

test("U2-8 a renewed certificate ends the service once, after a random time", async () => {
  const it = await service();
  expect(events(it.lines)).toEqual(LOADED);
  const next = await client(ca);
  await it.give({ "tls.crt": next.cert, "tls.key": next.key });
  await it.later(1);
  await it.later(14);
  expect(it.state.ended).toBe(0);
  await it.later(1);
  expect(it.state.ended).toBe(1);
  await it.later(1);
  expect(it.state.ended).toBe(1);
  expect(events(it.lines).slice(3)).toEqual(["certificate.restarting client"]);
  // Asked once, just before: without it the next start would fail.
  expect(it.state.asked).toEqual([database.cert]);
});

test("U2-8 another key of the CA ends it at once, the same key does not", async () => {
  const [renewed, other] = await Promise.all([authority(work, ca.key), authority(work)]);
  const it = await service();
  await it.give({ "ca.crt": renewed.cert });
  await it.later(1);
  expect(it.state.ended).toBe(0);
  const next = await client(other);
  await it.give({ "ca.crt": other.cert, "tls.crt": next.cert, "tls.key": next.key });
  await it.later(1);
  expect(it.state.ended).toBe(1);
});

test("U2-8 it does not wait longer than the old certificate lasts", async () => {
  const own = await client(ca, { from: -1, to: 0.2 });
  const it = await service({ own, random: 0.99 });
  const next = await client(ca);
  await it.give({ "tls.crt": next.cert, "tls.key": next.key });
  await it.later(1);
  await it.later(7);
  expect(it.state.ended).toBe(1);
});

test("U2-8 broken files never end it, and are named once an hour", async () => {
  const [stranger, next] = await Promise.all([authority(work), client(ca)]);
  const expired = await client(ca, { from: -2, to: -1 });
  const early = await client(ca, { from: 5, to: 9 });
  const worker = await ca.issue({ cn: "revocation-worker", usage: "clientAuth" });
  const server = await ca.issue({ cn: "iam", hosts: ["iam.internal"] });
  const pair = ({ cert, key }: Pair) => ({ "tls.crt": cert, "tls.key": key });
  const wrong: [string, string, Record<string, string>][] = [
    ["client", "pair", { "tls.crt": next.cert }],
    ["client", "dates", pair(expired)],
    ["client", "dates", pair(early)],
    ["client", "names", pair(worker)],
    ["client", "chain", pair(server)],
    ["client", "chain", pair(await client(stranger))],
    ["client", "unreadable", { "tls.crt": next.cert.slice(0, 200) }],
    ["client", "unreadable", { "tls.key": "" }],
    ["service-ca", "unreadable", { "ca.crt": "" }],
    ["service-ca", "unreadable", { "ca.crt": ca.cert + stranger.cert }],
    ["service-ca", "unreadable", { "ca.crt": next.cert }],
    ["database-ca", "unreadable", { "db.crt": "" }],
    ["database-ca", "dates", { "db.crt": expired.cert }],
  ];
  for (const [file, reason, files] of wrong) {
    const it = await service({ restartWithin: 0 });
    await it.give(files);
    await it.later(1);
    await it.later(58);
    const said = { event: "certificate.rejected", file, reason } as never;
    expect(it.lines.slice(3), `${file} ${reason}`).toEqual([said]);
    await it.later(2);
    expect(it.lines.slice(3)).toEqual([said, said]);
    expect(it.state.ended).toBe(0);
    // Back to what it uses, and nothing is left to do.
    await it.give(it.good);
    await it.later(1);
    expect(events(it.lines).slice(5), "what it goes on with").toEqual(LOADED);
    expect(it.state.ended).toBe(0);
  }
});

test("U2-8 a key that no connection works with never ends it", async () => {
  for (const newKey of WEAK_KEYS) {
    const it = await service({ restartWithin: 0 });
    const weak = await client(ca, { newKey });
    await it.give({ "tls.crt": weak.cert, "tls.key": weak.key });
    await it.later(1);
    // Bun cannot even read this kind.
    const reason = newKey.join().includes("secp256k1") ? "unreadable" : "configuration";
    const said = { event: "certificate.rejected", file: "client", reason } as never;
    expect(it.lines.at(-1), newKey.join()).toEqual(said);
    expect(it.state.ended).toBe(0);
  }
  for (const newKey of GOOD_KEYS) {
    const it = await service({ restartWithin: 0 });
    const good = await client(ca, { newKey });
    await it.give({ "tls.crt": good.cert, "tls.key": good.key });
    await it.later(1);
    expect(it.state.ended, newKey.join()).toBe(1);
  }
});

test("U2-8 a renewal waits for the database, unless the private CA has another key", async () => {
  const [next, other] = await Promise.all([client(ca), authority(work)]);
  const it = await service({ restartWithin: 0 });
  it.state.answer = "away";
  await it.give({ "tls.crt": next.cert, "tls.key": next.key });
  await it.later(1);
  await it.later(60);
  expect([it.state.ended, it.lines.length]).toEqual([0, 3]);
  it.state.answer = "yes";
  await it.later(1);
  expect(it.state.ended).toBe(1);
  // The others refuse it already, so there is nothing to lose.
  const urgent = await service();
  urgent.state.answer = "away";
  const moved = await client(other);
  await urgent.give({ "ca.crt": other.cert, "tls.crt": moved.cert, "tls.key": moved.key });
  await urgent.later(1);
  expect(urgent.state.ended).toBe(1);
});

test("U2-8 files from both sides of a change are never taken for one set", async () => {
  const folder = await mkdtemp(join(work, "swap-"));
  let version = 0;
  // As Kubernetes does it: a new folder, and one link that changes. It never brings an older one back.
  const change = () => {
    const name = String(++version);
    mkdirSync(join(folder, name));
    for (const file of ["tls.crt", "tls.key"]) writeFileSync(join(folder, name, file), name);
    symlinkSync(name, join(folder, "next"));
    renameSync(join(folder, "next"), join(folder, "data"));
  };
  change();
  let ends = false;
  const changing = (async () => {
    while (!ends) {
      change();
      await Bun.sleep(2);
    }
  })();
  const [certificate, key] = [join(folder, "data/tls.crt"), join(folder, "data/tls.key")];
  let mixed = 0;
  for (let i = 0; i < 1500; i++) {
    const read = await readCertificates({ name: "iam", roots: [], certificate, key });
    if (read.certificate !== read.key) mixed++;
  }
  ends = true;
  await changing;
  expect(mixed).toBe(0);
});

test("U2-8 a missing file never ends it", async () => {
  const it = await service({ restartWithin: 0 });
  await rm(it.at("tls.key"));
  await it.later(1);
  expect(it.lines.at(-1)).toEqual({
    event: "certificate.rejected",
    file: "client",
    reason: "unreadable",
  });
  expect(it.state.ended).toBe(0);
});

test("U2-8 another CA of the database counts once the database can be reached with it", async () => {
  const other = await authority(work);
  const it = await service({ restartWithin: 0 });
  it.state.answer = "refused";
  await it.give({ "db.crt": other.cert });
  await it.later(1);
  expect(it.lines.at(-1)).toEqual({
    event: "certificate.rejected",
    file: "database-ca",
    reason: "chain",
  });
  // Away is not wrong. It waits, and says nothing about certificates.
  const both = database.cert + other.cert;
  await it.give({ "db.crt": both });
  it.state.answer = "away";
  await it.later(1);
  expect([it.lines.length, it.state.ended]).toEqual([4, 0]);
  it.state.answer = "yes";
  await it.later(1);
  expect(it.state.ended).toBe(1);
  expect(it.state.asked.at(-1)).toBe(both);
});

test("U2-8 a broken change during the wait takes the end back", async () => {
  const it = await service();
  const next = await client(ca);
  await it.give({ "tls.crt": next.cert, "tls.key": next.key });
  await it.later(1);
  await it.give({ "tls.key": first.key });
  await it.later(40);
  expect(it.state.ended).toBe(0);
  await it.give({ "tls.key": next.key });
  await it.later(1);
  expect(it.state.ended).toBe(0);
  await it.later(15);
  expect(it.state.ended).toBe(1);
});

test("U2-8 where nothing starts it again it stays, but still speaks up", async () => {
  const own = await client(ca, { from: -70, to: 30 });
  const it = await service({ restartWithin: undefined, own });
  const warning = "certificate.expiring client";
  expect(events(it.lines)).toEqual([...LOADED, warning]);
  const next = await client(ca);
  await it.give({ "tls.crt": next.cert, "tls.key": next.key });
  await it.later(23 * 60);
  expect([it.lines.length, it.state.ended]).toEqual([4, 0]);
  await it.give({ "tls.key": first.key });
  await it.later(61);
  expect(events(it.lines).slice(4)).toEqual([warning, "certificate.rejected client"]);
  expect(it.state.ended).toBe(0);
});

test("U2-8 the setting is a number of minutes, and off without one", () => {
  expect([undefined, "0", "30"].map(restartMinutes)).toEqual([undefined, 0, 30 * MINUTE]);
  for (const wrong of ["", "-1", "1.5", "soon", "1441"])
    expect(() => restartMinutes(wrong), wrong).toThrow("SSO_CERTIFICATE_RESTART_MINUTES");
});

test("U2-8 a process that cannot close ends anyway", async () => {
  const said: object[] = [];
  const code = await new Promise((resolve) => {
    const keep = setInterval(() => {}, 1000);
    endBy(
      (line) => said.push(line),
      10,
      (exit) => {
        clearInterval(keep);
        resolve(exit);
      },
    );
  });
  expect([code, said]).toEqual([1, [{ failure: "stop_timeout" }]]);
});
