import { expect, test } from "bun:test";
import { chmod, readdir, stat } from "node:fs/promises";
import { join } from "node:path";
import { fingerprint, isSameKey, unsupported } from "../src/backup.ts";
import { migrationsFrom, serverOf } from "../src/postgres.ts";
import { goingBack } from "../src/settings.ts";
import { MIGRATIONS } from "../src/version.ts";
import { standIn } from "./helpers.ts";
import type { Cluster } from "./stand-in.ts";

const HOST = "db.example.test";
const SERVER = `host=${HOST} user=postgres sslmode=verify-full sslrootcert=ca.crt`;
const RUNNING = { edge: 1, iam: 1, worker: 1, hydra: 1, cerbos: 1 };
const APPLICATION: Cluster["applications"][number] = {
  clientId: "wiki",
  settings: "enabled",
  database: "enabled",
  changes: [],
  openSessions: 0,
  grants: 0,
};
const ENTER = [/Type db\.example\.test to do this/, `${HOST}\n`] as [RegExp, string];

/** The stand-in cluster, with programs of PostgreSQL and Docker that only take notes. */
async function world(more: Partial<Cluster> = {}) {
  const iam = {
    policyVersion: "r1",
    loginOrigin: "https://id.example.test",
    database: { host: HOST, port: 5432 },
    clients: [{ clientId: "wiki", serviceIdentity: "wiki" }],
  };
  const cluster = await standIn({
    replicas: RUNNING,
    applications: [APPLICATION],
    clients: ["wiki", "admin"],
    objects: {
      "configmap gatelodge-config": {
        metadata: { labels: { "helm.sh/chart": "gatelodge-0.0.0" } },
        data: { "iam.json": JSON.stringify(iam), "applications.json": "[]" },
      },
    },
    ...more,
  });
  const rows = MIGRATIONS.map(({ name, sha256 }) => `${name}\t${sha256}\t2027-01-01`);
  await Bun.write(join(cluster.folder, "rows"), `${rows.join("\n")}\n`);
  const copy = [
    "COPY public.iam_migrations (name, sha256, applied_at) FROM stdin;",
    ...rows,
    "\\.",
  ];
  await Bun.write(join(cluster.folder, "copy"), `${copy.join("\n")}\n`);
  const note = `echo "$0 $*" | /bin/sed 's|^.*/bin/||' >> ${cluster.folder}/calls`;
  const fails = (name: string) =>
    `[ -e ${cluster.folder}/fail-${name} ] && { echo "role \\"iam_migrate\\" does not exist" >&2; exit 1; }`;
  const programs = {
    pg_dump: `${note}
for one in "$@"; do case "$one" in --file=*) file="\${one#--file=}";; --version) echo "pg_dump (PostgreSQL) 18.7"; exit 0;; esac; done
echo "$*" > "$file"; ${fails("dump")}; exit 0`,
    pg_restore: `case "$*" in *--data-only*) /bin/cat ${cluster.folder}/copy; exit 0;; --list*) exit 0;; esac
${note}; ${fails("restore")}; exit 0`,
    psql: `${note}; ${fails("psql")}; text=$(/bin/cat)
database=$(echo "$text" | /bin/sed -n "s/.*datname = '\\([a-z]*\\)'.*/\\1/p")
[ -z "$database" ] && echo on || echo "$text" | /bin/sed -n "s/.*gatelodge restore \\([0-9a-f-]*\\) .*/\\1/p" > "${cluster.folder}/mark-$database"`,
    docker: `${note}; ${fails("docker")}; case "$*" in *iam_migrations*) /bin/cat ${cluster.folder}/rows;; *) /bin/cat > /dev/null;; esac; exit 0`,
  };
  for (const [name, text] of Object.entries(programs)) {
    const path = join(cluster.folder, "bin", name);
    await Bun.write(path, `#!/bin/sh\n${text}\n`);
    await chmod(path, 0o755);
  }
  const folder = join(cluster.folder, "backup");
  return {
    ...cluster,
    backup: folder,
    set: (name: string) => Bun.write(join(cluster.folder, `fail-${name}`), ""),
    unset: (name: string) => Bun.file(join(cluster.folder, `fail-${name}`)).delete(),
    create: () => cluster.ctl("backup", "create", folder, "--server", SERVER),
    restore: (...answers: [RegExp, string][]) =>
      cluster.type(["restore", folder, "--server", SERVER], answers),
  };
}
const list = (folder: string) => readdir(folder).then((all) => all.sort());

test("U4-1 a server is named without a password, and nothing between can read along", () => {
  const { host, to } = serverOf(`${SERVER} sslkey='it''`.replace("it'", "a\\'b"));
  expect(host).toBe(HOST);
  expect(to("iam")).toBe(
    `host='${HOST}' user='postgres' sslmode='verify-full' sslrootcert='ca.crt' sslkey='a\\'b' connect_timeout='10' dbname='iam'`,
  );
  expect(serverOf("host=localhost user=postgres").host).toBe("localhost");
  for (const [text, why] of [
    [undefined, "--server"],
    ["postgres://a:secret@db/iam", "takes settings"],
    [`${SERVER} password=secret`, "can see a password"],
    [`${SERVER} dbname=other`, "dbname"],
    [`${SERVER} host=other`, "twice"],
    ["user=postgres", "one host"],
    ["host=a,b sslmode=verify-full", "one host"],
    [`host=${HOST} user=postgres`, "verify-full"],
    [`host=${HOST} sslmode=require`, "verify-full"],
    ["host=localhost hostaddr=192.0.2.1", "hostaddr"],
  ] as const) {
    let said = "";
    try {
      serverOf(text);
    } catch (error) {
      said = (error as Error).message;
    }
    expect(said, text).toContain(why);
    expect(said).not.toContain("secret@");
  }
});

test("U4-1 a backup is private, says what it needs, and comes with its manifest or not at all", async () => {
  const w = await world();
  await w.set("dump");
  const failed = await w.create();
  expect([failed.code, failed.out], failed.err).toEqual([1, ""]);
  expect((await list(w.folder)).filter((name) => /backup/.test(name))).toEqual([]);
  await w.unset("dump");

  const made = await w.create();
  expect(made.code, made.err).toBe(0);
  expect(await list(w.backup)).toEqual(["backup.json", "hydra.dump", "iam.dump"]);
  expect((await stat(w.backup)).mode & 0o777).toBe(0o700);
  for (const name of ["iam.dump", "hydra.dump"])
    expect((await stat(join(w.backup, name))).mode & 0o777, name).toBe(0o600);
  const text = await Bun.file(join(w.backup, "backup.json")).text();
  expect(text).not.toContain((await w.state()).hydraSystem);
  expect(JSON.parse(text)).toMatchObject({
    installation: { chart: "0.0.0", policies: "r1", release: "gatelodge" },
    postgres: 18,
    migrations: MIGRATIONS,
  });
  expect((await w.create()).code, "over an existing one").toBe(1);
});

test("U4-1 without the cluster there is a backup, with a warning", async () => {
  const w = await world({ forbidden: ["get secret", "get configmap"] });
  const made = await w.create();
  expect(made.code, made.err).toBe(0);
  expect(made.out).toContain("Warning");
  const text = await Bun.file(join(w.backup, "backup.json")).text();
  expect(JSON.parse(text)).toMatchObject({ installation: null, hydraSystem: null });
});

test("U4-2 a backup is fine only if its files are the same and a real restore worked", async () => {
  const w = await world();
  await w.create();
  const verify = () => w.ctl("backup", "verify", w.backup);
  const good = await verify();
  expect(good.code, good.out + good.err).toBe(0);
  const calls = (await w.calls()).join("\n");
  expect(calls).toMatch(/docker run .*--network none/);
  expect(calls.trim().split("\n").at(-1)).toMatch(/^docker rm --force --volumes gatelodge-verify-/);

  const rows = Bun.file(join(w.folder, "rows"));
  const right = await rows.text();
  await Bun.write(rows, right.replace(/[0-9a-f]{8}\t/, "00000000\t"));
  expect((await verify()).code, "a migration with other contents").toBe(1);
  await Bun.write(rows, right);

  await w.set("docker");
  expect((await verify()).code, "a Docker that does not work").not.toBe(0);
  await w.unset("docker");
  await Bun.file(join(w.folder, "bin/docker")).delete();
  const blind = await verify();
  expect([blind.code, /cannot tell +Restore/.test(blind.out)], blind.out).toEqual([3, true]);

  await Bun.write(join(w.backup, "iam.dump"), "another");
  const changed = await verify();
  expect([changed.code, /wrong +Files: iam.dump/.test(changed.out)], changed.out).toEqual([
    1,
    true,
  ]);
  await Bun.file(join(w.backup, "iam.dump")).delete();
  expect((await verify()).out).toContain("iam.dump is missing");
  await Bun.file(join(w.backup, "backup.json")).delete();
  expect((await verify()).code).toBe(1);
}, 30_000);

const YES = "y\n";

test("U4-3 and U4-5 a restore goes in the guide's order, and asks a person what only they know", async () => {
  const w = await world({ failed: 0 });
  await w.create();
  const before = (await w.calls()).length;
  /** The person does this in another terminal once the stage before it is over. */
  const after = (stage: string, more: Partial<Cluster>) => async () => {
    const { done } = await Bun.file(join(w.backup, "restore.json")).json();
    if (!done.includes(stage)) return false;
    await w.change(more);
    return true;
  };
  const done = await w.type(
    ["restore", w.backup, "--server", SERVER],
    [
      ENTER,
      [/stopped=true[\s\S]*Did it go through\?/, YES],
      [/Is every application as it should be now\?/, YES],
      [after("issuer", { replicas: RUNNING }), YES],
      [after("start", { activeOwners: 1 }), YES],
    ],
  );
  expect(done.code, done.screen).toBe(0);
  expect(done.screen).toContain("erased since the backup");
  expect(done.screen).toContain("This owner was suspended. Recovering them ends that");
  const calls = (await w.calls()).slice(before);
  const at = (what: RegExp) => calls.findIndex((call) => what.test(call));
  const order = [
    at(/^psql /),
    at(/scale --replicas=0/),
    at(/^pg_restore .*iam\.dump/),
    at(/^pg_restore .*hydra\.dump/),
    at(/distrust-restored --confirm=id\.example\.test/),
    at(/scale --replicas=1/),
    at(/delete jwk hydra\.openid\.id-token/),
    at(/delete jwk hydra\.jwt\.access-token/),
  ];
  expect(order).not.toContain(-1);
  expect(order).toEqual([...order].sort((a, b) => a - b));
  const again = await w.restore();
  expect([again.code, /was restored on/.test(again.screen)], again.screen).toEqual([1, true]);
}, 60_000);

test("U4-3 whatever fails leaves everything stopped, and the next start goes on there", async () => {
  const w = await world({ broken: { "distrust-restored": "after" } });
  await w.create();
  await w.set("restore");
  const failed = await w.restore(ENTER);
  expect(failed.code, failed.screen).toBe(1);
  expect(failed.screen).toMatch(
    /first run roles\.sql[\s\S]*Nobody can sign in[\s\S]*Go on with: ssoctl restore/,
  );
  expect((await w.state()).replicas).toMatchObject({ edge: 0, iam: 0, worker: 0, hydra: 0 });
  await w.unset("restore");

  // Something else started it again meanwhile, such as Argo CD. Nothing is loaded, so it stops it again.
  await w.change({ replicas: RUNNING });
  const cut = await w.restore(ENTER, [/Did it go through\?/, YES]);
  expect(cut.code, cut.screen).toBe(4);
  const { done } = await Bun.file(join(w.backup, "restore.json")).json();
  expect(done).toEqual(["stop", "load", "migrate"]);
  await w.change({ broken: {} });

  // It loads nothing a second time, and doesn't need the server any more.
  const loads = (await w.calls()).filter((call) => call.startsWith("pg_restore")).length;
  const next = await w.type(["restore", w.backup], [[/as it should be now\?/, "n\n"]]);
  expect([next.code, /Waiting for you/.test(next.screen)], next.screen).toEqual([1, true]);
  expect((await w.calls()).filter((call) => call.startsWith("pg_restore")).length).toBe(loads);

  // The backup brought back an application that had been removed.
  await w.change({ clients: ["wiki", "admin", "gone"] });
  const strange = await w.type(["restore", w.backup], [[/as it should be now\?/, YES]]);
  expect([strange.code, /gone has no file/.test(strange.screen)], strange.screen).toEqual([
    1,
    true,
  ]);
  expect((await w.state()).replicas).toMatchObject({ edge: 0, iam: 0 });
}, 60_000);

test("U4-4 what is not supported is refused before anything stops", async () => {
  const w = await world();
  await w.create();
  const untouched = async (why: RegExp, ...answers: [RegExp, string][]) => {
    const ran = await w.restore(...answers);
    expect([ran.code === 0, why.test(ran.screen)], ran.screen).toEqual([false, true]);
    expect((await w.state()).replicas).toEqual(RUNNING);
    expect((await w.calls()).some((call) => call.startsWith("pg_restore"))).toBeFalse();
  };
  await untouched(/Not confirmed/, [ENTER[0], "db\n"]);
  await untouched(/Interrupted/, [ENTER[0], "\x03"]);
  await w.change({ hydraSystem: "b".repeat(64) });
  await untouched(/hydra-system is not the one/);
  await w.change({ hydraSystem: "a".repeat(64), forbidden: ["get secret"] });
  await untouched(/forbidden/);
  await w.change({ forbidden: [] });
  const dump = join(w.backup, "hydra.dump");
  const text = await Bun.file(dump).text();
  await Bun.write(dump, "x");
  await untouched(/hydra\.dump is not the file/);
  await Bun.write(dump, text);
  const path = join(w.backup, "backup.json");
  const manifest = await Bun.file(path).json();
  manifest.migrations.push({ name: "9999_later.sql", sha256: "0".repeat(64) });
  await Bun.write(path, JSON.stringify(manifest));
  await untouched(/9999_later\.sql[\s\S]*Going back to an earlier version is not supported/);
  const silent = await w.ctl("restore", w.backup, "--server", SERVER);
  expect([silent.code, silent.out]).toEqual([2, ""]);
}, 60_000);

test("U4-4 an earlier chart and a strange migration are named", () => {
  expect(goingBack("0.2.0", "0.1.9")?.message).toContain("not supported");
  expect(goingBack("0.2.0", "0.2.0")).toBeNull();
  expect(goingBack("0.2.0-rc.1", "0.2.0")).toBeNull();
  const [first, second] = MIGRATIONS;
  if (!first || !second) throw new Error("no migrations");
  expect(unsupported([first])).toBeNull();
  expect(unsupported([first, { ...second, sha256: "0".repeat(64) }])).toContain(second.name);
  expect(() => migrationsFrom("nothing")).toThrow("no migration");
});

test("U4-4 a key is recognized without being in the backup", () => {
  const made = fingerprint("x".repeat(64));
  expect(isSameKey("x".repeat(64), made)).toBeTrue();
  expect(isSameKey("y".repeat(64), made)).toBeFalse();
  expect(fingerprint("x".repeat(64)).hash).not.toBe(made.hash);
});

test("U4-3 it says whether people can get in, and stops what runs with what came back", async () => {
  const w = await world({ forbidden: ["scale --replicas=0"] });
  await w.create();
  const kept = await w.restore(ENTER);
  expect(kept.screen).toContain("People may still reach the service as it was");
  expect(kept.screen).not.toContain("Nobody can sign in");
  await w.change({ forbidden: [] });

  // The upgrade was made without stopped=true.
  const { screen, code } = await w.type(
    ["restore", w.backup, "--server", SERVER, "--context", "prod"],
    [
      ENTER,
      [
        async (seen) => {
          if (!/Did it go through\?/.test(seen)) return false;
          await w.change({ replicas: RUNNING });
          return true;
        },
        YES,
      ],
    ],
  );
  expect(code, screen).toBe(1);
  expect(screen).toContain("The service ran with what came back, and was stopped again");
  expect(screen).toMatch(/helm --kube-context=prod -n gatelodge upgrade --install gatelodge/);
  expect((await w.state()).replicas).toMatchObject({ edge: 0, iam: 0, worker: 0, hydra: 0 });
}, 60_000);

test("U4-3 it never goes on with databases that another restore loaded, or that the installation doesn't use", async () => {
  const w = await world();
  await w.create();
  const until = [/as it should be now\?/, "n\n"] as [RegExp, string];
  const first = await w.restore(ENTER, [/Did it go through\?/, YES], until);
  expect(first.code, first.screen).toBe(1);
  const mine = await Bun.file(join(w.folder, "mark-iam")).text();
  for (const database of ["iam", "hydra"]) {
    await Bun.write(join(w.folder, `mark-${database}`), crypto.randomUUID());
    const other = await w.type(["restore", w.backup]);
    expect([other.code, /does not use the databases/.test(other.screen)], other.screen).toEqual([
      1,
      true,
    ]);
    await Bun.write(join(w.folder, `mark-${database}`), mine);
  }
  // The databases say that nothing was ended, whatever the file beside the backup says.
  await w.change({ ended: null });
  const skipped = await w.type(["restore", w.backup]);
  expect(skipped.screen).toContain("does not say that what came back was ended");
}, 60_000);

test("U4-3 an old restore never stops what another one brought back, and says what it does not know", async () => {
  const w = await world();
  await w.create();
  const until = [/as it should be now\?/, "n\n"] as [RegExp, string];
  await w.restore(ENTER, [/Did it go through\?/, YES], until);
  const path = join(w.backup, "restore.json");
  const left = await Bun.file(path).json();
  const resume = () => w.type(["restore", w.backup]);
  const mark = (id: string) =>
    Promise.all(["iam", "hydra"].map((name) => Bun.write(join(w.folder, `mark-${name}`), id)));

  // Another backup was restored since, and its service runs. This one had got past loading.
  await Bun.write(path, JSON.stringify({ ...left, done: ["stop", "load"] }));
  const other = crypto.randomUUID();
  await mark(other);
  await w.change({ replicas: RUNNING, ended: other });
  const old = await resume();
  expect([old.code, /Nothing was changed/.test(old.screen)], old.screen).toEqual([1, true]);
  expect(old.screen).not.toContain("Go on with");
  expect((await w.state()).replicas).toEqual(RUNNING);

  // The databases are its own, but nobody ended what came back, whatever the file says.
  await mark(left.load);
  await w.change({ ended: null });
  await Bun.write(path, JSON.stringify(left));
  const open = await resume();
  expect(open.screen).toContain("was stopped again");
  expect(open.screen).not.toContain("was ended");
  expect((await w.state()).replicas).toMatchObject({ edge: 0, iam: 0 });

  // A load that was cut off is remembered, and what runs then is not as it was.
  const { load: _, ...half } = left;
  await Bun.write(path, JSON.stringify({ ...half, done: ["stop"] }));
  await w.change({ replicas: RUNNING, forbidden: ["scale --replicas=0"] });
  const failed = await w.restore(ENTER);
  expect(failed.screen).not.toContain("as it was");
  expect(failed.screen).toMatch(/People may reach the service with what came back|stopped again/);
}, 60_000);

test("U4-3 a sign-out that was given up is named with the command that sends it again", async () => {
  const w = await world({ failed: 1 });
  await w.create();
  const ran = await w.restore(ENTER, [/Did it go through\?/, YES], [/as it should be now\?/, YES]);
  expect([ran.code, /retry-revocations/.test(ran.screen)], ran.screen).toEqual([1, true]);
}, 60_000);

test("U4-4 a connection that does not work, or leads elsewhere, shows before anything stops", async () => {
  const w = await world();
  await w.create();
  await w.set("psql");
  const no = await w.restore();
  expect([no.code, /Nothing was stopped/.test(no.screen)], no.screen).toEqual([3, true]);
  await w.unset("psql");
  const tunnel = await w.type(
    ["restore", w.backup, "--server", "host=localhost port=7777 user=postgres"],
    [[/Type localhost:7777/, "localhost\n"]],
  );
  expect(tunnel.screen).toContain(`the installation uses ${HOST}:5432`);
  expect(tunnel.code).toBe(1);
  expect((await w.state()).replicas).toEqual(RUNNING);
}, 60_000);
