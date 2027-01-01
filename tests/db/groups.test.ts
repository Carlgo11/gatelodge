import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  addGrant,
  addMembership,
  archiveGroup,
  createGroup,
  renameGroup,
  revokeGrant,
  revokeMembership,
} from "../../apps/iam/src/groups.ts";
import { migrate } from "../../apps/iam/src/migrate.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { freshDatabase, outcome } from "./database.ts";
import { command, world } from "./world.ts";

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
});
afterEach(() => db.close());

const reason = "Synthetic change";
const newGroup = async (label = "team") => {
  const { id: groupId, version } = await createGroup(db.runtime, command(w.boss.id), { label });
  return { groupId, version, reason };
};
const membership = async (group: Awaited<ReturnType<typeof newGroup>>, extra = {}) => ({
  ...group,
  principalId: w.robin.id,
  validFrom: w.start,
  ...extra,
});

describe("P05 administration stays with owners", () => {
  test("no ordinary person can change groups, members or grants", async () => {
    const group = await newGroup();
    const as = () => command(w.robin.id);
    const window = { ...group, validFrom: w.start };
    const missing = crypto.randomUUID();
    const attempts = [
      createGroup(db.runtime, as(), { label: "mine" }),
      renameGroup(db.runtime, as(), { ...group, label: "mine" }),
      archiveGroup(db.runtime, as(), group),
      addMembership(db.runtime, as(), { ...window, principalId: w.robin.id }),
      addGrant(db.runtime, as(), { ...window, permission: "project.read", resourceId: w.staging }),
      revokeMembership(db.runtime, as(), { ...group, membershipId: missing }),
      revokeGrant(db.runtime, as(), { ...group, grantId: missing }),
    ].map(outcome);
    for (const result of await Promise.all(attempts)) expect(result).toBe("not_authorized");
    expect(
      await db.count("audit_events", "outcome = 'denied' AND reason_code = 'not_authorized'"),
    ).toBe(7);
  });

  test("no group can confer ownership, even with every grant there is", async () => {
    const all =
      await db.root`SELECT r.id, p.key FROM iam.resources r JOIN iam.permissions p ON p.kind = r.kind`;
    await w.group(
      "everything",
      all.map((row: { id: string; key: string }) => [row.key, row.id]),
      [[w.robin.id]],
    );
    expect(await outcome(createGroup(db.runtime, command(w.robin.id), { label: "x" }))).toBe(
      "not_authorized",
    );
    for (const kind of ["administration", "owner", "iam"])
      await expect(
        db.operator
          .sql`INSERT INTO iam.permissions VALUES (${`${kind}.all`}, ${kind}, 'all')`.execute(),
      ).rejects.toThrow("check constraint");
  });

  test("the service cannot extend its own catalog or move a grant", async () => {
    for (const statement of [
      "INSERT INTO iam.permissions VALUES ('project.erase', 'project', 'erase')",
      "UPDATE iam.applications SET enabled = true",
      "UPDATE iam.grants SET valid_until = NULL",
      "UPDATE iam.memberships SET principal_id = principal_id",
      "UPDATE iam.operations SET request_digest = request_digest",
      "DELETE FROM iam.grants",
    ])
      await expect(db.runtime.sql.unsafe(statement).execute(), statement).rejects.toThrow(
        "permission denied",
      );
  });

  test("a permission cannot be paired with another kind of resource", async () => {
    const group = await newGroup();
    const request = {
      ...group,
      validFrom: w.start,
      permission: "project.read",
      resourceId: w.demo.admission,
    };
    expect(await outcome(addGrant(db.runtime, command(w.boss.id), request))).toBe("invalid_input");
    const forged = db.root`INSERT INTO iam.grants (id, group_id, permission_key, resource_id, kind, valid_from, issued_by, reason, created_at)
      VALUES (gen_random_uuid(), ${group.groupId}, 'project.read', ${w.demo.admission}, 'project', now(), ${w.boss.id}, 'x', now())`;
    await expect(forged.execute()).rejects.toThrow("foreign key");
  });
});

describe("A01 administrative changes", () => {
  test("of two changes made from the same view, one wins", async () => {
    const group = await newGroup();
    const results = await Promise.all([
      outcome(renameGroup(db.runtime, command(w.boss.id), { ...group, label: "one" })),
      outcome(addMembership(db.runtime, command(w.boss.id), await membership(group))),
    ]);
    expect(results.sort()).toEqual(["stale_version", "succeeded"]);
  });

  test("a retry returns the first result and changes nothing more", async () => {
    const group = await newGroup();
    const once = command(w.boss.id);
    const request = await membership(group);
    const attempts = Array.from({ length: 4 }, () => addMembership(db.runtime, once, request));
    const [first, ...rest] = await Promise.all(attempts);
    for (const result of rest) expect(result).toEqual(first as NonNullable<typeof first>);
    expect(await db.count("memberships")).toBe(1);
    expect(
      await db.count("audit_events", "event_type = 'membership.added' AND outcome = 'success'"),
    ).toBe(1);
    // The same key cannot carry a different request, and expires after a day.
    const other = { ...request, reason: "Something else" };
    expect(await outcome(addMembership(db.runtime, once, other))).toBe("conflict");
    db.clock.advance(24 * 60 * MINUTE);
    expect(await outcome(addMembership(db.runtime, once, request))).toBe("stale_version");
  });

  test("windows must be bounded, current and not overlap", async () => {
    const group = await newGroup();
    const at = (minutes: number) => new Date(w.start.getTime() + minutes * MINUTE);
    const add = async (version: number, extra: object) =>
      outcome(
        addMembership(
          db.runtime,
          command(w.boss.id),
          await membership({ ...group, version }, extra),
        ),
      );
    expect(await add(1, { validFrom: at(10), validUntil: at(10) })).toBe("invalid_input");
    expect(await add(1, { validFrom: at(-10), validUntil: at(0) })).toBe("invalid_input");
    expect(await add(1, { validUntil: new Date("nonsense") })).toBe("invalid_input");
    expect(await add(1, { validUntil: at(10) })).toBe("succeeded");
    expect(await add(2, { validFrom: at(9) })).toBe("conflict");
    // Half open, so the next window may start exactly when the first ends.
    expect(await add(2, { validFrom: at(10) })).toBe("succeeded");
  });

  test("a guest's membership ends no later than the account", async () => {
    const expiresAt = new Date(w.start.getTime() + 60 * MINUTE);
    const guest = await w.guest(expiresAt);
    const group = await newGroup();
    const add = async (extra: object) => {
      const request = await membership(group, { principalId: guest.id, ...extra });
      return outcome(addMembership(db.runtime, command(w.boss.id), request));
    };
    expect(await add({})).toBe("invalid_input");
    expect(await add({ validUntil: new Date(expiresAt.getTime() + 1) })).toBe("invalid_input");
    expect(await add({ validUntil: expiresAt })).toBe("succeeded");
  });

  test("revoking needs the right group, and archiving ends everything in it", async () => {
    const a = await w.group("a", [["project.read", w.staging]], [[w.robin.id]]);
    const b = await w.group("b", [["project.read", w.staging]], [[w.robin.id]]);
    const wrong = { groupId: b.groupId, version: b.version, reason, grantId: a.grants[0] ?? "" };
    expect(await outcome(revokeGrant(db.runtime, command(w.boss.id), wrong))).toBe("not_found");
    const request = { groupId: a.groupId, version: a.version, reason };
    await archiveGroup(db.runtime, command(w.boss.id), request);
    expect(await db.count("grants", "revoked_at IS NULL")).toBe(1);
    expect(await db.count("memberships", "revoked_at IS NULL")).toBe(1);
    await expect(
      db.runtime.sql`UPDATE iam.groups SET state = 'active' WHERE id = ${a.groupId}`.execute(),
    ).rejects.toThrow("final");
  });
});

describe("A02 one transaction", () => {
  test("a failed audit write leaves no change and no queued work", async () => {
    const group = await newGroup();
    const queued = await db.count("outbox");
    await db.root.unsafe("REVOKE INSERT ON iam.audit_events FROM iam_runtime");
    await db.root.unsafe(`REVOKE INSERT (occurred_at, event_type, actor_kind, actor_id, target_id,
      outcome, reason_code, correlation_id, details) ON iam.audit_events FROM iam_runtime`);
    const once = command(w.boss.id);
    await expect(addMembership(db.runtime, once, await membership(group))).rejects.toThrow(
      "permission denied",
    );
    await expect(takeOutOfService(db.runtime, w.boss.id, w.robin.id, "suspended")).rejects.toThrow(
      "permission denied",
    );
    expect(await db.count("memberships")).toBe(0);
    expect(await db.count("groups", "version = 1")).toBe(1);
    expect(await db.count("idempotency", `key = '${once.key}'`)).toBe(0);
    expect(await db.count("outbox")).toBe(queued);
    expect(await db.count("principals", "state = 'suspended'")).toBe(0);
  });

  test("ending access queues remote cleanup, and removal ends memberships", async () => {
    await w.group("team", [["project.read", w.staging]], [[w.robin.id]]);
    await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "suspended");
    expect(await db.count("memberships", "revoked_at IS NULL")).toBe(1);
    await takeOutOfService(db.runtime, w.boss.id, w.robin.id, "removed");
    expect(await db.count("memberships", "revoked_at IS NULL")).toBe(0);
    const rows =
      await db.root`SELECT event_type, payload FROM iam.outbox WHERE due_at = created_at`;
    expect(rows).toHaveLength(2);
    for (const row of rows)
      expect(row).toMatchObject({
        event_type: "principal.access_ended",
        payload: { principalId: w.robin.id },
      });
  });
});

describe("what the service role cannot do", () => {
  const attempt = (statement: string) => outcome(db.runtime.sql.unsafe(statement).execute());

  test("make a group unmanageable or reopen what has ended", async () => {
    const team = await w.group(
      "team",
      [
        ["application.open", w.demo.admission],
        ["project.read", w.staging],
      ],
      [[w.robin.id]],
    );
    await w.open(w.robin.key);
    for (const version of ["2147483647", "-1", "version + 2"])
      expect(await attempt(`UPDATE iam.groups SET version = ${version}`), version).toContain(
        "one step",
      );
    const born =
      "INSERT INTO iam.groups (id, label, version, created_at) VALUES (gen_random_uuid(), 'x', 2147483647, now())";
    expect(await attempt(born)).toContain("permission denied");
    const { groupId, version } = team;
    await archiveGroup(db.runtime, command(w.boss.id), { groupId, version, reason });
    await db.root`UPDATE iam.rp_sessions SET revoked_at = now()`;
    for (const table of ["memberships", "grants", "rp_sessions"])
      expect(await attempt(`UPDATE iam.${table} SET revoked_at = NULL`), table).toContain("final");
    await db.root.unsafe(`INSERT INTO iam.operations (id, rp_session_id, permission_key, resource_id, request_digest, change, created_at, expires_at, applied_at)
      SELECT gen_random_uuid(), id, 'project.read', '${w.staging}', sha256('x'), '{}', now(), now() + interval '1 day', now() FROM iam.rp_sessions LIMIT 1`);
    expect(await attempt("UPDATE iam.operations SET applied_at = NULL")).toContain("final");
  });
});

test("the schema upgrades with existing people in it", async () => {
  const name = `upgrade_${crypto.randomUUID().replaceAll("-", "")}`;
  await db.root.unsafe(`CREATE DATABASE ${name} OWNER iam_migrate`);
  const migrations = join(import.meta.dir, "../../migrations/iam");
  const earlier = await mkdtemp(join(tmpdir(), "earlier-"));
  for (const file of ["0001_schema.sql", "0002_identity.sql"])
    await Bun.write(join(earlier, file), Bun.file(join(migrations, file)));
  const migrator = new Bun.SQL({
    adapter: "postgres",
    hostname: "postgres",
    database: name,
    username: "iam_migrate",
    password: await Bun.file("/run/secrets/sso/iam-migrate").text(),
    tls: false,
    max: 1,
  });
  try {
    await migrate(migrator, earlier);
    // Written past the guards. Only the shape of existing rows matters here.
    await migrator.unsafe(`ALTER TABLE iam.principals DISABLE TRIGGER guard_new;
      INSERT INTO iam.principals (id, username, display_name, kind, state, webauthn_handle, created_at)
        VALUES (gen_random_uuid(), 'early', 'Early', 'member', 'pending', sha256('x'), now());
      ALTER TABLE iam.principals ENABLE TRIGGER guard_new;
      INSERT INTO iam.ceremonies (id, kind, purpose, challenge_digest, binding_digest, created_at, expires_at)
        VALUES (gen_random_uuid(), 'authentication', 'login', sha256('a'), sha256('b'), now(), now())`);
    // Email addresses replaced usernames. Nobody is dropped or renamed silently.
    await expect(migrate(migrator, migrations)).rejects.toThrow("needs an email address");
    // Offline recovery looks people up by address, so every stored one has to be one it accepts.
    for (const address of [
      "early@localhost",
      "early@b\u00fccher.test",
      "andr\u00e9@example.test",
    ]) {
      await migrator`UPDATE iam.principals SET contact = ${address}`;
      await expect(migrate(migrator, migrations), address).rejects.toThrow("cannot be used");
    }
    await migrator`UPDATE iam.principals SET contact = 'early@example.test'`;
    await migrate(migrator, migrations);
    const [row] = await migrator`SELECT (SELECT count(*)::int FROM iam.permissions) AS permissions,
      (SELECT count(*)::int FROM iam.principals) AS people, (SELECT count(*)::int FROM iam.ceremonies) AS ceremonies`;
    expect(row).toEqual({ permissions: 1, people: 1, ceremonies: 1 });
  } finally {
    await migrator.close();
    await db.root.unsafe(`DROP DATABASE ${name} WITH (FORCE)`);
  }
});
