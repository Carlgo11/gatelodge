import { describe, expect, test } from "bun:test";
import { chmod, mkdtemp } from "node:fs/promises";
import { join } from "node:path";
import { psql, stack } from "./probe.ts";
import { compose, ROOT } from "./stack.ts";

describe("B02 database roles", () => {
  test("IAM and Hydra cannot open each other's storage", async () => {
    for (const [role, secret, database] of [
      ["iam_runtime", "iam-runtime", "hydra"],
      ["iam_migrate", "iam-migrate", "hydra"],
      ["hydra", "hydra", "iam"],
    ] as const) {
      const denied = await psql(role, secret, database, "SELECT 1");
      expect(denied.code, role).not.toBe(0);
      expect(denied.stderr).toContain("permission denied for database");
    }
  });

  test("a wrong password is refused", async () => {
    for (const role of ["postgres", "iam_migrate", "iam_runtime", "hydra"]) {
      const database = role === "postgres" ? "postgres" : role.replace(/_.*/, "");
      const refused = await psql(role, "demo-client", database, "SELECT 1");
      expect(refused.code, role).not.toBe(0);
      expect(refused.stderr, role).toContain("password authentication failed");
    }
  });

  test("the IAM runtime can connect but not change the schema", async () => {
    expect((await psql("iam_runtime", "iam-runtime", "iam", "SELECT 1")).stdout.trim()).toBe("1");
    for (const statement of [
      "CREATE TABLE iam.t (id int)",
      "CREATE TABLE public.t (id int)",
      "CREATE SCHEMA s",
      "DROP SCHEMA iam",
      "UPDATE public.iam_migrations SET sha256 = ''",
    ]) {
      const denied = await psql("iam_runtime", "iam-runtime", "iam", statement);
      expect(denied.code, statement).not.toBe(0);
      expect(denied.stderr, statement).toMatch(/permission denied|must be owner/);
    }
  });
});

describe("migrations", () => {
  const migrate = (directory?: string) =>
    compose(
      stack,
      "run",
      "--rm",
      ...(directory ? ["-v", `${directory}:/other:ro`] : []),
      "iam-migrate",
      "bun",
      "/app/migrate.ts",
      directory ? "/other" : "/migrations",
    );
  const ledger = () =>
    psql("iam_migrate", "iam-migrate", "iam", "SELECT name FROM public.iam_migrations");

  test("were applied to an empty database and are not repeated", async () => {
    expect((await ledger()).stdout.trim()).toStartWith("0001_schema");
    expect((await migrate()).stdout).toContain("up to date");
  });

  const first = "0001_schema.sql";
  const original = () => Bun.file(join(ROOT, "migrations/iam", first)).text();
  async function attempt(files: Record<string, string>) {
    const directory = await mkdtemp(join(stack.generated, "migrations-"));
    for (const [name, text] of Object.entries(files)) {
      await Bun.write(join(directory, name), text);
      await chmod(join(directory, name), 0o644);
    }
    await chmod(directory, 0o755);
    const before = (await ledger()).stdout;
    const result = await migrate(directory);
    expect(result.code).not.toBe(0);
    expect((await ledger()).stdout).toBe(before);
    return result.stderr;
  }

  test("a changed applied file stops the run", async () => {
    expect(await attempt({ [first]: "SELECT 1;" })).toContain("was modified");
  });

  test("a misnamed file stops the run instead of being skipped", async () => {
    const files = { [first]: await original(), "0002-revoke.sql": "SELECT 1;" };
    expect(await attempt(files)).toContain("0002-revoke.sql");
  });

  test("a failing or committing file leaves nothing behind", async () => {
    for (const [table, text] of [
      ["partial_a", "CREATE TABLE iam.partial_a (i int); SELECT 1/0;"],
      ["partial_b", "CREATE TABLE iam.partial_b (i int); COMMIT; SELECT 1/0;"],
    ] as const) {
      await attempt({ [first]: await original(), "0002_partial.sql": text });
      const left = await psql(
        ...(["iam_migrate", "iam-migrate", "iam"] as const),
        `SELECT to_regclass('iam.${table}') IS NULL`,
      );
      expect(left.stdout.trim(), table).toBe("t");
    }
  });
});
