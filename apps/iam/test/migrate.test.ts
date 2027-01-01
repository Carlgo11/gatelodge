import { afterEach, describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const script = join(import.meta.dir, "../src/migrate.ts");
const migrations = join(import.meta.dir, "../../../migrations/iam");

const open: Bun.TCPSocketListener[] = [];
afterEach(() => {
  for (const server of open.splice(0)) server.stop(true);
});
/** Accepts one connection and records its first bytes, then hangs up. */
function listen() {
  const seen: Buffer[] = [];
  const server = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      data(socket, bytes) {
        seen.push(Buffer.from(bytes));
        socket.end();
      },
    },
  });
  open.push(server);
  return { seen, port: server.port };
}

async function run(port: number, extra: Record<string, string>) {
  const child = Bun.spawn([process.execPath, script, migrations], {
    env: {
      PATH: process.env.PATH ?? "",
      MIGRATE_DB_HOST: "127.0.0.1",
      MIGRATE_DB_PORT: String(port),
      MIGRATE_DB_PASSWORD_FILE: script,
      ...extra,
    },
    stdout: "ignore",
    stderr: "pipe",
    // The client retries for longer. Its first bytes are all these tests need.
    timeout: 2000,
  });
  return { stderr: await new Response(child.stderr).text(), code: await child.exited };
}
const SSL_REQUEST = "0000000804d2162f";

describe("migration connection", () => {
  test("requires an explicit transport", async () => {
    const target = listen();
    const result = await run(target.port, {});
    expect(result.code).not.toBe(0);
    expect(result.stderr).toContain("MIGRATE_DB_TLS");
    expect(target.seen).toHaveLength(0);
  });

  test("asks for TLS before sending anything else", async () => {
    const target = listen();
    const directory = await mkdtemp(join(tmpdir(), "sso-migrate-"));
    const ca = join(directory, "ca.pem");
    const key = join(directory, "ca.key");
    const request = `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=ca -keyout ${key} -out ${ca}`;
    expect(Bun.spawnSync(request.split(" ")).exitCode).toBe(0);
    await run(target.port, { MIGRATE_DB_TLS: "verify", MIGRATE_DB_CA_FILE: ca });
    await rm(directory, { recursive: true });
    expect(target.seen[0]?.toString("hex")).toBe(SSL_REQUEST);
  });

  test("ignores ambient PostgreSQL variables", async () => {
    const [target, other] = [listen(), listen()];
    await run(target.port, {
      MIGRATE_DB_TLS: "local-plaintext",
      PGPORT: String(other.port),
      DATABASE_URL: `postgres://x@127.0.0.1:${other.port}/x`,
      POSTGRES_URL: `postgres://x@127.0.0.1:${other.port}/x`,
    });
    expect(target.seen.length).toBeGreaterThan(0);
    expect(other.seen).toHaveLength(0);
  });
});
