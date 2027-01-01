// Restores both databases from a backup under a real issuer, and makes the result safe to open.
import { compose, composeCommand, withStack } from "../../integration/stack.ts";
import { must, openExchange, prepare, runWithSteps } from "../steps.ts";
import { codeFrom, inTerminal } from "../terminal.ts";

const options = {
  files: ["deploy/dev/compose.demo.yml", "tests/e2e/sso/compose.sso.yml"],
  services: ["edge", "demo"],
};
const KEYS = ["hydra.openid.id-token", "hydra.jwt.access-token"];
const check = (condition: boolean, message: string) => {
  if (!condition) throw new Error(message);
};

const code = await withStack(options, async (stack) => {
  const exchange = await openExchange(stack);
  await prepare(stack, exchange);
  const inPostgres = (what: string, ...command: string[]) =>
    must(compose(stack, "exec", "-T", "postgres", ...command), what);
  const sql = async (database: string, query: string) =>
    (await inPostgres("query", "psql", "-U", "postgres", "-d", database, "-Atc", query)).trim();
  /** The operator command as a person runs it. */
  const operator = async (name: string, answers: string[]) => {
    const { command, env } = composeCommand(stack, "run", "--rm", "operator", name);
    const { screen, code } = await inTerminal(command, answers, env);
    check(code === 0, `${name} ended with ${code}`);
    return screen;
  };
  const hydra = (...args: string[]) =>
    must(
      compose(stack, "exec", "-T", "hydra", "hydra", ...args, "-e", "http://127.0.0.1:4445"),
      `hydra ${args[0]}`,
    );
  const signingKeys = () =>
    sql("hydra", `SELECT kid FROM hydra_jwk WHERE sid IN ('${KEYS.join("', '")}')`);
  // Without what they depend on, or the database, which is only in memory, would start empty.
  const start = (...services: string[]) =>
    must(
      compose(stack, "up", "-d", "--wait", "--force-recreate", "--no-deps", ...services),
      `starting ${services}`,
    );
  const stop = (...services: string[]) => must(compose(stack, "stop", ...services), "stopping");
  const service = ["iam", "iam-proxy"];
  const issuer = ["hydra", "hydra-admin-proxy"];

  return await runWithSteps(stack, exchange, "restore/restore", {
    async backup() {
      for (const name of ["iam", "hydra"])
        await inPostgres("backup", "pg_dump", "-U", "postgres", "-Fc", "-f", `/tmp/${name}`, name);
      return "";
    },
    /** Only what a backup tool does. The test shows how dangerous that is. */
    async restore() {
      await stop("edge", "steward", ...service, ...issuer);
      for (const name of ["iam", "hydra"]) {
        const how = ["--clean", "--create", "--exit-on-error", "-d", "postgres"];
        await inPostgres("restore", "pg_restore", "-U", "postgres", ...how, `/tmp/${name}`);
      }
      await start(...issuer, ...service, "edge");
      return "";
    },
    /** What docs/operations/backup-restore.md does after loading the backup, in its order. */
    async secure() {
      await stop("edge", ...service);
      const old = await signingKeys();
      await operator("distrust-restored", ["id.example.test"]);
      for (const set of KEYS) await hydra("delete", "jwk", set);
      check(old !== "" && (await signingKeys()) === "", "R01: the restored signing key is there");
      const remembered = "SELECT count(*) FROM hydra_oauth2_authentication_session";
      const tokens = "SELECT count(*) FROM hydra_oauth2_access WHERE active";
      check((await sql("hydra", remembered)) !== "0", "R01: the issuer had nothing to forget");
      check((await sql("hydra", tokens)) !== "0", "R01: the issuer had no tokens");
      await must(compose(stack, "up", "-d", "--no-deps", "worker"), "starting the worker");
      const due =
        "SELECT count(*) FROM iam.outbox WHERE delivered_at IS NULL AND failed_at IS NULL AND due_at <= now()";
      for (let i = 0; (await sql("iam", due)) !== "0"; i++) {
        check(i < 200, "R01: the sign-outs were not delivered");
        await Bun.sleep(100);
      }
      const failed = "SELECT count(*) FROM iam.outbox WHERE last_outcome <> 'delivered'";
      check((await sql("iam", failed)) === "0", "R01: a sign-out failed");
      check((await sql("hydra", remembered)) === "0", "R01: the issuer remembers a login");
      check((await sql("hydra", tokens)) === "0", "R01: a token still works");
      await start(...service, "edge");
      return "";
    },
    async "restart-applications"() {
      await start("demo");
      return "";
    },
    async recover(email) {
      return codeFrom(await operator("recover-owner", [email, "Restored from a backup", email]));
    },
  });
});
process.exit(code);
