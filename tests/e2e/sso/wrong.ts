import { chmod } from "node:fs/promises";
import { join } from "node:path";
import { compose, restartIam, type Stack } from "../../integration/stack.ts";

/** What someone could use at an application, and what the issuer remembers as agreed to. */
const GIVEN = `SELECT 'codes ' || signature FROM hydra_oauth2_code
  UNION ALL SELECT 'access ' || signature FROM hydra_oauth2_access
  UNION ALL SELECT 'refresh ' || signature FROM hydra_oauth2_refresh
  UNION ALL SELECT 'identity ' || signature FROM hydra_oauth2_oidc
  UNION ALL SELECT 'proofs ' || signature FROM hydra_oauth2_pkce
  UNION ALL SELECT 'consents ' || login_challenge FROM hydra_oauth2_flow WHERE granted_scope::text LIKE '%openid%'`;

/**
 * Runs wrong.e2e.ts. One browser lives through both restarts, so it asks for them with a file. What
 * the issuer stored in between is compared here, where its database can be read.
 */
export async function withWrongPolicies(
  stack: Stack,
  exchange: string,
  sql: (database: string, query: string) => Promise<string[]>,
) {
  const given = () => sql("hydra", GIVEN);
  const lastEvent = () => sql("iam", "SELECT max(sequence) FROM iam.audit_events");

  // The tests before this one share its address, and may have used up the attempts of this minute.
  const { code, stderr } = await compose(stack, "restart", "demo", "other");
  if (code !== 0) throw new Error(`the applications did not restart: ${stderr}`);
  await restartIam(stack);
  const run = compose(stack, "run", "--rm", "-T", "browser", "--workers=1", "sso/wrong");
  let over = false;
  run.finally(() => {
    over = true;
  });
  const asked = async (name: string) => {
    while (!over && !(await Bun.file(join(exchange, name)).exists())) await Bun.sleep(100);
    return !over;
  };
  const done = async (name: string) => {
    await Bun.write(join(exchange, `${name}.done`), "");
    await chmod(join(exchange, `${name}.done`), 0o644);
  };
  const start = await given();
  if (await asked("wrong")) {
    const before = await given();
    let version = "";
    await restartIam(stack, (config) => {
      version = config.policyVersion;
      config.policyVersion = "office_1";
    });
    const [event] = await lastEvent();
    await done("wrong");
    if (await asked("right")) {
      const after = await given();
      const kindsOf = (rows: string[]) => new Set(rows.map((row) => row.split(" ")[0]));
      // The control: the same sign-ins stored all of this while the policies were right. Hydra
      // deletes the others when a code is used.
      const usual = kindsOf(before.filter((row) => !start.includes(row)));
      for (const kind of ["codes", "access", "consents"])
        if (!usual.has(kind)) throw new Error(`PV7: signing in stored no ${kind}`);
      const added = after.filter((row) => !before.includes(row));
      if (added.length > 0) throw new Error(`PV7: the issuer stored ${[...kindsOf(added)]}`);
      const decided = await sql(
        "iam",
        `SELECT DISTINCT concat_ws(' ', details->>'client', details->>'decision', details->>'expectedPolicy')
          FROM iam.audit_events WHERE event_type = 'access.decided' AND sequence > ${event} ORDER BY 1`,
      );
      const none = ["admin", "demo", "other"].map((client) => `${client} unavailable none`);
      if (!Bun.deepEquals(decided, none)) throw new Error(`PV7: decided ${decided}`);
      console.log(
        `PV7: the issuer stored ${before.length - start.length} before and nothing after`,
      );
      await restartIam(stack, (config) => {
        config.policyVersion = version;
      });
      await done("right");
    }
  }
  return run;
}
