// Real sign-in: login service, Hydra, Cerbos and two applications, driven by a browser.
import { chmod, copyFile, mkdir, readdir } from "node:fs/promises";
import { join } from "node:path";
import { compose, type IamConfig, restartIam, withStack } from "../../integration/stack.ts";
import { withWrongPolicies } from "./wrong.ts";

const options = {
  files: ["deploy/dev/compose.demo.yml", "tests/e2e/sso/compose.sso.yml"],
  services: ["edge", "demo", "other"],
};
const check = (condition: boolean, message: string) => {
  if (!condition) throw new Error(message);
};
const code = await withStack(options, async (stack) => {
  const exchange = join(stack.generated, "exchange");
  await mkdir(exchange);
  await chmod(exchange, 0o777);
  const job = async (...args: string[]) => {
    const result = await compose(stack, "run", "--rm", "-T", ...args);
    check(result.code === 0, `${args.join(" ")} failed: ${result.stderr.slice(-1500)}`);
    return result.stdout.trim();
  };
  const catalog = ["operator", "register-applications"];
  // Repeating either job must change nothing.
  const [first] = await Promise.all([job(...catalog), job("provision")]);
  const [second] = await Promise.all([job(...catalog), job("provision")]);
  check(
    first === "admin: registered\ndemo: registered\nother: registered",
    `unexpected registration: ${first}`,
  );
  check(
    second === "admin: unchanged\ndemo: unchanged\nother: unchanged",
    `not repeatable: ${second}`,
  );

  // Hydra makes its signing keys when they are first asked for, which takes seconds and varies.
  // Otherwise that lands in whichever sign-in happens to be the first.
  const keys = `const { iam } = await Bun.file("/run/demo/config.json").json();
    const tls = { ca: await Bun.file(iam.caFile).text() + (await Bun.file(process.env.NODE_EXTRA_CA_CERTS).text()) };
    const answer = await fetch("https://issuer.example.test/.well-known/jwks.json", { tls });
    if (!(await answer.json()).keys.length) throw new Error("no signing keys");`;
  const made = await compose(stack, "exec", "-T", "demo", "bun", "-e", keys);
  check(made.code === 0, `Hydra made no signing keys: ${made.stderr}`);

  const steward = await compose(stack, "--profile", "tools", "up", "-d", "steward");
  check(steward.code === 0, `the steward did not start: ${steward.stderr}`);
  for (let i = 0; !(await readdir(exchange)).includes("ready"); i++) {
    if (i > 200) throw new Error((await compose(stack, "logs", "steward")).stdout);
    await Bun.sleep(100);
  }
  // Browsers with an address each, because the login service limits what one visitor may send.
  const chosen = process.argv.slice(2);
  // Restarts the login service, so it runs alone after everything else.
  const alone = chosen[0] === "sso/wrong";
  const shares = alone
    ? []
    : chosen.length > 0
      ? [chosen]
      : [
          ["sso/sso", "--shard=1/2"],
          ["sso/sso", "--shard=2/2"],
          ["sso/portal", "--workers=1"],
        ];
  // Five browsers at once are too many for a small computer, such as those of GitHub. There they take
  // turns. All containers exist all the time, or the next would get the address of the one before.
  const how =
    navigator.hardwareConcurrency > 4
      ? ["browser", "--workers=2"]
      : ["-e", "TURN=/exchange/turn", "browser", "--workers=1"];
  // The same goes for the one that waits for all others.
  const last =
    chosen.length === 0
      ? compose(
          stack,
          ...["run", "--rm", "-T", "-e", "AFTER=/exchange/others-done"],
          ...["browser", "--workers=1", "sso/closed"],
        )
      : undefined;
  const runs = await Promise.all(
    shares.map((share) => compose(stack, "run", "--rm", "-T", ...how, ...share)),
  );
  const tests = {
    code: runs.find((run) => run.code !== 0)?.code ?? 0,
    stdout: runs.map((run) => run.stdout).join("\n"),
    stderr: runs.map((run) => run.stderr).join("\n"),
  };
  console.log(tests.stdout);
  // Everything so far ran without the worker, so no refusal above depended on it.
  const sql = async (database: string, query: string) => {
    const psql = ["psql", "-U", "postgres", "-d", database, "-Atc", query];
    const result = await compose(stack, "exec", "-T", "postgres", ...psql);
    check(result.code === 0, `query failed: ${result.stderr}`);
    return result.stdout.trim().split("\n").filter(Boolean);
  };
  const waiting =
    "SELECT count(*) FROM iam.outbox WHERE delivered_at IS NULL AND failed_at IS NULL AND due_at <= now()";
  const ended = await sql(
    "iam",
    `SELECT provider_sid FROM iam.provider_sessions v JOIN iam.sessions s ON s.id = v.session_id
      JOIN iam.principals p ON p.id = s.principal_id WHERE s.revoked_at IS NOT NULL OR s.epoch < p.session_epoch`,
  );
  const known = async (sids: string[]) =>
    (await sql("hydra", "SELECT id FROM hydra_oauth2_authentication_session")).filter((id) =>
      sids.includes(id),
    ).length;
  const alive = async () =>
    (await sql("hydra", "SELECT id FROM hydra_oauth2_authentication_session")).length;
  if (tests.code === 0 && process.argv.length === 2) {
    const [queued, before, all] = [await sql("iam", waiting), await known(ended), await alive()];
    check(Number(queued[0]) > 0 && before > 0, `O04: nothing to revoke: ${queued} ${before}`);
    const started = await compose(stack, "up", "-d", "worker");
    check(started.code === 0, `the worker did not start: ${started.stderr}`);
    for (let i = 0; (await sql("iam", waiting))[0] !== "0"; i++) {
      if (i > 100) throw new Error((await compose(stack, "logs", "worker")).stdout);
      await Bun.sleep(100);
    }
    const failed = await sql(
      "iam",
      "SELECT last_outcome FROM iam.outbox WHERE last_outcome <> 'delivered'",
    );
    check(failed.length === 0, `O04: not delivered: ${failed}`);
    check((await known(ended)) === 0, "O04: Hydra still remembers an ended session");
    const left = await alive();
    check(left > 0 && left === all - before, `O04: ${all} sessions, ${before} ended, ${left} left`);
    console.log(`O04: ${queued} entries delivered, ${before} of ${all} issuer sessions ended`);
  }
  if (tests.code === 0 && process.argv.length === 2) {
    // CL5: what Hydra keeps of a person goes with the sign-in it was for. Here time passes at once.
    const kept = async () =>
      Number(
        (
          await sql(
            "hydra",
            "SELECT count(*) FROM hydra_oauth2_flow WHERE session_id_token::text LIKE '%@example.test%'",
          )
        )[0],
      );
    const open = "event_type = 'consent.ended' AND delivered_at IS NULL";
    const before = await kept();
    const [queued] = await sql("iam", `SELECT count(*) FROM iam.outbox WHERE ${open}`);
    check(before > 0 && Number(queued) >= before, `CL5: ${before} kept, ${queued} queued`);
    // One that Hydra does not know, such as after its database was lost, is no failure.
    await sql(
      "iam",
      `INSERT INTO iam.outbox (event_type, payload, created_at, due_at)
        VALUES ('consent.ended', '{"principalId":"${crypto.randomUUID()}","consentId":"${crypto.randomUUID()}"}', now(), now())`,
    );
    await sql("iam", `UPDATE iam.outbox SET due_at = now() WHERE ${open}`);
    for (let i = 0; (await sql("iam", waiting))[0] !== "0"; i++) {
      if (i > 200) throw new Error((await compose(stack, "logs", "worker")).stdout);
      await Bun.sleep(100);
    }
    const wrong = await sql(
      "iam",
      "SELECT last_outcome FROM iam.outbox WHERE event_type = 'consent.ended' AND last_outcome <> 'delivered'",
    );
    check(wrong.length === 0, `CL5: not delivered: ${wrong}`);
    check((await kept()) === 0, `CL5: Hydra still has ${await kept()} names`);
    console.log(`CL5: Hydra forgot the names of ${before} sign-ins`);
  }
  await Bun.write(join(exchange, "others-done"), "");
  if (last) {
    const closed = await last;
    console.log(closed.stdout);
    if (tests.code === 0) Object.assign(tests, closed);
  }
  if (process.env.SHOTS) {
    await mkdir(process.env.SHOTS, { recursive: true });
    for (const file of (await readdir(exchange)).filter((name) => name.endsWith(".png")))
      await copyFile(join(exchange, file), join(process.env.SHOTS, file));
  }
  if (tests.code === 0 && chosen.length === 0) {
    // U2-4 and X01: only the demo accepts passwords. Neither that nor a portal that is off stops the start.
    const portal = (enabled: boolean) =>
      sql("iam", `UPDATE iam.applications SET enabled = ${enabled} WHERE client_id = 'admin'`);
    await portal(false);
    let passwords: IamConfig["passwords"];
    await restartIam(stack, (config) => {
      passwords = config.passwords;
      delete config.passwords;
    });
    const { stdout: said } = await compose(stack, "logs", "--no-color", "iam");
    for (const part of ['"applications":["demo"]', "enable-application admin"])
      check(said.includes(part), `the start does not say ${part}: ${said}`);
    await portal(true);
    await restartIam(stack, (config) => {
      if (passwords) config.passwords = passwords;
    });
    console.log("U2-4: the login service started without one application and the portal");
  }
  if (tests.code === 0 && (alone || chosen.length === 0)) {
    const last = await withWrongPolicies(stack, exchange, sql);
    console.log(last.stdout);
    Object.assign(tests, last);
  }
  const services = [
    "iam",
    "worker",
    "iam-proxy",
    "edge",
    "hydra-admin-proxy",
    "hydra",
    "demo",
    "other",
    "postgres",
  ];
  const { stdout: written } = await compose(stack, "logs", "--no-color", ...services);
  check(/^hydra-1/m.test(written), "A04: the issuer's log is missing");
  // Hydra writes a random page_token for its list of clients, and now and then one contains "ory_".
  const logs = written.replace(/page_token=[^&>\s]+/g, "");
  // A04: nothing a browser or application could present again.
  const leaks = [
    /code=/,
    /login_challenge=/,
    /consent_challenge=/,
    /eyJ[A-Za-z0-9_-]{10}/,
    /ory_/,
    /canary/,
    /otpauth/,
    /\b[A-Z2-7]{32}\b/,
  ];
  for (const leak of leaks) check(!leak.test(logs), `A04: ${leak} reached a log`);
  check(
    logs.includes('"route":"/consent"'),
    `A04: the service log lacks the consent route: ${logs
      .split("\n")
      .filter((line) => line.startsWith("iam-1"))
      .slice(0, 12)
      .join("\n")}`,
  );
  if (chosen.length === 0)
    for (const reason of ["missing_nonce", "short_nonce", "repeated_challenge"])
      check(
        logs.includes(`"signInRefused":"${reason}","client":"other"`),
        `U1-4: the service log does not name ${reason}`,
      );
  if (tests.code !== 0) console.error(tests.stderr.slice(-1500), logs.slice(-6000));
  return tests.code;
});
process.exit(code);
