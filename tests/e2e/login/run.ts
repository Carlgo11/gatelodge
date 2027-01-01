// Runs the real login service. Codes come from the operator command in a real terminal.
import { chmod, mkdir, readdir } from "node:fs/promises";
import { join } from "node:path";
import { compose, composeCommand, type Stack, withStack } from "../../integration/stack.ts";
import { codeFrom, inTerminal } from "../terminal.ts";

const options = { files: ["tests/e2e/login/compose.login.yml"], services: ["edge"] };
const secrets: string[] = [];
const OWNER = "canary-owner@example.test";
const PERSON = "Canary Person";

function operator(stack: Stack, name: string, answers: string[]) {
  const { command, env } = composeCommand(stack, "run", "--rm", "operator", name);
  return inTerminal(command, answers, env);
}
function secretFrom(screen: string): string {
  const secret = codeFrom(screen);
  secrets.push(secret);
  return secret;
}
/** Runs SQL in the database container. */
function sql(stack: Stack, role: string, secret: string, statement: string) {
  const connect = `PGPASSWORD=$(cat /run/secrets/sso/${secret}) exec psql -h 127.0.0.1 -U ${role} -d iam -tAc "$1"`;
  return compose(stack, "exec", "-T", "postgres", "sh", "-c", connect, "sh", statement);
}
const check = (condition: boolean, message: string) => {
  if (!condition) throw new Error(message);
};

const code = await withStack(options, async (stack) => {
  const exchange = join(stack.generated, "exchange");
  await mkdir(exchange);
  await chmod(exchange, 0o777);

  const piped = await compose(stack, "run", "--rm", "-T", "operator", "init");
  check(piped.code === 2 && piped.stdout === "", "the operator command must refuse a pipe");
  const first = await operator(stack, "init", [OWNER, PERSON]);
  await Bun.write(join(exchange, "bootstrap"), secretFrom(first.screen));
  const again = await operator(stack, "init", ["second@example.test", "Second"]);
  check(
    again.code === 10 && again.screen.includes("already initialized"),
    "a second init must fail",
  );

  // W2-3: what it means is shown, and anything but a yes changes nothing.
  const needed = "SELECT owner_passkeys FROM iam.installation";
  const passkeys = (answers: string[], ...args: string[]) => {
    const { command, env } = composeCommand(
      stack,
      ...["run", "--rm", "operator", "owner-passkeys", ...args],
    );
    return inTerminal(command, answers, env);
  };
  const now = async () => (await sql(stack, "postgres", "postgres", needed)).stdout.trim();
  const read = await compose(stack, "run", "--rm", "-T", "operator", "owner-passkeys");
  check(read.code === 0 && /^An owner needs 1 passkey$/m.test(read.stdout), read.stdout);
  const no = await passkeys(["n"], "2");
  check(no.code === 1 && /Nothing changed/.test(no.screen), no.screen);
  const nobody = await compose(stack, "run", "--rm", "-T", "operator", "owner-passkeys", "2");
  check(nobody.code === 2 && /interactive terminal/.test(nobody.stderr), nobody.stderr);
  check((await now()) === "1", "W2-3: the number changed without a yes");

  // A stuck service holds the lock that administration needs.
  const lock = "SELECT pg_advisory_lock(hashtext('iam-administration')), pg_sleep(60)";
  const stuck = sql(stack, "iam_runtime", "iam-runtime", lock);
  const held = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted";
  while ((await sql(stack, "postgres", "postgres", held)).stdout.trim() !== "1")
    await Bun.sleep(50);
  const blocked = await operator(stack, "recover-owner", [
    OWNER,
    "Checking the lock timeout",
    OWNER,
  ]);
  check(
    blocked.code === 10 && blocked.screen.includes("Stop the login service"),
    "I05: the operator must learn that the service is in the way",
  );
  const release = "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory'";
  await sql(stack, "postgres", "postgres", release);
  await stuck;

  const running = compose(stack, "run", "--rm", "-T", "browser", "login/");
  let finished = false;
  running.finally(() => {
    finished = true;
  });
  while (!finished && !(await readdir(exchange)).includes("lost-keys")) await Bun.sleep(100);
  if (!finished) {
    const raised = await passkeys(["y"], "2");
    check(raised.code === 0 && /1 of 1 active owner has/.test(raised.screen), raised.screen);
    check((await now()) === "2", "W2-3: the number did not change");
    const reason = "Both keys lost, identity checked in person";
    // What can't be is said right after the answer, long before the last question.
    const wrong = ["nobody@example.test", OWNER, "", "too short", reason, OWNER];
    const recovery = await operator(stack, "recover-owner", wrong);
    for (const said of [
      "No owner here has that address",
      "That has 0 characters",
      "That has 9 characters",
    ])
      check(recovery.screen.includes(said), `I05: not told at once: ${said}`);
    await Bun.write(join(exchange, "recovery.tmp"), secretFrom(recovery.screen));
    await Bun.$`mv ${join(exchange, "recovery.tmp")} ${join(exchange, "recovery")}`;
  }
  const tests = await running;
  console.log(tests.stdout);

  const SECOND = "canary-second@example.test";
  const added = await operator(stack, "add-owner", [SECOND, "Second Owner"]);
  check(added.code === 0, "I07: no second owner was added");
  secretFrom(added.screen);
  const twice = await operator(stack, "add-owner", [SECOND, "Second Owner"]);
  check(twice.code === 10 && twice.screen.includes("has that address"), "I07: added twice");

  const logs = await compose(stack, "logs", "--no-color", "iam", "iam-proxy", "edge", "postgres");
  const ids = await sql(
    stack,
    "postgres",
    "postgres",
    "SELECT encode(credential_id, 'hex') FROM iam.credentials",
  );
  const credentials = ids.stdout.trim().split("\n");
  check(credentials.length >= 4, "A04: the credential IDs to scan for are missing");
  const encoded = credentials.map((hex) => Buffer.from(hex, "hex").toString("base64url"));
  const canaries = [...secrets, ...credentials, ...encoded, OWNER, SECOND, PERSON, "New laptop"];
  const leaked = canaries.filter((value) => logs.stdout.includes(value));
  check(leaked.length === 0, `A04: ${leaked.length} private values reached a log`);
  check(/"started":true/.test(logs.stdout), "A04: the service log is missing");
  if (tests.code !== 0) console.error(tests.stderr.slice(-2000), logs.stdout.slice(-3000));
  return tests.code;
});
process.exit(code);
