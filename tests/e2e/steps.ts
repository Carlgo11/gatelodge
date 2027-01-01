import { chmod, mkdir, readdir, rename } from "node:fs/promises";
import { join } from "node:path";
import { compose, type run, type Stack } from "../integration/stack.ts";

/** A folder that the browser container and the helpers share. */
export async function openExchange(stack: Stack): Promise<string> {
  const exchange = join(stack.generated, "exchange");
  await mkdir(exchange);
  await chmod(exchange, 0o777);
  return exchange;
}
export async function must(result: ReturnType<typeof run>, what: string) {
  const { code, stdout, stderr } = await result;
  if (code !== 0) throw new Error(`${what} failed: ${stderr.slice(-1500)}`);
  return stdout;
}
/** Registers the applications and starts the test owner. */
export async function prepare(stack: Stack, exchange: string) {
  await must(
    compose(stack, "run", "--rm", "-T", "operator", "register-applications"),
    "registering",
  );
  await must(compose(stack, "run", "--rm", "-T", "provision"), "provisioning");
  await must(compose(stack, "--profile", "tools", "up", "-d", "steward"), "starting the steward");
  while (!(await readdir(exchange)).includes("ready")) await Bun.sleep(100);
}
/**
 * Runs a browser test that asks, step by step, for things to be done to the installation. A step may
 * return something for the test, such as a recovery code. Everything else stays here.
 */
export async function runWithSteps(
  stack: Stack,
  exchange: string,
  suite: string,
  steps: Record<string, (detail: string) => Promise<string>>,
): Promise<number> {
  const running = compose(stack, "run", "--rm", "-T", "browser", suite);
  let finished = false;
  running.finally(() => {
    finished = true;
  });
  let problem = "";
  while (!finished) {
    for (const file of await readdir(exchange)) {
      const step = /^ask-(.+)$/.exec(file)?.[1];
      if (!step) continue;
      const detail = await Bun.file(join(exchange, file)).text();
      await rename(join(exchange, file), join(exchange, `asked-${step}`));
      try {
        const answer = await steps[step]?.(detail);
        if (answer === undefined) throw new Error("no such step");
        const done = join(exchange, `done-${step}`);
        await Bun.write(`${done}.tmp`, answer);
        await rename(`${done}.tmp`, done);
      } catch (error) {
        problem ||= `${step}: ${error instanceof Error ? error.message : "unknown"}`;
        await Bun.write(join(exchange, `failed-${step}`), "");
      }
    }
    await Bun.sleep(100);
  }
  const tests = await running;
  console.log(tests.stdout);
  if (tests.code !== 0) console.error(tests.stderr.slice(-1500));
  if (problem) console.error(problem);
  return tests.code || (problem ? 1 : 0);
}
