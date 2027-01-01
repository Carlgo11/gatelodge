import { mkdir, rm } from "node:fs/promises";
import { join } from "node:path";

export const ROOT = join(import.meta.dir, "../..");

// On a signal, stop current work so withStack reaches its cleanup.
const active = new Set<{ kill(): void }>();
let interrupted = false;
let cleaning = false;
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    interrupted = true;
    if (!cleaning) for (const child of active) child.kill();
  });
}
/** Kills the child if this process is told to stop. */
export function track<T extends { kill(): void; exited: Promise<number> }>(child: T): T {
  active.add(child);
  child.exited.then(() => active.delete(child));
  return child;
}

/** From here on commands run even after a signal, so that nothing stays behind. */
export function startCleaning() {
  cleaning = true;
}

export async function run(command: string[], env: Record<string, string> = {}, input?: string) {
  if (interrupted && !cleaning) throw new Error("interrupted");
  const child = Bun.spawn(command, {
    // Own process group, so Ctrl-C cannot kill the cleanup commands.
    detached: true,
    cwd: ROOT,
    env: { ...process.env, ...env },
    stdin: input === undefined ? "ignore" : Buffer.from(input),
    stdout: "pipe",
    stderr: "pipe",
  });
  track(child);
  const [stdout, stderr, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  return { stdout, stderr, code };
}

export interface Stack {
  project: string;
  generated: string;
  /** Extra Compose files layered on the development topology. */
  files: string[];
  /** Another folder of policies than the project's own. */
  policies?: string;
}

export function composeCommand(stack: Stack, ...args: string[]) {
  const files = ["deploy/dev/compose.yml", ...stack.files].flatMap((file) => ["-f", file]);
  return {
    command: ["docker", "compose", "-p", stack.project, ...files, ...args],
    env: {
      SSO_GENERATED: stack.generated,
      ...(stack.policies ? { SSO_POLICIES: stack.policies } : {}),
    },
  };
}
export function compose(stack: Stack, ...args: string[]) {
  const { command, env } = composeCommand(stack, ...args);
  return run(command, env);
}

export interface IamConfig {
  policyVersion: string;
  policyService: { policies: string };
  passwords?: { keyFile: string };
}
/** Restarts the login service as a deployment would, and says how long sign-in was away. */
export async function restartIam(
  stack: Stack,
  change: (config: IamConfig) => unknown = () => {},
): Promise<number> {
  const path = join(stack.generated, "iam.json");
  const config: IamConfig = await Bun.file(path).json();
  change(config);
  await Bun.write(path, JSON.stringify(config));
  const started = performance.now();
  // The proxy lives in its network, and the edge remembers its address.
  for (const service of ["iam", "iam-proxy", "edge"]) {
    const { code, stderr } = await compose(stack, "restart", service);
    if (code !== 0) throw new Error(`${service} did not restart: ${stderr}`);
  }
  const page = "-fksS --resolve id.example.test:443:127.0.0.1 https://id.example.test/login";
  while ((await compose(stack, "exec", "-T", "edge", "curl", ...page.split(" "))).code !== 0) {
    if (performance.now() - started > 30_000) throw new Error("sign-in did not come back");
    await Bun.sleep(200);
  }
  return performance.now() - started;
}

/** Runs the callback against a fresh stack and always tears it down. */
export async function withStack<T>(
  options: {
    files: string[];
    services: string[];
    migrate?: boolean;
    /** Adds files of its own before anything starts. */
    prepare?: (stack: Stack) => Promise<void>;
  },
  use: (stack: Stack) => Promise<T>,
): Promise<T> {
  const project = `sso-it-${crypto.randomUUID().slice(0, 8)}`;
  const base = join(ROOT, "deploy/dev/.generated");
  const stack = { project, generated: join(base, project), files: options.files };
  await mkdir(base, { recursive: true, mode: 0o700 });
  try {
    const made = await run(["deploy/dev/generate.sh", stack.generated]);
    if (made.code !== 0) throw new Error(`generate.sh failed: ${made.stderr}`);
    await options.prepare?.(stack);
    const up = await compose(
      stack,
      "up",
      "-d",
      "--wait",
      "--wait-timeout",
      "90",
      ...options.services,
    );
    if (up.code !== 0) {
      const logs = await compose(stack, "logs", "--tail", "15");
      throw new Error(`stack did not start: ${up.stderr}\n${logs.stdout}`);
    }
    // One-shot services make "up --wait" fail, so run this one separately.
    if (options.migrate === false) return await use(stack);
    const migrated = await compose(stack, "run", "--rm", "iam-migrate");
    if (migrated.code !== 0) throw new Error(`migration failed: ${migrated.stderr}`);
    return await use(stack);
  } finally {
    startCleaning();
    // Every profile, or helpers started from one would stay behind.
    const down = ["down", "-v", "--remove-orphans", "--timeout", "2"];
    const label = `label=com.docker.compose.project=${project}`;
    // After a failed start Docker may still be creating networks, so look again.
    for (let attempt = 0; attempt < 3; attempt++) {
      await compose(stack, "--profile", "*", ...down);
      const left = await run(["docker", "network", "ls", "-q", "--filter", label]);
      if (left.code === 0 && left.stdout.trim() === "") break;
      if (attempt === 2) console.error(`${project} was not removed completely`);
      await Bun.sleep(500);
    }
    await rm(stack.generated, { recursive: true, force: true });
  }
}
