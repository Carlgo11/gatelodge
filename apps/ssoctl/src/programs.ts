// Other programs, always started with a list of arguments and never through a shell.
import { isAbsolute } from "node:path";
import { EXIT, quoted, Stop } from "./terminal.ts";

export type Program = "kubectl" | "helm" | "docker" | "pg_dump" | "pg_restore" | "psql";
export interface Ran {
  code: number;
  stdout: string;
  stderr: string;
  /** It was ended from here, so its code says nothing. */
  cut?: boolean;
}

/** Only absolute folders count, or a file in the current one could take the place of a program. */
export function find(program: Program): string | null {
  const folders = (process.env.PATH ?? "").split(":").filter(isAbsolute);
  return Bun.which(program, { PATH: folders.join(":") });
}
export function need(program: Program): string {
  const path = find(program);
  if (!path) throw new Stop(EXIT.cannotTell, [`${program} was not found. This command needs it`]);
  return path;
}

const SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
/** What a command that cleans up after itself knows about Ctrl-C and its like. */
export class Guard {
  interrupted = false;
  #enough = Promise.withResolvers<void>();
  #before = () => {};
  /** Resolves when the caller has had enough of what is going on now. */
  get enough(): Promise<void> {
    return this.#enough.promise;
  }
  hit(): void {
    this.interrupted = true;
    this.#enough.resolve();
    this.#before();
  }
  /** What comes now has to run after a signal too. Only another one ends it. */
  cleaning(): void {
    this.#before = this.#enough.resolve;
    this.#enough = Promise.withResolvers();
  }
}
let guard: Guard | null = null;
/**
 * From here on a signal ends what waits for another program and nothing else, so that "use" can clean
 * up. Without it, a signal ends this program with everything it started.
 */
export async function guarded<T>(use: (guard: Guard) => Promise<T>): Promise<T> {
  const own = new Guard();
  guard = own;
  const hit = () => own.hit();
  for (const signal of SIGNALS) process.on(signal, hit);
  try {
    return await use(own);
  } finally {
    guard = null;
    for (const signal of SIGNALS) process.off(signal, hit);
  }
}

/** With whatever it started, which could keep its output open. */
function end({ pid }: { pid: number }): void {
  try {
    process.kill(-pid, "SIGKILL");
  } catch {
    // It ended by itself this moment.
  }
}
const running = new Set<{ pid: number }>();
function leave(): void {
  if (guard) return;
  for (const child of running) end(child);
  process.exit(EXIT.interrupted);
}

/** A connection can be silent forever. */
const CLUSTER_SECONDS = 60;

export async function run(
  program: Program,
  args: string[],
  input?: string | Blob,
  /** The programs that work here, and do not only ask the cluster, take as long as they need. */
  seconds = program === "kubectl" ? CLUSTER_SECONDS : undefined,
): Promise<Ran> {
  const enough = guard?.enough;
  const child = Bun.spawn([need(program), ...args], {
    // Helm prefers a path in the current folder that is named like the address.
    ...(args.some((arg) => arg.startsWith("oci://")) ? { cwd: "/" } : {}),
    stdin: typeof input === "string" ? Buffer.from(input) : (input ?? "ignore"),
    stdout: "pipe",
    stderr: "pipe",
    // Out of reach of Ctrl-C, so that it never cuts off a change that is then unknown, or a clean-up.
    detached: true,
  });
  if (running.size === 0) for (const signal of SIGNALS) process.on(signal, leave);
  running.add(child);
  const late = Promise.withResolvers<void>();
  const timer = seconds === undefined ? undefined : setTimeout(late.resolve, seconds * 1000);
  try {
    const ended = Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ]);
    const cut = Promise.race([late.promise, ...(enough ? [enough] : [])]).then(() => null);
    const done = await Promise.race([ended, cut]);
    if (done === null) {
      end(child);
      await child.exited;
      const stderr = guard?.interrupted ? "interrupted" : `no answer within ${seconds} seconds`;
      return { code: -1, stdout: "", stderr, cut: true };
    }
    const [stdout, stderr, code] = done;
    return { code, stdout, stderr };
  } finally {
    clearTimeout(timer);
    running.delete(child);
    if (running.size === 0) for (const signal of SIGNALS) process.off(signal, leave);
  }
}
/** For what has to work. Its own words say why it did not. */
export async function must(program: Program, args: string[], input?: string): Promise<string> {
  const { code, stdout, stderr } = await run(program, args, input);
  if (code !== 0)
    throw new Stop(EXIT.cannotTell, [`${program} ${args[0]} failed:`, ...quoted(stderr || stdout)]);
  return stdout;
}
