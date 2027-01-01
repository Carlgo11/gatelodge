import { afterAll } from "bun:test";
import { chmod, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type Cluster, EMPTY } from "./stand-in.ts";

/** A private folder, gone after the tests of the file. */
export async function scratch(): Promise<string> {
  const folder = await mkdtemp(join(tmpdir(), "ssoctl-unit-"));
  afterAll(() => rm(folder, { recursive: true, force: true }));
  return folder;
}
export async function write(folder: string, files: Record<string, string>) {
  for (const [name, text] of Object.entries(files)) await Bun.write(join(folder, name), text);
}

/** The program from its sources, with only the given programs beside it. */
export async function ctl(args: string[], env: Record<string, string> = {}, cwd = "/") {
  const child = Bun.spawn([process.execPath, join(import.meta.dir, "../src/main.ts"), ...args], {
    cwd,
    env: { PATH: "/nowhere", ...env },
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  const [out, err, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  return { code, out, err };
}
/** Stands for kubectl or helm. It notes that it was called. */
export async function fake(folder: string, program: string, script: string) {
  const text = `#!/bin/sh\necho "${program} $*" >> "${folder}/calls"\n${script}\n`;
  const path = join(folder, "bin", program);
  await Bun.write(path, text);
  await chmod(path, 0o755);
  return { PATH: join(folder, "bin") };
}

/** A cluster that keeps its state, and the program with a terminal at both ends or with none. */
export async function standIn(start: Partial<Cluster> = {}) {
  const folder = await scratch();
  const path = join(folder, "cluster.json");
  const env = {
    PATH: join(folder, "bin"),
    TERM: "xterm",
  };
  const program = join(folder, "bin/kubectl");
  const script = join(import.meta.dir, "stand-in.ts");
  await Bun.write(program, `#!/bin/sh\nexec "${process.execPath}" "${script}" "${folder}" "$@"\n`);
  await chmod(program, 0o755);
  const state = async () => (await Bun.file(path).json()) as Cluster;
  const change = async (more: Partial<Cluster>) =>
    Bun.write(path, JSON.stringify({ ...(await state().catch(() => EMPTY)), ...more }));
  await change(start);
  const calls = async () => {
    const file = Bun.file(join(folder, "calls"));
    return (await file.exists()) ? (await file.text()).trim().split("\n") : [];
  };
  return {
    folder,
    state,
    change,
    calls,
    /** The commands that ran in a pod, without how they got there. */
    commands: async () =>
      (await calls()).flatMap(
        (call) => / -- (?:bun apps\/iam\/src\/\S+ )?(.*)$/.exec(call)?.[1] ?? [],
      ),
    ctl: (...args: string[]) => ctl(args, env, folder),
    type: (args: string[], answers: Typing[] = []) => typed(args, env, folder, answers),
  };
}
/** What to wait for on the screen or elsewhere, and what to type then. */
type Typing = [RegExp | ((screen: string) => Promise<boolean>), string];
async function typed(args: string[], env: Record<string, string>, cwd: string, answers: Typing[]) {
  let screen = "";
  const child = Bun.spawn([process.execPath, join(import.meta.dir, "../src/main.ts"), ...args], {
    cwd,
    env,
    terminal: {
      cols: 300,
      rows: 50,
      data: (_, bytes) => {
        screen += new TextDecoder().decode(bytes);
      },
    },
  });
  for (const [what, answer] of answers) {
    const seen = async () => (what instanceof RegExp ? what.test(screen) : await what(screen));
    while (!(await seen()) && child.exitCode === null) await Bun.sleep(10);
    child.terminal?.write(answer);
  }
  const code = await child.exited;
  await Bun.sleep(20);
  return { code, screen: screen.replaceAll("\r", "") };
}
