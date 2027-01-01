// The built program, with the programs it needs, all from pinned sources. Nothing is taken from the
// computer that runs this.
import { chmod, mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "../../scripts/build-ssoctl.ts";
import { K3S, must } from "../chart/cluster.ts";
import { HELM } from "../chart/helm.ts";
import { ROOT, track } from "../integration/stack.ts";

export const CHART = join(ROOT, "deploy/helm/gatelodge");
const HOST = `${process.platform}-${process.arch}`;

export interface Tools {
  folder: string;
  program: string;
  /** Holds helm and kubectl, and nothing else. */
  bin: string;
}
async function take(image: string, path: string, to: string) {
  const id = (await must(["docker", "create", image])).trim();
  try {
    await must(["docker", "cp", "-L", `${id}:${path}`, to]);
  } finally {
    await must(["docker", "rm", id]);
  }
  await chmod(to, 0o755);
}
export async function withTools<T>(use: (tools: Tools) => Promise<T>): Promise<T> {
  const folder = await mkdtemp(join(tmpdir(), "ssoctl-test-"));
  try {
    const bin = join(folder, "bin");
    await mkdir(bin);
    const [program] = await Promise.all([
      build(HOST, folder),
      take(HELM, "/usr/bin/helm", join(bin, "helm")),
      take(K3S, "/bin/k3s", join(bin, "kubectl")),
    ]);
    return await use({ folder, program, bin });
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

/** As little as possible, so that the settings of whoever runs this have no part in it. */
export const environment = ({ folder, bin }: Tools, more: Record<string, string> = {}) => ({
  HOME: folder,
  PATH: bin,
  TERM: "xterm",
  ...more,
});
export interface Ran {
  code: number;
  out: string;
  err: string;
}
export async function ctl(
  tools: Tools,
  args: string[],
  { env = {}, cwd = tools.folder }: { env?: Record<string, string>; cwd?: string } = {},
): Promise<Ran> {
  const child = track(
    Bun.spawn([tools.program, ...args], {
      cwd,
      env: environment(tools, env),
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    }),
  );
  const [out, err, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  return { code, out, err };
}

/** The program in a terminal of its own, which the test reads and types into. */
export function inTerminal(tools: Tools, args: string[], env: Record<string, string>) {
  let screen = "";
  const child = track(
    Bun.spawn([tools.program, ...args], {
      cwd: tools.folder,
      env: environment(tools, env),
      terminal: {
        cols: 200,
        rows: 50,
        data(_, bytes) {
          screen += new TextDecoder().decode(bytes);
        },
      },
    }),
  );
  const see = async (what: RegExp, seconds = 90) => {
    const end = performance.now() + seconds * 1000;
    while (!what.test(screen)) {
      if (child.exitCode !== null || performance.now() > end)
        throw new Error(`the screen never showed ${what}:\n${screen}`);
      await Bun.sleep(50);
    }
  };
  return {
    child,
    see,
    type: (text: string) => child.terminal?.write(text),
    screen: () => screen,
    ended: async () => {
      const code = await child.exited;
      await Bun.sleep(100);
      return { code, screen };
    },
  };
}
