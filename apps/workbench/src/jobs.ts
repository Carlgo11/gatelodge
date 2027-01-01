import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Catalog } from "../../iam/src/policy-catalog.ts";
import { Rejected } from "../../iam/src/web/errors.ts";
import type { Limits } from "./simulate.ts";
import type { Work } from "./work.ts";

// Files of strangers can take long to read and need much memory, in ways nobody thought of. So each
// piece of work is a process that can be stopped, with Cerbos in it, and a folder that is deleted.

/** What only reads and writes text has places of its own, so that a long check holds nobody up. */
const LANES = {
  quick: { atOnce: 4, waiting: 12, milliseconds: 10_000 },
  slow: { atOnce: 2, waiting: 6, milliseconds: 30_000 },
} as const;
type Lane = keyof typeof LANES;
const LANE: Record<Work, Lane> = {
  read: "quick",
  change: "quick",
  cases: "quick",
  check: "slow",
  try: "slow",
  compare: "slow",
  pack: "slow",
};
/** For one person in each lane, from before the request is read until the answer is sent. */
const EACH = 2;
/** More than files of the largest size need, with what the page shows of them. */
const MAX_ANSWER = 12 * 1024 * 1024;
const TOO_LONG =
  "This took too long or needed too much memory, and was stopped. Use fewer or simpler rules";

/** Lets a few run at once and a few more wait. Whoever leaves gives up the place in the queue. */
function gate({ atOnce, waiting: most }: (typeof LANES)[Lane]) {
  let running = 0;
  const waiting: (() => void)[] = [];
  const turn = (signal?: AbortSignal) =>
    new Promise<void>((go, leave) => {
      const gone = () => {
        const at = waiting.indexOf(next);
        if (at >= 0) waiting.splice(at, 1);
        leave(new Rejected(503, "busy"));
      };
      const next = () => {
        signal?.removeEventListener("abort", gone);
        go();
      };
      if (signal?.aborted) return gone();
      waiting.push(next);
      signal?.addEventListener("abort", gone, { once: true });
    });
  return async <T>(work: () => Promise<T>, signal?: AbortSignal): Promise<T> => {
    if (running < atOnce) running++;
    else if (waiting.length >= most) throw new Rejected(503, "busy");
    else await turn(signal);
    try {
      return await work();
    } finally {
      const next = waiting.shift();
      if (next) next();
      else running--;
    }
  };
}
/** Counts what one person has under way, and returns how to end it. */
function counter() {
  const held = new Map<string, number>();
  return (who: string): (() => void) => {
    const mine = held.get(who) ?? 0;
    if (mine >= EACH) throw new Rejected(503, "busy");
    held.set(who, mine + 1);
    let isHeld = true;
    return () => {
      if (!isHeld) return;
      isHeld = false;
      const left = (held.get(who) ?? 1) - 1;
      if (left > 0) held.set(who, left);
      else held.delete(who);
    };
  };
}

interface Around {
  catalog: Catalog;
  limits: Limits;
  /** Instead of those of the lanes. */
  milliseconds?: number;
}
async function run(
  name: Work,
  request: string,
  around: Around,
  signal?: AbortSignal,
): Promise<string> {
  const folder = await mkdtemp(join(tmpdir(), "workspace-"));
  try {
    if (signal?.aborted) throw new Error("Nobody waits for it");
    const program = Bun.spawn(
      [process.execPath, "--no-env-file", "--smol", join(import.meta.dir, "job.ts")],
      {
        cwd: import.meta.dir,
        env: { PATH: process.env.PATH ?? "", TMPDIR: folder },
        stdin: new Blob([JSON.stringify({ name, request, around })]),
        stdout: "pipe",
        stderr: "ignore",
        maxBuffer: MAX_ANSWER,
        // A group of its own, so that Cerbos ends with it.
        detached: true,
      },
    );
    const stop = () => {
      try {
        process.kill(-program.pid, "SIGKILL");
      } catch {
        // It ended by itself.
      }
    };
    const timer = setTimeout(stop, around.milliseconds ?? LANES[LANE[name]].milliseconds);
    signal?.addEventListener("abort", stop);
    try {
      const [out] = await Promise.all([new Response(program.stdout).text(), program.exited]);
      if (program.signalCode || program.exitCode !== 0)
        return JSON.stringify({ refused: TOO_LONG });
      const { answer, failed, invalid } = JSON.parse(out) as {
        answer?: object;
        failed?: string;
        invalid?: true;
      };
      if (invalid) throw new Rejected(400, "invalid_request");
      if (!answer) throw Object.assign(new Error(), { name: failed ?? "unknown" });
      return JSON.stringify(answer);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", stop);
      stop();
    }
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

export function jobs(around: Around) {
  const lanes = { quick: gate(LANES.quick), slow: gate(LANES.slow) };
  const people = { quick: counter(), slow: counter() };
  return {
    /** Before anything of a request is read, because that takes memory too. */
    hold: (name: Work, who: string) => people[LANE[name]](who),
    /** The answer as JSON. The request is read only there. */
    perform: (name: Work, request: string, signal?: AbortSignal) =>
      lanes[LANE[name]](() => run(name, request, around, signal), signal),
  };
}
