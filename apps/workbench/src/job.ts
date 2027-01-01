// One piece of work on one draft. It gets everything on its input, answers once and ends.
import { perform } from "./work.ts";

// Where memory runs out, this is to end, and not the server with everyone's sign-ins.
await Bun.write("/proc/self/oom_score_adj", "1000").catch(() => {});

const { name, given, around } = await Bun.stdin.json();
try {
  await Bun.write(Bun.stdout, JSON.stringify({ answer: await perform(name, given, around) }));
} catch (error) {
  // The message could repeat something of the draft.
  await Bun.write(Bun.stdout, JSON.stringify({ failed: (error as Error)?.name ?? "unknown" }));
}
