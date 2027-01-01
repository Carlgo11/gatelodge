// Runs every landed suite. Fails if any suite fails.
// Lanes run side by side. Suites within one lane take turns, because every stack at once would use
// up the networks Docker offers by default. The longest come first, because lanes may have to wait. On
// a small or busy computer, --stacks=2 lets only two lanes use Docker at once. It runs the same suites.
const option = Bun.argv[2] ?? "--stacks=8";
const stacks = Number(/^--stacks=([1-9])$/.exec(option)?.[1]);
if (!stacks || Bun.argv.length > 3) throw new Error("usage: verify.ts [--stacks=1..9]");
const lanes = [
  ["test:ssoctl everyday"],
  ["test:ssoctl others"],
  ["test:ssoctl recover"],
  ["test:chart upgrade"],
  ["test:chart restore"],
  ["test:chart renew", "test:render", "test:chart replace"],
  ["test:chart ca"],
  ["check"],
  ["test:unit"],
  ["test:policy", "test:cerbos"],
  ["test:db"],
  ["test:integration", "test:restore", "test:evaluate"],
  ["test:e2e"],
  ["test:login", "test:sso", "test:keys", "test:workspace"],
  ["audit"],
];
const images = new Set(
  (
    await Promise.all(
      ["deploy/dev/compose.yml", "tests/e2e/Dockerfile", "tests/chart/cluster.ts"].map((path) =>
        Bun.file(path).text(),
      ),
    )
  )
    .join("\n")
    .match(/[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}/g),
);
console.log(
  `bun ${Bun.version}\n${[...images].map((i) => i.replace(/(@sha256:.{12}).*/, "$1")).join("\n")}`,
);

// Suites remove their own containers, so pass the signal on and wait for them.
let stopping = false;
const running = new Set<Bun.Subprocess>();
for (const signal of ["SIGINT", "SIGTERM"] as const)
  process.on(signal, () => {
    stopping = true;
    for (const child of running) child.kill(signal);
  });

async function run(suite: string) {
  if (stopping) return { suite, code: 1, output: "not started" };
  const command = suite === "audit" ? ["bun", "audit"] : ["bun", "run", ...suite.split(" ")];
  const child = Bun.spawn(command, { stdout: "pipe", stderr: "pipe" });
  running.add(child);
  const [stdout, stderr, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  running.delete(child);
  return { suite, code, output: `${stdout}${stderr}`.trim() };
}
const NO_STACK = ["check", "test:unit", "audit"];
let free = stacks;
const waiting: (() => void)[] = [];
const finished = await Promise.all(
  lanes.map(async (lane) => {
    const docker = !lane.every((suite) => NO_STACK.includes(suite));
    if (docker && --free < 0) await new Promise<void>((resolve) => waiting.push(resolve));
    const done = [];
    for (const suite of lane) done.push(await run(suite));
    if (docker) {
      free++;
      waiting.shift()?.();
    }
    return done;
  }),
);
const results = finished.flat();
for (const { suite, code, output } of results)
  console.log(`\n=== ${suite}: ${code === 0 ? "passed" : `FAILED (${code})`}\n${output}`);
const failed = results.filter((r) => r.code !== 0).map((r) => r.suite);
console.log(failed.length ? `\nFAILED: ${failed.join(", ")}` : "\nAll landed suites passed");
process.exit(failed.length ? 1 : 0);

export {};
