// Runs the domain suites against one disposable PostgreSQL. Each test has its own database, so the
// files run side by side, but only so many that they can't use up the connections: each test opens up
// to 31, and compose.db.yml allows 400. What measures time is named *.alone.test.ts and comes last.
import { join } from "node:path";
import { compose, ROOT, withStack } from "../integration/stack.ts";

const options = {
  files: ["tests/db/compose.db.yml"],
  services: ["postgres", "pdp-proxy"],
  migrate: false,
};
const AT_ONCE = Math.min(12, navigator.hardwareConcurrency * 2);
// The longest first, or it would begin when the others are done.
const all = [...new Bun.Glob("tests/db/*.test.ts").scanSync(join(ROOT))].sort(
  (a, b) => Bun.file(join(ROOT, b)).size - Bun.file(join(ROOT, a)).size,
);
const [file, ...extra] = process.argv.slice(2);
const files = file ? [file] : all.map((path) => `./${path}`);
const code = await withStack(options, async (stack) => {
  const alone = files.filter((path) => path.endsWith(".alone.test.ts"));
  let failed = false;
  const lane = (waiting: string[]) => async () => {
    for (let path = waiting.shift(); path; path = waiting.shift()) {
      const run = await compose(stack, "run", "--rm", "-T", "db-tests", path, ...extra);
      console.log(`${run.stdout}${run.stderr}`);
      failed ||= run.code !== 0;
    }
  };
  const together = files.filter((path) => !alone.includes(path));
  await Promise.all(Array.from({ length: AT_ONCE }, lane(together)));
  await lane(alone)();
  return failed ? 1 : 0;
});
process.exit(files.length > 0 ? code : 1);
