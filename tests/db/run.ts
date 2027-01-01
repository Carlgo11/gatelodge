// Runs the domain suites against one disposable PostgreSQL. Each test has its own database, so the
// files run side by side.
import { join } from "node:path";
import { compose, ROOT, withStack } from "../integration/stack.ts";

const options = {
  files: ["tests/db/compose.db.yml"],
  services: ["postgres", "pdp-proxy"],
  migrate: false,
};
const all = [...new Bun.Glob("tests/db/*.test.ts").scanSync(join(ROOT))].sort();
const [file, ...extra] = process.argv.slice(2);
const files = file ? [file] : all.map((path) => `./${path}`);
const code = await withStack(options, async (stack) => {
  const runs = await Promise.all(
    files.map((path) => compose(stack, "run", "--rm", "-T", "db-tests", path, ...extra)),
  );
  for (const { stdout, stderr } of runs) console.log(`${stdout}${stderr}`);
  return runs.some((run) => run.code !== 0) ? 1 : 0;
});
process.exit(files.length > 0 ? code : 1);
