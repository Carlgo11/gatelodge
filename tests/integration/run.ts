// Starts one disposable stack, runs the integration suite against it and tears it down.
import { ROOT, type Stack, track, withStack } from "./stack.ts";

const options = {
  files: ["tests/integration/compose.test.yml"],
  services: ["edge", "hydra-admin-proxy", "pdp-proxy", "intruder", "neighbor", "insider"],
};
const command = ["bun", "test", "--timeout", "30000"];
const code = await withStack(options, async (stack) => {
  let code = await suite(stack, [...command, "--concurrent", "./tests/integration"]);
  // These stop the policy service or replace its files, so they run alone after everything else.
  for (const file of ["outage", "recovery"])
    code = (await suite(stack, [...command, `./tests/integration/${file}.serial.ts`])) || code;
  return code;
});
function suite(stack: Stack, command: string[]) {
  const child = Bun.spawn(command, {
    cwd: ROOT,
    env: { ...process.env, SSO_STACK: JSON.stringify(stack) },
    stdio: ["ignore", "inherit", "inherit"],
  });
  return track(child).exited;
}
process.exit(code);
