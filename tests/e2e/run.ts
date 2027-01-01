// Starts a disposable stack with the probe fixture and drives it with a containerized browser.
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { compose, withStack } from "../integration/stack.ts";

const options = {
  files: ["tests/e2e/compose.e2e.yml"],
  services: ["edge", "hydra-admin-proxy", "fixture"],
};
const code = await withStack(options, async (stack) => {
  const secret = (await Bun.file(join(stack.generated, "secrets/demo-client")).text()).trim();
  const client = {
    client_id: "demo",
    client_secret: secret,
    redirect_uris: ["https://demo.example.test/callback"],
    grant_types: ["authorization_code"],
    response_types: ["code"],
    scope: "openid",
    token_endpoint_auth_method: "client_secret_basic",
  };
  const curl =
    "run --rm -T register-client curl -sS -o /dev/null -w %{http_code} --cacert /tls/ca.pem --cert /tls/hydra-provisioner.pem --key /tls/hydra-provisioner.key";
  const created = await compose(
    stack,
    ...curl.split(" "),
    "-H",
    "content-type: application/json",
    "-d",
    JSON.stringify(client),
    "https://hydra-admin.internal:8445/admin/clients",
  );
  if (created.stdout !== "201") throw new Error(`client provisioning returned ${created.stdout}`);
  const tests = await compose(
    stack,
    "run",
    "--rm",
    "-T",
    "browser",
    "compatibility",
    ...process.argv.slice(2),
  );
  console.log(tests.stdout);
  if (tests.code === 0 && process.argv.length === 2) {
    // Again with login requests that live for seconds, to see what happens to late ones.
    const settings = join(stack.generated, "hydra.yml");
    const text = await Bun.file(settings).text();
    const short = text.replace("login_consent_request: 10m", "login_consent_request: 6s");
    if (short === text) throw new Error("the request lifetime was not found");
    // In place, because the container has this very file mounted.
    await writeFile(settings, short);
    await compose(stack, "restart", "hydra");
    const proxy = ["up", "-d", "--wait", "--force-recreate", "--no-deps", "hydra-admin-proxy"];
    const restarted = await compose(stack, ...proxy);
    if (restarted.code !== 0) throw new Error(`Hydra did not return: ${restarted.stderr}`);
    const late = await compose(stack, "run", "--rm", "-T", "browser", "expiry");
    console.log(late.stdout);
    if (late.code !== 0) return late.code;
  }
  if (tests.code !== 0) {
    console.error(tests.stderr.slice(-3000));
    console.error((await compose(stack, "logs", "--no-color", "--tail", "40", "fixture")).stdout);
  }
  return tests.code;
});
process.exit(code);
