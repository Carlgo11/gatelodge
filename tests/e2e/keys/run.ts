// Rotates the real issuer's signing keys under running sessions, and recovers an owner without it.
// Everything is done to the issuer from inside its own container, so no proxy lets anyone do more.
import { compose, composeCommand, run, type Stack, withStack } from "../../integration/stack.ts";
import { must, openExchange, prepare, runWithSteps } from "../steps.ts";
import { codeFrom, inTerminal } from "../terminal.ts";

const options = {
  files: [
    "deploy/dev/compose.demo.yml",
    "tests/e2e/sso/compose.sso.yml",
    "tests/e2e/keys/compose.keys.yml",
  ],
  services: ["edge", "demo", "keys"],
};
const SET = "hydra.openid.id-token";
type Key = { kid: string; d?: string } & Record<string, unknown>;

/** The issuer's own command in its own container, over its loopback. */
async function hydra(stack: Stack, args: string[], input?: string) {
  const where = ["-e", "http://127.0.0.1:4445", "--format", "json"];
  const { command, env } = composeCommand(stack, "exec", "-T", "hydra", "hydra", ...args, ...where);
  return must(run(command, env, input), `hydra ${args.slice(0, 3).join(" ")}`);
}
/** The command prints a set of one key as that key alone. */
async function keysIn(stack: Stack, set: string): Promise<Key[]> {
  const found = JSON.parse(await hydra(stack, ["get", "jwk", set]));
  return found.keys ?? [found];
}

/** What the browser test asks for, step by step. */
function steps(stack: Stack): Record<string, (detail: string) => Promise<string>> {
  let next: Key | undefined;
  const add = (key: Key) =>
    hydra(stack, ["import", "jwk", SET, "--alg", "RS256"], JSON.stringify(key));
  const quietly = async (work: Promise<unknown>) => {
    await work;
    return "";
  };
  // Only the recovery code is for the browser. Key material stays here.
  return {
    create: () => quietly(hydra(stack, ["create", "jwk", SET, "--alg", "RS256", "--public"])),
    async publish() {
      await hydra(stack, ["create", "jwk", "next", "--alg", "RS256", "--public"]);
      [next] = await keysIn(stack, "next");
      await hydra(stack, ["delete", "jwk", "next"]);
      if (!next?.d) throw new Error("the issuer gave no private key");
      const { kty, n, e, alg, use, kid } = next;
      return quietly(add({ kty, n, e, alg, use, kid }));
    },
    async activate() {
      if (!next) throw new Error("nothing was published");
      return quietly(add(next));
    },
    async "delete-old"() {
      // The command deletes whole sets only, so single keys take a request beside the issuer.
      const old = (await keysIn(stack, SET)).filter((key) => key.kid !== next?.kid);
      if (old.length !== 2) throw new Error(`expected two old keys, found ${old.length}`);
      for (const { kid } of old) {
        const url = `http://127.0.0.1:4445/admin/keys/${SET}/${kid}`;
        const curl = ["curl", "-fsS", "-X", "DELETE", url];
        await must(compose(stack, "exec", "-T", "hydra-admin-proxy", ...curl), "deleting a key");
      }
      return "";
    },
    "stop-issuer": () =>
      must(compose(stack, "stop", "keys", "hydra-admin-proxy", "hydra"), "stopping the issuer"),
    async recover(email) {
      const { command, env } = composeCommand(stack, "run", "--rm", "operator", "recover-owner");
      const reason = "Drill with the issuer stopped";
      return codeFrom((await inTerminal(command, [email, reason, email], env)).screen);
    },
    async "start-issuer"() {
      await must(compose(stack, "start", "hydra"), "starting the issuer");
      const proxy = ["up", "-d", "--wait", "--force-recreate", "--no-deps", "hydra-admin-proxy"];
      return must(compose(stack, ...proxy), "starting its proxy");
    },
  };
}

const code = await withStack(options, async (stack) => {
  const exchange = await openExchange(stack);
  await prepare(stack, exchange);

  const suite = ["bun", "test", "--timeout", "30000", "./tests/e2e/keys/rotation.ts"];
  const protocol = await compose(stack, "exec", "-T", "keys", ...suite);
  console.log(protocol.stdout, protocol.stderr);
  if (protocol.code !== 0) return protocol.code;
  // Leave one key, as in a new installation.
  await hydra(stack, ["delete", "jwk", SET]);
  await hydra(stack, ["create", "jwk", SET, "--alg", "RS256", "--public"]);

  return runWithSteps(stack, exchange, "keys/rotation", steps(stack));
});
process.exit(code);
