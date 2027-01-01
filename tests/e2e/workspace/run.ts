// The policy workspace in its image, with the real login service, issuer, Cerbos and a browser.
import { chmod, copyFile, mkdir, readdir } from "node:fs/promises";
import { join } from "node:path";
import { describeCatalog } from "../../../apps/iam/src/policy-catalog.ts";
import { SOURCES } from "../../../apps/iam/test/conditions.ts";
import { compose, ROOT, withStack } from "../../integration/stack.ts";

const options = {
  files: [
    "deploy/dev/compose.demo.yml",
    "tests/e2e/sso/compose.sso.yml",
    "tests/e2e/workspace/compose.workspace.yml",
  ],
  services: ["edge"],
};
const code = await withStack(
  {
    ...options,
    async prepare(stack) {
      const put = (name: string, text: string) => Bun.write(join(stack.generated, name), text);
      const edge = await Bun.file(join(ROOT, "deploy/dev/nginx/edge-demo.conf")).text();
      await put(
        "edge-workspace.conf",
        edge.replace("client_max_body_size 16k", "client_max_body_size 2m"),
      );
      const applications = ["demo", "other"].map((clientId) => ({
        clientId,
        resources: [{ kind: "project", key: clientId === "demo" ? "staging" : "elsewhere" }],
        actions: { project: ["read", "deploy"] },
      }));
      await put("catalog.json", describeCatalog(applications, SOURCES, "UTC"));
      const config = {
        origin: "https://other.example.test",
        issuer: "https://issuer.example.test",
        clientId: "other",
        clientSecretFile: "/run/workspace/client-secret",
        catalogFile: "/run/workspace/catalog.json",
      };
      await put("workspace.json", JSON.stringify(config));
    },
  },
  async (stack) => {
    const exchange = join(stack.generated, "exchange");
    await mkdir(exchange);
    await chmod(exchange, 0o777);
    const must = async (...args: string[]) => {
      const result = await compose(stack, ...args);
      if (result.code !== 0)
        throw new Error(`${args.join(" ")} failed: ${result.stderr.slice(-1500)}`);
      return result.stdout;
    };
    await must("run", "--rm", "-T", "operator", "register-applications");
    await must("run", "--rm", "-T", "provision");
    await must("up", "-d", "--build", "--wait", "other");
    await must("--profile", "tools", "up", "-d", "steward");
    for (let i = 0; !(await readdir(exchange)).includes("ready"); i++) {
      if (i > 200) throw new Error((await compose(stack, "logs", "steward")).stdout);
      await Bun.sleep(100);
    }
    const tests = await compose(
      stack,
      ...["run", "--rm", "-T", "browser", "--workers=2", "workspace/workspace"],
      ...process.argv.slice(2),
    );
    console.log(tests.stdout);
    if (process.env.SHOTS) {
      await mkdir(process.env.SHOTS, { recursive: true });
      for (const file of (await readdir(exchange)).filter((name) => name.endsWith(".png")))
        await copyFile(join(exchange, file), join(process.env.SHOTS, file));
    }
    const log = await must("logs", "--no-color", "other");
    if (tests.code !== 0) console.error(tests.stderr.slice(-1500), log.slice(-3000));
    // P3-6: the tests type this into drafts. It is in no log and on no disk.
    for (const leak of [/canary/, /code=/, /eyJ[A-Za-z0-9_-]{10}/, /ory_/])
      if (leak.test(log)) throw new Error(`P3-6: ${leak} reached the log`);
    if (!log.includes('"route":"/api/change"'))
      throw new Error("P3-6: the log is not the right one");
    const left = await must(
      "exec",
      "-T",
      "other",
      "bun",
      "-e",
      "console.log((await require('fs/promises').readdir('/tmp')).join())",
    );
    if (left.includes("workbench-")) throw new Error(`P3-6: a draft stayed on the disk: ${left}`);
    return tests.code;
  },
);
process.exit(code);
