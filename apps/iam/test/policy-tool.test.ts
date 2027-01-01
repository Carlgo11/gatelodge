import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const REVISION = `office_1_${"a".repeat(64)}`;
let folder = "";
let applications = "";
/** The answers of a policy service with this revision, by application and whether there is a grant. */
let decide: (application: string, granted: boolean) => boolean;
const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch: async (request) => {
    const { requestId, principal, resources } = await request.json();
    const [{ resource }] = resources;
    const allowed = decide(resource.attr.application, principal.attr.actionsHere.includes("open"));
    return Response.json({
      requestId,
      results: [
        {
          resource: { ...resource, attr: undefined },
          actions: { open: allowed ? "EFFECT_ALLOW" : "EFFECT_DENY" },
          meta: { actions: { open: { matchedPolicy: `resource.application.v${REVISION}` } } },
        },
      ],
    });
  },
});
beforeAll(async () => {
  folder = await mkdtemp(join(tmpdir(), "tool-"));
  applications = join(folder, "applications.json");
  const app = (clientId: string) => ({ clientId, resources: [], actions: {} });
  await Bun.write(applications, JSON.stringify([app("admin"), app("demo")]));
});
afterAll(async () => {
  await server.stop(true);
  await rm(folder, { recursive: true });
});

async function tool(...args: string[]) {
  const child = Bun.spawn(["bun", join(import.meta.dir, "../src/policy-tool.ts"), ...args], {
    env: { PATH: process.env.PATH ?? "" },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [out, err, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  return { out, err, code };
}
const ORIGIN = `http://127.0.0.1:${server.port}`;
const ask = () => tool("ask", ORIGIN, REVISION, applications, "Europe/Stockholm");

test("PV8 the command asks a policy service, and succeeds only if what must hold does", async () => {
  decide = (_, granted) => granted;
  expect(await ask()).toEqual({
    out: `May an owner open the portal: yes
May someone with a grant open an application: yes
Is someone without a grant refused: yes
Policies ${REVISION} answer as expected
`,
    err: "",
    code: 0,
  });
  // What the recovery policies do.
  decide = (application, granted) => granted && application === "admin";
  const recovery = await ask();
  expect(recovery.code).toBe(0);
  expect(recovery.out).toContain("open an application: no\n");
  expect(recovery.err).toStartWith("Warning: ");
  expect(recovery.out).toEndWith(
    `Policies ${REVISION} do what must hold, but refuse someone with a grant. That can be right\n`,
  );

  decide = () => false;
  const closed = await ask();
  expect([closed.code, closed.out.includes("as expected")]).toEqual([1, false]);
  expect(closed.err).toContain("do not answer as they should");
  expect(closed.err).toContain("An owner can't open the portal");
  decide = () => true;
  const lax = await ask();
  expect([lax.code, lax.out]).toEqual([1, expect.stringContaining("grant refused: no\n")]);
});

test("PV8 the command explains how it is used, and needs a configuration to ask by itself", async () => {
  const usage = await tool("ask", "one");
  expect(usage.code).toBe(2);
  expect(usage.err).toContain("  ask\n  ask ORIGIN REVISION APPLICATIONS [TIMEZONE]");
  const nowhere = await tool("ask", ORIGIN, REVISION, applications, "Nowhere/City");
  expect([nowhere.code, nowhere.err]).toEqual([1, expect.stringContaining("Nowhere/City")]);
  const alone = await tool("ask");
  expect(alone).toMatchObject({ code: 1, err: expect.stringContaining("SSO_CONFIG") });
});
