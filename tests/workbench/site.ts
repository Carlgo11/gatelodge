/**
 * The real page and the real Cerbos, for the browser tests. Only the sign-in is a stand-in, in this
 * file and not in the program. The sign-in suite uses the page with the real issuer.
 */
import { tmpdir } from "node:os";
import { join } from "node:path";
import { brandingSchema, loadBrand } from "../../apps/iam/src/web/branding.ts";
import { createWorkspace } from "../../apps/workbench/src/app.ts";
import { catalog } from "../../apps/workbench/test/made-up.ts";
import { image } from "../cerbos/image.ts";

const root = join(import.meta.dir, "../..");
const bundle = await Bun.build({
  entrypoints: [join(root, "apps/workbench/src/web/client.ts")],
  target: "browser",
});
const folder = tmpdir();
const user = `${process.getuid?.()}:${process.getgid?.()}`;
const isolated = ["--network", "none", "--user", user, "-v", `${folder}:${folder}:ro`];

/** A little over an hour later, for everyone who signed in before. */
let ahead = 0;
const app = createWorkspace({
  brand: await loadBrand(brandingSchema.parse({})),
  catalog,
  script: (await bundle.outputs[0]?.text()) ?? "",
  clock: () => Date.now() + ahead,
  log: () => {},
  limits: { command: ["docker", "run", "--rm", ...isolated, image], milliseconds: 60_000 },
  party: {
    begin: async () => ({ url: "/auth/callback?code=x", transaction: {} }),
    finish: async () => ({ subject: "someone", reference: "r".repeat(43) }),
  } as never,
});
const server = Bun.serve({
  hostname: "127.0.0.1",
  port: Number(process.env.PORT ?? 0),
  idleTimeout: 120,
  fetch: (request) => {
    if (new URL(request.url).pathname === "/test/later") {
      ahead += 61 * 60_000;
      return new Response("ok");
    }
    return app.fetch(request, { peer: "127.0.0.1" });
  },
});
console.log(`http://localhost:${server.port}`);
