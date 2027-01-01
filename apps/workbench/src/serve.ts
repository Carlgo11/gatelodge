import { z } from "zod";
import { relyingParty } from "../../demo/src/relying-party.ts";
import { parseCatalog } from "../../iam/src/policy-catalog.ts";
import { brandingSchema, loadBrand } from "../../iam/src/web/branding.ts";
import { createWorkspace } from "./app.ts";
import { MOST } from "./requests.ts";
import { CERBOS } from "./simulate.ts";

const https = z.url({ protocol: /^https$/ });
const file = z.string().startsWith("/");
const schema = z.strictObject({
  origin: https,
  issuer: https,
  clientId: z.string().min(1),
  clientSecretFile: file,
  /** Written by "policy-tool catalog". */
  catalogFile: file,
  branding: brandingSchema.prefault({}),
});

export async function serve(path: string): Promise<void> {
  const config = schema.parse(await Bun.file(path).json());
  const entrypoints = [Bun.fileURLToPath(new URL("web/client.ts", import.meta.url))];
  const bundle = await Bun.build({ entrypoints, target: "browser", minify: true });
  const script = await bundle.outputs[0]?.text();
  if (!script) throw new Error("The browser script could not be built");
  const log = (line: object) => console.log(JSON.stringify(line));
  const app = createWorkspace({
    brand: await loadBrand(config.branding),
    origin: new URL(config.origin).origin,
    catalog: parseCatalog(await Bun.file(config.catalogFile).text()),
    script,
    clock: Date.now,
    log,
    limits: CERBOS,
    party: relyingParty({
      issuer: config.issuer,
      clientId: config.clientId,
      clientSecret: (await Bun.file(config.clientSecretFile).text()).trim(),
      callback: `${new URL(config.origin).origin}/auth/callback`,
    }),
  });
  Bun.serve({
    port: 3000,
    development: false,
    maxRequestBodySize: 2 * MOST.request,
    // A simulation can take its full time, and another one before it.
    idleTimeout: 120,
    fetch: (request, server) =>
      app.fetch(request, { peer: server.requestIP(request)?.address ?? "" }),
  });
  log({ started: true });
}
