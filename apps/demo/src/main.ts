import { z } from "zod";
import { createDemo } from "./app.ts";
import { iamClient } from "./iam.ts";
import { relyingParty } from "./relying-party.ts";

const https = z.url({ protocol: /^https$/ });
const file = z.string().startsWith("/");
const schema = z.strictObject({
  name: z.string().min(1),
  origin: https,
  issuer: https,
  clientId: z.string().min(1),
  clientSecretFile: file,
  projects: z.record(z.string(), z.uuid()),
  /** Where a person confirms a change with a passkey. Without it nothing can be deployed. */
  confirm: https.optional(),
  iam: z.strictObject({
    origin: https,
    caFile: file,
    certificateFile: file,
    keyFile: file,
  }),
});
const path = process.env.DEMO_CONFIG;
if (!path) throw new Error("DEMO_CONFIG must name the configuration file");
const config = schema.parse(await Bun.file(path).json());
const read = async (name: string) => (await Bun.file(name).text()).trim();

const app = createDemo({
  name: config.name,
  origin: config.origin,
  projects: config.projects,
  confirm: config.confirm,
  party: relyingParty({
    issuer: config.issuer,
    clientId: config.clientId,
    clientSecret: await read(config.clientSecretFile),
    callback: `${config.origin}/auth/callback`,
  }),
  iam: iamClient({
    origin: config.iam.origin,
    tls: {
      ca: await read(config.iam.caFile),
      cert: await read(config.iam.certificateFile),
      key: await read(config.iam.keyFile),
    },
  }),
});
Bun.serve({ port: 3000, development: false, maxRequestBodySize: 16 * 1024, fetch: app.fetch });
