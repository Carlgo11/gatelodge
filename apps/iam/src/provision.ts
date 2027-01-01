// Registers the configured clients at the issuer. Run it as a job with the provisioning certificate,
// which can do nothing else there. Safe to repeat.
import { join } from "node:path";
import { z } from "zod";
import { type Config, loadConfig, relyingParties, workloadTls } from "./config.ts";
import type { ApplicationState } from "./operator-answers.ts";

/** Everything that decides what a client may do. Compared after writing, so drift is an error. */
const profile = (client: ReturnType<typeof relyingParties>[number]) => ({
  client_id: client.clientId,
  redirect_uris: [...client.callbacks],
  grant_types: ["authorization_code"],
  response_types: ["code"],
  scope: "openid",
  audience: [],
  token_endpoint_auth_method: "client_secret_basic",
  // Our consent answer decides every time.
  skip_consent: false,
});
const stored = z.object({ client_id: z.string() }).loose();

type Call = (method: string, path: string, body?: object) => Promise<Response>;

/** Concerns one application only, so the others are registered all the same. */
export class MissingSecret extends Error {
  override readonly name = "MissingSecret";
}
interface Provisioned {
  registered: string[];
  /** Those without a usable secret, and why. The issuer keeps what it had for them. */
  refused: string[];
  /** The same for disabled applications, which need none until they are enabled. */
  waiting: string[];
  /** Clients of removed applications that the issuer still has. */
  removed: string[];
  /** Clients the issuer has that the configuration does not. */
  strangers: string[];
}

export async function provisionClients(
  config: Config,
  secretOf: (clientId: string) => Promise<string>,
  call: Call,
): Promise<Provisioned> {
  const expectOk = async (response: Response, what: string) => {
    if (!response.ok) throw new Error(`${what} answered ${response.status}`);
    return response.json();
  };
  const clients = relyingParties(config);
  const registered: string[] = [];
  const refused: string[] = [];
  const waiting: string[] = [];
  const inState = (state: ApplicationState) =>
    config.clients.filter((client) => client.state === state).map(({ clientId }) => clientId);
  const disabled = inState("disabled");
  for (const client of clients) {
    const secret = await secretOf(client.clientId).catch((error) => {
      if (!(error instanceof MissingSecret)) throw error;
      const list = disabled.includes(client.clientId) ? waiting : refused;
      list.push(`${client.clientId}: ${error.message}`);
    });
    if (!secret) continue;
    const wanted = profile(client);
    const body = { ...wanted, client_secret: secret };
    const path = `/admin/clients/${encodeURIComponent(client.clientId)}`;
    const known = await call("GET", path);
    const write =
      known.status === 404 ? call("POST", "/admin/clients", body) : call("PUT", path, body);
    await expectOk(await write, `writing ${client.clientId}`);
    const written = stored.parse(await expectOk(await call("GET", path), client.clientId));
    for (const [field, value] of Object.entries(wanted))
      if (!Bun.deepEquals(written[field] ?? (field === "skip_consent" ? false : null), value))
        throw new Error(`${client.clientId}: the issuer stored another ${field}`);
    registered.push(client.clientId);
  }
  const all = z.array(stored).parse(await expectOk(await call("GET", "/admin/clients"), "list"));
  const expected = new Set(clients.map((client) => client.clientId));
  const others = all.map((client) => client.client_id).filter((id) => !expected.has(id));
  const gone = inState("removed");
  return {
    registered,
    refused,
    waiting,
    removed: others.filter((id) => gone.includes(id)),
    strangers: others.filter((id) => !gone.includes(id)),
  };
}

if (import.meta.main) {
  const { SSO_CONFIG, SSO_PROVISIONER_CERTIFICATE, SSO_PROVISIONER_KEY, SSO_CLIENT_SECRETS } =
    process.env;
  if (!SSO_CONFIG || !SSO_PROVISIONER_CERTIFICATE || !SSO_PROVISIONER_KEY || !SSO_CLIENT_SECRETS)
    throw new Error(
      "Set SSO_CONFIG, SSO_PROVISIONER_CERTIFICATE, SSO_PROVISIONER_KEY and SSO_CLIENT_SECRETS",
    );
  const config = await loadConfig(SSO_CONFIG);
  const tls = await workloadTls(config, {
    certificateFile: SSO_PROVISIONER_CERTIFICATE,
    keyFile: SSO_PROVISIONER_KEY,
  });
  const call: Call = (method, path, body) =>
    fetch(`${config.issuerAdmin.origin}${path}`, {
      method,
      tls,
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
      ...(body
        ? { headers: { "content-type": "application/json" }, body: JSON.stringify(body) }
        : {}),
    });
  const secretOf = async (clientId: string) => {
    const file = Bun.file(join(SSO_CLIENT_SECRETS, clientId));
    const secret = (await file.exists()) ? (await file.text()).trim() : "";
    if (secret === "") throw new MissingSecret("no client secret");
    if (secret.length < 32) throw new MissingSecret("the client secret is too short");
    return secret;
  };
  const found = await provisionClients(config, secretOf, call);
  const { registered, refused, waiting, removed, strangers } = found;
  console.log(`Registered at the issuer: ${registered.join(", ") || "none"}`);
  if (waiting.length > 0) console.log(`Disabled, and not registered: ${waiting.join("; ")}`);
  // It can do nothing without IAM, and this identity cannot delete it.
  if (removed.length > 0)
    console.log(`Removed in the settings, but still at the issuer: ${removed.join(", ")}`);
  if (refused.length > 0) {
    console.error(
      `Left out: ${refused.join("; ")}. In Kubernetes, the Secret that secrets.clients names needs a key for each client ID. Add it and upgrade again.`,
    );
    process.exitCode = 1;
  }
  if (strangers.length > 0) {
    // Removal is a decision for a person. This identity cannot delete.
    console.error(`The issuer also has clients that are not configured: ${strangers.join(", ")}`);
    process.exitCode = 1;
  }
}
