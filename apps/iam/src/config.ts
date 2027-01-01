import { X509Certificate } from "node:crypto";
import { isIP } from "node:net";
import { z } from "zod";
import type { MethodId } from "./authentication.ts";
import { APPLICATION_STATES, type ApplicationState } from "./operator-answers.ts";
import { iconSchema } from "./web/app-icons.ts";
import { brandingSchema } from "./web/branding.ts";

/** Messages name the offending field only. Values may contain secrets. */
class ConfigError extends Error {
  override readonly name = "ConfigError";
}

const HOST = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;
const HOSTNAME = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

/** An https URL already in canonical form, on a DNS name, without credentials, query or fragment. */
function httpsUrl(value: string): URL | null {
  const url = URL.parse(value);
  if (url?.protocol !== "https:" || !HOSTNAME.test(url.hostname) || isIP(url.hostname)) return null;
  if (url.username || url.password || /[?#*\\]/.test(value)) return null;
  return value === url.href || value === url.origin ? url : null;
}

const origin = z
  .string()
  .refine((v) => httpsUrl(v)?.origin === v, "must be a canonical https origin");
const callback = z.string().refine((v) => httpsUrl(v) !== null, "must be an exact https URL");
const absolutePath = z.string().regex(/^\/[^\0]*$/, "must be an absolute path");
const identifier = z.string().regex(/^[a-z0-9][a-z0-9._-]{0,127}$/i, "must be a plain identifier");

/** Workload names the deployment itself uses. A client must never hold one. */
const RESERVED = [
  "iam",
  "edge",
  "pdp",
  "hydra-admin",
  "hydra-provisioner",
  "revocation-worker",
  "metrics-reader",
];
// Lowercase only, because some proxies compare certificate names without regard to case.
const serviceIdentity = z
  .string()
  .regex(/^[a-z0-9][a-z0-9-]{0,62}$/, "must be a lowercase identifier")
  .refine((v) => !RESERVED.includes(v), "is reserved for infrastructure");
const databaseHost = z
  .string()
  .refine((v) => isIP(v) !== 0 || HOST.test(v), "must be a host name or IP address");

/** Never in `clients`, so nothing that speaks for an application can speak for the portal. */
export const PORTAL_CLIENT = "admin";
const unique = (values: string[]) => new Set(values).size === values.length;

const schema = z
  .strictObject({
    issuer: origin,
    loginOrigin: origin,
    adminOrigin: origin,
    rpId: z.string(),
    trustedProxies: z.array(z.string().refine((v) => isIP(v) !== 0, "must be an exact IP address")),
    trustRoots: z.array(absolutePath).min(1),
    /** Any text. Only the version in the files is accepted, and a slip here must not stop sign-in. */
    policyVersion: z.string().min(1),
    // Verified against trustRoots. The certificate names this service to the policy proxy.
    policyService: z.strictObject({
      origin,
      certificateFile: absolutePath,
      keyFile: absolutePath,
      /** The deployed policy files, read once for their digest. */
      policies: absolutePath,
      /** The reviewed catalog of applications. Policies may use only the names in it. */
      applications: absolutePath.optional(),
    }),
    /** The issuer's private admin interface. The certificate allows login and consent only. */
    issuerAdmin: z.strictObject({
      origin,
      certificateFile: absolutePath,
      keyFile: absolutePath,
    }),
    /** Limits of the SSO session itself. Each application has its own, set at registration. */
    sessions: z
      .strictObject({
        absoluteMinutes: z.int().min(5).max(1440),
        idleMinutes: z.int().min(1).max(1440),
      })
      .refine((v) => v.idleMinutes <= v.absoluteMinutes, "idle must not exceed absolute")
      .default({ absoluteMinutes: 480, idleMinutes: 30 }),
    /** How the sign-in pages look. Every part is optional. */
    branding: brandingSchema.prefault({}),
    /** Where the organization is, for policies that weigh the time of day. */
    timeZone: z
      .string()
      .refine((zone) => {
        try {
          return Boolean(new Intl.DateTimeFormat("en", { timeZone: zone }));
        } catch {
          return false;
        }
      }, "must be a time zone such as Europe/Stockholm")
      .default("UTC"),
    /** Turns on signing in with a password and an authenticator app. The key seals their secrets. */
    passwords: z.strictObject({ keyFile: absolutePath }).optional(),
    /** Turns on the administration portal on adminOrigin. It signs in like any other application. */
    portal: z
      .strictObject({
        clientSecretFile: absolutePath,
        /** The issuer's token endpoint and public metadata over the private network. */
        issuerOrigin: origin,
      })
      .optional(),
    /** Calls one application may make to the private API each minute. Every decision is recorded. */
    checksPerMinute: z.int().min(60).max(1_000_000).default(3000),
    /** Offers numbers for a monitoring system to the proxy beside this service. */
    metrics: z.boolean().default(false),
    database: z.strictObject({
      host: databaseHost,
      port: z.int().min(1).max(65535),
      name: identifier,
      user: identifier,
      passwordFile: absolutePath,
      // Plaintext is only for a database on the same host and must be chosen explicitly.
      tls: z.discriminatedUnion("mode", [
        z.strictObject({ mode: z.literal("verify"), caFile: absolutePath }),
        z.strictObject({ mode: z.literal("local-plaintext") }),
      ]),
    }),
    clients: z.array(
      z.strictObject({
        clientId: identifier,
        serviceIdentity,
        /** Only an enabled one works, and only if the database agrees. A removed one keeps its names. */
        state: z.enum(APPLICATION_STATES).default("enabled"),
        /** Only a removed one can do without. */
        callbacks: z.array(callback).default([]),
        /** Where the browser returns after a passkey check for one operation. */
        confirmed: callback.optional(),
        /** Where people open it from the login site. Without one it is listed, but not linked. */
        launch: callback.optional(),
        /** Left out of My apps. Who may open it stays the same. */
        hidden: z.boolean().optional(),
        icon: iconSchema.optional(),
      }),
    ),
  })
  .superRefine((config, ctx) => {
    const fail = (path: string | (string | number)[], message: string) =>
      ctx.addIssue({ code: "custom", path: [path].flat(), message });
    const hostOf = (value: string) => httpsUrl(value)?.hostname ?? value;
    const issuer = hostOf(config.issuer);
    const login = hostOf(config.loginOrigin);
    const admin = hostOf(config.adminOrigin);
    const below = (host: string) => host.endsWith(`.${config.rpId}`);
    if (config.rpId !== login) fail("rpId", "must equal the login host");
    if (!unique([issuer, login, admin]))
      fail("loginOrigin", "issuer, login and admin need separate hosts");
    // A page below the RP ID could start ceremonies for it. Public suffixes are not detected here.
    if (below(issuer) || below(admin))
      fail("rpId", "must not be a parent of another configured host");
    const earlier = {
      clientId: new Set<string>(),
      serviceIdentity: new Set<string>(),
      callbacks: new Set<string>(),
    };
    for (const [index, client] of config.clients.entries()) {
      const wrong = (field: string, message: string) => fail(["clients", index, field], message);
      const removed = client.state === "removed";
      // The addresses of a removed one may belong to its successor. Its certificate may still be valid.
      const names = ["clientId", "serviceIdentity"] as const;
      for (const field of removed ? names : [...names, "callbacks" as const])
        for (const value of [client[field]].flat()) {
          if (earlier[field].has(value))
            wrong(field, `duplicate ${field === "callbacks" ? "callback" : field}`);
          earlier[field].add(value);
        }
      if (client.clientId === PORTAL_CLIENT)
        wrong("clientId", "the portal has a setting of its own");
      if (removed) continue;
      if (client.callbacks.length === 0) wrong("callbacks", "needs at least one address");
      const hosts = client.callbacks.map(hostOf);
      if (hosts.some(below)) wrong("callbacks", "must not be below the login host");
      if (hosts.some((host) => host === issuer || host === login))
        wrong("callbacks", "callback on the issuer or login host");
      if (hosts.includes(admin)) wrong("callbacks", "callback on the admin host");
      const { confirmed, launch, callbacks: own } = client;
      for (const [name, address] of Object.entries({ confirmed, launch }))
        if (address && !own.some((uri) => httpsUrl(uri)?.host === httpsUrl(address)?.host))
          wrong(name, "must be on the host of one of its callbacks");
    }
  });

type DeepReadonly<T> = T extends object ? { readonly [K in keyof T]: DeepReadonly<T[K]> } : T;
export type Config = DeepReadonly<z.infer<typeof schema>>;

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    Object.values(value).forEach(deepFreeze);
    Object.freeze(value);
  }
  return value;
}

/** What keeps the service from starting, field by field. */
export const configProblems = (input: unknown) => schema.safeParse(input).error?.issues ?? [];
export function parseConfig(input: unknown): Config {
  const result = schema.safeParse(input);
  if (result.success) return deepFreeze(result.data);
  const problems = result.error.issues.map((i) => `${i.path.join(".") || "config"}: ${i.message}`);
  throw new ConfigError(`Invalid configuration. ${problems.join("; ")}`);
}

/** One currently valid CA per file, so nothing in a bundle goes unchecked. */
export function isUsableRoot(pem: string, now = Date.now()): boolean {
  if (pem.match(/-----BEGIN /g)?.length !== 1) return false;
  const certificate = new X509Certificate(pem);
  return (
    certificate.ca &&
    Date.parse(certificate.validFrom) <= now &&
    now < Date.parse(certificate.validTo)
  );
}

/** Reads the file, then checks that every configured trust root is usable. */
export async function loadConfig(path: string): Promise<Config> {
  let input: unknown;
  try {
    input = await Bun.file(path).json();
  } catch {
    throw new ConfigError("Configuration file is missing or is not valid JSON");
  }
  const config = parseConfig(input);
  for (const [index, root] of config.trustRoots.entries()) {
    let usable = false;
    try {
      usable = isUsableRoot(await Bun.file(root).text());
    } catch {
      // Unreadable and malformed files are both unusable roots.
    }
    if (!usable)
      throw new ConfigError(`trustRoots.${index}: must be one readable, currently valid CA`);
  }
  return config;
}

/** The certificate a workload shows on the private network, and the roots it trusts there. */
export async function workloadTls(
  config: Config,
  files: { certificateFile: string; keyFile: string },
) {
  return {
    ca: await Promise.all(config.trustRoots.map((path) => Bun.file(path).text())),
    cert: await Bun.file(files.certificateFile).text(),
    key: await Bun.file(files.keyFile).text(),
  };
}

export function isLoginOrigin(config: Config, origin: string | null): boolean {
  return origin === config.loginOrigin;
}

/**
 * The applications that the settings let in. The database has to agree. The portal is never in
 * `clients` and nothing can turn it off, so it is named here. Everything else needs an entry.
 */
export const openApplications = (config: Pick<Config, "clients">): string[] => [
  PORTAL_CLIENT,
  ...config.clients.filter(({ state }) => state === "enabled").map(({ clientId }) => clientId),
];
export interface Configured {
  clientId: string;
  state: ApplicationState;
}
/** Everything that has to be in the catalog too, removed ones included. */
export const configuredApplications = (
  config: Pick<Config, "clients" | "portal">,
): Configured[] => [
  ...config.clients.map(({ clientId, state }) => ({ clientId, state })),
  ...(config.portal ? [{ clientId: PORTAL_CLIENT, state: "enabled" as const }] : []),
];

/** Everyone who signs people in at the issuer, the portal included. Removed ones are gone. */
export const relyingParties = (config: Config) => [
  ...config.clients
    .filter(({ state }) => state !== "removed")
    .map(({ clientId, callbacks }) => ({ clientId, callbacks })),
  ...(config.portal
    ? [{ clientId: PORTAL_CLIENT, callbacks: [`${config.adminOrigin}/auth/callback`] }]
    : []),
];
export function isRegisteredCallback(config: Config, clientId: string, uri: string): boolean {
  return relyingParties(config).some((c) => c.clientId === clientId && c.callbacks.includes(uri));
}

/** Passkeys always work. Others have to be turned on. */
export const enabledMethods = (config: Pick<Config, "passwords">): MethodId[] =>
  config.passwords ? ["passkey", "password"] : ["passkey"];

type Site = "login" | "admin";
interface RequestSource {
  peerAddress: string;
  host: string | null;
  forwardedHost: string | null;
}

/** Selects a site by configured host. Forwarded values count only from a trusted proxy. */
export function resolveSite(config: Config, source: RequestSource): Site | null {
  const trusted = config.trustedProxies.includes(source.peerAddress.replace(/^::ffff:/, ""));
  const host = trusted && source.forwardedHost !== null ? source.forwardedHost : source.host;
  if (host === new URL(config.loginOrigin).host) return "login";
  if (host === new URL(config.adminOrigin).host) return "admin";
  return null;
}
