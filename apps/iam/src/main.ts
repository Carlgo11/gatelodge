import { join } from "node:path";
import {
  certificateEnds,
  databaseCa,
  endBy,
  endForNewCertificates,
  readCertificates,
} from "./certificates.ts";
import {
  configuredApplications,
  enabledMethods,
  loadConfig,
  openApplications,
  resolveSite,
  workloadTls,
} from "./config.ts";
import { assertUnprivileged, connectDatabase, dropAmbientDatabaseSettings } from "./database.ts";
import { signOutStates } from "./directory.ts";
import { createInternalApp } from "./internal/app.ts";
import { hydraIssuer } from "./issuer.ts";
import { unfinishedApplications } from "./lifecycle.ts";
import { counted, createMetrics } from "./metrics.ts";
import { requireMatchingKey, Vault } from "./passwords.ts";
import { cerbosEvaluator, noticing } from "./policy.ts";
import { noteAnswer, noteStart } from "./policy-history.ts";
import { askAtStart } from "./policy-questions.ts";
import { NO_POLICIES, startPolicies } from "./policy-start.ts";
import { createPortal } from "./portal/app.ts";
import { portalSignIn, privately } from "./portal/signin.ts";
import { openWithMethods, readEntries } from "./registry.ts";
import { systemRuntime } from "./runtime.ts";
import { selectorsOf } from "./selectors.ts";
import { checkSources } from "./signals.ts";
import { sources } from "./sources.ts";
import { createApp } from "./web/app.ts";
import { loadAppIcons } from "./web/app-icons.ts";
import { loadBrands } from "./web/branding.ts";

const path = process.env.SSO_CONFIG;
if (!path) throw new Error("SSO_CONFIG must name the configuration file");
const config = await loadConfig(path);
const certificates = await readCertificates({
  name: "iam",
  certificate: config.issuerAdmin.certificateFile,
  key: config.issuerAdmin.keyFile,
  roots: config.trustRoots,
  database: databaseCa(config.database),
});
dropAmbientDatabaseSettings();
const sql = await connectDatabase(config.database);
await assertUnprivileged(sql);

async function bundled(entry: string): Promise<string> {
  const entrypoints = [join(import.meta.dir, entry)];
  const bundle = await Bun.build({ entrypoints, target: "browser", minify: true });
  const script = await bundle.outputs[0]?.text();
  if (!script) throw new Error("A browser script could not be built");
  return script;
}
const script = await bundled("web/client.ts");

const vault = config.passwords ? await Vault.load(config.passwords.keyFile) : undefined;
const brand = await loadBrands(config.branding);
const { icons, problems } = await loadAppIcons(config.clients, config.branding.iconsFolder);

const log = (line: object) => console.log(JSON.stringify(line));
for (const problem of [...brand.problems, ...problems]) log({ branding: problem });
const { open, closed } = await openWithMethods(
  { sql, open: openApplications(config) },
  enabledMethods(config),
);
const context = { sql, runtime: systemRuntime, open };
if (vault) await requireMatchingKey(context, vault);
const cerbos = cerbosEvaluator({
  origin: config.policyService.origin,
  revision: config.policyVersion,
  tls: await workloadTls(config, config.policyService),
});
const answering = Promise.withResolvers<void>();
const noticed = noticing(cerbos, systemRuntime.now, answering.resolve);
const { expected, clientIds, ...decided } = await startPolicies(config, noticed.evaluator);
const startedAt = systemRuntime.now();
// Only for the portal to show, so nothing waits for it and nothing depends on it.
noteStart(sql, expected)
  .then(async (id) => {
    await answering.promise;
    // Without it the portal would say "never answered" until the next start.
    for (let left = 10; ; left--)
      try {
        return await noteAnswer(sql, id);
      } catch (error) {
        if (left === 0) throw error;
        await Bun.sleep(30_000);
      }
  })
  .catch((error) => log({ warning: "The policy history was not written", failure: error?.name }));
// Applications get their own connections, so a flood of checks cannot hold up sign-in.
const checks = await connectDatabase(config.database, 20);
const issuer = hydraIssuer({
  origin: config.issuerAdmin.origin,
  issuer: config.issuer,
  tls: await workloadTls(config, config.issuerAdmin),
});
const policy = { ...decided, sources, timeZone: config.timeZone };
checkSources(sources);
const app = createApp({
  config,
  context,
  policy,
  issuer,
  script,
  brand,
  icons,
  ...(vault ? { vault } : {}),
  log: counted("sign-in", log),
});
let portal: ReturnType<typeof createPortal> | undefined;
if (config.portal) {
  const { clientSecretFile, issuerOrigin } = config.portal;
  const secret = (await Bun.file(clientSecretFile).text()).trim();
  if (secret.length < 32) throw new Error("The portal's client secret is too short");
  // The same certificate as for login answers. The proxy there allows only what a sign-in needs.
  const tls = await workloadTls(config, config.issuerAdmin);
  const send = privately(config.issuer, issuerOrigin, (url, init) =>
    fetch(url, { ...init, tls, redirect: "error", signal: AbortSignal.timeout(5000) }),
  );
  const { applications } = config.policyService;
  // Only to compare. One that is wrong keeps nobody out.
  const catalog = applications
    ? await Bun.file(applications)
        .json()
        .then((input) => readEntries(configuredApplications(config), input, enabledMethods(config)))
        .catch(() => null)
    : null;
  portal = createPortal({
    catalog,
    icons,
    config,
    context,
    brand,
    signIn: portalSignIn(config, secret, send),
    policies: () =>
      "problem" in expected
        ? { ...expected, startedAt }
        : {
            ...expected,
            startedAt,
            answeredAt: noticed.answeredAt(),
            failedAt: noticed.failedAt(),
            timeZone: config.timeZone,
            selectors: selectorsOf(sources),
          },
    script: await bundled("portal/client.ts"),
    log: counted("portal", log),
  });
}
/** Two apps that share nothing but this line, so a login route never answers on the admin host. */
const siteFor = (request: Request, peerAddress: string) => {
  const host = request.headers.get("host");
  const forwardedHost = request.headers.get("x-forwarded-host");
  const site = resolveSite(config, { peerAddress, host, forwardedHost });
  return site === "admin" && portal ? portal : app;
};
const internal = createInternalApp({
  config,
  context: { ...context, sql: checks },
  policy,
  log: counted("private api", log),
});
if (config.trustedProxies.length === 0)
  log({
    warning: "trustedProxies is empty, so all visitors behind a proxy share one attempt limit",
  });
const server = Bun.serve({
  // Only a proxy in the same network namespace can connect.
  hostname: "127.0.0.1",
  port: 3000,
  // No diagnostic error pages.
  development: false,
  maxRequestBodySize: 64 * 1024,
  fetch: (request, bun) => {
    const peer = bun.requestIP(request)?.address ?? "";
    return siteFor(request, peer).fetch(request, { peer });
  },
});
// A separate port, because a browser can send any header to the one above.
const internalServer = Bun.serve({
  hostname: "127.0.0.1",
  port: 3001,
  development: false,
  maxRequestBodySize: 16 * 1024,
  fetch: (request) => internal.fetch(request),
});
// The third port, for the proxy to offer to a monitoring system and to nobody else.
const metricsServer = config.metrics
  ? Bun.serve({
      hostname: "127.0.0.1",
      port: 3002,
      development: false,
      maxRequestBodySize: 0,
      fetch: createMetrics(
        {
          startedAt,
          get policies() {
            return { answeredAt: noticed.answeredAt(), failedAt: noticed.failedAt() };
          },
          certificates: certificateEnds(certificates),
          database: () => context.sql`SELECT 1`,
          signOuts: () => signOutStates(context),
        },
        systemRuntime,
      ),
    })
  : undefined;
if (closed.length > 0)
  log({
    warning:
      "These still accept a sign-in method that is turned off, so they are closed. Run register-applications, then restart the login service",
    applications: closed,
  });
const unfinished = await unfinishedApplications(context, configuredApplications(config));
if (unfinished.removedInSettingsOnly.length > 0)
  log({
    warning: "These are closed, but remove-application has not ended their access",
    applications: unfinished.removedInSettingsOnly,
  });
if (unfinished.notInSettings.length > 0)
  log({
    warning: "These are registered but not in the settings, so they are closed",
    applications: unfinished.notInSettings,
  });
if (unfinished.portalDisabled)
  log({
    warning:
      "The portal is disabled in the database, so no owner can open it. To open it, run: enable-application admin",
  });
const stopping = new AbortController();
const started = { at: new Date().toISOString(), started: true };
if ("problem" in expected) log({ ...started, policies: NO_POLICIES, ...expected });
else {
  const { revision, digest } = expected;
  log({ ...started, expectedPolicy: revision, expectedPolicyDigest: digest });
  // Nothing waits for the answers. Sign-in works whatever they are.
  const { evaluator } = decided;
  const asking = { evaluator, clientIds, timeZone: config.timeZone };
  askAtStart(asking, log, stopping.signal).catch((error) => log({ failure: error?.name }));
}
const stop = async () => {
  if (stopping.signal.aborted) return;
  stopping.abort();
  endBy(log);
  await Promise.all([server.stop(), internalServer.stop(), metricsServer?.stop()]);
  await Promise.all([sql.close(), checks.close()]);
  process.exit(0);
};
for (const signal of ["SIGINT", "SIGTERM"] as const) process.on(signal, stop);
endForNewCertificates(certificates, config.database, stop, (error) =>
  log({ failure: error instanceof Error ? error.name : "unknown" }),
);
