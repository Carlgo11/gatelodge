// Compares new settings with the installed ones before anything is replaced. The chart's job and the
// operator's own tool use the same function, so that they cannot disagree.
import { z } from "zod";
import { configProblems, enabledMethods, PORTAL_CLIENT } from "./config.ts";
import { APPLICATION_STATES } from "./operator-answers.ts";
import { defused } from "./plain.ts";
import { checkCatalog } from "./registry.ts";
import { iconProblem, iconSchema } from "./web/app-icons.ts";
import { logoType } from "./web/branding.ts";

export interface Settings {
  /** What the login service reads. */
  iam: unknown;
  /** The catalog that the applications are registered with. */
  applications: unknown;
  /** Leave them out of the new settings where the installed ones may be dropped. */
  policies?: { version: string; own: boolean };
  logo?: Uint8Array;
  logoDark?: Uint8Array;
  /** The installed chart already read a map of applications. Without this it read a list. */
  map?: boolean;
}
export interface Problem {
  level: "wrong" | "warning";
  /** The setting, as it is called in the values. */
  where: string;
  message: string;
}
export interface CheckOptions {
  /** New host names that somebody means to change to. */
  confirmChange?: string[];
  /** Client IDs of removed applications that somebody means to bring back. */
  confirmReturn?: string[];
  /** Client IDs of removed applications whose files somebody means to delete. */
  confirmForget?: string[];
  /** With policies.recovery or stopped, only what would do lasting harm stands in the way. */
  emergency: boolean;
}

/** An installation keeps its settings in a ConfigMap, where 96 KB still fit beside the rest. Two logos share them. */
export const LARGEST_LOGO = 96 * 1024;
/** Empty if it is not exact base64. The decoder skips what it does not know, and Kubernetes refuses it. */
export function decodeLogo(text: string): Uint8Array {
  const bytes = Buffer.from(text, "base64");
  return bytes.toString("base64") === text ? new Uint8Array(bytes) : new Uint8Array();
}
/** Only names like r1 are the ordinary policies of this project. */
export const isOwnVersion = (version: string) => !/^r[0-9]+(_|$)/.test(version);

/** Earlier versions wrote none. */
const state = z.enum(APPLICATION_STATES).default("enabled").catch("enabled");
/** Only what is needed here, because other versions wrote other settings. */
const known = z
  .looseObject({
    issuer: z.string().optional().catch(undefined),
    loginOrigin: z.string().optional().catch(undefined),
    passwords: z.object({ keyFile: z.string() }).optional().catch(undefined),
    branding: z
      .object({
        logoFile: z.string().optional(),
        logoDarkFile: z.string().optional(),
        iconsFolder: z.string().optional(),
      })
      .optional()
      .catch(undefined),
    clients: z
      .array(
        z
          .object({ clientId: z.string(), state, icon: iconSchema.optional().catch(undefined) })
          .catch({ clientId: "?", state: "enabled", icon: undefined }),
      )
      .catch([]),
  })
  .catch({ clients: [] });
const listed = z.array(
  z.object({
    clientId: z.string(),
    state,
    policy: z
      .object({ methods: z.array(z.string()).optional() })
      .optional()
      .catch(undefined),
  }),
);
const hostOf = (origin: string | undefined) => (origin ? URL.parse(origin)?.host : undefined);

const NAMES: Record<string, string> = {
  issuer: "hosts.issuer",
  loginOrigin: "hosts.login",
  rpId: "hosts.login",
  adminOrigin: "hosts.admin",
  "branding.logoFile": "branding.logo",
  "branding.logoDarkFile": "branding.logoDark",
  "branding.backgroundFile": "branding.background",
  "branding.iconsFolder": "branding.icons",
};
const HOSTS = {
  issuer: (before: string, host: string) =>
    `Every application knows the issuer as ${before}. Nobody can sign in to one until it is set to ${host}`,
  loginOrigin: (before: string, host: string) =>
    `Every passkey belongs to ${before} and is useless on ${host}, those of the owners too. Everyone needs a new invitation, and the owner has to be recovered first`,
};

/** Reads no file, clock or network. Without installed settings this is a first installation. */
export function checkSettings(
  next: Settings,
  installed: Settings | null,
  { confirmChange = [], confirmReturn = [], confirmForget = [], emergency }: CheckOptions,
): Problem[] {
  const problems: Problem[] = [];
  const report = (level: Problem["level"], where: string, message: string) =>
    problems.push({ level, where: defused(where), message: defused(message) });
  /** Stops a service or does lasting harm, whatever the hurry. */
  const wrong = (where: string, message: string) => report("wrong", where, message);
  const wrongUnlessUrgent = (where: string, message: string) =>
    report(emergency ? "warning" : "wrong", where, message);

  const iam = known.parse(next.iam);
  for (const { path, message } of configProblems(next.iam)) {
    const [first, index, ...rest] = path.map(String);
    const client = first === "clients" && iam.clients[Number(index)];
    const place = path.join(".");
    if (client) {
      const inside = rest[0] === "clientId" ? rest.slice(1) : rest;
      wrong(["applications", client.clientId, ...inside].join("."), message);
    } else wrong(NAMES[place] ?? (place || "settings"), message);
  }

  for (const { clientId, icon } of iam.clients) {
    const problem = icon && iconProblem(icon, iam.branding?.iconsFolder);
    if (problem)
      report("warning", `applications.${clientId}.icon`, `${problem}. My apps shows a letter`);
  }

  const methods = enabledMethods(iam);
  const configured = [...iam.clients, { clientId: PORTAL_CLIENT, state: "enabled" as const }];
  for (const { application, path, message } of checkCatalog(configured, next.applications, methods)
    .problems) {
    const inside = application === PORTAL_CLIENT && path[0] === "policy" ? path.slice(1) : path;
    const start = application === PORTAL_CLIENT ? ["portal"] : ["applications", application];
    wrongUnlessUrgent([...start, ...inside].filter(Boolean).join("."), message);
  }

  const wanted = new Map(iam.clients.map((client) => [client.clientId, client.state]));
  for (const clientId of confirmReturn)
    if (wanted.get(clientId) === "removed")
      wrongUnlessUrgent(
        `applications.${clientId}.confirmReturn`,
        "This would allow it to come back by accident later. Leave it out while the state is removed",
      );
  for (const clientId of confirmForget)
    if (wanted.has(clientId))
      wrongUnlessUrgent(
        "confirmForget",
        `${clientId} is still here. Naming it now would allow its file to disappear by accident later. Leave it out until you delete the file`,
      );

  // In an emergency the chart leaves the logo out, so there may be no name to compare it with.
  const logos = [
    ["branding.logo", next.logo, iam.branding?.logoFile],
    ["branding.logoDark", next.logoDark, iam.branding?.logoDarkFile],
  ] as const;
  for (const [where, logo, name] of logos) {
    const kinds = name ? [name] : ["a.svg", "a.png", "a.webp"];
    if (!logo) continue;
    if (logo.length > LARGEST_LOGO)
      wrongUnlessUrgent(where, "must be at most 96 KB before it is encoded");
    else if (!kinds.some((kind) => logoType(kind, logo)))
      wrongUnlessUrgent(where, "is not the kind of image that its type says, in base64");
  }
  const sizes = [next.logo, next.logoDark].map((logo) => logo?.length ?? 0) as [number, number];
  if (Math.max(...sizes) <= LARGEST_LOGO && sizes[0] + sizes[1] > LARGEST_LOGO)
    wrongUnlessUrgent("branding.logoDark", "must fit into 96 KB together with the other logo");
  if (!installed) return problems;

  const before = known.parse(installed.iam);
  for (const [field, effect] of Object.entries(HOSTS) as [
    keyof typeof HOSTS,
    typeof HOSTS.issuer,
  ][]) {
    const host = hostOf(iam[field]);
    const old = hostOf(before[field]);
    if (!host || host === old || confirmChange.includes(host)) continue;
    const why = old
      ? `This changes the host from ${old} to ${host}. ${effect(old, host)}`
      : `The installed host can't be read, so nobody knows whether ${host} is another one`;
    wrong(NAMES[field] ?? field, `${why}. To go on, add ${host} to hosts.confirmChange`);
  }

  const { data: catalog } = listed.safeParse(installed.applications);
  if (!catalog)
    report("warning", "applications", "The installed ones can't be read, so nobody compared them");
  for (const { clientId, state: was, policy } of catalog ?? []) {
    if (clientId === PORTAL_CLIENT) continue;
    const place = `applications.${clientId}`;
    const now = wanted.get(clientId);
    if (now === undefined && was === "removed") {
      if (!confirmForget.includes(clientId))
        wrongUnlessUrgent(
          place,
          `It was removed, and its file is gone now too. If remove-application never ran, all its access returns with an old file, and nobody is asked. Nothing would keep its name in certificates from another application either, or close it after an older backup is restored. Keep the file for a year, and as long as your oldest backup. After that, be sure that remove-application ran, and add ${clientId} to confirmForget`,
        );
    } else if (now === undefined && installed.map)
      wrongUnlessUrgent(
        place,
        "It is installed, but missing here. If its file was forgotten, add it. To remove the application, keep the file and set state: removed in it",
      );
    else if (now === undefined)
      wrongUnlessUrgent(
        place,
        "It is installed, but missing here. Helm drops a list of applications without a word when a file with a map follows it. Write every installed application into the map. To remove this one, set state: removed there",
      );
    // Lasting harm, so also in an emergency.
    if (
      was === "removed" &&
      now !== undefined &&
      now !== "removed" &&
      !confirmReturn.includes(clientId)
    )
      wrong(
        `${place}.state`,
        `It was removed, and this brings it back. All access that remove-application has not ended returns with it. If it has, the ID stays closed and you need a new one. To go on, set ${place}.confirmReturn: true`,
      );
    else if (now === "enabled" && was !== "enabled")
      report(
        "warning",
        `${place}.state`,
        was === "disabled"
          ? "It opens again under the rules that are registered, which may be older and looser than these. Be sure that you ran ssoctl app apply (or the operator's register-applications) since you last changed them, while it was still disabled"
          : "It opens again under the rules from before it was removed. To avoid that, first bring it back with state: disabled, upgrade and run ssoctl app apply (or the operator's register-applications). Then take the state out",
      );
    if (now === "enabled" && policy?.methods?.includes("password") && !methods.includes("password"))
      wrongUnlessUrgent(
        "passwords.enabled",
        `${clientId} still accepts passwords, and nobody could open it any more. First take password out of applications.${clientId}.policy.methods, upgrade and run ssoctl app apply (or the operator's register-applications). Then turn passwords off`,
      );
  }

  if (
    before.passwords &&
    !iam.passwords &&
    !problems.some(({ where }) => where === "passwords.enabled")
  )
    report(
      "warning",
      "passwords.enabled",
      "An application that is registered with passwords stays closed until the change is registered and the login service has started again, and only the database knows. Be sure that you ran ssoctl app apply (or the operator's register-applications) after the last change",
    );

  if (installed.policies?.own && next.policies && !next.policies.own)
    wrongUnlessUrgent(
      "policies",
      `${installed.policies.version} is installed, but the settings have no policies of your own. Give them again, also after a recovery. To go back to those of this project, without your conditions, set policies.dropOwn: true`,
    );
  return problems;
}
