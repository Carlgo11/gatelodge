import { z } from "zod";
import { openApplication, type Policy, RepeatedChallenge } from "./access.ts";
import {
  type AuthenticationContext,
  acceptable,
  contextOf,
  type EventRow,
  type MethodId,
  methodOf,
  PASSKEY_VERIFIED,
} from "./authentication.ts";
import {
  type Config,
  configuredApplications,
  isRegisteredCallback,
  openApplications,
} from "./config.ts";
import type { Issuer, LoginRequest } from "./issuer.ts";
import { type Context, Refused } from "./runtime.ts";
import { holdSession, resolveSession } from "./sessions.ts";

export interface SignInOptions {
  config: Config;
  context: Context;
  policy: Policy;
  issuer: Issuer;
  /** The methods this installation has turned on. */
  enabled: readonly MethodId[];
  /** Hears why a request was refused. `client` is there only if it is a configured one. */
  refused?: (line: { signInRefused: Reason; client?: string; parameter?: string }) => void;
}

const SCOPES = ["openid"];
/** The most time a browser may take from the passkey check to consent under an age limit. */
const REDIRECT_SECONDS = 60;
/** Meaningful parameters this service cannot honor. Ignoring them would silently weaken a request. */
const UNSUPPORTED = [
  "request",
  "request_uri",
  "registration",
  "claims",
  "id_token_hint",
  "audience",
  "resource",
  "authorization_details",
];

/**
 * Every mistake in a request, with what the application's developer is told. Anyone can cause these
 * without signing in, so they say nothing about people and repeat nothing from the request.
 */
const REASONS = {
  unknown_client: ["unauthorized_client", "This client is not in the configuration."],
  application_not_open: [
    "access_denied",
    "This application is not registered or has been turned off.",
  ],
  unexpected_address: ["invalid_request", "This is not a request to the authorization endpoint."],
  repeated_parameter: ["invalid_request", "A parameter appears more than once."],
  unsupported_parameter: ["invalid_request", "The request has a parameter that is not supported"],
  other_client: ["invalid_request", "The client_id differs from the client of this sign-in."],
  unregistered_callback: [
    "invalid_request",
    "The redirect_uri is not exactly one of the registered callbacks.",
  ],
  unsupported_response_type: ["invalid_request", "The response_type must be code."],
  unsupported_response_mode: ["invalid_request", "The response_mode must be query or left out."],
  short_state: ["invalid_request", "The state is missing or shorter than 8 characters."],
  missing_nonce: ["invalid_request", "The nonce is missing, and this application must send one."],
  short_nonce: ["invalid_request", "The nonce is shorter than 8 characters."],
  missing_pkce: ["invalid_request", "PKCE is required, and the code_challenge is missing."],
  unsupported_pkce_method: ["invalid_request", "The code_challenge_method must be S256."],
  malformed_code_challenge: ["invalid_request", "The code_challenge is not a SHA-256 digest."],
  unsupported_prompt: ["invalid_request", "The prompt must be none, login or left out."],
  malformed_max_age: ["invalid_request", "The max_age must be a whole number of seconds."],
  missing_openid: ["invalid_scope", "The scope must be openid."],
  unsupported_scope: ["invalid_scope", "Only the scope openid is supported."],
  repeated_challenge: [
    "invalid_request",
    "The code_challenge was used before. Each sign-in needs a new one.",
  ],
  unexpected_audience: ["invalid_request", "The request asks for an audience."],
  unmet_assurance: [
    "unmet_authentication_requirements",
    "This application accepts no sign-in method that acr_values asks for.",
  ],
} as const satisfies Record<string, readonly [error: string, description: string]>;
type Reason = keyof typeof REASONS;
/** `parameter` comes from the list above, never from the request. */
type Refusal = { reason: Reason; parameter?: string };

interface Checked {
  prompt: string;
  /** Seconds. Null when the request sets no limit. */
  maxAge: number | null;
  /** The assurances the request accepts. Empty when it does not say. */
  assurances: string[];
  codeChallenge: string;
  hasNonce: boolean;
  url: URL;
}

const isConfigured = (config: Config, clientId: string) =>
  configuredApplications(config).some((known) => known.clientId === clientId);

/**
 * An application that is unknown, removed or turned off. Whoever tries to open it sees a page of this
 * service, the same for all three. Null if nobody is looking, because then only the application is told.
 */
function closedPage({ reason }: Refusal, requestUrl: string): { closed: true } | null {
  const prompt = URL.parse(requestUrl)?.searchParams.getAll("prompt") ?? [];
  const isClosed = reason === "unknown_client" || reason === "application_not_open";
  return isClosed && !prompt.some((value) => value.split(" ").includes("none"))
    ? { closed: true }
    : null;
}

/** Checks the authoritative request at the issuer. Nothing here comes from a form or a page. */
function checkRequest(config: Config, clientId: string, requestUrl: string): Checked | Refusal {
  if (!isConfigured(config, clientId)) return { reason: "unknown_client" };
  // Before its addresses are compared, because a removed one needs none.
  if (!openApplications(config).includes(clientId)) return { reason: "application_not_open" };
  const url = URL.canParse(requestUrl) ? new URL(requestUrl) : null;
  if (url?.origin !== config.issuer || url.pathname !== "/oauth2/auth")
    return { reason: "unexpected_address" };
  const names = [...url.searchParams.keys()];
  if (new Set(names).size !== names.length) return { reason: "repeated_parameter" };
  const parameter = UNSUPPORTED.find((name) => names.includes(name));
  if (parameter) return { reason: "unsupported_parameter", parameter };
  const get = (name: string) => url.searchParams.get(name) ?? "";
  const prompt = get("prompt");
  const maxAge = get("max_age");
  const scopes = get("scope").split(" ");
  const nonce = names.includes("nonce");
  const rules: [sound: boolean, otherwise: Reason][] = [
    [get("client_id") === clientId, "other_client"],
    [isRegisteredCallback(config, clientId, get("redirect_uri")), "unregistered_callback"],
    [get("response_type") === "code", "unsupported_response_type"],
    [["", "query"].includes(get("response_mode")), "unsupported_response_mode"],
    [get("state").length >= 8, "short_state"],
    // One that is there is checked for every application, also when it is empty.
    [!nonce || get("nonce").length >= 8, "short_nonce"],
    [get("code_challenge") !== "", "missing_pkce"],
    [get("code_challenge_method") === "S256", "unsupported_pkce_method"],
    [/^[A-Za-z0-9_-]{43}$/.test(get("code_challenge")), "malformed_code_challenge"],
    [["", "none", "login"].includes(prompt), "unsupported_prompt"],
    [/^\d{0,9}$/.test(maxAge), "malformed_max_age"],
    [scopes.includes("openid"), "missing_openid"],
    [scopes.every((scope) => SCOPES.includes(scope)), "unsupported_scope"],
  ];
  const broken = rules.find(([sound]) => !sound);
  if (broken) return { reason: broken[1] };
  const assurances = get("acr_values").split(" ").filter(Boolean);
  return {
    prompt,
    maxAge: maxAge === "" ? null : Number(maxAge),
    assurances,
    codeChallenge: get("code_challenge"),
    hasNonce: nonce,
    url,
  };
}

interface Application {
  name: string;
  maxAgeSeconds: number | null;
  nonceOptional: boolean;
  /** What answers this request: accepted by the application, by the request, and turned on. */
  methods: MethodId[];
}
async function findApplication(
  { context: { sql, open }, enabled }: SignInOptions,
  clientId: string,
  assurances: string[],
): Promise<Application | null> {
  const [row] = await sql<
    { name: string; age: number | null; allowed_methods: string[]; nonce: string }[]
  >`SELECT name, nonce, max_authentication_age_minutes AS age, allowed_methods
    FROM iam.applications WHERE client_id = ${clientId}
      AND enabled AND client_id = ANY(${sql.array([...open], "text")})`;
  return row
    ? {
        name: row.name,
        maxAgeSeconds: row.age === null ? null : row.age * 60,
        nonceOptional: row.nonce === "optional",
        methods: acceptable(row.allowed_methods, enabled, assurances),
      }
    : null;
}

/** The request and its application, if both are in order. The same for every step of a sign-in. */
async function examine(
  options: SignInOptions,
  { clientId, requestUrl }: { clientId: string; requestUrl: string },
): Promise<(Checked & { application: Application }) | Refusal> {
  const checked = checkRequest(options.config, clientId, requestUrl);
  if ("reason" in checked) return checked;
  const application = await findApplication(options, clientId, checked.assurances);
  if (!application) return { reason: "application_not_open" };
  if (!checked.hasNonce && !application.nonceOptional) return { reason: "missing_nonce" };
  return { ...checked, application };
}

/** Tells the operator's log, and returns what to tell the application. */
function explain(
  { config, refused }: SignInOptions,
  clientId: string,
  { reason, parameter }: Refusal,
): [error: string, description: string] {
  const known = isConfigured(config, clientId);
  refused?.({
    signInRefused: reason,
    ...(known ? { client: clientId } : {}),
    ...(parameter ? { parameter } : {}),
  });
  const [error, description] = REASONS[reason];
  return [error, parameter ? `${description}: ${parameter}.` : description];
}

/** The evidence of an event, as long as this build knows it and the key that made it is still trusted. */
async function findEvidence(
  { sql }: Context,
  where: { sid: string; sessionId: string } | { eventId: string; principalId: string },
): Promise<AuthenticationContext | null> {
  const [row] =
    "sid" in where
      ? await sql<EventRow[]>`SELECT e.* FROM iam.provider_sessions v
          JOIN iam.authentication_events e ON e.id = v.authentication_event_id
          JOIN iam.credentials c ON c.id = e.credential_id AND c.revoked_at IS NULL
          WHERE v.provider_sid = ${where.sid} AND v.session_id = ${where.sessionId}`
      : await sql<EventRow[]>`SELECT e.* FROM iam.authentication_events e
          JOIN iam.credentials c ON c.id = e.credential_id AND c.revoked_at IS NULL
          WHERE e.id = ${where.eventId} AND e.principal_id = ${where.principalId}`;
  return row && methodOf(row) ? contextOf(row) : null;
}

const tooOld = (now: Date, evidence: AuthenticationContext, limits: (number | null)[]) =>
  limits.some((limit) => limit !== null && now.getTime() - evidence.time.getTime() > limit * 1000);
const secondsUntil = (now: Date, end: Date) =>
  Math.max(1, Math.floor((end.getTime() - now.getTime()) / 1000));

/** Where the browser goes, a page that it can't be opened, or the application to name while asking for a passkey. */
export type LoginStep =
  { redirect: string } | { closed: true } | { application: string; methods: string[] };

/**
 * Answers a login request. The issuer's memory of a login counts only with a live SSO session of
 * the same person in this browser, and only with the evidence recorded for exactly that login.
 */
export async function startLogin(
  options: SignInOptions,
  challenge: string,
  sessionSecret: string,
): Promise<LoginStep> {
  const { context, issuer } = options;
  const request = await issuer.login(challenge);
  const reject = async (error: string, description?: string) => ({
    redirect: await issuer.rejectLogin(challenge, error, description),
  });
  const checked = await examine(options, request);
  if ("reason" in checked) {
    const told = await reject(...explain(options, request.clientId, checked));
    return closedPage(checked, request.requestUrl) ?? told;
  }
  const { application } = checked;
  if (checked.assurances.length > 0 && application.methods.length === 0)
    return reject(...explain(options, request.clientId, { reason: "unmet_assurance" }));
  const silent = checked.prompt === "none";
  if (!request.skip)
    return silent
      ? reject("login_required")
      : { application: application.name, methods: application.methods };

  const session = await resolveSession(context, sessionSecret);
  const now = context.runtime.now();
  const evidence =
    session?.kind === "login" && session.principalId === request.subject
      ? await findEvidence(context, { sid: request.sid, sessionId: session.id })
      : null;
  if (
    session &&
    evidence &&
    application.methods.includes(evidence.method) &&
    !tooOld(now, evidence, [checked.maxAge, application.maxAgeSeconds])
  ) {
    return {
      redirect: await issuer.acceptLogin(challenge, {
        subject: session.principalId,
        context: { session: session.id, event: evidence.eventId },
        acr: evidence.acr,
        amr: evidence.amr,
        rememberSeconds: secondsUntil(now, session.expiresAt),
      }),
    };
  }
  if (silent) return reject("login_required");
  // The same request again, now asking for a new login. The issuer then never answers with its
  // memory, so this cannot repeat.
  checked.url.searchParams.set("prompt", "login");
  return { redirect: checked.url.href };
}

/** Refuses a method that cannot answer this request, before anything is asked for or verified. */
export async function requireOpenLogin(
  options: SignInOptions,
  challenge: string,
  method: MethodId,
): Promise<LoginRequest> {
  const request = await options.issuer.login(challenge);
  const checked = await examine(options, request);
  if ("reason" in checked || request.skip || !checked.application.methods.includes(method))
    throw new Refused("invalid_input");
  return request;
}

/** Tells the issuer about a sign-in that was just verified for this request. */
export async function completeLogin(
  options: SignInOptions,
  challenge: string,
  login: { principalId: string; sessionId: string; eventId: string; expiresAt: Date },
): Promise<string> {
  const { context, issuer } = options;
  const { principalId, sessionId, eventId } = login;
  const evidence = await findEvidence(context, { eventId, principalId });
  if (!evidence) throw new Refused("invalid_session");
  const { sid } = await requireOpenLogin(options, challenge, evidence.method);
  // Before the issuer remembers it, so a session it has can always be explained and ended. Under
  // the person's lock, so whatever ends the session meanwhile either stops this or finds the name.
  const now = await context.sql.begin(async (tx) => {
    const at = await holdSession(tx, context, { id: sessionId, principalId });
    await tx`INSERT INTO iam.provider_sessions
      (provider_sid, session_id, authentication_event_id, created_at)
    VALUES (${sid}, ${sessionId}, ${eventId}, ${at})
    ON CONFLICT (provider_sid) DO UPDATE SET session_id = excluded.session_id,
      authentication_event_id = excluded.authentication_event_id`;
    return at;
  });
  return issuer.acceptLogin(challenge, {
    subject: principalId,
    context: { session: sessionId, event: eventId },
    acr: evidence.acr,
    amr: evidence.amr,
    rememberSeconds: secondsUntil(now, login.expiresAt),
  });
}

const loginContext = z.object({ session: z.uuid(), event: z.uuid() });

/**
 * Decides whether the person may use the application, every time. Remembered consent only lets the
 * issuer ask silently. The application gets a new reference to a session of its own.
 */
export async function answerConsent(
  options: SignInOptions,
  challenge: string,
  sessionSecret: string,
): Promise<string | { closed: true }> {
  const { context, policy, issuer } = options;
  const request = await issuer.consent(challenge);
  const reject = (error: string, description?: string) =>
    issuer.rejectConsent(challenge, error, description);
  const { clientId } = request;
  const refuse = (refusal: Refusal) => reject(...explain(options, clientId, refusal));
  const checked = await examine(options, request);
  if ("reason" in checked) {
    const told = await refuse(checked);
    return closedPage(checked, request.requestUrl) ?? told;
  }
  if (request.audience.length > 0) return refuse({ reason: "unexpected_audience" });
  if (!request.scopes.includes("openid")) return refuse({ reason: "missing_openid" });
  if (request.scopes.some((s) => !SCOPES.includes(s)))
    return refuse({ reason: "unsupported_scope" });
  const { application } = checked;

  const attached = loginContext.safeParse(request.context);
  const session = await resolveSession(context, sessionSecret);
  if (
    !attached.success ||
    session?.kind !== "login" ||
    session.id !== attached.data.session ||
    session.principalId !== request.subject
  )
    return reject("login_required");
  const { event: eventId } = attached.data;
  const { principalId } = session;
  const evidence = await findEvidence(context, { eventId, principalId });
  const now = context.runtime.now();
  // The login was measured against the request already. Allow for the way here, since even an age of
  // zero must be able to succeed.
  const asked = checked.maxAge === null ? null : checked.maxAge + REDIRECT_SECONDS;
  if (!evidence || tooOld(now, evidence, [application.maxAgeSeconds, asked]))
    return reject("login_required");
  if (!application.methods.includes(evidence.method))
    return reject("unmet_authentication_requirements");

  let opened: Awaited<ReturnType<typeof openApplication>>;
  try {
    opened = await openApplication(
      context,
      policy,
      sessionSecret,
      clientId,
      eventId,
      application.methods.includes("passkey"),
      {
        codeChallenge: checked.codeChallenge,
        hasNonce: checked.hasNonce,
        request: challenge,
        consentId: request.id,
      },
    );
  } catch (error) {
    if (error instanceof RepeatedChallenge) return refuse({ reason: "repeated_challenge" });
    if (error instanceof Refused && error.code === "invalid_session")
      return reject("login_required");
    throw error;
  }
  if (opened.signInAgain) {
    if (checked.prompt === "none") return reject("login_required");
    // The same request again, now asking for a new login, as in startLogin. Only a passkey helps, and
    // the request accepts one, so offering anything else would lead back here.
    checked.url.searchParams.set("prompt", "login");
    checked.url.searchParams.set("acr_values", PASSKEY_VERIFIED);
    return checked.url.href;
  }
  if (!opened.reference)
    return reject(
      opened.decision.outcome === "unavailable" ? "temporarily_unavailable" : "access_denied",
    );
  return issuer.acceptConsent(challenge, {
    scopes: SCOPES,
    reference: opened.reference,
    claims: opened.claims ?? {},
    rememberSeconds: secondsUntil(now, session.expiresAt),
  });
}
