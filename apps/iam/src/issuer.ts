import { z } from "zod";

/** The issuer does not know this request, or it is over. */
export class StaleChallenge extends Error {
  override readonly name = "StaleChallenge";
}
export class IssuerUnavailable extends Error {
  override readonly name = "IssuerUnavailable";
}

interface AuthorizationRequest {
  clientId: string;
  /** The request as the browser made it at the issuer. */
  requestUrl: string;
  subject: string;
}
export interface LoginRequest extends AuthorizationRequest {
  /** The issuer remembers an earlier login of `subject` in this browser. */
  skip: boolean;
  /** The issuer's own session. It correlates and ends sessions and never authorizes anything. */
  sid: string;
}
interface ConsentRequest extends AuthorizationRequest {
  /** The issuer's name for what it keeps of this answer. */
  id: string;
  scopes: string[];
  audience: string[];
  /** What was attached when the login was accepted. */
  context: unknown;
}
interface LoginAnswer {
  subject: string;
  context: { session: string; event: string };
  acr: string;
  amr: string[];
  rememberSeconds: number;
}
interface ConsentAnswer {
  scopes: string[];
  /** This application's own session reference. */
  reference: string;
  /** What the ID token says about the person. Userinfo is closed, and nothing else gets it. */
  claims: Record<string, unknown>;
  rememberSeconds: number;
}
/** Each answer returns where the browser goes next. */
export interface Issuer {
  login(challenge: string): Promise<LoginRequest>;
  acceptLogin(challenge: string, answer: LoginAnswer): Promise<string>;
  /** The description reaches the application. Only fixed sentences, never text from a request. */
  rejectLogin(challenge: string, error: string, description?: string): Promise<string>;
  consent(challenge: string): Promise<ConsentRequest>;
  acceptConsent(challenge: string, answer: ConsentAnswer): Promise<string>;
  rejectConsent(challenge: string, error: string, description?: string): Promise<string>;
}

export const SESSION_CLAIM = "urn:sso:session_ref";

const request = {
  client: z.object({ client_id: z.string().min(1) }),
  request_url: z.string().min(1),
  subject: z.string(),
};
const loginSchema = z.object({
  ...request,
  skip: z.boolean(),
  session_id: z.string().min(1).max(200),
});
const consentSchema = z.object({
  ...request,
  consent_request_id: z.string().min(1).max(200),
  requested_scope: z.array(z.string()).nullish(),
  requested_access_token_audience: z.array(z.string()).nullish(),
  context: z.unknown(),
});
const redirectSchema = z.object({ redirect_to: z.string() });

interface HydraOptions {
  /** The private admin interface. */
  origin: string;
  /** The public issuer. The browser is never sent anywhere else. */
  issuer: string;
  tls: { ca: string[]; cert: string; key: string };
  timeout?: number;
}
export function hydraIssuer({ origin, issuer, tls, timeout = 3000 }: HydraOptions): Issuer {
  const call = async <T>(path: string, schema: z.ZodType<T>, body?: object): Promise<T> => {
    try {
      const response = await fetch(`${origin}/admin/oauth2/auth/requests/${path}`, {
        ...(body
          ? {
              method: "PUT",
              headers: { "content-type": "application/json" },
              body: JSON.stringify(body),
            }
          : {}),
        tls,
        redirect: "error",
        signal: AbortSignal.timeout(timeout),
      });
      // Unknown, malformed, already used and expired requests cannot be continued.
      if ([400, 401, 404, 410].includes(response.status)) throw new StaleChallenge();
      if (response.status !== 200) throw new IssuerUnavailable(`status ${response.status}`);
      return schema.parse(await response.json());
    } catch (error) {
      if (error instanceof StaleChallenge || error instanceof IssuerUnavailable) throw error;
      // Library messages can quote the challenge.
      throw new IssuerUnavailable(error instanceof Error ? error.name : "unknown");
    }
  };
  const fetchRequest = <T>(kind: string, challenge: string, schema: z.ZodType<T>) =>
    call(`${kind}?${kind}_challenge=${encodeURIComponent(challenge)}`, schema);
  const settle = async (kind: string, verdict: string, challenge: string, body: object) => {
    const path = `${kind}/${verdict}?${kind}_challenge=${encodeURIComponent(challenge)}`;
    const { redirect_to: next } = await call(path, redirectSchema, body);
    const url = URL.parse(next);
    if (url?.origin !== issuer || url.pathname !== "/oauth2/auth")
      throw new IssuerUnavailable("unexpected continuation");
    return url.href;
  };
  const refusal = (error: string, description?: string) => ({
    error,
    ...(description ? { error_description: description } : {}),
  });
  return {
    async login(challenge) {
      const found = await fetchRequest("login", challenge, loginSchema);
      return {
        clientId: found.client.client_id,
        requestUrl: found.request_url,
        subject: found.subject,
        skip: found.skip,
        sid: found.session_id,
      };
    },
    async consent(challenge) {
      const found = await fetchRequest("consent", challenge, consentSchema);
      return {
        id: found.consent_request_id,
        clientId: found.client.client_id,
        requestUrl: found.request_url,
        subject: found.subject,
        scopes: found.requested_scope ?? [],
        audience: found.requested_access_token_audience ?? [],
        context: found.context,
      };
    },
    acceptLogin: (challenge, { rememberSeconds, ...answer }) =>
      // Never asks the issuer to extend its session when a login is reused.
      settle("login", "accept", challenge, {
        ...answer,
        remember: true,
        remember_for: rememberSeconds,
      }),
    acceptConsent: (challenge, { scopes, reference, claims, rememberSeconds }) =>
      settle("consent", "accept", challenge, {
        grant_scope: scopes,
        grant_access_token_audience: [],
        // Needed for silent requests. Access is checked again every time all the same.
        remember: true,
        remember_for: rememberSeconds,
        session: { id_token: { ...claims, [SESSION_CLAIM]: reference } },
      }),
    rejectLogin: (challenge, error, description) =>
      settle("login", "reject", challenge, refusal(error, description)),
    rejectConsent: (challenge, error, description) =>
      settle("consent", "reject", challenge, refusal(error, description)),
  };
}

/** Ends what the issuer remembers. Unknown sessions count as ended. */
export interface SessionEnder {
  endSession(sid: string): Promise<void>;
  /** Every login and consent of this person, with the tokens issued under them. */
  endPerson(subject: string): Promise<void>;
  /** One consent, with what it says about the person. */
  endConsent(id: string): Promise<void>;
}
export function hydraSessions({
  origin,
  tls,
  timeout = 5000,
}: Omit<HydraOptions, "issuer">): SessionEnder {
  const end = async (kind: "login" | "consent", query: Record<string, string>) => {
    const url = `${origin}/admin/oauth2/auth/sessions/${kind}?${new URLSearchParams(query)}`;
    const response = await fetch(url, {
      method: "DELETE",
      tls,
      redirect: "error",
      signal: AbortSignal.timeout(timeout),
    });
    if (response.status !== 204) throw new IssuerUnavailable(`status ${response.status}`);
  };
  return {
    endSession: (sid) => end("login", { sid }),
    endConsent: (id) => end("consent", { consent_request_id: id }),
    async endPerson(subject) {
      await end("login", { subject });
      await end("consent", { subject, all: "true" });
    },
  };
}
