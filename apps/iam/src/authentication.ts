/**
 * What one verified authentication proves. Applications and the issuer only ever see this, taken
 * from a stored event, so nothing newer than the event can make it look fresher.
 */
export interface AuthenticationContext {
  eventId: string;
  method: MethodId;
  /** When the passkey was verified. Reuse, refresh and activity never change it. */
  time: Date;
  acr: string;
  amr: string[];
}

/**
 * Device-bound and synced passkeys look the same here, and no device posture is claimed. A future
 * source of device evidence gets its own record and freshness, never another meaning for this value.
 */
export const PASSKEY_VERIFIED = "urn:sso:assurance:passkey-verified";
/** Weaker: both parts can be typed into a false page. */
const PASSWORD_AND_CODE = "urn:sso:assurance:password-totp";

/**
 * Every way to sign in that this service can verify. Applications list the ones they accept. A new
 * method needs an entry here, a verifier that writes its event, and a row in web/methods.ts.
 */
export const METHODS = {
  passkey: {
    /** What the verifier records in the authentication event. */
    event: "webauthn",
    acr: PASSKEY_VERIFIED,
    // RFC 8176: proof of possession of a key, and a user presence test.
    amr: ["pop", "user"],
  },
  password: { event: "password_totp", acr: PASSWORD_AND_CODE, amr: ["pwd", "otp", "mfa"] },
} as const satisfies Record<string, { event: string; acr: string; amr: readonly string[] }>;
export type MethodId = keyof typeof METHODS;
export const METHOD_IDS = Object.keys(METHODS) as [MethodId, ...MethodId[]];
/** The known methods that everyone involved accepts. An empty list of assurances asks for nothing. */
export const acceptable = (
  allowed: readonly string[],
  enabled: readonly MethodId[],
  assurances: readonly string[],
): MethodId[] =>
  enabled.filter(
    (id) =>
      allowed.includes(id) && (assurances.length === 0 || assurances.includes(METHODS[id].acr)),
  );
/** Raise when the meaning of recorded authentication evidence changes. */
export const ASSURANCE_VERSION = 1;

export interface EventRow {
  id: string;
  method: string;
  user_verified: boolean;
  assurance_version: number;
  occurred_at: Date;
}
/** The method that made an event. Null when this build cannot tell what the event proves. */
export function methodOf(event: Omit<EventRow, "id" | "occurred_at">): MethodId | null {
  const method = METHOD_IDS.find((id) => METHODS[id].event === event.method);
  return method &&
    event.user_verified === (method === "passkey") &&
    event.assurance_version === ASSURANCE_VERSION
    ? method
    : null;
}
export function contextOf(event: EventRow): AuthenticationContext {
  const method = methodOf(event);
  if (!method) throw new Error("Unknown authentication event");
  const { acr, amr } = METHODS[method];
  return { eventId: event.id, method, time: event.occurred_at, acr, amr: [...amr] };
}
