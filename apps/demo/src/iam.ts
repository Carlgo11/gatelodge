import { z } from "zod";

const session = z.object({
  authentication: z.object({ time: z.iso.datetime(), acr: z.string(), amr: z.array(z.string()) }),
  idleExpiresAt: z.iso.datetime(),
  expiresAt: z.iso.datetime(),
});
const decision = z.object({
  decision: z.enum(["allow", "deny", "step_up", "unavailable"]),
  operation: z.uuid().optional(),
});
/** One exact change. IAM shows these values to the person before the passkey check. */
export interface Change {
  action: string;
  resourceId: string;
  change: Record<string, string>;
}

interface IamOptions {
  origin: string;
  tls: { ca: string; cert: string; key: string };
}
/** The private API. The certificate says which application is asking. */
export function iamClient({ origin, tls }: IamOptions) {
  const call = async (path: string, body: object) => {
    const response = await fetch(`${origin}/internal/v1/${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      tls,
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    const answer: unknown = await response.json();
    return { status: response.status, body: answer };
  };
  return {
    /** Null when the session has ended. Call it only for something a person did. */
    async activity(reference: string) {
      const { status, body } = await call("session/activity", { session: reference });
      if (status === 401) return null;
      if (status !== 200) throw new Error(`IAM answered ${status}`);
      return session.parse(body);
    },
    /** Resolves only when the session is over. Never tell a person they are signed out otherwise. */
    async end(reference: string): Promise<void> {
      const { status } = await call("session/end", { session: reference });
      if (status !== 200 && status !== 401) throw new Error(`IAM answered ${status}`);
    },
    /** Anything but a clear "allow" is a refusal. */
    async check(reference: string, action: string, resourceId: string) {
      const { status, body } = await call("check", { session: reference, action, resourceId });
      if (status === 401) return "signed_out" as const;
      return status === 200 ? decision.parse(body).decision : ("unavailable" as const);
    },
    /** Asks for a change that needs a passkey. The answer names what has to be confirmed. */
    async request(reference: string, change: Change) {
      const { status, body } = await call("check", { session: reference, ...change });
      if (status === 401) return { decision: "signed_out" as const, operation: undefined };
      if (status !== 200) return { decision: "unavailable" as const, operation: undefined };
      return decision.parse(body);
    },
    /** True once, when IAM has applied exactly what was confirmed. Only then may anything happen. */
    async apply(reference: string, operation: string, change: Change): Promise<boolean> {
      const { status, body } = await call("operations", {
        session: reference,
        operation,
        ...change,
      });
      return status === 200 && decision.parse(body).decision === "allow";
    },
  };
}
export type Iam = ReturnType<typeof iamClient>;
