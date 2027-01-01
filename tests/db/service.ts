import type { Policy } from "../../apps/iam/src/access.ts";
import type { Config } from "../../apps/iam/src/config.ts";
import { createInternalApp } from "../../apps/iam/src/internal/app.ts";
import type { Context } from "../../apps/iam/src/runtime.ts";

const clients = ["demo", "other"].map((name) => ({
  clientId: name,
  serviceIdentity: `${name}-service`,
  callbacks: [],
}));

/** Calls the private API as its proxy would, after checking the caller's certificate. */
export function callService(context: Context, policy: Policy, settings: Partial<Config> = {}) {
  const config = { clients, checksPerMinute: 3000, ...settings } as unknown as Config;
  // Only the client list matters to this app.
  const app = createInternalApp({ config, context, policy });
  return async (path: string, body: object, identity: string | null = "demo-service") => {
    const response = await app.request(`/internal/v1/${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(identity ? { "x-sso-service": identity } : {}),
      },
      body: JSON.stringify(body),
    });
    return { status: response.status, json: await response.json() };
  };
}
