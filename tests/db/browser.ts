import { parseConfig } from "../../apps/iam/src/config.ts";
import type { createApp } from "../../apps/iam/src/web/app.ts";
import type { SoftAuthenticator } from "./authenticator.ts";
import { type AuthenticatorApp, PASSWORD } from "./people.ts";

export const ORIGIN = "https://id.example.test";
export const PROXY = "10.10.0.2";
export const config = parseConfig({
  issuer: "https://issuer.example.test",
  loginOrigin: ORIGIN,
  adminOrigin: "https://admin.example.test",
  rpId: "id.example.test",
  trustedProxies: [PROXY],
  trustRoots: ["/etc/sso/ca.pem"],
  policyVersion: "test",
  issuerAdmin: {
    origin: "https://hydra-admin.internal:8445",
    certificateFile: "/etc/sso/iam.pem",
    keyFile: "/etc/sso/iam.key",
  },
  policyService: {
    origin: "https://pdp.internal:8443",
    certificateFile: "/etc/sso/iam.pem",
    keyFile: "/etc/sso/iam.key",
    policies: "/etc/sso/policies",
  },
  database: {
    host: "postgres",
    port: 5432,
    name: "iam",
    user: "iam_runtime",
    passwordFile: "/x",
    tls: { mode: "local-plaintext" },
  },
  portal: {
    clientSecretFile: "/etc/sso/portal-secret",
    issuerOrigin: "https://hydra-admin.internal:8444",
  },
  clients: ["demo", "other"].map((name) => ({
    clientId: name,
    serviceIdentity: name,
    callbacks: [`https://${name}.example.test/auth/callback`],
  })),
});

interface Options {
  method?: string;
  body?: unknown;
  headers?: Record<string, string | null>;
  peer?: string;
}
/** A browser that keeps cookies and sends what a same-origin page would. */
export class Browser {
  constructor(
    private readonly app: ReturnType<typeof createApp>,
    private readonly origin = ORIGIN,
  ) {}
  cookies = new Map<string, string>();
  csrf = "";
  async send(path: string, { method, body, headers = {}, peer = "203.0.113.5" }: Options = {}) {
    const all: Record<string, string | null> = {
      host: new URL(this.origin).host,
      cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; "),
      ...(body === undefined
        ? {}
        : { origin: this.origin, "content-type": "application/json", "x-csrf-token": this.csrf }),
      ...headers,
    };
    const sent = Object.fromEntries(Object.entries(all).filter(([, v]) => v !== null)) as Record<
      string,
      string
    >;
    const response = await this.app.request(
      `${this.origin}${path}`,
      {
        method: method ?? (body === undefined ? "GET" : "POST"),
        headers: sent,
        // Stays undefined without a body.
        body: typeof body === "string" ? body : JSON.stringify(body),
      },
      { peer },
    );
    for (const line of response.headers.getSetCookie()) {
      const [, name = "", value = ""] = /^([^=]+)=([^;]*)/.exec(line) ?? [];
      if (/max-age=0/i.test(line)) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    return response;
  }
  async open(path: string) {
    const response = await this.send(path);
    const text = await response.text();
    this.csrf = /name="csrf" content="([^"]+)"/.exec(text)?.[1] ?? this.csrf;
    return { response, text };
  }
  async post(path: string, body: unknown = {}) {
    const response = await this.send(path, { body });
    return { status: response.status, json: await response.json() };
  }
  async register(flow: "enroll" | "add_key", key: SoftAuthenticator) {
    const begun = await this.post("/passkeys/registration/options", { flow });
    if (begun.status !== 200) return begun;
    const { ceremony, options } = begun.json;
    const body = { flow, ceremony, label: "<b>key</b>", response: key.register(options) };
    return this.post("/passkeys/registration/verify", body);
  }
  async password(
    who: { email: string; app: AuthenticatorApp },
    at: Date,
    loginChallenge: string,
    change: { email?: string; password?: string; code?: string } = {},
  ) {
    const input = { email: who.email, password: PASSWORD, code: who.app.code(at), ...change };
    return this.post("/password/login", { ...input, loginChallenge });
  }
  async authenticate(
    target: {
      purpose: string;
      credentialId?: string;
      operationId?: string;
      loginChallenge?: string;
    },
    key: SoftAuthenticator,
  ) {
    const begun = await this.post("/passkeys/authentication/options", target);
    if (begun.status !== 200) return begun;
    const response = key.authenticate(begun.json.options);
    const { ceremony } = begun.json;
    return this.post("/passkeys/authentication/verify", {
      purpose: target.purpose,
      ceremony,
      response,
      loginChallenge: target.loginChallenge,
    });
  }
}
