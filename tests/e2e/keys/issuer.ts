// Talks to the real issuer from inside its own network namespace, without a browser.
import type { CustomFetch } from "openid-client";
import { relyingParty } from "../../../apps/demo/src/relying-party.ts";
import { PORTAL_CLIENT } from "../../../apps/iam/src/config.ts";
import { portalSignIn, privately } from "../../../apps/iam/src/portal/signin.ts";

export const ISSUER = "https://issuer.example.test";
export const ID_TOKENS = "hydra.openid.id-token";
const PUBLIC = "http://127.0.0.1:4444";
const ADMIN = "http://127.0.0.1:4445/admin";
export const SUBJECT = "5a5a5a5a-0000-4000-8000-000000000001";
const REFERENCE = "R".repeat(43);

/** A key as the issuer gives it out. `d` is there only with the private half. */
export type Jwk = JsonWebKey & { kid: string };

/** The public address, reached as the proxy beside the issuer reaches it. */
export const atIssuer = (address: string | URL, init: RequestInit = {}) => {
  const url = new URL(address);
  if (url.origin !== ISSUER && url.origin !== PUBLIC) throw new Error(`not the issuer: ${url}`);
  const headers = new Headers(init.headers);
  headers.set("host", "issuer.example.test");
  headers.set("x-forwarded-proto", "https");
  return fetch(`${PUBLIC}${url.pathname}${url.search}`, { ...init, headers, redirect: "manual" });
};
export const admin = (method: string, path: string, body?: unknown) =>
  fetch(`${ADMIN}${path}`, {
    method,
    headers: { "content-type": "application/json" },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
const json = async <T>(response: Response): Promise<T> => {
  if (!response.ok) throw new Error(`${new URL(response.url).pathname}: ${response.status}`);
  return (await response.json()) as T;
};

export const published = async () =>
  (await json<{ keys: Jwk[] }>(await atIssuer(`${ISSUER}/.well-known/jwks.json`))).keys;
export const stored = async (set = ID_TOKENS) =>
  (await json<{ keys: Jwk[] }>(await admin("GET", `/keys/${set}`))).keys;
export const create = async (kid: string, set = ID_TOKENS) =>
  json<{ keys: Jwk[] }>(await admin("POST", `/keys/${set}`, { kid, alg: "RS256", use: "sig" }));
export const remove = async (kid: string, set = ID_TOKENS) =>
  (await admin("DELETE", `/keys/${set}/${kid}`)).status;

/** Goes through sign-in and consent as a browser would, and returns the query of the callback. */
export async function throughIssuer(start: string): Promise<string> {
  const cookies = new Map<string, string>();
  let next = new URL(start);
  for (let hops = 0; hops < 8; hops++) {
    for (const kind of ["login", "consent"]) {
      const challenge = next.searchParams.get(`${kind}_challenge`);
      if (!challenge) continue;
      const answer =
        kind === "login"
          ? { subject: SUBJECT, acr: "urn:sso:probe", amr: ["user"] }
          : {
              grant_scope: ["openid"],
              session: {
                id_token: {
                  ...{ name: "Robin", email: "robin@example.test", email_verified: false },
                  "urn:sso:session_ref": REFERENCE,
                },
              },
            };
      const path = `/oauth2/auth/requests/${kind}/accept?${kind}_challenge=`;
      const accepted = await admin("PUT", `${path}${encodeURIComponent(challenge)}`, answer);
      next = new URL((await json<{ redirect_to: string }>(accepted)).redirect_to);
    }
    if (next.origin !== ISSUER) return next.search;
    const cookie = [...cookies].map(([name, value]) => `${name}=${value}`).join("; ");
    const response = await atIssuer(next, { headers: { cookie } });
    for (const line of response.headers.getSetCookie()) {
      const [, name = "", value = ""] = /^([^=]+)=([^;]*)/.exec(line) ?? [];
      cookies.set(name, value);
    }
    const location = response.headers.get("location");
    if (!location) throw new Error(`the issuer stopped with ${response.status}`);
    next = new URL(location, next);
  }
  throw new Error("the issuer never returned");
}

type Send = (url: string, init: RequestInit) => Promise<Response>;
const secret = async (client: string) => (await Bun.file(`/run/clients/${client}`).text()).trim();

/** The application's and the portal's real checks. `send` carries what they ask of the issuer. */
export const parties: Record<
  "demo" | "admin",
  (send: Send) => Promise<{ signIn(): Promise<{ subject: string }> }>
> = {
  async demo(send) {
    const party = relyingParty({
      issuer: ISSUER,
      clientId: "demo",
      clientSecret: await secret("demo"),
      callback: "https://demo.example.test/auth/callback",
      fetch: ((url, init) => send(url, init as RequestInit)) as CustomFetch,
    });
    return {
      async signIn() {
        const { url, transaction } = await party.begin();
        return party.finish(await throughIssuer(url), transaction);
      },
    };
  },
  async admin(send) {
    const portal = portalSignIn(
      { issuer: ISSUER, adminOrigin: "https://admin.example.test" },
      await secret(PORTAL_CLIENT),
      privately(ISSUER, PUBLIC, send),
    );
    return {
      async signIn() {
        const { url, transaction } = await portal.begin();
        return portal.finish(await throughIssuer(url), transaction);
      },
    };
  },
};
