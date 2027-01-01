import * as oidc from "openid-client";
import { z } from "zod";
import { type Config, PORTAL_CLIENT } from "../config.ts";
import { SESSION_CLAIM } from "../issuer.ts";

/** What the browser keeps between leaving for the issuer and coming back. Used once. */
export const transactionSchema = z.strictObject({
  state: z.string().max(200),
  nonce: z.string().max(200),
  verifier: z.string().max(200),
});
export type Transaction = z.infer<typeof transactionSchema>;

/** The issuer or the checks here refused the sign-in. The code is safe to show. */
export class SignInFailed extends Error {
  override readonly name = "SignInFailed";
  constructor(readonly code: string) {
    super(code);
  }
}
export interface PortalSignIn {
  begin(): Promise<{ url: string; transaction: Transaction }>;
  /** Who signed in, and the portal's own session at IAM. */
  finish(query: string, transaction: Transaction): Promise<{ subject: string; reference: string }>;
}

type Send = (url: string, init: RequestInit) => Promise<Response>;
const ALLOWED = [
  "GET /.well-known/openid-configuration",
  "GET /.well-known/jwks.json",
  "POST /oauth2/token",
];
/**
 * The issuer names public addresses that this service cannot reach. Sends exactly the three calls a
 * sign-in needs over the private network, and nothing else anywhere.
 */
export const privately =
  (issuer: string, privateOrigin: string, send: Send): Send =>
  (address, init) => {
    const url = new URL(address);
    const call = `${init.method ?? "GET"} ${url.pathname}`;
    if (url.origin !== issuer || url.search !== "" || !ALLOWED.includes(call))
      return Promise.reject(new Error("The portal may not call this address"));
    return send(`${privateOrigin}${url.pathname}`, init);
  };

const claimsSchema = z.object({
  sub: z.uuid(),
  [SESSION_CLAIM]: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
});

/** The portal signs in like any other application, with a client secret of its own. */
export function portalSignIn(
  config: Pick<Config, "issuer" | "adminOrigin">,
  clientSecret: string,
  send: Send,
): PortalSignIn {
  const callback = `${config.adminOrigin}/auth/callback`;
  let known: Promise<oidc.Configuration> | undefined;
  const provider = () => {
    known ??= oidc
      .discovery(
        new URL(config.issuer),
        PORTAL_CLIENT,
        { id_token_signed_response_alg: "RS256" },
        oidc.ClientSecretBasic(clientSecret),
        {
          // The library otherwise trusts the connection and never checks the signature.
          execute: [oidc.enableNonRepudiationChecks],
          [oidc.customFetch]: (url, init) => send(url, init as RequestInit),
        },
      )
      .catch((error) => {
        // Try again next time instead of remembering a failure.
        known = undefined;
        throw error;
      });
    return known;
  };
  return {
    async begin() {
      const verifier = oidc.randomPKCECodeVerifier();
      const transaction = { state: oidc.randomState(), nonce: oidc.randomNonce(), verifier };
      const url = oidc.buildAuthorizationUrl(await provider(), {
        redirect_uri: callback,
        scope: "openid",
        state: transaction.state,
        nonce: transaction.nonce,
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        code_challenge_method: "S256",
      });
      return { url: url.href, transaction };
    },
    async finish(query, { state, nonce, verifier }) {
      try {
        const tokens = await oidc.authorizationCodeGrant(
          await provider(),
          new URL(query, callback),
          {
            expectedState: state,
            expectedNonce: nonce,
            pkceCodeVerifier: verifier,
            idTokenExpected: true,
          },
        );
        const claims = claimsSchema.parse(tokens.claims());
        return { subject: claims.sub, reference: claims[SESSION_CLAIM] };
      } catch (error) {
        const code = error instanceof oidc.AuthorizationResponseError ? error.error : "";
        throw new SignInFailed(/^[a-z_]{1,64}$/.test(code) ? code : "verification_failed");
      }
    },
  };
}
