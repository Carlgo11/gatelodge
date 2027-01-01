import * as oidc from "openid-client";
import { z } from "zod";

/** What the application keeps between leaving for the issuer and coming back. Used once. */
export interface Transaction {
  state: string;
  nonce: string;
  verifier: string;
  maxAge?: number;
}
interface SignedIn {
  subject: string;
  /** Names this application's own session at IAM. Stays on the server. */
  reference: string;
  /** What the issuer said about the person, if this application is registered for it. To show only. */
  about: About;
}
/** The issuer or the checks here refused the sign-in. The code is safe to show. */
export class SignInFailed extends Error {
  override readonly name = "SignInFailed";
  constructor(readonly code: string) {
    super(code);
  }
}

interface RelyingPartyOptions {
  issuer: string;
  clientId: string;
  clientSecret: string;
  callback: string;
  fetch?: oidc.CustomFetch;
}
/** Never used to recognize someone: names are not unique, and an address can change hands. */
const aboutSchema = z.object({
  name: z.string().optional(),
  email: z.string().optional(),
  email_verified: z.boolean().optional(),
  groups: z.array(z.string()).optional(),
});
export type About = z.infer<typeof aboutSchema>;
const claimsSchema = z.object({
  sub: z.uuid(),
  "urn:sso:session_ref": z.string().regex(/^[A-Za-z0-9_-]{43}$/),
});

export function relyingParty(options: RelyingPartyOptions) {
  let known: Promise<oidc.Configuration> | undefined;
  const provider = () => {
    known ??= oidc
      .discovery(
        new URL(options.issuer),
        options.clientId,
        { id_token_signed_response_alg: "RS256" },
        oidc.ClientSecretBasic(options.clientSecret),
        {
          // The library otherwise trusts the connection and never checks the signature.
          execute: [oidc.enableNonRepudiationChecks],
          ...(options.fetch ? { [oidc.customFetch]: options.fetch } : {}),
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
    /** `fresh` demands a new passkey check. `silent` never shows anything to the person. */
    async begin(want: { fresh?: boolean; silent?: boolean } = {}) {
      const verifier = oidc.randomPKCECodeVerifier();
      const transaction: Transaction = {
        state: oidc.randomState(),
        nonce: oidc.randomNonce(),
        verifier,
        ...(want.fresh ? { maxAge: 0 } : {}),
      };
      const url = oidc.buildAuthorizationUrl(await provider(), {
        redirect_uri: options.callback,
        scope: "openid",
        state: transaction.state,
        nonce: transaction.nonce,
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        code_challenge_method: "S256",
        ...(want.fresh ? { max_age: "0" } : {}),
        ...(want.silent ? { prompt: "none" } : {}),
      });
      return { url: url.href, transaction };
    },

    /** Exchanges the code once and accepts the answer only if every check holds. */
    async finish(query: string, transaction: Transaction): Promise<SignedIn> {
      try {
        const tokens = await oidc.authorizationCodeGrant(
          await provider(),
          new URL(query, options.callback),
          {
            expectedState: transaction.state,
            expectedNonce: transaction.nonce,
            pkceCodeVerifier: transaction.verifier,
            idTokenExpected: true,
            ...(transaction.maxAge === undefined ? {} : { maxAge: transaction.maxAge }),
          },
        );
        const claims = claimsSchema.parse(tokens.claims());
        // The tokens end here. Everything later is asked of IAM.
        return {
          subject: claims.sub,
          reference: claims["urn:sso:session_ref"],
          about: aboutSchema.parse(tokens.claims()),
        };
      } catch (error) {
        const code = error instanceof oidc.AuthorizationResponseError ? error.error : "";
        throw new SignInFailed(/^[a-z_]{1,64}$/.test(code) ? code : "verification_failed");
      }
    },
  };
}
