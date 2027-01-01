import { expect } from "bun:test";

/** An issuer that answers a code exchange with whatever fault a test asks for. */
export const ISSUER = "https://issuer.example.test";
export const REFERENCE = "R".repeat(43);
export const SUBJECT = "5a5a5a5a-0000-4000-8000-000000000001";
const algorithm = {
  name: "RSASSA-PKCS1-v1_5",
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
};
const pair = () => crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
const [keys, strangers] = (await Promise.all([pair(), pair()])) as [CryptoKeyPair, CryptoKeyPair];

const now = () => Math.floor(Date.now() / 1000);

export interface Faults {
  claims?: Record<string, unknown>;
  header?: Record<string, unknown>;
  signer?: () => CryptoKeyPair;
  signature?: string;
}
const encode = (value: object | ArrayBuffer) =>
  (value instanceof ArrayBuffer ? Buffer.from(value) : Buffer.from(JSON.stringify(value))).toString(
    "base64url",
  );

/** Set `nonce` to the one the sign-in asked for before the code is exchanged. */
export function faultyIssuer(clientId: string, faults: Faults = {}) {
  const issuer = { nonce: "", exchanges: 0, fetch };
  async function fetch(url: string, init: { body?: unknown; headers?: unknown }) {
    const path = new URL(url).pathname;
    if (path === "/.well-known/openid-configuration")
      return Response.json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/oauth2/auth`,
        token_endpoint: `${ISSUER}/oauth2/token`,
        jwks_uri: `${ISSUER}/.well-known/jwks.json`,
        response_types_supported: ["code"],
        id_token_signing_alg_values_supported: ["RS256"],
      });
    if (path === "/.well-known/jwks.json") {
      const jwk = await crypto.subtle.exportKey("jwk", keys.publicKey);
      return Response.json({ keys: [{ ...jwk, kid: "1", alg: "RS256", use: "sig" }] });
    }
    issuer.exchanges++;
    expect(String(init.body)).toContain("code_verifier=");
    const claims = {
      iss: ISSUER,
      aud: clientId,
      sub: SUBJECT,
      nonce: issuer.nonce,
      iat: now(),
      exp: now() + 300,
      auth_time: now(),
      "urn:sso:session_ref": REFERENCE,
      ...faults.claims,
    };
    const content = `${encode({ alg: "RS256", kid: "1", ...faults.header })}.${encode(claims)}`;
    const { privateKey } = faults.signer?.() ?? keys;
    const signature =
      faults.signature ??
      encode(await crypto.subtle.sign(algorithm.name, privateKey, Buffer.from(content)));
    const id_token = `${content}.${signature}`;
    return Response.json({ access_token: "a", token_type: "bearer", expires_in: 300, id_token });
  }
  return issuer;
}

/** What every relying party has to refuse. */
export const attacks: [string, () => Faults][] = [
  ["another nonce", () => ({ claims: { nonce: "other" } })],
  ["no nonce", () => ({ claims: { nonce: undefined } })],
  ["another issuer", () => ({ claims: { iss: "https://evil.example.test" } })],
  ["another audience", () => ({ claims: { aud: "other" } })],
  [
    "a shared audience without this party",
    () => ({ claims: { aud: ["demo", "admin", "x"], azp: "x" } }),
  ],
  ["an expired token", () => ({ claims: { exp: now() - 120 } })],
  ["no session reference", () => ({ claims: { "urn:sso:session_ref": undefined } })],
  ["a malformed subject", () => ({ claims: { sub: "robin" } })],
  ["someone else's signature", () => ({ signer: () => strangers })],
  ["a damaged signature", () => ({ signature: "AAAA" })],
  ["an unsigned token", () => ({ header: { alg: "none" }, signature: "" })],
];
