import { expect, test } from "bun:test";
import {
  attacks,
  type Faults,
  faultyIssuer,
  ISSUER,
  REFERENCE,
  SUBJECT,
} from "../../../tests/issuer.ts";
import { portalSignIn, privately, SignInFailed } from "../src/portal/signin.ts";

test("B02 the portal can send three calls to the private issuer and nothing anywhere else", async () => {
  const sent: string[] = [];
  const send = privately("https://issuer.test", "https://private.internal:8444", async (url) => {
    sent.push(url);
    return new Response();
  });
  await send("https://issuer.test/.well-known/openid-configuration", {});
  await send("https://issuer.test/.well-known/jwks.json", { method: "GET" });
  await send("https://issuer.test/oauth2/token", { method: "POST" });
  expect(sent).toEqual([
    "https://private.internal:8444/.well-known/openid-configuration",
    "https://private.internal:8444/.well-known/jwks.json",
    "https://private.internal:8444/oauth2/token",
  ]);
  const refused: [string, RequestInit][] = [
    ["https://evil.test/oauth2/token", { method: "POST" }],
    ["https://issuer.test.evil.test/.well-known/jwks.json", {}],
    ["https://issuer.test/oauth2/token", {}],
    ["https://issuer.test/oauth2/auth", {}],
    ["https://issuer.test/oauth2/token?x=1", { method: "POST" }],
    ["https://private.internal:8444/oauth2/token", { method: "POST" }],
  ];
  for (const [url, init] of refused) await expect(send(url, init), url).rejects.toThrow();
  expect(sent).toHaveLength(3);
});

/** The portal's sign-in against an issuer that answers with the given faults. */
async function finish(faults: Faults = {}, state?: string) {
  const issuer = faultyIssuer("admin", faults);
  const config = { issuer: ISSUER, adminOrigin: "https://admin.example.test" };
  const send = (url: string, init: RequestInit) => issuer.fetch(url, init);
  const signIn = portalSignIn(config, "secret", send);
  const { transaction } = await signIn.begin();
  issuer.nonce = transaction.nonce;
  const query = `?code=c&state=${state ?? transaction.state}`;
  const result = await signIn.finish(query, transaction).catch((error) => {
    if (error instanceof SignInFailed) return error.code;
    throw error;
  });
  return { result, exchanges: issuer.exchanges };
}
test("P05 the portal accepts a sound answer from the issuer", async () => {
  expect((await finish()).result).toEqual({ subject: SUBJECT, reference: REFERENCE });
});
for (const [name, faults] of attacks)
  test(`P05 the portal refuses ${name}`, async () => {
    expect((await finish(faults())).result).toBe("verification_failed");
  });
test("P05 the portal refuses another state before spending the code", async () => {
  expect(await finish({}, "other")).toEqual({ result: "verification_failed", exchanges: 0 });
});
