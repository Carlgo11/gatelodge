import { expect, test } from "bun:test";
import {
  attacks,
  type Faults,
  faultyIssuer,
  ISSUER,
  REFERENCE,
  SUBJECT,
} from "../../../tests/issuer.ts";
import { relyingParty, SignInFailed } from "../src/relying-party.ts";

// Attacks a real issuer cannot be asked for. tests/e2e runs the same code against Hydra.
const CALLBACK = "https://demo.example.test/auth/callback";

/** One sign-in against an issuer that answers with the given faults. */
async function signIn(faults: Faults = {}, change: (url: URL) => void = () => {}, maxAge = false) {
  const issuer = faultyIssuer("demo", faults);
  const party = relyingParty({
    issuer: ISSUER,
    clientId: "demo",
    clientSecret: "secret",
    callback: CALLBACK,
    fetch: issuer.fetch,
  });
  const { url, transaction } = await party.begin(maxAge ? { fresh: true } : {});
  issuer.nonce = transaction.nonce;
  const back = new URL(`${CALLBACK}?code=c&state=${transaction.state}`);
  change(back);
  const result = await party.finish(back.search, transaction).catch((error) => {
    if (error instanceof SignInFailed) return error.code;
    throw error;
  });
  return { result, exchanges: issuer.exchanges, url: new URL(url) };
}

test("O01 a sound answer signs the person in", async () => {
  const { result, url } = await signIn();
  expect(result).toEqual({ subject: SUBJECT, reference: REFERENCE, about: {} });
  expect(Object.fromEntries(url.searchParams)).toMatchObject({
    scope: "openid",
    response_type: "code",
    code_challenge_method: "S256",
    redirect_uri: CALLBACK,
  });
});

for (const [name, faults] of attacks)
  test(`O01 refuses ${name}`, async () => {
    expect((await signIn(faults())).result).toBe("verification_failed");
  });

test("O01 refuses another state before spending the code", async () => {
  const { result, exchanges } = await signIn({}, (url) => url.searchParams.set("state", "other"));
  expect([result, exchanges]).toEqual(["verification_failed", 0]);
});

test("O03 a login older than demanded is refused", async () => {
  expect(
    (await signIn({ claims: { auth_time: Math.floor(Date.now() / 1000) - 3600 } }, undefined, true))
      .result,
  ).toBe("verification_failed");
  expect((await signIn({ claims: { auth_time: undefined } }, undefined, true)).result).toBe(
    "verification_failed",
  );
});

test("an error from the issuer is reported by its code only", async () => {
  const fail = (error: string) => (url: URL) => {
    url.searchParams.delete("code");
    url.searchParams.set("error", error);
    url.searchParams.set("error_description", "<b>text</b>");
  };
  expect((await signIn({}, fail("access_denied"))).result).toBe("access_denied");
  expect((await signIn({}, fail("<script>"))).result).toBe("verification_failed");
});
